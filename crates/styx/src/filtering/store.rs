//! In-memory [`RuleStore`] and [`IngestJournal`] backing `[filtering]` until Phase 9.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use styx_filtering::{
    AdlistDefinition, AdlistId, FilteringConfig, IngestJournal, LastKnownGood, ManualRules,
    RuleStore, StaleMarker, StoreError,
};

struct Inner {
    lists: Vec<AdlistDefinition>,
    copies: HashMap<AdlistId, LastKnownGood>,
    manual_rules: ManualRules,
}

/// Process-local store populated from `[filtering]`.
///
/// Mutex guards are never held across `.await`; replaced adlist copies are released outside
/// the lock on Tokio's blocking pool, so when no other reader holds a clone of that
/// `Arc<AdlistDomains>` its deallocation runs off worker threads.
#[derive(Clone)]
pub struct InMemoryFilteringStore {
    inner: Arc<Mutex<Inner>>,
}

impl InMemoryFilteringStore {
    /// Initializes the store from a parsed [`FilteringConfig`].
    #[must_use]
    pub fn from_config(config: &FilteringConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                lists: config.lists().to_vec(),
                copies: HashMap::new(),
                manual_rules: config.manual_rules().clone(),
            })),
        }
    }

    fn lock_error() -> StoreError {
        StoreError::Unavailable {
            reason: "in-memory filtering store lock poisoned".to_owned(),
        }
    }
}

impl RuleStore for InMemoryFilteringStore {
    async fn adlists(&self) -> Result<Vec<AdlistDefinition>, StoreError> {
        let guard = self.inner.lock().map_err(|_| Self::lock_error())?;
        Ok(guard.lists.clone())
    }

    async fn last_known_good(&self, list: AdlistId) -> Result<Option<LastKnownGood>, StoreError> {
        let guard = self.inner.lock().map_err(|_| Self::lock_error())?;
        Ok(guard.copies.get(&list).cloned())
    }

    async fn manual_rules(&self) -> Result<ManualRules, StoreError> {
        let guard = self.inner.lock().map_err(|_| Self::lock_error())?;
        Ok(guard.manual_rules.clone())
    }
}

impl IngestJournal for InMemoryFilteringStore {
    async fn record_success(&self, copy: LastKnownGood) -> Result<(), StoreError> {
        let replaced = {
            let mut guard = self.inner.lock().map_err(|_| Self::lock_error())?;
            if let Some(definition) = guard.lists.iter_mut().find(|item| item.id == copy.list) {
                definition.stale = None;
            }
            guard.copies.insert(copy.list, copy)
        };
        if let Some(old_copy) = replaced {
            drop(tokio::task::spawn_blocking(move || drop(old_copy)));
        }
        Ok(())
    }

    async fn record_stale(&self, marker: StaleMarker) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().map_err(|_| Self::lock_error())?;
        if let Some(definition) = guard.lists.iter_mut().find(|item| item.id == marker.list) {
            definition.stale = Some(marker);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use styx_filtering::{AdlistDomains, FetchError};

    use super::*;

    fn sample_copy(list: AdlistId, secs: u64) -> LastKnownGood {
        LastKnownGood {
            list,
            domains: Arc::new(AdlistDomains::default()),
            fetched_at: SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(secs))
                .unwrap(),
        }
    }

    #[tokio::test]
    async fn store_replaces_copy_preserves_on_stale_and_clears_stale_on_success() {
        let config = FilteringConfig::from_toml_str(
            r#"
[filtering]
lists = ["/tmp/list-a.txt"]
block = ["manual.example.com"]
allow = ["safe.example.com"]
"#,
        )
        .unwrap()
        .unwrap();
        let store = InMemoryFilteringStore::from_config(&config);
        let id = AdlistId::new(1);

        let manual = store.manual_rules().await.unwrap();
        assert_eq!(manual.blocked().len(), 1);
        assert_eq!(manual.allowed().len(), 1);
        assert!(store.last_known_good(id).await.unwrap().is_none());

        let first = sample_copy(id, 10);
        store.record_success(first.clone()).await.unwrap();
        assert_eq!(
            store.last_known_good(id).await.unwrap(),
            Some(first.clone())
        );

        let marker = StaleMarker {
            list: id,
            reason: FetchError::TimedOut.into(),
            since: SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(20))
                .unwrap(),
            last_good_at: Some(first.fetched_at),
            last_good_count: Some(0),
        };
        store.record_stale(marker.clone()).await.unwrap();
        assert_eq!(store.last_known_good(id).await.unwrap(), Some(first));
        assert_eq!(store.adlists().await.unwrap()[0].stale, Some(marker));

        let second = sample_copy(id, 30);
        store.record_success(second.clone()).await.unwrap();
        assert_eq!(store.last_known_good(id).await.unwrap(), Some(second));
        assert_eq!(store.adlists().await.unwrap()[0].stale, None);
    }
}
