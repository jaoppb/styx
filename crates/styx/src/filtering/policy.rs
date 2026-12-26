//! Adapter implementing `styx-resolution`'s [`FilterPolicy`] over [`MatcherHandle`].

use std::sync::Arc;

use styx_filtering::{GroupId, GroupMask, MatcherHandle, Verdict};
use styx_proto::Question;
use styx_resolution::{ClientId, FilterPolicy, FilterVerdict};

/// Evaluates client queries against the active [`MatcherSnapshot`](styx_filtering::MatcherSnapshot).
///
/// When `[filtering]` is absent, holds `None` and allows every query without logging.
#[derive(Clone, Debug)]
pub struct StyxFilterPolicy {
    handle: Option<Arc<MatcherHandle>>,
}

impl StyxFilterPolicy {
    /// Policy used when `[filtering]` is not configured.
    #[must_use]
    pub const fn disabled() -> Self {
        Self { handle: None }
    }

    /// Policy evaluating queries against `handle`.
    #[must_use]
    pub const fn new(handle: Arc<MatcherHandle>) -> Self {
        Self {
            handle: Some(handle),
        }
    }
}

impl FilterPolicy for StyxFilterPolicy {
    fn evaluate(&self, _client: &ClientId, question: &Question) -> FilterVerdict {
        let Some(handle) = &self.handle else {
            return FilterVerdict::Allow;
        };
        let groups = GroupMask::from_group(GroupId::IMPLICIT);
        let snapshot = handle.load();
        match snapshot.evaluate(&question.qname, groups) {
            Verdict::Blocked { rule } => {
                tracing::info!(
                    qname = %question.qname,
                    rule = %rule,
                    "query blocked by filtering policy"
                );
                FilterVerdict::Block
            }
            Verdict::Allowed { .. } => FilterVerdict::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fmt;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    use styx_filtering::{DomainRule, MatcherSnapshot, RuleAction};
    use styx_proto::{Name, RecordClass, RecordType};
    use tracing::field::{Field, Visit};
    use tracing::{Event, Level, Subscriber};
    use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

    use super::*;

    struct LoggedEvent {
        level: Level,
        fields: HashMap<&'static str, String>,
    }

    impl Visit for LoggedEvent {
        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            self.fields.insert(field.name(), format!("{value:?}"));
        }
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<LoggedEvent>>>);

    impl<S: Subscriber> Layer<S> for Capture {
        fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
            let mut logged = LoggedEvent {
                level: *Event::metadata(event).level(),
                fields: HashMap::new(),
            };
            event.record(&mut logged);
            self.0.lock().unwrap().push(logged);
        }
    }

    #[test]
    fn blocked_query_logs_qname_and_rule_and_allowed_query_does_not() {
        let rule_name = Name::from_ascii("ads.example.com").unwrap();
        let groups = GroupMask::from_group(GroupId::IMPLICIT);
        let snapshot =
            MatcherSnapshot::from_rules([
                DomainRule::new(&rule_name, RuleAction::Block, groups).unwrap()
            ]);
        let policy = StyxFilterPolicy::new(Arc::new(MatcherHandle::new(Arc::new(snapshot))));
        let client = ClientId::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));

        let capture = Capture::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));

        let allowed_q = Question::new(
            Name::from_ascii("ok.example.com").unwrap(),
            RecordType::A,
            RecordClass::In,
        );
        assert_eq!(policy.evaluate(&client, &allowed_q), FilterVerdict::Allow);
        assert!(capture.0.lock().unwrap().is_empty());

        let blocked_q = Question::new(
            Name::from_ascii("sub.ads.example.com").unwrap(),
            RecordType::A,
            RecordClass::In,
        );
        assert_eq!(policy.evaluate(&client, &blocked_q), FilterVerdict::Block);

        let events = capture.0.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].level, Level::INFO);
        assert!(events[0].fields["qname"].contains("sub.ads.example.com"));
        assert!(events[0].fields["rule"].contains("ads.example.com"));
    }

    #[test]
    fn disabled_policy_allows_without_logging() {
        let policy = StyxFilterPolicy::disabled();
        let client = ClientId::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let question = Question::new(
            Name::from_ascii("ads.example.com").unwrap(),
            RecordType::A,
            RecordClass::In,
        );
        assert_eq!(policy.evaluate(&client, &question), FilterVerdict::Allow);
    }
}
