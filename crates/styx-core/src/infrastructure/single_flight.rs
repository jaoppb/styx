//! Sharing one asynchronous task among concurrent callers asking for the same key.
//!
//! The work belongs to a detached task rather than to the caller that started it: a caller
//! that is cancelled or hits its own deadline neither strands the other waiters nor leaks
//! an entry. Each caller awaits the shared result under its own deadline.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

/// Whether a caller started the shared task or joined one already in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightRole {
    /// Created the entry and handed the work to a detached task.
    Leader,
    /// Joined a flight already in progress for the same key.
    Follower,
}

/// The published result of a [`SingleFlight`] call together with the caller's role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightOutcome<V> {
    /// The value produced by the shared task.
    pub value: V,
    /// Whether this caller led or followed the flight.
    pub role: FlightRole,
}

/// Failure while joining or awaiting a [`SingleFlight`] task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FlightError {
    /// No free capacity slot was available to start a new flight.
    #[error("single-flight capacity reached")]
    Saturated,
    /// The detached task ended without publishing a value (for example, it panicked).
    #[error("shared flight ended without publishing a result")]
    Interrupted {
        /// Whether this caller led or followed the flight.
        role: FlightRole,
    },
    /// The caller's own deadline passed before the shared task published a value.
    #[error("caller deadline expired before shared flight completed")]
    TimedOut {
        /// Whether this caller led or followed the flight.
        role: FlightRole,
    },
}

#[derive(Debug)]
struct Flight<V> {
    result: watch::Sender<Option<V>>,
}

type Pending<K, V> = Mutex<HashMap<K, Arc<Flight<V>>>>;

fn lock<K, V>(pending: &Pending<K, V>) -> MutexGuard<'_, HashMap<K, Arc<Flight<V>>>> {
    match pending.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Removes a flight's map entry when dropped, so the entry goes whether the task
/// completes, panics, or is torn down with the runtime.
struct EntryGuard<K: Eq + Hash, V> {
    pending: Arc<Pending<K, V>>,
    key: K,
    flight: Arc<Flight<V>>,
}

impl<K: Eq + Hash, V> Drop for EntryGuard<K, V> {
    fn drop(&mut self) {
        let mut pending = lock(&self.pending);
        let ours = pending
            .get(&self.key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.flight));
        if ours {
            pending.remove(&self.key);
        }
    }
}

struct Joined<V> {
    receiver: watch::Receiver<Option<V>>,
    role: FlightRole,
}

impl<V: Clone> Joined<V> {
    /// Waits for the task to publish its value, or to end without one.
    async fn settle(mut self) -> Result<FlightOutcome<V>, FlightError> {
        let role = self.role;
        let published = self.receiver.wait_for(Option::is_some).await;
        let value = published.ok().and_then(|shared| shared.clone());
        value
            .map(|value| FlightOutcome { value, role })
            .ok_or(FlightError::Interrupted { role })
    }
}

/// Deduplicates concurrent asynchronous work keyed by `K`, with an optional concurrency cap.
///
/// The internal lock guards only map lookup, insertion, and removal and is never held
/// across an `.await`. The map entry is removed before the result is published, so a
/// transient failure is shared only with callers already waiting on it; any caller that
/// arrives afterwards starts fresh work.
#[derive(Debug)]
pub struct SingleFlight<K, V> {
    pending: Arc<Pending<K, V>>,
    slots: Option<Arc<Semaphore>>,
}

impl<K, V> Default for SingleFlight<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> SingleFlight<K, V> {
    /// An empty map with no concurrency cap.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            slots: None,
        }
    }

    /// An empty map allowing at most `capacity` concurrent detached flights.
    ///
    /// Callers whose key is already in flight always join without consuming a slot; a
    /// caller for a new key when all slots are taken receives [`FlightError::Saturated`].
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            slots: Some(Arc::new(Semaphore::new(capacity))),
        }
    }

    /// Flights currently in progress.
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.pending).len()
    }

    /// Whether no flight is in progress.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<K, V> SingleFlight<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// Joins the flight for `key` if one is running, or hands `work()` to a detached task
    /// and awaits its result.
    ///
    /// `work` runs only for the leader, and its future must be `'static` because it
    /// outlives a caller that is cancelled.
    ///
    /// # Errors
    ///
    /// Returns [`FlightError::Saturated`] if the capacity cap is full for a new key, or
    /// [`FlightError::Interrupted`] if the detached task ended without publishing a value.
    pub async fn join_or_lead<F, Fut>(
        &self,
        key: K,
        work: F,
    ) -> Result<FlightOutcome<V>, FlightError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V> + Send + 'static,
    {
        self.subscribe_or_spawn(key, work)?.settle().await
    }

    /// Like [`Self::join_or_lead`], but stops waiting once `deadline` passes.
    ///
    /// Timing out cancels only this caller's wait; the detached task continues for any
    /// other waiters.
    ///
    /// # Errors
    ///
    /// Returns [`FlightError::Saturated`] if the capacity cap is full for a new key,
    /// [`FlightError::TimedOut`] if `deadline` elapses first, or
    /// [`FlightError::Interrupted`] if the detached task ended without publishing a value.
    pub async fn join_or_lead_until<F, Fut>(
        &self,
        key: K,
        deadline: Instant,
        work: F,
    ) -> Result<FlightOutcome<V>, FlightError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V> + Send + 'static,
    {
        let joined = self.subscribe_or_spawn(key, work)?;
        let role = joined.role;
        let until = tokio::time::Instant::from_std(deadline);
        tokio::time::timeout_at(until, joined.settle())
            .await
            .unwrap_or(Err(FlightError::TimedOut { role }))
    }

    fn subscribe_or_spawn<F, Fut>(&self, key: K, work: F) -> Result<Joined<V>, FlightError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V> + Send + 'static,
    {
        let mut pending = lock(&self.pending);
        if let Some(flight) = pending.get(&key) {
            return Ok(Joined {
                receiver: flight.result.subscribe(),
                role: FlightRole::Follower,
            });
        }
        let slot = self.try_acquire_slot()?;
        let (result, receiver) = watch::channel(None);
        let flight = Arc::new(Flight { result });
        pending.insert(key.clone(), Arc::clone(&flight));
        drop(pending);

        let guard = EntryGuard {
            pending: Arc::clone(&self.pending),
            key,
            flight: Arc::clone(&flight),
        };
        let running = work();
        tokio::spawn(async move {
            let value = running.await;
            drop(guard);
            drop(slot);
            flight.result.send_replace(Some(value));
        });
        Ok(Joined {
            receiver,
            role: FlightRole::Leader,
        })
    }

    fn try_acquire_slot(&self) -> Result<Option<OwnedSemaphorePermit>, FlightError> {
        let Some(slots) = &self.slots else {
            return Ok(None);
        };
        Arc::clone(slots)
            .try_acquire_owned()
            .map(Some)
            .map_err(|_| FlightError::Saturated)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::sync::Notify;

    use super::*;

    fn after(millis: u64) -> Instant {
        let now = Instant::now();
        now.checked_add(Duration::from_millis(millis))
            .unwrap_or(now)
    }

    async fn run_once(runs: Arc<AtomicUsize>, release: Arc<Notify>) -> u32 {
        runs.fetch_add(1, Ordering::SeqCst);
        release.notified().await;
        42
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_execution() {
        let flights: SingleFlight<&'static str, u32> = SingleFlight::new();
        let runs = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let call = || {
            let runs = Arc::clone(&runs);
            let release = Arc::clone(&release);
            flights.join_or_lead("k", move || run_once(runs, release))
        };

        let wake_release = Arc::clone(&release);
        let waiter = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            wake_release.notify_one();
        });
        let (first, second, third) = tokio::join!(call(), call(), call());
        waiter.await.unwrap();

        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(
            first,
            Ok(FlightOutcome {
                value: 42,
                role: FlightRole::Leader,
            })
        );
        assert_eq!(
            second,
            Ok(FlightOutcome {
                value: 42,
                role: FlightRole::Follower,
            })
        );
        assert_eq!(
            third,
            Ok(FlightOutcome {
                value: 42,
                role: FlightRole::Follower,
            })
        );
        assert!(flights.is_empty());
    }

    #[tokio::test]
    async fn capacity_rejects_new_keys_while_allowing_followers() {
        let flights: SingleFlight<&'static str, u32> = SingleFlight::with_capacity(1);
        let release = Arc::new(Notify::new());
        let leader_release = Arc::clone(&release);

        let leader = flights.join_or_lead("a", move || async move {
            leader_release.notified().await;
            7
        });
        assert!(tokio::time::timeout(Duration::from_millis(20), leader)
            .await
            .is_err());

        let rejected = flights.join_or_lead("b", || async { 9 }).await;
        assert_eq!(rejected, Err(FlightError::Saturated));

        release.notify_one();
        let follower = flights.join_or_lead("a", || async { 99 }).await;
        assert_eq!(
            follower,
            Ok(FlightOutcome {
                value: 7,
                role: FlightRole::Follower,
            })
        );
        let admitted = flights.join_or_lead("b", || async { 9 }).await;
        assert_eq!(
            admitted,
            Ok(FlightOutcome {
                value: 9,
                role: FlightRole::Leader,
            })
        );
    }

    #[tokio::test]
    async fn panicking_task_interrupts_waiters_and_clears_entry() {
        let flights: SingleFlight<&'static str, u32> = SingleFlight::with_capacity(1);

        let failed = flights
            .join_or_lead("boom", || async { panic!("simulated failure") })
            .await;
        assert_eq!(
            failed,
            Err(FlightError::Interrupted {
                role: FlightRole::Leader,
            })
        );
        assert!(flights.is_empty());

        let recovered = flights.join_or_lead("boom", || async { 1 }).await;
        assert_eq!(
            recovered,
            Ok(FlightOutcome {
                value: 1,
                role: FlightRole::Leader,
            })
        );
    }

    #[tokio::test]
    async fn deadline_times_out_caller_without_stranding_follower() {
        let flights: SingleFlight<&'static str, u32> = SingleFlight::new();
        let release = Arc::new(Notify::new());
        let task_release = Arc::clone(&release);

        let timed_out = flights
            .join_or_lead_until("slow", after(20), move || async move {
                task_release.notified().await;
                11
            })
            .await;
        assert_eq!(
            timed_out,
            Err(FlightError::TimedOut {
                role: FlightRole::Leader,
            })
        );

        release.notify_one();
        let follower = flights
            .join_or_lead_until("slow", after(1000), || async { 99 })
            .await;
        assert_eq!(
            follower,
            Ok(FlightOutcome {
                value: 11,
                role: FlightRole::Follower,
            })
        );
    }

    /// A follower's deadline is its own: it neither waits as long as the leader nor stops it.
    #[tokio::test]
    async fn a_follower_times_out_while_its_leader_still_gets_the_value() {
        let flights: SingleFlight<&'static str, u32> = SingleFlight::new();
        let release = Arc::new(Notify::new());
        let leader = flights.join_or_lead_until("slow", after(5000), || {
            run_once(Arc::default(), Arc::clone(&release))
        });
        let follower = async {
            let timed_out = flights
                .join_or_lead_until("slow", after(20), || std::future::ready(99))
                .await;
            release.notify_one();
            timed_out
        };

        let (led, followed) = tokio::join!(leader, follower);

        assert_eq!(
            followed,
            Err(FlightError::TimedOut {
                role: FlightRole::Follower,
            })
        );
        assert_eq!(
            led,
            Ok(FlightOutcome {
                value: 42,
                role: FlightRole::Leader,
            })
        );
    }
}
