//! Unit tests for [`ScheduledRefreshWorker`] and jitter calculation.

use std::sync::Arc;
use std::time::Duration;

use styx_proto::Name;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

mod fakes;

use super::*;
use crate::domain::adlist::FetchError;
use crate::domain::matcher::{GroupId, GroupMask, Verdict};
use fakes::{
    list_of, setup, wait_for_calls, FixedJitter, Harness, OverMaxJitter, TriggerCapture,
    ZeroJitter, DAY, LIST_ONE, REAL_TIME_BUDGET,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advancing_24h_twice_triggers_two_scheduled_ingests_with_zero_jitter() {
    let Harness {
        clock,
        sleeper,
        fetcher,
        reload,
        ..
    } = setup(&[LIST_ONE]);
    fetcher.serve(LIST_ONE, list_of("ads", 60));
    let capture = TriggerCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let shutdown = CancellationToken::new();
    let worker = ScheduledRefreshWorker::new(reload, Arc::clone(&sleeper), DAY, ZeroJitter);
    let task = tokio::spawn(worker.run(shutdown.clone()).with_subscriber(subscriber));

    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("first sleep armed");
    clock.advance(DAY);
    wait_for_calls(&fetcher, 1).await;
    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("second sleep armed");
    assert_eq!(fetcher.calls().len(), 1);

    clock.advance(DAY);
    wait_for_calls(&fetcher, 2).await;
    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("third sleep armed");
    assert_eq!(fetcher.calls().len(), 2);
    assert_eq!(sleeper.delays(), vec![DAY, DAY, DAY]);
    assert_eq!(capture.triggers(), vec!["scheduled", "scheduled"]);

    shutdown.cancel();
    timeout(REAL_TIME_BUDGET, task)
        .await
        .expect("worker stopped")
        .expect("join");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nonzero_jitter_waits_for_jittered_duration_and_fires_once_per_cycle() {
    let Harness {
        clock,
        sleeper,
        fetcher,
        reload,
        ..
    } = setup(&[LIST_ONE]);
    fetcher.serve(LIST_ONE, list_of("ads", 60));
    let capture = TriggerCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let shutdown = CancellationToken::new();
    let jitter = FixedJitter(Duration::from_secs(600));
    let worker = ScheduledRefreshWorker::new(reload, Arc::clone(&sleeper), DAY, jitter);
    let task = tokio::spawn(worker.run(shutdown.clone()).with_subscriber(subscriber));

    let expected_sleep = DAY.saturating_sub(Duration::from_secs(600));
    let one_sec = Duration::from_secs(1);
    for round in 1_usize..=2 {
        timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
            .await
            .expect("sleep armed");
        assert_eq!(sleeper.delays().last().copied(), Some(expected_sleep));
        clock.advance(expected_sleep.saturating_sub(one_sec));
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(fetcher.calls().len(), round.saturating_sub(1));
        clock.advance(one_sec);
        wait_for_calls(&fetcher, round).await;
    }
    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("next sleep armed");
    assert_eq!(fetcher.calls().len(), 2);
    assert_eq!(capture.triggers(), vec!["scheduled", "scheduled"]);

    shutdown.cancel();
    timeout(REAL_TIME_BUDGET, task)
        .await
        .expect("worker stopped")
        .expect("join");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failing_scheduled_refresh_keeps_last_good_copy_and_marks_stale() {
    let Harness {
        clock,
        sleeper,
        fetcher,
        store,
        handle,
        reload,
    } = setup(&[LIST_ONE]);
    fetcher.serve(LIST_ONE, list_of("ads", 60));
    reload.reload(ReloadTrigger::Boot).await.unwrap();
    let groups = GroupMask::from_group(GroupId::IMPLICIT);
    let blocked_name = Name::from_ascii("ads0.example.com").unwrap();
    assert!(matches!(
        handle.load().evaluate(&blocked_name, groups),
        Verdict::Blocked { .. }
    ));

    fetcher.fail(LIST_ONE, FetchError::TimedOut);
    let shutdown = CancellationToken::new();
    let worker = ScheduledRefreshWorker::new(reload, Arc::clone(&sleeper), DAY, ZeroJitter);
    let task = tokio::spawn(worker.run(shutdown.clone()));

    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("sleep armed");
    clock.advance(DAY);
    wait_for_calls(&fetcher, 2).await;
    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("next sleep armed");

    assert!(store.stale_marker(LIST_ONE).is_some());
    assert!(matches!(
        handle.load().evaluate(&blocked_name, groups),
        Verdict::Blocked { .. }
    ));

    shutdown.cancel();
    timeout(REAL_TIME_BUDGET, task)
        .await
        .expect("worker stopped")
        .expect("join");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_interval_triggers_no_scheduled_ingests_over_72h() {
    let Harness {
        clock,
        sleeper,
        fetcher,
        reload,
        ..
    } = setup(&[LIST_ONE]);
    fetcher.serve(LIST_ONE, list_of("ads", 60));
    let shutdown = CancellationToken::new();
    let worker =
        ScheduledRefreshWorker::new(reload, Arc::clone(&sleeper), Duration::ZERO, ZeroJitter);
    let task = tokio::spawn(worker.run(shutdown));

    clock.advance(DAY.saturating_mul(3));
    timeout(REAL_TIME_BUDGET, task)
        .await
        .expect("worker returned immediately")
        .expect("join");
    assert!(fetcher.calls().is_empty());
    assert!(sleeper.delays().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skips_scheduled_tick_while_previous_ingest_is_in_flight() {
    let Harness {
        clock,
        sleeper,
        fetcher,
        reload,
        ..
    } = setup(&[LIST_ONE]);
    fetcher.serve(LIST_ONE, list_of("ads", 60));
    let gate = fetcher.block_next();
    let inflight = tokio::spawn({
        let reload = Arc::clone(&reload);
        async move { reload.reload(ReloadTrigger::Manual).await }
    });
    timeout(REAL_TIME_BUDGET, gate.entered.notified())
        .await
        .expect("manual ingest entered fetcher");

    let shutdown = CancellationToken::new();
    let worker = ScheduledRefreshWorker::new(reload, Arc::clone(&sleeper), DAY, ZeroJitter);
    let task = tokio::spawn(worker.run(shutdown.clone()));

    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("first sleep armed");
    clock.advance(DAY);
    // The worker must skip the overlapping tick and immediately arm the next sleep.
    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("next sleep armed after skipping overlap");
    assert_eq!(fetcher.calls().len(), 1);

    gate.release.notify_one();
    inflight.await.expect("join").expect("manual reload ok");
    shutdown.cancel();
    timeout(REAL_TIME_BUDGET, task)
        .await
        .expect("worker stopped")
        .expect("join");
}

#[test]
fn jitter_bounds_and_random_jitter_stay_within_expected_range() {
    assert_eq!(max_jitter(Duration::ZERO), Duration::ZERO);
    assert_eq!(max_jitter(Duration::from_secs(100)), Duration::from_secs(5));
    assert_eq!(max_jitter(DAY), MAX_REFRESH_JITTER);

    assert_eq!(
        jittered_interval(Duration::ZERO, &RandomJitter),
        Duration::ZERO
    );
    assert_eq!(
        jittered_interval(DAY, &OverMaxJitter),
        DAY.saturating_sub(MAX_REFRESH_JITTER)
    );
    assert_eq!(jittered_interval(DAY, &ZeroJitter), DAY);

    let lower = DAY.saturating_sub(MAX_REFRESH_JITTER);
    for _ in 0..100 {
        let sampled = jittered_interval(DAY, &RandomJitter);
        assert!(
            (lower..=DAY).contains(&sampled),
            "sampled {sampled:?} outside [{lower:?}, {DAY:?}]"
        );
    }

    let short = Duration::from_secs(120);
    let short_lower = short.saturating_sub(Duration::from_secs(6));
    for _ in 0..50 {
        let sampled = jittered_interval(short, &RandomJitter);
        assert!(
            (short_lower..=short).contains(&sampled),
            "sampled {sampled:?} outside [{short_lower:?}, {short:?}]"
        );
    }
}
