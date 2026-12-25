//! A scratch directory starts absent even when an earlier run with the same process id left
//! one behind, as CI's restored `target/` does (issue #198).
//!
//! The one test here has the binary to itself, so it knows which path comes next.

// This binary uses one of the shared helpers, and they sit outside `#[test]` functions, where
// clippy's allowances stop.
#[allow(dead_code, clippy::unwrap_used, clippy::panic)]
mod common;

use std::path::Path;

use common::scratch;

#[tokio::test]
async fn a_directory_left_by_an_earlier_run_is_gone() {
    let leftover = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{}-{}-0",
        env!("CARGO_CRATE_NAME"),
        std::process::id()
    ));
    tokio::fs::create_dir_all(leftover.join("tls"))
        .await
        .unwrap();

    let dir = scratch().await;

    assert_eq!(dir, leftover);
    assert!(!tokio::fs::try_exists(&dir).await.unwrap());
}
