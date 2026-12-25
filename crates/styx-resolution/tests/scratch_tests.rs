//! A scratch directory starts absent even when an earlier run with the same process id left
//! one behind, as CI's restored `target/` does (issue #198).
//!
//! The one test here has the binary to itself, so it knows which path comes next.

mod harness;

use std::path::Path;

use harness::certificates::Scratch;

#[tokio::test]
async fn a_directory_left_by_an_earlier_run_is_gone() {
    let leftover =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("styx-tls-{}-0", std::process::id()));
    tokio::fs::create_dir_all(leftover.join("cert.pem"))
        .await
        .unwrap();

    let scratch = Scratch::new().await;

    assert_eq!(scratch.dir(), leftover);
    assert!(!tokio::fs::try_exists(scratch.dir()).await.unwrap());
}
