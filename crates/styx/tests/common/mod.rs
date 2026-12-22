//! What the tests that run the `styx` binary share.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long a `styx` process may take to do what its test waits for before it is killed
/// and the test fails, so a hang never stalls CI.
pub const RUN_BUDGET: Duration = Duration::from_secs(30);

/// A directory path no other test uses. Nothing is created there yet.
pub fn scratch() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{}-{}-{}",
        env!("CARGO_CRATE_NAME"),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Runs `styx` with `args` until it exits, blocking the calling thread.
pub fn run_to_exit(args: &[String]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_styx"))
        .args(args)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() >= RUN_BUDGET {
            let _ = child.kill();
            panic!("styx {args:?} did not exit within {RUN_BUDGET:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
