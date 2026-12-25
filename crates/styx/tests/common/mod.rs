//! What the tests that run the `styx` binary share.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long a `styx` process may take to do what its test waits for before it is killed
/// and the test fails, so a hang never stalls CI.
pub const RUN_BUDGET: Duration = Duration::from_secs(30);

/// A directory path no other running test uses, with nothing there yet.
///
/// A process id comes back in a later run, so a directory an earlier one left is removed.
pub async fn scratch() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{}-{}-{}",
        env!("CARGO_CRATE_NAME"),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    if tokio::fs::try_exists(&dir).await.unwrap() {
        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }
    dir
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

/// A running `styx`, killed when dropped.
pub struct RunningStyx {
    child: Child,
    log: String,
}

impl RunningStyx {
    /// Starts `styx` with `config` and blocks the calling thread until its log contains
    /// `marker`.
    pub fn start_until_logged(config: &Path, marker: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_styx"))
            .arg(config)
            .env("RUST_LOG", "info")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut running = Self {
            child,
            log: String::new(),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                // Keep draining once nobody listens, so styx never blocks on a full pipe.
                let _ = tx.send(line);
            }
        });
        let started = Instant::now();
        while !running.log.contains(marker) {
            let remaining = RUN_BUDGET.saturating_sub(started.elapsed());
            let Ok(line) = rx.recv_timeout(remaining) else {
                panic!(
                    "styx exited or ran for {RUN_BUDGET:?} without logging {marker:?}:\n{}",
                    running.log
                );
            };
            running.log.push_str(&line);
            running.log.push('\n');
        }
        running
    }

    /// What `styx` logged up to and including the line it was awaited for.
    pub fn log(&self) -> &str {
        &self.log
    }
}

impl Drop for RunningStyx {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
