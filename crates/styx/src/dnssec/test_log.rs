//! What each test's own thread logged at the binary's default level.
//!
//! One subscriber serves the whole test process: a scoped one misses events whose callsite
//! another test's thread, without a subscriber, reached first.

use std::cell::RefCell;
use std::io::Write;
use std::sync::OnceLock;

use crate::DEFAULT_LOG_FILTER;

static INSTALLED: OnceLock<()> = OnceLock::new();

thread_local! {
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct ThreadLog;

impl Write for ThreadLog {
    fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
        LOGGED.with_borrow_mut(|logged| logged.extend_from_slice(octets));
        Ok(octets.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Captures from here on. Every test that can reach an event another one asserts on calls
/// this before it does.
pub fn install() {
    INSTALLED.get_or_init(|| {
        tracing_subscriber::fmt()
            .with_max_level(DEFAULT_LOG_FILTER)
            .with_writer(|| ThreadLog)
            .init();
    });
}

/// What this thread has logged.
pub fn logged() -> String {
    LOGGED.with_borrow(|logged| String::from_utf8_lossy(logged).into_owned())
}
