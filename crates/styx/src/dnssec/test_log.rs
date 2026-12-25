//! What each test's own thread logged: at the binary's default level, and with debug on.
//!
//! One subscriber serves the whole test process: a scoped one misses events whose callsite
//! another test's thread, without a subscriber, reached first.

use std::cell::RefCell;
use std::io::Write;
use std::sync::OnceLock;
use std::thread::LocalKey;

use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, Layer};

use crate::DEFAULT_LOG_FILTER;

static INSTALLED: OnceLock<()> = OnceLock::new();

type Lines = RefCell<Vec<u8>>;

thread_local! {
    static BY_DEFAULT: Lines = const { RefCell::new(Vec::new()) };
    static AT_DEBUG: Lines = const { RefCell::new(Vec::new()) };
}

struct ThreadLog(&'static LocalKey<Lines>);

impl Write for ThreadLog {
    fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
        self.0
            .with_borrow_mut(|logged| logged.extend_from_slice(octets));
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
        let by_default = fmt::layer()
            .with_ansi(false)
            .with_writer(|| ThreadLog(&BY_DEFAULT))
            .with_filter(DEFAULT_LOG_FILTER);
        let at_debug = fmt::layer()
            .with_ansi(false)
            .with_writer(|| ThreadLog(&AT_DEBUG))
            .with_filter(LevelFilter::DEBUG);
        tracing_subscriber::registry()
            .with(by_default)
            .with(at_debug)
            .init();
    });
}

/// What this thread has logged at the binary's default level.
pub fn logged() -> String {
    text(&BY_DEFAULT)
}

/// What this thread has logged at `debug` and above.
pub fn logged_at_debug() -> String {
    text(&AT_DEBUG)
}

fn text(lines: &'static LocalKey<Lines>) -> String {
    lines.with_borrow(|logged| String::from_utf8_lossy(logged).into_owned())
}
