//! Infrastructure layer: adapters implementing the ports in [`crate::domain`].
//!
//! May use `crate::domain`, `crate::application`, `styx-core`, and `styx-proto`. May not
//! name a sibling feature crate — a cross-feature need is a port here and an
//! adapter wired in the `styx` binary.
//!
//! This is where `tracing` instrumentation lives; `#[tracing::instrument]`
//! goes on meaningful operations rather than on everything.

pub(crate) mod accept;
pub mod admission;
pub mod cache;
pub mod cert_fs;
pub(crate) mod connection_bounds;
pub mod do53;
pub mod doh;
pub mod dot;
pub(crate) mod early_reply;
pub mod filter;
pub mod framing;
pub mod local;
mod malformed_warning;
pub mod observer;
pub mod response;
pub mod server;
pub(crate) mod stream_query;
pub mod supervisor;
pub mod tcp;
pub mod tcp_connection;
pub mod tls;
pub mod udp;
pub mod udp_socket;
pub mod warn_gate;

pub use admission::{ConnectionBudget, ConnectionPermit, ListenerShared, QueryBudget, QueryPermit};
pub use cache::{Eviction, EvictionReport, ShardedAnswerCache, DEFAULT_SHARDS};
pub use do53::Do53Forwarder;
pub use doh::{DohListener, DohSettings};
pub use dot::DotListener;
pub use filter::AllowAllFilter;
pub use local::NoLocalRecords;
pub use observer::DiscardObserver;
pub use response::ResponseWriter;
pub use server::{EncryptedListeners, Server, ServerConfig};
pub use styx_net::{write_framed, FrameWriteError};
pub use supervisor::{
    run_listener_supervisor, SupervisedListener, SupervisorBackoff, SupervisorBackoffPolicy,
    DEFAULT_HEALTHY_THRESHOLD, DEFAULT_INITIAL_BACKOFF, DEFAULT_MAX_BACKOFF,
};
pub use tcp::TcpListener;
pub use tcp_connection::{ConnectionInFlight, InFlightSlot, OutboundFrame};
pub use tls::TlsServerSetup;
pub use udp::UdpListener;
pub use udp_socket::{bind_reuseport_group, default_socket_count};
