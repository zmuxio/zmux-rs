//! The sans-IO wire layer of zmux.
//!
//! - [`varint`]: QUIC variable-length integers.
//! - [`frame`]: every frame of the zmux registry, decoded zero-copy and
//!   encoded into caller-provided buffers.
//! - [`record`]: the record layer, with an incremental reader for input
//!   split at any byte boundary and message framing.
//! - [`params`]: transport parameters, GREASE and negotiation results.
//! - [`draft`]: the values that depend on the QMux draft version.
//! - [`ident`]: first-record identification and ALPN identifiers.
//! - [`payload`]: the stream preamble and the datagram flow prefix.
//! - [`keys`]: the session secret of Join.
//! - [`oob`]: pairing header values.
//! - [`admission`]: the inputs and outcome of a carrier admission.
//! - [`prefix_auth`]: prefix authentication tokens, an admission function.
//! - [`trusted`]: trusted intermediaries and the sources they report.
//! - [`listener`]: classification and limits of new carriers, join routing.
//! - [`meter`]: the application byte counters of streams and sessions.
//! - [`limit`]: the limiter interface of datagrams and the relay helper.
//! - [`seal`]: the shared part of the secure carrier: Join, Suites, Sealed
//!   records, the handshake payload codec and `Export`. It allocates.
//! - [`error`]: error codes and the error types of this layer.
//! - [`exporter`]: the keying material exporter of a carrier.
//! - [`replay`]: the replay filter of stamped keys.
//! - [`host_events`]: the observing hooks as a bounded subscription.
//! - [`session`]: the sans-IO session core.
//!
//! Nothing in this module performs I/O or panics on peer input. Frame and
//! record decoding and encoding allocate nothing per frame (see [`frame`]
//! for its one exception); [`seal`], [`session`], the exporter, the replay
//! filter, prefix authentication and the out-of-band codecs allocate where
//! they keep or return values.

#![forbid(unsafe_code)]

pub(crate) mod admission;
pub(crate) mod decision;
pub use decision::{Decision, LaterFuture};
#[cfg(all(feature = "tokio", not(loom)))]
pub(crate) mod capsule;
mod codec;
pub(crate) mod draft;
pub mod error;
pub(crate) mod exporter;
pub mod frame;
pub(crate) mod host_events;
pub mod ident;
pub mod keys;
pub mod limit;
pub mod listener;
pub(crate) mod memory;
pub(crate) mod meter;
pub mod oob;
pub mod params;
pub mod payload;
pub mod prefix_auth;
pub(crate) mod receive;
pub mod record;
pub(crate) mod replay;
pub mod seal;
#[cfg(all(not(loom), any(feature = "tokio", feature = "blocking")))]
pub(crate) mod setup;
pub(crate) mod trusted;
pub mod varint;

pub mod session;

pub use error::{ApplicationErrorCode, DetailKey, Error, TransportErrorCode};
pub(crate) use frame::Gates;
pub use receive::ReceivedRecord;
pub(crate) use record::RecordReader;
pub use varint::VarInt;
