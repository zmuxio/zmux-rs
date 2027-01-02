//! Internal interfaces for adapters, bindings and conformance tools.
//! These interfaces carry no stability guarantee.

pub use crate::proto::{
    ReceivedRecord, error, frame, ident, keys, limit, listener, oob, params, payload, prefix_auth,
    record, seal, session, varint,
};

/// The 64-bit atomics of every target.
pub mod atomic {
    pub use crate::atomic::{AtomicI64, AtomicU64};
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
pub use crate::driver::{bootstrap::CarrierSetup, setup::while_open};
pub use crate::proto::decision::host_future;

#[cfg(all(feature = "blocking", not(loom)))]
pub use crate::{
    dial::connect_blocking,
    driver::layer::{Layer, LayerCodec},
};
#[cfg(all(feature = "tokio", not(loom)))]
pub use crate::{
    dial::{connect_host, connect_tcp},
    driver::{
        listen::{RequestFallback, SetupCancellation, TrackRequestFallback},
        setup_read::{ReadProbe, SetupRead},
        tokio::{checking_input, timer_input, timer_input_ready, with_timer_input},
    },
    util::{HmacSha256, random_u64},
};

/// Test synchronization, instrumentation and fault injection.
#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub mod test_hooks;

/// Retain the binding callback with the exact authorization policy revision.
pub fn with_authorizer_owner<T: std::any::Any + Send + Sync>(
    mut auth: crate::AuthorizeJoin,
    owner: std::sync::Arc<T>,
) -> crate::AuthorizeJoin {
    auth.1 = Some(owner);
    auth
}
/// Recover the original callback from a detached policy snapshot.
#[must_use]
pub fn authorizer_owner<T: std::any::Any>(auth: &crate::AuthorizeJoin) -> Option<&T> {
    auth.1.as_ref()?.downcast_ref()
}

/// Read the local flow override without inheriting session defaults.
#[cfg(all(feature = "tokio", not(loom)))]
#[must_use]
pub fn datagram_defaults(stream: &crate::StreamHandle) -> crate::DatagramSendOptions {
    stream.datagram_defaults()
}

/// Reserve a datagram independently of a blocked write on the same stream.
#[cfg(all(feature = "tokio", not(loom)))]
pub async fn reserve_flow(
    stream: &crate::StreamHandle,
    context: u64,
    len: usize,
    options: crate::DatagramSendOptions,
    mode: crate::DatagramWait,
    input: Option<&crate::Chunk>,
) -> Result<crate::DatagramReservation, crate::PacketError> {
    stream
        .reserve_flow(context, len, options, mode, input)
        .await
        .map_err(Into::into)
}
