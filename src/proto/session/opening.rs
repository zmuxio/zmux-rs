//! The promise a session opens with.

use std::sync::Arc;

use super::{
    BIDI, Config, InvalidConfig, MemoryLedger, Role, UNI, memory, random_key, random_u64,
    recv_store, tp,
};
use crate::proto::memory::OfferShare;
use crate::proto::params::TransportParameters;

/// What a session promises its peer before it exists: the parameter values
/// of its own, and the receive credit that backs the grants among them.
#[derive(Debug)]
pub(crate) struct Opening {
    pub(super) ledger: Arc<MemoryLedger>,
    pub(super) local: tp::LocalTp,
    pub(super) grease: (u64, Vec<u8>),
    pub(super) credit: memory::ReceiveCredit,
    /// The stream concurrency the configuration asks for; the first batch of
    /// it is granted.
    pub(super) requested: [u64; 2],
}

impl Opening {
    /// Draws the nonces and keys and reserves the initial receive credit.
    pub(super) fn new(
        config: &Config,
        role: Role,
        ledger: Option<Arc<MemoryLedger>>,
        carrier_memory: u64,
        offer: Option<&mut OfferShare>,
    ) -> Result<Self, crate::ConnectError> {
        let role_nonce = (role == Role::Auto).then(|| {
            configured!(None::<u64>, config.test_hooks.role_nonce).unwrap_or_else(random_u64)
        });
        let session_nonce = configured!(None::<[u8; 16]>, config.test_hooks.session_nonce)
            .unwrap_or_else(|| {
                let mut n = [0u8; 16];
                n[..8].copy_from_slice(&random_u64().to_le_bytes());
                n[8..].copy_from_slice(&random_u64().to_le_bytes());
                n
            });
        let lane_key =
            configured!(None::<[u8; 16]>, config.test_hooks.lane_key).unwrap_or_else(random_key);
        let ledger = ledger
            .or_else(|| config.memory_budget.as_ref().map(|budget| budget.0.clone()))
            .unwrap_or_else(MemoryLedger::private)
            .session();
        let mut tp = Self::wanted(config, role_nonce, session_nonce, lane_key);
        // Admission sums the two counts. Validate replay overrides before sizing.
        tp.validate().map_err(|_| {
            InvalidConfig::new("Config", "gives transport parameters that are not valid")
        })?;
        let requested = Self::streams(&tp);
        let (credit, window) = memory::ReceiveCredit::admit(
            (&ledger, offer),
            tp.initial_max_data.unwrap_or(0),
            carrier_memory,
            memory::send_price(config.offers_multipath()),
            // Replayed parameters are fixed: fund the slots they name, while
            // a normal configuration uses its initial batches.
            if config.replay_parameters().is_some() {
                requested
            } else {
                memory::batches(requested, config.windows.initial_stream_receive_window)
            },
        )?;
        let granted = credit.initial_stream_limits();
        tp.initial_max_data = tp.initial_max_data.map(|_| window);
        tp.initial_max_streams_bidi = tp.initial_max_streams_bidi.map(|_| granted[BIDI]);
        tp.initial_max_streams_uni = tp.initial_max_streams_uni.map(|_| granted[UNI]);
        Ok(Self {
            ledger,
            local: tp::LocalTp::of(&tp),
            grease: config.grease_parameter(random_u64()),
            credit,
            requested,
        })
    }

    /// The parameters `config` asks for, before memory admission.
    pub(super) fn wanted(
        config: &Config,
        role_nonce: Option<u64>,
        session_nonce: [u8; 16],
        lane_key: [u8; 16],
    ) -> TransportParameters {
        let mut tp = config.transport_parameters(role_nonce, session_nonce, lane_key);
        if let Some(value) = tp.initial_max_data.as_mut() {
            *value = (*value).min(recv_store::ReceiveStore::MAX_POSITIONS);
        }
        tp
    }

    pub(super) fn streams(tp: &TransportParameters) -> [u64; 2] {
        [
            tp.initial_max_streams_bidi.unwrap_or(0),
            tp.initial_max_streams_uni.unwrap_or(0),
        ]
    }
}
