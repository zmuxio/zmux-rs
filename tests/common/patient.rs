//! Listener limits for tests whose peer is another thread.

use std::time::Duration;

use zmux::ListenerConfig;

/// The defaults without a bound a busy machine could reach: the peer's first record comes
/// when its thread is scheduled.
pub(super) fn patient() -> ListenerConfig {
    let mut config = ListenerConfig::default();
    config.limits.first_record_timeout = Duration::from_secs(3600);
    config.limits.handshake_timeout = Some(Duration::from_secs(3600));
    config
}
