//! Listeners whose memory budget has no room for a connection.

use std::time::Duration;

use zmux::{Admission, AdmissionVerdict, Config, Listener, ListenerConfig, MemoryBudget};

/// One without an admission and one with.
pub(crate) fn exhausted() -> [Listener; 2] {
    let accept = Admission::new(0, |_, _| AdmissionVerdict::accept(0));
    [None, Some(accept)].map(|admission| {
        let mut limits = ListenerConfig::default();
        limits.memory_budget = Some(MemoryBudget::new(Some(1)));
        limits.admission = admission;
        Listener::new(Config::default(), limits).unwrap()
    })
}

/// `connections` were refused at the limit, and counted nowhere else.
pub(crate) async fn refused(listener: &Listener, connections: u64) {
    let failures = || {
        let s = listener.stats();
        let a = &s.admission;
        s.setup_failures + s.timed_out + s.rejected + a.handshake_failed + a.closed
    };
    let counted = async {
        while listener.stats().refused + failures() < connections {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let counted = tokio::time::timeout(Duration::from_secs(20), counted).await;
    counted.expect("every connection is counted");
    assert_eq!((listener.stats().refused, failures()), (connections, 0));
}
