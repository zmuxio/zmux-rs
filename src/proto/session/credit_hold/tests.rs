//! Which pipes the peer's stream credit holds back: the counts follow
//! every change of what a stream awaits.

use super::*;
use crate::proto::session::policy::Binding;
use crate::proto::session::sched::tests::two_pipes;

/// A multipath session of two pipes under the affinity policy and a stream
/// with data written.
fn rig() -> (SessionCore, StreamKey) {
    two_pipes(Scheduler::Affinity, None, 4096)
}

fn bind(s: &mut SessionCore, key: StreamKey, pipe: Option<u64>) {
    s.streams.send_mut(key).unwrap().mp_mut().bound = pipe.map(|pipe| Binding {
        pipe,
        provisional: false,
        epoch: 0,
        move_to: None,
    });
    s.sync_credit(key);
}

fn counts(s: &SessionCore) -> (u32, u32, u32) {
    let pipe = |id| s.out_ref(id).unwrap().credit_held();
    (s.credit_held, pipe(0), pipe(2))
}

/// A stream direction that holds data its stream credit keeps back is
/// counted on the pipe an affinity binding names, on the session when it
/// has none, and the count follows the binding, the credit, a reset and the
/// stream's end.
#[test]
fn a_stream_awaiting_credit_is_counted_where_it_may_go() {
    let (mut s, key) = rig();
    assert_eq!(counts(&s), (0, 0, 0));
    assert!(!s.credit_holds(0));
    s.streams.send_mut(key).unwrap().max_data = 0;
    bind(&mut s, key, Some(0));
    assert_eq!(counts(&s), (0, 1, 0));
    assert!(s.credit_holds(0) && !s.credit_holds(2));
    // Syncing again changes nothing.
    s.sync_credit(key);
    assert_eq!(counts(&s), (0, 1, 0));
    // A binding that moves is counted where it goes.
    s.streams
        .send_mut(key)
        .unwrap()
        .mp_mut()
        .bound
        .as_mut()
        .unwrap()
        .move_to = Some(2);
    s.sync_credit(key);
    assert_eq!(counts(&s), (0, 0, 1));
    // A direction without a binding may go on any pipe.
    bind(&mut s, key, None);
    assert_eq!(counts(&s), (1, 0, 0));
    assert!(s.credit_holds(0) && s.credit_holds(2));
    // Credit arrives: the next scheduling ends the count.
    s.streams.send_mut(key).unwrap().max_data = 1 << 20;
    s.schedule(key);
    assert_eq!(counts(&s), (0, 0, 0));
    assert!(!s.credit_holds(0) && !s.credit_holds(2));
    // A reset ends it too.
    s.streams.send_mut(key).unwrap().max_data = 0;
    bind(&mut s, key, Some(2));
    assert_eq!(counts(&s), (0, 0, 1));
    s.reset(key, crate::VarInt::from_u32(7)).unwrap();
    assert_eq!(counts(&s), (0, 0, 0));
}

/// The stream's end and a pipe's end leave no count behind.
#[test]
fn counts_end_with_the_stream_and_the_pipe() {
    let (mut s, key) = rig();
    s.streams.send_mut(key).unwrap().max_data = 0;
    bind(&mut s, key, Some(2));
    assert_eq!(counts(&s), (0, 0, 1));
    s.release_credit(key);
    assert_eq!(counts(&s), (0, 0, 0));
    // A count on a pipe that is gone is dropped with the pipe.
    bind(&mut s, key, Some(2));
    assert_eq!(counts(&s), (0, 0, 1));
    let i = s.att_index(2).unwrap();
    s.atts.remove(i);
    bind(&mut s, key, None);
    assert_eq!(s.credit_held, 1);
    s.release_credit(key);
    assert_eq!(s.credit_held, 0);
}

/// Session credit is read from the flow, not counted: it marks every pipe.
#[test]
fn session_credit_holds_every_pipe() {
    let (mut s, _key) = rig();
    assert!(!s.conn_credit_holds());
    let flow = s.streams.send_flow_mut();
    flow.used = flow.max;
    assert_eq!(s.conn_credit_holds(), s.streams.send_flow().buffered > 0);
    assert!(
        s.streams.send_flow().buffered > 0,
        "the stream's data waits"
    );
    assert!(s.credit_holds(0) && s.credit_holds(2));
}
