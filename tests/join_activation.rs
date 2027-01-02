//! The acceptor's activation point (`BeforeActive`) and the inbound Join
//! report (design Z2, ZA-01, ZA-03, ZA-07..ZA-11). The accepting carrier
//! logs every engine read and write; the hook logs its mark. Paused clock:
//! every wait is on an observed event or on virtual time.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use zmux::{
    ActivePoint, AdmittedValue, AttachmentSpec, AttemptReason, BeforeActive, CarrierOpener,
    ChangeRequest, Config, Directions, InboundJoin, InboundJoinHook, JoinError, Listener,
    ListenerConfig, MemberSpec, PipeAuth, PipeHint, PipeIo, PipeOptions, Session,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ev {
    Read,
    Write,
    Mark,
}

type Log = Arc<Mutex<Vec<Ev>>>;

/// The accepting carrier: every engine read and write that moves bytes.
struct Logged {
    io: DuplexStream,
    log: Log,
}

impl AsyncRead for Logged {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.log.lock().unwrap().push(Ev::Read);
        }
        r
    }
}

impl AsyncWrite for Logged {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, data);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.log.lock().unwrap().push(Ev::Write);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 6;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"join-activation-psk-0123456789ab")),
        end_to_end: true,
        ..Default::default()
    };
    c.timeouts.max_idle_timeout = None;
    c.multipath.resume_timeout = Some(Duration::from_secs(3600));
    c
}

fn hint() -> PipeHint {
    PipeHint::from_peer(([127, 0, 0, 1], 0).into())
}

/// What the hook saw, and the gate that releases it.
struct Call {
    point: ActivePoint,
    release: oneshot::Sender<Result<(), zmux::ActivationError>>,
}

struct Rig {
    client: Session,
    server: Session,
    listener: Listener,
    calls: mpsc::UnboundedReceiver<Call>,
    reports: Arc<Mutex<Vec<InboundJoin>>>,
    log: Log,
    admitted: AdmittedValue,
}

async fn rig(timeout: Option<Duration>) -> Rig {
    rig_with(timeout, Duration::from_secs(10)).await
}

async fn rig_with(timeout: Option<Duration>, join_timeout: Duration) -> Rig {
    let log = Log::default();
    let reports = Arc::new(Mutex::new(Vec::new()));
    let (calls_tx, calls) = mpsc::unbounded_channel();
    let hook_log = log.clone();
    let mut server_config = config();
    server_config.hooks.before_active = Some(BeforeActive::new_async(move |point| {
        // The bootstrap carrier is not the logged one.
        if !point.bootstrap {
            hook_log.lock().unwrap().push(Ev::Mark);
        }
        let (release, gate) = oneshot::channel();
        calls_tx.send(Call { point, release }).unwrap();
        async move { gate.await.unwrap_or(Ok(())) }
    }));
    server_config.hooks.before_active_timeout = timeout;
    server_config.timeouts.join_timeout = join_timeout;
    let sink = reports.clone();
    server_config.hooks.inbound_join = Some(InboundJoinHook::new(move |report| {
        sink.lock().unwrap().push(report);
    }));
    let admitted: AdmittedValue = Arc::new("ticket");
    let value = admitted.clone();
    let mut listener_config = ListenerConfig::default();
    // The admission's value is what each accepted carrier carries.
    listener_config.admission = Some(zmux::Admission::new(0, move |_, _| {
        zmux::AdmissionVerdict::Accept {
            skip: 0,
            value: Some(value.clone()),
        }
    }));
    let listener = Listener::new(server_config, listener_config).unwrap();
    let (near, far) = tokio::io::duplex(256 * 1024);
    let l = listener.clone();
    tokio::spawn(async move { l.handle_pipe(PipeIo::new(far), hint()).await });
    let client = Session::start(PipeIo::new(near), zmux::Role::Client, config())
        .await
        .unwrap();
    let server = listener.accept().await.unwrap();
    let mut calls = calls;
    // The bootstrap pipe's own activation point comes first.
    let boot = next(&mut calls).await;
    assert!(boot.point.bootstrap);
    boot.release.send(Ok(())).unwrap();
    Rig {
        client,
        server,
        listener,
        calls,
        reports,
        log,
        admitted,
    }
}

impl Rig {
    /// Starts a Join over a logged carrier carrying the admitted value.
    fn join(&self) -> zmux::Attempt {
        self.join_with(PipeOptions::new())
    }

    /// [`Rig::join`] with the attachment's options.
    fn join_with(&self, options: PipeOptions) -> zmux::Attempt {
        let mut request =
            ChangeRequest::new(&self.client.snapshot().capacity, Duration::from_secs(30));
        request.add.push(MemberSpec {
            candidate: None,
            attachments: vec![AttachmentSpec::new(Directions::BOTH, options)],
        });
        let change = self.client.membership().begin_change(request).unwrap();
        let (l, log) = (self.listener.clone(), self.log.clone());
        let opener = CarrierOpener::new(move |_| {
            let (near, far) = tokio::io::duplex(256 * 1024);
            let far = PipeIo::new(Logged {
                io: far,
                log: log.clone(),
            });
            let l = l.clone();
            tokio::spawn(async move { l.handle_pipe(far, hint()).await });
            std::future::ready(zmux::OpenedCarriers::ready(vec![PipeIo::new(near)]))
        });
        let attempt = change.start_member(0, opener).unwrap();
        // The change handle may go: the attempt carries the Join.
        std::mem::forget(change);
        attempt
    }

    fn writes_after_mark(&self) -> usize {
        let log = self.log.lock().unwrap();
        let mark = log.iter().position(|e| *e == Ev::Mark).expect("marked");
        log[mark + 1..].iter().filter(|e| **e == Ev::Write).count()
    }

    fn io_after_mark(&self) -> usize {
        let log = self.log.lock().unwrap();
        let mark = log.iter().position(|e| *e == Ev::Mark).expect("marked");
        log.len() - mark - 1
    }

    async fn reports(&self, n: usize) -> Vec<InboundJoin> {
        loop {
            {
                let reports = self.reports.lock().unwrap();
                if reports.len() >= n {
                    return reports.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn same(a: Option<&AdmittedValue>, b: &AdmittedValue) -> bool {
    a.is_some_and(|a| Arc::ptr_eq(a, b))
}

/// The next message. Host hooks run on blocking threads, which a paused
/// clock does not wait for: small steps keep it from jumping to a distant
/// timer meanwhile.
async fn next<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> T {
    loop {
        if let Ok(v) = rx.try_recv() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn za03_za01_the_hold_has_no_engine_io_and_reports_after_release() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(Some(Duration::from_secs(10))).await;
        let attempt = rig.join();
        let call = next(&mut rig.calls).await;
        assert!(!call.point.bootstrap);
        assert!(same(call.point.admitted.as_ref(), &rig.admitted));
        {
            let log = rig.log.lock().unwrap();
            let mark = log.iter().position(|e| *e == Ev::Mark).unwrap();
            // The Reply was written (and the Confirm read) before the hook.
            assert!(log[..mark].contains(&Ev::Write));
            assert!(log[..mark].contains(&Ev::Read));
        }
        // Timers run (probes, pings, acknowledgements): nothing reaches the carrier.
        let mut stream = rig.client.open_uni(None).await.unwrap();
        stream.write_all(b"while held").await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(rig.io_after_mark(), 0);
        assert!(rig.reports.lock().unwrap().is_empty());
        call.release.send(Ok(())).unwrap();
        assert_eq!(attempt.wait().await.reason, AttemptReason::Confirmed);
        let reports = rig.reports(1).await;
        assert_eq!(reports.len(), 1);
        assert!(reports[0].result.is_ok(), "{:?}", reports[0].result);
        assert_eq!(reports[0].pipe, call.point.pipe);
        assert!(same(reports[0].admitted.as_ref(), &rig.admitted));
        let pipe = rig.server.pipe(call.point.pipe).unwrap();
        assert!(same(pipe.admitted().as_ref(), &rig.admitted));
        while rig.writes_after_mark() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(rig.reports.lock().unwrap().len(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za07_an_activation_error_retires_the_pipe_without_active_records() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(Some(Duration::from_secs(10))).await;
        let _attempt = rig.join();
        let call = next(&mut rig.calls).await;
        call.release.send(Err("host write failed".into())).unwrap();
        let reports = rig.reports(1).await;
        assert!(matches!(reports[0].result, Err(JoinError::Refused)));
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(rig.writes_after_mark(), 0);
        assert!(rig.server.pipe(call.point.pipe).is_none());
        assert_eq!(rig.reports.lock().unwrap().len(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za08_the_bound_cancels_the_hook_and_success_still_stands() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig_with(Some(Duration::from_secs(1)), Duration::from_secs(2)).await;
        let attempt = rig.join();
        let call = next(&mut rig.calls).await;
        assert!(!call.point.cancel.is_cancelled());
        // Past the bound and past the acceptor's Join deadline (2 s), within
        // the initiator's (10 s): the hook's time counts against the peer.
        call.point.cancel.cancelled().await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(rig.io_after_mark(), 0);
        call.release.send(Ok(())).unwrap();
        assert_eq!(attempt.wait().await.reason, AttemptReason::Confirmed);
        assert!(rig.reports(1).await[0].result.is_ok());
        assert!(rig.server.pipe(call.point.pipe).is_some());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za09_listener_close_does_not_cancel_the_hook() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(None).await;
        let attempt = rig.join();
        let call = next(&mut rig.calls).await;
        rig.listener.close();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!call.point.cancel.is_cancelled());
        call.release.send(Ok(())).unwrap();
        assert_eq!(attempt.wait().await.reason, AttemptReason::Confirmed);
        assert!(rig.reports(1).await[0].result.is_ok());
        while rig.writes_after_mark() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za10_session_end_during_the_hook_is_bounded_and_writes_nothing_there() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(None).await;
        let _attempt = rig.join();
        let call = next(&mut rig.calls).await;
        // The session's close does not wait for the held pipe.
        let _ = rig.server.close(zmux::VarInt::ZERO, b"").await;
        let _ = rig.server.closed().await;
        assert!(call.point.cancel.is_cancelled());
        assert_eq!(rig.io_after_mark(), 0);
        call.release.send(Ok(())).unwrap();
        let reports = rig.reports(1).await;
        assert!(reports[0].result.is_err(), "{:?}", reports[0].result);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(rig.writes_after_mark(), 0);
        assert_eq!(rig.reports.lock().unwrap().len(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za11_a_failure_between_authorization_and_attachment_is_reported_once() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(None).await;
        let mut policy = rig.server.membership().session_policy();
        policy.revision += 1;
        let admitted = rig.admitted.clone();
        let server = rig.server.clone();
        policy.authorize_join = Some(zmux::AuthorizeJoin::new(move |request| {
            assert!(
                request
                    .admitted
                    .as_ref()
                    .is_some_and(|a| Arc::ptr_eq(a, &admitted))
            );
            // The session ends after the host authorized, before the attachment.
            server.abort(zmux::VarInt::from_u32(0), b"");
            true
        }));
        rig.server.membership().set_session_policy(policy).unwrap();
        let _attempt = rig.join();
        let reports = rig.reports(1).await;
        assert!(reports[0].result.is_err(), "{:?}", reports[0].result);
        tokio::time::sleep(Duration::from_secs(40)).await;
        assert_eq!(rig.reports.lock().unwrap().len(), 1);
        assert!(rig.calls.try_recv().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn za02_a_denied_join_is_not_reported_and_not_held() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(None).await;
        let mut policy = rig.server.membership().session_policy();
        policy.revision += 1;
        policy.authorize_join = Some(zmux::AuthorizeJoin::new(|_| false));
        rig.server.membership().set_session_policy(policy).unwrap();
        let attempt = rig.join();
        assert_ne!(attempt.wait().await.reason, AttemptReason::Confirmed);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(rig.reports.lock().unwrap().is_empty());
        assert!(rig.calls.try_recv().is_err());
    })
    .await
    .unwrap();
}

/// The server's `PipeHold` events so far, read as they come.
fn hold_events(server: &Session) -> Arc<Mutex<Vec<(zmux::PipeId, bool)>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (sink, server) = (seen.clone(), server.clone());
    tokio::spawn(async move {
        while let Some(e) = server.next_event().await {
            if let zmux::SessionEvent::PipeHold { pipe, held, .. } = e {
                sink.lock().unwrap().push((pipe, held));
            }
        }
    });
    seen
}

#[tokio::test(start_paused = true)]
async fn a_peer_held_join_reports_its_hold_at_the_activation_release() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(Some(Duration::from_secs(10))).await;
        let holds = hold_events(&rig.server);
        let attempt = rig.join_with(PipeOptions::new().with_hold(true));
        let call = next(&mut rig.calls).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Attached and held for activation: no hold reported yet.
        assert!(holds.lock().unwrap().is_empty());
        call.release.send(Ok(())).unwrap();
        assert_eq!(attempt.wait().await.reason, AttemptReason::Confirmed);
        while holds.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(*holds.lock().unwrap(), vec![(call.point.pipe, true)]);
        let info = rig.server.pipe(call.point.pipe).unwrap().stats();
        assert!(info.held_by.any() && info.held_by.peer);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_peer_held_join_refused_at_activation_reports_no_hold() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(Some(Duration::from_secs(10))).await;
        let holds = hold_events(&rig.server);
        let _attempt = rig.join_with(PipeOptions::new().with_hold(true));
        let call = next(&mut rig.calls).await;
        call.release.send(Err("refused".into())).unwrap();
        let reports = rig.reports(1).await;
        assert!(matches!(reports[0].result, Err(JoinError::Refused)));
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(holds.lock().unwrap().is_empty());
    })
    .await
    .unwrap();
}

/// Bytes the client sent on `pipe`, in complete records.
fn sent(client: &Session, pipe: zmux::PipeId) -> u64 {
    let ticket = client.pipe(pipe).unwrap().accounting();
    ticket.map_or(0, |t| t.snapshot().send.iter().map(|h| h.bytes).sum())
}

/// A held member is complete (its hold is looked through) so the change that
/// adds it commits; it stays held, carries no data and serves no direction.
#[tokio::test(start_paused = true)]
async fn a_change_adding_a_held_member_commits_without_serving() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut rig = rig(Some(Duration::from_secs(10))).await;
        let before = rig.client.snapshot().capacity;
        let mut request = ChangeRequest::new(&before, Duration::from_secs(30));
        request.add.push(MemberSpec {
            candidate: None,
            attachments: vec![AttachmentSpec::new(
                Directions::BOTH,
                PipeOptions::new().with_hold(true),
            )],
        });
        let change = rig.client.membership().begin_change(request).unwrap();
        let (l, log) = (rig.listener.clone(), rig.log.clone());
        let opener = CarrierOpener::new(move |_| {
            let (near, far) = tokio::io::duplex(256 * 1024);
            let far = PipeIo::new(Logged {
                io: far,
                log: log.clone(),
            });
            let l = l.clone();
            tokio::spawn(async move { l.handle_pipe(far, hint()).await });
            std::future::ready(zmux::OpenedCarriers::ready(vec![PipeIo::new(near)]))
        });
        let attempt = change.start_member(0, opener).unwrap();
        let call = next(&mut rig.calls).await;
        call.release.send(Ok(())).unwrap();
        let result = attempt.wait().await;
        assert_eq!(result.reason, AttemptReason::Confirmed);
        let held = result.pipes[0];
        let member = rig
            .client
            .snapshot()
            .capacity
            .members
            .into_iter()
            .find(|m| m.pipes.contains(&held))
            .unwrap();
        assert!(member.complete, "{member:?}");
        assert_eq!(member.held, [held]);
        assert_eq!(member.covered, Directions::NONE);
        change.commit().unwrap();

        let after = rig.client.snapshot().capacity;
        assert_eq!(after.covered, before.covered);
        assert_eq!(after.stable, before.stable);
        assert_eq!(after.held_attachments, 1);
        assert!(rig.client.pipe(held).unwrap().stats().held_by.any());

        let start = sent(&rig.client, held);
        let mut stream = rig.client.open_uni(None).await.unwrap();
        stream.write_all(&vec![7; 64 * 1024]).await.unwrap();
        stream.finish().unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        // Probes and keepalives only: far below the stream's bytes.
        assert!(sent(&rig.client, held) - start < 4 * 1024);
        assert!(rig.client.pipe(held).unwrap().stats().held_by.any());
        assert_eq!(rig.client.snapshot().capacity.covered, before.covered);
    })
    .await
    .unwrap();
}

/// A pipe that replaces the lost ones ends the suspension of the end that
/// accepted it once the hook has released it, not before.
#[tokio::test(start_paused = true)]
async fn the_release_ends_a_suspension() {
    let mut r = rig(None).await;
    r.client
        .pipe(zmux::PipeId::new(0))
        .unwrap()
        .abort()
        .unwrap();
    while r.server.info().state != zmux::SessionState::Suspended {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let _attempt = r.join();
    let call = next(&mut r.calls).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.server.info().state, zmux::SessionState::Suspended);
    let start = tokio::time::Instant::now();
    call.release.send(Ok(())).unwrap();
    while r.server.info().state == zmux::SessionState::Suspended {
        tokio::task::yield_now().await;
    }
    assert_eq!(start.elapsed(), Duration::ZERO);
}
