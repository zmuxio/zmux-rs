//! The blocking listener's admission: what it reads, decides and hands on, and the
//! handshake an accept loop runs before it.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use zmux::blocking::adapter::{Admit, PipeHint, RecordRead};
use zmux::blocking::{Fallback, Listener, ListenerHooks, PipeIo, Session, Takeover};
use zmux::{
    Admission, AdmissionDecision, AdmissionVerdict, AdmittedValue, CarrierInfo, Config,
    HandleError, ListenerConfig, Role,
};

#[path = "../adapter/test-support/ticket.rs"]
mod ticket;

const WATCHDOG: Duration = Duration::from_secs(30);

/// A listener serving on a loopback port.
fn serving(limits: ListenerConfig, hooks: ListenerHooks) -> (Listener, SocketAddr) {
    let listener = Listener::new(Config::default(), limits, hooks).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let l = listener.clone();
    thread::spawn(move || l.serve(&tcp));
    (listener, addr)
}

fn admitting(admission: Admission) -> ListenerConfig {
    let mut limits = ListenerConfig::default();
    limits.admission = Some(admission);
    limits
}

/// A fallback that gives the taken-over carriers to the test.
fn handed() -> (ListenerHooks, mpsc::Receiver<Takeover>) {
    let (send, taken) = mpsc::channel();
    let fallback = Fallback::new(move |t| send.send(t).unwrap());
    (ListenerHooks::default().with_fallback(fallback), taken)
}

fn connect(addr: SocketAddr) -> TcpStream {
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(WATCHDOG)).unwrap();
    tcp
}

fn pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = connect(l.local_addr().unwrap());
    (a, l.accept().unwrap().0)
}

/// Accepts carriers that begin with `token` followed by the session's bytes.
fn token(token: &'static [u8]) -> Admission {
    Admission::new(token.len(), move |_: CarrierInfo, prefix: &[u8]| {
        if prefix == token {
            AdmissionVerdict::accept(token.len()).with_value(Arc::new(7u32) as AdmittedValue)
        } else {
            AdmissionVerdict::fallback()
        }
    })
}

/// What the peer gets until the carrier's end.
fn rest(mut tcp: TcpStream) -> Vec<u8> {
    let mut got = Vec::new();
    let _ = tcp.read_to_end(&mut got);
    got
}

#[test]
fn an_accepted_prefix_is_taken_off_and_its_value_kept() {
    let (listener, addr) = serving(admitting(token(b"let me in")), ListenerHooks::default());
    let mut tcp = connect(addr);
    tcp.write_all(b"let me in").unwrap();
    let client = Session::start(PipeIo::from_tcp(tcp), Role::Client, Config::default()).unwrap();
    let server = listener.accept_timeout(WATCHDOG).unwrap().unwrap();
    client.established_timeout(WATCHDOG).unwrap();
    let value = server.admitted().expect("the verdict's value");
    assert_eq!(value.downcast_ref::<u32>(), Some(&7));
    let stats = listener.stats();
    assert_eq!((stats.sessions, stats.admission.accepted), (1, 1));
    listener.close();
}

#[test]
fn a_ticket_is_redeemed_once() {
    let (auth, verifier) = ticket::fixture(zmux::PrefixBinding::AllowCleartext);
    let admission = Admission::prefix_auth(verifier, zmux::PrefixRejection::Close);
    let (listener, addr) = serving(admitting(admission), ListenerHooks::default());
    let token = auth.token(&CarrierInfo::new()).unwrap();
    let mut tcp = connect(addr);
    tcp.write_all(&token).unwrap();
    let client = Session::start(PipeIo::from_tcp(tcp), Role::Client, Config::default()).unwrap();
    client.established_timeout(WATCHDOG).unwrap();
    let mut again = connect(addr);
    again.write_all(&token).unwrap();
    assert_eq!(rest(again), b"");
    let stats = listener.stats().admission;
    assert_eq!((stats.accepted, stats.closed), (1, 1));
    listener.close();
}

#[test]
fn the_fallback_gets_every_byte_read_and_the_carrier() {
    let (hooks, taken) = handed();
    let (listener, addr) = serving(admitting(token(b"let me in")), hooks);
    let mut tcp = connect(addr);
    tcp.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    let takeover = taken.recv_timeout(WATCHDOG).unwrap();
    assert_eq!(takeover.replayed(), b"GET / HTT");
    // The listener's close is not the host's carrier's.
    listener.close();
    let mut halves = takeover.into_pipe().into_halves();
    let mut got = [0; 16];
    halves
        .reader
        .as_mut()
        .unwrap()
        .read_exact(&mut got)
        .unwrap();
    assert_eq!(&got, b"GET / HTTP/1.1\r\n");
    halves.writer.as_mut().unwrap().write_all(b"bye").unwrap();
    drop(halves);
    assert_eq!(rest(tcp), b"bye");
    let stats = listener.stats();
    assert_eq!((stats.admission.fallback, stats.setup_failures), (1, 0));
}

/// The bytes of a read under way when the peek timeout passes are not lost.
#[test]
fn a_late_prefix_falls_back_with_the_bytes_that_follow() {
    let (hooks, taken) = handed();
    let admission = token(b"let me in")
        .with_peek_timeout(Duration::from_millis(50))
        .with_fallback_on_peek_timeout(true);
    let (listener, addr) = serving(admitting(admission), hooks);
    let mut tcp = connect(addr);
    tcp.write_all(b"let").unwrap();
    let takeover = taken.recv_timeout(WATCHDOG).unwrap();
    let replayed = takeover.replayed().len();
    assert!(b"let".starts_with(takeover.replayed()), "{replayed}");
    tcp.write_all(b" me in, please").unwrap();
    let mut got = [0; 17];
    let mut reader = takeover.into_pipe().into_halves().reader.unwrap();
    reader.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"let me in, please");
    // Dropped: the carrier ends.
    drop(reader);
    assert_eq!(rest(tcp), b"");
    listener.close();
}

#[test]
fn a_late_prefix_without_a_fallback_closes() {
    let admission = token(b"let me in").with_peek_timeout(Duration::from_millis(50));
    let (listener, addr) = serving(admitting(admission), ListenerHooks::default());
    assert_eq!(rest(connect(addr)), b"");
    assert_eq!(listener.stats().admission.peek_timed_out, 1);
    listener.close();
}

#[test]
fn a_stall_reads_on_silently_until_the_peer_ends() {
    let admission = Admission::new(1, |_: CarrierInfo, _: &[u8]| AdmissionVerdict::Stall);
    let (listener, addr) = serving(admitting(admission), ListenerHooks::default());
    let mut tcp = connect(addr);
    // More than the socket buffers of a stall that does not read hold.
    let chunk = vec![1; 1 << 16];
    for _ in 0..256 {
        tcp.write_all(&chunk).unwrap();
    }
    tcp.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(rest(tcp), b"");
    assert_eq!(listener.stats().admission.stalled, 1);
    listener.close();
}

/// Without a fallback its carriers stall, and the listener's close ends them.
#[test]
fn a_fallback_without_a_target_stalls_until_the_listener_closes() {
    let (listener, addr) = serving(admitting(token(b"no")), ListenerHooks::default());
    let mut tcp = connect(addr);
    tcp.write_all(b"yes").unwrap();
    while listener.stats().admission.stalled == 0 {
        thread::sleep(Duration::from_millis(1));
    }
    listener.close();
    assert_eq!(rest(tcp), b"");
}

#[test]
fn a_decision_asks_for_more_and_labels_what_it_takes() {
    let admission = Admission::new(1, |_: CarrierInfo, prefix: &[u8]| {
        if prefix.len() < 5 {
            AdmissionDecision::from(AdmissionVerdict::More { need: 5 })
        } else {
            AdmissionVerdict::accept(5).labelled("five")
        }
    })
    .with_max_peek(5);
    let (listener, addr) = serving(admitting(admission), ListenerHooks::default());
    let mut tcp = connect(addr);
    tcp.write_all(b"12").unwrap();
    tcp.write_all(b"345").unwrap();
    let client = Session::start(PipeIo::from_tcp(tcp), Role::Client, Config::default()).unwrap();
    client.established_timeout(WATCHDOG).unwrap();
    let labels = listener.variant_stats();
    assert_eq!(labels.variants.get("five").map(|v| v.accepted), Some(1));
    listener.close();
}

#[test]
fn a_decision_that_panics_closes_its_carrier() {
    let admission = Admission::new(1, |_: CarrierInfo, _: &[u8]| -> AdmissionVerdict {
        panic!("a host's decision")
    });
    let (listener, addr) = serving(admitting(admission), ListenerHooks::default());
    let mut tcp = connect(addr);
    tcp.write_all(b"x").unwrap();
    assert_eq!(rest(tcp), b"");
    assert_eq!(listener.stats().admission.closed, 1);
    listener.close();
}

/// A carrier waiting for its decision leaves its slot to one of another source.
#[test]
fn a_waiting_admission_is_displaced() {
    let mut limits = admitting(token(b"let me in").without_peek_timeout());
    limits.limits.max_pending = Some(1);
    let listener = Listener::new(Config::default(), limits, ListenerHooks::default()).unwrap();
    let from = |ip: &str| PipeHint {
        source: Some(SocketAddr::new(ip.parse().unwrap(), 1)),
    };
    let (first, near) = pair();
    let hint = from("192.0.2.1");
    let l = listener.clone();
    let waiting = thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(near), hint));
    while listener.stats().peak_pending == 0 {
        thread::sleep(Duration::from_millis(1));
    }
    // The same source has its share already.
    let (_second, near) = pair();
    assert_eq!(
        listener.handle_pipe(PipeIo::from_tcp(near), hint),
        Err(HandleError::Refused)
    );
    let (third, near) = pair();
    let l = listener.clone();
    let other = thread::spawn(move || l.handle_pipe(PipeIo::from_tcp(near), from("192.0.2.2")));
    assert_eq!(waiting.join().unwrap(), Err(HandleError::Refused));
    assert_eq!(rest(first), b"");
    listener.close();
    assert!(other.join().unwrap().is_err());
    drop(third);
}

/// Messages of a carrier, one per read.
struct Messages(mpsc::Receiver<Vec<u8>>, Vec<u8>);

impl Read for Messages {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = out.len().min(self.1.len());
        out[..n].copy_from_slice(&self.1[..n]);
        self.1.drain(..n);
        Ok(n)
    }
}

impl RecordRead for Messages {
    fn next_len(&mut self, _: &mut [u8; 16]) -> std::io::Result<Option<usize>> {
        let Ok(message) = self.0.recv() else {
            return Ok(None);
        };
        self.1 = message;
        Ok(Some(self.1.len()))
    }
}

#[test]
fn a_message_carrier_is_decided_on_its_first_message() {
    let (hooks, taken) = handed();
    let listener = Listener::new(Config::default(), admitting(token(b"no")), hooks).unwrap();
    let (send, messages) = mpsc::channel();
    let hold = send.clone();
    send.send(b"first".to_vec()).unwrap();
    send.send(b"second".to_vec()).unwrap();
    let pipe =
        PipeIo::records(Messages(messages, Vec::new()), std::io::sink()).with_closer(move |_| {
            let _ = &hold;
        });
    listener.handle_pipe(pipe, PipeHint::default()).unwrap();
    let takeover = taken.recv_timeout(WATCHDOG).unwrap();
    assert_eq!(takeover.replayed(), b"first");
    let mut reader = takeover.into_pipe().into_halves().reader.unwrap();
    let mut buf = [0; 64];
    for message in [&b"first"[..], b"second"] {
        let n = reader.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], message);
    }
    listener.close();
}

/// An accept loop's handshake reads from the carrier, describes it and decides on its head.
#[test]
fn a_handshake_runs_under_the_listener_and_its_admission_follows() {
    let admission = Admission::new(0, |info: CarrierInfo, _: &[u8]| {
        assert_eq!(info.alpn.as_deref(), Some(&b"qmux-02"[..]));
        if info.is_head() {
            AdmissionVerdict::Defer
        } else {
            AdmissionVerdict::accept(0)
        }
    });
    let listener = Listener::new(
        Config::default(),
        admitting(admission),
        ListenerHooks::default(),
    )
    .unwrap();
    let (mut tcp, near) = pair();
    tcp.write_all(b"hello").unwrap();
    let l = listener.clone();
    let handled = thread::spawn(move || {
        l.adapter().handle_with(
            PipeIo::from_tcp(near),
            PipeHint::default(),
            |entry, pipe| {
                let info = || CarrierInfo::new().with_alpn(Some(b"qmux-02"));
                let pipe = pipe.layered(|mut halves| {
                    halves.reader.as_mut().unwrap().read_exact(&mut [0; 5])?;
                    Ok(PipeIo::from_halves(
                        halves.reader.unwrap(),
                        halves.writer.unwrap(),
                    ))
                })?;
                assert_eq!(entry.decide_upgrade(info()), Admit::Defer);
                Ok(Some(pipe))
            },
        )
    });
    let client = Session::start(PipeIo::from_tcp(tcp), Role::Client, Config::default()).unwrap();
    client.established_timeout(WATCHDOG).unwrap();
    handled.join().unwrap().unwrap();
    assert_eq!(listener.stats().admission.accepted, 1);
    listener.close();
}

#[test]
fn a_silent_handshake_ends_at_the_handshake_timeout() {
    let limits = || {
        let mut limits = ListenerConfig::default();
        limits.limits.handshake_timeout = Some(Duration::from_millis(100));
        limits
    };
    let mut admitted = limits();
    admitted.admission = Some(token(b"x"));
    for (limits, why) in [
        (limits(), HandleError::TimedOut),
        (admitted, HandleError::NotAdmitted),
    ] {
        let listener = Listener::new(Config::default(), limits, ListenerHooks::default()).unwrap();
        let (tcp, near) = pair();
        let read = |_: &mut zmux::blocking::adapter::Entry<'_>, pipe: PipeIo| {
            pipe.layered(|mut halves| {
                halves.reader.as_mut().unwrap().read_exact(&mut [0; 5])?;
                unreachable!("the peer is silent")
            })
            .map(Some)
        };
        let handled =
            listener
                .adapter()
                .handle_with(PipeIo::from_tcp(near), PipeHint::default(), read);
        assert_eq!(handled, Err(why));
        assert_eq!(rest(tcp), b"");
        let stats = listener.stats();
        assert_eq!(stats.timed_out + stats.admission.handshake_failed, 1);
    }
}

#[test]
fn serve_reads_the_proxy_header_of_a_trusted_intermediary() {
    let (send, sources) = mpsc::channel();
    let admission = Admission::new(0, move |info: CarrierInfo, _: &[u8]| {
        send.send((info.source, info.peer.map(|p| p.ip()))).unwrap();
        AdmissionVerdict::accept(0)
    });
    let mut limits = admitting(admission);
    limits.trusted_proxies = zmux::TrustedProxies::new()
        .with_net("127.0.0.0/8".parse().unwrap())
        .with_proxy_protocol(true);
    let (listener, addr) = serving(limits, ListenerHooks::default());
    let mut tcp = connect(addr);
    tcp.write_all(b"PROXY TCP4 192.0.2.7 192.0.2.1 4711 443\r\n")
        .unwrap();
    let client = Session::start(PipeIo::from_tcp(tcp), Role::Client, Config::default()).unwrap();
    client.established_timeout(WATCHDOG).unwrap();
    assert_eq!(
        sources.recv_timeout(WATCHDOG).unwrap(),
        (
            Some("192.0.2.7:4711".parse().unwrap()),
            Some("127.0.0.1".parse().unwrap())
        )
    );
    listener.close();
}
