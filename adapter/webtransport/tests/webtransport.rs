//! WebTransport carriers over loopback: one-step `connect` and `serve`
//! with streams both ways and a close the peer sees, lanes on further
//! unidirectional streams without a listener (`accept_pipe`,
//! `handle_lane`) and through a listener in a multipath session, and a
//! lost session that is a failure of its pipes, never their clean end;
//! and a request forwarded from early data, answered 425.

#[path = "../../test-support/ticket.rs"]
mod ticket;

use std::sync::Arc;
use std::time::Duration;

use zmux::{Config, Listener, ListenerConfig, PipeAuth, PipeFailure, Session, SessionError};
use zmux_webtransport::{Carrier, Options, Url};

mod common;
#[path = "../../test-support/memory.rs"]
mod memory;
use zmux_webtransport as wt;
#[path = "../../test-support/resources.rs"]
mod resource_wait;
#[path = "../../test-support/transfer.rs"]
mod streams;

use common::Wt;
use streams::transfer;

/// One step from a client to a session and from a server to its sessions:
/// streams go both ways and a close reaches the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_and_serve() {
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::with_alpn(&opts, vec![b"host-webtransport".to_vec()]);
    let listener = Listener::new(Config::default(), ListenerConfig::default())
        .expect("valid listener configuration");
    let serving = tokio::spawn(zmux_webtransport::serve(
        listener.clone(),
        wt.server.take().unwrap(),
        opts.clone(),
    ));
    let client = async {
        let pipe = zmux_webtransport::dial(&wt.client, wt.url.clone(), &opts)
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        Session::start(pipe, zmux::Role::Client, Config::default()).await
    }
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    assert_kind([&client, &server], zmux::CarrierKind::WebTransport);
    transfer(&client, &server, 2, 256 << 10).await;
    transfer(&server, &client, 2, 256 << 10).await;
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    let e = tokio::time::timeout(Duration::from_secs(10), server.closing())
        .await
        .expect("closed");
    assert!(
        matches!(e, SessionError::ApplicationClosed { remote: true, .. }),
        "{e:?}"
    );
    listener.close();
    serving.await.unwrap();
}

/// Without a listener: the peer's pipe comes from `accept_pipe`, and the
/// lanes, further unidirectional streams of the session, are routed to
/// their pipe by `handle_lane`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lanes_without_a_listener() {
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let (cw, sw) = wt.pair().await;
    let client = Carrier::new(cw, &opts).unwrap();
    let server = Carrier::new(sw, &opts).unwrap();
    let accept = {
        let server = server.clone();
        tokio::spawn(async move {
            Session::start(
                server.accept_pipe().await.unwrap(),
                zmux::Role::Server,
                Config::default(),
            )
            .await
            .unwrap()
        })
    };
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        Config::default(),
    )
    .await
    .unwrap();
    let ss = accept.await.unwrap();
    drop((client, server));
    transfer(&cs, &ss, 8, 1 << 20).await;
    assert!(cs.pipes()[0].lanes().send.len() > 1, "no lane was opened");
    assert!(
        ss.pipes()[0].lanes().receive.len() > 1,
        "no lane was accepted"
    );
    let _ = cs.close(zmux::VarInt::ZERO, b"").await;
}

/// The exporter gives the connection's value while it lives, the same at
/// both ends, and does not keep it: a session handle outlives it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_exporter_does_not_keep_the_connection() {
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let config = Config::multipath(PipeAuth {
        exporter: true,
        end_to_end: true,
        ..Default::default()
    });
    let listener = Listener::new(config.clone(), ListenerConfig::default())
        .expect("valid listener configuration");
    let serving = tokio::spawn(zmux_webtransport::serve(
        listener.clone(),
        wt.server.take().unwrap(),
        opts.clone(),
    ));
    let client = async {
        let pipe = zmux_webtransport::dial(&wt.client, wt.url.clone(), &opts)
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        Session::start(pipe, zmux::Role::Client, config).await
    }
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    assert_eq!(
        client
            .security()
            .export_keying_material("app", b"", 16)
            .unwrap(),
        server
            .security()
            .export_keying_material("app", b"", 16)
            .unwrap()
    );
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    for s in [&client, &server] {
        resource_wait::wait_for_resources(
            "the exporter kept the connection",
            || s.security().export_keying_material("app", b"", 16),
            |value| *value == Err(zmux::ExportError::Unavailable),
        )
        .await;
    }
    listener.close();
    serving.await.unwrap();
}

/// Through a listener, in a multipath session: the listener takes the
/// pipe and the lanes the client opens on the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lanes_through_a_listener() {
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let config = Config::multipath(PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"zmux-webtransport-test-psk-01234")),
        end_to_end: true,
        ..Default::default()
    });
    let listener = Listener::new(config.clone(), ListenerConfig::default())
        .expect("valid listener configuration");
    let (cw, sw) = wt.pair().await;
    let _server = Carrier::with_listener(sw, &listener, &opts).unwrap();
    let client = Carrier::new(cw, &opts).unwrap();
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        config,
    )
    .await
    .unwrap();
    let ss = listener.accept().await.unwrap();
    assert_eq!(cs.info().multipath, zmux::Multipath::InUse);
    transfer(&cs, &ss, 8, 1 << 20).await;
    assert!(cs.pipes()[0].lanes().send.len() > 1, "no lane was opened");
    assert!(
        ss.pipes()[0].lanes().receive.len() > 1,
        "no lane was accepted"
    );
    let _ = cs.close(zmux::VarInt::ZERO, b"").await;
}

/// A Bound join on a further stream of the WebTransport session: the carrier declares the
/// Bound contract and its Binding is the connection's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_join_on_a_further_stream() {
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let mut config = Config::multipath(PipeAuth {
        exporter: true,
        end_to_end: true,
        ..Default::default()
    });
    // Bound joins only when the carrier says it is secure.
    config.security.allow_record_mode = Some(zmux::AllowRecordMode::new(|c, mode, _| {
        mode != zmux::RecordMode::Bound || c.secure
    }));
    let listener = Listener::new(config.clone(), ListenerConfig::default())
        .expect("valid listener configuration");
    let (cw, sw) = wt.pair().await;
    let _server = Carrier::with_listener(sw, &listener, &opts).unwrap();
    let client = Carrier::new(cw, &opts).unwrap();
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        config,
    )
    .await
    .unwrap();
    let ss = listener.accept().await.unwrap();
    let pipe = cs
        .test_begin_join(
            client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
            &zmux::PipeOptions::new().with_record_mode(zmux::RecordMode::Bound),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), pipe.wait_joined())
        .await
        .expect("joined in time")
        .unwrap();
    transfer(&ss, &cs, 4, 256 << 10).await;
    let _ = cs.close(zmux::VarInt::ZERO, b"").await;
}

/// A WebTransport session that ends under the zmux session is a failure of
/// its pipes, at both ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_session_is_a_failure_not_a_clean_end() {
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let (cw, sw) = wt.pair().await;
    let client = Carrier::new(cw, &opts).unwrap();
    let server = Carrier::new(sw, &opts).unwrap();
    let accept = {
        let server = server.clone();
        tokio::spawn(async move {
            Session::start(
                server.accept_pipe().await.unwrap(),
                zmux::Role::Server,
                Config::default(),
            )
            .await
            .unwrap()
        })
    };
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        Config::default(),
    )
    .await
    .unwrap();
    let ss = accept.await.unwrap();
    transfer(&cs, &ss, 2, 64 << 10).await;
    client.session().close(7, b"gone");
    for s in [&cs, &ss] {
        let e = tokio::time::timeout(Duration::from_secs(10), s.closing())
            .await
            .expect("ended");
        assert!(
            matches!(
                e,
                SessionError::PipesLost {
                    last: Some(PipeFailure::Carrier(_))
                }
            ),
            "{e:?}"
        );
    }
}

/// An admission decides on the session request before it is answered: a
/// request to the path it accepts carries a session; one to another path
/// is a request the adapter answers 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admission_decides_on_the_session_request() {
    let admission = zmux::Admission::new(0, |info, prefix| {
        assert_eq!(prefix, b"");
        assert!(info.is_head() && info.upgrade);
        assert_eq!(info.alpn.as_deref(), Some(b"h3".as_slice()));
        let req = info
            .request
            .as_deref()
            .and_then(|r| r.downcast_ref::<zmux_webtransport::ConnectRequest>())
            .expect("the request");
        assert!(info.has_exporter());
        match req.url.path() {
            "/zmux" => zmux::AdmissionVerdict::accept(0),
            _ => zmux::AdmissionVerdict::fallback(),
        }
    });
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let listener = Listener::new(Config::default(), admitted(Some(admission)))
        .expect("valid listener configuration");
    let serving = tokio::spawn(zmux_webtransport::serve(
        listener.clone(),
        wt.server.take().unwrap(),
        opts.clone(),
    ));
    let client = async {
        let pipe = zmux_webtransport::dial(&wt.client, wt.url.clone(), &opts)
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        Session::start(pipe, zmux::Role::Client, Config::default()).await
    }
    .await
    .unwrap();
    let server = listener.accept().await.unwrap();
    transfer(&client, &server, 1, 64 << 10).await;
    let mut other = wt.url.clone();
    other.set_path("/other");
    assert!(wt.client.connect(other).await.is_err());
    let a = listener.stats().admission;
    assert_eq!((a.accepted, a.fallback, a.stalled), (1, 0, 1));
    let _ = client.close(zmux::VarInt::ZERO, b"").await;
    listener.close();
    serving.await.unwrap();
}

/// The head defers the decision to the session's first stream: a zmux
/// client's first record is accepted (a working session), and other bytes
/// go to the listener's fallback, every byte read replayed, with the
/// session; the fallback's answer reaches the client, and the session is
/// closed once the fallback completed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_decision_on_the_first_stream_accepts_or_takes_over() {
    deferred_first_stream(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_takeover_dispatches_the_first_stream() {
    deferred_first_stream(true).await;
}

async fn deferred_first_stream(explicit_takeover: bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zmux::adapter::{FirstBytes, Framing, classify_first_bytes};
    use zmux::{AdmissionVerdict, Fallback, Takeover};

    let admission = zmux::Admission::new(1, move |info, prefix| {
        if info.is_head() {
            return AdmissionVerdict::Defer;
        }
        assert!(info.upgrade && info.request.is_some());
        assert_eq!(info.framing, Framing::ByteStream);
        match classify_first_bytes(prefix, info.framing) {
            FirstBytes::Record => AdmissionVerdict::accept(0),
            FirstBytes::NeedMore(n) => AdmissionVerdict::More { need: n },
            FirstBytes::Other if explicit_takeover => AdmissionVerdict::takeover(),
            FirstBytes::Other => AdmissionVerdict::fallback(),
        }
    })
    .with_max_peek(zmux::adapter::MAX_FIRST_BYTES)
    .with_peek_timeout(Duration::from_secs(10));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let fallback = Fallback::new(move |t: Takeover| {
        let tx = tx.clone();
        async move {
            let session = zmux_webtransport::takeover_session(&t).expect("the session");
            let replayed = t.replayed().to_vec();
            let mut stream = t.into_stream().expect("the first stream");
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            stream.write_all(b"not zmux").await.unwrap();
            stream.shutdown().await.unwrap();
            let _ = tx.send((replayed, got));
            // Served until the client has read the answer.
            let mut done = session.accept_uni().await.unwrap();
            assert_eq!(done.read_to_end(16).await.unwrap(), b"read");
        }
    });
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let mut lc = admitted(Some(admission));
    lc.fallback = Some(fallback);
    let listener = Listener::new(Config::default(), lc).expect("valid listener configuration");
    let serving = tokio::spawn(zmux_webtransport::serve(
        listener.clone(),
        wt.server.take().unwrap(),
        opts.clone(),
    ));
    let body = async {
        let client = async {
            let pipe = zmux_webtransport::dial(&wt.client, wt.url.clone(), &opts)
                .await
                .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, Config::default()).await
        }
        .await
        .unwrap();
        let server = listener.accept().await.unwrap();
        transfer(&client, &server, 2, 64 << 10).await;
        let _ = client.close(zmux::VarInt::ZERO, b"").await;

        let session = wt.client.connect(wt.url.clone()).await.unwrap();
        let (mut send, mut recv) = session.open_bi().await.unwrap();
        send.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        send.finish().unwrap();
        let (replayed, got) = rx.recv().await.unwrap();
        assert_eq!(replayed, b"GET", "the first byte and a More");
        assert_eq!(got, b"GET / HTTP/1.1\r\n\r\n");
        let mut answer = Vec::new();
        AsyncReadExt::read_to_end(&mut recv, &mut answer)
            .await
            .unwrap();
        assert_eq!(answer, b"not zmux");
        let mut done = session.open_uni().await.unwrap();
        done.write_all(b"read").await.unwrap();
        done.finish().unwrap();
        let _ = session.closed().await;
    };
    tokio::time::timeout(Duration::from_secs(10), body)
        .await
        .unwrap();
    let a = listener.stats().admission;
    assert_eq!(
        (
            a.accepted,
            a.fallback,
            a.takeover,
            a.closed,
            a.peek_timed_out
        ),
        (
            1,
            u64::from(!explicit_takeover),
            u64::from(explicit_takeover),
            0,
            0
        )
    );
    listener.close();
    serving.await.unwrap();
}

/// A session whose head deferred the decision and that opens no stream in
/// time is closed, counted as timed out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_session_without_a_stream_times_out() {
    let admission = zmux::Admission::new(1, |info, _| {
        assert!(info.is_head(), "no stream to decide on");
        zmux::AdmissionVerdict::Defer
    })
    .with_peek_timeout(Duration::from_millis(200));
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let listener = Listener::new(Config::default(), admitted(Some(admission)))
        .expect("valid listener configuration");
    let serving = tokio::spawn(zmux_webtransport::serve(
        listener.clone(),
        wt.server.take().unwrap(),
        opts.clone(),
    ));
    let session = wt.client.connect(wt.url.clone()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), session.closed())
        .await
        .unwrap();
    let a = listener.stats().admission;
    assert_eq!((a.peek_timed_out, a.closed, a.accepted), (1, 0, 0));
    listener.close();
    serving.await.unwrap();
}

/// A prefix authentication token bound to the QUIC connection travels in
/// the `Zmux-Prefix-Auth` field of the session request: `dial_over` gives
/// the credential the connection's exporter and is admitted; `dial`, whose
/// client makes the connection itself, has none for a bound credential,
/// and a request without the field is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_token_in_the_session_request() {
    let (auth, verifier) = ticket::fixture(zmux::PrefixBinding::Bound);
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let listener = Listener::new(
        Config::default(),
        admitted(Some(zmux::Admission::prefix_auth(
            verifier,
            zmux::PrefixRejection::Fallback,
        ))),
    )
    .expect("valid listener configuration");
    let serving = tokio::spawn(zmux_webtransport::serve(
        listener.clone(),
        wt.server.take().unwrap(),
        opts.clone(),
    ));
    let limit = Duration::from_secs(10);
    let body = async {
        assert!(wt.client.connect(wt.url.clone()).await.is_err(), "no token");
        let client_opts = opts.clone().with_credential(Arc::new(auth));
        let e = zmux_webtransport::dial(&wt.client, wt.url.clone(), &client_opts)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        let addr = (wt.url.host_str().unwrap(), wt.url.port().unwrap());
        let addr = std::net::ToSocketAddrs::to_socket_addrs(&addr)
            .unwrap()
            .next()
            .unwrap();
        let conn = wt
            .client_ep
            .connect_with(wt.client_config.clone(), addr, "127.0.0.1")
            .unwrap()
            .await
            .unwrap();
        let pipe = zmux_webtransport::dial_over(conn, wt.url.clone(), &client_opts)
            .await
            .unwrap();
        let client = Session::start(pipe, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        let server = listener.accept().await.unwrap();
        transfer(&client, &server, 1, 64 << 10).await;
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    };
    tokio::time::timeout(limit, body).await.unwrap();
    listener.close();
    serving.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_presents_an_encrypted_bearer_ticket() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (auth, verifier) = ticket::fixture(zmux::PrefixBinding::Encrypted);
        let opts = common::adopted_options(Options::default());
        let mut wt = Wt::new(&opts);
        let listener = Listener::new(
            Config::default(),
            admitted(Some(zmux::Admission::prefix_auth(
                verifier,
                zmux::PrefixRejection::Fallback,
            ))),
        )
        .unwrap();
        let serving = tokio::spawn(zmux_webtransport::serve(
            listener.clone(),
            wt.server.take().unwrap(),
            opts.clone(),
        ));
        assert!(wt.client.connect(wt.url.clone()).await.is_err());
        let options = opts.with_credential(Arc::new(auth));
        let pipe = zmux_webtransport::dial(&wt.client, wt.url.clone(), &options)
            .await
            .unwrap();
        let client = Session::start(pipe, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        let server = listener.accept().await.unwrap();
        transfer(&client, &server, 1, 1 << 10).await;
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        listener.close();
        serving.await.unwrap();
    })
    .await
    .unwrap();
}

/// A session request that an intermediary forwarded from TLS early data
/// (`Early-Data: 1`) is answered 425 before any admission, with an
/// admission and without one, and gives the listener nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_forwarded_from_early_data_is_answered_425() {
    let decided = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = decided.clone();
    let admission = zmux::Admission::new(0, move |_, _| {
        counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        zmux::AdmissionVerdict::accept(0)
    });
    for admission in [None, Some(admission)] {
        let opts = common::adopted_options(Options::default());
        let mut wt = Wt::new(&opts);
        let listener = Listener::new(Config::default(), admitted(admission))
            .expect("valid listener configuration");
        let serving = tokio::spawn(zmux_webtransport::serve(
            listener.clone(),
            wt.server.take().unwrap(),
            opts.clone(),
        ));
        let mut request = zmux_webtransport::ConnectRequest::new(wt.url.clone());
        request
            .headers
            .insert("early-data", http::HeaderValue::from_static("1"));
        let e = tokio::time::timeout(Duration::from_secs(10), wt.client.connect(request))
            .await
            .expect("answered")
            .expect_err("refused");
        let response = e
            .get_ref()
            .and_then(|source| source.downcast_ref::<zmux_webtransport::ConnectRejected>())
            .expect("typed refusal status");
        assert_eq!(response.status, http::StatusCode::TOO_EARLY);
        assert_eq!(listener.stats().sessions, 0);
        listener.close();
        serving.await.unwrap();
    }
    assert_eq!(decided.load(std::sync::atomic::Ordering::Relaxed), 0);
}

/// A session with datagrams enabled sends them as datagrams of the
/// WebTransport session, the pipe's datagram channel, both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagrams_ride_webtransport_datagrams() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut config = Config::default();
        config.enable_datagrams = true;
        let opts = common::adopted_options(Options::default());
        let mut wt = Wt::new(&opts);
        let listener = Listener::new(config.clone(), ListenerConfig::default())
            .expect("valid listener configuration");
        let serving = tokio::spawn(zmux_webtransport::serve(
            listener.clone(),
            wt.server.take().unwrap(),
            opts.clone(),
        ));
        let client = async {
            let pipe = zmux_webtransport::dial(&wt.client, wt.url.clone(), &opts)
                .await
                .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
            Session::start(pipe, zmux::Role::Client, config).await
        }
        .await
        .unwrap();
        let server = listener.accept().await.unwrap();
        for i in 0..20u8 {
            client
                .try_send_datagram(
                    bytes::Bytes::from(vec![i; 300]),
                    zmux::DatagramSendOptions::default(),
                )
                .unwrap();
            assert_eq!(server.receive_datagram().await.unwrap()[..], [i; 300]);
            server
                .try_send_datagram(
                    bytes::Bytes::from(vec![i; 30]),
                    zmux::DatagramSendOptions::default(),
                )
                .unwrap();
            assert_eq!(client.receive_datagram().await.unwrap()[..], [i; 30]);
        }
        let large = bytes::Bytes::from(vec![42; 4096]);
        for (tx, rx) in [(&client, &server), (&server, &client)] {
            tx.try_send_datagram(large.clone(), zmux::DatagramSendOptions::default())
                .unwrap();
            assert_eq!(rx.receive_datagram().await.unwrap(), large);
            assert_eq!(tx.stats().datagrams.dropped_sending, 0);
        }
        for session in [&client, &server] {
            let details = session.diagnostics().datagrams;
            assert_eq!((details.sent_natively, details.received_natively), (20, 20));
        }
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        let _ = server.closing().await;
        listener.close();
        serving.await.unwrap();
    })
    .await
    .expect("deadline");
}

fn admitted(admission: Option<zmux::Admission>) -> ListenerConfig {
    let mut lc = ListenerConfig::default();
    lc.admission = admission;
    lc
}

/// Pipe 0 of each session is of carrier kind `kind`.
fn assert_kind(sessions: [&Session; 2], kind: zmux::CarrierKind) {
    for s in sessions {
        let p = s.pipe(zmux::PipeId::new(0)).unwrap();
        assert_eq!(p.stats().carrier, Some(kind));
    }
}

// No session request exists yet, including after peer SETTINGS.
#[tokio::test]
async fn settings_and_connect_share_the_listener_setup_deadline() {
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for stop in [true, false] {
        for settings in [false, true] {
            let options = Options::default();
            let mut wt = Wt::new(&options);
            let mut limits = ListenerConfig::default();
            limits.limits.handshake_timeout = Some(if stop {
                Duration::from_secs(60)
            } else {
                Duration::from_secs(1)
            });
            let listener = Listener::new(Config::default(), limits).unwrap();
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, wt.url.port().unwrap()));
            let serving = tokio::spawn(zmux_webtransport::serve(
                listener.clone(),
                wt.server.take().unwrap(),
                options,
            ));
            let conn = wt
                .client_ep
                .connect_with(wt.client_config.clone(), addr, wt.url.host_str().unwrap())
                .unwrap()
                .await
                .unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            let mut head = [0; 2];
            AsyncReadExt::read_exact(&mut recv, &mut head)
                .await
                .unwrap();
            assert_eq!(head, [0, 4]);
            let mut length = [0; 8];
            length[0] = recv.read_u8().await.unwrap();
            let width = 1 << (length[0] >> 6);
            AsyncReadExt::read_exact(&mut recv, &mut length[1..width])
                .await
                .unwrap();
            let (len, _) = zmux::__private::varint::decode(&length).unwrap();
            let mut advertised = vec![0; usize::try_from(len).unwrap()];
            AsyncReadExt::read_exact(&mut recv, &mut advertised)
                .await
                .unwrap();
            let _send = if settings {
                let mut send = conn.open_uni().await.unwrap();
                // Control stream, SETTINGS, draft-16 WT and HTTP Datagram.
                AsyncWriteExt::write_all(&mut send, &[0, 4, 7, 0xac, 0x7c, 0xf0, 0x00, 1, 0x33, 1])
                    .await
                    .unwrap();
                Some(send)
            } else {
                None
            };
            if stop {
                listener.close();
            }
            tokio::time::timeout(Duration::from_secs(5), conn.closed())
                .await
                .unwrap();
            assert_eq!(listener.stats().sessions, 0);
            let stats = listener.stats();
            let counted = if stop { (0, 1) } else { (1, 0) };
            assert_eq!((stats.timed_out, stats.setup_failures), counted);
            listener.close();
            serving.await.unwrap();
        }
    }
}

/// A stream that starts but leaves either prefix read pending must close
/// at the peek deadline even if the listener enables timeout fallback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_prefix_timeout_never_reaches_fallback() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for (peek, expected_calls) in [(2, 0), (1, 1)] {
        let calls = Arc::new(AtomicUsize::new(0));
        let decisions = calls.clone();
        let admission = zmux::Admission::new(peek, move |info, _| {
            if info.is_head() {
                return zmux::AdmissionVerdict::Defer;
            }
            decisions.fetch_add(1, Ordering::Relaxed);
            zmux::AdmissionVerdict::More { need: 2 }
        })
        .with_max_peek(2)
        .with_peek_timeout(Duration::from_secs(1))
        .with_fallback_on_peek_timeout(true);
        let opts = common::adopted_options(Options::default());
        let mut wt = Wt::new(&opts);
        let mut config = admitted(Some(admission));
        config.fallback = Some(zmux::Fallback::new(|_| async {}));
        let listener = Listener::new(Config::default(), config).unwrap();
        let serving = tokio::spawn(zmux_webtransport::serve(
            listener.clone(),
            wt.server.take().unwrap(),
            opts,
        ));
        let session = wt.client.connect(wt.url).await.unwrap();
        let (mut send, _recv) = session.open_bi().await.unwrap();
        send.write_all(b"x").await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), session.closed())
            .await
            .unwrap();
        let stats = listener.stats().admission;
        assert_eq!(
            (stats.peek_timed_out, stats.fallback, stats.closed),
            (1, 0, 0)
        );
        assert_eq!(calls.load(Ordering::Relaxed), expected_calls);
        listener.close();
        serving.await.unwrap();
    }
}

/// EOF on the carrier's first stream leaves a targetless upgraded
/// fallback stalled until the session or listener ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upgraded_fallback_without_a_target_stalls_the_session() {
    let admission = zmux::Admission::new(1, |info, _| {
        if info.is_head() {
            zmux::AdmissionVerdict::Defer
        } else {
            zmux::AdmissionVerdict::fallback()
        }
    })
    .with_stall_interval(Duration::from_secs(3600), Duration::from_secs(3600));
    let opts = common::adopted_options(Options::default());
    let mut wt = Wt::new(&opts);
    let listener = Listener::new(Config::default(), admitted(Some(admission))).unwrap();
    let serving = tokio::spawn(zmux_webtransport::serve(
        listener.clone(),
        wt.server.take().unwrap(),
        opts,
    ));
    let session = wt.client.connect(wt.url).await.unwrap();
    let (mut send, mut recv) = session.open_bi().await.unwrap();
    send.write_all(b"x").await.unwrap();
    send.finish().unwrap();
    resource_wait::wait_for_resources(
        "the fallback did not settle as stalled",
        || listener.stats().admission,
        |stats| stats.stalled == 1,
    )
    .await;
    assert!(
        Future::poll(
            std::pin::pin!(recv.read_to_end(1)),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        )
        .is_pending()
    );
    let stats = listener.stats().admission;
    assert_eq!((stats.stalled, stats.fallback, stats.takeover), (1, 0, 0));
    listener.close();
    let _ = tokio::time::timeout(Duration::from_secs(60), session.closed())
        .await
        .unwrap();
    serving.await.unwrap();
}

/// Moving the replaying pipe out of a detached takeover preserves its native channel.
#[tokio::test]
async fn detached_takeover_retains_the_native_datagram_channel() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let opts = common::adopted_options(Options::default());
        let mut wt = Wt::new(&opts);
        let mut config = Config::default();
        config.enable_datagrams = true;
        let admission = zmux::Admission::new(1, |info, _| {
            if info.is_head() {
                zmux::AdmissionVerdict::Defer
            } else {
                zmux::AdmissionVerdict::takeover()
            }
        });
        let mut lc = admitted(Some(admission));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        lc.fallback = Some(zmux::Fallback::new(move |takeover| {
            let tx = tx.clone();
            async move {
                assert_ne!(takeover.replayed(), b"");
                let native = zmux_webtransport::takeover_session(&takeover).unwrap();
                takeover.detach().unwrap();
                tx.send((native, takeover.into_pipe())).unwrap();
            }
        }));
        let listener = Listener::new(config.clone(), lc).unwrap();
        let serving = tokio::spawn(zmux_webtransport::serve(
            listener.clone(),
            wt.server.take().unwrap(),
            opts.clone(),
        ));
        let pipe = zmux_webtransport::dial(&wt.client, wt.url.clone(), &opts)
            .await
            .unwrap();
        let client = tokio::spawn(Session::start(pipe, zmux::Role::Client, config.clone()));
        let (native, pipe) = rx.recv().await.unwrap();
        assert_eq!(native.id(), 0);
        let server = Session::start(pipe, zmux::Role::Server, config)
            .await
            .unwrap();
        let client = client.await.unwrap().unwrap();
        listener.close();
        serving.await.unwrap();
        client
            .try_send_datagram(
                bytes::Bytes::from_static(b"to host"),
                zmux::DatagramSendOptions::default(),
            )
            .unwrap();
        assert_eq!(
            server.receive_datagram().await.unwrap().as_ref(),
            b"to host"
        );
        server
            .try_send_datagram(
                bytes::Bytes::from_static(b"to client"),
                zmux::DatagramSendOptions::default(),
            )
            .unwrap();
        assert_eq!(
            client.receive_datagram().await.unwrap().as_ref(),
            b"to client"
        );
        assert_eq!(client.diagnostics().datagrams.received_natively, 1);
        assert_eq!(server.diagnostics().datagrams.received_natively, 1);
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    })
    .await
    .unwrap();
}

/// The server name of the connection's handshake is what the selection of a
/// session sees, with an admission or without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selection_sees_the_server_name() {
    use std::net::{Ipv4Addr, SocketAddr};
    for admission in [
        None,
        Some(zmux::Admission::new(0, |_, _| {
            zmux::AdmissionVerdict::accept(0)
        })),
    ] {
        let options = common::adopted_options(Options::default());
        let mut wt = Wt::named(&options, "localhost", vec![wt::ALPN.as_bytes().to_vec()]);
        let mut limits = admitted(admission);
        let seen = Arc::new(std::sync::Mutex::new(None));
        let s = seen.clone();
        limits.session_config = Some(zmux::SessionConfigFn::new(move |request| {
            let info = request.carrier.info.clone();
            *s.lock().unwrap() = Some((info.alpn, info.server_name));
            Ok(None)
        }));
        let listener = Listener::new(Config::default(), limits).unwrap();
        let serving = tokio::spawn(zmux_webtransport::serve(
            listener.clone(),
            wt.server.take().unwrap(),
            options.clone(),
        ));
        let port = wt.url.port().unwrap();
        let conn = wt
            .client_ep
            .connect_with(
                wt.client_config.clone(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                "localhost",
            )
            .unwrap()
            .await
            .unwrap();
        let url: Url = format!("https://localhost:{port}/zmux").parse().unwrap();
        let pipe = zmux_webtransport::dial_over(conn, url, &options)
            .await
            .unwrap();
        let session = Session::start(pipe, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        listener.accept().await.unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            Some((
                Some(Arc::from(wt::ALPN.as_bytes())),
                Some(Arc::from("localhost"))
            ))
        );
        let _ = session.close(zmux::VarInt::ZERO, b"").await;
        listener.close();
        serving.await.unwrap();
    }
}

/// Every connection of a client verifies the server for the URL's host, or
/// for the client's server name, which leaves the request's authority as
/// the URL has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_name_is_the_url_host_unless_set() {
    use zmux::{Admission, AdmissionVerdict, CarrierInfo};
    for (certificate, host, name) in [
        ("localhost", "localhost", None),
        ("inner.test", "localhost", Some("inner.test")),
        ("::1", "127.0.0.1", Some("::1")),
    ] {
        let options = common::adopted_options(Options::default());
        let mut wt = Wt::named(&options, certificate, vec![wt::ALPN.as_bytes().to_vec()]);
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        let admission = Admission::new(0, move |info: CarrierInfo, _: &[u8]| {
            let request = info.request.as_deref().unwrap();
            let request = request
                .downcast_ref::<zmux_webtransport::ConnectRequest>()
                .unwrap();
            let host = request.url.host_str().unwrap().to_owned();
            s.lock().unwrap().push((info.server_name.clone(), host));
            AdmissionVerdict::accept(0)
        });
        let listener = Listener::new(Config::default(), admitted(Some(admission))).unwrap();
        let serving = tokio::spawn(zmux_webtransport::serve(
            listener.clone(),
            wt.server.take().unwrap(),
            options.clone(),
        ));
        let url: Url = format!("https://{host}:{}/zmux", wt.url.port().unwrap())
            .parse()
            .unwrap();
        let mut client = wt.client.clone();
        if let Some(name) = name {
            // Without it, the certificate is not the host's.
            assert!(client.connect(url.clone()).await.is_err());
            client = client.with_server_name(name);
        }
        drop(client.connect(url.clone()).await.unwrap());
        let dialed = zmux_webtransport::dial(&client, url.clone(), &options)
            .await
            .unwrap();
        let opened = zmux_webtransport::candidate(client, url, &options)
            .opener()
            .unwrap()
            .open(zmux::OpenRequest::bootstrap(
                zmux::AttemptId(1),
                std::time::Instant::now() + zmux::DEFAULT_HANDSHAKE_TIMEOUT,
                None,
            ))
            .await
            .carriers
            .pop()
            .unwrap();
        for pipe in [dialed, opened] {
            let session = Session::start(pipe, zmux::Role::Client, Config::default())
                .await
                .unwrap();
            listener.accept().await.unwrap();
            let _ = session.close(zmux::VarInt::ZERO, b"").await;
        }
        // An IP address is verified but never sent as a server name.
        let sent = Some(certificate).filter(|c| *c != "::1").map(Arc::from);
        assert_eq!(*seen.lock().unwrap(), vec![(sent, host.to_owned()); 3]);
        listener.close();
        serving.await.unwrap();
    }
}

/// A session the listener has no memory for is refused at a limit, accepted
/// by [`zmux_webtransport::serve`] or by the host, with an admission or
/// without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_without_memory_is_refused() {
    for listener in memory::exhausted() {
        let options = common::adopted_options(Options::default());
        let mut wt = Wt::new(&options);
        let server = wt.server.take().unwrap();
        let (dialed, admitted) = tokio::join!(wt.client.connect(wt.url.clone()), async {
            let conn = server.accept().await.unwrap().await.unwrap();
            let entry = listener.adapter().enter(conn.remote_address(), None);
            let request = wt::Request::accept(conn).await.unwrap();
            wt::admit(request, entry.unwrap(), &listener, &options).await
        });
        assert!(dialed.is_err());
        drop(admitted);
        memory::refused(&listener, 1).await;

        let serving = tokio::spawn(wt::serve(listener.clone(), server, options));
        assert!(wt.client.connect(wt.url.clone()).await.is_err());
        memory::refused(&listener, 2).await;
        listener.close();
        serving.await.unwrap();
    }
}

#[path = "../../test-support/request_credential.rs"]
mod request_credential;

#[tokio::test]
async fn leased_request_credentials() {
    for configured in [false, true] {
        let mut opts = common::adopted_options(Options::default());
        let mut wt = Wt::new(&opts);
        let (cw, sw) = wt.pair().await;
        let server = Carrier::new(sw, &opts).unwrap();
        opts.credential = configured.then(request_credential::configured);
        let carrier = Carrier::new(cw, &opts).unwrap();
        let pipe = request_credential::exercise(configured, async |request| {
            carrier.open_pipe(&request).await
        })
        .await;
        let (client, peer) = tokio::join!(
            Session::start(pipe, zmux::Role::Client, Config::default()),
            async {
                Session::start(
                    server.accept_pipe().await.unwrap(),
                    zmux::Role::Server,
                    Config::default(),
                )
                .await
            }
        );
        let (client, peer) = (client.unwrap(), peer.unwrap());
        transfer(&client, &peer, 1, 1024).await;
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    }
}
