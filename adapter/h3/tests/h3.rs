//! HTTP/3 request carriers over loopback: one-step `connect` and `serve`
//! with streams both ways and a close the peer sees, client lanes on
//! further requests and a second pipe on another request of the same
//! connection (each pipe a request body paired with its response body),
//! and a lost connection that is a failure of its pipes, never their clean
//! end.

#![cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]

#[path = "../../test-support/memory.rs"]
mod memory;
#[path = "../../test-support/ticket.rs"]
mod ticket;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Buf;
use zmux::{
    Admission, AdmissionVerdict, Config, Listener, ListenerConfig, PipeAuth, PipeFailure,
    PipeOptions, PrefixAuth, Session, SessionError,
};
use zmux_h3::{Carrier, Fallback, Options};

use net::endpoints;

mod net {
    include!("common/net.rs");
}

/// A served HTTP/3 endpoint and a client endpoint for it over loopback.
struct H3 {
    client: quinn::Endpoint,
    addr: SocketAddr,
    uri: http::Uri,
    listener: Listener,
    serving: tokio::task::JoinHandle<()>,
}

fn adopted_options(options: Options) -> Options {
    let windows = options.windows;
    options.with_windows(windows.with_established_receive_window(windows.receive_window()))
}

impl H3 {
    fn new(config: Config, opts: &Options) -> Self {
        Self::with_listener(config, ListenerConfig::default(), opts)
    }

    fn admitted(config: Config, admission: Admission, opts: &Options) -> Self {
        let mut lc = ListenerConfig::default();
        lc.admission = Some(admission);
        Self::with_listener(config, lc, opts)
    }

    fn with_listener(config: Config, lc: ListenerConfig, opts: &Options) -> Self {
        let (server, client, addr) = endpoints(opts);
        let listener = Listener::new(config, lc).expect("valid listener configuration");
        let serving = tokio::spawn(zmux_h3::serve(listener.clone(), server, opts.clone()));
        Self {
            client,
            addr,
            uri: format!("https://127.0.0.1:{}/zmux", addr.port())
                .parse()
                .unwrap(),
            listener,
            serving,
        }
    }

    /// A client of a new connection.
    async fn h3_client(&self, opts: &Options) -> Carrier {
        let conn = self
            .client
            .connect(self.addr, "127.0.0.1")
            .unwrap()
            .await
            .unwrap();
        Carrier::new(conn, self.uri.clone(), &adopted_options(opts.clone()))
            .await
            .unwrap()
    }

    async fn stop(self) {
        self.listener.close();
        self.serving.await.unwrap();
    }
}

#[path = "../../test-support/transfer.rs"]
mod streams;
use streams::transfer;

/// One step from an endpoint to a session and from an endpoint to its
/// sessions: streams go both ways over the request body and the response
/// body of one request, and a close reaches the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_and_serve() {
    let opts = Options::default();
    let h3 = H3::new(Config::default(), &opts);
    let client = async {
        let addresses = [SocketAddr::from(([0; 8], 443)), h3.addr];
        let pipe = zmux_h3::dial(&h3.client, &addresses[..], h3.uri.clone(), &opts)
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        Session::start(pipe, zmux::Role::Client, Config::default()).await
    }
    .await
    .unwrap();
    let server = h3.listener.accept().await.unwrap();
    assert_kind([&client, &server], zmux::CarrierKind::Http3);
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
    h3.stop().await;
}

/// The client opens lanes as further requests of its connection, which
/// the listener routes to the pipe; the server, which cannot open
/// requests, keeps its direction on the pipe's own response body. A second
/// pipe on another request of the connection joins the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_lanes_and_a_second_pipe_on_further_requests() {
    let opts = Options::default();
    let config = Config::multipath(PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"zmux-h3-adapter-test-psk-0123456")),
        end_to_end: true,
        ..Default::default()
    });
    let h3 = H3::new(config.clone(), &opts);
    let client = h3.h3_client(&opts).await;
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        config,
    )
    .await
    .unwrap();
    let ss = h3.listener.accept().await.unwrap();
    assert_eq!(cs.info().multipath, zmux::Multipath::InUse);
    transfer(&cs, &ss, 8, 1 << 20).await;
    assert!(cs.pipes()[0].lanes().send.len() > 1, "no lane was opened");
    assert!(
        ss.pipes()[0].lanes().receive.len() > 1,
        "no lane was accepted"
    );
    assert_eq!(
        ss.pipes()[0].lanes().send.len(),
        1,
        "a server opens no lanes"
    );
    let pipe = cs
        .test_begin_join(
            client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
            &PipeOptions::new(),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), pipe.wait_joined())
        .await
        .expect("joined in time")
        .unwrap();
    transfer(&ss, &cs, 4, 256 << 10).await;
    let _ = cs.close(zmux::VarInt::ZERO, b"").await;
    h3.stop().await;
}

/// A Bound join over a further request of the connection: the carrier declares the Bound
/// contract and its Binding is the connection's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_join_on_a_further_request() {
    let opts = Options::default();
    let mut config = Config::multipath(PipeAuth {
        exporter: true,
        end_to_end: true,
        ..Default::default()
    });
    // Bound joins only when the carrier says it is secure.
    config.security.allow_record_mode = Some(zmux::AllowRecordMode::new(|c, mode, _| {
        mode != zmux::RecordMode::Bound || c.secure
    }));
    let h3 = H3::new(config.clone(), &opts);
    let client = h3.h3_client(&opts).await;
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        config,
    )
    .await
    .unwrap();
    let ss = h3.listener.accept().await.unwrap();
    let pipe = cs
        .test_begin_join(
            client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
            &PipeOptions::new().with_record_mode(zmux::RecordMode::Bound),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), pipe.wait_joined())
        .await
        .expect("joined in time")
        .unwrap();
    transfer(&ss, &cs, 4, 256 << 10).await;
    let _ = cs.close(zmux::VarInt::ZERO, b"").await;
    h3.stop().await;
}

#[path = "../../test-support/resources.rs"]
mod resource_wait;

async fn exporter_goes_away(session: &Session) {
    resource_wait::wait_for_resources(
        "the exporter kept the connection",
        || session.security().export_keying_material("app", b"", 16),
        |value| *value == Err(zmux::ExportError::Unavailable),
    )
    .await;
}

/// The exporter gives the connection's value while it lives, the same at
/// both ends, and does not keep it: a session handle outlives it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_exporter_does_not_keep_the_connection() {
    let opts = Options::default();
    let config = Config::multipath(PipeAuth {
        exporter: true,
        end_to_end: true,
        ..Default::default()
    });
    let h3 = H3::new(config.clone(), &opts);
    let client = h3.h3_client(&opts).await;
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        config,
    )
    .await
    .unwrap();
    let ss = h3.listener.accept().await.unwrap();
    assert_eq!(
        cs.security()
            .export_keying_material("app", b"", 16)
            .unwrap(),
        ss.security()
            .export_keying_material("app", b"", 16)
            .unwrap()
    );
    drop(client);
    let _ = cs.close(zmux::VarInt::ZERO, b"").await;
    exporter_goes_away(&cs).await;
    exporter_goes_away(&ss).await;
    h3.stop().await;
}

/// A connection lost under the session is a failure of its pipe at both
/// ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_connection_is_a_failure_not_a_clean_end() {
    let opts = Options::default();
    let h3 = H3::new(Config::default(), &opts);
    let client = h3.h3_client(&opts).await;
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        Config::default(),
    )
    .await
    .unwrap();
    let ss = h3.listener.accept().await.unwrap();
    transfer(&cs, &ss, 2, 64 << 10).await;
    client.connection().close(7u32.into(), b"gone");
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
    h3.stop().await;
}

fn auth() -> PrefixAuth {
    ticket::fixture(zmux::PrefixBinding::Bound).0
}

fn admission() -> Admission {
    Admission::prefix_auth(
        ticket::fixture(zmux::PrefixBinding::Bound).1,
        zmux::PrefixRejection::Fallback,
    )
    .with_peek_timeout(Duration::from_secs(5))
    .with_stall_interval(Duration::from_millis(300), Duration::from_millis(300))
}

/// A plain HTTP/3 request to the server with `body`, ended when `end`; the
/// response's status, or `None` when the request fails.
async fn raw_request(h3: &H3, body: &[u8], end: bool) -> Option<http::StatusCode> {
    raw_request_with(h3, &[], body, end).await
}

/// [`raw_request`] with request header fields.
async fn raw_request_with(
    h3: &H3,
    fields: &[(&str, &str)],
    body: &[u8],
    end: bool,
) -> Option<http::StatusCode> {
    let conn = h3
        .client
        .connect(h3.addr, "127.0.0.1")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    let drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut request = http::Request::post(h3.uri.clone());
    for (n, v) in fields {
        request = request.header(*n, *v);
    }
    let mut stream = send.send_request(request.body(()).unwrap()).await.unwrap();
    // The server may answer first and stop the body: the answer still reads.
    let _ = stream.send_data(bytes::Bytes::copy_from_slice(body)).await;
    if end {
        let _ = stream.finish().await;
    }
    let status = tokio::time::timeout(Duration::from_secs(60), stream.recv_response())
        .await
        .expect("answered or ended in time")
        .ok()
        .map(|r| r.status());
    drive.abort();
    conn.close(0u32.into(), b"");
    status
}

/// With an admission of bound prefix authentication tokens, a client with
/// the same `PrefixAuth` writes a token first on every request body, its
/// pipe's and its lanes', and both are accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_requests_with_tokens_on_pipes_and_lanes() {
    let config = Config::multipath(PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"zmux-h3-adapter-test-psk-0123456")),
        end_to_end: true,
        ..Default::default()
    });
    let h3 = H3::admitted(config.clone(), admission(), &Options::default());
    let client = h3
        .h3_client(&Options::default().with_credential(Arc::new(auth())))
        .await;
    let cs = Session::start(
        client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
        zmux::Role::Client,
        config,
    )
    .await
    .unwrap();
    let ss = tokio::time::timeout(Duration::from_secs(10), h3.listener.accept())
        .await
        .unwrap()
        .unwrap();
    transfer(&cs, &ss, 8, 1 << 20).await;
    assert!(
        ss.pipes()[0].lanes().receive.len() > 1,
        "no lane was accepted"
    );
    transfer(&ss, &cs, 2, 64 << 10).await;
    let _ = cs.close(zmux::VarInt::ZERO, b"").await;
    h3.stop().await;
}

/// The client's further header fields reach the server on a pipe's request;
/// one that frames the message is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_carry_the_clients_headers() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let fields = seen.clone();
    let admission = Admission::new(0, move |info, _| {
        info.for_each_header(|n, v| fields.lock().unwrap().push((n.to_owned(), v.to_vec())));
        AdmissionVerdict::accept(0)
    });
    let h3 = H3::admitted(Config::default(), admission, &Options::default());
    let headers = |name| {
        let value = http::HeaderValue::from_static("key");
        http::HeaderMap::from_iter([(http::HeaderName::from_static(name), value)])
    };
    let client = h3
        .h3_client(&Options::default().with_headers(headers("x-gateway")))
        .await;
    let pipe = client.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
    let (client, server) = tokio::join!(
        Session::start(pipe, zmux::Role::Client, Config::default()),
        h3.listener.accept()
    );
    let (client, _server) = (client.unwrap(), server.unwrap());
    let field = ("x-gateway".to_owned(), b"key".to_vec());
    assert!(seen.lock().unwrap().contains(&field));
    let _ = client.close(zmux::VarInt::ZERO, b"").await;

    let refused = h3
        .h3_client(&Options::default().with_headers(headers("content-length")))
        .await;
    let e = refused
        .open_pipe(&zmux::DialRequest::bidi())
        .await
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    h3.stop().await;
}

/// A request whose body does not start with a valid token goes to the
/// fallback handler with every body byte read, unanswered before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_without_a_token_goes_to_the_fallback_with_its_bytes() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let fallback = Fallback::new(move |mut req| {
        let tx = tx.clone();
        async move {
            let mut body = req.prefix.to_vec();
            while let Ok(Some(mut d)) = req.recv.recv_data().await {
                body.extend_from_slice(&d.copy_to_bytes(d.remaining()));
            }
            let _ = tx.send(body);
            let mut resp = http::Response::new(());
            *resp.status_mut() = http::StatusCode::IM_A_TEAPOT;
            req.send.send_response(resp).await.unwrap();
            req.send.finish().await.unwrap();
        }
    });
    let opts = Options::default().with_fallback(fallback);
    let h3 = H3::admitted(Config::default(), admission(), &opts);
    let body: Vec<u8> = (0..40u8).collect();
    let status = raw_request(&h3, &body, true).await;
    assert_eq!(status, Some(http::StatusCode::IM_A_TEAPOT));
    assert_eq!(rx.recv().await.unwrap(), body);
    h3.stop().await;
}

#[tokio::test]
async fn closing_listener_ends_only_the_fallback_request_body() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let ended = Arc::new(tokio::sync::Notify::new());
    let (start, done) = (entered.clone(), ended.clone());
    let opts = Options::default().with_fallback(Fallback::new(move |mut req| {
        let (start, done) = (start.clone(), done.clone());
        async move {
            let mut read = std::pin::pin!(req.recv.recv_data());
            let result = std::future::poll_fn(|cx| {
                let result = Future::poll(read.as_mut(), cx);
                if result.is_pending() {
                    start.notify_one();
                }
                result
            })
            .await;
            assert!(matches!(result, Ok(None)));
            done.notify_one();
            req.send
                .send_response(http::Response::new(()))
                .await
                .unwrap();
            req.send.finish().await.unwrap();
        }
    }));
    let mut limits = ListenerConfig::default();
    limits.limits.handshake_timeout = None;
    limits.admission = Some(Admission::new(0, |_, _| AdmissionVerdict::fallback()));
    let h3 = H3::with_listener(Config::default(), limits, &opts);
    tokio::time::timeout(Duration::from_secs(5), async {
        let conn = h3
            .client
            .connect(h3.addr, "127.0.0.1")
            .unwrap()
            .await
            .unwrap();
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let drive =
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        let mut request = send
            .send_request(http::Request::post(h3.uri.clone()).body(()).unwrap())
            .await
            .unwrap();
        entered.notified().await;
        h3.listener.close();
        ended.notified().await;
        assert!(request.recv_response().await.unwrap().status().is_success());
        assert!(conn.close_reason().is_none());
        drive.abort();
    })
    .await
    .unwrap();
    h3.stop().await;
}

async fn redirect(send: &mut zmux_h3::ServerSend) {
    let mut resp = http::Response::new(());
    *resp.status_mut() = http::StatusCode::TEMPORARY_REDIRECT;
    resp.headers_mut().insert(
        http::header::LOCATION,
        http::HeaderValue::from_static("https://other.example/x"),
    );
    send.send_response(resp).await.unwrap();
    let _ = send.finish().await;
}

/// The redirect among the sources of `e`.
fn redirected<'a>(
    e: &'a (dyn std::error::Error + 'static),
) -> &'a zmux::adapter::redirect::RedirectError {
    std::iter::successors(Some(e), |&e| e.source())
        .find_map(|e| e.downcast_ref())
        .unwrap_or_else(|| panic!("no redirect error: {e:?}"))
}

/// A session over a redirected request ends with the redirect as the cause,
/// whether or not the server also stops the request body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_keeps_the_redirect_that_ended_it() {
    for stop in [false, true] {
        let opts = Options::default().with_fallback(Fallback::new(move |mut req| async move {
            if stop {
                req.recv.stop_sending(h3::error::Code::H3_NO_ERROR);
            }
            redirect(&mut req.send).await;
            while let Ok(Some(_)) = req.recv.recv_data().await {}
        }));
        let refuse = Admission::new(0, |_, _| AdmissionVerdict::fallback());
        let h3 = H3::admitted(Config::default(), refuse, &opts);
        let pipe = zmux_h3::dial(&h3.client, h3.addr, h3.uri.clone(), &opts)
            .await
            .unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(10),
            Session::start(pipe, zmux::Role::Client, Config::default()),
        )
        .await
        .expect("failed in time")
        .unwrap_err();
        assert_eq!(redirected(&error).location, "https://other.example/x");
        h3.stop().await;
    }
}

/// A write that fails because the server stopped the request body waits for
/// the response, and fails with its refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_request_body_fails_with_the_redirect() {
    let release = Arc::new(tokio::sync::Notify::new());
    let released = release.clone();
    let opts = Options::default().with_fallback(Fallback::new(move |mut req| {
        let released = released.clone();
        async move {
            req.recv.stop_sending(h3::error::Code::H3_NO_ERROR);
            released.notified().await;
            redirect(&mut req.send).await;
        }
    }));
    let refuse = Admission::new(0, |_, _| AdmissionVerdict::fallback());
    let h3 = H3::admitted(Config::default(), refuse, &opts);
    let conn = h3
        .client
        .connect(h3.addr, &h3.addr.ip().to_string())
        .unwrap()
        .await
        .unwrap();
    let windows = zmux_h3::LaneWindows::default();
    let carrier = Carrier::new(
        conn.clone(),
        h3.uri.clone(),
        &Options::default()
            .with_windows(windows.with_established_receive_window(windows.receive_window())),
    )
    .await
    .unwrap();
    let mut pipe = carrier.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while conn.stats().frame_rx.stop_sending == 0 {
            tokio::task::yield_now().await;
        }
        let mut write = Box::pin(async {
            loop {
                if let Err(e) = pipe.write_handshake(b"late").await {
                    break e;
                }
            }
        });
        // Nothing decided yet: the write does not fail on its own.
        let polled =
            std::future::poll_fn(|cx| std::task::Poll::Ready(write.as_mut().poll(cx).is_ready()))
                .await;
        assert!(!polled);
        release.notify_one();
        let error = write.await;
        assert_eq!(redirected(&error).status, 307);
    })
    .await
    .expect("failed in time");
    drop(pipe);
    h3.stop().await;
}

/// A redirect of a carrier request is not followed: the carrier fails with
/// its status and location.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_is_reported_with_its_location() {
    let opts = Options::default().with_fallback(Fallback::new(|mut req| async move {
        redirect(&mut req.send).await;
        // The body is not stopped: the response is what ends the carrier.
        while let Ok(Some(_)) = req.recv.recv_data().await {}
    }));
    let refuse = Admission::new(0, |_, _| AdmissionVerdict::fallback());
    let h3 = H3::admitted(Config::default(), refuse, &opts);
    let mut pipe = zmux_h3::dial(&h3.client, h3.addr, h3.uri.clone(), &opts)
        .await
        .unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(10),
        pipe.read_handshake(&mut Vec::new()),
    )
    .await
    .expect("failed in time")
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    let redirect = redirected(&error);
    assert_eq!(redirect.status, 307);
    assert_eq!(redirect.location, "https://other.example/x");
    h3.stop().await;
}

/// A stalled request whose body stays open is not answered: it ends
/// without a response once the stall is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_request_ends_without_a_response() {
    let adm = Admission::new(4, |_, _| AdmissionVerdict::Stall)
        .with_peek_timeout(Duration::from_secs(5))
        .with_stall_interval(Duration::from_millis(300), Duration::from_millis(300));
    let h3 = H3::admitted(Config::default(), adm, &Options::default());
    let status = raw_request(&h3, b"abcd", false).await;
    assert_eq!(status, None);
    assert_eq!(h3.listener.stats().admission.stalled, 1);
    h3.stop().await;
}

/// Without an admission, a request the listener does not take, with
/// nothing written on it, is answered by the fallback: 404 without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_the_listener_does_not_take_is_answered_with_404() {
    let h3 = H3::new(Config::default(), &Options::default());
    let status = raw_request(&h3, b"GET / HTTP/1.1\r\n\r\n", true).await;
    assert_eq!(status, Some(http::StatusCode::NOT_FOUND));
    h3.stop().await;
}

/// A request stream whose HEADERS frame claims more than the field section
/// bound is stopped (`H3_EXCESSIVE_LOAD`) as soon as its frame header
/// arrives: the server does not buffer the frame while the peer keeps
/// sending it within the head timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_request_head_is_refused_before_it_is_buffered() {
    let h3 = H3::new(Config::default(), &Options::default());
    let conn = h3
        .client
        .connect(h3.addr, "127.0.0.1")
        .unwrap()
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    // HEADERS (0x01) claiming 1 MiB and none of its payload: the frame
    // header alone is refused (unbounded, the server would wait for the
    // payload until the head timeout).
    send.write_all(&[0x01, 0x80, 0x10, 0x00, 0x00])
        .await
        .unwrap();
    let stopped = tokio::time::timeout(Duration::from_secs(5), send.stopped())
        .await
        .expect("stopped in time");
    assert_eq!(stopped.unwrap(), Some(0x0107u32.into()));
    // The connection itself stays usable.
    let status = raw_request(&h3, b"x", true).await;
    assert_eq!(status, Some(http::StatusCode::NOT_FOUND));
    conn.close(0u32.into(), b"");
    h3.stop().await;
}

use zmux::{ClockDomain, MonotonicClock};

#[path = "../../../tests/common/clock.rs"]
mod test_clock;

/// A request whose head does not arrive within the listener's handshake
/// timeout is dropped, and a connection without a resolved request is
/// closed by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_head_and_the_first_request_are_bounded_in_time() {
    let mut lc = ListenerConfig::default();
    lc.limits.handshake_timeout = Some(Duration::from_millis(300));
    let (clock, domain) = test_clock::ManualClock::domain(Duration::ZERO);
    let mut timers = clock.registrations();
    let mut config = Config::default();
    config.runtime.clock_domain = domain.clone();
    let wait = lc.limits.handshake_timeout.unwrap();
    let options = adopted_options(Options::default());
    let (server, client, addr) = endpoints(&options);
    let listener = Listener::new(config, lc).unwrap();
    let (conn, peer) = tokio::join!(
        async { client.connect(addr, "127.0.0.1").unwrap().await.unwrap() },
        async { server.accept().await.unwrap().await.unwrap() },
    );
    let serving = {
        let listener = listener.clone();
        tokio::spawn(async move { zmux_h3::serve_connection(&listener, peer, &options).await })
    };
    assert_eq!(timers.recv().await.unwrap(), domain.now() + wait);
    clock.advance(wait / 2);
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    // The start of a HEADERS frame, never completed.
    send.write_all(&[0x01, 0x10]).await.unwrap();
    assert_eq!(timers.recv().await.unwrap(), domain.now() + wait);
    clock.advance(wait / 2);
    let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("closed in time");
    assert!(
        matches!(closed, quinn::ConnectionError::ApplicationClosed(ref c) if c.error_code == 0x0100u32.into()),
        "{closed:?}"
    );
    let _ = serving.await.unwrap();
    assert_eq!(listener.stats().timed_out, 1);
}

/// A request forwarded from TLS early data is answered 425 and counted as
/// a setup failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_data_is_too_early_and_a_setup_failure() {
    let h3 = H3::new(Config::default(), &Options::default());
    let status = raw_request_with(&h3, &[("early-data", "1")], b"", true).await;
    assert_eq!(status, Some(http::StatusCode::TOO_EARLY));
    assert_eq!(h3.listener.stats().setup_failures, 1);
    h3.stop().await;
}

#[tokio::test]
async fn host_connections_bind_request_identity_across_reuse_and_migration() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let options = adopted_options(Options::default());
        let (server, endpoint, addr) =
            net::endpoints_with_alpn(&options, vec![b"host-http3".to_vec()]);
        let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
        let connect = || async {
            tokio::join!(
                async { endpoint.connect(addr, "127.0.0.1").unwrap().await.unwrap() },
                async { server.accept().await.unwrap().await.unwrap() },
            )
        };
        let (host, peer) = connect().await;
        let (other_host, other_peer) = connect().await;
        assert_eq!(peer.remote_address(), other_peer.remote_address());
        assert_ne!(host.stable_id(), other_host.stable_id());
        let serve = |conn| {
            let (listener, options) = (listener.clone(), options.clone());
            tokio::spawn(async move { zmux_h3::serve_connection(&listener, conn, &options).await })
        };
        let first_serving = serve(peer.clone());
        let other_serving = serve(other_peer.clone());
        let origin = "https://LOCALHOST";
        let (one, two) = tokio::join!(
            Carrier::new(
                host.clone(),
                format!("{origin}/one").parse().unwrap(),
                &options
            ),
            Carrier::new(
                host.clone(),
                "https://localhost:443/two".parse().unwrap(),
                &options
            ),
        );
        let (one, two) = (one.unwrap(), two.unwrap());
        assert_eq!(one.connection().stable_id(), host.stable_id());
        let wrong_origin = Carrier::new(
            host.clone(),
            "https://localhost:444/wrong".parse().unwrap(),
            &options,
        )
        .await
        .unwrap_err();
        assert_eq!(wrong_origin.kind(), std::io::ErrorKind::InvalidInput);

        let other = Carrier::new(other_host.clone(), origin.parse().unwrap(), &options)
            .await
            .unwrap();
        let attach = |carrier: Carrier| {
            let listener = listener.clone();
            async move {
                let pipe = carrier.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
                let session = Session::start(pipe, zmux::Role::Client, Config::default())
                    .await
                    .unwrap();
                let accepted = listener.accept().await.unwrap();
                (session, accepted)
            }
        };
        let (first, first_remote) = attach(one.clone()).await;
        let (second, second_remote) = attach(two.clone()).await;
        let (third, third_remote) = attach(other.clone()).await;
        let first_sample = carrier_sample(&first).await;
        let second_sample = carrier_sample(&second).await;
        let remote_sample = carrier_sample(&first_remote).await;
        assert_eq!(first_sample.carrier_id, second_sample.carrier_id);
        assert_eq!(
            remote_sample.carrier_id,
            carrier_sample(&second_remote).await.carrier_id
        );
        assert_ne!(
            first_sample.carrier_id,
            carrier_sample(&third).await.carrier_id
        );
        assert_ne!(
            remote_sample.carrier_id,
            carrier_sample(&third_remote).await.carrier_id
        );

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let migrated = socket.local_addr().unwrap();
        endpoint.rebind(socket).unwrap();
        transfer(&first, &first_remote, 1, 128).await;
        assert_eq!(peer.remote_address(), migrated);
        // Another port of the same host is no other network.
        assert_eq!(generations(&[&first, &first_remote]), [0, 0]);
        assert_eq!(one.connection().stable_id(), host.stable_id());
        assert_eq!(
            carrier_sample(&first).await.carrier_id,
            first_sample.carrier_id
        );
        assert_eq!(
            carrier_sample(&first_remote).await.carrier_id,
            remote_sample.carrier_id
        );

        // The whole of 127/8 is local on Linux only.
        #[cfg(target_os = "linux")]
        {
            let socket = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
            let migrated = socket.local_addr().unwrap();
            endpoint.rebind(socket).unwrap();
            let moved = [&first_remote, &second_remote, &third_remote];
            while generations(&moved) != [1, 1, 1] {
                transfer(&first, &first_remote, 1, 128).await;
                transfer(&second, &second_remote, 1, 128).await;
                transfer(&third, &third_remote, 1, 128).await;
            }
            assert_eq!(peer.remote_address(), migrated);
            transfer(&first, &first_remote, 1, 128).await;
            assert_eq!(generations(&moved), [1, 1, 1]);
            // Quinn does not show a client that its own address changed.
            assert_eq!(generations(&[&first]), [0]);
            first.network_changed();
            assert_eq!(generations(&[&first, &second]), [1, 0]);
            transfer(&first, &first_remote, 1, 128).await;
        }

        let _ = first.close(zmux::VarInt::ZERO, b"").await;
        let _ = first.closed().await;
        drop(one);
        assert!(host.close_reason().is_none());
        transfer(&second, &second_remote, 1, 128).await;
        let _ = second.close(zmux::VarInt::ZERO, b"").await;
        let _ = third.close(zmux::VarInt::ZERO, b"").await;
        let _ = tokio::join!(second.closed(), third.closed());
        drop((two, other));
        assert!(host.close_reason().is_none());

        host.close(0x100u32.into(), b"owner");
        other_host.close(0x100u32.into(), b"owner");
        let _ = tokio::join!(first_serving, other_serving);
    })
    .await
    .unwrap();
}

/// The path generation of each session's pipe.
fn generations(sessions: &[&Session]) -> Vec<u64> {
    let of = |session: &&Session| session.snapshot().pipes[0].generation;
    sessions.iter().map(of).collect()
}

async fn carrier_sample(session: &Session) -> zmux::CarrierSample {
    loop {
        let snapshot = session.snapshot();
        let send = snapshot.pipes[0].send.as_ref().unwrap();
        if let Some(sample) = snapshot
            .carriers
            .iter()
            .find(|sample| Some(&sample.carrier_id) == send.carrier_id.as_ref())
            .cloned()
            && let Some(counters) = sample.counters.get()
            && counters.sent > 0
        {
            assert_eq!(counters.unit, zmux::LossUnit::QuicPackets);
            assert_eq!(sample.source, zmux::CarrierSource::Quinn);
            return sample;
        }
        tokio::task::yield_now().await;
    }
}

/// A session with datagrams enabled sends them in records on its request
/// and response bodies, both ways, even though both ends enabled HTTP
/// Datagrams in their SETTINGS: a POST request has no datagram channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagrams_ride_records_of_the_request_despite_http_datagram_settings() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut config = Config::default();
        config.enable_datagrams = true;
        let opts = Options::default();
        let h3 = H3::new(config.clone(), &opts);
        let carrier = h3.h3_client(&opts).await;
        let client = Session::start(
            carrier.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
            zmux::Role::Client,
            config,
        )
        .await
        .unwrap();
        let server = h3.listener.accept().await.unwrap();
        while !carrier.http_datagrams() {
            tokio::task::yield_now().await;
        }
        let (before_client, before_server) = (client.stats(), server.stats());
        let before_native = carrier.connection().stats();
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
        let (c, s) = (client.stats(), server.stats());
        let native = carrier.connection().stats();
        for session in [&client, &server] {
            let details = session.diagnostics().datagrams;
            assert_eq!((details.sent_natively, details.received_natively), (0, 0));
        }
        for (after, before) in [(&c, &before_client), (&s, &before_server)] {
            assert_eq!(after.datagrams.sent - before.datagrams.sent, 20);
            assert_eq!(after.datagrams.received - before.datagrams.received, 20);
        }
        assert_eq!(
            native.frame_tx.datagram - before_native.frame_tx.datagram,
            0
        );
        assert_eq!(
            native.frame_rx.datagram - before_native.frame_rx.datagram,
            0
        );
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        let _ = server.closing().await;
        h3.stop().await;
    })
    .await
    .expect("deadline");
}

/// Behind a trusted proxy, the source of a request is the client its
/// forwarding header field reports: the admission sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_source_behind_a_trusted_proxy_is_the_forwarded_client() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let admission = Admission::new(0, move |info, _| {
        let _ = tx.send(info.source);
        AdmissionVerdict::Close
    });
    let mut lc = ListenerConfig::default();
    lc.trusted_proxies = zmux::TrustedProxies::new()
        .with_net(zmux::IpNet::new("127.0.0.1".parse().unwrap(), 32).unwrap())
        .with_forwarded_header("x-forwarded-for");
    lc.admission = Some(admission);
    let h3 = H3::with_listener(Config::default(), lc, &Options::default());
    // A closed carrier may end a request before its decision: repeated.
    let source = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let _ = raw_request_with(&h3, &[("x-forwarded-for", "192.0.2.7")], b"x", true).await;
            if let Ok(s) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
                return s.unwrap();
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(source, Some("192.0.2.7:0".parse().unwrap()));
    // Without the field: the connection's peer.
    while rx.try_recv().is_ok() {}
    let source = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let _ = raw_request(&h3, b"x", true).await;
            if let Ok(s) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
                return s.unwrap();
            }
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        source.ip(),
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    h3.stop().await;
}

/// Pipe 0 of each session is of carrier kind `kind`.
fn assert_kind(sessions: [&Session; 2], kind: zmux::CarrierKind) {
    for s in sessions {
        let p = s.pipe(zmux::PipeId::new(0)).unwrap();
        assert_eq!(p.stats().carrier, Some(kind));
    }
}

/// `serve_connection` reports only the end of the HTTP/3 connection: a close
/// with `H3_NO_ERROR` is success, any other code the connection's error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_connection_reports_only_the_connection_end() {
    for (code, ok) in [(0x100u32, true), (7, false)] {
        let opts = adopted_options(Options::default());
        let (server, client, addr) = endpoints(&opts);
        let listener = Listener::new(Config::default(), ListenerConfig::default()).unwrap();
        let l = listener.clone();
        let o = opts.clone();
        let serving = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            zmux_h3::serve_connection(&l, conn, &o).await
        });
        let uri: http::Uri = format!("https://127.0.0.1:{}/zmux", addr.port())
            .parse()
            .unwrap();
        let conn = client.connect(addr, "127.0.0.1").unwrap().await.unwrap();
        let carrier = Carrier::new(conn, uri, &opts).await.unwrap();
        // A request the listener answers by itself while it is closed does
        // not end the call.
        listener.close();
        let pipe = carrier.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
        let _ = Session::start(pipe, zmux::Role::Client, Config::default()).await;
        assert!(!serving.is_finished(), "a closed listener ends no call");
        carrier.connection().close(code.into(), b"done");
        let r = tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("ended")
            .unwrap();
        assert_eq!(r.is_ok(), ok, "{r:?}");
    }
}

/// A request carrier decided on its body with a fallback verdict, given
/// to the listener's fallback: answered 200, `detach` the host's or not.
/// Returns what the host read after the replay and how the client's
/// response body ended (its data, and whether it failed), and whether the
/// client's request body was stopped.
async fn request_takeover(detach: bool) -> (Vec<u8>, Vec<u8>, bool, bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    // The client read the head and "pong": the future may return (a reset
    // before would discard them).
    let (go_tx, go) = tokio::sync::oneshot::channel::<()>();
    let go = std::sync::Mutex::new(Some(go));
    let fallback = zmux::Fallback::new(move |t: zmux::Takeover| {
        let tx = tx.clone();
        let go = go.lock().unwrap().take().unwrap();
        async move {
            assert_eq!(t.info().stage, zmux::AdmissionStage::Carrier);
            if detach {
                t.detach().unwrap();
            }
            let mut s = t.into_pipe().into_stream();
            let mut head = [0; 8];
            s.read_exact(&mut head).await.unwrap();
            s.write_all(b"pong").await.unwrap();
            s.flush().await.unwrap();
            if detach {
                // Served on after the future; ended by the host.
                tokio::spawn(async move {
                    go.await.unwrap();
                    let mut probe = [0];
                    s.read_exact(&mut probe).await.unwrap();
                    assert_eq!(&probe, b"x");
                    s.write_all(b"!").await.unwrap();
                    s.shutdown().await.unwrap();
                    let _ = tx.send((head.to_vec(), Some(s)));
                });
            } else {
                // Kept past the future, never ended.
                let _ = tx.send((head.to_vec(), Some(s)));
                let _ = go.await;
            }
        }
    });
    let mut go_tx = Some(go_tx);
    let admission = Admission::new(4, |_, p: &[u8]| {
        if p == b"HELO" {
            AdmissionVerdict::takeover()
        } else {
            AdmissionVerdict::Close
        }
    });
    let mut lc = ListenerConfig::default();
    lc.admission = Some(admission);
    lc.fallback = Some(fallback);
    let h3 = H3::with_listener(Config::default(), lc, &Options::default());
    let conn = h3
        .client
        .connect(h3.addr, "127.0.0.1")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    let drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = http::Request::post(h3.uri.clone()).body(()).unwrap();
    let stream = send.send_request(request).await.unwrap();
    let (mut req, mut resp) = stream.split();
    req.send_data(bytes::Bytes::from_static(b"HELOping"))
        .await
        .unwrap();
    let r = tokio::time::timeout(Duration::from_secs(60), resp.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.status(), http::StatusCode::OK);
    let mut got = Vec::new();
    let failed = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match resp.recv_data().await {
                Ok(Some(mut b)) => {
                    while b.has_remaining() {
                        let c = b.chunk();
                        got.extend_from_slice(c);
                        let n = c.len();
                        b.advance(n);
                    }
                    if got.len() >= 4
                        && let Some(go) = go_tx.take()
                    {
                        if detach {
                            req.send_data(bytes::Bytes::from_static(b"x"))
                                .await
                                .unwrap();
                        }
                        go.send(()).unwrap();
                    }
                }
                Ok(None) => return false,
                Err(_) => return true,
            }
        }
    })
    .await
    .expect("the response ended or failed");
    let (head, kept) = tokio::time::timeout(Duration::from_secs(60), rx.recv())
        .await
        .unwrap()
        .unwrap();
    // For a detached request the host already read the probe. Otherwise wait
    // for the peer to process STOP_SENDING, which can follow the response reset.
    let stopped = if detach {
        false
    } else {
        tokio::time::timeout(Duration::from_secs(60), async {
            while req.send_data(bytes::Bytes::from_static(b"x")).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the request was not stopped");
        true
    };
    drop(kept);
    drive.abort();
    conn.close(0u32.into(), b"");
    h3.stop().await;
    (head, got, failed, stopped)
}

/// A detached request carrier is the host's after the fallback's future:
/// it reads the replayed body bytes first, answers, and ends the response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_request_carrier_is_served_after_the_fallback() {
    let (head, got, failed, stopped) = request_takeover(true).await;
    assert_eq!(head, b"HELOping");
    assert_eq!(got, b"pong!");
    assert!(!failed, "the response ended gracefully");
    assert!(!stopped, "the request body is the host's");
}

/// A request carrier not detached is cut when the fallback's future
/// returns, though the host keeps its pipe: the response not ended is
/// reset and the request body stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undetached_request_carrier_is_reset_when_the_fallback_returns() {
    let (head, got, failed, stopped) = request_takeover(false).await;
    assert_eq!(head, b"HELOping");
    assert!(b"pong".starts_with(&got), "{got:?}");
    assert!(failed, "the response is reset, not ended");
    assert!(stopped, "the request body is stopped");
}

#[tokio::test]
async fn request_cancellation_releases_an_admitted_setup() {
    for stop_response in [true, false] {
        for admission in [false, true] {
            cancelled_setup(stop_response, admission).await;
        }
    }
}

async fn cancelled_setup(stop_response: bool, admission: bool) {
    let mut limits = ListenerConfig::default();
    limits.admission = Some(Admission::new(0, |_, _| AdmissionVerdict::accept(0)));
    limits.limits.max_pending = Some(1);
    limits.limits.handshake_timeout = Some(Duration::from_secs(60));
    let entered = Arc::new(tokio::sync::Notify::new());
    let started = entered.clone();
    let (held, dropped) = tokio::sync::oneshot::channel::<()>();
    let lifetime = std::sync::Mutex::new(Some(held));
    if admission {
        struct Pending(
            Arc<tokio::sync::Notify>,
            std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        );
        impl zmux::Decide for Pending {
            fn decide(
                &self,
                _: zmux::CarrierInfo,
                _: &[u8],
            ) -> zmux::Decision<zmux::AdmissionDecision> {
                let guard = self.1.lock().unwrap().take();
                self.0.notify_one();
                zmux::Decision::later(async move {
                    std::future::pending::<()>().await;
                    drop(guard);
                    AdmissionVerdict::Close.into()
                })
            }
        }
        limits.admission = Some(Admission::with_decider(0, Pending(started, lifetime)));
    } else {
        limits.inbound_transform = Some(zmux::InboundTransform::new(
            move |io, _: &zmux::PipeHint| {
                let guard = lifetime.lock().unwrap().take();
                let started = started.clone();
                async move {
                    started.notify_one();
                    std::future::pending::<()>().await;
                    drop(guard);
                    Ok(io)
                }
            },
        ));
    }
    let h3 = H3::with_listener(Config::default(), limits, &Options::default());
    let conn = h3
        .client
        .connect(h3.addr, &h3.addr.ip().to_string())
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut requests) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let request = http::Request::post(h3.uri.clone()).body(()).unwrap();
    let mut stream = requests.send_request(request).await.unwrap();
    if !admission {
        assert!(stream.recv_response().await.unwrap().status().is_success());
    }
    entered.notified().await;
    assert!(h3.listener.adapter().enter(h3.addr, None).is_none());
    if stop_response {
        stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    } else {
        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    }
    tokio::time::timeout(Duration::from_secs(2), dropped)
        .await
        .unwrap()
        .unwrap_err();
    assert!(h3.listener.adapter().enter(h3.addr, None).is_some());
    drive.abort();
    conn.close(0u32.into(), b"");
    h3.stop().await;
}

/// Read only one byte of the response HEADERS frame, then withhold the
/// remaining stream credit. The accepted head still belongs to setup.
#[tokio::test]
async fn a_flow_controlled_response_head_ends_with_setup() {
    for takeover in [false, true] {
        for stop in [false, true] {
            tokio::time::timeout(Duration::from_secs(8), async {
                let opts = Options::default()
                    .with_windows(zmux_h3::LaneWindows::new().with_stream_window(1));
                let (clock, domain) = test_clock::ManualClock::domain(Duration::ZERO);
                let mut session = Config::default();
                session.runtime.clock_domain = domain;
                let handshake = Duration::from_secs(3);
                let peek = Duration::from_secs(2);
                let mut config = ListenerConfig::default();
                config.limits.handshake_timeout = Some(handshake);
                config.limits.max_pending = Some(1);
                config.admission = Some(
                    Admission::new(0, move |_, _| {
                        if takeover {
                            AdmissionVerdict::takeover()
                        } else {
                            AdmissionVerdict::accept(0)
                        }
                    })
                    .with_peek_timeout(peek),
                );
                let handed = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let observed = handed.clone();
                config.fallback = Some(zmux::Fallback::new(move |_| {
                    observed.store(true, std::sync::atomic::Ordering::Release);
                    std::future::ready(())
                }));
                let h3 = H3::with_listener(session, config, &opts);
                let conn = h3
                    .client
                    .connect(h3.addr, &h3.addr.ip().to_string())
                    .unwrap()
                    .await
                    .unwrap();
                // The peer consumes control streams normally, but never gives the
                // response enough credit to finish its head.
                let control = conn.clone();
                let draining = tokio::spawn(async move {
                    while let Ok(mut stream) = control.accept_uni().await {
                        tokio::spawn(async move {
                            let _ = stream.read_to_end(4096).await;
                        });
                    }
                });
                let (mut request, mut response) = conn.open_bi().await.unwrap();
                request
                    .write_all(&[
                        1, 16, 0, 0, 0xd4, 0xd7, 0xc1, 0x50, 9, b'l', b'o', b'c', b'a', b'l', b'h',
                        b'o', b's', b't',
                    ])
                    .await
                    .unwrap();
                let mut first = [0];
                response.read_exact(&mut first).await.unwrap();
                assert_eq!(first, [1]);
                assert!(h3.listener.adapter().enter(h3.addr, None).is_none());
                if stop {
                    h3.listener.close();
                } else {
                    // Takeover stays in admission until its response head is written.
                    clock.advance(if takeover { peek } else { handshake });
                }
                // The dropped request reader sends STOP without reading more
                // response bytes or closing the shared QUIC connection.
                request.stopped().await.unwrap();
                assert!(conn.close_reason().is_none());
                assert!(!handed.load(std::sync::atomic::Ordering::Acquire));
                if takeover {
                    let stats = h3.listener.stats().admission;
                    assert_eq!(
                        (stats.closed, stats.peek_timed_out, stats.handshake_failed),
                        (u64::from(stop), u64::from(!stop), 0)
                    );
                }
                if !stop {
                    assert!(h3.listener.adapter().enter(h3.addr, None).is_some());
                }
                conn.close(0u32.into(), b"");
                draining.await.unwrap();
                h3.stop().await;
            })
            .await
            .unwrap();
        }
    }
}

/// The server name of the connection's handshake is what the admission and
/// the selection of a session see.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_and_selection_see_the_server_name() {
    for admit in [false, true] {
        let options = adopted_options(Options::default());
        let (server, client, addr) = net::endpoints_for(&options, "localhost", Vec::new());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut limits = ListenerConfig::default();
        if admit {
            let s = seen.clone();
            limits.admission = Some(Admission::new(
                0,
                move |info: zmux::CarrierInfo, _: &[u8]| {
                    s.lock().unwrap().push((info.alpn, info.server_name));
                    AdmissionVerdict::accept(0)
                },
            ));
        }
        let s = seen.clone();
        limits.session_config = Some(zmux::SessionConfigFn::new(move |request| {
            let info = request.carrier.info.clone();
            s.lock().unwrap().push((info.alpn, info.server_name));
            Ok(None)
        }));
        let listener = Listener::new(Config::default(), limits).unwrap();
        let serving = tokio::spawn(zmux_h3::serve(listener.clone(), server, options.clone()));
        let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        let uri = format!("https://localhost:{}/zmux", addr.port())
            .parse()
            .unwrap();
        let carrier = Carrier::new(conn, uri, &options).await.unwrap();
        let session = Session::start(
            carrier.open_pipe(&zmux::DialRequest::bidi()).await.unwrap(),
            zmux::Role::Client,
            Config::default(),
        )
        .await
        .unwrap();
        listener.accept().await.unwrap();
        let expected = (Some(Arc::from(&b"h3"[..])), Some(Arc::from("localhost")));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![expected; 1 + usize::from(admit)]
        );
        let _ = session.close(zmux::VarInt::ZERO, b"").await;
        listener.close();
        serving.await.unwrap();
    }
}

/// `dial` and `candidate` verify the server for the URI's host, an IPv6
/// address among them, or for the server name of the options, which leaves
/// the request's authority as the URI has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_name_is_the_uri_host_unless_set() {
    for (certificate, host, name) in [
        ("localhost", "localhost", None),
        ("::1", "[::1]", None),
        ("inner.test", "front.example", Some("inner.test")),
        ("::1", "front.example", Some("::1")),
    ] {
        let options = Options::default();
        let (server, client, addr) = net::endpoints_for(&options, certificate, Vec::new());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut limits = ListenerConfig::default();
        let s = seen.clone();
        limits.admission = Some(Admission::new(
            0,
            move |info: zmux::CarrierInfo, _: &[u8]| {
                let request = info.request.as_deref().unwrap();
                let head = request.downcast_ref::<http::request::Parts>().unwrap();
                let host = head.uri.host().unwrap().to_owned();
                s.lock().unwrap().push((info.server_name.clone(), host));
                AdmissionVerdict::accept(0)
            },
        ));
        let listener = Listener::new(Config::default(), limits).unwrap();
        let serving = tokio::spawn(zmux_h3::serve(listener.clone(), server, options.clone()));
        let uri: http::Uri = format!("https://{host}:{}/zmux", addr.port())
            .parse()
            .unwrap();
        let mut dialing = options.clone();
        if let Some(name) = name {
            // Without it, the certificate is not the host's.
            assert!(
                zmux_h3::dial(&client, addr, uri.clone(), &options)
                    .await
                    .is_err()
            );
            dialing = dialing.with_server_name(name);
        }
        let dialed = zmux_h3::dial(&client, addr, uri.clone(), &dialing)
            .await
            .unwrap();
        let opened = zmux_h3::candidate(client, addr, uri, &dialing)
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
        assert_eq!(*seen.lock().unwrap(), vec![(sent, host.to_owned()); 2]);
        listener.close();
        serving.await.unwrap();
    }
}

/// A connection its client closes before the first request counts once; one
/// that carried a request is its requests'.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_without_a_request_counts_once() {
    for admit in [false, true] {
        let options = adopted_options(Options::default());
        let mut limits = ListenerConfig::default();
        if admit {
            limits.admission = Some(Admission::new(0, |_, _| AdmissionVerdict::accept(0)));
        }
        let (server, client, addr) = endpoints(&options);
        let listener = Listener::new(Config::default(), limits).unwrap();
        let counted = || {
            let s = listener.stats();
            (s.setup_failures, s.admission.handshake_failed)
        };
        let uri: http::Uri = format!("https://127.0.0.1:{}/zmux", addr.port())
            .parse()
            .unwrap();
        for used in [true, false] {
            let (conn, peer) = tokio::join!(
                async { client.connect(addr, "127.0.0.1").unwrap().await.unwrap() },
                async { server.accept().await.unwrap().await.unwrap() },
            );
            let serving = {
                let (listener, options) = (listener.clone(), options.clone());
                tokio::spawn(
                    async move { zmux_h3::serve_connection(&listener, peer, &options).await },
                )
            };
            let carrier = if used {
                let carrier = Carrier::new(conn.clone(), uri.clone(), &options)
                    .await
                    .unwrap();
                let pipe = carrier.open_pipe(&zmux::DialRequest::bidi()).await.unwrap();
                let session = Session::start(pipe, zmux::Role::Client, Config::default())
                    .await
                    .unwrap();
                listener.accept().await.unwrap();
                Some((carrier, session))
            } else {
                None
            };
            conn.close(0x0100u32.into(), b"");
            let _ = serving.await.unwrap();
            drop(carrier);
            if used {
                assert_eq!(counted(), (0, 0));
            }
        }
        let expected = if admit { (0, 1) } else { (1, 0) };
        tokio::time::timeout(Duration::from_secs(10), async {
            while counted() != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("counted");
        listener.close();
    }
}

/// A connection the listener has no memory for is refused at a limit,
/// accepted by [`zmux_h3::serve`] or by the host, with an admission or
/// without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_without_memory_is_refused() {
    for listener in memory::exhausted() {
        let options = adopted_options(Options::default());
        let (server, client, addr) = endpoints(&options);
        let (conn, peer) = tokio::join!(
            async { client.connect(addr, "127.0.0.1").unwrap().await.unwrap() },
            async { server.accept().await.unwrap().await.unwrap() },
        );
        let refused = zmux_h3::serve_connection(&listener, peer, &options).await;
        assert!(refused.is_err());
        conn.closed().await;
        memory::refused(&listener, 1).await;

        let serving = tokio::spawn(zmux_h3::serve(listener.clone(), server, options));
        let connecting = client.connect(addr, "127.0.0.1").unwrap();
        assert!(connecting.await.is_err());
        memory::refused(&listener, 2).await;
        listener.close();
        serving.await.unwrap();
    }
}

#[path = "../../test-support/request_credential.rs"]
mod request_credential;

#[tokio::test]
async fn leased_request_credentials() {
    let h3 = H3::new(Config::default(), &Options::default());
    for configured in [false, true] {
        let mut opts = Options::default();
        opts.credential = configured.then(request_credential::configured);
        let carrier = h3.h3_client(&opts).await;
        let pipe = request_credential::exercise(configured, async |request| {
            carrier.open_pipe(&request).await
        })
        .await;
        let client = Session::start(pipe, zmux::Role::Client, Config::default())
            .await
            .unwrap();
        let server = h3.listener.accept().await.unwrap();
        transfer(&client, &server, 1, 1024).await;
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    }
    h3.stop().await;
}
