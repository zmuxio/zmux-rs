use super::*;
use crate::tests::common::adopted_options;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::oneshot;
use zmux::{Admission, AdmissionVerdict, Config, Fallback, Listener, ListenerConfig};

async fn exchange_settings(
    client: &Connection,
    server: &Connection,
) -> [(SendStream, RecvStream); 2] {
    let client_control = h3::send_settings(client, false).await.unwrap();
    let server_control = h3::send_settings(server, true).await.unwrap();
    let mut from_client = server.accept_uni().await.unwrap();
    let mut from_server = client.accept_uni().await.unwrap();
    assert_eq!(h3::read(&mut from_client).await.unwrap(), Some(h3::CONTROL));
    assert_eq!(h3::read(&mut from_server).await.unwrap(), Some(h3::CONTROL));
    assert!(h3::receive_settings(&mut from_client, false).await.unwrap());
    assert!(h3::receive_settings(&mut from_server, true).await.unwrap());
    [(client_control, from_server), (server_control, from_client)]
}

struct Routes {
    bi: mpsc::Sender<Bidi>,
    uni: mpsc::Sender<RecvStream>,
    datagrams: mpsc::Sender<Bytes>,
}

struct HeldCommit {
    partial: bool,
    flushed: oneshot::Receiver<io::Result<()>>,
}

impl ResponseCommit for HeldCommit {
    fn commit<'a>(
        &'a mut self,
        send: &'a mut SendStream,
        status: StatusCode,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            assert_eq!(status, StatusCode::OK);
            if self.partial {
                send.write_all(&[1, 3]).await.map_err(io::Error::other)?;
            } else {
                h3::write_response(send, status).await?;
            }
            (&mut self.flushed).await.unwrap()
        })
    }
}

async fn dispatch_connect(
    client: &Connection,
    server: &Connection,
    url: &Url,
    commit: HeldCommit,
) -> (Bidi, Request, Routes) {
    let mut peer = client.open_bi().await.unwrap();
    h3::write_request(&mut peer.0, url, &HeaderMap::new())
        .await
        .unwrap();
    let mut stream = server.accept_bi().await.unwrap();
    let ty = h3::read(&mut stream.1).await.unwrap().unwrap();
    let (url, headers, _) = h3::read_request(&mut stream.1, ty).await.unwrap();
    let (bi, incoming_bi) = mpsc::channel(1);
    let (uni, incoming_uni) = mpsc::channel(1);
    let (datagrams, incoming_datagrams) = mpsc::channel(1);
    let incoming = SessionIncoming {
        bi: incoming_bi,
        uni: incoming_uni,
        datagrams: incoming_datagrams,
    };
    let request = Request::from_host(
        server,
        stream,
        ConnectRequest { url, headers },
        incoming,
        commit,
    )
    .unwrap();
    (peer, request, Routes { bi, uni, datagrams })
}

async fn ordinary_get(
    client: &Connection,
    server: &Connection,
    before_reply: impl Future<Output = ()>,
) {
    use qpack::HeaderField;
    let mut fields = Vec::new();
    qpack::encode_stateless(
        &mut fields,
        [
            HeaderField::new(&b":method"[..], &b"GET"[..]),
            HeaderField::new(&b":scheme"[..], &b"https"[..]),
            HeaderField::new(&b":authority"[..], &b"localhost"[..]),
            HeaderField::new(&b":path"[..], &b"/health"[..]),
        ],
    )
    .unwrap();
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    h3::write_frame(&mut send, h3::HEADERS, &fields)
        .await
        .unwrap();
    send.finish().unwrap();
    let (mut reply, mut request) = server.accept_bi().await.unwrap();
    assert_eq!(
        h3::frame(&mut request).await.unwrap(),
        Some((h3::HEADERS, fields.len() as u64))
    );
    let mut got = vec![0; fields.len()];
    request.read_exact(&mut got).await.unwrap();
    assert_eq!(got, fields);
    assert_eq!(h3::frame(&mut request).await.unwrap(), None);
    before_reply.await;
    h3::write_response(&mut reply, StatusCode::OK)
        .await
        .unwrap();
    h3::write_frame(&mut reply, h3::DATA, b"ok").await.unwrap();
    reply.finish().unwrap();
    assert_eq!(h3::read_response(&mut recv).await.unwrap(), StatusCode::OK);
    assert_eq!(h3::frame(&mut recv).await.unwrap(), Some((h3::DATA, 2)));
    assert_eq!(recv.read_to_end(2).await.unwrap(), b"ok");
}

async fn route_bidi(client: &Connection, server: &Connection, id: u64, routes: &Routes) {
    let (mut stream, _reply) = client.open_bi().await.unwrap();
    stream
        .write_all(&h3::prefix(h3::WT_BIDI, id))
        .await
        .unwrap();
    stream.write_all(b"bi").await.unwrap();
    stream.finish().unwrap();
    let mut incoming = server.accept_bi().await.unwrap();
    assert_eq!(
        prefix(server, &mut incoming.1, h3::WT_BIDI).await.unwrap(),
        Some((h3::WT_BIDI, Some(id)))
    );
    routes.bi.send(incoming).await.unwrap();
}

struct PendingDecision(
    mpsc::UnboundedSender<(
        zmux::AdmissionStage,
        oneshot::Sender<zmux::AdmissionDecision>,
    )>,
);

impl zmux::Decide for PendingDecision {
    fn decide(&self, info: zmux::CarrierInfo, _: &[u8]) -> zmux::Decision<zmux::AdmissionDecision> {
        let (answer, decision) = oneshot::channel();
        self.0.send((info.stage, answer)).unwrap();
        zmux::Decision::later(async move { decision.await.unwrap() })
    }
}

fn limited_listener(admission: Admission, options: &Options) -> Listener {
    let mut config = ListenerConfig::default();
    config.limits.max_pending = Some(1);
    config.memory_budget = Some(zmux::MemoryBudget::new(Some(
        options.windows.receive_window(),
    )));
    config.limits.handshake_timeout = Some(Duration::from_secs(60));
    config.admission = Some(admission.with_peek_timeout(Duration::from_secs(60)));
    Listener::new(Config::default(), config).unwrap()
}

fn assert_setup_released(listener: &Listener, peer: SocketAddr, options: &Options) {
    listener
        .adapter()
        .enter(peer, None)
        .expect("setup slot")
        .release();
    let _window = listener
        .adapter()
        .reserve_memory(options.windows.receive_window())
        .expect("receive window");
    let stats = listener.stats();
    assert_eq!((stats.sessions, stats.admission.peek_timed_out), (0, 0));
}

fn serve_request(
    request: Request,
    listener: &Listener,
    options: &Options,
) -> tokio::task::JoinHandle<io::Result<()>> {
    let entry = listener
        .adapter()
        .enter(request.conn().remote_address(), None)
        .unwrap();
    let listener = listener.clone();
    let options = options.clone();
    tokio::spawn(async move { Box::pin(crate::admit(request, entry, &listener, &options)).await })
}

#[tokio::test]
async fn cancelling_dedicated_dial_before_response_headers_drops_head_decision() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let options = adopted_options(Options::default());
        let wt = Wt::new(&options);
        let (client, server) = connected(&wt).await;
        let peer = server.remote_address();
        let (started, mut decisions) = mpsc::unbounded_channel();
        let listener = limited_listener(
            Admission::with_decider(0, PendingDecision(started)),
            &options,
        );
        let mut dial = Box::pin(crate::dial_over(client, wt.url, &options));
        let request = tokio::select! {
            _ = &mut dial => panic!("dial completed before admission"),
            request = Request::accept(server) => request.unwrap(),
        };
        let serving = serve_request(request, &listener, &options);
        let (stage, mut decision) = decisions.recv().await.unwrap();
        assert_eq!(stage, zmux::AdmissionStage::Head);
        assert!(listener.adapter().enter(peer, None).is_none());
        drop(dial);
        decision.closed().await;
        serving.await.unwrap().unwrap();
        assert_eq!(listener.stats().admission.closed, 1);
        assert_setup_released(&listener, peer, &options);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_committed_connect_drops_first_stream_decision() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let options = adopted_options(Options::default());
        let wt = Wt::new(&options);
        let (client, server) = connected(&wt).await;
        let _control = exchange_settings(&client, &server).await;
        let (started, mut decisions) = mpsc::unbounded_channel();
        let listener = limited_listener(
            Admission::with_decider(0, PendingDecision(started)),
            &options,
        );
        let peer = server.remote_address();
        for reset_request in [true, false] {
            let (release, flushed) = oneshot::channel();
            let ((mut send, mut recv), request, routes) = dispatch_connect(
                &client,
                &server,
                &wt.url,
                HeldCommit {
                    partial: false,
                    flushed,
                },
            )
            .await;
            let id = request.id();
            let serving = serve_request(request, &listener, &options);
            let (stage, decision) = decisions.recv().await.unwrap();
            assert_eq!(stage, zmux::AdmissionStage::Head);
            decision.send(AdmissionVerdict::Defer.into()).unwrap();
            assert_eq!(h3::read_response(&mut recv).await.unwrap(), StatusCode::OK);
            release.send(Ok(())).unwrap();
            route_bidi(&client, &server, id, &routes).await;
            let (stage, mut decision) = decisions.recv().await.unwrap();
            assert_eq!(stage, zmux::AdmissionStage::Carrier);
            if reset_request {
                send.reset(H3_REQUEST_CANCELLED).unwrap();
            } else {
                recv.stop(H3_REQUEST_CANCELLED).unwrap();
            }
            decision.closed().await;
            serving.await.unwrap().unwrap();
            assert_setup_released(&listener, peer, &options);
            ordinary_get(&client, &server, std::future::ready(())).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_connect_after_response_headers_drops_pending_commit() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let options = adopted_options(Options::default());
        let wt = Wt::new(&options);
        let (client, server) = connected(&wt).await;
        let _control = exchange_settings(&client, &server).await;
        let listener =
            limited_listener(Admission::new(0, |_, _| AdmissionVerdict::Defer), &options);
        let peer = server.remote_address();
        for reset_request in [true, false] {
            let (mut release, flushed) = oneshot::channel();
            let ((mut send, mut recv), request, routes) = dispatch_connect(
                &client,
                &server,
                &wt.url,
                HeldCommit {
                    partial: false,
                    flushed,
                },
            )
            .await;
            let serving = serve_request(request, &listener, &options);
            assert_eq!(h3::read_response(&mut recv).await.unwrap(), StatusCode::OK);
            assert!(listener.adapter().enter(peer, None).is_none());
            // Keep an unrelated request in flight across cancellation.
            ordinary_get(&client, &server, async {
                if reset_request {
                    send.reset(H3_REQUEST_CANCELLED).unwrap();
                } else {
                    recv.stop(H3_REQUEST_CANCELLED).unwrap();
                }
                release.closed().await;
                let result = serving.await.unwrap();
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
            })
            .await;
            assert!(
                routes.bi.is_closed() && routes.uni.is_closed() && routes.datagrams.is_closed()
            );
            assert_setup_released(&listener, peer, &options);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn partial_flush_failure_releases_admission_and_preserves_later_requests() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let options = adopted_options(Options::default());
        let wt = Wt::new(&options);
        let (client, server) = connected(&wt).await;
        let _control = exchange_settings(&client, &server).await;
        let (release, flushed) = oneshot::channel();
        let ((send, mut recv), request, routes) = dispatch_connect(
            &client,
            &server,
            &wt.url,
            HeldCommit {
                partial: true,
                flushed,
            },
        )
        .await;
        let connect_id = request.id();
        let mut config = ListenerConfig::default();
        config.limits.max_pending = Some(1);
        config.admission = Some(Admission::new(0, |_, _| AdmissionVerdict::takeover()));
        let handoffs = Arc::new(AtomicUsize::new(0));
        config.fallback = Some(Fallback::new({
            let handoffs = handoffs.clone();
            move |_| {
                handoffs.fetch_add(1, Ordering::Relaxed);
                async {}
            }
        }));
        let listener = Listener::new(Config::default(), config).unwrap();
        let peer = server.remote_address();
        let serving = serve_request(request, &listener, &options);
        let mut prefix = [0; 2];
        recv.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, [1, 3]);
        route_bidi(&client, &server, connect_id, &routes).await;
        assert!(!serving.is_finished());
        assert!(listener.adapter().enter(peer, None).is_none());
        release
            .send(Err(io::Error::other("header_flush_failed")))
            .unwrap();
        let error = serving.await.unwrap().unwrap_err();
        assert_eq!(error.to_string(), "header_flush_failed");
        assert_eq!(send.stopped().await.unwrap(), Some(H3_REQUEST_CANCELLED));
        assert_eq!(
            recv.read_chunk(1, true).await.unwrap_err(),
            quinn::ReadError::Reset(H3_REQUEST_CANCELLED)
        );
        assert_eq!(handoffs.load(Ordering::Relaxed), 0);
        let admission = listener.stats().admission;
        assert_eq!(
            (
                admission.fallback,
                admission.takeover,
                admission.handshake_failed
            ),
            (0, 0, 1)
        );
        listener
            .adapter()
            .enter(peer, None)
            .expect("setup slot released")
            .release();
        ordinary_get(&client, &server, std::future::ready(())).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn borrowed_connection_stays_open_after_session_end() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let wt = Wt::new(&Options::default());
        let (client, server) = connected(&wt).await;
        let _control = exchange_settings(&client, &server).await;
        let (release, flushed) = oneshot::channel();
        let ((mut send, mut recv), request, routes) = dispatch_connect(
            &client,
            &server,
            &wt.url,
            HeldCommit {
                partial: false,
                flushed,
            },
        )
        .await;
        let mut accept = std::pin::pin!(request.ok());
        tokio::select! {
            biased;
            _ = &mut accept => panic!("session started before the host committed"),
            status = h3::read_response(&mut recv) => assert_eq!(status.unwrap(), StatusCode::OK),
        }
        release.send(Ok(())).unwrap();
        let session = accept.await.unwrap();

        route_bidi(&client, &server, session.id(), &routes).await;
        assert_eq!(
            session
                .accept_bi()
                .await
                .unwrap()
                .1
                .read_to_end(2)
                .await
                .unwrap(),
            b"bi"
        );

        let mut stream = client.open_uni().await.unwrap();
        stream
            .write_all(&h3::prefix(h3::WT_UNI, session.id()))
            .await
            .unwrap();
        stream.write_all(b"uni").await.unwrap();
        stream.finish().unwrap();
        let mut incoming = server.accept_uni().await.unwrap();
        assert_eq!(
            prefix(&server, &mut incoming, h3::WT_UNI).await.unwrap(),
            Some((h3::WT_UNI, Some(session.id())))
        );
        routes.uni.send(incoming).await.unwrap();
        assert_eq!(
            session
                .accept_uni()
                .await
                .unwrap()
                .read_to_end(3)
                .await
                .unwrap(),
            b"uni"
        );

        client
            .send_datagram(Bytes::from_static(b"\0datagram"))
            .unwrap();
        let datagram = server.read_datagram().await.unwrap();
        assert_eq!(
            zmux::__private::varint::decode(&datagram),
            Some((session.id() / 4, 1))
        );
        routes.datagrams.send(datagram.slice(1..)).await.unwrap();
        assert_eq!(session.read_datagram().await.unwrap(), b"datagram"[..]);

        // Teardown also releases the routes while an accept future is suspended.
        let mut pending = std::pin::pin!(session.accept_bi());
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                pending.as_mut().poll(cx).is_pending()
            ))
            .await
        );
        let mut body = Vec::new();
        h3::put(&mut body, WT_CLOSE_SESSION);
        body.extend_from_slice(&[4, 0, 0, 0, 42]);
        h3::write_frame(&mut send, h3::DATA, body).await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            session.closed().await,
            SessionEnd::Closed {
                code: 42,
                reason: String::new(),
                remote: true
            }
        );
        assert!(routes.bi.is_closed() && routes.uni.is_closed() && routes.datagrams.is_closed());
        assert!(matches!(pending.await, Err(error) if error.kind() == io::ErrorKind::NotConnected));
        ordinary_get(&client, &server, std::future::ready(())).await;
    })
    .await
    .unwrap();
}
