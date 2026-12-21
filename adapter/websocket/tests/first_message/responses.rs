//! Output boundaries for the shared first-message response vectors.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio_tungstenite::tungstenite::Message;
use zmux::__private::seal::{Framing, cut_unit};
use zmux::adapter::AdmitIo;
use zmux::adapter::CarrierExporter;
use zmux::{
    Admission, AdmissionVerdict, CarrierInfo, Config, Fallback, Listener, ListenerConfig,
    MemoryPrefixStore, OnReject, PipeHint, PipeIo, PrefixAuthVerifier, PrefixBinding,
    PrefixGeneration, PrefixRejection, PrefixTicket, PrefixWindow, RejectAction,
};
use zmux_seal::{ModeCheck, ServerConfig, ServerOptions, StaticKey};
use zmux_websocket::{Options, Upgrade};

use super::OneKey;

fn json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn named<'a>(list: &'a Value, name: &Value) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == *name)
        .unwrap_or_else(|| panic!("missing vector {name}"))
}

fn hex(value: &Value) -> Vec<u8> {
    let (pairs, rest) = value.as_str().unwrap().as_bytes().as_chunks::<2>();
    assert_eq!(rest, b"");
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn peer() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

fn server(vector: &Value) -> ServerConfig {
    let profile = vector["profile"].as_u64().unwrap();
    let key = vector["psk"]
        .as_str()
        .map_or_else(Vec::new, |_| hex(&vector["psk"]));
    ServerConfig::new(
        Arc::new(OneKey(key)),
        StaticKey::from_scalar(hex(&vector["responder_static"]).try_into().unwrap()),
        ServerOptions {
            accepted_profiles: vec![profile],
            allow_record_mode: Some(ModeCheck::new(|_, _| true)),
            ..ServerOptions::default()
        },
    )
    .unwrap()
}

fn prefix_admission(ticket: &Value, reject: PrefixRejection) -> (Admission, CarrierInfo) {
    let window = PrefixWindow::new(ticket["slot_seconds"].as_u64().unwrap(), 1, 1).unwrap();
    let store = MemoryPrefixStore::new(
        window,
        vec![PrefixGeneration::new(
            hex(&ticket["outer"]).try_into().unwrap(),
            0..=u64::MAX,
        )],
        0,
    )
    .unwrap();
    store
        .add_ticket(PrefixTicket::new(
            hex(&ticket["id"]).try_into().unwrap(),
            hex(&ticket["ticket_key"]).try_into().unwrap(),
            1,
            0..=u64::MAX,
            false,
        ))
        .unwrap();
    let seconds = ticket["unix_seconds"].as_u64().unwrap();
    let binding = hex(&ticket["binding"]);
    let (policy, info) = if binding.is_empty() {
        (PrefixBinding::AllowCleartext, CarrierInfo::new())
    } else {
        let exporter = CarrierExporter::new(move |label, context, output| {
            if label == zmux::PREFIX_AUTH_EXPORTER_LABEL
                && context.is_empty()
                && output.len() == binding.len()
            {
                output.copy_from_slice(&binding);
                true
            } else {
                false
            }
        });
        (
            PrefixBinding::Bound,
            CarrierInfo::new().with_prefix_binding(exporter),
        )
    };
    let verifier = PrefixAuthVerifier::new(Arc::new(store), policy)
        .unwrap()
        .with_clock(move || Some(seconds));
    (Admission::prefix_auth(Arc::new(verifier), reject), info)
}

async fn raw_response(
    input: &[u8],
    finish: Option<&[u8]>,
    eof: bool,
    limits: ListenerConfig,
    info: CarrierInfo,
    accepted: bool,
    fallback: bool,
) -> Vec<u8> {
    let listener = Listener::new(Config::default(), limits).unwrap();
    let mut entry = listener.adapter().enter(peer(), None).unwrap();
    let (mut client, connection) = duplex(64 * 1024);
    let (output, handled) = tokio::join!(
        async {
            client.write_all(input).await.unwrap();
            let mut output = Vec::new();
            if let Some(finish) = finish {
                // Message 3 arrives after the server's reply, in a separate flight.
                let size = client.read_u16().await.unwrap();
                output.extend(size.to_be_bytes());
                output.resize(2 + usize::from(size), 0);
                client.read_exact(&mut output[2..]).await.unwrap();
                client.write_all(finish).await.unwrap();
            }
            if eof {
                client.shutdown().await.unwrap();
            }
            client.read_to_end(&mut output).await.unwrap();
            output
        },
        async {
            if let Some(pipe) = entry
                .admit(info, AdmitIo::stream(connection, PipeIo::new))
                .await
            {
                assert!(
                    listener
                        .handle_pipe(pipe, PipeHint::from_entry(entry))
                        .await
                        .is_err()
                );
                true
            } else {
                false
            }
        },
    );
    assert_eq!(handled, accepted);
    assert_eq!(listener.stats().admission.fallback, u64::from(fallback));
    assert_eq!(listener.stats().sessions, 0);
    output
}

async fn establish_response(case: &Value, handshakes: &Value, negatives: &Value, tickets: &Value) {
    let (vector, hello, finish) = if case["negative"].is_string() {
        let vector = named(negatives, &case["negative"]);
        assert_eq!(vector["framing"], "stream");
        let steps = vector["steps"].as_array().unwrap();
        assert_eq!(steps[0]["op"], "hello");
        let finish = steps
            .iter()
            .find(|step| step["op"] == "read")
            .map(|step| hex(&step["wire"]));
        (vector, hex(&steps[0]["wire"]), finish)
    } else {
        let vector = named(handshakes, &case["handshake"]);
        (vector, hex(&vector["messages"][0]["wire_stream"]), None)
    };
    let mut limits = ListenerConfig::default();
    limits.inbound_transform = Some(server(vector).transform());
    limits.on_reject = Some(OnReject::new(|_| RejectAction::Close));
    let mut info = CarrierInfo::new();
    let mut input = Vec::new();
    if case["prefix"].is_string() {
        let ticket = named(tickets, &case["prefix"]);
        let (admission, carrier) = prefix_admission(ticket, PrefixRejection::Close);
        limits.admission = Some(admission);
        info = carrier;
        input = hex(&ticket["token"]);
    }
    input.extend(hello);
    let output = raw_response(&input, finish.as_deref(), true, limits, info, true, false).await;
    let mut remaining = output.as_slice();
    for flight in case["expect_server_flights"].as_array().unwrap() {
        assert_eq!(flight, "reply");
        let (_, used) = cut_unit(Framing::ByteStream, remaining).unwrap();
        remaining = &remaining[used..];
    }
    assert!(remaining.is_empty(), "unexpected additional server bytes");
}

async fn prefix_response(spec: &Path, case: &Value, tickets: &Value) {
    let fixture = case["fixture"].as_str();
    let input = if let Some(id) = fixture {
        let traces_root = if spec.join("fixtures").is_dir() {
            spec.join("fixtures")
        } else {
            spec.to_path_buf()
        };
        let traces = json(traces_root.join("traces/index.json"));
        let trace = traces["traces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap();
        let trace = std::fs::read_to_string(
            traces_root.join(
                trace["file"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("fixtures/")
                    .unwrap(),
            ),
        )
        .unwrap();
        let step = trace
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|step| step["step"] == case["step"])
            .unwrap();
        hex(&step["hex"])
    } else {
        hex(&case["invalid_prefix_hex"])
    };
    let fallback = fixture.is_none();
    let reject = if fallback {
        PrefixRejection::Fallback
    } else {
        PrefixRejection::Close
    };
    let (admission, info) = prefix_admission(named(tickets, &Value::from("unbound")), reject);
    let mut limits = ListenerConfig::default();
    limits.admission = Some(admission);
    if fallback {
        let response = hex(&case["host_output_hex"]);
        let expected_input = input.clone();
        limits.fallback = Some(Fallback::try_new(move |takeover| {
            let response = response.clone();
            let expected_input = expected_input.clone();
            async move {
                let mut stream = takeover.into_stream().unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await?;
                assert_eq!(received, expected_input);
                stream.write_all(&response).await
            }
        }));
    }
    let output = raw_response(
        &input,
        None,
        case["eof"].as_bool().unwrap(),
        limits,
        info,
        false,
        fallback,
    )
    .await;
    let expected = if fallback {
        &case["expect_output_hex"]
    } else {
        &case["expect_inner_output_hex"]
    };
    assert_eq!(output, hex(expected));
}

async fn http_response(case: &Value, anonymous: &Value, handshakes: &Value) {
    let early = case["outer_http_early_data"] == true;
    let mut limits = ListenerConfig::default();
    let mut hello = None;
    if !early {
        assert_eq!(case["outer_http_upgrade"], true);
        let inner = named(anonymous, &case["then"]);
        let vector = named(handshakes, &Value::from("profile4-sealed-empty"));
        let mut wire = hex(&vector["messages"][0]["wire_message"]);
        wire.truncate(
            2 + usize::try_from(inner["truncate_noise_msg1_to"].as_u64().unwrap()).unwrap(),
        );
        hello = Some(wire);
        limits.inbound_transform = Some(server(vector).transform());
        limits.on_reject = Some(OnReject::new(|_| RejectAction::Close));
        limits.admission = Some(Admission::new(1, |info, _| {
            if info.is_head() {
                AdmissionVerdict::Defer
            } else {
                AdmissionVerdict::accept(0)
            }
        }));
    }
    let listener = Listener::new(Config::default(), limits).unwrap();
    let entry = listener.adapter().enter(peer(), None).unwrap();
    let (mut client, connection) = duplex(64 * 1024);
    tokio::join!(
        async {
            if let Some(hello) = hello {
                let (mut ws, response) = tokio_tungstenite::client_async("ws://localhost/", client)
                    .await
                    .unwrap();
                assert_eq!(
                    u64::from(response.status().as_u16()),
                    case["expect_host_status"].as_u64().unwrap()
                );
                ws.send(Message::Binary(hello.into())).await.unwrap();
                let mut inner = Vec::new();
                while let Some(Ok(message)) = ws.next().await {
                    match message {
                        Message::Binary(bytes) => inner.extend(bytes),
                        Message::Close(_) => break,
                        other => panic!("unexpected WebSocket response {other:?}"),
                    }
                }
                assert_eq!(inner, hex(&case["expect_inner_output_hex"]));
            } else {
                client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nEarly-Data: 1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).await.unwrap();
                let (head, inner) = response.split_once("\r\n\r\n").unwrap();
                assert_eq!(
                    head.split_whitespace()
                        .nth(1)
                        .unwrap()
                        .parse::<u64>()
                        .unwrap(),
                    case["expect_host_status"].as_u64().unwrap()
                );
                assert_eq!(inner.as_bytes(), hex(&case["expect_inner_output_hex"]));
            }
        },
        async {
            match zmux_websocket::accept(
                connection,
                entry,
                |_| CarrierInfo::new(),
                &listener,
                &Options::default().with_no_subprotocol(true),
            )
            .await
            .unwrap()
            {
                Upgrade::Upgraded(carrier) if !early => {
                    let (pipe, hint) = carrier.admit().await.unwrap();
                    assert!(listener.handle_pipe(pipe, hint).await.is_err());
                }
                Upgrade::Ended if early => (),
                _ => panic!("unexpected upgrade outcome"),
            }
        },
    );
    assert_eq!(listener.stats().sessions, 0);
}

#[tokio::test]
async fn first_message_response_vectors() {
    let spec = std::env::var_os("ZMUX_RESPONSE_SPEC").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/spec"),
        PathBuf::from,
    );
    let vectors = spec.join("secure-carrier/vectors");
    let cases = json(vectors.join("first_message_cases.json"));
    let prefix = json(vectors.join("first_message.json"));
    let handshakes = json(vectors.join("handshake.json"));
    let negatives = json(vectors.join("negative.json"));
    let selector = std::env::var("ZMUX_RESPONSE_SELECTOR").ok();
    let mut ran = false;
    for case in cases["responses"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if case["expect"] == "trace" || selector.as_deref().is_some_and(|wanted| name != wanted) {
            continue;
        }
        ran = true;
        eprintln!("first-message response: {name}");
        if case["expect_server_flights"].is_array() {
            establish_response(case, &handshakes, &negatives, &prefix["prefix"]).await;
        } else if case["entry"] == "prefix" || case["invalid_prefix_hex"].is_string() {
            prefix_response(&spec, case, &prefix["prefix"]).await;
        } else {
            http_response(case, &cases["anonymous"]["cases"], &handshakes).await;
        }
    }
    assert!(ran, "response vector did not run");
}
