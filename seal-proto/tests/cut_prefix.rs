//! A carrier ending anywhere inside a handshake flight has delivered no
//! unit. Exercise the shared framing decision before any authentication.
use serde_json::Value;
use zmux::__private::seal::join::{JoinHello, parse_reply};
use zmux::__private::seal::{Error, Framing, Suite, cut_unit};
use zmux_seal_proto::Hello;

const STREAM: Framing = Framing::ByteStream;

fn check(
    name: &str,
    flight: usize,
    value: &Value,
    parse: impl Fn(&[u8]) -> Result<usize, Error>,
) -> usize {
    let hex = value.as_str().unwrap();
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_ne!(bytes.len(), 0);
    assert_eq!(parse(&bytes), Ok(bytes.len()));
    for at in 0..bytes.len() {
        assert!(
            matches!(parse(&bytes[..at]),Err(Error::Incomplete{need}) if need>at && need<=bytes.len()),
            "Rust {name} flight={flight} from={} EOF byte={at}",
            flight % 2
        );
    }
    bytes.len()
}

#[test]
fn sealed_flights() {
    let mut counts = [(0, 0); 2];
    for (kind, text) in [
        include_str!("../../testdata/spec/secure-carrier/vectors/handshake.json"),
        include_str!("../../testdata/spec/secure-carrier/vectors/join.json"),
    ]
    .iter()
    .enumerate()
    {
        let vectors: Vec<Value> = serde_json::from_str(text).unwrap();
        for v in vectors.iter().filter(|v| v["mode"] == 0) {
            let name = v["name"].as_str().unwrap();
            if kind == 0 {
                for (i, m) in v["messages"].as_array().unwrap().iter().enumerate() {
                    counts[kind].0 += 1;
                    counts[kind].1 += check(name, i, &m["wire_stream"], |p| {
                        if i == 0 {
                            Hello::parse(STREAM, p).map(|h| h.consumed())
                        } else {
                            cut_unit(STREAM, p).map(|x| x.1)
                        }
                    });
                }
            } else {
                let suite = Suite::from_value(v["suite"].as_u64().unwrap()).unwrap();
                counts[kind].0 += 3;
                counts[kind].1 += check(name, 0, &v["hello_stream"], |p| {
                    JoinHello::parse(STREAM, p).map(|h| h.consumed())
                });
                counts[kind].1 += check(name, 1, &v["reply_stream"], |p| {
                    parse_reply(suite, STREAM, p).map(|x| x.2)
                });
                counts[kind].1 += check(name, 2, &v["confirm_stream"], |p| {
                    cut_unit(STREAM, p).map(|x| x.1)
                });
            }
        }
        assert!(counts[kind].0 > 0);
    }
    eprintln!("Rust sealed (flights, prefixes) {counts:?}");
}
