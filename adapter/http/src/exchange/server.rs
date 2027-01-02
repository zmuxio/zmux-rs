//! The server of the exchange carrier: a table of carriers, each with one
//! state that the requests of the carrier and the two halves zmux holds
//! share under one lock.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use crate::Unhandled;
use bytes::{Buf, Bytes, BytesMut};
use http::{Request, Response, header};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use zmux::adapter::MemoryCharge;
use zmux::adapter::{Admit, Entry};
use zmux::{Listener, PipeHint, PipeIo};

use super::ExchangeOptions;
use super::wire::{
    self, BUSY, CarrierId, FIN, GONE, HEADER_LEN, Header, Key, Kind, MAC_LEN, MAX_REASON, REQ_FIN,
    REQUEST_OVERHEAD, unix_seconds,
};
use crate::body::{Gathered, PipeBody, ReplayBody, read_to};

/// The server of the exchange carrier: it turns the requests of each
/// carrier into one pipe handed to its [`Listener`]. Cheap to clone; all
/// clones share the carriers.
///
/// Serve it with [`crate::Endpoint::serve`] and the other serve functions
/// ([`Options::with_exchange`](crate::Options::with_exchange)), which
/// route requests whose path starts with the fixed part of
/// [`ExchangeOptions::path`] or `ExchangeOptions::down_path` here, or call
/// [`ExchangeServer::handle`] from an HTTP server of the application's own. A carrier's requests may
/// arrive on any connection.
///
/// The bytes a carrier holds (uplink pieces for zmux, downlink bytes not
/// yet acknowledged) are charged to the listener's memory budget
/// ([`ListenerAdapter::reserve_memory`](zmux::adapter::ListenerAdapter::reserve_memory)).
#[derive(Clone)]
pub struct ExchangeServer {
    inner: Arc<Shared>,
}

impl std::fmt::Debug for ExchangeServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeServer")
            .field("path", &self.inner.options.path)
            .field("carriers", &self.carriers())
            .finish_non_exhaustive()
    }
}

struct Shared {
    listener: Listener,
    options: ExchangeOptions,
    /// The time window in seconds.
    window: i64,
    /// The listener's handshake timeout: the rest of an authenticated body
    /// arrives within it.
    handshake: Option<Duration>,
    /// The `Content-Length` of a request, in the body encoding.
    bodies: std::ops::RangeInclusive<usize>,
    /// The length of the authentication header in the body encoding.
    header_len: usize,
    record: Option<zmux::ReplayFilter>,
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    live: HashMap<CarrierId, Arc<Carrier>>,
    // Only the first authenticated request decides a new carrier's admission.
    deciding: HashMap<CarrierId, tokio::sync::watch::Sender<()>>,
    /// Carriers that ended, until their expiry, oldest first in `order`.
    gone: HashMap<CarrierId, Instant>,
    order: VecDeque<(CarrierId, Instant)>,
}

type Arrival = (Entry, Option<tokio::sync::oneshot::Receiver<()>>);

struct Creation<'a>(&'a Shared, CarrierId);

impl Drop for Creation<'_> {
    fn drop(&mut self) {
        let notify = lock(&self.0.table).deciding.remove(&self.1);
        drop(notify);
    }
}

impl Table {
    /// Forgets ended carriers past their expiry, and the oldest beyond
    /// `most`.
    fn prune(&mut self, now: Instant, most: Option<usize>) {
        while let Some(&(id, at)) = self.order.front() {
            if at > now && most.is_none_or(|m| self.order.len() <= m) {
                break;
            }
            self.order.pop_front();
            if self.gone.get(&id) == Some(&at) {
                self.gone.remove(&id);
            }
        }
    }

    fn remember(&mut self, id: CarrierId, now: Instant, memory: Duration, most: Option<usize>) {
        let until = now + memory;
        self.gone.insert(id, until);
        self.order.push_back((id, until));
        self.prune(now, most);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a request gets: flags and data, MAC'd for the request.
struct Answer {
    flags: u8,
    data: Bytes,
}

impl Answer {
    fn flags(flags: u8) -> Self {
        Self {
            flags,
            data: Bytes::new(),
        }
    }
}

impl ExchangeServer {
    /// A server whose carriers are handed to `listener`. Fails
    /// ([`io::ErrorKind::InvalidInput`]) on options without a PSK.
    ///
    /// # Errors
    ///
    /// `InvalidInput` on options without a PSK, and on an `idle_timeout` of
    /// zero.
    /// Use a listener for the exchange envelope when other carrier types
    /// at this HTTP endpoint require prefix tickets.
    pub fn new(listener: &Listener, options: ExchangeOptions) -> io::Result<Self> {
        // This endpoint owns request authentication through the exchange
        // envelope. A prefix-protected listener is a separate entry.
        if listener
            .adapter()
            .admission()
            .is_some_and(zmux::Admission::requires_prefix_ticket)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "configure exchange with an envelope-only listener",
            ));
        }
        options.mac_psk()?;
        if options.idle_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "exchange idle_timeout of zero: a carrier needs a bound above the hold time",
            ));
        }
        // A difference of Times is a signed 32-bit value: a wider window
        // takes every Time.
        let window = i64::try_from(options.time_window.as_secs())
            .unwrap_or(i64::MAX)
            .min(i64::from(i32::MAX) + 1);
        // Time is integral seconds. The filter's minimum (one millisecond)
        // still accepts only the current second when the window is zero.
        let replay_window =
            Duration::from_millis(window.unsigned_abs().saturating_mul(1000).max(1));
        let record = zmux::ReplayFilter::new(replay_window, options.max_recorded).ok();
        let enc = options.encoding;
        Ok(Self {
            inner: Arc::new(Shared {
                listener: listener.clone(),
                window,
                record,
                handshake: listener.adapter().handshake_timeout(),
                bodies: wire::encoded_len(enc, REQUEST_OVERHEAD)
                    ..=wire::encoded_len(
                        enc,
                        REQUEST_OVERHEAD + options.max_up_piece_size().max(MAX_REASON),
                    ),
                header_len: wire::encoded_len(enc, HEADER_LEN),
                options,
                table: Mutex::default(),
            }),
        })
    }

    /// The options.
    #[must_use]
    pub fn options(&self) -> &ExchangeOptions {
        &self.inner.options
    }

    /// Carriers with state now (not those only remembered as ended).
    #[must_use]
    pub fn carriers(&self) -> usize {
        lock(&self.inner.table).live.len()
    }

    /// Whether `path` is that of an exchange request.
    pub(crate) fn matches(&self, path: &str) -> bool {
        self.inner
            .options
            .path_prefixes()
            .iter()
            .any(|p| path.starts_with(p))
    }

    /// Serves one request routed here by an HTTP server of the
    /// application's own. A request that is not an exchange request as
    /// [`crate::classify`] tells with `pair`, the pairing field the host
    /// serves split halves by ([`crate::Options::pair_field`]), is given
    /// back at once.
    ///
    /// Every other request takes a place under the listener's limits of
    /// pending carriers
    /// ([`ListenerAdapter::enter`](zmux::adapter::ListenerAdapter::enter)); one that finds none is answered `503` without
    /// a body, its body unread, and is not given back, as is one that loses
    /// its slot to another carrier. A closed listener
    /// holds no place for a request but still authenticates it, to answer
    /// GONE for a carrier it does not know. The server then reads the
    /// request's authentication header alone, within the listener's
    /// first-record timeout from the request's arrival, and authenticates
    /// it: a `Content-Length` within the body limit that agrees with the
    /// header's Data Length, a Header MAC that verifies, a Time within
    /// [`ExchangeOptions::time_window`] of the clock, and a (Carrier ID,
    /// Nonce) pair not recorded before. A request that is not
    /// authenticated changes nothing and is given back as `Err`, the body
    /// bytes read replayed in front of the rest, for the host server's
    /// fallback. A request of a known carrier gives its place back once
    /// authenticated; one that creates a carrier keeps it until the
    /// carrier enters a session. Admission decides on the creating request's
    /// head after authentication. Takeover hands the assembled byte stream to
    /// the host. Fallback replays the encoded request to the HTTP handler. A carrier that the
    /// listener refuses because it closed after the request arrived is
    /// answered BUSY.
    ///
    /// The rest of an authenticated body is read within the listener's
    /// handshake timeout, and its Data MAC verified before anything is
    /// done: one that ends early, arrives late or does not verify changes
    /// nothing and is answered `400` without a body. The body is buffered
    /// as it arrives, never by its declared length. The response has a
    /// fixed length, and a held DOWN request resolves within
    /// [`ExchangeOptions::hold`].
    ///
    /// An exchange request that an intermediary forwarded from TLS early
    /// data is answered `425 (Too Early)` ([`crate::too_early`]). `peer` is
    /// the connection's remote address; the request's source is the client
    /// a trusted intermediary reports in a forwarding header field on top
    /// ([`crate::request_source`]). Must be called inside a tokio runtime.
    ///
    /// # Errors
    ///
    /// [`Unhandled::Fallback`] replays the complete request to the HTTP
    /// handler. [`Unhandled::Abort`] ends a closed or stalled request.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back by value, as a host server routes it"
    )]
    pub async fn handle<B>(
        &self,
        req: Request<B>,
        peer: Option<SocketAddr>,
        pair: &crate::PairField,
    ) -> Result<Response<PipeBody>, Unhandled<B>>
    where
        B: http_body::Body + Unpin,
        B::Data: Buf,
    {
        let adapter = self.inner.listener.adapter();
        let clock = adapter.clock_domain();
        let arrival = clock.now();
        let (mut parts, mut body) = req.into_parts();
        let back = |parts, read: Bytes, trailers, body| {
            let mut replay =
                ReplayBody::new([read, Bytes::new()], Some(body)).with_trailers(trailers);
            replay.stop_with(self.inner.listener.clone());
            Err(Unhandled::Fallback(Box::new(Request::from_parts(
                parts, replay,
            ))))
        };
        // The one classification: any other request is the host's, before
        // anything else.
        if crate::classify(&parts, pair) != Some(crate::RequestClass::Exchange) {
            return back(parts, Bytes::new(), None, body);
        }
        let s = &self.inner;
        let first_record = s.listener.limits().first_record_timeout;
        let peer = peer.unwrap_or(NO_ADDR);
        let Ok(source) = zmux_http_head::preprocess(&s.listener, &parts.headers, peer) else {
            return Ok(crate::too_early());
        };
        // The request's slots from its arrival; none for a closed listener,
        // which still authenticates the request to answer GONE.
        let mut entry = match s.listener.adapter().enter(peer, Some(source)) {
            Some(e) => Some(e),
            None if s.listener.adapter().is_closed() => None,
            None => {
                return Ok(crate::server::status(http::StatusCode::SERVICE_UNAVAILABLE));
            }
        };
        // A request that may be a new carrier's is refused at the limit.
        let reserve = |entry: &mut Option<Entry>, bytes| match entry {
            Some(entry) => entry.reserve_memory(bytes),
            None => adapter.reserve_memory(bytes),
        };
        // A request that lost its slot to another carrier is answered as one
        // that got none; dropping its entry counts it.
        let unavailable = || Ok(crate::server::status(http::StatusCode::SERVICE_UNAVAILABLE));
        let reject = |entry: Option<Entry>, status| {
            if let Some(e) = entry {
                e.release();
            }
            Ok(crate::server::status(status))
        };
        let Some(len) = content_length(&parts.headers).filter(|n| s.bodies.contains(n)) else {
            if let Some(e) = entry {
                e.release();
            }
            return back(parts, Bytes::new(), None, body);
        };

        // The authentication header, and nothing more, within the
        // listener's first-record timeout as the request arrived.
        let Ok(raw_charge) = reserve(&mut entry, len as u64 + PIECE_COST as u64) else {
            return reject(entry, http::StatusCode::SERVICE_UNAVAILABLE);
        };
        let mut read = Gathered::new(len);
        let Some(arrived) = while_kept(
            entry.as_ref(),
            read_to(
                &mut body,
                &mut read,
                s.header_len,
                clock.sleep_until(arrival.checked_add(first_record)),
            ),
        )
        .await
        else {
            return unavailable();
        };
        if read.overflowed {
            return reject(entry, http::StatusCode::BAD_REQUEST);
        }
        let authenticated = arrived
            .then(|| s.header(&read.as_slice()[..s.header_len]))
            .flatten()
            .and_then(|h| {
                let now = i64::try_from(unix_seconds()).ok()?;
                let (lookup, key) = s.authenticate(&h, len, now)?;
                Some((h, lookup, key))
            });
        let Some((header, mut lookup, key)) = authenticated else {
            if let Some(e) = entry {
                e.release();
            }
            let trailers = read.trailers.take();
            return back(parts, held_bytes(read.freeze(), raw_charge), trailers, body);
        };
        // A request of a known carrier gives its place back now; one that
        // may create a carrier keeps it.
        let mut entry = if let Lookup::New = lookup {
            entry
        } else {
            if let Some(e) = entry {
                e.release();
            }
            None
        };

        // Data and the Data MAC, within the handshake timeout.
        let Some(complete) = while_kept(
            entry.as_ref(),
            read_to(
                &mut body,
                &mut read,
                len,
                clock.sleep_until(s.handshake.and_then(|t| clock.now().checked_add(t))),
            ),
        )
        .await
        else {
            return unavailable();
        };
        let complete = complete && read.len() == len;
        let data_len = header.data_len as usize;
        let raw = held_bytes(read.freeze(), raw_charge);
        let bin = if complete {
            let rest = raw.slice(s.header_len..);
            match s.options.encoding {
                super::BodyEncoding::Binary => Some(rest),
                super::BodyEncoding::Base64 => {
                    // The decoder's output fits inside the encoded length.
                    let Ok(grant) = reserve(&mut entry, rest.len() as u64 + PIECE_COST as u64)
                    else {
                        return reject(entry, http::StatusCode::SERVICE_UNAVAILABLE);
                    };
                    wire::decode_body(s.options.encoding, rest).map(|b| held_bytes(b, grant))
                }
            }
        } else {
            None
        }
        .filter(|b| b.len() == data_len + MAC_LEN);
        let Some(bin) = bin.filter(|b| header.data_authentic(&key, &b[..data_len], &b[data_len..]))
        else {
            // Changes nothing; the client sees no result.
            return reject(entry, http::StatusCode::BAD_REQUEST);
        };
        let data = bin.slice(..data_len);
        let kind = header.valid_kind(&data);
        let payload_space = if matches!(kind, Some(Kind::Down)) {
            s.options.down_piece_size() as u64
        } else {
            0
        };
        // The downlink root may be retained by the HTTP server beyond its ACK.
        // Also cover the intermediate and encoded buffers in base64 mode.
        let binary_space = payload_space + wire::RESPONSE_HEAD as u64;
        let response_space = match s.options.encoding {
            super::BodyEncoding::Binary => 2 * payload_space + wire::RESPONSE_HEAD as u64,
            super::BodyEncoding::Base64 => 2 * payload_space + 3 * binary_space,
        } + 2 * PIECE_COST as u64;
        let Ok(response_charge) = reserve(&mut entry, response_space) else {
            return reject(entry, http::StatusCode::SERVICE_UNAVAILABLE);
        };
        let mut creation = None;
        let mut head = None;
        if let Some(arrival) = &mut entry
            && matches!(kind, Some(Kind::Up | Kind::Down))
            && s.listener.adapter().admission().is_some()
        {
            match arrival.setup_step(s.creation(header.cid)).await {
                None if arrival.is_displaced() => return unavailable(),
                None => return Err(Unhandled::Abort),
                Some(Err(existing)) => lookup = existing,
                Some(Ok(permit)) => {
                    creation = Some(permit);
                    let info = zmux::CarrierInfo::new().with_request_head(
                        Arc::new(parts.clone()),
                        |head, each| {
                            zmux::adapter::visit_fields(&head.headers, each);
                        },
                    );
                    match arrival
                        .decide_request(info, None::<&mut tokio::io::Empty>)
                        .await
                    {
                        Admit::Accept(_) => {}
                        Admit::TakeOver(_) => head = Some(arrival.response_head()),
                        Admit::Fallback(_) => {
                            zmux_http_head::return_fallback(arrival, &mut parts.extensions);
                            return back(parts, raw, None, body);
                        }
                        Admit::Stall => {
                            arrival.stall_local(body).await;
                            return Err(Unhandled::Abort);
                        }
                        _ if arrival.is_displaced() => return unavailable(),
                        _ => return Err(Unhandled::Abort),
                    }
                }
            }
        }
        let (receipt, wait) = head.map_or((None, None), |(sent, ready)| (Some(sent), Some(ready)));
        let carrier = s.carrier(kind, &header, lookup, &key, entry.map(|e| (e, wait)));
        drop(creation);
        let answer = match carrier {
            Ok((kind, carrier)) => carrier.request(kind, &header, &data).await,
            Err(answer) => answer,
        };
        let response = self.respond(&key, &header.answering(), answer, response_charge);
        Ok(match receipt {
            Some(sent) => response.map(|body| body.with_head(sent)),
            None => response,
        })
    }

    fn respond(
        &self,
        key: &Key,
        to: &wire::Answering<'_>,
        answer: Answer,
        mut charge: MemoryCharge,
    ) -> Response<PipeBody> {
        let o = &self.inner.options;
        let head = wire::response_head(key, to, answer.flags, &answer.data);
        let [head, data] = wire::encode_body(o.encoding, [head, answer.data]);
        let mut charged = head.len() as u64 + PIECE_COST as u64;
        if !data.is_empty() {
            charged += 2 * o.down_piece_size() as u64 + PIECE_COST as u64;
        }
        charge
            .resize(charged)
            .expect("encoded response fits its grant");
        let body = if data.is_empty() {
            [held_bytes(head, charge), data]
        } else {
            let charge = Arc::new(charge);
            [held_bytes(head, charge.clone()), held_bytes(data, charge)]
        };
        let mut r = Response::new(PipeBody::fixed(body));
        let h = r.headers_mut();
        h.insert(
            header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        h.insert(
            header::CONTENT_TYPE,
            http::HeaderValue::from_static(match o.encoding {
                super::BodyEncoding::Base64 => "text/plain",
                _ => "application/octet-stream",
            }),
        );
        r
    }
}

/// `work`'s output, or `None` once `entry` lost its slot to another carrier.
async fn while_kept<T>(entry: Option<&Entry>, work: impl Future<Output = T>) -> Option<T> {
    match entry {
        Some(entry) => zmux::__private::while_open(entry.displaced(), work).await,
        None => Some(work.await),
    }
}

/// An allocation sent to an HTTP host or retained in the carrier queue.
struct HeldBytes<C> {
    bytes: Bytes,
    _charge: C,
}

fn held_bytes(bytes: Bytes, charge: impl Send + 'static) -> Bytes {
    if bytes.is_empty() {
        Bytes::new()
    } else {
        Bytes::from_owner(HeldBytes {
            bytes,
            _charge: charge,
        })
    }
}

impl<C> AsRef<[u8]> for HeldBytes<C> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// The address of a request whose server gave none.
const NO_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

/// The value of a request's `Content-Length`, when it has exactly one that
/// is a number.
fn content_length(h: &http::HeaderMap) -> Option<usize> {
    let mut values = h.get_all(header::CONTENT_LENGTH).iter();
    let v = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let v = v.as_bytes();
    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

/// The time in seconds that the Time `time` stands for when the clock is
/// `now`, or `None` when the two differ by more than `window`: the
/// difference is taken modulo 2^32 as a signed 32-bit value.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    reason = "Time arithmetic is modulo 2^32 by definition"
)]
fn within_window(time: u32, now: i64, window: i64) -> Option<i64> {
    let d = i64::from(time.wrapping_sub(now as u32) as i32);
    (d.abs() <= window).then_some(now + d)
}

/// What the server holds for a request's Carrier ID.
enum Lookup {
    Live(Arc<Carrier>),
    Gone,
    New,
}

impl Shared {
    /// The authentication header in its body encoding, decoded.
    fn header(&self, encoded: &[u8]) -> Option<Header> {
        let mut raw = [0; HEADER_LEN];
        match self.options.encoding {
            super::BodyEncoding::Binary => raw.copy_from_slice(encoded),
            super::BodyEncoding::Base64 => {
                // Decoded on the stack; a decoding of another length fails.
                if wire::decode_base64_into(encoded, &mut raw)? != HEADER_LEN {
                    return None;
                }
            }
        }
        Some(Header::parse(raw))
    }

    /// Authenticates a request's header, the body's `len` included: its
    /// MAC, its Time within the window, its Data Length, and its (Carrier
    /// ID, Nonce) pair, which it records. `None` when it is not
    /// authenticated.
    fn authenticate(&self, h: &Header, len: usize, now: i64) -> Option<(Lookup, Key)> {
        let o = &self.options;
        let lookup = {
            let mut t = lock(&self.table);
            t.prune(self.listener.adapter().clock_domain().now(), o.max_carriers);
            match t.live.get(&h.cid) {
                Some(c) => Lookup::Live(c.clone()),
                None if t.gone.contains_key(&h.cid) => Lookup::Gone,
                None => Lookup::New,
            }
        };
        let key = match &lookup {
            Lookup::Live(c) => c.key.clone(),
            _ => Key::new(&o.psk, &h.cid),
        };
        if !h.authentic(&key) {
            return None;
        }
        let time = within_window(h.time, now, self.window)?;
        // The Data Length against the body and the limit of the Kind,
        // before the pair is recorded: a request refused here is refused
        // again however often it is repeated.
        let data_len = h.data_len as usize;
        if data_len > h.data_limit(o.max_up_piece_size())
            || wire::encoded_len(o.encoding, REQUEST_OVERHEAD + data_len) != len
        {
            return None;
        }
        let mut pair = [0; 24];
        pair[..16].copy_from_slice(&h.cid);
        pair[16..].copy_from_slice(&h.nonce);
        self.record
            .as_ref()
            .is_some_and(|record| {
                record.check_at(&pair, time.saturating_mul(1000), now.saturating_mul(1000))
                    == zmux::ReplayVerdict::Fresh
            })
            .then_some((lookup, key))
    }

    async fn creation(&self, cid: CarrierId) -> Result<Creation<'_>, Lookup> {
        loop {
            let mut wait = {
                let mut table = lock(&self.table);
                if let Some(c) = table.live.get(&cid) {
                    return Err(Lookup::Live(c.clone()));
                }
                if table.gone.contains_key(&cid) {
                    return Err(Lookup::Gone);
                }
                match table.deciding.entry(cid) {
                    std::collections::hash_map::Entry::Occupied(e) => e.get().subscribe(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(tokio::sync::watch::channel(()).0);
                        return Ok(Creation(self, cid));
                    }
                }
            };
            // The owner leaving, including on cancellation, releases all contenders.
            let _ = wait.changed().await;
        }
    }

    /// Processes an authenticated request whose Data MAC verified; returns
    /// its answer. `entry` is the place of a request that may create a
    /// carrier.
    fn carrier(
        self: &Arc<Self>,
        kind: Option<Kind>,
        h: &Header,
        lookup: Lookup,
        key: &Key,
        entry: Option<Arrival>,
    ) -> Result<(Kind, Arc<Carrier>), Answer> {
        let o = &self.options;
        let Some(kind) = kind else {
            // Authenticated, but its fields break the request rules.
            if let Lookup::Live(c) = lookup {
                c.fail();
            }
            if let Some((e, _)) = entry {
                e.release();
            }
            return Err(Answer::flags(GONE));
        };
        let carrier = match lookup {
            Lookup::Live(c) => {
                if let Some((e, _)) = entry {
                    e.release();
                }
                c
            }
            Lookup::Gone => return Err(Answer::flags(GONE)),
            Lookup::New if kind == Kind::Close => {
                // Created and closed at once.
                if let Some((e, _)) = entry {
                    e.release();
                }
                let now = self.listener.adapter().clock_domain().now();
                lock(&self.table).remember(h.cid, now, o.gone_memory, o.max_carriers);
                return Err(Answer::flags(0));
            }
            // Arrived at a closed listener, which takes no new carrier.
            Lookup::New => match entry {
                None => return Err(Answer::flags(GONE)),
                Some(e) => match self.create(h.cid, key.clone(), e) {
                    Ok(c) => c,
                    Err(flags) => return Err(Answer::flags(flags)),
                },
            },
        };
        Ok((kind, carrier))
    }

    /// The carrier `cid`: a new one handed to the listener with the
    /// request's `entry`, or the one another request just made. Otherwise
    /// the answer's flags: GONE for a carrier that ended meanwhile, BUSY
    /// beyond the limit or when the listener refuses it (it closed after
    /// the request arrived).
    fn create(
        self: &Arc<Self>,
        cid: CarrierId,
        key: Key,
        (mut entry, head): Arrival,
    ) -> Result<Arc<Carrier>, u8> {
        let o = &self.options;
        let carrier = {
            let mut t = lock(&self.table);
            if let Some(c) = t.live.get(&cid) {
                entry.release();
                return Ok(c.clone());
            }
            if t.gone.contains_key(&cid) {
                entry.release();
                return Err(GONE);
            }
            if o.max_carriers.is_some_and(|m| t.live.len() >= m) {
                entry.release();
                return Err(BUSY);
            }
            let Ok(memory) = entry.reserve_memory(Carrier::space(o)) else {
                entry.release();
                return Err(BUSY);
            };
            let carrier = Carrier::new(cid, key, Arc::downgrade(self), o, (&self.listener, memory));
            let c = Arc::new(carrier);
            t.live.insert(cid, c.clone());
            c
        };
        let mut io = PipeIo::from_halves(UpReader(carrier.clone()), DownWriter(carrier.clone()))
            .with_abort({
                let c = carrier.clone();
                move || c.fail()
            })
            .with_low_water()
            .with_unsent({
                let c = carrier.clone();
                move || Some(c.lock().unsent())
            })
            .with_carrier(zmux::CarrierKind::Exchange);
        let _ = carrier.worker.set(Box::new(io.worker_guard()));
        let l = self.listener.clone();
        let mut entry = entry;
        let mut handle = Box::pin(async move {
            if let Some(head) = head
                && !entry.takeover_head(async { head.await.is_ok() }).await
            {
                return Err(zmux::HandleError::Refused);
            }
            l.handle_pipe(io, PipeHint::from_entry(entry)).await
        });
        // The listener takes or refuses the carrier on the first poll,
        // before it waits for anything: a carrier of a closed listener is
        // refused now, so that it holds no state and the request is
        // answered BUSY.
        let first_poll = handle
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        if matches!(first_poll, Poll::Ready(Err(zmux::HandleError::Refused))) {
            // Not remembered as ended either (the dropped pipe may have
            // retired it): a refused request consumed nothing.
            let mut t = lock(&self.table);
            if t.live.get(&cid).is_some_and(|c| Arc::ptr_eq(c, &carrier)) {
                t.live.remove(&cid);
            }
            if t.gone.remove(&cid).is_some() && t.order.back().is_some_and(|e| e.0 == cid) {
                t.order.pop_back();
            }
            return Err(BUSY);
        }
        if first_poll.is_pending() {
            tokio::spawn(handle);
        }
        tokio::spawn(carrier.clone().watch_idle());
        Ok(carrier)
    }
}

/// What an out-of-order UP piece counts against the uplink store limit
/// besides its bytes; it bounds how many pieces are held, empty ones too.
pub(crate) const PIECE_COST: usize = 64;

/// The local parameters a carrier uses.
#[derive(Clone, Copy)]
struct Limits {
    hold: Duration,
    coalesce: Duration,
    down_piece: usize,
    down_window: u64,
    up_store: usize,
    idle: Duration,
    gone_memory: Duration,
    max_carriers: Option<usize>,
}

/// One carrier of the server.
struct Carrier {
    clock: zmux::ClockDomain,
    cid: CarrierId,
    key: Key,
    server: Weak<Shared>,
    limits: Limits,
    state: Mutex<State>,
    _memory: MemoryCharge,
    /// Held DOWN requests wait on it: an assignment, new bytes, the end.
    changed: Notify,
    /// The idle watch waits on it: the carrier left the table.
    ended: Notify,
    // Released after the table, watcher, in-flight requests and local state.
    worker: std::sync::OnceLock<Box<dyn Send + Sync>>,
}

#[derive(Clone)]
struct Piece {
    partial: bool,
    sent: Option<Instant>,
    data: Bytes,
    fin: bool,
}

#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent flags of the carrier's state machine"
)]
struct State {
    /// Failed or closed: every request is answered GONE.
    failed: bool,
    /// Left the table (complete or failed).
    retired: bool,
    last_request: Option<Instant>,

    // ---- uplink ----
    /// The lowest uplink number not received.
    up_next: u64,
    /// Pieces received above `up_next`.
    up_ooo: BTreeMap<u64, Bytes>,
    /// Their bytes, and `PIECE_COST` for each.
    up_ooo_bytes: usize,
    up_fin: Option<u64>,
    /// The highest uplink number received.
    up_top: Option<u64>,
    /// Contiguous uplink bytes for zmux.
    queue: VecDeque<Bytes>,
    queue_bytes: usize,
    reader: Option<Waker>,
    reader_gone: bool,

    // ---- downlink ----
    /// Bytes zmux wrote that no piece holds yet.
    pending: BytesMut,
    pending_limit: usize,
    slots: usize,
    sizing: super::sizing::Sizing,
    /// When the bytes of `pending` started to wait for a piece.
    pending_since: Option<Instant>,
    write_closed: bool,
    writer: Option<Waker>,
    /// Assigned pieces from `ack` on.
    pieces: BTreeMap<u64, Piece>,
    /// The lowest unassigned number.
    contig: u64,
    /// The highest assigned number plus one.
    assigned_end: u64,
    down_fin: Option<u64>,
    /// The highest Down Ack received.
    ack: u64,
    /// The DOWN requests held, by number: the ticket of the latest.
    held: HashMap<u64, u64>,
    tickets: u64,
}

/// What to do after the state's lock is released.
#[derive(Default)]
#[must_use]
struct Effects {
    reader: Option<Waker>,
    writer: Option<Waker>,
    changed: bool,
    retire: bool,
}

/// The next step of a held DOWN request.
enum Step {
    Answer(Answer),
    Wait(Instant),
}

impl State {
    /// The bytes zmux wrote that no response carries yet: those no
    /// assigned piece holds. A piece is cut from them, and answered, in the
    /// step that assigns it, so the count is exact; an assigned piece
    /// kept for a repetition is not counted.
    fn unsent(&self) -> u64 {
        self.pending.len() as u64
    }

    fn fail(&mut self) -> Effects {
        if self.failed {
            return Effects::default();
        }
        self.failed = true;
        self.up_ooo.clear();
        self.queue.clear();
        self.pending = BytesMut::new();
        self.pieces.clear();
        self.up_ooo_bytes = 0;
        self.queue_bytes = 0;
        Effects {
            reader: self.reader.take(),
            writer: self.writer.take(),
            changed: true,
            retire: true,
        }
    }

    fn up_eof(&self) -> bool {
        self.up_fin.is_some_and(|f| self.up_next > f)
    }

    /// Complete: the uplink FIN passed to zmux, and the client past the
    /// downlink FIN.
    fn complete(&self) -> bool {
        self.up_eof() && self.down_fin.is_some_and(|f| self.ack > f)
    }

    /// Takes a Down Ack; an impossible one fails the carrier.
    fn take_ack(
        &mut self,
        ack: u64,
        down: Option<u64>,
        now: Instant,
        l: &Limits,
    ) -> Result<(), ()> {
        let ack = ack.max(self.ack);
        if ack > self.assigned_end {
            return Err(());
        }
        // Include the current request before timing the acknowledged pieces.
        let remaining = (self.slots as u64).saturating_sub(ack - self.ack);
        let span = down
            .and_then(|n| n.checked_sub(ack))
            .filter(|&gap| gap < l.down_window)
            .map_or(0, |gap| gap + 1);
        self.slots = usize::try_from(remaining.max(span)).unwrap_or(usize::MAX);
        if ack == self.ack {
            return Ok(());
        }
        for (_, p) in self.pieces.range(..ack) {
            if let Some(sent) = p.sent {
                if p.partial {
                    self.sizing.partial(sent, now);
                } else {
                    self.sizing
                        .delivered(p.data.len(), self.slots.max(1), l.down_piece, sent, now);
                }
            }
        }
        self.ack = ack;
        self.pieces = self.pieces.split_off(&ack);
        Ok(())
    }

    /// An uplink piece.
    fn up(&mut self, n: u64, fin: bool, data: &Bytes, l: &Limits) -> Result<(Answer, Effects), ()> {
        if let Some(f) = self.up_fin
            && (n > f || (fin && n != f))
        {
            return Err(());
        }
        if fin && self.up_top.is_some_and(|t| t > n) {
            return Err(());
        }
        if n < self.up_next || self.up_ooo.contains_key(&n) {
            return Ok((Answer::flags(0), Effects::default()));
        }
        let room = if n == self.up_next {
            self.reader_gone || self.queue_bytes < l.up_store
        } else {
            self.up_ooo_bytes + data.len() + PIECE_COST <= l.up_store
        };
        if !room {
            return Ok((Answer::flags(BUSY), Effects::default()));
        }
        if fin {
            self.up_fin = Some(n);
        }
        self.up_top = Some(self.up_top.map_or(n, |t| t.max(n)));
        let mut fx = Effects::default();
        if n == self.up_next {
            self.deliver(data.clone());
            self.up_next += 1;
            while let Some(d) = self.up_ooo.remove(&self.up_next) {
                self.up_ooo_bytes -= d.len() + PIECE_COST;
                self.deliver(d);
                self.up_next += 1;
            }
            fx.reader = self.reader.take();
        } else {
            self.up_ooo_bytes += data.len() + PIECE_COST;
            self.up_ooo.insert(n, data.clone());
        }
        Ok((Answer::flags(0), fx))
    }

    fn deliver(&mut self, d: Bytes) {
        if !self.reader_gone && !d.is_empty() {
            self.queue_bytes += d.len() + PIECE_COST;
            self.queue.push_back(d);
        }
    }

    /// Whether held DOWN request `n` can be answered now.
    fn ready(&self, n: u64, now: Instant, l: &Limits) -> bool {
        if self.down_fin.is_some() || (self.write_closed && self.pending.is_empty()) {
            return true;
        }
        n == self.contig
            && self.pending_since.is_some_and(|t| {
                self.write_closed
                    || self.pending.len() >= self.pending_limit
                    || self.slots.max(self.held.len()) > 1 && self.pieces.is_empty()
                    || now.saturating_duration_since(t) >= l.coalesce
            })
    }

    /// The next step of held DOWN request `n` with `ticket`, held until
    /// `deadline`.
    fn down_step(
        &mut self,
        n: u64,
        ticket: u64,
        now: Instant,
        deadline: Instant,
        l: &Limits,
    ) -> (Step, Effects) {
        let none = Effects::default;
        if self.failed {
            return (Step::Answer(Answer::flags(GONE)), none());
        }
        if self.held.get(&n) != Some(&ticket) || n < self.ack {
            // A newer repetition holds it, or the client has it.
            return (Step::Answer(Answer::flags(BUSY)), none());
        }
        if let Some(p) = self.pieces.get_mut(&n) {
            p.sent = None;
            return (Step::Answer(piece_answer(p)), none());
        }
        if self.ready(n, now, l) || now >= deadline {
            let (p, fx) = self.assign(n, now);
            return (Step::Answer(piece_answer(&p)), fx);
        }
        let mut at = deadline;
        if n == self.contig
            && let Some(due) = self.pending_since.and_then(|t| t.checked_add(l.coalesce))
        {
            at = at.min(due);
        }
        (Step::Wait(at), none())
    }

    /// Assigns downlink piece `n`.
    fn assign(&mut self, n: u64, now: Instant) -> (Piece, Effects) {
        let mut fx = Effects {
            changed: true,
            ..Effects::default()
        };
        let piece = if let Some(f) = self.down_fin {
            Piece {
                partial: false,
                sent: None,
                data: Bytes::new(),
                fin: n > f,
            }
        } else if n == self.contig && !self.pending.is_empty() {
            let data = self.pending.split().freeze();
            self.pending_since = None;
            fx.writer = self.writer.take();
            let fin = self.write_closed && self.pending.is_empty();
            Piece {
                partial: data.len() < self.pending_limit,
                sent: Some(now),
                data,
                fin,
            }
        } else {
            Piece {
                partial: false,
                sent: None,
                data: Bytes::new(),
                fin: self.write_closed && self.pending.is_empty(),
            }
        };
        if piece.fin && self.down_fin.is_none() {
            self.down_fin = Some(n);
        }
        self.pieces.insert(n, piece.clone());
        self.assigned_end = self.assigned_end.max(n + 1);
        while self.pieces.contains_key(&self.contig) {
            self.contig += 1;
        }
        (piece, fx)
    }
}

fn piece_answer(p: &Piece) -> Answer {
    Answer {
        flags: if p.fin { FIN } else { 0 },
        data: p.data.clone(),
    }
}

/// Removes a held DOWN request when its handler ends, however it ends.
struct Held<'a> {
    carrier: &'a Carrier,
    n: u64,
    ticket: u64,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut st = self.carrier.lock();
        if st.held.get(&self.n) == Some(&self.ticket) {
            st.held.remove(&self.n);
        }
    }
}

impl Carrier {
    fn new(
        cid: CarrierId,
        key: Key,
        server: Weak<Shared>,
        o: &ExchangeOptions,
        (listener, memory): (&Listener, MemoryCharge),
    ) -> Self {
        Self {
            clock: listener.adapter().clock_domain().clone(),
            worker: std::sync::OnceLock::new(),
            cid,
            key,
            server,
            limits: Limits {
                hold: o.hold,
                coalesce: o.coalesce,
                down_piece: o.down_piece_size(),
                down_window: o.down_window.max(1),
                up_store: o.up_store,
                idle: o.idle_timeout,
                gone_memory: o.gone_memory,
                max_carriers: o.max_carriers,
            },
            _memory: memory,
            state: Mutex::new(State {
                last_request: Some(listener.adapter().clock_domain().now()),
                ..State::default()
            }),
            changed: Notify::new(),
            ended: Notify::new(),
        }
    }

    /// What a carrier may hold, charged to the listener as it is made.
    fn space(o: &ExchangeOptions) -> u64 {
        // UP payload roots own their grants. Keep room for the queue and
        // tree entries, including an out-of-order run moved into the queue.
        let up = (o.up_store as u64)
            .saturating_mul(4)
            .saturating_add(4 * PIECE_COST as u64);
        let down = (o.down_piece_size() as u64)
            .saturating_mul(2)
            .saturating_add(2 * PIECE_COST as u64)
            .saturating_mul(o.down_window.max(1).saturating_add(2));
        up.saturating_add(down)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Releases the lock, then wakes and retires as `fx` says.
    fn apply(&self, mut st: MutexGuard<'_, State>, mut fx: Effects) {
        if !st.retired && !st.failed && st.complete() {
            fx.retire = true;
        }
        if fx.retire {
            if st.retired {
                fx.retire = false;
            }
            st.retired = true;
        }
        drop(st);
        for w in [fx.reader, fx.writer].into_iter().flatten() {
            w.wake();
        }
        if fx.changed {
            self.changed.notify_waiters();
        }
        if fx.retire {
            self.ended.notify_one();
            if let Some(server) = self.server.upgrade() {
                let mut t = lock(&server.table);
                if t.live
                    .get(&self.cid)
                    .is_some_and(|c| std::ptr::eq(&raw const **c, self))
                {
                    t.live.remove(&self.cid);
                }
                t.remember(
                    self.cid,
                    self.clock.now(),
                    self.limits.gone_memory,
                    self.limits.max_carriers,
                );
            }
        }
    }

    fn fail(&self) {
        let mut st = self.lock();
        let fx = st.fail();
        self.apply(st, fx);
    }

    /// Processes an authentic request of `kind`.
    async fn request(&self, kind: Kind, req: &Header, data: &Bytes) -> Answer {
        let now = self.clock.now();
        match self.request_now(kind, req, data, now) {
            Ok(a) => a,
            Err((n, ticket)) => self.hold(n, ticket, now + self.limits.hold).await,
        }
    }

    /// Processes a request as far as it can be at once; a DOWN request to
    /// hold is returned as its number and ticket.
    fn request_now(
        &self,
        kind: Kind,
        req: &Header,
        data: &Bytes,
        now: Instant,
    ) -> Result<Answer, (u64, u64)> {
        let mut st = self.lock();
        if st.failed {
            return Ok(Answer::flags(GONE));
        }
        st.last_request = Some(now);
        if st
            .take_ack(
                req.ack,
                (kind == Kind::Down).then_some(req.seq),
                now,
                &self.limits,
            )
            .is_err()
        {
            let fx = st.fail();
            self.apply(st, fx);
            return Ok(Answer::flags(GONE));
        }
        // An ACK on either kind of request, or seeing a second slot,
        // can make a held DOWN ready before its timer expires.
        let apply = |st: MutexGuard<'_, State>, mut fx: Effects| {
            fx.changed |=
                st.held.contains_key(&st.contig) && st.ready(st.contig, now, &self.limits);
            self.apply(st, fx);
        };
        match kind {
            Kind::Close => {
                // Complete when its Down Ack passed the downlink FIN and
                // the uplink FIN reached zmux; otherwise an abort.
                let fx = if st.complete() {
                    Effects::default()
                } else {
                    st.fail()
                };
                apply(st, fx);
                Ok(Answer::flags(0))
            }
            Kind::Up => {
                if let Ok((a, fx)) = st.up(req.seq, req.flags & REQ_FIN != 0, data, &self.limits) {
                    apply(st, fx);
                    Ok(a)
                } else {
                    let fx = st.fail();
                    apply(st, fx);
                    Ok(Answer::flags(GONE))
                }
            }
            Kind::Down => {
                let n = req.seq;
                if n < st.ack {
                    apply(st, Effects::default());
                    return Ok(Answer::flags(BUSY));
                }
                if let Some(p) = st.pieces.get_mut(&n) {
                    p.sent = None;
                    let a = piece_answer(p);
                    apply(st, Effects::default());
                    return Ok(a);
                }
                if n - st.ack >= self.limits.down_window {
                    apply(st, Effects::default());
                    return Ok(Answer::flags(BUSY));
                }
                st.tickets += 1;
                let ticket = st.tickets;
                // A newer repetition displaces the older one, which is
                // answered BUSY.
                let displaced = st.held.insert(n, ticket).is_some();
                apply(
                    st,
                    Effects {
                        changed: displaced,
                        ..Effects::default()
                    },
                );
                Err((n, ticket))
            }
        }
    }

    /// Holds DOWN request `n` until it can be answered, at most until
    /// `deadline`.
    async fn hold(&self, n: u64, ticket: u64, deadline: Instant) -> Answer {
        let _held = Held {
            carrier: self,
            n,
            ticket,
        };
        loop {
            let notified = self.changed.notified();
            let mut notified = std::pin::pin!(notified);
            notified.as_mut().enable();
            let step = {
                let mut st = self.lock();
                let (step, fx) = st.down_step(n, ticket, self.clock.now(), deadline, &self.limits);
                self.apply(st, fx);
                step
            };
            match step {
                Step::Answer(a) => return a,
                Step::Wait(at) => {
                    tokio::select! {
                        () = notified => {}
                        () = self.clock.sleep_until(Some(at)) => {}
                    }
                }
            }
        }
    }

    /// Fails the carrier after the idle timeout without a request; one that
    /// zmux finished in both directions ends without a failure.
    async fn watch_idle(self: Arc<Self>) {
        loop {
            let at = {
                let st = self.lock();
                if st.retired {
                    return;
                }
                st.last_request.unwrap_or_else(|| self.clock.now()) + self.limits.idle
            };
            tokio::select! {
                () = self.ended.notified() => {}
                () = self.clock.sleep_until(Some(at)) => {}
            }
            let mut st = self.lock();
            if st.retired {
                return;
            }
            if st
                .last_request
                .is_some_and(|t| t + self.limits.idle <= self.clock.now())
            {
                let fx = if st.up_eof() && st.down_fin.is_some() {
                    Effects {
                        retire: true,
                        ..Effects::default()
                    }
                } else {
                    st.fail()
                };
                self.apply(st, fx);
                return;
            }
        }
    }
}

/// The uplink as zmux reads it.
struct UpReader(Arc<Carrier>);

impl AsyncRead for UpReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let c = &self.0;
        let mut st = c.lock();
        if st.queue.is_empty() {
            if st.failed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "exchange carrier failed",
                )));
            }
            if st.up_eof() {
                return Poll::Ready(Ok(()));
            }
            st.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        while buf.remaining() > 0 {
            let Some(front) = st.queue.front_mut() else {
                break;
            };
            let n = front.len().min(buf.remaining());
            buf.put_slice(&front[..n]);
            front.advance(n);
            let empty = front.is_empty();
            st.queue_bytes -= n;
            if empty {
                st.queue.pop_front();
                st.queue_bytes -= PIECE_COST;
            }
        }
        c.apply(st, Effects::default());
        Poll::Ready(Ok(()))
    }
}

impl Drop for UpReader {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.reader_gone = true;
        st.queue.clear();
        st.queue_bytes = 0;
        self.0.apply(st, Effects::default());
    }
}

/// The downlink as zmux writes it.
struct DownWriter(Arc<Carrier>);

impl AsyncWrite for DownWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let c = &self.0;
        let mut st = c.lock();
        if st.failed || st.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if st.pending.is_empty() {
            let now = c.clock.now();
            st.pending_limit = st.sizing.size(c.limits.down_piece, now);
            st.pending_since = Some(now);
        }
        let room = st.pending_limit - st.pending.len();
        if room == 0 {
            st.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        st.sizing.offered(buf.len());
        let n = room.min(buf.len());

        st.pending.extend_from_slice(&buf[..n]);
        let fx = Effects {
            changed: !st.held.is_empty(),
            ..Effects::default()
        };
        c.apply(st, fx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let c = &self.0;
        let mut st = c.lock();
        if st.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        st.write_closed = true;
        c.apply(
            st,
            Effects {
                changed: true,
                ..Effects::default()
            },
        );
        Poll::Ready(Ok(()))
    }
}

impl Drop for DownWriter {
    fn drop(&mut self) {
        // zmux shuts a sending half down before it drops it gracefully.
        let mut st = self.0.lock();
        let fx = if st.write_closed {
            Effects::default()
        } else {
            st.fail()
        };
        self.0.apply(st, fx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PairField;
    use crate::body::collect;
    use http::StatusCode;
    use std::sync::atomic::Ordering;
    use wire::{Outgoing, Response};
    use zmux::__private::atomic::AtomicU64;

    static NONCES: AtomicU64 = AtomicU64::new(1);

    fn server(o: ExchangeOptions) -> (Listener, ExchangeServer) {
        let listener = Listener::new(zmux::Config::default(), zmux::ListenerConfig::default())
            .expect("valid listener configuration");
        let server = ExchangeServer::new(&listener, o.with_psk(*b"test PSK")).unwrap();
        (listener, server)
    }

    /// A request of carrier `cid` with this Time and Nonce, and its body.
    fn request(
        cid: &CarrierId,
        kind: impl Into<u8>,
        flags: u8,
        seq: u64,
        time: u32,
        nonce: [u8; 8],
        data: &[u8],
    ) -> (Outgoing, Request<PipeBody>) {
        let key = Key::new(b"test PSK", cid);
        let out = Outgoing::new(&key, cid, kind, flags, seq, 0, time, nonce, data);
        let mut body = BytesMut::from(&out.header[..]);
        body.extend_from_slice(data);
        body.extend_from_slice(&out.data_mac);
        let req = Request::post("/zmux/exchange")
            .header(header::CONTENT_LENGTH, body.len())
            .body(PipeBody::full(body.freeze()))
            .unwrap();
        (out, req)
    }

    /// Sends one request of carrier `cid` and returns its verified
    /// response.
    async fn send(
        server: &ExchangeServer,
        cid: &CarrierId,
        kind: impl Into<u8> + Copy,
        flags: u8,
        seq: u64,
        data: &'static [u8],
    ) -> Response {
        let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let (out, req) = request(cid, kind, flags, seq, wire::unix_time(), nonce, data);
        let resp = server
            .handle(req, None, &PairField::default())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = collect(resp.into_body(), 1 << 20).await.unwrap().unwrap();
        let r = Response::parse(body).unwrap();
        assert!(out.verifies(&Key::new(b"test PSK", cid), cid, kind, &r));
        r
    }

    /// The bytes of a body handed back.
    fn fallback<B>(unhandled: Unhandled<B>) -> Request<ReplayBody<B>> {
        let Unhandled::Fallback(req) = unhandled else {
            panic!("expected HTTP fallback")
        };
        *req
    }
    async fn replayed(back: Unhandled<PipeBody>) -> Bytes {
        collect(fallback(back).into_body(), 4 << 20)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    // Discarding a response without a header receipt closes the pending takeover.
    async fn a_new_exchange_routes_fallback_and_takeover_once() {
        use tokio::io::AsyncReadExt;
        for verdict in ["fallback", "takeover", "discard"] {
            let mut limits = zmux::ListenerConfig::default();
            limits.admission = Some(zmux::Admission::new(0, move |_, _| {
                if verdict == "fallback" {
                    zmux::AdmissionVerdict::fallback()
                } else {
                    zmux::AdmissionVerdict::takeover()
                }
            }));
            let (sent, mut host) = tokio::sync::mpsc::unbounded_channel();
            limits.fallback = Some(zmux::Fallback::new(move |taken| {
                let sent = sent.clone();
                async move {
                    let mut payload = [0; 5];
                    taken
                        .into_pipe()
                        .into_stream()
                        .read_exact(&mut payload)
                        .await
                        .unwrap();
                    sent.send(payload).unwrap();
                }
            }));
            let listener = Listener::new(zmux::Config::default(), limits).unwrap();
            let server =
                ExchangeServer::new(&listener, ExchangeOptions::default().with_psk(*b"test PSK"))
                    .unwrap();
            let cid = [17; 16];
            let (out, req) = request(&cid, Kind::Up, 0, 0, wire::unix_time(), [9; 8], b"hello");
            let result = server.handle(req, None, &PairField::default()).await;
            if verdict == "fallback" {
                let expected = [&out.header[..], &b"hello"[..], &out.data_mac[..]].concat();
                assert_eq!(replayed(result.unwrap_err()).await, expected);
            } else {
                let mut resp = result.unwrap();
                assert!(host.try_recv().is_err());
                if verdict == "takeover" {
                    resp.body_mut().response_head_flushed();
                    assert_eq!(host.recv().await.unwrap(), *b"hello");
                } else {
                    drop(resp);
                    while !lock(&server.inner.table).live.is_empty() {
                        tokio::task::yield_now().await;
                    }
                    assert!(host.try_recv().is_err());
                }
            }
            let counts = listener.stats().admission;
            assert_eq!(counts.takeover, u64::from(verdict == "takeover"));
            assert_eq!(counts.fallback, u64::from(verdict == "fallback"));
        }
    }

    /// Only an exchange request as the endpoint classifies it is served: a
    /// POST with a pairing token is an uplink, not an exchange request,
    /// and goes back to the host with its body untouched.
    #[tokio::test]
    async fn requests_of_another_class_go_back_to_the_host() {
        let (listener, server) = server(ExchangeOptions::default());
        let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let (_, req) = request(&[9; 16], Kind::Up, 0, 0, wire::unix_time(), nonce, b"x");
        let (mut parts, body) = req.into_parts();
        parts.headers.insert(
            zmux::adapter::PAIR_HEADER,
            http::HeaderValue::from_static("x"),
        );
        let back = server
            .handle(
                Request::from_parts(parts, body),
                None,
                &PairField::default(),
            )
            .await
            .expect_err("not an exchange request");
        assert!(!replayed(back).await.is_empty());
        assert_eq!(server.carriers(), 0);
        listener.close();
    }

    /// An authentic request that breaks the request rules fails its
    /// carrier and is answered GONE, as is every later request of that
    /// carrier; one of an unknown carrier creates nothing.
    #[tokio::test]
    async fn invalid_authentic_requests_fail_the_carrier() {
        let (listener, server) = server(ExchangeOptions::default());
        let cid = [7; 16];
        assert_eq!(send(&server, &cid, Kind::Up, 0, 0, b"x").await.flags, 0);
        assert_eq!(server.carriers(), 1);
        // A DOWN request with data is over the limit of its kind: not
        // authenticated, handed back, and the carrier goes on.
        let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let (_, req) = request(&cid, Kind::Down, 0, 0, wire::unix_time(), nonce, b"x");
        assert!(
            server
                .handle(req, None, &PairField::default())
                .await
                .is_err()
        );
        assert_eq!(server.carriers(), 1);
        // A DOWN request with a reserved flag.
        assert_eq!(
            send(&server, &cid, Kind::Down, 0x01, 0, b"").await.flags,
            GONE
        );
        assert_eq!(server.carriers(), 0);
        assert_eq!(send(&server, &cid, Kind::Up, 0, 1, b"y").await.flags, GONE);
        // A reserved UP flag, for a carrier the server does not know.
        let other = [8; 16];
        assert_eq!(
            send(&server, &other, Kind::Up, 0x02, 0, b"x").await.flags,
            GONE
        );
        assert_eq!(server.carriers(), 0);
        listener.close();
    }

    /// Out-of-order UP pieces count `PIECE_COST` each against the uplink
    /// store, so empty ones are bounded too; the piece the carrier waits for
    /// is still taken.
    #[tokio::test]
    async fn empty_out_of_order_pieces_are_bounded() {
        let (listener, server) = server(ExchangeOptions {
            up_store: 3 * PIECE_COST + 1,
            ..ExchangeOptions::default()
        });
        let cid = [5; 16];
        for n in 1..=3 {
            assert_eq!(send(&server, &cid, Kind::Up, 0, n, b"").await.flags, 0);
        }
        assert_eq!(send(&server, &cid, Kind::Up, 0, 4, b"").await.flags, BUSY);
        assert_eq!(send(&server, &cid, Kind::Up, 0, 0, b"").await.flags, 0);
        assert_eq!(send(&server, &cid, Kind::Up, 0, 4, b"").await.flags, 0);
        listener.close();
    }

    /// Every request takes a place under the listener's limit of pending
    /// carriers when it arrives: a new carrier keeps its place until it
    /// enters a session, a request of a known carrier gives it back once
    /// authenticated, and a request that finds none is handed back with
    /// nothing read.
    #[tokio::test]
    async fn requests_take_a_pending_place() {
        let mut limits = zmux::ListenerConfig::default();
        limits.limits.max_pending = Some(2);
        let listener =
            Listener::new(zmux::Config::default(), limits).expect("valid listener configuration");
        let server =
            ExchangeServer::new(&listener, ExchangeOptions::default().with_psk(*b"test PSK"))
                .unwrap();
        // A carrier holds one place; its own requests pass through the
        // other, again and again.
        assert_eq!(send(&server, &[1; 16], Kind::Up, 0, 1, b"").await.flags, 0);
        for n in 2..5 {
            assert_eq!(send(&server, &[1; 16], Kind::Up, 0, n, b"").await.flags, 0);
        }
        assert_eq!(server.carriers(), 1);
        // A second carrier takes the other place.
        assert_eq!(send(&server, &[2; 16], Kind::Up, 0, 1, b"").await.flags, 0);
        assert_eq!(server.carriers(), 2);
        // No place left: 503 without a body, the body unread, not handed
        // back.
        let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let (_, req) = request(&[3; 16], Kind::Up, 0, 0, wire::unix_time(), nonce, b"x");
        assert_unread_503(&server, req, None).await;
        assert_eq!(server.carriers(), 2);
        listener.close();
    }

    /// A body that records whether it was read.
    struct Watched(PipeBody, Arc<std::sync::atomic::AtomicBool>);

    impl http_body::Body for Watched {
        type Data = <PipeBody as http_body::Body>::Data;
        type Error = <PipeBody as http_body::Body>::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            self.1.store(true, Ordering::Relaxed);
            Pin::new(&mut self.0).poll_frame(cx)
        }
    }

    /// `req` is answered 503 with an empty body, without a byte of its
    /// body read and without being handed back.
    async fn assert_unread_503(
        server: &ExchangeServer,
        req: Request<PipeBody>,
        peer: Option<SocketAddr>,
    ) {
        let read = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let req = req.map(|b| Watched(b, read.clone()));
        let resp = server
            .handle(req, peer, &PairField::default())
            .await
            .unwrap_or_else(|_| panic!("handed back"));
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            collect(resp.into_body(), 1 << 10)
                .await
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert!(!read.load(Ordering::Relaxed), "the body was read");
    }

    /// What [`Carrier::new`] takes of `listener`.
    fn reserved(listener: &Listener, o: &ExchangeOptions) -> MemoryCharge {
        let space = Carrier::space(o);
        listener.adapter().reserve_memory(space).unwrap()
    }

    /// Too little memory for a new carrier's request, or for the carrier,
    /// refuses it at a limit.
    #[tokio::test]
    async fn a_carrier_without_memory_is_refused() {
        let options = ExchangeOptions::default().with_psk(*b"test PSK");
        for admit in [false, true] {
            for budget in [1, Carrier::space(&options)] {
                let mut limits = zmux::ListenerConfig::default();
                limits.memory_budget = Some(zmux::MemoryBudget::new(Some(budget)));
                if admit {
                    limits.admission = Some(zmux::Admission::new(0, |_, _| {
                        zmux::AdmissionVerdict::accept(0)
                    }));
                }
                let listener = Listener::new(zmux::Config::default(), limits).unwrap();
                let server = ExchangeServer::new(&listener, options.clone()).unwrap();
                let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
                let (_, req) = request(&[2; 16], Kind::Up, 0, 0, wire::unix_time(), nonce, b"x");
                if budget == 1 {
                    assert_unread_503(&server, req, None).await;
                } else {
                    let answer = server.handle(req, None, &PairField::default()).await;
                    drop(answer.unwrap_or_else(|_| panic!("handed back")));
                }
                assert_eq!(server.carriers(), 0);
                let s = listener.stats();
                let a = &s.admission;
                assert_eq!(
                    (s.refused, s.setup_failures, a.handshake_failed, a.closed),
                    (1, 0, 0, 0),
                    "{admit}, {budget}"
                );
                assert!(listener.adapter().reserve_memory(1).is_ok());
            }
        }
    }

    #[tokio::test]
    async fn a_slice_keeps_its_full_workspace_reserved() {
        let mut limits = zmux::ListenerConfig::default();
        limits.memory_budget = Some(zmux::MemoryBudget::new(Some(128)));
        let listener = Listener::new(zmux::Config::default(), limits).unwrap();
        let adapter = listener.adapter();
        let bytes = held_bytes(
            Bytes::from_static(b"abc"),
            adapter.reserve_memory(128).unwrap(),
        );
        let slice = bytes.slice(..1);
        drop(bytes);
        assert_eq!(slice.as_ref(), b"a");
        assert!(adapter.reserve_memory(1).is_err());
        drop(slice);
        assert!(adapter.reserve_memory(128).is_ok());
    }

    /// A request that finds no free slot of the listener, its source
    /// holding them all, is answered 503.
    #[tokio::test]
    async fn no_global_slot_is_503() {
        let mut limits = zmux::ListenerConfig::default();
        limits.limits.max_pending = Some(1);
        let listener =
            Listener::new(zmux::Config::default(), limits).expect("valid listener configuration");
        let server =
            ExchangeServer::new(&listener, ExchangeOptions::default().with_psk(*b"test PSK"))
                .unwrap();
        // A new carrier keeps the one slot.
        assert_eq!(send(&server, &[1; 16], Kind::Up, 0, 0, b"").await.flags, 0);
        let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let (_, req) = request(&[2; 16], Kind::Up, 0, 0, wire::unix_time(), nonce, b"x");
        assert_unread_503(&server, req, None).await;
        assert_eq!(server.carriers(), 1);
        listener.close();
    }

    /// A request that loses its slot to another source while its header is
    /// still to come is answered 503 too, and is not handed back.
    #[tokio::test]
    async fn a_displaced_request_is_503() {
        let mut limits = zmux::ListenerConfig::default();
        limits.limits.max_pending = Some(2);
        let listener =
            Listener::new(zmux::Config::default(), limits).expect("valid listener configuration");
        let server =
            ExchangeServer::new(&listener, ExchangeOptions::default().with_psk(*b"test PSK"))
                .unwrap();
        let (slow, fast) = (
            SocketAddr::from(([192, 0, 2, 1], 1)),
            SocketAddr::from(([192, 0, 2, 2], 1)),
        );
        let mut senders = Vec::new();
        let mut waiting = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let (tx, body) = tokio::sync::mpsc::channel::<Bytes>(1);
            senders.push(tx);
            let req = Request::post("/zmux/exchange")
                .header(header::CONTENT_LENGTH, REQUEST_OVERHEAD)
                .body(Chan(body))
                .unwrap();
            let server = server.clone();
            waiting
                .spawn(async move { server.handle(req, Some(slow), &PairField::default()).await });
        }
        tokio::task::yield_now().await;
        let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let (_, req) = request(&[2; 16], Kind::Up, 0, 0, wire::unix_time(), nonce, b"x");
        let other = server.handle(req, Some(fast), &PairField::default()).await;
        assert_eq!(
            other.unwrap_or_else(|_| panic!("handed back")).status(),
            StatusCode::OK
        );
        let lost = waiting.join_next().await.unwrap().unwrap();
        assert_eq!(
            lost.unwrap_or_else(|_| panic!("handed back")).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(waiting.try_join_next().is_none());
        drop(senders);
        listener.close();
    }

    /// A closed listener holds no slot but authenticates: an
    /// authenticated request of an unknown carrier is answered GONE and
    /// creates nothing; one that is not authenticated is handed back.
    #[tokio::test]
    async fn a_closed_listener_answers_gone() {
        let (listener, server) = server(ExchangeOptions::default());
        listener.close();
        assert!(listener.adapter().is_closed());
        for kind in [Kind::Up, Kind::Down] {
            assert_eq!(send(&server, &[1; 16], kind, 0, 0, b"").await.flags, GONE);
        }
        assert_eq!(server.carriers(), 0);
        let (_, req) = request(&[1; 16], Kind::Up, 0, 0, 0, [1; 8], b"a");
        assert!(
            server
                .handle(req, None, &PairField::default())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn completion_waits_for_the_last_exchange_acknowledgement() {
        let options = ExchangeOptions::default().with_psk(*b"test PSK");
        let (listener, exchange) = server(options.clone());
        let socket = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let (entered, seen) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let gate = Arc::new(Mutex::new(Some((entered, wait))));
        let srv = exchange.clone();
        let task = tokio::spawn(async move {
            while let Ok((io, _)) = socket.accept().await {
                let srv = srv.clone();
                let gate = gate.clone();
                tokio::spawn(async move {
                    let service =
                        hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let srv = srv.clone();
                            let gate = gate.clone();
                            async move {
                                let (parts, body) = req.into_parts();
                                let bytes = collect(body, 2 << 20).await.unwrap().unwrap();
                                let header =
                                    srv.inner.header(&bytes[..srv.inner.header_len]).unwrap();
                                if header.valid_kind(&[]) == Some(Kind::Close) {
                                    let hold = lock(&gate).take();
                                    if let Some((entered, wait)) = hold {
                                        entered.send(()).unwrap();
                                        wait.await.unwrap();
                                    }
                                }
                                let req = Request::from_parts(parts, PipeBody::full(bytes));
                                let response = srv
                                    .handle(req, None, &PairField::default())
                                    .await
                                    .unwrap_or_else(|_| panic!("exchange request"));
                                Ok::<_, std::convert::Infallible>(response)
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(io), service)
                        .await;
                });
            }
        });
        let client = async {
            let pipe = crate::dial_exchange(&addr.to_string(), &options)
                .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
            zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await
        }
        .await
        .unwrap();
        let session = listener.accept().await.unwrap();
        let client_pipe = client.pipe(zmux::PipeId::new(0)).unwrap();
        let server_pipe = session.pipe(zmux::PipeId::new(0)).unwrap();
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
        tokio::time::timeout(Duration::from_secs(8), seen)
            .await
            .unwrap()
            .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            std::pin::pin!(client_pipe.closed())
                .as_mut()
                .poll(&mut cx)
                .is_pending()
        );
        release.send(()).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), client_pipe.closed())
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), server_pipe.closed())
            .await
            .unwrap();
        assert_eq!(exchange.carriers(), 0);
        task.abort();
    }

    /// A request that arrived while the listener was open, whose carrier
    /// the listener refuses because it closed before the carrier was
    /// created, is answered BUSY and leaves no state.
    #[tokio::test]
    async fn closed_after_arrival_is_busy() {
        let (listener, server) = server(ExchangeOptions::default());
        let cid = [2; 16];
        let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let (out, req) = request(&cid, Kind::Up, 0, 0, wire::unix_time(), nonce, b"x");
        let full = collect(req.into_body(), 1 << 10).await.unwrap().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(2);
        let req = Request::post("/zmux/exchange")
            .header(header::CONTENT_LENGTH, full.len())
            .body(Chan(rx))
            .unwrap();
        tx.send(full.slice(..HEADER_LEN)).await.unwrap();
        let task = tokio::spawn({
            let server = server.clone();
            async move { server.handle(req, None, &PairField::default()).await }
        });
        // Authenticated with its slot; the listener closes before the rest.
        while tx.capacity() < 2 {
            tokio::task::yield_now().await;
        }
        listener.close();
        tx.send(full.slice(HEADER_LEN..)).await.unwrap();
        let resp = task
            .await
            .unwrap()
            .unwrap_or_else(|_| panic!("handed back"));
        assert_eq!(resp.status(), StatusCode::OK);
        let body = collect(resp.into_body(), 1 << 10).await.unwrap().unwrap();
        let r = Response::parse(body).unwrap();
        assert!(out.verifies(&Key::new(b"test PSK", &cid), &cid, Kind::Up, &r));
        assert_eq!(r.flags, BUSY);
        assert_eq!(server.carriers(), 0);
    }

    /// A request body in pieces sent through a channel.
    struct Chan(tokio::sync::mpsc::Receiver<Bytes>);

    impl http_body::Body for Chan {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            self.0
                .poll_recv(cx)
                .map(|d| d.map(|d| Ok(http_body::Frame::data(d))))
        }
    }

    /// After authentication, a body that ends early or arrives late, as
    /// one whose Data MAC fails, is answered 400 with an empty body and
    /// changes nothing: the carrier still waits for that piece.
    #[tokio::test]
    async fn failures_after_authentication_are_400() {
        let wait = Duration::from_secs(65);
        let (clock, domain) = crate::test_clock::ManualClock::domain(Duration::from_secs(120));
        let mut timers = clock.registrations();
        let mut limits = zmux::ListenerConfig::default();
        limits.limits.handshake_timeout = Some(wait);
        let mut config = zmux::Config::default();
        config.runtime.clock_domain = domain.clone();
        let listener = Listener::new(config, limits).expect("valid listener configuration");
        let server =
            ExchangeServer::new(&listener, ExchangeOptions::default().with_psk(*b"test PSK"))
                .unwrap();
        let cid = [3; 16];
        assert_eq!(send(&server, &cid, Kind::Up, 0, 0, b"a").await.flags, 0);
        for late in [false, true] {
            let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            let (_, req) = request(&cid, Kind::Up, REQ_FIN, 1, wire::unix_time(), nonce, b"b");
            let full = collect(req.into_body(), 1 << 10).await.unwrap().unwrap();
            let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
            tx.send(full.slice(..full.len() - 1)).await.unwrap();
            // Ends early: the sender is gone. Late: it stays.
            let keep = late.then_some(tx);
            let req = Request::post("/zmux/exchange")
                .header(header::CONTENT_LENGTH, full.len())
                .body(Chan(rx))
                .unwrap();
            let pair = PairField::default();
            let mut handle = std::pin::pin!(server.handle(req, None, &pair));
            if late {
                tokio::time::timeout(Duration::from_secs(30), async {
                    let deadline = domain.now() + wait;
                    assert!(
                        std::future::poll_fn(|cx| Poll::Ready(
                            handle.as_mut().poll(cx).is_pending()
                        ))
                        .await
                    );
                    while timers.recv().await.unwrap() != deadline {}
                    clock.advance(wait);
                })
                .await
                .unwrap();
            }
            let resp = handle.await.unwrap_or_else(|_| panic!("handed back"));
            drop(keep);
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "late {late}");
            assert!(
                collect(resp.into_body(), 1 << 10)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_empty()
            );
        }
        // Nothing changed: piece 1 is taken now, with its FIN, and a piece
        // above it still fails the carrier.
        assert_eq!(
            send(&server, &cid, Kind::Up, REQ_FIN, 1, b"b").await.flags,
            0
        );
        assert_eq!(server.carriers(), 1);
        assert_eq!(send(&server, &cid, Kind::Up, 0, 2, b"").await.flags, GONE);
        listener.close();
    }

    /// A Kind the binding does not define has a Data limit of 0: with Data
    /// it is not authenticated and is handed back; without, it is
    /// authenticated, malformed, fails its carrier and is answered GONE.
    #[tokio::test]
    async fn an_undefined_kind_is_malformed() {
        let (listener, server) = server(ExchangeOptions::default());
        let cid = [6; 16];
        assert_eq!(send(&server, &cid, Kind::Up, 0, 0, b"a").await.flags, 0);
        let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let (_, req) = request(&cid, 9u8, 0, 0, wire::unix_time(), nonce, b"x");
        assert!(
            server
                .handle(req, None, &PairField::default())
                .await
                .is_err()
        );
        assert_eq!(server.carriers(), 1);
        assert_eq!(send(&server, &cid, 9u8, 0, 0, b"").await.flags, GONE);
        assert_eq!(server.carriers(), 0);
        // A carrier the server does not know: nothing is created.
        assert_eq!(send(&server, &[7; 16], 0u8, 0, 0, b"").await.flags, GONE);
        assert_eq!(server.carriers(), 0);
        listener.close();
    }

    /// An authenticated request whose body does not complete, or whose
    /// Data MAC does not verify, is answered with no result and creates
    /// nothing; its place is given back.
    #[tokio::test]
    async fn a_failed_data_mac_creates_nothing() {
        let mut limits = zmux::ListenerConfig::default();
        limits.limits.max_pending = Some(2);
        let listener =
            Listener::new(zmux::Config::default(), limits).expect("valid listener configuration");
        let server =
            ExchangeServer::new(&listener, ExchangeOptions::default().with_psk(*b"test PSK"))
                .unwrap();
        for _ in 0..3 {
            let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            let (_, req) = request(&[6; 16], Kind::Up, 0, 0, wire::unix_time(), nonce, b"abc");
            let (parts, body) = req.into_parts();
            let mut bytes = BytesMut::from(&collect(body, 1 << 10).await.unwrap().unwrap()[..]);
            bytes[HEADER_LEN] ^= 1;
            let req = Request::from_parts(parts, PipeBody::full(bytes.freeze()));
            let resp = server
                .handle(req, None, &PairField::default())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_eq!(server.carriers(), 0);
        }
        // The places were given back, not counted as failed setups.
        assert_eq!(listener.stats().setup_failures, 0);
        listener.close();
    }

    /// A new carrier beyond `max_carriers` is answered BUSY and gives its
    /// place back: no failed setup is counted.
    #[tokio::test]
    async fn busy_beyond_max_carriers_counts_no_failure() {
        let (listener, server) = server(ExchangeOptions {
            max_carriers: Some(1),
            ..ExchangeOptions::default()
        });
        assert_eq!(
            send(&server, &[10; 16], Kind::Up, 0, 0, b"a").await.flags,
            0
        );
        assert_eq!(
            send(&server, &[11; 16], Kind::Up, 0, 0, b"a").await.flags,
            BUSY
        );
        assert_eq!(server.carriers(), 1);
        assert_eq!(listener.stats().setup_failures, 0);
        listener.close();
    }

    /// The server reads the authentication header and nothing more before
    /// it authenticates: a request whose header does not arrive within the
    /// first-record timeout is handed back with what arrived.
    #[tokio::test]
    async fn a_late_header_is_handed_back() {
        let wait = Duration::from_secs(60);
        let (clock, domain) = crate::test_clock::ManualClock::domain(Duration::from_secs(120));
        let mut timers = clock.registrations();
        let deadline = domain.now() + wait;
        let mut limits = zmux::ListenerConfig::default();
        limits.limits.first_record_timeout = wait;
        let mut config = zmux::Config::default();
        config.runtime.clock_domain = domain;
        let listener = Listener::new(config, limits).expect("valid listener configuration");
        let server =
            ExchangeServer::new(&listener, ExchangeOptions::default().with_psk(*b"test PSK"))
                .unwrap();
        let (tx, body) = tokio::sync::mpsc::channel::<Bytes>(1);
        let req = Request::post("/zmux/exchange")
            .header(header::CONTENT_LENGTH, REQUEST_OVERHEAD)
            .body(Chan(body))
            .unwrap();
        tx.send(Bytes::from_static(&[0; 10])).await.unwrap();
        let back = tokio::time::timeout(Duration::from_secs(30), async {
            let pair = PairField::default();
            let mut handle = std::pin::pin!(server.handle(req, None, &pair));
            assert!(
                std::future::poll_fn(|cx| Poll::Ready(handle.as_mut().poll(cx).is_pending())).await
            );
            assert_eq!(timers.recv().await.unwrap(), deadline);
            clock.advance(wait);
            handle.await.unwrap_err()
        })
        .await
        .unwrap();
        let (front, rest) = fallback(back).into_body().into_parts();
        assert_eq!(front.len(), 10);
        assert!(rest.is_some());
        drop(tx);
        listener.close();
    }

    #[test]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the clock is reduced modulo 2^32 like a request's Time"
    )]
    fn time_window_arithmetic() {
        let now = 1_000_000;
        assert_eq!(within_window(now as u32, now, 60), Some(now));
        assert_eq!(within_window(now as u32 + 60, now, 60), Some(now + 60));
        assert_eq!(within_window(now as u32 - 60, now, 60), Some(now - 60));
        assert_eq!(within_window(now as u32 + 61, now, 60), None);
        assert_eq!(within_window(now as u32 - 61, now, 60), None);
        // Across 2^32: the clock just past it, the Time just before, and
        // the reverse.
        let now = 1 << 32;
        assert_eq!(within_window(u32::MAX - 9, now, 60), Some(now - 10));
        assert_eq!(within_window(u32::MAX - 60, now, 60), None);
        let now = (1 << 32) - 5;
        assert_eq!(within_window(20, now, 60), Some(now + 25));
        assert_eq!(within_window(56, now, 60), None);
        // A Time 2^31 away in either direction.
        assert_eq!(within_window(0x8000_0000, 0, 0x7fff_ffff), None);
        assert_eq!(
            within_window(0x8000_0000, 0, 0x8000_0000),
            Some(-0x8000_0000)
        );
    }

    /// A request whose Time is outside the window, ahead or behind, is
    /// handed back with its body and creates nothing.
    #[tokio::test]
    async fn requests_outside_the_window_are_handed_back() {
        let (listener, server) =
            server(ExchangeOptions::default().with_time_window(Duration::from_secs(30)));
        let now = wire::unix_time();
        for time in [now.wrapping_add(40), now.wrapping_sub(40)] {
            let (_, req) = request(
                &[1; 16],
                Kind::Up,
                0,
                0,
                time,
                [time.to_le_bytes()[0]; 8],
                b"hi",
            );
            let body = http_body::Body::size_hint(req.body()).exact().unwrap();
            let back = server
                .handle(req, None, &PairField::default())
                .await
                .unwrap_err();
            assert_eq!(replayed(back).await.len() as u64, body);
        }
        assert_eq!(server.carriers(), 0);
        let (_, req) = request(&[1; 16], Kind::Up, 0, 0, now.wrapping_add(5), [1; 8], b"hi");
        assert!(
            server
                .handle(req, None, &PairField::default())
                .await
                .is_ok()
        );
        listener.close();
    }

    #[tokio::test]
    async fn attachment_waits_for_an_authenticated_down_request_after_retirement() {
        let opts = ExchangeOptions::default().with_psk(*b"test PSK");
        let (listener, exchange) = server(opts.clone());
        let tcp = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = tcp.local_addr().unwrap().to_string();
        let serving = tokio::spawn(
            crate::Endpoint::new(
                listener.clone(),
                crate::Options::default().with_exchange(exchange.clone()),
            )
            .unwrap()
            .serve(tcp),
        );
        tokio::time::timeout(Duration::from_secs(8), async {
            let client = async {
                let pipe = crate::dial_exchange(&addr, &opts)
                    .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
                zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await
            }
            .await
            .unwrap();
            let session = listener.accept().await.unwrap();
            let pipe = session.pipe(zmux::PipeId::new(0)).unwrap();
            let cid = *lock(&exchange.inner.table).live.keys().next().unwrap();
            let nonce = NONCES.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            let (_, req) = request(&cid, Kind::Down, 0, 0, wire::unix_time(), nonce, b"");
            let all = collect(req.into_body(), 1024).await.unwrap().unwrap();
            let (tx, body) = tokio::sync::mpsc::channel(2);
            tx.send(all.slice(..HEADER_LEN)).await.unwrap();
            let req = Request::post("/zmux/exchange")
                .header(header::CONTENT_LENGTH, all.len())
                .body(Chan(body))
                .unwrap();
            let pair = PairField::default();
            let mut down = Box::pin(exchange.handle(req, None, &pair));
            // Parsed and authenticated, still waiting for the data MAC.
            assert!(
                down.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            let _ = client.close(zmux::VarInt::ZERO, b"").await;
            session.closed().await;
            while exchange.carriers() != 0 {
                tokio::task::yield_now().await;
            }
            assert!(lock(&exchange.inner.table).gone.contains_key(&cid));
            let mut closed = Box::pin(pipe.closed());
            assert!(
                closed
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(down);
            let _ = closed.await;
        })
        .await
        .unwrap();
        listener.close();
        serving.await.unwrap();
    }

    #[test]
    fn replay_identity_spans_timestamps_and_expiry_buckets() {
        let (_, server) = server(
            ExchangeOptions::default()
                .with_time_window(Duration::from_secs(60))
                .with_max_recorded(1),
        );
        let authenticate = |time, now, nonce| {
            let (out, _) = request(&[2; 16], Kind::Up, 0, 0, time, [nonce; 8], b"a");
            server
                .inner
                .authenticate(
                    &server.inner.header(&out.header).unwrap(),
                    REQUEST_OVERHEAD + 1,
                    now,
                )
                .is_some()
        };
        assert!(authenticate(1_000, 1_000, 9));
        assert!(!authenticate(1_030, 1_030, 9));
        assert!(!authenticate(985, 990, 9));
        assert!(!authenticate(1_030, 1_030, 8));
        assert!(authenticate(1_090, 1_090, 9));
    }

    #[test]
    fn zero_replay_window_records_only_the_current_wire_second() {
        let (_, server) = server(ExchangeOptions::default().with_time_window(Duration::ZERO));
        let authenticate = |time, now| {
            let (out, _) = request(&[2; 16], Kind::Up, 0, 0, time, [9; 8], b"a");
            server
                .inner
                .authenticate(
                    &server.inner.header(&out.header).unwrap(),
                    REQUEST_OVERHEAD + 1,
                    now,
                )
                .is_some()
        };
        let wrap = i64::from(u32::MAX) + 1;
        assert!(!authenticate(u32::MAX, wrap));
        assert!(authenticate(0, wrap));
        assert!(!authenticate(0, wrap));
        assert!(authenticate(1, wrap + 1));
    }

    /// A request repeated with the same (Carrier ID, Nonce) is handed back.
    #[tokio::test]
    async fn a_repeated_nonce_is_handed_back() {
        let (listener, server) = server(ExchangeOptions::default());
        let now = wire::unix_time();
        let (_, req) = request(&[2; 16], Kind::Up, 0, 0, now, [9; 8], b"a");
        assert!(
            server
                .handle(req, None, &PairField::default())
                .await
                .is_ok()
        );
        let (_, req) = request(&[2; 16], Kind::Up, 0, 0, now, [9; 8], b"a");
        let back = server
            .handle(req, None, &PairField::default())
            .await
            .unwrap_err();
        assert_eq!(replayed(back).await.len(), REQUEST_OVERHEAD + 1);
        // The same Nonce with another carrier is another pair.
        let (_, req) = request(&[3; 16], Kind::Up, 0, 0, now, [9; 8], b"a");
        assert!(
            server
                .handle(req, None, &PairField::default())
                .await
                .is_ok()
        );
        listener.close();
    }

    /// A request that finds the record full is handed back.
    #[tokio::test]
    async fn a_full_record_hands_requests_back() {
        let (listener, server) = server(ExchangeOptions::default().with_max_recorded(2));
        let now = wire::unix_time();
        for n in 0..3u8 {
            let (_, req) = request(&[4; 16], Kind::Up, 0, n.into(), now, [n; 8], b"a");
            assert_eq!(
                server
                    .handle(req, None, &PairField::default())
                    .await
                    .is_ok(),
                n < 2,
                "{n}"
            );
        }
        listener.close();
    }

    /// Requests that are not authenticated are all handed back the same
    /// way, with what was read of their bodies.
    #[tokio::test]
    async fn requests_not_authenticated_are_handed_back() {
        let (listener, server) = server(ExchangeOptions::default());
        // Not POST.
        let req = Request::get("/zmux/exchange")
            .body(PipeBody::empty())
            .unwrap();
        let back = server
            .handle(req, None, &PairField::default())
            .await
            .unwrap_err();
        let req = fallback(back);
        assert_eq!(req.method(), http::Method::GET);
        assert!(
            collect(req.into_body(), 1024)
                .await
                .unwrap()
                .unwrap()
                .is_empty()
        );
        // Without a Content-Length: nothing read.
        let req = Request::post("/zmux/exchange")
            .body(PipeBody::full(Bytes::from_static(b"body")))
            .unwrap();
        assert_eq!(
            &replayed(
                server
                    .handle(req, None, &PairField::default())
                    .await
                    .unwrap_err()
            )
            .await[..],
            b"body"
        );
        // Not a request, read whole.
        let req = Request::post("/zmux/exchange")
            .header(header::CONTENT_LENGTH, 4)
            .body(PipeBody::full(Bytes::from_static(b"body")))
            .unwrap();
        assert_eq!(
            &replayed(
                server
                    .handle(req, None, &PairField::default())
                    .await
                    .unwrap_err()
            )
            .await[..],
            b"body"
        );
        // A Header MAC that does not verify.
        let (_, req) = request(&[5; 16], Kind::Up, 0, 0, wire::unix_time(), [1; 8], b"a");
        let (parts, body) = req.into_parts();
        let mut bytes = BytesMut::from(&collect(body, 1 << 10).await.unwrap().unwrap()[..]);
        bytes[HEADER_LEN - 1] ^= 1;
        let sent = bytes.freeze();
        let req = Request::from_parts(parts, PipeBody::full(sent.clone()));
        assert_eq!(
            replayed(
                server
                    .handle(req, None, &PairField::default())
                    .await
                    .unwrap_err()
            )
            .await,
            sent
        );
        // Over the body limit: nothing read.
        let big = Bytes::from(vec![0; REQUEST_OVERHEAD + (1 << 20) + 1]);
        let req = Request::post("/zmux/exchange")
            .header(header::CONTENT_LENGTH, big.len())
            .body(PipeBody::full(big.clone()))
            .unwrap();
        assert_eq!(
            replayed(
                server
                    .handle(req, None, &PairField::default())
                    .await
                    .unwrap_err()
            )
            .await,
            big
        );
        assert_eq!(server.carriers(), 0);
        listener.close();
    }

    #[tokio::test]
    async fn idle_carrier_expires_on_listener_time() {
        let (clock, domain) = crate::test_clock::ManualClock::domain(Duration::ZERO);
        let mut timers = clock.registrations();
        let mut config = zmux::Config::default();
        config.runtime.clock_domain = domain.clone();
        let listener = Listener::new(config, zmux::ListenerConfig::default()).unwrap();
        let options = ExchangeOptions::default().with_psk(*b"test PSK");
        let cid = [3; 16];
        let carrier = Arc::new(Carrier::new(
            cid,
            Key::new(b"test PSK", &cid),
            Weak::new(),
            &options,
            (&listener, reserved(&listener, &options)),
        ));
        let idle = tokio::spawn(carrier.clone().watch_idle());
        assert_eq!(
            timers.recv().await.unwrap(),
            domain.now() + options.idle_timeout
        );
        clock.advance(options.idle_timeout);
        idle.await.unwrap();
        assert!(carrier.lock().failed);
    }

    #[test]
    fn cumulative_ack_uses_the_new_span_and_skips_repeats() {
        let limits = Limits {
            down_piece: 65536,
            down_window: 4,
            coalesce: Duration::from_millis(10),
            hold: Duration::ZERO,
            up_store: 0,
            idle: Duration::ZERO,
            gone_memory: Duration::ZERO,
            max_carriers: None,
        };
        let mut st = State::default();
        let sent = Instant::now();
        st.take_ack(0, Some(3), sent, &limits).unwrap();
        assert_eq!(st.slots, 4);
        for n in 0..4 {
            st.pending_limit = limits.down_piece;
            st.pending
                .resize(if n == 0 { 1 } else { limits.down_piece }, 1);
            let (piece, _) = st.assign(n, sent);
            assert_eq!(piece.partial, n == 0);
        }
        st.held.insert(1, 1);
        let (step, _) = st.down_step(1, 1, sent, sent, &limits);
        assert!(matches!(step, Step::Answer(_)));
        assert!(st.pieces[&1].sent.is_none());
        let now = sent + Duration::from_millis(1);
        st.take_ack(2, None, now, &limits).unwrap();
        assert_eq!(st.slots, 2);
        assert_eq!(st.sizing.size(limits.down_piece, now), limits.down_piece);
        let now = sent + Duration::from_millis(101);
        st.take_ack(4, Some(4), now, &limits).unwrap();
        assert!(st.pieces.is_empty());
        assert_eq!(st.slots, 1);
        assert_eq!(st.sizing.size(limits.down_piece, now), 32768);
        st.take_ack(4, Some(8), now, &limits).unwrap();
        assert_eq!(st.slots, 1);
        st.take_ack(4, Some(7), now, &limits).unwrap();
        st.take_ack(3, Some(4), now, &limits).unwrap();
        assert_eq!(st.slots, 4);
    }

    /// The downlink's count follows the bytes zmux wrote that no piece
    /// holds: it grows with each write, falls when a request assigns the
    /// piece, and is empty after a failure.
    #[test]
    fn the_downlink_reports_the_bytes_no_piece_holds() {
        use tokio::io::AsyncWrite;
        let listener = Listener::new(zmux::Config::default(), zmux::ListenerConfig::default())
            .expect("valid listener configuration");
        let mut o = ExchangeOptions::default().with_psk(*b"test PSK");
        o.down_piece = zmux::Cap::Fixed(64);
        let cid = [3; 16];
        let carrier = Arc::new(Carrier::new(
            cid,
            Key::new(b"test PSK", &cid),
            Weak::new(),
            &o,
            (&listener, reserved(&listener, &o)),
        ));
        let mut w = DownWriter(carrier.clone());
        let mut cx = Context::from_waker(Waker::noop());
        let count = || carrier.lock().unsent();
        assert_eq!(count(), 0);
        assert!(matches!(
            Pin::new(&mut w).poll_write(&mut cx, &[1; 40]),
            Poll::Ready(Ok(40))
        ));
        assert_eq!(count(), 40);
        assert!(matches!(
            Pin::new(&mut w).poll_write(&mut cx, &[2; 40]),
            Poll::Ready(Ok(24))
        ));
        assert_eq!(count(), 64);
        // A request assigns piece 0: handed to the response.
        let (piece, _) = {
            let mut st = carrier.lock();
            st.assign(0, carrier.clock.now())
        };
        assert_eq!(piece.data.len(), 64);
        assert_eq!(count(), 0);
        // The assigned piece stays for repetitions and is not counted again.
        assert!(matches!(
            Pin::new(&mut w).poll_write(&mut cx, &[3; 10]),
            Poll::Ready(Ok(10))
        ));
        assert_eq!(count(), 10);
        {
            let mut st = carrier.lock();
            let now = st.pending_since.unwrap();
            st.slots = 2;
            assert!(!st.ready(1, now, &carrier.limits));
            st.take_ack(1, None, now, &carrier.limits).unwrap();
            assert_eq!(st.slots, 1);
            assert!(!st.ready(1, now, &carrier.limits));
            st.take_ack(1, Some(2), now, &carrier.limits).unwrap();
            assert!(st.ready(1, now, &carrier.limits));
        }
        drop(carrier.lock().fail());
        assert_eq!(count(), 0);
        listener.close();
    }
}
