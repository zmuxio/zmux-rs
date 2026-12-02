//! Transport parameters and the negotiation results derived from them.

use std::fmt;
use std::num::NonZeroU64;

use super::codec::{Cursor, Writer, has_duplicates};
use super::error::{EncodeError, Error, TransportErrorCode};
use super::frame::{FrameType, Gates, LANE_KEY_LEN};
use super::keys;
use super::seal::SessionCrypto;
use super::varint::{self, len as vlen};

/// Transport parameter identifiers.
pub mod id {
    /// `original_destination_connection_id` (prohibited).
    pub const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
    /// `max_idle_timeout`.
    pub const MAX_IDLE_TIMEOUT: u64 = 0x01;
    /// `stateless_reset_token` (prohibited).
    pub const STATELESS_RESET_TOKEN: u64 = 0x02;
    /// `max_udp_payload_size` (prohibited).
    pub const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    /// `initial_max_data`.
    pub const INITIAL_MAX_DATA: u64 = 0x04;
    /// `initial_max_stream_data_bidi_local`.
    pub const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    /// `initial_max_stream_data_bidi_remote`.
    pub const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    /// `initial_max_stream_data_uni`.
    pub const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    /// `initial_max_streams_bidi`.
    pub const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    /// `initial_max_streams_uni`.
    pub const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    /// `ack_delay_exponent` (prohibited).
    pub const ACK_DELAY_EXPONENT: u64 = 0x0a;
    /// `max_ack_delay` (prohibited).
    pub const MAX_ACK_DELAY: u64 = 0x0b;
    /// `disable_active_migration` (prohibited).
    pub const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
    /// `preferred_address` (prohibited).
    pub const PREFERRED_ADDRESS: u64 = 0x0d;
    /// `active_connection_id_limit` (prohibited).
    pub const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
    /// `initial_source_connection_id` (prohibited).
    pub const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
    /// `retry_source_connection_id` (prohibited).
    pub const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
    /// `reset_stream_at`.
    pub const RESET_STREAM_AT: u64 = 0x1d;
    /// `max_datagram_frame_size`.
    pub const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
    /// `max_record_size` (QMux-02 Section 5.2; [`crate::proto::draft`]).
    pub const MAX_RECORD_SIZE: u64 = crate::proto::draft::CURRENT.max_record_size;
    /// `zmux_role`.
    pub const ZMUX_ROLE: u64 = 0x1724_0207;
    /// `zmux_goaway`.
    pub const ZMUX_GOAWAY: u64 = 0x0452_8a5f;
    /// `zmux_preamble`.
    pub const ZMUX_PREAMBLE: u64 = 0x0439_e07a;
    /// `zmux_priority`.
    pub const ZMUX_PRIORITY: u64 = 0x31e7_139d;
    /// Retired `zmux_datagram_flows` parameter.
    pub const RETIRED_ZMUX_DATAGRAM_FLOWS: u64 = 0x0af3_91ed;
    /// `zmux_datagram_family`.
    pub const ZMUX_DATAGRAM_FAMILY: u64 = 0x27e7_a042;
    /// `zmux_carrier_datagrams`.
    pub const ZMUX_CARRIER_DATAGRAMS: u64 = 0x3d27_4c5f;
    /// `zmux_carrier_datagram_padding`.
    pub const ZMUX_CARRIER_DATAGRAM_PADDING: u64 = 0x2071_d4ee;
    /// `zmux_multipath`.
    pub const ZMUX_MULTIPATH: u64 = 0x30dc_2978;
    /// `zmux_session_crypto`.
    pub const ZMUX_SESSION_CRYPTO: u64 = 0x026f_24b5;
    /// `zmux_ack_threshold`.
    pub const ZMUX_ACK_THRESHOLD: u64 = 0x2762_c7e5;
    /// `zmux_pipe_ack`.
    pub const ZMUX_PIPE_ACK: u64 = 0x34b4_7621;
    /// `zmux_pipe_hold`.
    pub const ZMUX_PIPE_HOLD: u64 = 0x023f_6bbd;
    /// `zmux_ack_time`.
    pub const ZMUX_ACK_TIME: u64 = 0x3746_be20;
    /// `zmux_peer_quality`.
    pub const ZMUX_PEER_QUALITY: u64 = 0x0e07_8660;
    /// `zmux_max_ack_delay`.
    pub const ZMUX_MAX_ACK_DELAY: u64 = 0x17fa_1ed6;
    /// `zmux_max_lanes`.
    pub const ZMUX_MAX_LANES: u64 = 0x2785_6ef0;
    /// `zmux_resume`.
    pub const ZMUX_RESUME: u64 = 0x0d57_78ce;
    /// The `qmux` crate's `application_protocols` parameter; zmux does not
    /// define it and ignores it unless an application opts in.
    pub const APPLICATION_PROTOCOLS: u64 = 0x3d4f_9c2a_8b1e_6075;
}

/// The names of an `application_protocols` value: length-prefixed, at
/// least one, consuming the whole value; `None` otherwise.
fn parse_names(mut value: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    while !value.is_empty() {
        let (len, w) = varint::decode(value)?;
        let end = usize::try_from(len)
            .ok()
            .and_then(|l| w.checked_add(l))
            .filter(|&e| e <= value.len())?;
        names.push(value[w..end].to_vec());
        value = &value[end..];
    }
    (!names.is_empty()).then_some(names)
}

/// Whether QMux-02 prohibits a QUIC version 1 parameter: receiving it is a
/// `TRANSPORT_PARAMETER_ERROR`.
#[must_use]
pub const fn is_prohibited(pid: u64) -> bool {
    matches!(
        pid,
        id::ORIGINAL_DESTINATION_CONNECTION_ID
            | id::STATELESS_RESET_TOKEN
            | id::MAX_UDP_PAYLOAD_SIZE
            | id::ACK_DELAY_EXPONENT..=id::RETRY_SOURCE_CONNECTION_ID
    )
}

/// The `max_record_size` an absent parameter stands for, and the smallest
/// valid value.
pub const DEFAULT_MAX_RECORD_SIZE: u64 = 16382;
/// The `max_record_size` zmux endpoints advertise.
pub const ZMUX_MAX_RECORD_SIZE: u64 = 65535;
/// The largest `zmux_ack_threshold` taken from a peer.
pub const MAX_ACK_THRESHOLD: u64 = 1 << 30;
/// The `zmux_ack_threshold` an absent parameter stands for.
pub const DEFAULT_ACK_THRESHOLD: u64 = 65536;
/// The `zmux_max_ack_delay` (milliseconds) an absent parameter stands for.
pub const DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;
/// How much a `zmux_preamble` limit must stay below the sender's own
/// `max_record_size`.
pub const MAX_PREAMBLE_TP_OVERHEAD: u64 = 32;
/// The most a `zmux_preamble` may say (EXTENSIONS Section 4.1): the carrier record floor
/// (8192) less [`MAX_PREAMBLE_TP_OVERHEAD`].
pub const MAX_PREAMBLE_FIELD: u64 = super::record::RECORD_FLOOR as u64 - MAX_PREAMBLE_TP_OVERHEAD;

/// The GREASE parameter ID 31 * `n` + 27 (RFC 9000 Section 18.1), or `None`
/// if it does not fit in a varint.
#[must_use]
pub const fn grease_id(n: u64) -> Option<u64> {
    match n.checked_mul(31) {
        Some(v) if v <= varint::MAX - 27 => Some(v + 27),
        _ => None,
    }
}

/// Whether `id` is a GREASE parameter ID.
#[must_use]
pub const fn is_grease_id(id: u64) -> bool {
    id % 31 == 27
}

/// The `zmux_role` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoleParameter {
    /// Role 0.
    Initiator,
    /// Role 1.
    Responder,
    /// Role 2 with the session's random nonce.
    Auto {
        /// The 64-bit nonce.
        nonce: u64,
    },
}

impl RoleParameter {
    /// Length of the value.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        match self {
            Self::Initiator | Self::Responder => 1,
            Self::Auto { .. } => 9,
        }
    }

    /// Writes the value and returns its length.
    pub fn encode(&self, buf: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(buf);
        self.write(&mut w)?;
        Ok(w.pos())
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Initiator => w.varint(0),
            Self::Responder => w.varint(1),
            Self::Auto { nonce } => {
                w.varint(2)?;
                w.bytes(&nonce.to_be_bytes())
            }
        }
    }

    fn parse(value: &[u8]) -> Result<Self, Error> {
        let bad = Error::transport_parameter("invalid zmux_role");
        let mut c = Cursor::new(value);
        let role = c.varint().map_err(|_| bad)?;
        let role = match role {
            0 => Self::Initiator,
            1 => Self::Responder,
            2 => Self::Auto {
                nonce: u64::from_be_bytes(*c.array::<8>().map_err(|_| bad)?),
            },
            _ => return Err(bad),
        };
        if c.is_empty() { Ok(role) } else { Err(bad) }
    }
}

/// A Session Locator: 0 to 255 bytes chosen by the endpoint that accepts
/// joins. Empty means "accepts no joins". Kept on the heap and only as long
/// as it is, so that the session state of the common empty locator is small.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Locator {
    bytes: Box<[u8]>,
}

impl Locator {
    /// The largest locator.
    pub const MAX_LEN: usize = 255;

    /// Creates a locator; `None` if `bytes` is longer than 255.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        (bytes.len() <= Self::MAX_LEN).then(|| Self {
            bytes: bytes.into(),
        })
    }

    /// The locator bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether the locator is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The length, as the one byte that encodes it.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "a locator is at most 255 bytes (`new`)"
    )]
    pub(crate) fn len_u8(&self) -> u8 {
        self.bytes.len() as u8
    }
}

impl fmt::Debug for Locator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Locator(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// The `zmux_multipath` value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MultipathParameter {
    /// Secret Flags ([`keys::secret_flags`]); reserved bits are ignored.
    pub secret_flags: u8,
    /// The 16-byte random Session Nonce.
    pub session_nonce: [u8; 16],
    /// Session Locator.
    pub locator: Locator,
}

impl MultipathParameter {
    /// Length of the value.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        18 + self.locator.as_bytes().len()
    }

    /// Writes the value and returns its length.
    pub fn encode(&self, buf: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(buf);
        self.write(&mut w)?;
        Ok(w.pos())
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u8(self.secret_flags)?;
        w.bytes(&self.session_nonce)?;
        w.u8(self.locator.len_u8())?;
        w.bytes(self.locator.as_bytes())
    }

    fn parse(value: &[u8]) -> Result<Self, Error> {
        let mut c = Cursor::new(value);
        let (Ok(flags), Ok(nonce), Ok(len)) = (c.u8(), c.array::<16>(), c.u8()) else {
            return Err(Error::transport_parameter("zmux_multipath too short"));
        };
        if c.remaining() != usize::from(len) {
            return Err(Error::transport_parameter("zmux_multipath length mismatch"));
        }
        Ok(Self {
            secret_flags: flags,
            session_nonce: *nonce,
            locator: Locator::new(c.rest()).unwrap_or_default(),
        })
    }
}

/// The `max_lanes` zmux endpoints announce by default: the default
/// stream concurrency of 256, lane 0 and the copy lane.
pub const DEFAULT_MAX_LANES: NonZeroU64 = NonZeroU64::new(258).expect("not 0");

/// The `zmux_max_lanes` value.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LanesParameter {
    /// Max Lanes L: the lanes, lane 0 included, the sender accepts on each
    /// of its inbound pipes (0 is invalid).
    pub max_lanes: NonZeroU64,
    /// The sender's random Lane Key for the session, which every `PIPE_LANE`
    /// toward it carries.
    pub lane_key: [u8; LANE_KEY_LEN],
}

impl fmt::Debug for LanesParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key confines lanes to the session: it is not logged.
        f.debug_struct("LanesParameter")
            .field("max_lanes", &self.max_lanes)
            .finish_non_exhaustive()
    }
}

impl LanesParameter {
    /// Length of the value.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        vlen(self.max_lanes.get()) + LANE_KEY_LEN
    }

    /// Writes the value and returns its length.
    pub fn encode(&self, buf: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(buf);
        self.write(&mut w)?;
        Ok(w.pos())
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.varint(self.max_lanes.get())?;
        w.bytes(&self.lane_key)
    }

    fn parse(value: &[u8]) -> Result<Self, Error> {
        let mut c = Cursor::new(value);
        let (Ok(max_lanes), Ok(key)) = (c.varint(), c.array::<LANE_KEY_LEN>()) else {
            return Err(Error::transport_parameter("zmux_max_lanes too short"));
        };
        if c.remaining() != 0 {
            return Err(Error::transport_parameter("zmux_max_lanes too long"));
        }
        let Some(max_lanes) = NonZeroU64::new(max_lanes) else {
            return Err(Error::transport_parameter("zmux_max_lanes is 0"));
        };
        Ok(Self {
            max_lanes,
            lane_key: *key,
        })
    }
}

/// A GREASE parameter to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grease<'a> {
    /// A GREASE ID, 31 * N + 27.
    pub id: u64,
    /// 0 to 16 random bytes.
    pub value: &'a [u8],
}

/// The transport parameters of one endpoint.
///
/// Each field holds what the endpoint sends (`None` or `false`: absent); the
/// `*_or_default` methods apply the meaning of an absent parameter. Unknown
/// and GREASE parameters are not kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "flag parameters of the wire format, each a public field"
)]
pub struct TransportParameters {
    /// `max_idle_timeout` in milliseconds.
    pub max_idle_timeout: Option<u64>,
    /// `initial_max_data`.
    pub initial_max_data: Option<u64>,
    /// `initial_max_stream_data_bidi_local`.
    pub initial_max_stream_data_bidi_local: Option<u64>,
    /// `initial_max_stream_data_bidi_remote`.
    pub initial_max_stream_data_bidi_remote: Option<u64>,
    /// `initial_max_stream_data_uni`.
    pub initial_max_stream_data_uni: Option<u64>,
    /// `initial_max_streams_bidi` (at most 2^60).
    pub initial_max_streams_bidi: Option<u64>,
    /// `initial_max_streams_uni` (at most 2^60).
    pub initial_max_streams_uni: Option<u64>,
    /// `reset_stream_at`.
    pub reset_stream_at: bool,
    /// `max_datagram_frame_size`.
    pub max_datagram_frame_size: Option<u64>,
    /// `max_record_size` (at least 16382).
    pub max_record_size: Option<u64>,
    /// `zmux_role`.
    pub zmux_role: Option<RoleParameter>,
    /// `zmux_goaway`.
    pub zmux_goaway: bool,
    /// `zmux_preamble`: the Maximum Preamble Size.
    pub zmux_preamble: Option<u64>,
    /// `zmux_priority`.
    pub zmux_priority: bool,
    /// `zmux_datagram_family`.
    pub zmux_datagram_family: bool,
    /// `zmux_carrier_datagrams`: the sender accepts DATAGRAM frames on the
    /// datagram channels of its pipes' carriers.
    pub zmux_carrier_datagrams: bool,
    /// Accepts leading PADDING on the carrier datagram channel.
    pub zmux_carrier_datagram_padding: bool,
    /// `zmux_multipath`.
    pub zmux_multipath: Option<MultipathParameter>,
    /// `zmux_session_crypto`: the Join Suites and Groups the endpoint declares.
    pub zmux_session_crypto: Option<SessionCrypto>,
    /// `zmux_ack_threshold` in bytes (at least 1024; a value above 2^30 is
    /// taken as 2^30, the local bound on what a peer may leave
    /// unacknowledged).
    pub zmux_ack_threshold: Option<u64>,
    /// `zmux_pipe_ack`: pipe acknowledgement without multipath.
    pub zmux_pipe_ack: bool,
    /// `zmux_ack_time`: `PIPE_ACK` carries ACK Time.
    pub zmux_ack_time: bool,
    /// Advertises support for peer-reported receive quality.
    pub zmux_peer_quality: bool,
    /// `zmux_max_ack_delay` in milliseconds (below 2^14).
    pub zmux_max_ack_delay: Option<u64>,
    /// `zmux_max_lanes`: the lanes the sender accepts per inbound pipe and
    /// its Lane Key.
    pub zmux_max_lanes: Option<LanesParameter>,
    /// `zmux_resume`: Resume Grace in milliseconds (at least 1; the grace
    /// in use is the smaller of the two ends', so the local configuration
    /// bounds it).
    pub zmux_resume: Option<u64>,
    /// The `qmux` crate's `application_protocols`: names in preference
    /// order; not a zmux parameter, sent only when the application
    /// configures `protocols`.
    pub application_protocols: Option<Vec<Vec<u8>>>,
    /// Decoding only: an earlier zmux endpoint that sent zmux evidence
    /// but no `zmux_datagram_family`, with or without the retired
    /// `zmux_datagram_flows`. It is the same family, but its datagrams
    /// cannot be interpreted, so the decoder also clears
    /// `max_datagram_frame_size` and neither end uses datagrams. Never
    /// encoded.
    pub legacy_datagrams: bool,
}

/// A parameter value in the canonical encoding order.
enum Value<'a> {
    Varint(u64),
    Empty,
    Role(RoleParameter),
    Multipath(&'a MultipathParameter),
    Lanes(&'a LanesParameter),
    Crypto(&'a SessionCrypto),
    Raw(&'a [u8]),
    /// Length-prefixed names.
    Names(&'a [Vec<u8>]),
}

impl Value<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Varint(v) => vlen(*v),
            Self::Empty => 0,
            Self::Role(r) => r.encoded_len(),
            Self::Multipath(m) => m.encoded_len(),
            Self::Lanes(l) => l.encoded_len(),
            Self::Crypto(c) => c.encoded_len(),
            Self::Raw(b) => b.len(),
            Self::Names(n) => n.iter().map(|n| vlen(n.len() as u64) + n.len()).sum(),
        }
    }

    fn write(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Varint(v) => w.varint(*v),
            Self::Empty => Ok(()),
            Self::Role(r) => r.write(w),
            Self::Multipath(m) => m.write(w),
            Self::Lanes(l) => l.write(w),
            Self::Crypto(c) => w.bytes(&c.encode()),
            Self::Raw(b) => w.bytes(b),
            Self::Names(names) => {
                for n in *names {
                    w.varint(n.len() as u64)?;
                    w.bytes(n)?;
                }
                Ok(())
            }
        }
    }
}

impl TransportParameters {
    /// The effective `max_record_size`: 16382 when absent.
    #[must_use]
    pub fn max_record_size_or_default(&self) -> u64 {
        self.max_record_size.unwrap_or(DEFAULT_MAX_RECORD_SIZE)
    }

    /// The effective `zmux_ack_threshold`: 65536 when absent, at most
    /// 2^30.
    #[must_use]
    pub fn ack_threshold_or_default(&self) -> u64 {
        self.zmux_ack_threshold
            .unwrap_or(DEFAULT_ACK_THRESHOLD)
            .min(MAX_ACK_THRESHOLD)
    }

    /// The effective `zmux_max_ack_delay` in milliseconds: 25 when absent.
    #[must_use]
    pub fn max_ack_delay_or_default(&self) -> u64 {
        self.zmux_max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY_MS)
    }

    /// Whether these are the parameters of a plain QMux peer: none of the
    /// zmux transport parameters is present.
    #[must_use]
    pub fn is_plain_qmux(&self) -> bool {
        self.zmux_role.is_none()
            && !self.zmux_goaway
            && self.zmux_preamble.is_none()
            && !self.zmux_priority
            && !self.zmux_datagram_family
            && !self.zmux_carrier_datagrams
            && !self.zmux_carrier_datagram_padding
            && self.zmux_multipath.is_none()
            && self.zmux_session_crypto.is_none()
            && !self.zmux_pipe_ack
            && !self.zmux_peer_quality
            && !self.zmux_ack_time
            && self.zmux_ack_threshold.is_none()
            && self.zmux_max_ack_delay.is_none()
            && self.zmux_max_lanes.is_none()
            && self.zmux_resume.is_none()
    }

    /// The Max Lanes L the sender announced: 1 (no lanes) when absent.
    #[must_use]
    pub fn max_lanes_or_default(&self) -> u64 {
        self.zmux_max_lanes.map_or(1, |l| l.max_lanes.get())
    }

    fn for_each<E>(
        &self,
        grease: Option<Grease<'_>>,
        mut f: impl FnMut(u64, Value<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let varints = [
            (id::MAX_IDLE_TIMEOUT, self.max_idle_timeout),
            (id::INITIAL_MAX_DATA, self.initial_max_data),
            (
                id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
            ),
            (
                id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
            ),
            (
                id::INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
            ),
            (id::INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi),
            (id::INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni),
        ];
        for (pid, v) in varints {
            if let Some(v) = v {
                f(pid, Value::Varint(v))?;
            }
        }
        if self.reset_stream_at {
            f(id::RESET_STREAM_AT, Value::Empty)?;
        }
        if let Some(v) = self.max_datagram_frame_size {
            f(id::MAX_DATAGRAM_FRAME_SIZE, Value::Varint(v))?;
        }
        if self.zmux_datagram_family {
            f(id::ZMUX_DATAGRAM_FAMILY, Value::Empty)?;
        }
        if let Some(r) = self.zmux_role {
            f(id::ZMUX_ROLE, Value::Role(r))?;
        }
        if self.zmux_goaway {
            f(id::ZMUX_GOAWAY, Value::Empty)?;
        }
        if let Some(v) = self.zmux_preamble {
            f(id::ZMUX_PREAMBLE, Value::Varint(v))?;
        }
        if self.zmux_priority {
            f(id::ZMUX_PRIORITY, Value::Empty)?;
        }
        if self.zmux_carrier_datagrams {
            f(id::ZMUX_CARRIER_DATAGRAMS, Value::Empty)?;
        }
        if self.zmux_carrier_datagram_padding {
            f(id::ZMUX_CARRIER_DATAGRAM_PADDING, Value::Empty)?;
        }
        if self.zmux_pipe_ack {
            f(id::ZMUX_PIPE_ACK, Value::Empty)?;
        }
        if self.zmux_peer_quality {
            f(id::ZMUX_PEER_QUALITY, Value::Empty)?;
        }
        if self.zmux_ack_time {
            f(id::ZMUX_ACK_TIME, Value::Empty)?;
        }
        if let Some(l) = &self.zmux_max_lanes {
            f(id::ZMUX_MAX_LANES, Value::Lanes(l))?;
        }
        if let Some(m) = &self.zmux_multipath {
            f(id::ZMUX_MULTIPATH, Value::Multipath(m))?;
        }
        if let Some(c) = &self.zmux_session_crypto {
            f(id::ZMUX_SESSION_CRYPTO, Value::Crypto(c))?;
        }
        let multipath = [
            (id::ZMUX_ACK_THRESHOLD, self.zmux_ack_threshold),
            (id::ZMUX_MAX_ACK_DELAY, self.zmux_max_ack_delay),
            (id::ZMUX_RESUME, self.zmux_resume),
            (id::MAX_RECORD_SIZE, self.max_record_size),
        ];
        for (pid, v) in multipath {
            if let Some(v) = v {
                f(pid, Value::Varint(v))?;
            }
        }
        if let Some(names) = &self.application_protocols {
            f(id::APPLICATION_PROTOCOLS, Value::Names(names))?;
        }
        if let Some(g) = grease {
            f(g.id, Value::Raw(g.value))?;
        }
        Ok(())
    }

    /// Length of the encoded parameter block, including `grease`.
    #[must_use]
    pub fn encoded_len(&self, grease: Option<Grease<'_>>) -> usize {
        let mut n = 0;
        let _ = self.for_each::<()>(grease, |pid, v| {
            let len = v.len();
            n += vlen(pid) + vlen(len as u64) + len;
            Ok(())
        });
        n
    }

    /// Writes the parameter block in the canonical order (QUIC parameters,
    /// then zmux parameters, then `max_record_size` and the GREASE
    /// parameter last). Returns the number of bytes written. Parameters that
    /// [`TransportParameters::validate`] rejects are not encoded.
    pub fn encode(&self, grease: Option<Grease<'_>>, buf: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(buf);
        self.write(grease, &mut w)?;
        Ok(w.pos())
    }

    fn write(&self, grease: Option<Grease<'_>>, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.validate().is_err() {
            return Err(EncodeError::ValueOutOfRange);
        }
        if let Some(g) = grease
            && (!is_grease_id(g.id) || g.value.len() > 16)
        {
            return Err(EncodeError::ValueOutOfRange);
        }
        self.for_each(grease, |pid, v| {
            w.varint(pid)?;
            w.varint(v.len() as u64)?;
            v.write(w)
        })
    }

    /// Length of a `QX_TRANSPORT_PARAMETERS` frame carrying these parameters
    /// and the empty-valued parameters `flags` (such as
    /// [`id::ZMUX_PIPE_HOLD`]), which have no field here.
    #[must_use]
    pub fn frame_len_with(&self, grease: Option<Grease<'_>>, flags: &[u64]) -> usize {
        let block = self.encoded_len(grease) + flags_len(flags);
        vlen(FrameType::QX_TRANSPORT_PARAMETERS.0) + vlen(block as u64) + block
    }

    /// Writes a `QX_TRANSPORT_PARAMETERS` frame carrying these parameters
    /// and, after them, the empty-valued parameters `flags`.
    pub fn encode_frame_with(
        &self,
        grease: Option<Grease<'_>>,
        flags: &[u64],
        buf: &mut [u8],
    ) -> Result<usize, EncodeError> {
        let mut w = Writer::new(buf);
        w.varint(FrameType::QX_TRANSPORT_PARAMETERS.0)?;
        w.varint((self.encoded_len(grease) + flags_len(flags)) as u64)?;
        self.write(grease, &mut w)?;
        for &f in flags {
            w.varint(f)?;
            w.varint(0)?;
        }
        Ok(w.pos())
    }

    /// Length of a `QX_TRANSPORT_PARAMETERS` frame carrying these parameters.
    #[must_use]
    pub fn frame_len(&self, grease: Option<Grease<'_>>) -> usize {
        let block = self.encoded_len(grease);
        vlen(FrameType::QX_TRANSPORT_PARAMETERS.0) + vlen(block as u64) + block
    }

    /// Writes a `QX_TRANSPORT_PARAMETERS` frame carrying these parameters.
    pub fn encode_frame(
        &self,
        grease: Option<Grease<'_>>,
        buf: &mut [u8],
    ) -> Result<usize, EncodeError> {
        let mut w = Writer::new(buf);
        w.varint(FrameType::QX_TRANSPORT_PARAMETERS.0)?;
        w.varint(self.encoded_len(grease) as u64)?;
        self.write(grease, &mut w)?;
        Ok(w.pos())
    }

    /// Parses and validates a parameter block: every violation is a
    /// `TRANSPORT_PARAMETER_ERROR`.
    pub fn decode(block: &[u8]) -> Result<Self, Error> {
        Self::decode_block(block)
            .map_err(|e| Error::new(e.code(), FrameType::QX_TRANSPORT_PARAMETERS.0, e.reason()))
    }

    fn decode_block(block: &[u8]) -> Result<Self, Error> {
        let mut tp = Self::default();
        for p in RawParameters::new(block) {
            let (pid, value) = p?;
            tp.set(pid, value)?;
        }
        if has_duplicates(RawParameters::new(block).map(|p| p.map_or(0, |(pid, _)| pid))) {
            return Err(Error::transport_parameter("duplicate transport parameter"));
        }
        if tp.legacy_datagrams || (!tp.zmux_datagram_family && !tp.is_plain_qmux()) {
            // An earlier endpoint of the same family with a different
            // datagram encoding: no datagram is sent to this peer.
            tp.legacy_datagrams = true;
            tp.zmux_datagram_family = true;
            tp.max_datagram_frame_size = None;
        }
        tp.validate()?;
        Ok(tp)
    }

    fn set(&mut self, pid: u64, value: &[u8]) -> Result<(), Error> {
        if is_prohibited(pid) {
            return Err(Error::transport_parameter("prohibited transport parameter"));
        }
        let varint = || -> Result<u64, Error> {
            match varint::decode(value) {
                Some((v, n)) if n == value.len() => Ok(v),
                _ => Err(Error::transport_parameter("malformed varint parameter")),
            }
        };
        let empty = || -> Result<bool, Error> {
            if value.is_empty() {
                Ok(true)
            } else {
                Err(Error::transport_parameter(
                    "non-empty value for an empty parameter",
                ))
            }
        };
        match pid {
            id::MAX_IDLE_TIMEOUT => self.max_idle_timeout = Some(varint()?),
            id::INITIAL_MAX_DATA => self.initial_max_data = Some(varint()?),
            id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                self.initial_max_stream_data_bidi_local = Some(varint()?);
            }
            id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                self.initial_max_stream_data_bidi_remote = Some(varint()?);
            }
            id::INITIAL_MAX_STREAM_DATA_UNI => self.initial_max_stream_data_uni = Some(varint()?),
            id::INITIAL_MAX_STREAMS_BIDI => self.initial_max_streams_bidi = Some(varint()?),
            id::INITIAL_MAX_STREAMS_UNI => self.initial_max_streams_uni = Some(varint()?),
            id::RESET_STREAM_AT => self.reset_stream_at = empty()?,
            id::MAX_DATAGRAM_FRAME_SIZE => self.max_datagram_frame_size = Some(varint()?),
            id::MAX_RECORD_SIZE => self.max_record_size = Some(varint()?),
            id::ZMUX_ROLE => self.zmux_role = Some(RoleParameter::parse(value)?),
            id::ZMUX_GOAWAY => self.zmux_goaway = empty()?,
            id::ZMUX_PREAMBLE => self.zmux_preamble = Some(varint()?),
            id::ZMUX_PRIORITY => self.zmux_priority = empty()?,
            id::ZMUX_DATAGRAM_FAMILY => self.zmux_datagram_family = empty()?,
            id::RETIRED_ZMUX_DATAGRAM_FLOWS => self.legacy_datagrams = empty()?,
            id::ZMUX_CARRIER_DATAGRAMS => self.zmux_carrier_datagrams = empty()?,
            id::ZMUX_CARRIER_DATAGRAM_PADDING => {
                self.zmux_carrier_datagram_padding = empty()?;
            }
            id::ZMUX_MULTIPATH => self.zmux_multipath = Some(MultipathParameter::parse(value)?),
            id::ZMUX_SESSION_CRYPTO => {
                self.zmux_session_crypto =
                    Some(SessionCrypto::parse(value).map_err(|_| {
                        Error::transport_parameter("malformed zmux_session_crypto")
                    })?);
            }
            id::ZMUX_ACK_THRESHOLD => self.zmux_ack_threshold = Some(varint()?),
            id::ZMUX_PIPE_ACK => self.zmux_pipe_ack = empty()?,
            id::ZMUX_PEER_QUALITY => self.zmux_peer_quality = empty()?,
            id::ZMUX_ACK_TIME => self.zmux_ack_time = empty()?,
            id::ZMUX_MAX_ACK_DELAY => self.zmux_max_ack_delay = Some(varint()?),
            id::ZMUX_MAX_LANES => self.zmux_max_lanes = Some(LanesParameter::parse(value)?),
            id::ZMUX_RESUME => self.zmux_resume = Some(varint()?),
            id::APPLICATION_PROTOCOLS => {
                // Not zmux's: a malformed value is ignored like any
                // unknown parameter.
                self.application_protocols = parse_names(value);
            }
            _ => {}
        }
        Ok(())
    }

    /// Checks value ranges and dependencies between parameters.
    pub fn validate(&self) -> Result<(), Error> {
        let err = Error::transport_parameter;
        if self.zmux_carrier_datagram_padding
            && (!self.zmux_carrier_datagrams || self.max_datagram_frame_size.unwrap_or(0) == 0)
        {
            return Err(err(
                "zmux_carrier_datagram_padding requires carrier datagram support",
            ));
        }
        if self
            .max_record_size
            .is_some_and(|v| v < DEFAULT_MAX_RECORD_SIZE)
        {
            return Err(err("max_record_size below 16382"));
        }
        let max_streams = [self.initial_max_streams_bidi, self.initial_max_streams_uni];
        if max_streams
            .iter()
            .flatten()
            .any(|&v| v > super::frame::MAX_COUNT)
        {
            return Err(err("initial_max_streams above 2^60"));
        }
        if let Some(preamble) = self.zmux_preamble {
            if !self.reset_stream_at {
                return Err(err("zmux_preamble without reset_stream_at"));
            }
            if preamble < 1 {
                return Err(err("zmux_preamble below 1"));
            }
            if preamble > MAX_PREAMBLE_FIELD {
                return Err(err("zmux_preamble above 8160"));
            }
            if preamble > self.max_record_size_or_default() - MAX_PREAMBLE_TP_OVERHEAD {
                return Err(err("zmux_preamble above max_record_size - 32"));
            }
            let windows = [
                self.initial_max_stream_data_bidi_remote,
                self.initial_max_stream_data_uni,
            ];
            if windows.iter().any(|w| preamble > w.unwrap_or(0)) {
                return Err(err("zmux_preamble above the stream windows"));
            }
        }
        let acks = self.zmux_ack_threshold.is_some()
            || self.zmux_max_ack_delay.is_some()
            || self.zmux_max_lanes.is_some();
        if acks && self.zmux_multipath.is_none() && !self.zmux_pipe_ack {
            return Err(err(
                "acknowledgement or lanes parameter without zmux_multipath or zmux_pipe_ack",
            ));
        }
        if self.zmux_session_crypto.is_some() != self.zmux_multipath.is_some() {
            return Err(err(
                "zmux_session_crypto without zmux_multipath, or the reverse",
            ));
        }
        if self.zmux_resume.is_some() && self.zmux_multipath.is_none() {
            return Err(err("zmux_resume without zmux_multipath"));
        }
        if self.zmux_ack_threshold.is_some_and(|v| v < 1024) {
            return Err(err("zmux_ack_threshold below 1024"));
        }
        if self.zmux_max_ack_delay.is_some_and(|v| v >= 1 << 14) {
            return Err(err("zmux_max_ack_delay out of range"));
        }
        if self.zmux_resume == Some(0) {
            return Err(err("zmux_resume is 0"));
        }
        Ok(())
    }
}

/// Iterator over the (ID, value) pairs of a parameter block, including
/// unknown and GREASE parameters. Yields `Err` (`TRANSPORT_PARAMETER_ERROR`)
/// once for a truncated block and then stops.
#[derive(Debug, Clone)]
pub struct RawParameters<'a> {
    rest: &'a [u8],
}

impl<'a> RawParameters<'a> {
    /// Iterates over `block`.
    #[must_use]
    pub const fn new(block: &'a [u8]) -> Self {
        Self { rest: block }
    }
}

impl<'a> Iterator for RawParameters<'a> {
    type Item = Result<(u64, &'a [u8]), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let mut c = Cursor::new(self.rest);
        let parsed = (|| -> Result<_, crate::proto::codec::Short> {
            let pid = c.varint()?;
            let len = c.varint()?;
            Ok((pid, c.bytes(len)?))
        })();
        if let Ok(p) = parsed {
            self.rest = c.rest();
            Some(Ok(p))
        } else {
            self.rest = &[];
            Some(Err(Error::transport_parameter(
                "truncated transport parameter",
            )))
        }
    }
}

/// The role of an endpoint. A session is `Client` or `Server` once
/// established; `Auto` is only asked for, on a carrier without transport
/// roles, and negotiated with `zmux_role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Role {
    /// The initiator: the transport client of the bootstrap carrier. Uses
    /// client-initiated stream IDs and even pipe IDs; sends no `zmux_role`
    /// when asked for.
    Client = 1,
    /// The responder. Uses server-initiated stream IDs and odd pipe IDs;
    /// sends no `zmux_role` when asked for.
    Server = 2,
    /// Negotiated with the peer: sends `zmux_role` auto with a random
    /// nonce.
    Auto = 3,
}

/// Resolves the local role.
///
/// `local` and `peer` are the `zmux_role` values sent by each endpoint;
/// `transport` is the local transport role (`None` for a symmetric carrier).
pub fn resolve_role(
    local: Option<RoleParameter>,
    peer: Option<RoleParameter>,
    transport: Option<Role>,
) -> Result<Role, Error> {
    use RoleParameter::{Auto, Initiator as I, Responder as R};
    let conflict = Error::new(TransportErrorCode::ZMUX_ROLE_CONFLICT, 0, "role conflict");
    match (local, peer) {
        (Some(l), Some(p)) => match (l, p) {
            (I | Auto { .. }, R) | (I, Auto { .. }) => Ok(Role::Client),
            (R | Auto { .. }, I) | (R, Auto { .. }) => Ok(Role::Server),
            (Auto { nonce: a }, Auto { nonce: b }) if a > b => Ok(Role::Client),
            (Auto { nonce: a }, Auto { nonce: b }) if a < b => Ok(Role::Server),
            _ => Err(conflict),
        },
        (Some(l), None) => match (l, transport) {
            (_, None) | (I, Some(Role::Server)) | (R, Some(Role::Client)) => Err(conflict),
            (_, Some(t)) => Ok(t),
        },
        (None, _) => transport.ok_or(conflict),
    }
}

/// The zmux features in use in a session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "features negotiated independently, each a public flag"
)]
#[non_exhaustive]
pub struct Features {
    /// Role negotiation.
    pub role: bool,
    /// GOAWAY.
    pub goaway: bool,
    /// Stream preamble.
    pub preamble: bool,
    /// `PRIORITY_UPDATE`.
    pub priority: bool,
    /// Both endpoints advertised the current zmux family (off for an
    /// earlier endpoint without it, `legacy_datagrams`).
    pub same_family: bool,
    /// The peer is an earlier endpoint of the family without the current
    /// datagram encoding: its datagrams are dropped unparsed and none is
    /// sent to it.
    pub legacy_datagrams: bool,
    /// DATAGRAM frames may go on the datagram channels of pipe carriers:
    /// both endpoints sent `zmux_carrier_datagrams` and this one
    /// announced datagram support.
    pub carrier_datagrams: bool,
    /// Both endpoints declared support for leading PADDING on the channel.
    pub carrier_datagram_padding: bool,
    /// Multipath.
    pub multipath: bool,
    /// Pipe acknowledgement without multipath.
    pub pipe_ack: bool,
    /// Held attachments (MULTIPATH Section 9.1): multipath is in use and
    /// both endpoints sent `zmux_pipe_hold`. [`Features::negotiate`] leaves
    /// it false, since [`TransportParameters`] has no field for the
    /// parameter: the receiver reads it from the block with
    /// [`pipe_hold_in`] and sets it with [`Features::with_pipe_hold`].
    pub pipe_hold: bool,
    /// `PIPE_ACK` carries ACK Time: both endpoints sent `zmux_ack_time`
    /// while multipath or pipe acknowledgement is in use.
    pub ack_time: bool,
    /// Peer-reported receive quality is in use.
    pub peer_quality: bool,
    /// Resume.
    pub resume: bool,
    /// Lanes are available toward the peer: the local endpoint may open
    /// lanes on its outbound pipes, as many as the peer's Max Lanes
    /// allows.
    pub lanes_out: bool,
    /// Lanes are available toward the local endpoint.
    pub lanes_in: bool,
}

fn flags_len(flags: &[u64]) -> usize {
    flags.iter().map(|&f| vlen(f) + 1).sum()
}

/// Whether the parameter block `block` holds `zmux_pipe_hold`
/// (MULTIPATH Section 9.1), which [`TransportParameters`] does not keep:
/// an empty value. A receiver ignores it without `zmux_multipath`, which
/// [`Features::with_pipe_hold`] applies.
///
/// # Errors
///
/// `TRANSPORT_PARAMETER_ERROR` for a non-empty value or a block that does
/// not parse.
pub fn pipe_hold_in(block: &[u8]) -> Result<bool, Error> {
    let mut found = false;
    for p in RawParameters::new(block) {
        let (pid, value) =
            p.map_err(|e| Error::new(e.code(), FrameType::QX_TRANSPORT_PARAMETERS.0, e.reason()))?;
        if pid == id::ZMUX_PIPE_HOLD {
            if !value.is_empty() {
                return Err(Error::new(
                    TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                    FrameType::QX_TRANSPORT_PARAMETERS.0,
                    "zmux_pipe_hold with a value",
                ));
            }
            found = true;
        }
    }
    Ok(found)
}

impl Features {
    /// These features with held attachments in use when multipath is and
    /// both endpoints sent `zmux_pipe_hold` ([`pipe_hold_in`]).
    #[must_use]
    pub const fn with_pipe_hold(mut self, local: bool, peer: bool) -> Self {
        self.pipe_hold = self.multipath && local && peer;
        self
    }

    /// Computes the features in use from both endpoints' parameters.
    #[must_use]
    pub fn negotiate(local: &TransportParameters, peer: &TransportParameters) -> Self {
        if !local.zmux_datagram_family || !peer.zmux_datagram_family {
            return Self::default();
        }
        let multipath = match (&local.zmux_multipath, &peer.zmux_multipath) {
            (Some(l), Some(p)) => !matches!(
                keys::select_secret_source(l.secret_flags, p.secret_flags),
                keys::SecretFlags::NoSource
            ),
            _ => false,
        };
        let resume = multipath
            && local.zmux_resume.is_some()
            && peer.zmux_resume.is_some()
            && [&local.zmux_multipath, &peer.zmux_multipath]
                .into_iter()
                .flatten()
                .any(|m| !m.locator.is_empty());
        let pipe_ack = !multipath && local.zmux_pipe_ack && peer.zmux_pipe_ack;
        // One-directional: lanes toward an endpoint that announced L > 1,
        // while multipath or pipe acknowledgement is in use.
        let lanes =
            |tp: &TransportParameters| (multipath || pipe_ack) && tp.max_lanes_or_default() > 1;
        let carrier_datagrams = !peer.legacy_datagrams
            && local.zmux_carrier_datagrams
            && peer.zmux_carrier_datagrams
            && local.max_datagram_frame_size.is_some_and(|m| m > 0);
        Self {
            role: local.zmux_role.is_some() && peer.zmux_role.is_some(),
            goaway: local.zmux_goaway && peer.zmux_goaway,
            preamble: local.zmux_preamble.is_some() && peer.zmux_preamble.is_some(),
            priority: local.zmux_priority && peer.zmux_priority,
            same_family: !peer.legacy_datagrams,
            legacy_datagrams: peer.legacy_datagrams,
            carrier_datagrams,
            carrier_datagram_padding: carrier_datagrams
                && local.zmux_carrier_datagram_padding
                && peer.zmux_carrier_datagram_padding
                && peer.max_datagram_frame_size.is_some_and(|m| m > 0),
            multipath,
            pipe_ack,
            // Set by the receiver of the parameter block
            // ([`pipe_hold_in`]): no field of the parameters holds it.
            pipe_hold: false,
            peer_quality: (multipath || pipe_ack)
                && local.zmux_peer_quality
                && peer.zmux_peer_quality,
            ack_time: (multipath || pipe_ack) && local.zmux_ack_time && peer.zmux_ack_time,
            resume,
            lanes_out: lanes(peer),
            lanes_in: lanes(local),
        }
    }

    /// The frames the local endpoint accepts: the zmux frames of features in
    /// use, plus `RESET_STREAM_AT` and DATAGRAM as its parameters announced
    /// them (`reset_stream_at`, `max_datagram_frame_size`, 0 when absent).
    #[must_use]
    pub fn receive_gates(&self, reset_stream_at: bool, max_datagram_frame_size: u64) -> Gates {
        Gates {
            reset_stream_at,
            max_datagram_frame_size,
            datagram_ack: false,
            goaway: self.goaway,
            priority: self.priority,
            multipath: self.multipath,
            pipe_ack: self.pipe_ack,
            ack_time: self.ack_time,
            peer_quality: self.peer_quality,
            lanes: self.lanes_in,
            misplaced_quality: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zmux_default() -> TransportParameters {
        TransportParameters {
            max_idle_timeout: Some(30_000),
            initial_max_data: Some(1_048_576),
            initial_max_stream_data_bidi_local: Some(262_144),
            initial_max_stream_data_bidi_remote: Some(262_144),
            initial_max_stream_data_uni: Some(262_144),
            initial_max_streams_bidi: Some(256),
            initial_max_streams_uni: Some(256),
            reset_stream_at: true,
            zmux_datagram_family: true,
            zmux_goaway: true,
            zmux_preamble: Some(4096),
            zmux_priority: true,
            zmux_pipe_ack: true,
            zmux_max_lanes: Some(LanesParameter {
                max_lanes: DEFAULT_MAX_LANES,
                lane_key: [
                    0x8d, 0x2f, 0x6a, 0x01, 0xc7, 0xe4, 0xb3, 0x5a, 0x90, 0xf1, 0xd2, 0x6e, 0x4b,
                    0x7c, 0x0a, 0x39,
                ],
            }),
            max_record_size: Some(ZMUX_MAX_RECORD_SIZE),
            ..Default::default()
        }
    }

    #[test]
    fn ack_time_is_in_use_only_when_both_sent_it_with_pipe_acknowledgement() {
        let tp = |ack_time, pipe_ack| TransportParameters {
            zmux_ack_time: ack_time,
            zmux_pipe_ack: pipe_ack,
            ..zmux_default()
        };
        let on = |l: &TransportParameters, p: &TransportParameters| {
            let f = Features::negotiate(l, p);
            assert_eq!(f.receive_gates(true, 0).ack_time, f.ack_time);
            f.ack_time
        };
        assert!(on(&tp(true, true), &tp(true, true)));
        assert!(!on(&tp(true, true), &tp(false, true)));
        assert!(!on(&tp(false, true), &tp(true, true)));
        // Without pipe acknowledgement (nor multipath) there is no PIPE_ACK.
        assert!(!on(&tp(true, false), &tp(true, false)));
        // An empty parameter, round-tripped; a value is an error.
        let both = tp(true, true);
        let mut buf = [0u8; 256];
        let n = both.encode_frame(None, &mut buf).unwrap();
        assert_eq!(TransportParameters::decode(&buf[10..n]).unwrap(), both);
        let mut bad = TransportParameters::default();
        assert!(bad.set(id::ZMUX_ACK_TIME, &[0]).is_err());
    }

    #[test]
    fn preamble_field_is_capped_at_the_record_floor_less_32() {
        let tp = |v| TransportParameters {
            zmux_preamble: Some(v),
            initial_max_stream_data_bidi_remote: Some(1 << 20),
            initial_max_stream_data_uni: Some(1 << 20),
            ..zmux_default()
        };
        assert!(tp(MAX_PREAMBLE_FIELD).validate().is_ok());
        assert!(tp(MAX_PREAMBLE_FIELD + 1).validate().is_err());
    }

    #[test]
    fn default_parameters_match_wire_example() {
        // The specification's wire example of the default parameters, without the record Size.
        let grease = Grease {
            id: grease_id(3).unwrap(),
            value: &[0x9a, 0x7b],
        };
        let tp = zmux_default();
        let mut buf = [0u8; 160];
        let n = tp.encode_frame(Some(grease), &mut buf).unwrap();
        assert_eq!(n, tp.frame_len(Some(grease)));
        let expected = "ff5153300d0a0d0a406c0104800075300404801000000504800400000604\
                        8004000007048004000008024100090241001d00a7e7a0420084528a5f008439e07a025000\
                        b1e7139d00b4b4762100a7856ef01241028d2f6a01c7e4b35a90f1d26e4b7c0a\
                        39c571c59429cd0845048000ffff4078029a7b";
        let hex = buf[..n].iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
        assert_eq!(hex, expected);
        let block = &buf[10..n];
        assert_eq!(TransportParameters::decode(block).unwrap(), tp);
    }

    #[test]
    fn roles() {
        use RoleParameter::*;
        let ok = |l, p, t| resolve_role(l, p, t).ok();
        assert_eq!(
            ok(Some(Initiator), Some(Responder), None),
            Some(Role::Client)
        );
        assert_eq!(
            ok(Some(Auto { nonce: 5 }), Some(Auto { nonce: 4 }), None),
            Some(Role::Client)
        );
        assert_eq!(
            ok(Some(Auto { nonce: 4 }), Some(Auto { nonce: 4 }), None),
            None
        );
        assert_eq!(ok(Some(Responder), Some(Responder), None), None);
        assert_eq!(
            ok(Some(Auto { nonce: 1 }), None, Some(Role::Server)),
            Some(Role::Server)
        );
        assert_eq!(ok(Some(Initiator), None, Some(Role::Server)), None);
        assert_eq!(
            ok(None, Some(Initiator), Some(Role::Server)),
            Some(Role::Server)
        );
    }

    #[test]
    fn carrier_datagrams_parameter() {
        let tp = TransportParameters {
            max_datagram_frame_size: Some(65535),
            zmux_carrier_datagrams: true,
            zmux_datagram_family: true,
            ..Default::default()
        };
        let mut buf = [0u8; 64];
        let n = tp.encode(None, &mut buf).unwrap();
        let got = TransportParameters::decode(&buf[..n]).unwrap();
        assert!(got.zmux_carrier_datagrams && !got.is_plain_qmux());
        // An empty flag: a value is an error.
        assert!(TransportParameters::decode(&[0xbd, 0x27, 0x4c, 0x5f, 0x01, 0x00]).is_err());
        assert!(
            TransportParameters::decode(&[0xa7, 0xe7, 0xa0, 0x42, 0, 0xbd, 0x27, 0x4c, 0x5f, 0])
                .unwrap()
                .zmux_carrier_datagrams
        );
        // In use when both sent it and the local endpoint takes datagrams.
        let none = TransportParameters::default();
        assert!(Features::negotiate(&tp, &tp).carrier_datagrams);
        assert!(!Features::negotiate(&tp, &none).carrier_datagrams);
        let no_dgram = TransportParameters {
            zmux_carrier_datagrams: true,
            zmux_datagram_family: true,
            ..Default::default()
        };
        assert!(!Features::negotiate(&no_dgram, &tp).carrier_datagrams);
    }

    #[test]
    fn carrier_datagram_padding_requires_both_declarations_and_companions() {
        let mut legacy = TransportParameters {
            max_datagram_frame_size: Some(65535),
            zmux_datagram_family: true,
            zmux_carrier_datagrams: true,
            ..TransportParameters::default()
        };
        let padded = TransportParameters {
            zmux_carrier_datagram_padding: true,
            ..legacy.clone()
        };
        let mut buf = [0; 64];
        let len = padded.encode(None, &mut buf).unwrap();
        assert!(
            buf[..len]
                .windows(5)
                .any(|b| b == [0xa0, 0x71, 0xd4, 0xee, 0])
        );
        let received = TransportParameters::decode(&buf[..len]).unwrap();
        assert!(Features::negotiate(&padded, &received).carrier_datagram_padding);
        for (local, peer) in [(&padded, &legacy), (&legacy, &padded)] {
            let features = Features::negotiate(local, peer);
            assert!(features.carrier_datagrams);
            assert!(!features.carrier_datagram_padding);
        }
        legacy.zmux_carrier_datagram_padding = true;
        legacy.max_datagram_frame_size = Some(0);
        assert!(legacy.validate().is_err());
        legacy.max_datagram_frame_size = Some(1);
        legacy.zmux_carrier_datagrams = false;
        assert!(legacy.validate().is_err());
        assert!(TransportParameters::decode(&[0xa0, 0x71, 0xd4, 0xee, 1, 0]).is_err());
    }

    #[test]
    fn grease_ids() {
        assert_eq!(grease_id(0), Some(27));
        assert!(is_grease_id(grease_id(1 << 40).unwrap()));
        assert_eq!(grease_id(u64::MAX / 2), None);
    }

    fn param(block: &mut Vec<u8>, pid: u64, value: &[u8]) {
        let mut b = [0u8; 8];
        let n = varint::encode(pid, &mut b).unwrap();
        block.extend_from_slice(&b[..n]);
        let n = varint::encode(value.len() as u64, &mut b).unwrap();
        block.extend_from_slice(&b[..n]);
        block.extend_from_slice(value);
    }

    /// A peer of the retired datagram encoding is the same family without
    /// datagrams.
    #[test]
    fn retired_datagram_flows_parameter() {
        let mut block = Vec::new();
        param(&mut block, id::ZMUX_GOAWAY, &[]);
        param(&mut block, id::RETIRED_ZMUX_DATAGRAM_FLOWS, &[]);
        param(&mut block, id::MAX_DATAGRAM_FRAME_SIZE, &[0x44, 0xb0]);
        let tp = TransportParameters::decode(&block).unwrap();
        assert!(tp.legacy_datagrams && tp.zmux_datagram_family);
        assert_eq!(tp.max_datagram_frame_size, None);
        let local = zmux_default();
        let features = Features::negotiate(&local, &tp);
        assert!(features.goaway && features.legacy_datagrams && !features.same_family);
        // Never encoded.
        let mut buf = [0u8; 64];
        let n = tp.encode(None, &mut buf).unwrap();
        assert!(
            !TransportParameters::decode(&buf[..n])
                .unwrap()
                .legacy_datagrams
        );

        let mut twice = block.clone();
        param(&mut twice, id::RETIRED_ZMUX_DATAGRAM_FLOWS, &[]);
        assert!(TransportParameters::decode(&twice).is_err());
        let mut valued = Vec::new();
        param(&mut valued, id::RETIRED_ZMUX_DATAGRAM_FLOWS, &[0]);
        assert!(TransportParameters::decode(&valued).is_err());
    }

    /// A zmux peer without the family parameter is an earlier endpoint
    /// with datagrams disabled: the same family without datagrams.
    #[test]
    fn zmux_evidence_without_family_parameter() {
        let mut block = Vec::new();
        param(&mut block, id::ZMUX_GOAWAY, &[]);
        param(&mut block, id::ZMUX_PIPE_ACK, &[]);
        param(&mut block, id::MAX_DATAGRAM_FRAME_SIZE, &[0x44, 0xb0]);
        let tp = TransportParameters::decode(&block).unwrap();
        assert!(tp.legacy_datagrams && tp.zmux_datagram_family);
        assert_eq!(tp.max_datagram_frame_size, None);
        let features = Features::negotiate(&zmux_default(), &tp);
        assert!(features.goaway && features.legacy_datagrams && !features.same_family);
        assert!(!features.carrier_datagrams);

        // A block without zmux evidence stays a plain QMux peer.
        let mut plain = Vec::new();
        param(&mut plain, id::MAX_DATAGRAM_FRAME_SIZE, &[0x44, 0xb0]);
        let tp = TransportParameters::decode(&plain).unwrap();
        assert!(tp.is_plain_qmux() && !tp.legacy_datagrams);
        assert_eq!(tp.max_datagram_frame_size, Some(1200));
    }

    /// `zmux_pipe_hold`: empty, read from the block, sent after the other
    /// parameters, and in use only with multipath at both ends.
    #[test]
    fn pipe_hold_parameter() {
        let mut valued = Vec::new();
        param(&mut valued, id::ZMUX_PIPE_HOLD, &[0]);
        assert!(pipe_hold_in(&valued).is_err());
        let mut block = Vec::new();
        param(&mut block, id::ZMUX_PIPE_HOLD, &[]);
        assert!(pipe_hold_in(&block).unwrap());
        assert!(!pipe_hold_in(&[]).unwrap());
        let tp = zmux_default();
        let mut buf = [0u8; 512];
        let n = tp
            .encode_frame_with(None, &[id::ZMUX_PIPE_HOLD], &mut buf)
            .unwrap();
        assert_eq!(n, tp.frame_len_with(None, &[id::ZMUX_PIPE_HOLD]));
        let local = zmux_default();
        let f = Features::negotiate(&local, &local);
        assert!(!f.with_pipe_hold(true, true).pipe_hold, "no multipath");
    }
}
