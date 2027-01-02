//! The transport parameters a listener sends before it knows what a carrier
//! becomes: an [`Offer`] plans and writes them under a candidate
//! configuration, and the session created later, if one is, takes over what
//! was promised.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::opening::Opening;
use super::shape_accounts::{CarrierPayment, EstablishReceipts, OfferedRecord, Payment};
use super::shaping::{Budget, Factory, ShapingBudget};
use super::{Config, InvalidConfig, PipeId, SessionCore, TransmitBuf, transmit};
#[cfg(all(test, feature = "tokio"))]
use crate::proto::TransportErrorCode;
use crate::proto::memory::OfferShare;
use crate::proto::params::TransportParameters;

/// Transport parameters written on a carrier that is not classified yet.
///
/// The candidate configuration shapes the record and bounds what it grants,
/// under the lightweight budget: no session exists, and no session's budget
/// is drawn. A session created on the carrier takes the promise over
/// ([`SessionCore::resume_offer`], [`Offer::transfer`]), a join its bytes
/// ([`Offer::written`]); a carrier that becomes neither is closed behind
/// the parameters ([`Offer::close`]).
pub(crate) struct Offer {
    /// The record machine of the candidate configuration. It never becomes
    /// a session.
    writer: SessionCore,
    parameters: TransportParameters,
    record: TransmitBuf,
    carriage: Carriage,
    /// The session's reservation for the record, until its transfer.
    reserved: Option<Payment>,
    /// What the writer was granted, while the carrier can become anything.
    /// It ends after the writer, which returns the grant.
    share: OfferShare,
}

/// What carries the record.
enum Carriage {
    /// A handshake message, whose own layout and receipt cover its bytes.
    /// The shaper of what follows it on the carrier.
    Message(Option<Arc<dyn Factory>>),
    /// The carrier itself. `at` is the dispatch once there was one.
    Record(Box<OfferedRecord>, Option<Instant>),
}

impl Offer {
    /// The first record of a core under `config` on the carrier's shape,
    /// which `bootstrap` makes; `carried`: inside a handshake message.
    pub(crate) fn plan<E>(
        config: &Arc<Config>,
        carried: bool,
        now: Instant,
        bootstrap: impl FnOnce(Arc<Config>, &mut OfferShare) -> Result<SessionCore, E>,
    ) -> Result<Self, E> {
        let mut candidate = config.clone();
        if carried && config.shaping.shaper.is_some() {
            Arc::make_mut(&mut candidate).shaping.shaper = None;
        }
        if config.shaping.budget.is_some() || candidate.shaping.shaper.is_some() {
            Arc::make_mut(&mut candidate).shaping.budget = candidate
                .shaping
                .shaper
                .is_some()
                .then(|| ShapingBudget::new(Budget::lightweight));
        }
        let mut share = OfferShare::default();
        let mut writer = bootstrap(candidate, &mut share)?;
        let mut record = TransmitBuf::default();
        let mut delay = Duration::ZERO;
        if writer.wants_write(PipeId(0)) {
            writer.poll_transmit(PipeId(0), now, &mut record);
            if record.is_empty()
                && let Some(until) = writer.record_shaping_wait(0)
            {
                // Whoever writes the record waits; here it is planned for then.
                delay = until.saturating_duration_since(now);
                writer.poll_transmit(PipeId(0), until, &mut record);
            }
        }
        // Only the session adopting this record can receive its ACK.
        // Its own dispatch records the sample, so an outstanding offer
        // needs no batch history.
        if let Some(out) = writer.out_mut(0) {
            out.forget_batches();
        }
        let carriage = if carried {
            record.plain_write = None;
            record.take_shape_write();
            Carriage::Message(config.shaping.shaper.clone())
        } else {
            let (baseline, _) = record.wire_progress(record.stream_len());
            let mut offered = OfferedRecord {
                at: now,
                baseline,
                paid: Vec::new(),
                clipped: 0,
                delay,
            };
            if let Some(write) = record.shape_write() {
                let payments = || {
                    std::iter::once(&write.payment).chain(write.covers.iter().map(|c| &c.payment))
                };
                let accounts = writer.accounts();
                offered.paid = payments().flat_map(|p| accounts.receipts(p)).collect();
                offered.clipped = payments().map(Payment::clipped).sum();
            }
            Carriage::Record(Box::new(offered), None)
        };
        Ok(Self {
            parameters: writer.local_parameters(),
            writer,
            record,
            carriage,
            reserved: None,
            share,
        })
    }

    /// The carrier starts the offered session: its grant is a session's.
    pub(crate) fn identified(&mut self) {
        self.share = OfferShare::default();
    }

    /// How long the plan of the record holds it back, from now.
    pub(crate) fn delay(&self) -> Duration {
        match &self.carriage {
            Carriage::Message(_) => Duration::ZERO,
            Carriage::Record(record, _) => record.delay,
        }
    }

    /// The record as the attachment of its carrier pays it: nothing when a
    /// handshake message carries it or it never went out.
    pub(crate) fn written(&self) -> Option<OfferedRecord> {
        match &self.carriage {
            Carriage::Record(record, Some(at)) => Some(OfferedRecord {
                at: *at,
                ..(**record).clone()
            }),
            _ => None,
        }
    }

    /// The session reserved what the record costs.
    pub(crate) fn fund(&mut self, reserved: Payment) {
        self.reserved = Some(reserved);
    }

    /// The carrier units of the record, in order.
    pub(crate) fn units(&self) -> Vec<Vec<u8>> {
        self.record.units()
    }

    pub(crate) fn locator(&self) -> &[u8] {
        self.writer.local_locator()
    }

    /// The carrier took the first byte of the record at `at`.
    pub(crate) fn dispatched(&mut self, at: Instant) {
        if let Carriage::Record(_, dispatched) = &mut self.carriage {
            dispatched.get_or_insert(at);
        }
    }

    /// Checks `config` against the parameters the peer was sent and hands
    /// over what backs them. Only larger stream limits and a larger initial
    /// connection window may differ: the session raises them once it runs.
    pub(super) fn opening(&mut self, config: &Config) -> Result<Opening, InvalidConfig> {
        let offered = &self.parameters;
        let nonce = offered
            .zmux_multipath
            .as_ref()
            .map(|m| m.session_nonce)
            .unwrap_or_default();
        let local = self.writer.local.clone();
        let mut tp = Opening::wanted(config, local.role_nonce, nonce, local.lane_key);
        let requested = Opening::streams(&tp);
        for (wanted, grant) in [
            (&mut tp.initial_max_data, offered.initial_max_data),
            (
                &mut tp.initial_max_streams_bidi,
                offered.initial_max_streams_bidi,
            ),
            (
                &mut tp.initial_max_streams_uni,
                offered.initial_max_streams_uni,
            ),
        ] {
            if let (Some(wanted), Some(grant)) = (wanted, grant) {
                *wanted = (*wanted).min(grant);
            }
        }
        if let (Some(wanted), Some(sent)) = (&mut tp.zmux_multipath, &offered.zmux_multipath) {
            // Assigned by the listener and the carrier, not configured.
            if wanted.locator.as_bytes().is_empty() {
                wanted.locator = sent.locator.clone();
            }
            if self.writer.first_pipe_mode.is_some() {
                wanted.secret_flags = sent.secret_flags;
            }
        }
        if config.replay_parameters().is_none() && local.carrier_datagrams {
            tp.zmux_carrier_datagrams |= tp.max_datagram_frame_size.is_some();
            tp.zmux_carrier_datagram_padding = tp.zmux_carrier_datagrams;
        }
        if tp != *offered {
            return Err(InvalidConfig::new(
                "session_config",
                "changes transport parameters the peer was already sent",
            ));
        }
        let credit = self.writer.receive_credit.take().ok_or(InvalidConfig::new(
            "session_config",
            "the offered parameters were taken before",
        ))?;
        Ok(Opening {
            ledger: credit.domain().clone(),
            local,
            grease: self.writer.grease.clone(),
            credit,
            requested,
        })
    }

    /// Registers the record on `core`, the session created by
    /// [`SessionCore::resume_offer`] on the same carrier, which reserved what
    /// it costs ([`Self::fund`]): the same positions, at its own dispatch.
    pub(crate) fn transfer(&mut self, core: &mut SessionCore) {
        let written = self.written();
        if written.is_none() && matches!(self.carriage, Carriage::Record(..)) {
            return;
        }
        // The record also asks for the first round trip.
        core.ping = std::mem::take(&mut self.writer.ping);
        let reserved = self.reserved.take().unwrap_or_default();
        core.adopt_first_record(self.record.copy(), written.map(|w| (w, reserved)));
    }

    /// Ends the carrier without a session: `CONNECTION_CLOSE` behind the
    /// parameters, under the plan that shaped them and after the `messages`
    /// of a handshake that carried them. The units to write.
    pub(crate) fn close(
        &mut self,
        close: &crate::proto::setup::Close,
        messages: &EstablishReceipts,
        now: Instant,
    ) -> Vec<Vec<u8>> {
        let lane = PipeId(0).lane(0);
        let total = self.record.stream_len();
        self.writer
            .transmit_progress(lane, &mut self.record, total, true, now);
        self.writer.pipe_written(PipeId(0), total, now);
        self.writer.batch_written(lane);
        if let Carriage::Message(shaper) = &mut self.carriage
            && let Some(shaper) = shaper.take()
        {
            // The plan continues what the message left, or the close is plain.
            let payment = CarrierPayment::new(messages.clone(), None);
            if self.writer.admit_carrier(0, &payment).is_ok() {
                let _ = self
                    .writer
                    .set_shaper_budgeted(Some(shaper), Budget::lightweight());
            }
        }
        self.writer.close_unstarted(close, now);
        let mut out = TransmitBuf::default();
        self.writer.poll_transmit(PipeId(0), now, &mut out);
        out.units()
    }
}

impl SessionCore {
    /// Pipe 0 already carried `record` before this session existed: it counts
    /// as the batch this session wrote first. `offered` is what it cost, with
    /// the session's reservation; nothing when a handshake message carried it.
    fn adopt_first_record(
        &mut self,
        mut record: TransmitBuf,
        offered: Option<(OfferedRecord, Payment)>,
    ) {
        let now = self.now;
        let total = record.stream_len();
        let overhead = self
            .att(0)
            .map_or(0, super::pipes::Attachment::write_overhead);
        if let Some(out) = self.out_mut(0) {
            let _ = out.begin_batch(false);
        }
        (self.tx, self.tx_lane) = (0, 0);
        self.count_sent(record.len(), record.records().len() as u64);
        let eliciting = record.eliciting_end();
        self.after_batch(0, &record, eliciting, now);
        record.take_shape_write();
        record.plain_write = None;
        if let Some((offered, payment)) = offered {
            let second = self.dispatch_second(offered.at);
            let wire = offered.baseline.saturating_add(offered.extra());
            if self.shape.is_some() || offered.extra() != 0 {
                let mut write = transmit::ShapeWrite {
                    generation: None,
                    covers: Vec::new(),
                    provisional: None,
                    payment,
                    observation: None,
                    overhead: u64::from(overhead),
                };
                write.commit(self.accounts_mut(), second);
                record.set_shape_write(write);
            } else {
                record.plain_write = Some(transmit::PlainWrite {
                    observe_join: false,
                    second,
                    overhead,
                    provisional: None,
                });
            }
            if self.shape.is_some() || self.activate_join_wire(0) {
                self.observe_handshake(0, wire);
            }
        }
        let lane = PipeId(0).lane(0);
        self.transmit_progress(lane, &mut record, total, true, now);
        self.pipe_written(PipeId(0), total, now);
        self.batch_written(lane);
    }
}

#[cfg(all(test, feature = "tokio", not(loom)))]
mod tests {
    use super::super::shape_accounts::HandshakePayer;
    use super::super::shaping::{
        Account, AccountKind, Balance, Caps, Charge, Limits, RecordPlan, RecordView, Scope,
        ShapedPipe, Shaper, UnitClass,
    };
    use super::super::{PipeAuth, Role, SessionError, State};
    use super::*;
    use crate::proto::record::Framing;

    const P0: PipeId = PipeId(0);

    fn core(config: Arc<Config>, now: Instant) -> Result<SessionCore, crate::ConnectError> {
        let mut core = SessionCore::new(config, Role::Server, Some(Role::Server), now)?;
        core.attach_pipe(P0, Framing::ByteStream, now);
        Ok(core)
    }

    fn offer(config: &Config, now: Instant) -> Offer {
        carried(config, false, now)
    }

    /// The parameters of `config`, `inside` a handshake message, written at `now`.
    fn carried(config: &Config, inside: bool, now: Instant) -> Offer {
        let config = Arc::new(config.clone());
        let mut offer = Offer::plan(&config, inside, now, |c, _| core(c, now)).unwrap();
        offer.dispatched(now);
        offer
    }

    fn take_over(
        offer: &mut Offer,
        config: Config,
        now: Instant,
    ) -> Result<SessionCore, crate::ConnectError> {
        take_over_after(offer, config, EstablishReceipts::default(), now)
    }

    /// The session that takes `offer` and the `messages` written before it over.
    fn take_over_after(
        offer: &mut Offer,
        config: Config,
        messages: EstablishReceipts,
        now: Instant,
    ) -> Result<SessionCore, crate::ConnectError> {
        let mut core = SessionCore::resume_offer(Arc::new(config), offer, now)?;
        let payment = CarrierPayment::new(messages, offer.written());
        let reserved = core
            .admit_carrier(0, &payment)
            .map_err(crate::ConnectError::InvalidConfig)?;
        offer.fund(reserved);
        core.attach_pipe(P0, Framing::ByteStream, now);
        Ok(core)
    }

    /// Adds 100 bytes of padding to every record.
    struct Pad;

    impl Shaper for Pad {
        fn capabilities(&self) -> Caps {
            Caps::PLAN
        }
        fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
            RecordPlan {
                pad: 100,
                ..RecordPlan::default()
            }
        }
    }

    fn padded(budget: &Budget) -> Config {
        let budget = budget.clone();
        Config {
            shaping: crate::ShapingConfig {
                shaper: Some(Arc::new(|_: &ShapedPipe| {
                    Some(Box::new(Pad) as Box<dyn Shaper>)
                })),
                budget: Some(ShapingBudget::new(move || budget.clone())),
                ..Default::default()
            },
            ..Config::default()
        }
    }

    /// The consumed bytes of `name` and the proved ordinary bytes of `core`.
    fn paid(core: &SessionCore, name: &str) -> (u64, u64) {
        let stats = core.shaping_stats();
        let account = stats.account(name).unwrap();
        assert_eq!(account.reserved_bytes, 0);
        (account.consumed_bytes, stats.baseline_bytes)
    }

    /// The padding of the record is the candidate's payment: the session redeems it from
    /// the accounts of the same names, once, also when its own records have another charge.
    #[test]
    fn the_session_redeems_the_padding_of_the_offered_record() {
        let now = Instant::now();
        let mut budget = Budget::lightweight();
        let other = budget.add_account(Account::new(
            "other",
            Scope::Direction,
            AccountKind::Balance(Balance::new(1000, 1000)),
        ));
        let other = budget.add_charge(Charge::new("other", vec![vec![other]]));
        budget.defaults[UnitClass::Record.index()] = Some(other);
        let config = padded(&budget);
        let mut offer = offer(&config, now);
        let wire = offer.units().concat().len() as u64;
        let later = now + Duration::from_secs(3);
        let mut core = take_over(&mut offer, config, later).unwrap();
        offer.transfer(&mut core);
        assert_eq!(paid(&core, "ongoing"), (100, wire - 100));
        assert_eq!(paid(&core, "other"), (0, wire - 100));
        core.shape_activate(0);
        assert_eq!(core.shaping_meters().wire_out, wire);
        assert_eq!(
            core.pipe_stats(P0)
                .unwrap()
                .send
                .as_ref()
                .unwrap()
                .bytes_sent,
            wire
        );

        // Without those accounts, or without padding, there is no session.
        let mut none = padded(&Budget::new(Duration::ZERO));
        none.shaping.budget = Some(ShapingBudget::new(|| Budget::new(Duration::ZERO)));
        let mut quiet = padded(&Budget::lightweight());
        quiet.shaping.limits = Some(Box::new(Limits {
            no_padding: true,
            ..Limits::default()
        }));
        for refusing in [none, quiet] {
            let mut offer = self::offer(&padded(&Budget::lightweight()), now);
            assert!(matches!(
                take_over(&mut offer, refusing, now),
                Err(crate::ConnectError::InvalidConfig(_))
            ));
        }
    }

    /// A plan that holds the record back says how long: its writer waits, and the session
    /// counts the wait.
    #[test]
    fn a_delayed_record_waits_at_its_writer() {
        struct Delay;
        impl Shaper for Delay {
            fn capabilities(&self) -> Caps {
                Caps::PLAN
            }
            fn sample_record(&mut self, _: &RecordView) -> RecordPlan {
                RecordPlan {
                    pad: 10,
                    delay: Duration::from_millis(1),
                    ..RecordPlan::default()
                }
            }
        }
        let now = Instant::now();
        let mut config = padded(&Budget::lightweight());
        config.shaping.shaper = Some(Arc::new(|_: &ShapedPipe| {
            Some(Box::new(Delay) as Box<dyn Shaper>)
        }));
        let mut offer = offer(&config, now);
        assert_eq!(offer.delay(), Duration::from_millis(1));
        assert_eq!(offer.units().len(), 1);
        let mut core = take_over(&mut offer, config, now).unwrap();
        offer.transfer(&mut core);
        assert_eq!(paid(&core, "ongoing").0, 10);
        assert_eq!(core.shaping_stats().stall_spent, offer.delay());
    }

    /// Parameters inside a handshake message are that message's bytes: the record adds its
    /// position, and nothing to what the receipt counts.
    #[test]
    fn carried_parameters_are_counted_by_their_message() {
        let now = Instant::now();
        let config = padded(&Budget::lightweight());
        let mut offer = carried(&config, true, now);
        assert!(offer.written().is_none());
        let wire = offer.units().concat().len() as u64;
        let mut payer = HandshakePayer::new(None, &Limits::default());
        assert!(payer.pay(None, 500, 40, Duration::from_millis(2)));
        payer.dispatched();
        let messages = payer.into_receipts();
        let now = Instant::now();
        let mut core = take_over_after(&mut offer, config, messages, now).unwrap();
        offer.transfer(&mut core);
        assert_eq!(
            core.pipe_stats(P0)
                .unwrap()
                .send
                .as_ref()
                .unwrap()
                .bytes_sent,
            wire
        );
        assert_eq!(paid(&core, "handshake"), (40, 500));
        assert_eq!(paid(&core, "ongoing"), (0, 500));
        core.shape_activate(0);
        assert_eq!(core.shaping_meters().wire_out, 540);
        assert_eq!(core.shaping_stats().stall_spent, Duration::from_millis(2));
    }

    /// Receipts carry the host's time and the session keeps its own: what elapsed on the
    /// host's counts back from the session's now.
    #[test]
    fn receipts_cross_into_a_shifted_session_clock() {
        for shift in [0, 100_000] {
            let first = Instant::now();
            let host = first + Duration::from_secs(5);
            let now = host + Duration::from_secs(shift);
            let mut payer = HandshakePayer::new(None, &Limits::default());
            for _ in 0..2 {
                assert!(payer.pay(None, 100, 10, Duration::ZERO));
            }
            let mut payment = CarrierPayment::new(payer.into_receipts(), None);
            payment.taken = host;
            payment.messages.0[0].at = first;
            payment.messages.0[1].at = first + Duration::from_secs(3);
            let mut core = SessionCore::new(Config::default(), Role::Client, None, now).unwrap();
            core.admit_carrier(0, &payment).unwrap();
            assert_eq!(core.shape_at().second, 5);
            let baseline = |core: &SessionCore| {
                core.shaping_stats()
                    .account("ongoing")
                    .unwrap()
                    .baseline_bytes
            };
            assert_eq!(baseline(&core), Some(200));
            // The built-in window is ten seconds: the first message leaves it first.
            core.tick(now + Duration::from_secs(6));
            assert_eq!(baseline(&core), Some(100));
            core.tick(now + Duration::from_secs(9));
            assert_eq!(baseline(&core), Some(0));
        }
    }

    /// Moves what both ends have to write until neither has any.
    fn pump(a: &mut SessionCore, b: &mut SessionCore, now: Instant) {
        for _ in 0..16 {
            for a_to_b in [true, false] {
                let (from, to) = if a_to_b {
                    (&mut *a, &mut *b)
                } else {
                    (&mut *b, &mut *a)
                };
                let mut out = TransmitBuf::default();
                from.poll_transmit(P0, now, &mut out);
                for unit in out.units() {
                    from.pipe_written(P0, unit.len() as u64, now);
                    to.receive(P0, &unit, now);
                }
            }
        }
    }

    #[test]
    fn a_session_takes_the_offered_parameters_over() {
        let now = Instant::now();
        let mut config = Config::multipath(PipeAuth {
            psk: Some(crate::JoinSecret::new([7; 32])),
            ..Default::default()
        });
        config.max_incoming_streams = 4;
        let mut offer = offer(&config, now);
        let wire = offer.units().concat();
        let offered = offer.parameters.clone();

        config.max_incoming_streams = 9;
        let mut server = take_over(&mut offer, config.clone(), now).unwrap();
        offer.transfer(&mut server);
        assert_eq!(server.local_parameters(), offered);
        assert_eq!(
            server
                .pipe_stats(P0)
                .unwrap()
                .send
                .as_ref()
                .unwrap()
                .bytes_sent,
            wire.len() as u64
        );

        let mut client = SessionCore::new(config, Role::Client, None, now).unwrap();
        client.attach_pipe(P0, Framing::ByteStream, now);
        client.receive(P0, &wire, now);
        pump(&mut client, &mut server, now);
        assert!(
            client.is_established() && server.is_established(),
            "{:?} {:?}",
            client.error(),
            server.error()
        );
        assert_eq!(client.session_binding(), server.session_binding());
        // The larger limit reaches the peer as the session runs.
        let mut opened = 0;
        for _ in 0..12 {
            while let Ok(key) = client.open(crate::Dir::Bidi) {
                client.write(key, b"x").unwrap();
                opened += 1;
            }
            pump(&mut client, &mut server, now);
        }
        assert_eq!(opened, 9);
    }

    #[test]
    fn offered_parameters_bind_the_selected_configuration() {
        let now = Instant::now();
        let base = Config {
            max_incoming_streams: 4,
            ..Config::default()
        };
        let mut larger = base.clone();
        larger.windows.initial_connection_receive_window *= 2;
        take_over(&mut offer(&base, now), larger, now).unwrap();

        let mut fewer = base.clone();
        fewer.max_incoming_streams = 3;
        let mut window = base.clone();
        window.windows.initial_stream_receive_window += 1;
        let mut idle = base.clone();
        idle.timeouts.max_idle_timeout = Some(Duration::from_secs(5));
        let datagrams = Config {
            enable_datagrams: !base.enable_datagrams,
            ..base.clone()
        };
        for changed in [fewer, window, idle, datagrams] {
            assert!(matches!(
                take_over(&mut offer(&base, now), changed, now),
                Err(crate::ConnectError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn a_refused_carrier_is_closed_behind_the_parameters() {
        let now = Instant::now();
        let config = Config::default();
        let mut offer = offer(&config, now);
        let mut client = SessionCore::new(config.clone(), Role::Client, None, now).unwrap();
        client.attach_pipe(P0, Framing::ByteStream, now);
        client.receive(P0, &offer.units().concat(), now);
        // Also once a session was refused on it.
        let mut changed = config;
        changed.windows.initial_stream_receive_window += 1;
        assert!(take_over(&mut offer, changed, now).is_err());
        for unit in offer.close(
            &crate::proto::setup::Close::REFUSED,
            &EstablishReceipts::default(),
            now,
        ) {
            client.receive(P0, &unit, now);
        }
        assert!(client.state() >= State::Closing);
        assert!(matches!(
            client.error(),
            Some(SessionError::TransportClosed {
                code: TransportErrorCode::CONNECTION_REFUSED,
                remote: true,
                ..
            })
        ));
    }

    #[test]
    fn an_abandoned_offer_returns_its_credit() {
        let now = Instant::now();
        let budget = crate::MemoryBudget::new(Some(64 << 20));
        let config = Config {
            memory_budget: Some(budget.clone()),
            ..Config::default()
        };
        let mut first = offer(&config, now);
        let held = budget.used();
        assert_ne!(held, 0);
        let core = take_over(&mut first, config.clone(), now).unwrap();
        // Handed over, not reserved twice.
        assert_eq!(budget.used(), held);
        drop((first, core));
        assert_eq!(budget.used(), 0);
        drop(offer(&config, now));
        assert_eq!(budget.used(), 0);
    }
}
