//! Tests for machine compilation and installation.

#[path = "../../tests/common/core_pair.rs"]
mod core_pair;

use std::sync::Arc;
use std::time::Duration;

use zmux::shaping::{Caps, Effects, Event, EventKind, InjectionAmount, Shaper};
use zmux::{PipeId, Role};
use zmux_shaping::{Bundle, MachineFactory, Options, parse_limits};

#[test]
fn limits_and_budget_require_a_bounded_account() {
    let limits = parse_limits(
        br#"{"wire":{"ceiling":100,"initial":20},"profile":{
        "window_seconds":10,"floor_bytes":540,"extra_bytes_ppm":50000,"max_added_delay":250}}"#,
    )
    .unwrap();
    assert_eq!(limits.wire.unwrap().ceiling, 100);
    assert_eq!(
        limits.profile.unwrap().max_added_delay,
        Duration::from_micros(250)
    );
    assert!(parse_limits(br#"{"wire":{"initial":1}}"#).is_err());
    assert!(parse_limits(br#"{"wire":{"ceiling":0,"initial":1}}"#).is_err());

    let invalid = br#"{"kinds":{"default":[{}]},"session_budget":{"up":{"wire":{
        "ceiling":{"t":[[1,2,3]],"scope":"session"},"initial":{"t":[[1,1,3]],"scope":"session"}}}}}"#;
    assert_eq!(
        Bundle::from_json(invalid, &Options::default())
            .unwrap_err()
            .class(),
        "range"
    );
    let valid = br#"{"kinds":{"default":[{}]},"session_budget":{"up":{"wire":{
        "ceiling":100,"initial":{"t":[[1,20,20]],"scope":"session"}}}}}"#;
    let bundle = Bundle::from_json(valid, &Options::default()).unwrap();
    let budget = bundle
        .direction_budget(Role::Client)
        .unwrap()
        .ask()
        .unwrap();
    assert_eq!(budget.wire.unwrap().initial, 20);
}

#[test]
fn outbound_and_native_planning_use_distinct_machine_entrances() {
    use zmux::shaping::{DatagramPlan, DatagramView};
    let definition = br#"{"include_control":true,"machines":[{"start":0,"timers":1,"states":[
        {"record":{"pad":7},"datagram":{"pad_to":17},"next":[{"on":"datagram_plan","to":1}]},
        {"record":{"pad":11},"enter":[{"op":"inject","len":9},{"op":"timer","slot":0,"after":5}],
         "next":[{"on":"outbound","to":2}]},
        {"enter":[{"op":"inject","after":0,"len":5}],
         "next":[{"on":"injection_rejected","to":1}]}]}]}"#;
    let factory = MachineFactory::from_json(definition, Options::default()).unwrap();
    assert!(
        factory
            .capabilities()
            .contains(Caps::OUTBOUND | Caps::INCLUDE_CONTROL | Caps::DATAGRAM_PLAN)
    );
    let mut shaper = factory.shaper();
    let pipe = PipeId::new(0);
    shaper.on_event(
        &Event::new(EventKind::Start, pipe, 0),
        &mut Effects::default(),
    );
    let mut plan = DatagramPlan::default();
    shaper.plan_datagram(&DatagramView::new(pipe, 0, 8, 1280, 1280), &mut plan);
    assert_eq!(plan.unit.pad_to, 17);
    assert_eq!(
        plan.effects.inject.flatten().unwrap().amount,
        InjectionAmount::Len(9)
    );
    let mut effects = Effects::default();
    let mut outbound = Event::new(EventKind::Outbound, pipe, 1);
    outbound.data = true;
    shaper.on_event(&outbound, &mut effects);
    let request = effects.inject.flatten().unwrap();
    assert_eq!(request.amount, InjectionAmount::Len(5));

    let mut reject = Event::new(EventKind::InjectionRejected, pipe, 1);
    reject.request_owner = Some(request.owner);
    effects = Effects::default();
    shaper.on_event(&reject, &mut effects);
    assert_eq!(effects, Effects::default());
    reject.request_id = request.id;
    shaper.on_event(&reject, &mut effects);
    assert_eq!(effects.wake, Some(Some(6)));
    assert_eq!(
        effects.inject.flatten().unwrap().amount,
        InjectionAmount::Len(9)
    );
}

#[test]
fn a_rate_conflict_preserves_the_published_policy() {
    let definition = |rate: u32| {
        serde_json::json!({"machines":[{
            "start":0,"states":[{"enter":[{"op":"rate","rate":rate,"burst":64}]}]
        }]})
        .to_string()
    };
    let compile = |rate| MachineFactory::from_json(definition(rate).as_bytes(), Options::default());
    assert_eq!(compile(31_999).unwrap_err().class(), "conflict");
    let mut pair = core_pair::CorePair::new(zmux::Config::default(), zmux::Config::default());
    pair.a
        .set_shaper(Some(Arc::new(compile(3_000_000).unwrap())))
        .unwrap();
    let prior = pair.a.shaping_stats();
    // The standalone bucket can recover in 2 ms. The session has a longer
    // indivisible preamble and must reject this same rate at publication.
    let rejected = pair
        .a
        .set_shaper(Some(Arc::new(compile(32_000).unwrap())))
        .unwrap_err();
    assert!(rejected.reason().contains("conflict"));
    assert_eq!(pair.a.shaping_stats(), prior);
}

#[test]
fn direction_budgets_carry_the_gate_certificate_even_without_settings() {
    use zmux::shaping::{Limits, ProfileLimits};

    let mut raw = serde_json::json!({"kinds":{
        "default": [{}],
        "quic": [{"machines":[{"start":0,"states":[{"enter":[{"op":"rate","rate":4_080_000,"burst":64}]}]}]}]
    }});
    let compile = |raw: &serde_json::Value| {
        Bundle::from_json(raw.to_string().as_bytes(), &Options::default())
    };
    let bundle = compile(&raw).unwrap();
    for role in [Role::Client, Role::Server] {
        let budget = bundle.direction_budget(role).unwrap().ask().unwrap();
        assert_eq!(budget.required_gate_wait, Duration::from_micros(2000));
        assert!(budget.profile.is_none() && budget.wire.is_none());
    }
    assert!(bundle.direction_budget(Role::Auto).is_none());

    raw["kinds"]["quic"][0]["machines"][0]["states"][0]["enter"][0]["rate"] = 4_079_999.into();
    assert_eq!(compile(&raw).unwrap_err().class(), "conflict");
    let settings = serde_json::json!({"profile":{"window_seconds":10,"extra_bytes_ppm":50_000,"floor_bytes":540,"max_added_delay":2001}});
    raw["session_budget"] = serde_json::json!({"up":settings});
    assert_eq!(compile(&raw).unwrap_err().class(), "conflict");
    raw["session_budget"]["down"] = settings;
    let bundle = Arc::new(compile(&raw).unwrap());
    let mut config = zmux::Config::default();
    config.shaper = Some(bundle.clone());
    config.shaping_budget = bundle.direction_budget(Role::Client);
    let budget = config.shaping_budget.as_ref().unwrap().ask().unwrap();
    assert_eq!(budget.required_gate_wait, Duration::from_micros(2001));

    let mut limits = Limits::default();
    limits.profile = Some(ProfileLimits::LIGHTWEIGHT);
    config.shaping_limits = Some(Box::new(limits));
    assert!(
        config
            .prepare_establish_shaping(Role::Client)
            .unwrap_err()
            .reason()
            .contains("conflict")
    );
    let mut pair = core_pair::CorePair::new(zmux::Config::default(), zmux::Config::default());
    pair.a.set_shaper_budgeted(Some(bundle), budget).unwrap();
    assert!(
        pair.a
            .set_shaping_limits(limits)
            .unwrap_err()
            .reason()
            .contains("conflict")
    );
}

#[test]
fn a_bundle_without_a_budget_takes_the_direction_of_the_role() {
    let raw = br#"{"kinds":{"default":[{}]},"session_budget":{
        "up":{"wire":{"ceiling":23,"initial":23}},"down":{"wire":{"ceiling":29,"initial":29}}}}"#;
    let bundle = Arc::new(Bundle::from_json(raw, &Options::default()).unwrap());
    let mut config = zmux::Config::default();
    config.shaper = Some(bundle.clone());
    let pair = core_pair::CorePair::new(config.clone(), config.clone());
    assert_eq!(pair.a.shaping_meters().wire_left, 23, "a client sends up");
    assert_eq!(pair.b.shaping_meters().wire_left, 29, "a server sends down");

    // An explicit budget wins over the bundle's.
    let mut explicit = config.clone();
    let own =
        zmux::shaping::Budget::new(Some(zmux::shaping::Account::new(41, 41, 0, 0)), None, false);
    explicit.shaping_budget = Some(zmux::shaping::ShapingBudget::new(move || own));
    let pair = core_pair::CorePair::new(explicit.clone(), explicit);
    assert_eq!(pair.a.shaping_meters().wire_left, 41);
    assert_eq!(pair.b.shaping_meters().wire_left, 41);
}
