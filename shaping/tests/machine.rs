//! Tests for machine compilation and installation.

#[path = "../../tests/common/core_pair.rs"]
mod core_pair;

use std::sync::Arc;
use std::time::Duration;

use zmux::shaping::{
    Budget, Caps, Effects, Event, EventKind, Factory, InjectionAmount, RecordView, Shaper, Transfer,
};
use zmux::{PipeId, Role};
use zmux_shaping::{Bundle, MachineFactory, Options, parse_limits};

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

fn budget(max_added_delay: u64) -> serde_json::Value {
    serde_json::json!({
        "max_added_delay": max_added_delay,
        "accounts": {
            "burst": {"scope": "direction", "kind": "balance", "ceiling": 9, "gated": true},
            "ongoing": {"scope": "direction", "kind": "window",
                        "window_seconds": 10, "extra_bytes_ppm": 50_000, "floor_bytes": 540},
        },
        "charges": {"head": [["burst", "ongoing"]]},
        "defaults": {"record": "head"},
    })
}

/// A session takes its budget from the bundle by the direction its role sends, unless the
/// configuration gives one.
#[test]
fn a_session_takes_the_budget_of_the_direction_its_role_sends() {
    let cover = |ceiling: u64| {
        let mut budget = budget(2000);
        budget["accounts"]["cover"] = serde_json::json!({
            "scope": "direction", "kind": "balance", "ceiling": ceiling, "initial": ceiling});
        budget
    };
    let raw = serde_json::json!({"kinds": {"default": [{}]},
        "session_budget": {"up": cover(23), "down": cover(29)}});
    let bundle =
        Arc::new(Bundle::from_json(raw.to_string().as_bytes(), &Options::default()).unwrap());
    let mut config = zmux::Config::default();
    config.shaping.shaper = Some(bundle);
    let balance = |core: &zmux::__private::session::SessionCore| {
        core.shaping_stats().account("cover").unwrap().balance
    };
    let pair = core_pair::CorePair::new(config.clone(), config.clone());
    assert_eq!(balance(&pair.a), Some(23), "a client sends up");
    assert_eq!(balance(&pair.b), Some(29), "a server sends down");

    // An explicit budget wins over the bundle's.
    let mut explicit = config;
    let mut own = Budget::lightweight();
    own.add_account(zmux::shaping::Account::new(
        "cover",
        zmux::shaping::Scope::Direction,
        zmux::shaping::AccountKind::Balance(zmux::shaping::Balance::new(41, 41)),
    ));
    explicit.shaping.budget = Some(zmux::shaping::ShapingBudget::new(move || own.clone()));
    let pair = core_pair::CorePair::new(explicit.clone(), explicit);
    assert_eq!(balance(&pair.a), Some(41));
    assert_eq!(balance(&pair.b), Some(41));
}

#[test]
fn direction_budgets_carry_the_gate_certificate_even_without_settings() {
    let mut raw = serde_json::json!({"kinds":{
        "default": [{}],
        "quic": [{"machines":[{"start":0,"states":[{"enter":[{"op":"rate","rate":4_080_000,"burst":64}]}]}]}]
    }});
    let compile = |raw: &serde_json::Value| {
        Bundle::from_json(raw.to_string().as_bytes(), &Options::default())
    };
    let bundle = compile(&raw).unwrap();
    let mut built_in = Budget::lightweight();
    built_in.required_gate_wait = Duration::from_micros(2000);
    for role in [Role::Client, Role::Server] {
        let budget = bundle.direction_budget(role).unwrap().ask().unwrap();
        assert_eq!(budget, built_in);
    }
    assert!(bundle.direction_budget(Role::Auto).is_none());

    raw["kinds"]["quic"][0]["machines"][0]["states"][0]["enter"][0]["rate"] = 4_079_999.into();
    assert_eq!(compile(&raw).unwrap_err().class(), "conflict");
    raw["session_budget"] = serde_json::json!({"up": budget(2001)});
    assert_eq!(compile(&raw).unwrap_err().class(), "conflict");
    raw["session_budget"]["down"] = budget(2001);
    let source = compile(&raw).unwrap().direction_budget(Role::Client);
    let budget = source.unwrap().ask().unwrap();
    assert_eq!(budget.required_gate_wait, Duration::from_micros(2001));

    let limits = parse_limits(br#"{"max_added_delay":2000}"#).unwrap();
    let rejected = budget.validate_under(&limits).unwrap_err();
    assert!(rejected.reason().contains("conflict"));
}

/// A machine holds one position for a name, whichever direction its session sends.
#[test]
fn a_name_has_one_position_in_both_directions() {
    let mut down = budget(2000);
    down["accounts"]["a"] = serde_json::json!({"scope": "pipe", "kind": "open"});
    down["charges"]["a"] = serde_json::json!([["a"]]);
    let raw = serde_json::json!({
        "session_budget": {"up": budget(2000), "down": down},
        "kinds": {"default": [{"machines": [{"start": 0, "states": [{
            "record": {"charge": "head"},
            "enter": [{"op": "release", "account": "burst", "len": 1, "for": 1}],
        }]}]}]},
    });
    let bundle = Bundle::from_json(raw.to_string().as_bytes(), &Options::default()).unwrap();
    let mut shaper = bundle
        .resolve("default")
        .unwrap()
        .factory()
        .unwrap()
        .shaper();
    let mut effects = Effects::default();
    shaper.on_event(
        &Event::new(EventKind::Start, PipeId::new(0), 0),
        &mut effects,
    );
    shaper.begin_records();
    let plan = shaper.sample_record(&RecordView::new(PipeId::new(0), 0, 0, 8192, 0));
    shaper.finish_records(1);
    for role in [Role::Client, Role::Server] {
        let budget = bundle.direction_budget(role).unwrap().ask().unwrap();
        assert_eq!(plan.charge, budget.charge("head"));
        let burst = budget.account("burst").unwrap();
        let release = Transfer::Release {
            account: burst,
            len: 1,
            for_us: 1,
        };
        assert_eq!(effects.transfers, [release]);
    }
}
