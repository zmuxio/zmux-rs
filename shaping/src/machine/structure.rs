//! Proves that autonomous timer and feedback paths cannot run forever at one timestamp.
use std::collections::{BTreeSet, HashMap};

use super::{Action, Error, Machine, Placement, State, Transition, Trigger, cycle_components, err};

type Nodes = BTreeSet<usize>;
type Graph = Vec<Vec<usize>>;

fn reachable(graph: &Graph, root: impl IntoIterator<Item = usize>) -> Nodes {
    let mut seen = Nodes::new();
    let mut todo: Vec<_> = root.into_iter().collect();
    while let Some(node) = todo.pop() {
        if seen.insert(node) {
            todo.extend(graph[node].iter().copied());
        }
    }
    seen
}

fn actions(state: &State) -> &[Action] {
    let end = state
        .enter
        .iter()
        .position(|a| matches!(a, Action::Restart));
    &state.enter[..end.map_or(state.enter.len(), |i| i + 1)]
}

fn conditional(t: &Transition) -> bool {
    t.cond.is_some() || t.prob.is_some()
}

fn possible(state: &State, on: Trigger) -> impl Iterator<Item = &Transition> {
    let mut done = false;
    state.next.iter().filter(move |t| {
        if done || t.on != on {
            return false;
        }
        done = !conditional(t);
        true
    })
}

fn zero_slot(action: &Action) -> Option<u32> {
    match action {
        Action::Sub { slot, .. } => Some(*slot),
        Action::Set { slot, value } | Action::Add { slot, value } if value.lower() == 0 => {
            Some(*slot)
        }
        _ => None,
    }
}

fn countdown(states: &[State], graph: &Graph, group: &Nodes) -> bool {
    let slots: BTreeSet<_> = group
        .iter()
        .flat_map(|&i| actions(&states[i]))
        .filter_map(|a| match a {
            Action::Sub { slot, .. } => Some(*slot),
            _ => None,
        })
        .collect();
    for slot in slots {
        if group.iter().flat_map(|&i| actions(&states[i])).any(|a| {
            matches!(a, Action::Set { slot: own, .. } | Action::Add { slot: own, .. } if *own == slot)
        }) {
            continue;
        }
        let mut remainder = group.clone();
        for &i in group {
            let state = &states[i];
            let played = actions(state);
            let exits: Vec<_> = possible(state, Trigger::Zero(slot)).collect();
            if exits.last().is_none_or(|t| conditional(t))
                || exits.iter().any(|t| group.contains(&(t.to as usize)))
                || matches!(played.last(), Some(Action::Restart))
            {
                continue;
            }
            for a in played {
                if matches!(a, Action::Sub { slot: own, value } if *own == slot && value.lower() > 0)
                {
                    remainder.remove(&i);
                    break;
                }
                if zero_slot(a).is_some_and(|s| possible(state, Trigger::Zero(s)).next().is_some())
                {
                    break;
                }
            }
        }
        if cycle_components(&restricted(graph, &remainder)).is_empty() {
            return true;
        }
    }
    false
}

fn restricted(graph: &Graph, nodes: &Nodes) -> Graph {
    graph
        .iter()
        .enumerate()
        .map(|(i, to)| {
            if nodes.contains(&i) {
                to.iter().copied().filter(|j| nodes.contains(j)).collect()
            } else {
                Vec::new()
            }
        })
        .collect()
}

fn synchronous_entry(machine: &Machine) -> (Graph, Nodes) {
    let mut terminal = Nodes::new();
    let chain = machine
        .states
        .iter()
        .enumerate()
        .map(|(i, state)| {
            let played = actions(state);
            if played.iter().any(|a| matches!(a, Action::Stop)) {
                return Vec::new();
            }
            if matches!(played.last(), Some(Action::Restart)) {
                return vec![machine.start as usize];
            }
            let entries: Vec<_> = possible(state, Trigger::Enter).collect();
            if entries.last().is_none_or(|t| conditional(t)) {
                terminal.insert(i);
            }
            entries
                .into_iter()
                .chain(
                    played
                        .iter()
                        .filter_map(zero_slot)
                        .flat_map(|s| possible(state, Trigger::Zero(s))),
                )
                .map(|t| t.to as usize)
                .collect()
        })
        .collect();
    (chain, terminal)
}

fn publication_states(
    chain: &Graph,
    terminal: &Nodes,
    origin: usize,
    overwrites: impl Fn(usize) -> bool,
) -> Nodes {
    let mut destinations = Nodes::new();
    let mut seen = Nodes::new();
    let mut todo = vec![origin];
    while let Some(i) = todo.pop() {
        if (i == origin || !overwrites(i)) && seen.insert(i) {
            if terminal.contains(&i) {
                destinations.insert(i);
            }
            todo.extend(chain[i].iter().copied());
        }
    }
    destinations
}

fn ext(on: Trigger) -> bool {
    !matches!(
        on,
        Trigger::InjectionAccepted | Trigger::InjectionRejected | Trigger::Enter | Trigger::Zero(_)
    )
}

fn zero_cover(action: &Action) -> bool {
    matches!(action, Action::Inject { after, place: Placement::MergeOpportunistic | Placement::Standalone, .. } if after.lower() == 0)
}

pub(super) fn validate(
    machines: &[Machine],
    cover_layout_entries: &[Trigger],
) -> Result<(), Error> {
    let mut publishers = 0;
    let mut broadcast = 0;
    let mut external = false;
    for machine in machines {
        let played = machine.states.iter().flat_map(actions);
        publishers += usize::from(played.clone().any(|a| matches!(a, Action::Inject { .. })));
        broadcast += usize::from(played.clone().any(zero_cover));
        external |= machine
            .states
            .iter()
            .flat_map(|s| &s.next)
            .any(|t| ext(t.on));
    }
    for machine in machines {
        validate_machine(
            machine,
            publishers > 1 && external,
            broadcast > 1,
            cover_layout_entries,
        )?;
    }
    Ok(())
}

fn basic(machine: &Machine) -> Result<(), Error> {
    let states = &machine.states;
    let mut sync: Graph = states
        .iter()
        .map(|state| {
            let mut edges: Vec<_> = state
                .next
                .iter()
                .filter(|t| matches!(t.on, Trigger::Enter | Trigger::Zero(_)))
                .map(|t| t.to as usize)
                .collect();
            if matches!(actions(state).last(), Some(Action::Restart)) {
                edges.push(machine.start as usize);
            }
            edges
        })
        .collect();
    for (edges, state) in sync.iter_mut().zip(states) {
        edges.extend(
            state
                .next
                .iter()
                .filter(|t| {
                    ext(t.on)
                        || matches!(
                            t.on,
                            Trigger::InjectionAccepted | Trigger::InjectionRejected
                        )
                })
                .map(|t| t.to as usize),
        );
    }
    if reachable(&sync, [machine.start as usize]).len() != states.len() {
        return Err(err("unreachable", "state"));
    }
    for (edges, state) in sync.iter_mut().zip(states) {
        edges.truncate(
            state
                .next
                .iter()
                .filter(|t| matches!(t.on, Trigger::Enter | Trigger::Zero(_)))
                .count()
                + usize::from(matches!(actions(state).last(), Some(Action::Restart))),
        );
    }
    if !cycle_components(&sync).is_empty() {
        return Err(err("cycle", "enter, zero or restart"));
    }
    Ok(())
}

fn publishers<'a>(
    states: &'a [State],
    chain: &Graph,
    terminal: &Nodes,
) -> Vec<(usize, &'a Action, Nodes)> {
    let intents: Vec<_> = states
        .iter()
        .map(|s| {
            actions(s)
                .iter()
                .rposition(|a| matches!(a, Action::Inject { .. } | Action::InjectCancel))
        })
        .collect();
    let resets: Vec<_> = states
        .iter()
        .map(|s| actions(s).iter().any(|a| matches!(a, Action::Reset)))
        .collect();
    intents
        .iter()
        .enumerate()
        .filter_map(|(i, &last)| {
            let last = last?;
            let played = actions(&states[i]);
            let action = &played[last];
            let target = match action {
                Action::Inject { target, .. } => *target,
                _ => return None,
            };
            if target
                && played[last + 1..]
                    .iter()
                    .any(|a| matches!(a, Action::Reset))
            {
                return None;
            }
            let destinations = publication_states(chain, terminal, i, |j| {
                (target && resets[j])
                    || intents[j].is_some_and(|k| {
                        !matches!(
                            actions(&states[j])[k],
                            Action::Inject {
                                place: Placement::MergeStreamFirstFrame,
                                ..
                            }
                        )
                    })
            });
            (!destinations.is_empty()).then_some((i, action, destinations))
        })
        .collect()
}

fn timer_arms(states: &[State], chain: &Graph, terminal: &Nodes) -> Vec<BTreeSet<u32>> {
    let timers: Vec<HashMap<_, _>> = states
        .iter()
        .map(|state| {
            actions(state)
                .iter()
                .filter_map(|a| match a {
                    Action::Timer { slot, after } => Some((*slot, after.lower() == 0)),
                    Action::TimerCancel { slot } => Some((*slot, false)),
                    _ => None,
                })
                .collect()
        })
        .collect();
    timers
        .iter()
        .enumerate()
        .map(|(i, arms)| {
            arms.iter()
                .filter_map(|(&slot, &zero)| {
                    (zero
                        && !publication_states(chain, terminal, i, |j| {
                            timers[j].contains_key(&slot)
                        })
                        .is_empty())
                    .then_some(slot)
                })
                .collect()
        })
        .collect()
}

fn validate_machine(
    machine: &Machine,
    shared_slot: bool,
    shared_accept: bool,
    layouts: &[Trigger],
) -> Result<(), Error> {
    basic(machine)?;
    let states = &machine.states;
    if !states
        .iter()
        .flat_map(actions)
        .any(|a| matches!(a, Action::Timer { .. } | Action::Inject { .. }))
    {
        return Ok(());
    }
    let (chain, terminal) = synchronous_entry(machine);
    let timers = timer_arms(states, &chain, &terminal);
    let publishers = publishers(states, &chain, &terminal);
    let mut graph = chain.clone();
    let mut zero_accept = Nodes::new();
    let mut layout_edges = Vec::new();
    for (i, action, destinations) in &publishers {
        let Action::Inject {
            after,
            target,
            place,
            ..
        } = action
        else {
            unreachable!()
        };
        let mut events = Vec::new();
        if zero_cover(action) {
            events.extend([Trigger::InjectionAccepted, Trigger::InjectionRejected]);
            zero_accept.insert(*i);
        } else if (after.lower() == 0 && *target) || *place == Placement::MergeStreamFirstFrame {
            events.push(Trigger::InjectionRejected);
        }
        for &j in destinations {
            graph[*i].extend(
                events
                    .iter()
                    .flat_map(|&event| possible(&states[j], event))
                    .map(|t| t.to as usize),
            );
            if *place != Placement::MergeStreamFirstFrame {
                for t in layouts
                    .iter()
                    .flat_map(|&event| possible(&states[j], event))
                {
                    graph[*i].push(t.to as usize);
                    layout_edges.push((*i, t.to as usize));
                }
            }
        }
    }
    if shared_slot || supersedes(states, &chain, &publishers) {
        for (i, _, destinations) in &publishers {
            graph[*i].extend(
                destinations
                    .iter()
                    .flat_map(|&j| possible(&states[j], Trigger::InjectionRejected))
                    .map(|t| t.to as usize),
            );
        }
    }
    let proof = Proof {
        states,
        graph,
        timers,
        layout_edges,
    };
    proof.check(None)?;
    if shared_accept && !zero_accept.is_empty() {
        proof.check(Some(&zero_accept))?;
    }
    Ok(())
}

fn supersedes(states: &[State], chain: &Graph, publishers: &[(usize, &Action, Nodes)]) -> bool {
    let origins: Nodes = publishers.iter().map(|(i, _, _)| *i).collect();
    let pending: Graph = chain
        .iter()
        .zip(states)
        .map(|(edges, state)| {
            edges
                .iter()
                .copied()
                .chain(
                    state
                        .next
                        .iter()
                        .filter(|t| ext(t.on))
                        .map(|t| t.to as usize),
                )
                .collect()
        })
        .collect();
    let roots = publishers.iter().flat_map(|(_, _, to)| to.iter().copied());
    let mut visits = HashMap::new();
    reachable(&pending, roots).iter().any(|&j| {
        states[j].next.iter().filter(|t| ext(t.on)).any(|t| {
            *visits
                .entry(t.to)
                .or_insert_with(|| !reachable(chain, [t.to as usize]).is_disjoint(&origins))
        })
    })
}

struct Proof<'a> {
    states: &'a [State],
    graph: Graph,
    timers: Vec<BTreeSet<u32>>,
    layout_edges: Vec<(usize, usize)>,
}

impl Proof<'_> {
    fn check(&self, producers: Option<&Nodes>) -> Result<(), Error> {
        let mut todo = vec![(0..self.states.len()).collect::<Nodes>()];
        while let Some(nodes) = todo.pop() {
            let slots: BTreeSet<_> = nodes
                .iter()
                .flat_map(|&i| self.timers[i].iter().copied())
                .collect();
            let mut causal = restricted(&self.graph, &nodes);
            for &i in &nodes {
                let state = &self.states[i];
                causal[i].extend(
                    slots
                        .iter()
                        .flat_map(|&s| possible(state, Trigger::Timer(s)))
                        .chain(
                            producers
                                .into_iter()
                                .flat_map(|_| possible(state, Trigger::InjectionAccepted)),
                        )
                        .map(|t| t.to as usize)
                        .filter(|j| nodes.contains(j)),
                );
            }
            for group in cycle_components(&causal) {
                let group: Nodes = group.into_iter().collect();
                if self
                    .layout_edges
                    .iter()
                    .any(|(i, j)| group.contains(i) && group.contains(j))
                {
                    return Err(err("zero_delay_cycle", "cover layout entry"));
                }
                if producers.is_some_and(|p| group.is_disjoint(p)) {
                    continue;
                }
                if group != nodes {
                    todo.push(group);
                } else if !countdown(self.states, &causal, &group) {
                    return Err(err("zero_delay_cycle", "timer or cover feedback"));
                }
            }
        }
        Ok(())
    }
}
