// SPDX-License-Identifier: Apache-2.0
//! What the controller decides, by the code that runs in the management machine.

use ivm_guest_core::controller::{self, MAX_JUDGMENTS, Order, Reason, decide};
use ivm_guest_core::mission::Objective;
use ivm_proto::{Epoch, Sha256Digest, Verdict};
use ivm_supervisor::Mission;
use ivm_supervisor::control::{Situation, TaskView};

const TICKET: Sha256Digest = Sha256Digest([7; 32]);

fn open() -> TaskView {
    TaskView {
        name: "task".into(),
        epoch: Epoch(3),
        is_stopped: false,
        is_accepted: false,
        is_held: false,
        is_running: false,
        is_reconciled: false,
        attempts_left: 2,
        strategies: 3,
        failed: 0,
        failed_before: 0,
        budget: 100,
        attempt_cost: 40,
        unknown: 0,
        candidate: None,
    }
}

fn ask(task: Option<TaskView>, is_killed: bool) -> Order {
    let situation = Situation {
        instance: 9,
        is_killed,
        task,
    };
    let bytes = situation.encode();
    decide(&controller::Situation::decode(&bytes).unwrap())
}

fn order(change: impl Fn(&mut TaskView)) -> Order {
    let mut task = open();
    change(&mut task);
    ask(Some(task), false)
}

#[test]
fn the_controller_reads_what_the_supervisor_writes_and_nothing_else() {
    let flags: [fn(&mut TaskView) -> &mut bool; 5] = [
        |t| &mut t.is_stopped,
        |t| &mut t.is_accepted,
        |t| &mut t.is_held,
        |t| &mut t.is_running,
        |t| &mut t.is_reconciled,
    ];
    for set in flags {
        let mut task = open();
        *set(&mut task) = true;
        (task.failed, task.failed_before, task.unknown) = (5, 1 << 63, 77);
        task.candidate = Some((TICKET, Verdict::Unmeasurable, 2));
        let situation = Situation {
            instance: 9,
            is_killed: false,
            task: Some(task.clone()),
        };
        let bytes = situation.encode();
        let read = controller::Situation::decode(&bytes).unwrap();
        assert_eq!((read.instance, read.is_killed), (9, false));
        let read = read.task.unwrap();
        let expected = controller::Task {
            name: "task",
            epoch: 3,
            is_stopped: task.is_stopped,
            is_accepted: task.is_accepted,
            is_held: task.is_held,
            is_running: task.is_running,
            is_reconciled: task.is_reconciled,
            attempts_left: 2,
            strategies: 3,
            failed: 5,
            failed_before: 1 << 63,
            budget: 100,
            attempt_cost: 40,
            unknown: 77,
            candidate: Some(controller::Candidate {
                ticket: TICKET.0,
                verdict: controller::Verdict::Unmeasurable,
                judgments: 2,
            }),
        };
        assert_eq!(read, expected);
        for len in 0..bytes.len() {
            assert_eq!(controller::Situation::decode(&bytes[..len]), None);
        }
        let longer = [&bytes[..], b"\0"].concat();
        assert_eq!(controller::Situation::decode(&longer), None);
    }
}

#[test]
fn each_situation_has_one_order() {
    let launch = |strategy| Order::Launch {
        strategy,
        cost_cap: 40,
    };
    let candidate = |verdict, judgments| Some((TICKET, verdict, judgments));
    assert_eq!(ask(None, false), Order::Wait);
    assert_eq!(ask(None, true), Order::End);
    assert_eq!(ask(Some(open()), true), Order::End);
    assert_eq!(order(|_| {}), launch(0));

    // What has failed is not tried again. If it was for another purpose, that is a hint.
    assert_eq!(order(|t| t.failed = 0b001), launch(1));
    assert_eq!(order(|t| t.failed_before = 0b001), launch(1));
    assert_eq!(
        order(|t| (t.failed, t.failed_before) = (0b010, 0b001)),
        launch(2)
    );
    assert_eq!(
        order(|t| (t.failed, t.failed_before) = (0b110, 0b001)),
        launch(0)
    );
    let exhausted = Order::Hold(Reason::Exhausted);
    assert_eq!(order(|t| t.failed = 0b111), exhausted);
    assert_eq!(order(|t| t.attempts_left = 0), exhausted);
    assert_eq!(order(|t| t.budget = 39), Order::Hold(Reason::Budget));

    assert_eq!(
        order(|t| t.candidate = candidate(Verdict::NotRun, 0)),
        Order::Judge(TICKET.0)
    );
    assert_eq!(
        order(|t| t.candidate = candidate(Verdict::Unmeasurable, MAX_JUDGMENTS - 1)),
        Order::Judge(TICKET.0)
    );
    assert_eq!(
        order(|t| t.candidate = candidate(Verdict::Unmeasurable, MAX_JUDGMENTS)),
        Order::Hold(Reason::Unverifiable)
    );
    assert_eq!(
        order(|t| t.candidate = candidate(Verdict::Pass, 1)),
        Order::Commit(TICKET.0)
    );
    // Nobody knows what has happened: ask once, and then leave it to somebody else.
    let unknown = |t: &mut TaskView| {
        t.unknown = 1;
        t.candidate = candidate(Verdict::Pass, 1);
    };
    assert_eq!(order(unknown), Order::Reconcile);
    let asked = |t: &mut TaskView| {
        unknown(t);
        t.is_reconciled = true;
    };
    assert_eq!(order(asked), Order::Hold(Reason::OutcomeUnknown));
}

#[test]
fn no_situation_makes_the_controller_accept_or_repeat_what_nobody_knows() {
    // A generator that is good enough to get everywhere (SplitMix64).
    let mut state = 1u64;
    let mut random = move |below: u64| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % below
    };
    let mut seen = [0u32; 6];
    for _ in 0..200_000 {
        let is_killed = random(20) == 0;
        let mut task = open();
        task.is_stopped = random(12) == 0;
        task.is_accepted = random(12) == 0;
        task.is_held = random(12) == 0;
        task.is_running = random(12) == 0;
        task.is_reconciled = random(2) == 0;
        task.attempts_left = random(3) as u32;
        (task.failed, task.failed_before) = (random(8), random(8));
        task.budget = random(80);
        task.unknown = random(3).saturating_sub(1) as u32;
        let verdict = Verdict::from_code(random(4) as u8).unwrap();
        // The supervisor does not show failed ones.
        let is_shown = random(3) > 0 && verdict != Verdict::Fail;
        task.candidate = is_shown.then_some((TICKET, verdict, random(5) as u32));
        let is_open =
            !(is_killed || task.is_stopped || task.is_accepted || task.is_held || task.is_running);
        let order = ask(Some(task.clone()), is_killed);
        match order {
            Order::End => assert!(is_killed),
            Order::Wait => assert!(!is_open && !is_killed),
            _ => assert!(is_open),
        }
        match order {
            Order::Commit(_) => {
                assert!(task.unknown == 0 && is_shown && verdict == Verdict::Pass);
                seen[0] += 1;
            }
            Order::Launch { strategy, cost_cap } => {
                assert!(task.unknown == 0 && task.attempts_left > 0);
                assert!(strategy < task.strategies && task.failed & (1 << strategy) == 0);
                assert!(cost_cap <= task.budget && cost_cap <= task.attempt_cost);
                assert!(!is_shown);
                seen[1] += 1;
            }
            Order::Judge(_) => {
                assert!(is_shown && verdict != Verdict::Pass);
                seen[2] += 1;
            }
            Order::Reconcile => {
                assert!(task.unknown > 0 && !task.is_reconciled);
                seen[3] += 1;
            }
            Order::Hold(_) => seen[4] += 1,
            Order::Wait | Order::End => seen[5] += 1,
        }
    }
    // All of them were reached, so none of this holds for lack of cases.
    assert!(seen.iter().all(|&n| n > 1000), "{seen:?}");
}

#[test]
fn the_supervisor_and_the_worker_agree_on_what_is_right_and_only_on_that() {
    let mission = Mission {
        seed: [3; 32],
        rounds: 9,
        effects: vec![("a".into(), b"x\0y".to_vec()), ("b".into(), Vec::new())],
    };
    let bytes = mission.encode();
    assert_eq!(Mission::decode(&bytes).unwrap(), mission);
    let objective = Objective::decode(&bytes).unwrap();
    let effects: Vec<_> = objective
        .effects()
        .map(|e| (e.tool.to_string(), e.payload.to_vec()))
        .collect();
    assert_eq!(effects, mission.effects);
    for len in 0..bytes.len() {
        assert!(Mission::decode(&bytes[..len]).is_err());
        assert!(Objective::decode(&bytes[..len]).is_none(), "{len}");
    }

    let blob = |text: &[u8]| ivm_proto::TypedBlobRef::of(text, ivm_proto::MediaType::octets());
    let purpose = |task: &str| ivm_devices::gate::Purpose {
        task: ivm_proto::TaskId::new(task).unwrap(),
        objective: blob(&bytes),
        constraints: blob(b""),
    };
    let (one, other) = (purpose("one"), purpose("other"));
    let solution = mission.solution(&one);
    assert_eq!(objective.solve(&one.id().0, 1)[..], solution);
    for wrong in [0, 2, 3] {
        assert_ne!(objective.solve(&one.id().0, wrong)[..], solution);
    }
    // The same for another purpose is something else.
    assert_ne!(mission.solution(&other), solution);
}
