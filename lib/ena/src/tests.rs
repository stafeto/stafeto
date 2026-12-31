// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The driver against the model of the device. Each test that a deliberate
//! break must fail (`break-acq-phase`, `break-aenq-head`, `break-reset-wait`,
//! `break-dma-width`) says which.

use crate::device::{ADMIN_BYTES, Ena, Event, Failure, ReadMode, Region};
use crate::model::{Model, Scenario, region};
use crate::{admin as adm, regs};

const MS: u64 = 1_000_000;
const S: u64 = 1_000 * MS;

fn rig_at(rev: u8, scenario: Scenario, pa: u64) -> (Model, Ena<Model>) {
    let r = region(ADMIN_BYTES.next_multiple_of(4096), pa);
    let model = Model::new(r, rev, scenario);
    // SAFETY: the region is the model's heap block, which lives on.
    let ena = unsafe { Ena::open(model.platform(), r, rev) }.unwrap();
    (model, ena)
}

fn rig(rev: u8) -> (Model, Ena<Model>) {
    rig_at(rev, Scenario::default(), 0x4_3000_0000)
}

/// Runs the driver for `ns` of the model's time: steps while there is
/// progress, then lets 100 ms pass. The events it returned.
fn run(model: &Model, ena: &mut Ena<Model>, ns: u64) -> Vec<Event> {
    let end = model.now() + ns;
    let mut events = Vec::new();
    while model.now() < end {
        for _ in 0..200 {
            match ena.poll() {
                Event::Idle => break,
                e => events.push(e),
            }
        }
        // Fast steps while the device comes up (each read through memory takes
        // a step), slow ones once it runs.
        model.advance(if ena.is_up() { 100 * MS } else { MS });
    }
    events
}

fn has_line(model: &Model, text: &str) -> bool {
    model.log_lines().iter().any(|l| l.contains(text))
}

#[test]
fn the_reset_word_puts_the_reason_in_the_top_bits() {
    assert_eq!(regs::reset_word(regs::RESET_NORMAL, false), 1);
    assert_eq!(
        regs::reset_word(regs::RESET_KEEP_ALIVE_TO, false),
        0x1000_0001
    );
    assert_eq!(
        regs::reset_word(regs::RESET_MISS_TX_CMPL, false),
        0x3000_0001
    );
    // Above 15 the next four bits carry the high part.
    assert_eq!(
        regs::reset_word(regs::RESET_DEVICE_REQUEST, true),
        0x3100_0001
    );
    // A device without extended reasons gets the generic one in its place.
    assert_eq!(
        regs::reset_word(regs::RESET_DEVICE_REQUEST, false),
        0xd000_0001
    );
    assert_eq!(regs::reset_word(regs::RESET_GENERIC, false), 0xd000_0001);
}

#[test]
fn the_header_layout_numbers_are_the_ones_of_the_sizes_the_header_gives() {
    // The entries are 64 bytes and the fields end inside them.
    assert_eq!(adm::ENTRY, 64);
    const {
        assert!(adm::FEAT_DATA + 44 <= adm::ENTRY);
    }
    const {
        assert!(adm::ACQ_DATA + 56 <= adm::ENTRY);
    }
    const {
        assert!(adm::AENQ_DATA + 48 <= adm::ENTRY);
    }
    // ena_admin_device_attr_feature_desc is 36 bytes, the mac at 24.
    assert_eq!(adm::ATTR_MAX_MTU + 4, 36);
    assert_eq!(adm::ATTR_MAC + 6 + 2, adm::ATTR_MAX_MTU);
    // ena_admin_eni_stats is five 64-bit counters, ena_admin_basic_stats 14 words.
    assert_eq!(adm::ENI_COUNTERS * 8, 40);
    assert_eq!(adm::BASIC_TX_DROPS + 8 + 8, 56);
    // ena_admin_queue_ext_feature_fields: nine words, then two 16-bit fields.
    assert_eq!(adm::QEXT_TX_HEADER + 4 + 4, 44);
    // The queue geometry the note gives.
    assert_eq!((adm::ADMIN_DEPTH, adm::EVENT_DEPTH), (32, 16));
    const {
        assert!(ADMIN_BYTES >= super::device::READLESS_AT + adm::READLESS_LEN);
    }
    assert_eq!(
        super::device::ACQ_AT,
        adm::ADMIN_DEPTH as usize * adm::ENTRY
    );
    assert_eq!(super::device::AENQ_AT, 2 * super::device::ACQ_AT);
}

#[test]
fn a_device_comes_up_on_polling_in_direct_mode() {
    let (model, mut ena) = rig(1);
    let events = run(&model, &mut ena, 3 * S);
    assert!(events.contains(&Event::Up), "{events:?}");
    assert!(ena.is_up());
    assert_eq!(ena.mode(), ReadMode::Direct);
    let i = *ena.info();
    assert_eq!(i.mac, [0x06, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f]);
    assert_eq!(i.max_mtu, 9001);
    assert_eq!((i.version >> 8 & 0xff, i.version & 0xff), (2, 1));
    assert_eq!((i.tx_sq, i.tx_depth), (2, 1024));
    assert_eq!(i.dma_width, 48);
    assert_eq!(i.reset_to_ms, 300);
    assert_eq!(i.admin_to_ms, 300);
    assert!(i.aenq_enabled & 1 << adm::AENQ_KEEP_ALIVE != 0);
    assert_eq!(model.mtu(), 1500);
    assert_eq!(ena.link(), Some(true));
    assert_eq!(model.violations(), Vec::<String>::new());
    // The order of the commands: the attributes and the features, the two
    // sets, then the statistics.
    use adm::{GET_FEATURE as G, GET_STATS, SET_FEATURE as S_};
    assert_eq!(model.commands()[..9], [S_, G, G, G, G, G, G, S_, S_]);
    assert_eq!(model.commands()[9], GET_STATS);
    for line in [
        "ena: Direct read",
        "ena: reset ok",
        "ena: version 2.1",
        "ena: aq ok; mac 06:1b:2c:3d:4e:5f",
        "ena: aenq groups",
        "ena: link up",
        "ena: eni bw_in 11",
    ] {
        assert!(
            has_line(&model, line),
            "no line {line:?} in {:#?}",
            model.log_lines()
        );
    }
    assert_eq!(ena.eni_stats().unwrap().linklocal, 55);
}

#[test]
fn a_device_that_wants_a_read_through_memory_gets_one() {
    let (model, mut ena) = rig(0);
    run(&model, &mut ena, 3 * S);
    assert!(ena.is_up());
    assert_eq!(ena.mode(), ReadMode::Readless);
    assert!(model.0.borrow().read_requests >= 6);
    assert_eq!(model.violations(), Vec::<String>::new());
}

#[test]
fn a_read_through_memory_that_never_answers_falls_back_to_a_plain_read_once() {
    let s = Scenario {
        readless_dead: true,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(0, s, 0x4_3000_0000);
    run(&model, &mut ena, 3 * S);
    assert!(ena.is_up());
    assert_eq!(ena.mode(), ReadMode::Direct);
    assert!(has_line(&model, "trying Direct"));
}

#[test]
fn keep_alives_arrive_for_a_minute_and_no_reset_happens() {
    let (model, mut ena) = rig(1);
    let events = run(&model, &mut ena, 61 * S);
    assert!(ena.keep_alive().count >= 58, "{:?}", ena.keep_alive());
    assert_eq!(ena.resets().count, 0);
    assert!(!events.iter().any(|e| matches!(e, Event::Resetting(_))));
    // The drops the model sent: rx_drops twice tx_drops.
    let k = ena.keep_alive();
    assert_eq!(k.rx_drops, 2 * k.tx_drops);
    // The first three are printed, then every sixtieth.
    let lines = model
        .log_lines()
        .iter()
        .filter(|l| l.starts_with("ena: keepalive"))
        .count();
    assert!((3..=5).contains(&lines), "{lines}");
}

/// Fails under `break-aenq-head`: the head of the event queue is not written,
/// so the device stops after one queue's worth of events and the watchdog
/// resets the device.
#[test]
fn the_event_head_is_written_back_so_the_events_go_on() {
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 40 * S);
    assert!(ena.keep_alive().count >= 38, "{:?}", ena.keep_alive());
    assert_eq!(ena.resets().count, 0);
}

/// Fails under `break-acq-phase`: the driver keeps the old phase after the
/// completion queue wraps, so the 33rd command never completes.
#[test]
fn the_phase_of_the_completion_queue_turns_at_the_wrap() {
    let (model, mut ena) = rig(1);
    // One statistics command a minute: 40 minutes make more than the 32 entries.
    let events = run(&model, &mut ena, 40 * 60 * S);
    let commands = model.commands().len();
    assert!(commands > 33 + 10, "{commands}");
    assert_eq!(ena.resets().count, 0, "{events:?}");
    assert_eq!(model.violations(), Vec::<String>::new());
}

#[test]
fn the_admin_queue_phase_turns_too_so_the_device_takes_every_command() {
    // The same run on the other side: the model flags a command with the wrong phase.
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 40 * 60 * S);
    assert!(!model.violations().iter().any(|v| v.contains("phase")));
}

/// Fails under `break-reset-wait`: the driver goes on while the device still
/// resets, and the model refuses the first write of the queues.
#[test]
fn a_reset_in_place_waits_for_the_device_to_finish() {
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 3 * S);
    ena.request_reset(regs::RESET_OS_TRIGGER);
    let events = run(&model, &mut ena, 3 * S);
    assert!(events.contains(&Event::Resetting(regs::RESET_OS_TRIGGER)));
    assert!(ena.is_up());
    assert_eq!(ena.resets().count, 1);
    assert_eq!(model.violations(), Vec::<String>::new());
    assert_eq!(model.resets(), [regs::RESET_NORMAL, regs::RESET_OS_TRIGGER]);
    assert!(has_line(&model, "ena: rebuilt in"));
    assert_eq!(model.mtu(), 1500);
}

/// Fails under `break-dma-width`: the driver goes on with a region above
/// what the device addresses.
#[test]
fn a_region_above_the_dma_width_is_refused() {
    let s = Scenario {
        dma_width: 32,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    let events = run(&model, &mut ena, 2 * S);
    assert!(
        events.contains(&Event::Failed(Failure::DmaWidth { width: 32 })),
        "{events:?}"
    );
    assert!(!ena.is_up());
    assert_eq!(model.violations(), Vec::<String>::new());
}

#[test]
fn a_region_below_the_dma_width_is_taken() {
    let s = Scenario {
        dma_width: 32,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x7000_0000);
    run(&model, &mut ena, 2 * S);
    assert!(ena.is_up());
}

#[test]
fn a_region_that_is_too_small_or_misaligned_does_not_open() {
    let r = region(4096, 0x4_3000_0000);
    let model = Model::new(r, 1, Scenario::default());
    // SAFETY: the region lives on.
    let small = unsafe { Ena::open(model.platform(), r, 1) };
    assert!(matches!(small, Err(Failure::Region)));
    let r = Region {
        pa: 0x4_3000_0100,
        ..region(ADMIN_BYTES.next_multiple_of(4096), 0x4_3000_0000)
    };
    // SAFETY: as above.
    assert!(matches!(
        unsafe { Ena::open(model.platform(), r, 1) },
        Err(Failure::Region)
    ));
}

#[test]
fn the_attributes_refused_end_the_bring_up_and_the_features_refused_do_not() {
    let s = Scenario {
        error_status: Some((adm::GET_FEATURE, adm::UNSUPPORTED_OPCODE)),
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    let events = run(&model, &mut ena, 2 * S);
    assert!(events.contains(&Event::Failed(Failure::Admin {
        opcode: adm::GET_FEATURE,
        status: adm::UNSUPPORTED_OPCODE
    })));
    // A set that is refused: the groups are needed, the MTU is not.
    let s = Scenario {
        error_status: Some((adm::SET_FEATURE, adm::ILLEGAL_PARAMETER)),
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    let events = run(&model, &mut ena, 2 * S);
    assert!(events.contains(&Event::Failed(Failure::Admin {
        opcode: adm::SET_FEATURE,
        status: adm::ILLEGAL_PARAMETER
    })));
    assert!(!ena.is_up());
}

#[test]
fn an_answer_later_than_the_deadline_fails_the_bring_up_and_resets_a_running_device() {
    let s = Scenario {
        answer_delay_ns: 2 * S,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    let events = run(&model, &mut ena, 3 * S);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Failed(Failure::Admin { status: 0xFF, .. }))),
        "{events:?}"
    );
    // Running: the statistics answer late.
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 61 * S);
    model.set(|s| {
        s.answer_delay_ns = 2 * S;
        s.delay_ends_at_reset = true;
    });
    let mut reset = false;
    for _ in 0..70 {
        let events = run(&model, &mut ena, S);
        if events.contains(&Event::Resetting(regs::RESET_ADMIN_TO)) {
            reset = true;
        }
    }
    assert!(reset);
    assert!(ena.is_up());
}

#[test]
fn a_completion_with_another_commands_id_ends_the_bring_up() {
    let s = Scenario {
        wrong_command_id: true,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    let events = run(&model, &mut ena, 2 * S);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Failed(Failure::Admin { .. })))
    );
}

#[test]
fn a_device_that_stops_its_keep_alives_is_reset_once_within_seven_seconds_and_goes_on() {
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 10 * S);
    let last = ena.keep_alive().count;
    assert!(last >= 8);
    // The driver stops writing the head back: the device runs out of room.
    ena.hold_event_head(true);
    let mut reset_at = None;
    let mut before = 0;
    for _ in 0..600 {
        let events = run(&model, &mut ena, 100 * MS);
        if events.contains(&Event::Resetting(regs::RESET_KEEP_ALIVE_TO)) {
            reset_at = Some(model.now());
            break;
        }
        before = ena.keep_alive().count;
    }
    let at = reset_at.expect("the watchdog reset the device");
    assert_eq!(ena.resets().count, 1);
    assert_eq!(
        ena.resets().by_reason[regs::RESET_KEEP_ALIVE_TO as usize],
        1
    );
    // The keep-alives stopped at the 16 entries of the queue, and the reset came 6 s after the last.
    assert!(before <= last + 16);
    ena.hold_event_head(false);
    run(&model, &mut ena, 5 * S);
    assert!(ena.is_up());
    let after = ena.keep_alive().count;
    run(&model, &mut ena, 10 * S);
    assert!(
        ena.keep_alive().count >= after + 8,
        "keep-alives go on after the reset"
    );
    assert_eq!(ena.resets().count, 1);
    assert!(at > 0);
}

#[test]
fn a_service_that_stands_still_for_seven_seconds_finds_its_events_waiting() {
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 5 * S);
    // Nothing polls for 7 s; the events wait in the queue.
    model.advance(7 * S);
    let events = run(&model, &mut ena, 2 * S);
    assert_eq!(ena.resets().count, 0, "{events:?}");
    assert!(ena.is_up());
}

#[test]
fn a_fatal_status_or_event_resets_the_device() {
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 3 * S);
    let at = model.now();
    model.set(|s| s.fatal_at_ns = Some(at + S));
    let events = run(&model, &mut ena, 4 * S);
    assert!(
        events.contains(&Event::Resetting(regs::RESET_GENERIC)),
        "{events:?}"
    );
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 3 * S);
    let at = model.now();
    model.set(|s| s.fatal_event_at_ns = Some(at + S));
    let events = run(&model, &mut ena, 4 * S);
    assert!(events.contains(&Event::Resetting(regs::RESET_GENERIC)));
}

#[test]
fn a_reset_that_never_ends_fails_in_the_reset_timeout() {
    let s = Scenario {
        reset_never_ends: true,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    let events = run(&model, &mut ena, 3 * S);
    assert!(
        events.contains(&Event::Failed(Failure::ResetTimeout)),
        "{events:?}"
    );
}

#[test]
fn three_resets_in_a_minute_end_the_recovery() {
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 3 * S);
    let mut failed = false;
    for _ in 0..3 {
        ena.request_reset(regs::RESET_OS_TRIGGER);
        let events = run(&model, &mut ena, 2 * S);
        failed |= events.contains(&Event::Failed(Failure::TooManyResets));
    }
    assert!(failed);
    assert_eq!(ena.failure(), Some(Failure::TooManyResets));
    // Spread over more than a minute they are survived.
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 3 * S);
    for _ in 0..4 {
        ena.request_reset(regs::RESET_OS_TRIGGER);
        run(&model, &mut ena, 31 * S);
    }
    assert!(ena.is_up());
    assert_eq!(ena.resets().count, 4);
}

#[test]
fn a_poll_that_has_nothing_to_do_does_no_register_read() {
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 3 * S);
    // Let what is due finish: the watchdog's read of the status, once a second.
    for _ in 0..5 {
        ena.poll();
    }
    let before = model.0.borrow().reg_reads;
    for _ in 0..50 {
        assert_eq!(ena.poll(), Event::Idle);
    }
    assert_eq!(model.0.borrow().reg_reads, before);
}

/// A step makes at most one access to a register, in either mode: no step
/// reads a second register or waits for an answer.
#[test]
fn a_step_makes_at_most_one_register_read_in_either_mode() {
    for rev in [1u8, 0] {
        let (model, mut ena) = rig(rev);
        let mut worst = 0;
        for _ in 0..20_000 {
            let before = {
                let m = model.0.borrow();
                m.reg_reads + m.read_requests
            };
            ena.poll();
            let after = {
                let m = model.0.borrow();
                m.reg_reads + m.read_requests
            };
            worst = worst.max(after - before);
            model.advance(MS);
        }
        assert!(ena.is_up(), "rev {rev}");
        assert_eq!(worst, 1, "rev {rev}");
    }
}

/// Fails under `break-resp-rewrite`: the reset clears the address of the
/// answers of a read through memory and the driver does not write it again.
#[test]
fn a_reset_in_place_works_when_registers_are_read_through_memory() {
    let (model, mut ena) = rig(0);
    run(&model, &mut ena, 3 * S);
    ena.request_reset(regs::RESET_OS_TRIGGER);
    run(&model, &mut ena, 3 * S);
    assert!(ena.is_up(), "{:#?}", model.log_lines());
    assert_eq!(ena.mode(), ReadMode::Readless);
    assert_eq!(model.violations(), Vec::<String>::new());
}

/// The device posts no event before the head doorbell is written, and the
/// driver writes it once the groups are set.
#[test]
fn the_event_doorbell_is_written_after_the_groups_are_set() {
    let (model, mut ena) = rig(1);
    // Step until the groups are set, then check the doorbell was not yet rung.
    let mut seen_groups = false;
    for _ in 0..4000 {
        ena.poll();
        if has_line(&model, "ena: aenq groups") && !seen_groups {
            seen_groups = true;
            assert_eq!(model.0.borrow().aenq_head_db_for_test(), 0);
        }
        model.advance(MS);
        if ena.is_up() {
            break;
        }
    }
    assert!(
        seen_groups && ena.is_up(),
        "{seen_groups} {:#?}",
        model.log_lines()
    );
    assert_eq!(model.0.borrow().aenq_head_db_for_test(), 16);
}

/// Fails under `break-zero-early`: the driver zeroes the rings before it asserts
/// the reset, and a completion the old device still posts lands in them afterwards
/// and is taken for the answer to the first command of the new bring-up.
#[test]
fn a_completion_posted_while_the_reset_runs_is_not_taken_as_fresh() {
    let s = Scenario {
        stale_at_reset: true,
        reset_ns: 100 * MS,
        // The real answers take 20 ms, so that the stale one is there first.
        answer_delay_ns: 20 * MS,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    run(&model, &mut ena, 3 * S);
    ena.request_reset(regs::RESET_OS_TRIGGER);
    run(&model, &mut ena, 3 * S);
    assert!(ena.is_up(), "{:#?}", model.log_lines());
    assert_eq!(ena.info().mac, [0x06, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f]);
    assert_eq!(model.violations(), Vec::<String>::new());
}

/// A bring-up that fails counts as an attempt and starts again; the third inside
/// a minute ends the recovery.
#[test]
fn a_failed_bring_up_is_tried_again_and_the_third_failure_in_a_minute_is_final() {
    let s = Scenario {
        error_status: Some((adm::GET_FEATURE, adm::UNSUPPORTED_OPCODE)),
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    let events = run(&model, &mut ena, 3 * S);
    let tries = events
        .iter()
        .filter(|e| matches!(e, Event::Resetting(regs::RESET_INIT_ERR)))
        .count();
    assert_eq!(tries, 2, "{events:?}");
    assert!(events.contains(&Event::Failed(Failure::Admin {
        opcode: adm::GET_FEATURE,
        status: adm::UNSUPPORTED_OPCODE
    })));
    assert_eq!(ena.resets().by_reason[regs::RESET_INIT_ERR as usize], 3);
    // A failure the device gets over (the answers are late until the next reset)
    // is survived.
    let (model, mut ena) = rig(1);
    let mut events = Vec::new();
    while !has_line(&model, "ena: reset ok") {
        events.push(ena.poll());
        model.advance(MS);
    }
    model.set(|s| {
        s.answer_delay_ns = 2 * S;
        s.delay_ends_at_reset = true;
    });
    events.extend(run(&model, &mut ena, 6 * S));
    assert!(
        events.contains(&Event::Resetting(regs::RESET_INIT_ERR)),
        "{events:?}"
    );
    assert!(ena.is_up(), "{:#?}", model.log_lines());
}

/// Fails under `break-reset-reason`: a reason above 15 goes out as it is.
#[test]
fn a_reset_reason_above_15_goes_as_generic_to_a_device_without_extended_reasons() {
    let (model, mut ena) = rig(1);
    run(&model, &mut ena, 3 * S);
    ena.request_reset(regs::RESET_DEVICE_REQUEST);
    run(&model, &mut ena, 3 * S);
    assert_eq!(model.resets().last(), Some(&regs::RESET_GENERIC));
}

/// Fails under `break-read-retry`: one timeout switches the read mode.
#[test]
fn a_read_that_gets_no_answer_is_tried_again_in_the_same_mode() {
    let s = Scenario {
        readless_drop: 2,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(0, s, 0x4_3000_0000);
    run(&model, &mut ena, 3 * S);
    assert!(ena.is_up());
    assert_eq!(ena.mode(), ReadMode::Readless);
    assert!(!has_line(&model, "trying"));
}

/// Fails under `break-read-hint`: the timeout of a read through memory is the
/// device's hint when it gives one.
#[test]
fn the_read_timeout_is_the_devices_hint() {
    let s = Scenario {
        hint_mmio_ms: 500,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(0, s, 0x4_3000_0000);
    run(&model, &mut ena, 3 * S);
    assert!(ena.is_up());
    assert_eq!(ena.info().hint_mmio_ms, 500);
    model.set(|s| s.readless_dead = true);
    let began = model.now();
    let mut ended = None;
    while model.now() < began + 20 * S {
        let events = run(&model, &mut ena, 10 * MS);
        if events.iter().any(|e| matches!(e, Event::Resetting(_))) {
            ended = Some(model.now());
            break;
        }
    }
    // Three reads, 500 ms each, after the status is due (at most a second).
    assert!(ended.unwrap() - began >= 1_500 * MS, "{:?}", ended);
}

/// Fails under `break-ask-lost`: a reset asked for during the bring-up is dropped.
#[test]
fn a_reset_asked_for_during_the_bring_up_is_kept_until_the_device_is_up() {
    let (model, mut ena) = rig(1);
    ena.request_reset(regs::RESET_OS_TRIGGER);
    run(&model, &mut ena, 6 * S);
    assert_eq!(ena.resets().by_reason[regs::RESET_OS_TRIGGER as usize], 1);
    assert!(ena.is_up());
}

/// Fails under `break-eni-gate`: the ENI statistics are asked of a device that
/// does not advertise them.
#[test]
fn the_eni_statistics_are_asked_only_of_a_device_that_advertises_them() {
    let s = Scenario {
        eni_stats: false,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(1, s, 0x4_3000_0000);
    run(&model, &mut ena, 70 * S);
    assert!(ena.is_up());
    assert!(!model.commands().contains(&adm::GET_STATS));
    assert!(ena.eni_stats().is_none());
}

#[test]
fn the_host_info_and_the_link_speed_are_given_and_read_before_the_device_is_up() {
    let (model, mut ena) = rig(1);
    ena.set_host(0x28, 2);
    run(&model, &mut ena, 3 * S);
    assert_eq!(model.commands()[0], adm::SET_FEATURE);
    let page = model.host_info().unwrap();
    assert_eq!(page[0], 4);
    assert_eq!(&page[4..11], b"stafeto");
    assert_eq!(ena.info().speed_mbps, 25_000);
}

/// Fails under `break-ask-kept`: a request for a reset that waits for the device to
/// be up is answered by a reset that starts on its own, so that one fault does not
/// cost two of the three attempts.
#[test]
fn a_reset_that_starts_on_its_own_drops_the_request_waiting_for_it() {
    let (model, mut ena) = rig(1);
    while !has_line(&model, "ena: reset ok") {
        ena.poll();
        model.advance(MS);
    }
    // The first admin answer comes after its deadline, and the reset ends the delay.
    model.set(|s| {
        s.answer_delay_ns = 2 * S;
        s.delay_ends_at_reset = true;
    });
    ena.request_reset(regs::RESET_OS_TRIGGER);
    run(&model, &mut ena, 8 * S);
    assert!(ena.is_up(), "{:#?}", model.log_lines());
    assert_eq!(
        ena.resets().by_reason[regs::RESET_INIT_ERR as usize],
        1,
        "{:#?}",
        model.log_lines()
    );
    assert_eq!(
        ena.resets().by_reason[regs::RESET_OS_TRIGGER as usize],
        0,
        "{:#?}",
        model.log_lines()
    );
    assert_eq!(ena.resets().count, 1);
}

/// Fails under `break-tried-kept`: once the device is up, the other read mode is
/// open to a later trouble again.
#[test]
fn the_other_read_mode_is_open_again_once_the_device_is_up() {
    let s = Scenario {
        readless_drop: 3,
        ..Scenario::default()
    };
    let (model, mut ena) = rig_at(0, s, 0x4_3000_0000);
    run(&model, &mut ena, 6 * S);
    assert!(ena.is_up(), "{:#?}", model.log_lines());
    assert!(has_line(&model, "trying"), "{:#?}", model.log_lines());
    assert!(!ena.tried_other());
}

// The data path: one queue pair against the model.

mod data {
    use super::*;
    use crate::io::{self, BUFFER_LEN, Buffers, HDR_LEN, Io};
    use crate::model::{self, MSIX_TABLE};

    #[test]
    fn a_refused_queue_is_named_and_the_error_line_has_the_extended_status() {
        let s = Scenario {
            error_status: Some((adm::CREATE_CQ, adm::UNKNOWN_ERROR)),
            ..Scenario::default()
        };
        let mem = region(io::IO_END, 0x4_3000_0000);
        let model = Model::new(mem, 0, s);
        let buffers = region(512 * BUFFER_LEN, BUF_PA);
        model.add_region(buffers);
        model.set_vectors(MSI);
        let bufs = Buffers {
            va: buffers.va,
            pa: buffers.pa,
            count: 512,
        };
        // SAFETY: the region is the model's heap block, which lives on.
        let mut ena = unsafe { Ena::open(model.platform(), mem, 0) }.unwrap();
        ena.set_data_path(bufs, None).unwrap();
        let _ = run(&model, &mut ena, 2 * S);
        let log = model.log_lines();
        assert!(
            log.iter()
                .any(|l| l == "ena: the tx completion queue was refused"),
            "{log:?}"
        );
        assert!(
            log.iter()
                .any(|l| l.starts_with("ena: bring-up failed Admin")
                    && l.ends_with("extended status 0x0")),
            "{log:?}"
        );
    }

    const BUF_PA: u64 = 0x4_3200_0000;
    const MSI: [Option<(u64, u32)>; 2] = [Some((0x0801_0040, 5)), Some((0x0801_0040, 6))];

    struct Rig {
        model: Model,
        ena: Ena<Model>,
        bufs: Buffers,
        mem: Region,
    }

    fn rig_with(vectors: [Option<(u64, u32)>; 2], scenario: Scenario) -> Rig {
        let mem = region(io::IO_END, 0x4_3000_0000);
        let model = Model::new(mem, 0, scenario);
        let buffers = region(512 * BUFFER_LEN, BUF_PA);
        model.add_region(buffers);
        model.set_vectors(vectors);
        let bufs = Buffers {
            va: buffers.va,
            pa: buffers.pa,
            count: 512,
        };
        // SAFETY: the region is the model's heap block, which lives on.
        let mut ena = unsafe { Ena::open(model.platform(), mem, 0) }.unwrap();
        ena.set_data_path(bufs, Some(MSIX_TABLE)).unwrap();
        Rig {
            model,
            ena,
            bufs,
            mem,
        }
    }

    fn rig() -> Rig {
        rig_with(MSI, Scenario::default())
    }

    impl Rig {
        fn up(&mut self) -> Io<Model> {
            run(&self.model, &mut self.ena, 2 * S);
            assert!(self.ena.is_up(), "{:?}", self.model.log_lines());
            let info = self.ena.io_info().expect("the pair is made");
            // SAFETY: the model's blocks live on, and the test alone uses the pair.
            unsafe { Io::new(self.model.platform(), self.mem, self.bufs, info) }
        }

        fn frame_at(&self, n: u16, len: usize) -> Vec<u8> {
            let at = self.bufs.va + usize::from(n) * BUFFER_LEN + HDR_LEN;
            // SAFETY: inside the buffers' block.
            unsafe { core::slice::from_raw_parts(at as *const u8, len) }.to_vec()
        }

        fn fill_frame(&self, n: u16, bytes: &[u8]) {
            let at = self.bufs.va + usize::from(n) * BUFFER_LEN + HDR_LEN;
            // SAFETY: inside the buffers' block.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len()) };
        }
    }

    /// A device that takes no queue of completions without interrupts.
    fn refusing() -> Scenario {
        Scenario {
            refuse_polling_cq: Some(adm::UNKNOWN_ERROR),
            ..Scenario::default()
        }
    }

    /// Mode and vector of each CREATE_CQ, in the order asked.
    fn asked(r: &Rig) -> Vec<(u8, u8)> {
        r.model
            .cq_asked()
            .iter()
            .map(|e| (e[adm::CQ_CAPS_1], e[adm::CQ_MSIX_VECTOR]))
            .collect()
    }

    const POLLS: (u8, u8) = (0, 0);
    const INTERRUPTS: (u8, u8) = (adm::CQ_INTERRUPT_MODE, 1);

    fn fallbacks(r: &Rig) -> usize {
        r.model
            .log_lines()
            .iter()
            .filter(|l| l.contains("was refused in polling mode"))
            .count()
    }

    /// Fails under `break-cq-no-fallback`.
    #[test]
    fn a_refused_polling_queue_of_sending_is_asked_for_with_interrupts() {
        let mut r = rig_with(MSI, refusing());
        run(&r.model, &mut r.ena, 2 * S);
        assert!(
            r.ena.is_up(),
            "the pair did not come up: {:?}",
            r.model.log_lines()
        );
        assert_eq!(asked(&r), [POLLS, INTERRUPTS, INTERRUPTS]);
        assert!(has_line(
            &r.model,
            "ena: the tx completion queue was refused in polling mode (status 6): asking for it with interrupts on vector 1"
        ));
        assert_eq!(fallbacks(&r), 1);
        assert!(!has_line(&r.model, "bring-up failed"));
        let mut io = r.up();
        r.fill_frame(300, &frame(1, 64));
        assert!(io.tx_submit(300, 64));
        io.tx_bell();
        assert_eq!(io.tx_reclaim(8, |_| {}).unwrap(), 1);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The commands of a device that takes a polling queue are byte for byte those of a
    /// driver with no second ask. Fails under `break-cq-interrupt-first`.
    #[test]
    fn a_device_that_takes_the_polling_queue_is_asked_once_for_each() {
        let mut r = rig();
        let _io = r.up();
        let entries = r.model.cq_asked();
        let entry = |id: [u8; 4], mode: u8, words: u8, vector: u8, at: usize| {
            let mut e = [0u8; adm::ENTRY];
            e[..4].copy_from_slice(&id);
            e[adm::CQ_CAPS_1] = mode;
            e[adm::CQ_CAPS_2] = words;
            e[adm::CQ_DEPTH..][..2].copy_from_slice(&io::DEPTH.to_le_bytes());
            e[adm::CQ_MSIX_VECTOR] = vector;
            let pa = r.mem.pa + at as u64;
            e[adm::CQ_BA..][..4].copy_from_slice(&(pa as u32).to_le_bytes());
            e[adm::CQ_BA + 4..][..2].copy_from_slice(&((pa >> 32) as u16).to_le_bytes());
            e
        };
        assert_eq!(entries.len(), 2);
        let head = |n: usize| <[u8; 4]>::try_from(&entries[n][..4]).unwrap();
        assert_eq!(
            entries,
            [
                entry(head(0), 0, io::TX_CDESC_WORDS, 0, io::TX_CQ_AT),
                entry(
                    head(1),
                    adm::CQ_INTERRUPT_MODE,
                    io::RX_CDESC_WORDS,
                    1,
                    io::RX_CQ_AT
                ),
            ]
        );
        assert_eq!(fallbacks(&r), 0);
    }

    #[test]
    fn a_queue_refused_in_both_modes_ends_the_recovery_as_any_refusal() {
        let mut r = rig_with(
            MSI,
            Scenario {
                error_status: Some((adm::CREATE_CQ, adm::UNKNOWN_ERROR)),
                ..Scenario::default()
            },
        );
        run(&r.model, &mut r.ena, 20 * S);
        assert_eq!(
            r.ena.failure(),
            Some(Failure::Admin {
                opcode: adm::CREATE_CQ,
                status: adm::UNKNOWN_ERROR
            })
        );
        assert_eq!(asked(&r), [POLLS, INTERRUPTS].repeat(3));
        assert!(has_line(
            &r.model,
            "ena: the tx completion queue was refused"
        ));
    }

    #[test]
    fn a_refusal_for_a_want_of_resources_is_not_asked_again() {
        let mut r = rig_with(
            MSI,
            Scenario {
                error_status: Some((adm::CREATE_CQ, adm::RESOURCE_ALLOCATION_FAILURE)),
                ..Scenario::default()
            },
        );
        run(&r.model, &mut r.ena, 20 * S);
        assert_eq!(
            r.ena.failure(),
            Some(Failure::Admin {
                opcode: adm::CREATE_CQ,
                status: adm::RESOURCE_ALLOCATION_FAILURE
            })
        );
        assert_eq!(asked(&r), [POLLS].repeat(3));
        assert_eq!(fallbacks(&r), 0);
    }

    /// No vector and no polling queue of sending: both queues are asked for with interrupts,
    /// MSI-X stays off and the owner polls. Fails under `break-cq-fallback-needs-vector`.
    #[test]
    fn a_device_without_vectors_is_asked_for_interrupts_and_polls() {
        let mut r = rig_with([None, None], refusing());
        run(&r.model, &mut r.ena, 2 * S);
        assert!(
            r.ena.is_up(),
            "the pair did not come up: {:?}",
            r.model.log_lines()
        );
        assert_eq!(asked(&r), [POLLS, INTERRUPTS, INTERRUPTS]);
        assert!(has_line(
            &r.model,
            "ena: the tx completion queue was refused in polling mode (status 6): asking for it with interrupts, MSI-X off, the queues are polled"
        ));
        let mut io = r.up();
        r.fill_frame(300, &frame(1, 64));
        assert!(io.tx_submit(300, 64));
        io.tx_bell();
        assert_eq!(io.tx_reclaim(8, |_| {}).unwrap(), 1);
        assert_eq!(r.model.sent_frames(), [frame(1, 64)]);
        assert!(io.rx_give(7));
        io.rx_bell();
        assert!(r.model.inject(&frame(2, 64)));
        let got = io.rx_pop().unwrap().expect("a completion");
        assert_eq!(r.frame_at(got.n, 64), frame(2, 64));
        assert!(!r.model.msix_on());
        assert_eq!(r.model.fired(), []);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// Fails under `break-cq-refusal-unsaid`.
    #[test]
    fn a_device_without_vectors_that_refuses_both_modes_says_why() {
        let mut r = rig_with(
            [None, None],
            Scenario {
                error_status: Some((adm::CREATE_CQ, adm::UNKNOWN_ERROR)),
                ..Scenario::default()
            },
        );
        run(&r.model, &mut r.ena, 20 * S);
        assert_eq!(
            r.ena.failure(),
            Some(Failure::Admin {
                opcode: adm::CREATE_CQ,
                status: adm::UNKNOWN_ERROR
            })
        );
        assert_eq!(asked(&r), [POLLS, INTERRUPTS].repeat(3));
        let count = |line: &str| r.model.log_lines().iter().filter(|l| *l == line).count();
        let attempt =
            "ena: the tx completion queue was refused with interrupts (status 6), MSI-X off";
        assert_eq!(
            count(attempt),
            3,
            "no line with the reason: {:?}",
            r.model.log_lines()
        );
        assert_eq!(
            count("ena: the completion queues were refused, MSI-X off: no network"),
            1,
            "{:?}",
            r.model.log_lines()
        );
    }

    /// Each bring-up asks for the polling queue first. A refusal that the second ask gets over
    /// is no failure of the device: two resets in a minute leave the recovery its third.
    #[test]
    fn a_reset_after_the_second_ask_polls_first_again_and_comes_up() {
        let mut r = rig_with(MSI, refusing());
        let _io = r.up();
        for _ in 0..2 {
            r.ena.request_reset(regs::RESET_DRIVER_INVALID_STATE);
            run(&r.model, &mut r.ena, 3 * S);
            assert!(r.ena.is_up(), "{:?}", r.model.log_lines());
        }
        assert_eq!(asked(&r), [POLLS, INTERRUPTS, INTERRUPTS].repeat(3));
        assert_eq!(fallbacks(&r), 3);
        assert_eq!(r.ena.failure(), None);
    }

    /// The MSI of the pair's vector (the admin vector fires with the keep-alive).
    fn pair(r: &Rig) -> Vec<(u64, u32)> {
        r.model
            .fired()
            .into_iter()
            .filter(|&(_, d)| d == 6)
            .collect()
    }

    fn frame(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
    }

    #[test]
    fn the_four_queues_are_made_after_the_features_and_before_the_device_is_up() {
        let mut r = rig();
        let _io = r.up();
        let commands = r.model.commands();
        let cq = commands.iter().position(|&c| c == adm::CREATE_CQ).unwrap();
        assert_eq!(
            &commands[cq..cq + 4],
            [
                adm::CREATE_CQ,
                adm::CREATE_CQ,
                adm::CREATE_SQ,
                adm::CREATE_SQ
            ]
        );
        assert!(
            commands[..cq].contains(&adm::SET_FEATURE),
            "the features come first"
        );
        assert_eq!(r.model.violations(), Vec::<String>::new());
        assert_eq!(r.model.io_states(), [true]);
    }

    #[test]
    fn frames_arrive_in_the_buffers_given_through_two_wraps_of_the_queue() {
        let mut r = rig();
        let mut io = r.up();
        for n in 0..256 {
            assert!(io.rx_give(n));
        }
        assert!(!io.rx_give(300), "the queue holds 256");
        assert!(io.rx_bell());
        assert!(!io.rx_bell(), "one ring for the tail");
        for i in 0..600u32 {
            let f = frame(i as u8, 60 + (i as usize % 1400));
            assert!(r.model.inject(&f), "frame {i}");
            let got = io.rx_pop().unwrap().expect("a completion");
            assert_eq!(usize::from(got.len), f.len());
            assert!(got.whole && !got.sum_ok);
            assert_eq!(r.frame_at(got.n, f.len()), f, "frame {i}");
            assert!(io.rx_pop().unwrap().is_none());
            // The buffer goes back to the device at once.
            assert!(io.rx_give(got.n));
            io.rx_bell();
        }
        assert_eq!(r.model.violations(), Vec::<String>::new());
        assert_eq!(r.model.rx_dropped(), 0);
    }

    #[test]
    fn a_frame_with_no_buffer_in_the_queue_is_dropped_by_the_device() {
        let mut r = rig();
        let mut io = r.up();
        assert!(!r.model.inject(&frame(1, 64)));
        assert_eq!(r.model.rx_dropped(), 1);
        assert!(io.rx_pop().unwrap().is_none());
    }

    #[test]
    fn the_sum_the_device_checked_is_reported_and_one_it_did_not_is_not() {
        let mut r = rig();
        let mut io = r.up();
        io.rx_give(7);
        io.rx_give(8);
        io.rx_bell();
        r.model.inject(&frame(1, 64));
        assert!(!io.rx_pop().unwrap().unwrap().sum_ok);
        r.model.set_sum_checked(true);
        r.model.inject(&frame(2, 64));
        assert!(io.rx_pop().unwrap().unwrap().sum_ok);
    }

    #[test]
    fn frames_go_out_whole_and_their_buffers_come_back_through_two_wraps() {
        let mut r = rig();
        let mut io = r.up();
        // A read of a register waits for the device (`ldar`, stafeto#1627): the packet path has none.
        let reads = r.model.0.borrow().reg_reads;
        let mut sent = 0;
        while sent < 600u32 {
            let n = 256 + (sent % 200) as u16;
            let f = frame(sent as u8, 60 + (sent as usize % 1400));
            r.fill_frame(n, &f);
            assert!(io.tx_submit(n, f.len() as u16), "frame {sent}");
            assert!(io.tx_bell());
            let mut back = Vec::new();
            assert_eq!(io.tx_reclaim(8, |b| back.push(b)).unwrap(), 1);
            assert_eq!(back, [n]);
            assert_eq!(r.model.sent_frames().last().unwrap(), &f);
            sent += 1;
        }
        assert_eq!(r.model.sent_frames().len(), 600);
        assert_eq!(r.model.0.borrow().reg_reads, reads);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The buffers of a frame that spread over several, put together again in the order of the
    /// wire.
    fn gathered(r: &Rig, p: &io::Pieces) -> Vec<u8> {
        let mut out = Vec::new();
        for k in 0..p.count {
            out.extend(r.frame_at(p.n[k], usize::from(p.len[k])));
        }
        out
    }

    fn jumbo_rig() -> Rig {
        let mut r = rig();
        r.ena.set_mtu(io::JUMBO_MTU);
        r
    }

    /// Fails under `break-rx-continuation`: the pieces after the first are thrown away.
    #[test]
    fn a_frame_spread_over_several_buffers_comes_out_whole_in_the_order_of_the_wire() {
        let mut r = jumbo_rig();
        let mut io = r.up();
        assert_eq!(r.model.mtu(), 9001);
        for n in 0..256 {
            assert!(io.rx_give(n));
        }
        io.rx_bell();
        r.model.set_sum_checked(true);
        let reads = r.model.0.borrow().reg_reads;
        // 1 piece, 2, 3, and the longest frame of the jumbo wire (5 pieces), twice round the queue.
        for (round, len) in [60usize, 2036, 2037, 5000, 9015, 4072, 4073]
            .into_iter()
            .cycle()
            .take(70)
            .enumerate()
        {
            let f = frame(round as u8, len);
            assert!(r.model.inject(&f), "frame {round} of {len} bytes");
            let io::Taken::Frame { pieces, sum_ok } = io.rx_frame().unwrap() else {
                panic!("frame {round} of {len} bytes did not come out");
            };
            assert_eq!(pieces.count, len.div_ceil(io::PIECE_LEN).max(1), "{len}");
            assert_eq!(pieces.total(), len);
            assert_eq!(gathered(&r, &pieces), f, "frame {round}");
            assert!(sum_ok, "the sum is the device's word on the last piece");
            assert_eq!(io.rx_frame().unwrap(), io::Taken::Empty);
            for &n in pieces.buffers() {
                assert!(io.rx_give(n));
            }
            io.rx_bell();
        }
        assert_eq!(r.model.0.borrow().reg_reads, reads);
        assert_eq!(r.model.violations(), Vec::<String>::new());
        assert_eq!(r.model.rx_dropped(), 0);
    }

    #[test]
    fn a_frame_over_the_mtu_is_dropped_by_the_device_and_one_of_1514_bytes_is_not() {
        let mut r = rig();
        let mut io = r.up();
        for n in 0..16 {
            io.rx_give(n);
        }
        io.rx_bell();
        assert!(!r.model.inject(&frame(1, 1515)));
        assert_eq!(r.model.rx_dropped(), 1);
        let f = frame(2, 1514);
        assert!(r.model.inject(&f));
        let io::Taken::Frame { pieces, .. } = io.rx_frame().unwrap() else {
            panic!("no frame");
        };
        assert_eq!(pieces.count, 1);
        assert_eq!(gathered(&r, &pieces), f);
    }

    #[test]
    fn a_frame_that_finds_too_few_buffers_in_the_queue_is_dropped_whole() {
        let mut r = jumbo_rig();
        let mut io = r.up();
        io.rx_give(0);
        io.rx_give(1);
        io.rx_bell();
        assert!(!r.model.inject(&frame(1, 5000)), "three buffers are needed");
        assert_eq!(r.model.rx_dropped(), 1);
        assert_eq!(io.rx_frame().unwrap(), io::Taken::Empty);
        // The buffers are still the device's: a frame of two fits.
        assert!(r.model.inject(&frame(2, 4000)));
        assert!(matches!(
            io.rx_frame().unwrap(),
            io::Taken::Frame { pieces, .. } if pieces.count == 2
        ));
    }

    #[test]
    fn a_frame_of_more_pieces_than_the_longest_takes_goes_back_with_every_piece() {
        let mut r = jumbo_rig();
        let mut io = r.up();
        for n in 0..32 {
            io.rx_give(n);
        }
        io.rx_bell();
        // A device that lets a frame of 12 000 bytes through (six buffers).
        r.model.0.borrow_mut().mtu = 20_000;
        assert!(r.model.inject(&frame(1, 12_000)));
        let io::Taken::Dropped(p) = io.rx_frame().unwrap() else {
            panic!("a frame of six pieces is no frame");
        };
        assert_eq!(p.count, 6);
        assert_eq!(p.buffers(), [0, 1, 2, 3, 4, 5]);
        // Nine pieces: the first six go back, then the rest one at a time up to the last.
        assert!(r.model.inject(&frame(2, 18_000)));
        let mut back = 0;
        loop {
            match io.rx_frame().unwrap() {
                io::Taken::Dropped(p) => back += p.count,
                io::Taken::Empty => break,
                io::Taken::Frame { .. } => panic!("a frame of nine pieces came out whole"),
            }
        }
        assert_eq!(back, 9);
        // The queue goes on: a frame of one buffer is a frame.
        r.model.0.borrow_mut().mtu = 9001;
        let f = frame(3, 100);
        assert!(r.model.inject(&f));
        assert!(
            matches!(io.rx_frame().unwrap(), io::Taken::Frame { pieces, .. } if pieces.count == 1)
        );
    }

    /// A piece that is a continuation with no first piece before it is the device out of step.
    #[test]
    fn a_continuation_with_no_first_piece_is_the_device_out_of_step() {
        let mut r = jumbo_rig();
        let mut io = r.up();
        for n in 0..4 {
            io.rx_give(n);
        }
        io.rx_bell();
        assert!(r.model.inject(&frame(1, 4000)));
        // The status of the first completion loses its first flag.
        let at = r.mem.va + io::RX_CQ_AT + io::RX_CDESC_STATUS;
        // SAFETY: the first entry of the completion queue, in the model's block.
        unsafe {
            let w = core::ptr::read_volatile(at as *const u32);
            core::ptr::write_volatile(at as *mut u32, w & !io::RX_STATUS_FIRST);
        }
        assert_eq!(io.rx_frame(), Err(io::Bad::Unknown));
    }

    #[test]
    fn the_mtu_the_driver_asks_for_is_the_owners_and_never_above_what_the_device_takes() {
        let mut r = rig();
        r.ena.set_mtu(10_000);
        r.up();
        assert_eq!(r.model.mtu(), 9001, "the device says max_mtu 9001");
        let mut r = rig();
        r.ena.set_mtu(10);
        r.up();
        assert_eq!(r.model.mtu(), 1500, "below 68 is not a value");
        let mut r = rig();
        r.ena.set_mtu(9001);
        r.up();
        assert_eq!(r.model.mtu(), 9001);
    }

    #[test]
    fn a_frame_of_several_buffers_goes_out_as_one_frame_with_one_completion() {
        let mut r = jumbo_rig();
        let mut io = r.up();
        let f = frame(9, 5000);
        let parts: Vec<(u16, u16)> = f
            .chunks(io::PIECE_LEN)
            .enumerate()
            .map(|(k, c)| {
                let n = 300 + k as u16;
                r.fill_frame(n, c);
                (n, c.len() as u16)
            })
            .collect();
        assert_eq!(parts.len(), 3);
        assert!(io.tx_submit_chain(&parts));
        assert!(
            !io.tx_submit(300, 64),
            "a buffer in the queue is not submitted again"
        );
        assert_eq!(io.tx_held(), 3, "one descriptor each");
        assert!(io.tx_bell());
        let mut back = Vec::new();
        assert_eq!(io.tx_reclaim(8, |b| back.push(b)).unwrap(), 1);
        assert_eq!(back, [300], "the completion names the first buffer");
        assert_eq!(io.tx_held(), 0);
        assert_eq!(r.model.sent_frames(), [f]);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn a_chain_the_queue_cannot_hold_or_that_is_no_chain_is_refused() {
        let mut r = jumbo_rig();
        let mut io = r.up();
        for n in 256..512 {
            r.fill_frame(n, &frame(n as u8, 64));
        }
        assert!(!io.tx_submit_chain(&[]));
        assert!(!io.tx_submit_chain(&[(300, 64); io::PIECES_MAX + 1]));
        assert!(!io.tx_submit_chain(&[(300, 0)]));
        assert!(!io.tx_submit_chain(&[(300, 2037)]));
        assert!(!io.tx_submit_chain(&[(900, 64)]));
        // 254 frames of one descriptor, then one of three does not fit the 256.
        for n in 256..510 {
            assert!(io.tx_submit(n, 64));
        }
        assert!(!io.tx_submit_chain(&[(510, 64), (511, 64), (400, 64)]));
        assert!(io.tx_submit_chain(&[(510, 64), (511, 64)]));
        assert_eq!(io.tx_held(), 256);
        assert!(!io.tx_submit(400, 64));
        io.tx_bell();
        assert_eq!(io.tx_reclaim(1000, |_| {}).unwrap(), 255);
        assert_eq!(io.tx_held(), 0);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn the_queue_of_sending_is_full_at_256_and_the_completions_free_it() {
        let mut r = rig();
        let mut io = r.up();
        for n in 256..512 {
            r.fill_frame(n, &frame(n as u8, 64));
            assert!(io.tx_submit(n, 64));
        }
        assert!(!io.tx_submit(300, 64));
        assert!(!io.tx_submit(1, 0), "an empty frame is no frame");
        io.tx_bell();
        assert_eq!(io.tx_reclaim(1000, |_| {}).unwrap(), 256);
        assert!(io.tx_submit(300, 64));
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn a_completion_that_names_no_buffer_is_refused() {
        let mut r = rig();
        let mut io = r.up();
        r.fill_frame(260, &frame(1, 64));
        io.tx_submit(260, 64);
        io.tx_bell();
        // A completion of sending whose request number is past the buffers.
        let at = r.mem.va + io::TX_CQ_AT + io::TX_CDESC_REQ_ID;
        // SAFETY: the completion queue's first entry in the model's block.
        unsafe { core::ptr::write_volatile(at as *mut u16, 900) };
        assert_eq!(
            io.tx_reclaim(8, |_| {}),
            Err(crate::io::Bad::Unknown),
            "the buffer count is 512"
        );
    }

    /// The window of BAR 0 of each instance type recorded (16 KiB on t4g and c6g, 8 KiB on
    /// c6gn) holds the doorbells the model names.
    #[test]
    fn the_pair_comes_up_in_the_window_of_each_instance_type() {
        for len in [0x4000, 0x2000, u64::from(crate::model::UNMASK_RX) + 4] {
            let mut r = rig();
            r.model.set_window_len(len);
            let _io = r.up();
        }
    }

    /// Fails under `break-doorbell-window`.
    #[test]
    fn a_doorbell_outside_the_window_is_refused_with_a_line() {
        let mut r = rig();
        r.model.set_window_len(u64::from(crate::model::UNMASK_RX));
        run(&r.model, &mut r.ena, 2 * S);
        assert!(
            !r.ena.is_up(),
            "the pair came up with a doorbell outside the window: {:?}",
            r.model.log_lines()
        );
        assert!(r.ena.io_info().is_none());
        assert_eq!(
            r.ena.failure(),
            Some(Failure::Doorbell {
                offset: crate::model::UNMASK_RX
            })
        );
        assert!(has_line(
            &r.model,
            "the doorbell rx unmask at 0x1010 lies outside the window of BAR 0 (0x1010 bytes)"
        ));
    }

    #[test]
    fn the_table_holds_the_address_and_data_of_each_vector_and_msix_is_on() {
        let mut r = rig();
        let _io = r.up();
        let t = r.model.table();
        assert_eq!(t[0], [0x0801_0040, 0, 5, 0]);
        assert_eq!(t[1], [0x0801_0040, 0, 6, 0]);
        assert!(r.model.msix_on());
        assert_eq!(r.model.intr_mask(), 0, "the admin vector is unmasked");
        let log = r.model.log_lines();
        assert!(log.iter().any(|l| l.contains("ena: io tx db")), "{log:?}");
    }

    #[test]
    fn the_table_is_filled_one_register_a_step() {
        let mut r = rig();
        let mut at_table = 0;
        let mut steps_with_two = 0;
        let end = r.model.now() + 2 * S;
        while r.model.now() < end {
            for _ in 0..200 {
                let before = r.model.table();
                let reads = r.model.0.borrow().reg_reads;
                if matches!(r.ena.poll(), Event::Idle) {
                    break;
                }
                let after = r.model.table();
                let changed: usize = before
                    .iter()
                    .flatten()
                    .zip(after.iter().flatten())
                    .filter(|(a, b)| a != b)
                    .count();
                at_table += changed;
                let _ = reads;
                if changed > 1 {
                    steps_with_two += 1;
                }
            }
            r.model.advance(MS);
        }
        assert_eq!(steps_with_two, 0);
        assert!(at_table >= 4);
    }

    #[test]
    fn a_device_without_vectors_runs_on_polling_and_the_table_stays_empty() {
        let mut r = rig_with([None, None], Scenario::default());
        let mut io = r.up();
        assert_eq!(r.model.table(), [[0; 4]; 2]);
        assert!(!r.model.msix_on());
        io.rx_give(0);
        io.rx_bell();
        r.model.inject(&frame(1, 64));
        assert!(r.model.fired().is_empty());
        assert!(io.rx_pop().unwrap().is_some());
    }

    /// The Enable bit may stand from before: an owner that polls clears it. Fails under
    /// `break-msix-left-on`.
    #[test]
    fn a_device_that_polls_turns_msix_off() {
        use crate::Platform;
        let mut r = rig_with([None, None], Scenario::default());
        r.model.platform().msix_control(true, false);
        let _io = r.up();
        assert!(!r.model.msix_on(), "MSI-X stayed on");
    }

    #[test]
    fn the_vector_of_the_pair_fires_once_until_it_is_unmasked() {
        let mut r = rig();
        let mut io = r.up();
        for n in 0..4 {
            io.rx_give(n);
        }
        io.rx_bell();
        // The device starts with the vector masked until the driver unmasks it.
        r.model.inject(&frame(1, 64));
        assert!(pair(&r).is_empty(), "masked until unmasked");
        io.rx_pop().unwrap();
        io.unmask_rx();
        r.model.inject(&frame(2, 64));
        assert_eq!(pair(&r), [(0x0801_0040, 6)]);
        r.model.inject(&frame(3, 64));
        assert_eq!(pair(&r).len(), 1, "masked after the interrupt");
        io.rx_pop().unwrap();
        io.rx_pop().unwrap();
        io.unmask_rx();
        r.model.inject(&frame(4, 64));
        assert_eq!(pair(&r).len(), 2);
    }

    /// The table in a window of its own (c6gn.xlarge: BAR 1) is written and read there, and no
    /// word of BAR 0 is touched for it: the vector fires as with the table in BAR 0.
    #[test]
    fn a_table_in_a_window_of_its_own_is_programmed_there() {
        let mem = region(io::IO_END, 0x4_3000_0000);
        let model = Model::new(mem, 0, Scenario::default());
        let buffers = region(512 * BUFFER_LEN, BUF_PA);
        model.add_region(buffers);
        model.set_vectors(MSI);
        model.set_table_apart();
        let bufs = Buffers {
            va: buffers.va,
            pa: buffers.pa,
            count: 512,
        };
        // SAFETY: the region is the model's heap block, which lives on.
        let mut ena = unsafe { Ena::open(model.platform(), mem, 0) }.unwrap();
        ena.set_data_path(bufs, Some(0)).unwrap();
        let mut r = Rig {
            model,
            ena,
            bufs,
            mem,
        };
        let mut io = r.up();
        io.rx_give(0);
        io.rx_bell();
        io.unmask_rx();
        r.model.inject(&frame(1, 64));
        assert_eq!(pair(&r), [(0x0801_0040, 6)]);
        assert_eq!(r.model.table_strays(), 0);
        assert!(!has_line(&r.model, "data reads back"));
    }

    #[test]
    fn a_device_with_no_head_doorbell_is_never_written_at_offset_0() {
        let mut r = rig();
        r.model.set_zero_head_db(true);
        let mut io = r.up();
        for n in 0..256 {
            io.rx_give(n);
        }
        io.rx_bell();
        for i in 0..300u32 {
            let f = frame(i as u8, 64);
            assert!(r.model.inject(&f));
            let got = io.rx_pop().unwrap().unwrap();
            io.rx_give(got.n);
            io.rx_bell();
            r.fill_frame(300, &f);
            assert!(io.tx_submit(300, 64));
            io.tx_bell();
            assert_eq!(io.tx_reclaim(8, |_| {}).unwrap(), 1);
        }
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn msix_is_enabled_with_the_function_mask_and_unmasked_last() {
        let mut r = rig();
        let _io = r.up();
        // Enable and Function Mask together first, the mask cleared last; no entry was
        // rewritten while it was unmasked in an enabled function (a violation otherwise).
        assert_eq!(r.model.msix_ctl(), [(true, true), (true, false)]);
        assert_eq!(r.model.violations(), Vec::<String>::new());
        assert_eq!(r.model.table()[1], [0x0801_0040, 0, 6, 0]);
    }

    #[test]
    fn a_toggle_masks_rewrites_and_unmasks_again_without_a_violation() {
        let mut r = rig();
        let mut io = r.up();
        r.ena.request_msix_toggle();
        run(&r.model, &mut r.ena, S);
        assert!(r.ena.is_up());
        assert!(has_line(&r.model, "ena: msix toggle done"));
        assert_eq!(
            r.model.msix_ctl(),
            [(true, true), (true, false), (true, true), (true, false)]
        );
        assert_eq!(r.model.violations(), Vec::<String>::new());
        assert_eq!(r.model.table()[0], [0x0801_0040, 0, 5, 0]);
        // The pair still works, and the vector fires once it is unmasked.
        io.rx_give(1);
        io.rx_bell();
        io.unmask_rx();
        r.model.inject(&frame(1, 64));
        assert_eq!(pair(&r).len(), 1);
    }

    #[test]
    fn the_keep_alive_raises_the_admin_vector() {
        let mut r = rig();
        let _io = r.up();
        assert!(
            r.model.fired().iter().any(|&(_, data)| data == 5),
            "{:?}",
            r.model.fired()
        );
    }

    #[test]
    fn a_reset_in_place_tells_the_owner_and_makes_the_pair_again() {
        let mut r = rig();
        let _io = r.up();
        r.ena.request_reset(regs::RESET_DRIVER_INVALID_STATE);
        run(&r.model, &mut r.ena, 3 * S);
        assert!(r.ena.is_up());
        assert_eq!(r.model.io_states(), [true, false, true]);
        let commands = r.model.commands();
        assert_eq!(
            commands.iter().filter(|&&c| c == adm::CREATE_SQ).count(),
            4,
            "two pairs of queues over the run"
        );
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The driver for `ms` milliseconds of the model's time, a millisecond a round.
    fn run_ms(r: &mut Rig, ms: u64) -> Vec<Event> {
        let mut events = Vec::new();
        for _ in 0..ms {
            for _ in 0..200 {
                match r.ena.poll() {
                    Event::Idle => break,
                    e => events.push(e),
                }
            }
            r.model.advance(MS);
        }
        events
    }

    #[test]
    fn a_reset_waits_until_the_owner_of_the_pair_is_quiet() {
        let mut r = rig();
        let _io = r.up();
        let resets = r.model.resets();
        r.model.set_quiet(false);
        r.ena.request_reset(regs::RESET_DRIVER_INVALID_STATE);
        run_ms(&mut r, 50);
        assert_eq!(r.model.io_states(), [true, false]);
        assert_eq!(r.model.resets(), resets, "the device is not touched");
        assert!(!r.ena.is_up());
        assert_eq!(r.ena.failure(), None);
        r.model.set_quiet(true);
        run_ms(&mut r, 3_000);
        assert!(r.ena.is_up());
        assert_eq!(r.model.io_states(), [true, false, true]);
        assert_eq!(r.model.resets().len(), resets.len() + 1);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn an_owner_that_never_confirms_ends_the_service() {
        let mut r = rig();
        let _io = r.up();
        let resets = r.model.resets();
        r.model.set_quiet(false);
        r.ena.request_reset(regs::RESET_DRIVER_INVALID_STATE);
        let events = run_ms(&mut r, 99);
        assert!(
            events.iter().all(|e| !matches!(e, Event::Failed(_))),
            "{events:?}"
        );
        assert_eq!(r.ena.failure(), None);
        assert_eq!(r.model.resets(), resets, "the device is not touched");
        let events = run_ms(&mut r, 3);
        assert!(
            events.contains(&Event::Failed(Failure::NotQuiet)),
            "{events:?}"
        );
        assert_eq!(r.ena.failure(), Some(Failure::NotQuiet));
        assert_eq!(r.model.resets(), resets);
    }

    #[test]
    fn buffers_above_the_dma_width_are_refused() {
        let mem = region(io::IO_END, 0x3000_0000);
        let model = Model::new(
            mem,
            0,
            Scenario {
                dma_width: 32,
                ..Scenario::default()
            },
        );
        let bufs = region(512 * BUFFER_LEN, 0x1_0000_0000);
        model.add_region(bufs);
        // SAFETY: the region is the model's heap block.
        let mut ena = unsafe { Ena::open(model.platform(), mem, 0) }.unwrap();
        ena.set_data_path(
            Buffers {
                va: bufs.va,
                pa: bufs.pa,
                count: 512,
            },
            None,
        )
        .unwrap();
        run(&model, &mut ena, 2 * S);
        assert!(matches!(ena.failure(), Some(Failure::DmaWidth { .. })));
    }

    #[test]
    fn the_numbers_of_the_descriptors_are_the_ones_of_the_header() {
        // ena_eth_io_defs.h: 16-byte descriptors of sending and receiving, an
        // 8-byte completion of sending and a 16-byte one of receiving.
        assert_eq!(
            (io::TX_DESC, io::RX_DESC, io::TX_CDESC, io::RX_CDESC),
            (16, 16, 8, 16)
        );
        assert_eq!(io::TX_LEN_MASK, 0xFFFF);
        assert_eq!(io::TX_REQ_ID_HI_MASK, 0x3F_0000);
        assert_eq!(io::TX_REQ_ID_LO_MASK, 0xFFC0_0000);
        assert_eq!(
            (io::TX_FIRST, io::TX_LAST, io::TX_COMP_REQ),
            (1 << 26, 1 << 27, 1 << 28)
        );
        assert_eq!(io::TX_PHASE_SHIFT, 24);
        assert_eq!(
            (io::RX_CTRL_PHASE, io::RX_CTRL_FIRST, io::RX_CTRL_LAST),
            (1, 4, 8)
        );
        assert_eq!(io::RX_STATUS_PHASE, 1 << 24);
        assert_eq!(io::RX_STATUS_L4_CSUM_CHECKED, 1 << 16);
        assert_eq!(io::INTR_UNMASK, 1 << 30);
        assert_eq!(model::MSIX_TABLE, 0x2000);
    }
}

// The queue of sending in the device (LLQ): the driver against the model of the device, which
// reads the lines from a window of BAR 2 (QEMU has no LLQ: the model is the whole device side).

mod llq {
    use super::*;
    use crate::io::{self, BUFFER_LEN, Buffers, HDR_LEN, Io, Push, TxSum};
    use crate::llq as q;
    use crate::model::{self, MSIX_TABLE};

    const BUF_PA: u64 = 0x4_3200_0000;
    /// A second region the bodies of frames lie in, as the cells of a consumer would.
    const CELL_PA: u64 = 0x4_3400_0000;
    const MSI: [Option<(u64, u32)>; 2] = [Some((0x0801_0040, 5)), Some((0x0801_0040, 6))];

    struct Rig {
        model: Model,
        ena: Ena<Model>,
        bufs: Buffers,
        mem: Region,
        cells: Region,
    }

    fn scenario() -> Scenario {
        Scenario {
            llq: true,
            llq_window: true,
            ..Scenario::default()
        }
    }

    fn rig_with(scenario: Scenario) -> Rig {
        let mem = region(io::IO_END, 0x4_3000_0000);
        let model = Model::new(mem, 0, scenario);
        let buffers = region(512 * BUFFER_LEN, BUF_PA);
        let cells = region(16 * 4096, CELL_PA);
        model.add_region(buffers);
        model.add_region(cells);
        model.set_vectors(MSI);
        let bufs = Buffers {
            va: buffers.va,
            pa: buffers.pa,
            count: 512,
        };
        // SAFETY: the region is the model's heap block, which lives on.
        let mut ena = unsafe { Ena::open(model.platform(), mem, 0) }.unwrap();
        ena.set_data_path(bufs, Some(MSIX_TABLE)).unwrap();
        Rig {
            model,
            ena,
            bufs,
            mem,
            cells,
        }
    }

    fn rig() -> Rig {
        rig_with(scenario())
    }

    impl Rig {
        fn up(&mut self) -> Io<Model> {
            run(&self.model, &mut self.ena, 2 * S);
            assert!(self.ena.is_up(), "{:?}", self.model.log_lines());
            let info = self.ena.io_info().expect("the pair is made");
            // SAFETY: the model's blocks live on, and the test alone uses the pair.
            unsafe { Io::new(self.model.platform(), self.mem, self.bufs, info) }
        }

        fn fill_frame(&self, n: u16, bytes: &[u8]) {
            let at = self.bufs.va + usize::from(n) * BUFFER_LEN + HDR_LEN;
            // SAFETY: inside the buffers' block.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len()) };
        }

        fn fill_cell(&self, at: usize, bytes: &[u8]) -> u64 {
            // SAFETY: inside the cells' block.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    (self.cells.va + at) as *mut u8,
                    bytes.len(),
                );
            }
            self.cells.pa + at as u64
        }
    }

    fn frame(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
    }

    #[test]
    fn the_queue_of_sending_is_made_in_the_device_with_what_the_device_listed() {
        let mut r = rig();
        let io = r.up();
        let l = io.llq().expect("the queue is in the device");
        // The model lists 128 and 256 byte entries, a burst of 512 bytes and both accel flags.
        assert_eq!(
            (l.config.entry, l.config.burst, l.config.meta_every_frame),
            (128, 4, true)
        );
        assert_eq!(l.offset, model::LLQ_OFFSET);
        assert!(has_line(&r.model, "llq on, entry 128, burst 4"));
        assert!(has_line(&r.model, "llq lists queues 4 depth 1024"));
        let commands = r.model.commands();
        let set = commands.iter().filter(|&&c| c == adm::SET_FEATURE).count();
        assert_eq!(
            set, 4,
            "the host info, the groups, the MTU and the LLQ: {commands:?}"
        );
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn a_device_with_no_window_given_keeps_the_queue_in_the_host() {
        let mut r = rig_with(Scenario {
            llq: true,
            llq_window: false,
            ..Scenario::default()
        });
        let io = r.up();
        assert!(io.llq().is_none());
        assert!(has_line(&r.model, "llq off (no window)"));
        let set = r
            .model
            .commands()
            .iter()
            .filter(|&&c| c == adm::SET_FEATURE)
            .count();
        assert_eq!(set, 3);
    }

    #[test]
    fn a_device_that_lacks_a_setting_keeps_the_queue_in_the_host() {
        let mut r = rig_with(Scenario {
            llq_entries: adm::LLQ_ENTRY_192,
            ..scenario()
        });
        let io = r.up();
        assert!(io.llq().is_none());
        assert!(has_line(&r.model, "llq off (the device lacks a setting)"));
    }

    /// A frame of a buffer goes as one line: the meta descriptor, the first descriptor, then the
    /// header of 96 bytes; the rest of the frame is read by address. Frames of every length go
    /// out whole, through two wraps of the queue.
    #[test]
    fn frames_go_out_whole_as_lines_through_two_wraps_of_the_queue() {
        let mut r = rig();
        let mut io = r.up();
        for sent in 0..600u32 {
            let n = 256 + (sent % 200) as u16;
            let f = frame(sent as u8, 20 + (sent as usize % 1480));
            r.fill_frame(n, &f);
            assert!(io.tx_submit(n, f.len() as u16), "frame {sent}");
            assert!(io.tx_bell());
            let mut back = Vec::new();
            assert_eq!(io.tx_reclaim(8, |b| back.push(b)).unwrap(), 1);
            assert_eq!(back, [n]);
            assert_eq!(r.model.sent_frames().last().unwrap(), &f, "frame {sent}");
        }
        assert_eq!(r.model.sent_frames().len(), 600);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn several_frames_complete_in_one_reclaim() {
        let mut r = rig();
        let mut io = r.up();
        for n in 256..259u16 {
            r.fill_frame(n, &frame(n as u8, 100));
            assert!(io.tx_submit(n, 100));
        }
        io.tx_bell();
        let mut back = Vec::new();
        assert_eq!(io.tx_reclaim(8, |b| back.push(b)).unwrap(), 3);
        assert_eq!(back, [256, 257, 258]);
    }

    /// The first descriptor says how long the header is, the frame under 96 bytes has no body
    /// and the header is the whole of it, and a longer one has its header of 96 bytes the same as
    /// the bytes of the frame (the copy the checks run on).
    #[test]
    fn the_header_is_the_first_bytes_of_the_frame_and_a_short_frame_has_no_body() {
        let mut r = rig();
        let mut io = r.up();
        for (n, len) in [(256u16, 60usize), (257, 96), (258, 97), (259, 1514)] {
            let f = frame(n as u8, len);
            r.fill_frame(n, &f);
            assert!(io.tx_submit(n, len as u16));
            io.tx_bell();
            assert_eq!(io.tx_reclaim(8, |_| {}).unwrap(), 1);
            let headers = r.model.0.borrow().llq_headers.clone();
            let descs = r.model.0.borrow().llq_descs.clone();
            let h = headers.last().unwrap();
            assert_eq!(h[..], f[..len.min(96)], "{len}");
            let d = descs.last().unwrap();
            // The meta descriptor, then the first, which is also the last of a frame in one piece.
            assert_eq!(d.len(), 2);
            let first = d[1];
            assert_eq!(first[0] & io::TX_LEN_MASK, (len.saturating_sub(96)) as u32);
            assert_eq!(first[3] >> io::TX_HEADER_LENGTH_SHIFT, len.min(96) as u32);
            assert_ne!(first[0] & io::TX_LAST, 0);
        }
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// A frame built of a header and pieces of body by address (the cells of a consumer): the
    /// device reads the pieces in order, and the lines after the first hold the descriptors
    /// that did not fit in it.
    #[test]
    fn a_body_in_pieces_by_address_goes_out_after_its_header() {
        let mut r = rig();
        let mut io = r.up();
        let header = frame(1, 54);
        let mut want = header.clone();
        let mut body = Vec::new();
        // Six pieces make seven descriptors with the meta: two lines of 128 bytes besides the
        // first, which holds two.
        for k in 0..6usize {
            let bytes = frame(10 + k as u8, 100 + 37 * k);
            let pa = r.fill_cell(k * 2048, &bytes);
            body.push((pa, bytes.len() as u16));
            want.extend_from_slice(&bytes);
        }
        assert!(io.tx_push(&Push {
            header: &header,
            body: &body,
            req: 300,
            sum: TxSum::default(),
        }));
        io.tx_bell();
        assert_eq!(r.model.sent_frames().last().unwrap(), &want);
        let mut back = Vec::new();
        assert_eq!(io.tx_reclaim(8, |b| back.push(b)).unwrap(), 1);
        assert_eq!(back, [300]);
        // 7 descriptors: 2 in the first line, 5 in the next (8 fit): two lines, one ring.
        assert_eq!(io.tx_held(), 0);
        assert_eq!(r.model.0.borrow().llq_rings, [2]);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The device lists a burst of 4 lines: the driver rings before the line that would pass it,
    /// so no doorbell announces more than 4. Fails under `break-llq-burst`.
    #[test]
    fn no_doorbell_announces_more_lines_than_a_burst() {
        let mut r = rig();
        let mut io = r.up();
        for k in 0..10u16 {
            let n = 256 + k;
            r.fill_frame(n, &frame(k as u8, 200));
            assert!(io.tx_submit(n, 200), "frame {k}");
        }
        io.tx_bell();
        let rings = r.model.0.borrow().llq_rings.clone();
        assert!(rings.iter().all(|&l| l <= 4), "{rings:?}");
        assert_eq!(rings.iter().map(|&l| u32::from(l)).sum::<u32>(), 10);
        assert_eq!(r.model.violations(), Vec::<String>::new());
        assert_eq!(r.model.sent_frames().len(), 10);
    }

    /// The doorbell comes after a barrier that follows the stores to the window. Fails under
    /// `break-llq-no-wmb`.
    #[test]
    fn the_doorbell_comes_after_a_barrier() {
        let mut r = rig();
        let mut io = r.up();
        r.fill_frame(256, &frame(3, 300));
        assert!(io.tx_submit(256, 300));
        assert!(io.tx_bell());
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn late_llq_store_cannot_use_an_earlier_rx_barrier() {
        let mut r = rig();
        let mut io = r.up();
        assert!(io.rx_give(0));
        assert!(io.rx_bell());
        r.fill_frame(256, &frame(3, 300));
        assert!(io.tx_submit(256, 300));
        io.publish_without_barrier_for_test();
        assert_eq!(
            r.model.violations(),
            ["LLQ store after the last write barrier"]
        );
    }

    #[test]
    fn paired_bells_publish_both_tails_with_one_barrier() {
        let mut r = rig();
        let mut io = r.up();
        for i in 0..1200u16 {
            let rx = i % 4 == 1 || i % 4 == 3;
            let tx = i % 4 >= 2;
            let f = frame(i as u8, 300);
            if rx {
                assert!(io.rx_give(0));
            }
            if tx {
                r.fill_frame(256, &f);
                assert!(io.tx_submit(256, 300));
            }
            let before = r.model.0.borrow().barriers;
            assert_eq!(io.paired_bells(), (rx, tx));
            assert_eq!(io.paired_bells(), (false, false));
            assert_eq!(r.model.0.borrow().barriers - before, u64::from(rx || tx));
            if rx {
                assert!(r.model.inject(&f));
                assert_eq!(io.rx_pop().unwrap().unwrap().len, 300);
            }
            if tx {
                assert_eq!(io.tx_reclaim(1, |n| assert_eq!(n, 256)), Ok(1));
                assert_eq!(r.model.sent_frames().last(), Some(&f));
            }
        }
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// A device that caches the meta descriptor gets one when the offsets change and not for a
    /// frame like the one before it.
    #[test]
    fn a_device_that_caches_the_meta_descriptor_gets_it_when_it_changes() {
        let mut r = rig_with(Scenario {
            llq_accel: 1 << adm::LLQ_LIMIT_TX_BURST,
            ..scenario()
        });
        let mut io = r.up();
        assert!(!io.llq().unwrap().config.meta_every_frame);
        let sum = TxSum {
            l3_off: 14,
            l3_len: 20,
            l4_words: 5,
            l3_sum: true,
            l4: Some(io::L4::Tcp),
            df: true,
            l4_partial: true,
        };
        let header = frame(1, 54);
        for (k, sum) in [sum, sum, TxSum::default()].into_iter().enumerate() {
            assert!(io.tx_push(&Push {
                header: &header,
                body: &[],
                req: 400 + k as u16,
                sum,
            }));
            io.tx_bell();
            io.tx_reclaim(8, |_| {}).unwrap();
        }
        let descs = r.model.0.borrow().llq_descs.clone();
        // With a meta descriptor, the first of the frame is the meta; without, the data's.
        assert_eq!(
            descs.iter().map(Vec::len).collect::<Vec<_>>(),
            [2, 1, 2],
            "meta, none, meta again"
        );
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// The offload words: the lengths of the headers in the meta descriptor, and the flags of
    /// the sums, the protocols and DF in the first descriptor.
    #[test]
    fn the_sums_asked_of_the_device_are_in_the_meta_descriptor_and_the_first() {
        let mut r = rig();
        let mut io = r.up();
        let sum = TxSum {
            l3_off: 14,
            l3_len: 20,
            l4_words: 5,
            l3_sum: true,
            l4: Some(io::L4::Tcp),
            df: true,
            l4_partial: true,
        };
        let header = frame(1, 54);
        assert!(io.tx_push(&Push {
            header: &header,
            body: &[],
            req: 7,
            sum,
        }));
        io.tx_bell();
        let descs = r.model.0.borrow().llq_descs.clone();
        let (meta, first) = (descs[0][0], descs[0][1]);
        assert_eq!(meta[2], 20 | 14 << 8 | 5 << 16);
        assert_ne!(meta[0] & io::TX_META_DESC, 0);
        // l3 = IPv4 (8), DF, l4 = TCP (12), the sums of the header and of the segment.
        assert_eq!(first[1] & 0xF, 8);
        assert_ne!(first[1] & 1 << 4, 0);
        assert_eq!(first[1] >> 8 & 0x1F, 12);
        assert_ne!(first[1] & 1 << 13, 0);
        assert_ne!(first[1] & 1 << 14, 0);
        assert_ne!(
            first[1] & 1 << 17,
            0,
            "the field holds the sum of the pseudo-header"
        );
        assert_eq!(first[1] >> io::TX_REQ_ID_LO_SHIFT, 7);
    }

    #[test]
    fn a_push_the_queue_cannot_take_is_refused_and_changes_nothing() {
        let mut r = rig();
        let mut io = r.up();
        let long = frame(1, 97);
        let ok = frame(1, 54);
        let piece = (r.cells.pa, 100u16);
        for (header, body) in [
            (&long[..], &[][..]),
            (&ok[..], &[(r.cells.pa, 0u16)][..]),
            (&[][..], &[][..]),
            (&ok[..], &[piece; io::BODY_MAX + 1][..]),
        ] {
            assert!(!io.tx_push(&Push {
                header,
                body,
                req: 5,
                sum: TxSum::default(),
            }));
        }
        assert!(!io.tx_bell_due());
        // The same request twice before its completion is refused.
        assert!(io.tx_push(&Push {
            header: &ok,
            body: &[piece],
            req: 5,
            sum: TxSum::default(),
        }));
        assert!(!io.tx_push(&Push {
            header: &ok,
            body: &[piece],
            req: 5,
            sum: TxSum::default(),
        }));
    }

    /// A frame that needs more lines than the burst the device lists is refused whole (a burst
    /// of one line, a frame of four descriptors: two lines), and one that fits is taken.
    #[test]
    fn a_frame_longer_than_a_burst_is_refused_and_one_within_it_is_taken() {
        let mut r = rig_with(Scenario {
            llq_burst_bytes: 128,
            ..scenario()
        });
        let mut io = r.up();
        assert_eq!(io.llq().unwrap().config.burst, 1);
        let header = frame(1, 54);
        let pieces: Vec<(u64, u16)> = (0..4)
            .map(|k| (r.fill_cell(k * 2048, &frame(9, 100)), 100))
            .collect();
        assert!(!io.tx_push(&Push {
            header: &header,
            body: &pieces,
            req: 20,
            sum: TxSum::default(),
        }));
        assert!(!io.tx_bell_due(), "a refusal writes nothing");
        assert!(io.tx_push(&Push {
            header: &header,
            body: &pieces[..1],
            req: 21,
            sum: TxSum::default(),
        }));
        io.tx_bell();
        assert_eq!(r.model.sent_frames().len(), 1);
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    /// Frames of the zero-copy path (`tx_push_zc`) stop short of the end of the queue and leave
    /// `ZC_RESERVE_LINES` free, so that a frame of the copy path or of the stack still goes in.
    /// Fails under `break-llq-no-reserve`.
    #[test]
    fn frames_of_cells_leave_lines_of_the_queue_free_for_the_other_frames() {
        let mut r = rig_with(Scenario {
            llq_burst_bytes: 0,
            llq_accel: 1 << adm::LLQ_DISABLE_META_CACHING,
            ..scenario()
        });
        let mut io = r.up();
        let header = frame(1, 54);
        let pieces: Vec<(u64, u16)> = (0..3)
            .map(|k| (r.fill_cell(k * 2048, &frame(9, 100)), 100))
            .collect();
        let mut taken = 0;
        for k in 0..300u16 {
            let ok = io.tx_push_zc(&Push {
                header: &header,
                body: &pieces,
                req: k,
                sum: TxSum::default(),
            });
            if !ok {
                break;
            }
            taken += 1;
        }
        assert_eq!(io.tx_held(), 2 * taken);
        assert!(
            io.tx_held() as usize <= 256 - io::ZC_RESERVE_LINES,
            "{}",
            io.tx_held()
        );
        // The frame of the copy path finds room.
        r.fill_frame(300, &frame(2, 100));
        assert!(io.tx_submit(300, 100));
    }

    /// The queue holds 256 lines: a frame that finds no room is refused.
    #[test]
    fn a_full_queue_refuses_the_frame() {
        let mut r = rig();
        let mut io = r.up();
        let ok = frame(1, 54);
        let mut taken = 0;
        for k in 0..400u16 {
            if io.tx_push(&Push {
                header: &ok,
                body: &[],
                req: k,
                sum: TxSum::default(),
            }) {
                taken += 1;
            } else {
                break;
            }
            // The device completes nothing: the doorbell is not rung past the burst only.
            if k % 4 == 3 {
                io.tx_bell();
            }
        }
        assert_eq!(taken, 256, "one line each");
        assert_eq!(r.model.violations(), Vec::<String>::new());
    }

    #[test]
    fn the_window_takes_words_in_range_and_refuses_the_rest() {
        let mut words = vec![0u64; 8];
        // SAFETY: the vector lives through the test.
        let w = unsafe { q::Window::new(words.as_mut_ptr() as usize, 64) };
        assert!(w.write_words(0, &[1, 2, 3]));
        assert!(w.write_words(40, &[9, 9, 9]));
        assert!(!w.write_words(48, &[1, 2, 3]), "past the end");
        assert!(!w.write_words(4, &[1]), "off a word");
        assert!(!w.write_words(usize::MAX - 3, &[1]), "the offset wraps");
        assert_eq!(words[..3], [1, 2, 3]);
        assert_eq!(words[5..], [9, 9, 9]);
    }

    #[test]
    fn what_the_device_lists_decides_the_choice() {
        let caps = q::Caps {
            max_queues: 4,
            max_depth: 1024,
            header_location: adm::LLQ_INLINE_HEADER,
            entry_sizes: adm::LLQ_ENTRY_128 | adm::LLQ_ENTRY_256,
            descs_before: adm::LLQ_BEFORE_2,
            stride: adm::LLQ_MULTIPLE_DESCS,
            accel_flags: 3,
            burst_bytes: 1024,
        };
        let c = caps.choose().unwrap();
        assert_eq!(
            (c.entry, c.burst, c.header_max(), c.per_line()),
            (128, 8, 96, 8)
        );
        let only_256 = q::Caps {
            entry_sizes: adm::LLQ_ENTRY_256,
            ..caps
        };
        assert_eq!(only_256.choose().unwrap().entry, 256);
        assert_eq!(only_256.choose().unwrap().header_max(), 224);
        for bad in [
            q::Caps {
                max_queues: 0,
                ..caps
            },
            q::Caps {
                max_depth: 128,
                ..caps
            },
            q::Caps {
                header_location: 2,
                ..caps
            },
            q::Caps {
                descs_before: 4,
                ..caps
            },
            q::Caps { stride: 1, ..caps },
            q::Caps {
                entry_sizes: adm::LLQ_ENTRY_192,
                ..caps
            },
        ] {
            assert!(bad.choose().is_none(), "{bad:?}");
        }
        let unlimited = q::Caps {
            accel_flags: 1,
            ..caps
        };
        assert_eq!(unlimited.choose().unwrap().burst, 0);
        // The lines a frame of so many descriptors takes.
        let c = caps.choose().unwrap();
        assert_eq!(
            [1, 2, 3, 10, 11, 18].map(|d| c.lines_for(d)),
            [1, 1, 2, 2, 3, 3]
        );
    }
}
