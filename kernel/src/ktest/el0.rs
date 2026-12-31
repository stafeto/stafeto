// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Kernel tests at EL0. They run after all the others, one after another,
//! as a chain: a test builds its processes and threads, the scheduler
//! starts the threads and the kernel leaves for EL0 through
//! sched::resume; since every entry from EL0 starts over at the top of
//! the kernel stack, the kernel never comes back to the test's frame. A
//! program ends with `svc #SVC_DONE`: the test judges the thread, which
//! leaves the scheduler; once every thread of the test has passed or
//! ended as the test expects (`Fixture::ends`), or one has failed, the
//! test prints its line and the next one starts; the cleanup queue runs
//! dry in between. After the last one the run ends. The programs are in
//! el0.S.

use super::{CAUSE, CHILD_QUOTA, QUOTA, calls, check, finish, report};
use crate::arch::user::{self, FpRegs, UserRegs};
use crate::arch::{self, gic, symbols, timer};
use crate::channel::{self, Channel};
use crate::cleanup;
use crate::memory;
use crate::mm::{pages, phys};
use crate::obj;
use crate::object::Object;
use crate::process::{self, Process, Stage};
use crate::syscall::{self, Values};
use crate::thread::{self, Thread};
use crate::timer::{self as timers, Timer};
use crate::{irq, sched, session};
use abi::{
    Access, CLIENT_GONE, Call, Error, HANDLES_SHIFT, Handle, MAX_THREADS, MEMORY_RIGHTS, NO_WAIT,
    Notification, OWNER_RIGHTS, Policy, ProcessState, Rights, Source, msgbuf,
};
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering::Relaxed,
};
use kcore::PAGE_SIZE;
use kcore::budget::Server;
use kcore::esr;
use kcore::gic::PRIORITY_MASK;
use kcore::handles::{MAX_CHUNKS, MAX_HANDLES};
use kcore::layout::LINEAR_BASE;
use kcore::pagelist::RELEASE_STEP;
use kcore::paging::{Attrs, BLOCK_2M};
use kcore::sched::State;
use kcore::sync::Lock;
use kcore::sysreg::SPSR_NZCV;

core::arch::global_asm!(include_str!("el0.S"), options(raw));

unsafe extern "C" {
    static el0_programs: u8;
    static el0_programs_end: u8;
    static el0_read_counter: u8;
    static el0_pattern_nop: u8;
    static el0_pattern_loop: u8;
    static el0_wait_loop: u8;
    static el0_pattern_yield: u8;
    static el0_mark: u8;
    static el0_lazy_round: u8;
    static el0_lazy_judge: u8;
    static el0_lazy_cycles: u8;
    static el0_lazy_prober: u8;
    static el0_pair_here: u8;
    static el0_pair_other: u8;
    static el0_pair_unmapper: u8;
    static el0_stale_reader: u8;
    static el0_stale_unmapper: u8;
    static el0_mark_then_exit: u8;
    static el0_fault_load: u8;
    static el0_fault_pc: u8;
    static el0_fault_entry: u8;
    static el0_fault_deferred: u8;
    static el0_fault_udf: u8;
    static el0_fault_brk: u8;
    static el0_fault_nested: u8;
    static el0_fault_nested_entry: u8;
    static el0_count_until: u8;
    static el0_count_then_exit: u8;
    static el0_take_loop: u8;
    static el0_takes_alone: u8;
    static el0_log_writer: u8;
    static el0_log_judge: u8;
    static el0_wait_then_exit: u8;
    static el0_exit_ask: u8;
    static el0_receive_then_poll: u8;
    static el0_raise_then_notify: u8;
    static el0_receive_then_watch: u8;
    static el0_count_to: u8;
    static el0_owed_ring: u8;
    static el0_spin_then_yield: u8;
    static el0_spin_for_interrupts: u8;
    static el0_spin_for_interrupts_end: u8;
    static el0_set_priority: u8;
    static el0_set_priority_after_peer: u8;
    static el0_done_at_once: u8;
    static el0_pattern_close: u8;
    static el0_wfi: u8;
    static el0_kill: u8;
    static el0_exit_process: u8;
    static el0_info_then_exit: u8;
    static el0_close_then_exit: u8;
    static el0_thread_exit: u8;
    static el0_receive: u8;
    static el0_receive_then_exit: u8;
    static el0_kill_notify_receive: u8;
    static el0_set_priority_then_notify: u8;
    static el0_pattern_receive: u8;
    static el0_alarm_then: u8;
    static el0_send: u8;
    static el0_receive_then_spin: u8;
    static el0_serve: u8;
    static el0_send_then_exit: u8;
    static el0_take_then_exit: u8;
    static el0_take_then_wait: u8;
    static el0_take_notify_reply: u8;
    static el0_reply_after_notice: u8;
    static el0_check_after_notice: u8;
    static el0_kill_close_notify: u8;
    static el0_raise_then_kill: u8;
    static el0_close: u8;
    static el0_receive_close_reply: u8;
    static el0_spin_then_close: u8;
    static el0_kill_twice: u8;
    static el0_send_close: u8;
    static el0_notice_then_take: u8;
    static el0_serve_snap: u8;
    static el0_send_twice: u8;
    static el0_release_then_send: u8;
    static el0_pending_send: u8;
    static el0_measure: u8;
    static el0_serve_loop: u8;
    static el0_yield_loop: u8;
    static el0_long_calls: u8;
    static el0_receive_then_count: u8;
    static el0_pend: u8;
    static el0_pend_then_spin: u8;
    static el0_flood_driver: u8;
    static el0_flood: u8;
    static el0_flood_judge: u8;
    static el0_suspend_send: u8;
    static el0_continue_crowd: u8;
}

/// Test system calls: the numbers lie in abi::TEST_CALLS and exist in test
/// builds only (el0.S uses them too). NOP returns 0 in x0; DONE ends the
/// program. SNAP notes the scheduler's state (`Snap`), SLOW turns the fast
/// path of send off for the rest of the test, RELEASE lets thread x0 of
/// the crowd go at level x1, each returning 0 in x0; PENDING makes send
/// with its registers once an interrupt is pending; PEND does two things
/// for interrupt_path_is_measured, returning 0 in x0: when the thread in
/// the crowd's first place takes the slot of the binding the test left
/// queued and the cleanup queue then holds that binding alone, it runs and
/// measures the binding's portion; then it notes the counter and makes
/// line x0 pending at the distributor.
pub const SVC_NOP: u16 = 0xFF00;
pub const SVC_DONE: u16 = 0xFF01;
const SVC_SNAP: u16 = 0xFF02;
const SVC_SLOW: u16 = 0xFF03;
const SVC_RELEASE: u16 = 0xFF04;
const SVC_PENDING: u16 = 0xFF05;
const SVC_PEND: u16 = 0xFF06;
const SVC_SUSPEND_SEND: u16 = 0xFF07;
const SVC_CONTINUE_CROWD: u16 = 0xFF08;
const SVC_TAKE: u16 = 0xFF09;
const SVC_TAKES_ALONE: u16 = 0xFF0A;
const SVC_LOG_RACE: u16 = 0xFF0B;
const SVC_LAZY_WAIT: u16 = 0xFF0C;
const SVC_LAZY_PROBE: u16 = 0xFF0D;
const SVC_LAZY_PAIR: u16 = 0xFF0E;
/// `exit_ask`, the call of the judge of `start_exit_command`.
const SVC_EXIT_ASK: u16 = 0xFF0F;
/// An INT of the event x0 names (`LPI_PEND`), from any CPU (lpi_gate).
const SVC_FLOOD: u16 = 0xFF10;
/// `owed_ring`, the call of the program of `start_owed_retire` and
/// `start_owed_wait`.
const SVC_OWED_RING: u16 = 0xFF11;

mod lazy_pair;
mod lpi_gate;

const _: () =
    ::core::assert!(*abi::TEST_CALLS.start() <= SVC_NOP && SVC_PEND <= *abi::TEST_CALLS.end());

// el0.S makes these calls by number and knows these values.
const _: () = ::core::assert!(
    Call::HandleClose.number() == 1
        && Call::Send.number() == 4
        && Call::Receive.number() == 5
        && Call::Reply.number() == 6
        && Call::Notify.number() == 7
        && Call::MemCreate.number() == 8
        && Call::MemMap.number() == 9
        && Call::MemUnmap.number() == 10
        && Call::MemProtect.number() == 11
        && Call::MemCommit.number() == 43
        && Call::ProcessKill.number() == 13
        && Call::ProcessExit.number() == 14
        && Call::ThreadExit.number() == 17
        && Call::ThreadSetPriority.number() == 18
        && Call::Yield.number() == 19
        && Call::ObjectInfo.number() == 27
        && Call::IrqAck.number() == 22
);
const _: () = ::core::assert!(Policy::Fifo as u8 == 1 && NO_WAIT == 0x10000);
const _: () = ::core::assert!(Access::Read.raw() == 1 && Access::ReadWrite.raw() == 3);

/// Where the test processes see their pages: the programs at TEXT_VA, and
/// one page of data at DATA_VA with the register pattern at its start and
/// the stack at its end.
const TEXT_VA: usize = 0x40_0000;
const DATA_VA: usize = 0x80_0000;
const PAGE: usize = PAGE_SIZE as usize;
/// The pages the programs take in each test process, however much of them is
/// filled, so that the counts of the tests stay as the programs grow.
const TEXT_PAGES: usize = 2;
const PRIORITY: u8 = 10;
const HANDLE_LIMIT: u32 = 16;
const CEILING: u8 = 63;
/// Threads a test may have.
const SLOTS: usize = 4;
/// Threads of the child whose kill the cleanup tests queue: a portion each.
const CHILD_THREADS: usize = 8;
/// The portion of cleanup after which the cleanup tests' interrupt comes.
const INTERRUPT_AFTER: u32 = 2;
/// The big teardown's interrupts come after every so many portions: a
/// prime, so that they fall on different places of both long stages.
const INTERRUPT_EVERY: u32 = 61;
/// Where the big teardown's child has its pages: one every 2 MiB through
/// the gigabyte from here, a table of the last level for each.
const BIG_BASE: usize = 1 << 30;
const BIG_PAGES: usize = 512;
/// The bits of the notifications of the channel tests.
const BITS: u64 = 0b1010;
/// Threads that wait in one channel in `closing_a_channel_wakes_waiters_in_portions`,
/// or send to one service in `replies_stage_goes_in_portions`: two
/// processes full of them.
const CROWD: usize = 2 * MAX_THREADS as usize;
/// The ceiling of the waiters' process in `set_priority_moves_a_waiting_thread`.
const CAPPED: u8 = PRIORITY + 3;
/// Rounds of each row of `ipc_round_trip_is_measured`.
const ROUNDS: u64 = 1000;
/// Timers of `expired_timers_fire_in_portions_of_their_level` on one
/// deadline: several portions of firings (crate::timer::FIRE_PORTION), and more
/// than one process pays for them (abi::MAX_TIMERS).
const BATCHED: usize = 100;
/// The deadline of the timers of `expired_timers_fire_in_portions_of_their_level`
/// and how long its spinner runs of its own time (`spin_args`): 50 ms past
/// the deadline, in which a second interrupt would show. The deadline leaves
/// room to arm the last timer.
const FIRING_DEADLINE_NS: u64 = 5_000_000;
/// The deadline is made later, up to twice (the margin doubles), when the
/// host held QEMU's thread off its CPU while the timers were armed, and the
/// spinner outlasts the latest of them.
const FIRING_TRIES: u32 = 3;
/// How long the judge of `descendants` waits for the exit notification of
/// the child: a bound for a host that stalls, never a condition.
const JUDGE_WAIT_NS: u64 = 2_000_000_000;
const FIRING_SPIN_NS: u64 = (FIRING_DEADLINE_NS << (FIRING_TRIES - 1)) + 50_000_000;
/// Timer interrupts a test records (`Fixture::interrupt_log`).
const INTERRUPT_LOG: usize = 4;
/// Pages of the memory object of `memory_object_goes_in_portions`: 64 MiB.
const BIG_OBJECT: usize = 16384;
/// Pages of the memory object of `long_call_yields_to_a_pending_interrupt`,
/// 16 MiB, where its program maps them, and the period of the test's alarm
/// meanwhile: shorter than the shortest of the calls, longer than their
/// longest portion.
const LONG_PAGES: usize = 4096;
const LONG_VA: usize = 1 << 30;
const LONG_PERIOD_NS: u64 = 500_000;

struct El0Test {
    name: &'static str,
    /// Builds the test's threads, which the scheduler then starts in the
    /// order of their slots.
    start: fn(&mut Fixture) -> Result<(), &'static str>,
    /// Judges a thread at its `svc #SVC_DONE`.
    done: fn(&Fixture, &Thread) -> Result<(), &'static str>,
}

const EL0_TESTS: &[El0Test] = &[
    // First in the list: with `break-wait-top-bit` a later test may wait for
    // the highest CPU for good.
    El0Test {
        name: "a_wait_for_the_highest_cpu_alone_is_reached",
        start: start_wait_highest,
        done: done_wait_highest,
    },
    El0Test {
        name: "suspended_fast_receiver_stays_before_el0",
        start: start_suspended_fast_receiver,
        done: done_suspended_fast_receiver,
    },
    El0Test {
        name: "suspended_128_threads_enter_only_after_continue",
        start: start_suspended_el0_crowd,
        done: done_suspended_el0_crowd,
    },
    El0Test {
        name: "el0_reads_the_virtual_counter",
        start: start_counter,
        done: done_counter,
    },
    El0Test {
        name: "registers_survive_a_system_call",
        start: start_nop,
        done: done_nop,
    },
    El0Test {
        name: "registers_survive_a_timer_interrupt",
        start: start_interrupt,
        done: done_interrupt,
    },
    El0Test {
        name: "registers_survive_a_switch_to_another_process",
        start: start_switch,
        done: done_switch,
    },
    El0Test {
        name: "registers_survive_a_switch_within_a_process",
        start: start_switch_within,
        done: done_switch,
    },
    El0Test {
        name: "a_new_thread_starts_with_clear_fp",
        start: start_clear_fp,
        done: done_clear_fp,
    },
    El0Test {
        name: "failed_call_from_el0_changes_x0_only",
        start: start_closed_handle,
        done: done_closed_handle,
    },
    El0Test {
        name: "idle_waits_for_the_timer",
        start: start_idle,
        done: done_idle,
    },
    El0Test {
        name: "idle_keeps_the_priority_mask_open",
        start: start_idle,
        done: done_idle_mask,
    },
    El0Test {
        name: "registers_survive_a_wait_in_idle",
        start: start_idle,
        done: done_wait_in_idle,
    },
    El0Test {
        name: "fifo_thread_runs_with_the_timer_off",
        start: start_timer_off,
        done: done_timer_off,
    },
    El0Test {
        name: "lowering_itself_lets_higher_threads_run",
        start: start_lowering,
        done: done_lowering,
    },
    El0Test {
        name: "raising_a_ready_thread_preempts",
        start: start_raising,
        done: done_raising,
    },
    El0Test {
        name: "preempted_thread_is_at_the_head",
        start: start_head,
        done: done_head,
    },
    El0Test {
        name: "descendants_stop_above_the_cause",
        start: start_descendants,
        done: done_descendants,
    },
    El0Test {
        name: "dying_threads_stay_off_between_portions",
        start: start_dying_threads,
        done: done_dying_threads,
    },
    El0Test {
        name: "kill_takes_a_waiting_thread_off_the_channel",
        start: start_kill_waiting,
        done: done_kill_waiting,
    },
    El0Test {
        name: "waiting_thread_keeps_the_kernel_reference",
        start: start_kernel_reference,
        done: done_kernel_reference,
    },
    El0Test {
        name: "set_priority_moves_a_waiting_thread",
        start: start_requeue,
        done: done_requeue,
    },
    El0Test {
        name: "last_thread_exit_is_not_heard",
        start: start_last_exit,
        done: done_last_exit,
    },
    El0Test {
        name: "closing_a_channel_wakes_waiters_in_portions",
        start: start_close_portions,
        done: done_close_portions,
    },
    El0Test {
        name: "replies_stage_goes_in_portions",
        start: start_replies_portions,
        done: done_replies_portions,
    },
    El0Test {
        name: "replies_stage_runs_at_the_top_client",
        start: start_replies_level,
        done: done_replies_level,
    },
    El0Test {
        name: "dead_client_frees_its_memory_before_the_reply",
        start: start_dead_client_memory,
        done: done_dead_client_memory,
    },
    El0Test {
        name: "kill_takes_a_sender_off_the_channel",
        start: start_kill_sender,
        done: done_kill_sender,
    },
    El0Test {
        name: "kill_in_every_wait_state",
        start: start_kill_states,
        done: done_kill_states,
    },
    El0Test {
        name: "close_portion_keeps_to_one_level",
        start: start_level_portions,
        done: done_level_portions,
    },
    El0Test {
        name: "close_portion_counts_the_handles",
        start: start_close_handles,
        done: done_close_handles,
    },
    El0Test {
        name: "raised_waiter_raises_the_close",
        start: start_raised_close,
        done: done_raised_close,
    },
    El0Test {
        name: "raised_client_raises_the_replies",
        start: start_raised_replies,
        done: done_raised_replies,
    },
    El0Test {
        name: "close_keeps_a_higher_cause",
        start: start_close_above,
        done: done_close_above,
    },
    El0Test {
        name: "same_priority_keeps_the_close_in_place",
        start: start_close_in_place,
        done: done_close_in_place,
    },
    El0Test {
        name: "reply_to_a_dead_client_closes_the_handles",
        start: start_dead_client_handles,
        done: done_dead_client_handles,
    },
    El0Test {
        name: "killed_sender_lets_its_handles_go",
        start: start_killed_sender,
        done: done_killed_sender,
    },
    El0Test {
        name: "close_lets_a_labelled_sender_go",
        start: start_labelled_close,
        done: done_labelled_close,
    },
    El0Test {
        name: "fast_path_is_taken",
        start: start_fast_hit,
        done: done_fast_hit,
    },
    El0Test {
        name: "fast_path_leaves_the_slow_path_state",
        start: start_same_state,
        done: done_same_state,
    },
    El0Test {
        name: "fast_path_waits_for_the_cleanup",
        start: start_cleanup_first,
        done: done_cleanup_first,
    },
    El0Test {
        name: "fast_path_yields_to_an_equal_ready_level",
        start: start_equal_ready,
        done: done_equal_ready,
    },
    El0Test {
        name: "fast_path_wakes_a_receiver_the_budget_demotes",
        start: start_budget_demotes,
        done: done_budget_demotes,
    },
    El0Test {
        name: "a_thread_exits_with_its_budget_spent",
        start: start_exit_spent,
        done: done_exit_spent,
    },
    El0Test {
        name: "a_thread_exits_with_replenishments_pending",
        start: start_exit_pending,
        done: done_exit_spent,
    },
    El0Test {
        name: "a_spent_thread_that_ends_is_heard",
        start: start_exit_heard,
        done: done_exit_heard,
    },
    El0Test {
        name: "a_spent_thread_of_another_cpu_that_ends_is_heard",
        start: start_exit_remote,
        done: done_exit_remote,
    },
    El0Test {
        name: "log_wake_a_writer_on_another_cpu_loses_no_wake",
        start: start_log_race,
        done: done_log_race,
    },
    El0Test {
        name: "lazy_pair_touch_of_one_page_from_two_cpus_in_both_orders",
        start: lazy_pair::start_same,
        done: lazy_pair::done_same,
    },
    El0Test {
        name: "lazy_pair_touch_races_mem_unmap_of_the_same_page",
        start: lazy_pair::start_unmap,
        done: lazy_pair::done_unmap,
    },
    El0Test {
        name: "lazy_pair_read_after_mem_unmap_on_another_cpu_faults",
        start: lazy_pair::start_stale,
        done: lazy_pair::done_stale,
    },
    El0Test {
        name: "lazy_pair_failed_map_page_after_place_races_a_touch_of_the_same_page",
        start: lazy_pair::start_place,
        done: lazy_pair::done_place,
    },
    El0Test {
        name: "lazy_touches_of_one_page_from_two_cpus_charge_it_once",
        start: start_race_same,
        done: done_race_same,
    },
    El0Test {
        name: "lazy_touches_of_neighbouring_pages_from_two_cpus_charge_each_once",
        start: start_race_neighbours,
        done: done_race_neighbours,
    },
    El0Test {
        name: "lazy_touches_race_mem_unmap_on_another_cpu",
        start: start_race_unmap,
        done: done_race_unmap,
    },
    El0Test {
        name: "lazy_touches_race_mem_unmap_cycles_on_another_cpu",
        start: start_race_probe,
        done: done_race_probe,
    },
    El0Test {
        name: "lazy_touches_race_mem_protect_on_another_cpu",
        start: start_race_protect,
        done: done_race_protect,
    },
    El0Test {
        name: "lazy_touches_race_mem_commit_of_the_same_range_on_another_cpu",
        start: start_race_commit,
        done: done_race_commit,
    },
    El0Test {
        name: "lazy_touches_race_the_exit_of_the_process_at_once",
        start: start_race_exit_0,
        done: done_race_exit_0,
    },
    El0Test {
        name: "lazy_touches_race_the_exit_of_the_process_after_a_short_delay",
        start: start_race_exit_1,
        done: done_race_exit_1,
    },
    El0Test {
        name: "lazy_touches_race_the_exit_of_the_process_after_a_longer_delay",
        start: start_race_exit_2,
        done: done_race_exit_2,
    },
    El0Test {
        name: "lazy_touches_race_the_exit_of_the_process_after_a_long_delay",
        start: start_race_exit_3,
        done: done_race_exit_3,
    },
    El0Test {
        name: "an_exit_with_a_command_on_its_way_lets_the_thread_go",
        start: start_exit_command,
        done: done_exit_command,
    },
    El0Test {
        name: "obj_takes_count_this_cpu_alone",
        start: start_takes_alone,
        done: done_takes_alone,
    },
    El0Test {
        name: "a_raised_base_takes_the_replenishment_of_a_spent_budget_with_it",
        start: start_raised_base,
        done: done_raised_base,
    },
    El0Test {
        name: "a_kill_takes_a_thread_whose_budget_is_spent",
        start: start_kill_spent,
        done: done_kill_spent,
    },
    El0Test {
        name: "fast_path_skips_a_pending_interrupt",
        start: start_pending_interrupt,
        done: done_pending_interrupt,
    },
    El0Test {
        name: "quantum_ends_with_a_far_timer_set",
        start: start_far_timer,
        done: done_far_timer,
    },
    El0Test {
        name: "timer_latency_is_counted",
        start: start_timer_latency,
        done: done_timer_latency,
    },
    El0Test {
        name: "expired_timers_fire_in_portions_of_their_level",
        start: start_firing,
        done: done_firing,
    },
    El0Test {
        name: "cleanup_yields_to_a_pending_interrupt",
        start: start_cleanup,
        done: done_cleanup_yields,
    },
    El0Test {
        name: "cleanup_runs_at_the_priority_of_its_cause",
        start: start_cleanup,
        done: done_cleanup_level,
    },
    El0Test {
        name: "cleanup_of_a_budgeted_thread_waits_for_the_threads_above_32",
        start: start_budgeted_close,
        done: done_budgeted_close,
    },
    El0Test {
        name: "a_right_a_full_table_drops_is_released_at_the_cleanup_level",
        start: start_budgeted_full_table,
        done: done_budgeted_full_table,
    },
    El0Test {
        name: "the_rights_of_a_reply_to_a_dead_client_go_at_the_cleanup_level",
        start: start_budgeted_dead_client,
        done: done_budgeted_dead_client,
    },
    El0Test {
        name: "a_waiting_client_runs_before_the_cleanup_of_its_budgeted_server",
        start: start_budgeted_server,
        done: done_budgeted_server,
    },
    El0Test {
        name: "cleanup_of_a_thread_whose_budget_is_gone_stays_above_its_low",
        start: start_demoted_close,
        done: done_demoted_close,
    },
    El0Test {
        name: "a_close_by_a_budgeted_thread_wakes_the_waiter_at_its_level",
        start: start_budgeted_close_channel,
        done: done_budgeted_close_channel,
    },
    El0Test {
        name: "a_budgeted_close_of_a_process_takes_it_apart_below_40",
        start: start_budgeted_close_process,
        done: done_budgeted_close_process,
    },
    El0Test {
        name: "cleanup_keeps_its_level_when_the_budgeted_closer_ends",
        start: start_budgeted_close_exit,
        done: done_budgeted_close_exit,
    },
    El0Test {
        name: "the_exit_of_a_budgeted_thread_takes_its_process_apart_at_32",
        start: start_budgeted_exit,
        done: done_budgeted_exit,
    },
    El0Test {
        name: "the_fault_of_a_budgeted_thread_takes_its_process_apart_at_32",
        start: start_budgeted_fault,
        done: done_budgeted_exit,
    },
    El0Test {
        name: "a_budgeted_thread_names_levels_up_to_its_priority",
        start: start_budgeted_kill,
        done: done_budgeted_kill,
    },
    El0Test {
        name: "memory_object_goes_in_portions",
        start: start_memory_portions,
        done: done_memory_portions,
    },
    El0Test {
        name: "fault_cleanup_runs_at_the_priority_of_the_fault",
        start: start_fault_cleanup,
        done: done_own_cleanup,
    },
    El0Test {
        name: "exit_cleanup_runs_at_the_priority_of_the_exit",
        start: start_exit_cleanup,
        done: done_own_cleanup,
    },
    El0Test {
        name: "two_pending_lines_come_before_a_portion",
        start: start_two_lines,
        done: done_two_lines,
    },
    El0Test {
        name: "own_kill_writes_no_result",
        start: start_own_kill,
        done: done_own_kill,
    },
    El0Test {
        name: "fault_enters_the_open_entry_of_a_thread_that_asked",
        start: start_fault_entry,
        done: done_fault_entry,
    },
    El0Test {
        name: "fault_without_the_request_ends_the_process",
        start: start_fault_unasked,
        done: done_fault_ends,
    },
    El0Test {
        name: "fault_under_a_closed_entry_ends_the_process",
        start: start_fault_closed,
        done: done_fault_ends,
    },
    El0Test {
        name: "fault_under_a_deferral_ends_the_process",
        start: start_fault_deferred,
        done: done_fault_ends,
    },
    El0Test {
        name: "undefined_instruction_enters_with_its_class",
        start: start_fault_udf,
        done: done_fault_udf,
    },
    El0Test {
        name: "breakpoint_enters_with_its_class_and_number",
        start: start_fault_brk,
        done: done_fault_brk,
    },
    El0Test {
        name: "nested_fault_enters_at_depth_2_with_its_own_cause",
        start: start_fault_nested,
        done: done_fault_nested,
    },
    El0Test {
        name: "fault_entry_starts_on_the_alternate_stack",
        start: start_fault_outside,
        done: done_fault_outside,
    },
    El0Test {
        name: "fault_entry_inside_the_alternate_stack_keeps_the_pointer",
        start: start_fault_inside,
        done: done_fault_inside,
    },
    El0Test {
        name: "lpi_gate_keeps_the_lpi",
        start: lpi_gate::start_keeps,
        done: lpi_gate::done_keeps,
    },
    El0Test {
        name: "lpi_gate_wakes_idle",
        start: lpi_gate::start_wakes,
        done: lpi_gate::done_wakes,
    },
    El0Test {
        name: "lpi_gate_survives_a_hand_off",
        start: lpi_gate::start_hand_off,
        done: lpi_gate::done_hand_off,
    },
    El0Test {
        name: "lpi_flood_acked_where_it_goes",
        start: lpi_gate::start_flood_one,
        done: lpi_gate::done_flood,
    },
    El0Test {
        name: "lpi_flood_past_a_closed_binding",
        start: lpi_gate::start_flood_closed,
        done: lpi_gate::done_flood_closed,
    },
    El0Test {
        name: "lpi_flood_with_no_binding",
        start: lpi_gate::start_flood_unbound,
        done: lpi_gate::done_flood,
    },
    El0Test {
        name: "init_fault_stops_the_machine",
        start: start_init_fault,
        done: done_init_fault,
    },
    El0Test {
        name: "watchdog_fires_while_a_fifo_receiver_spins_after_a_hand_off",
        start: start_watchdog_after_hand_off,
        done: done_watchdog_after_hand_off,
    },
    El0Test {
        name: "init_exit_ends_the_run",
        start: start_init_exit,
        done: done_init_exit,
    },
    // Last: a break that drops a ring may leave a later test without its own.
    El0Test {
        name: "a_retire_in_a_section_reaches_a_cpu_that_runs_a_program",
        start: start_owed_retire,
        done: done_owed_ring,
    },
    El0Test {
        name: "a_wait_in_a_section_reaches_a_cpu_that_runs_a_program",
        start: start_owed_wait,
        done: done_owed_ring,
    },
];

/// Tests whose outcome depends on how much of a quantum is left when
/// something happens. Only a run under `-icount`, where virtual time counts
/// instructions and a stall of the host does not eat into a quantum, makes
/// them repeatable: the `icount` build, which xtask runs that way, adds
/// them after the others. The teardown of a big process, hundreds of
/// portions with interrupts between them, runs there too.
const ICOUNT_TESTS: &[El0Test] = &[
    El0Test {
        name: "lone_round_robin_thread_is_not_switched",
        start: start_lone,
        done: done_lone,
    },
    El0Test {
        name: "preempted_rr_thread_resumes_before_its_peer",
        start: start_rest,
        done: done_rest,
    },
    El0Test {
        name: "fast_path_arms_the_timer",
        start: start_armed,
        done: done_armed,
    },
    El0Test {
        name: "teardown_yields_to_a_pending_interrupt",
        start: start_big_teardown,
        done: done_big_teardown,
    },
    #[cfg(feature = "icount")]
    El0Test {
        name: "thread_exit_after_channel_close_is_measured",
        start: start_exit_after_close,
        done: done_exit_after_close,
    },
    #[cfg(feature = "icount")]
    El0Test {
        name: "thread_exit_notice_is_measured",
        start: start_exit_notice,
        done: done_exit_notice,
    },
    El0Test {
        name: "ipc_round_trip_is_measured",
        start: start_round_trips,
        done: done_round_trips,
    },
    El0Test {
        name: "long_call_yields_to_a_pending_interrupt",
        start: start_long_calls,
        done: done_long_calls,
    },
    El0Test {
        name: "interrupt_path_is_measured",
        start: start_interrupt_path,
        done: done_interrupt_path,
    },
    El0Test {
        name: "lpi_path_is_measured",
        start: start_lpi_path,
        done: done_lpi_path,
    },
];

const ROUND_TRIP_TESTS: &[El0Test] = &[El0Test {
    name: "ipc_round_trip_is_measured",
    start: start_round_trips,
    done: done_round_trips,
}];

/// The tests of this build, in the order they run.
fn tests() -> impl Iterator<Item = &'static El0Test> {
    let icount: &[El0Test] = if cfg!(feature = "icount") {
        ICOUNT_TESTS
    } else {
        &[]
    };
    let round_trip = if cfg!(feature = "icount") {
        &[][..]
    } else {
        ROUND_TRIP_TESTS
    };
    EL0_TESTS.iter().chain(round_trip).chain(icount)
}

fn test(i: usize) -> &'static El0Test {
    tests().nth(i).expect("a test of this build")
}

/// What the running test built and expects: up to SLOTS threads, each in
/// its own process or all in the one of slot 0.
struct Fixture {
    test: usize,
    processes: [Option<NonNull<Process>>; SLOTS],
    threads: [Option<NonNull<Thread>>; SLOTS],
    /// Threads that passed their `svc #SVC_DONE`.
    passed: [bool; SLOTS],
    /// Threads that end without `svc #SVC_DONE` as the test expects: by a
    /// fault, thread_exit, process_exit or a kill.
    ends: [bool; SLOTS],
    patterns: [Pattern; SLOTS],
    /// Handles the test put in its process's table. A handle to the
    /// process itself or one of its threads would keep both alive; the
    /// teardown closes them first.
    handles: [Option<(NonNull<Process>, Handle)>; SLOTS],
    /// The physical address of the page whose words the threads of a
    /// scheduling test share (sched_process).
    data: u64,
    /// The test's alarm, a timer of a program on the channel the thread in
    /// slot 0 waits on (`alarm`); the teardown lets it go.
    alarm: Option<NonNull<Timer>>,
    /// CNTV_CVAL_EL0 when the first timer interrupt of the test came.
    fired_at: Option<u64>,
    /// Ticks asleep in `wfi` (sched::stats) when the test began.
    idle: u64,
    /// How far below the top of the kernel stack the idle wait began.
    idle_depth: Option<usize>,
    /// GICC_PMR in the idle wait.
    idle_mask: Option<u8>,
    /// Portions of cleanup since the test began, the one after which the
    /// alarm fires in the timer's interrupt and wakes the thread in slot 0,
    /// and how many portions apart more interrupts come (portion_done).
    portions: u32,
    interrupt_after: Option<u32>,
    interrupt_every: Option<u32>,
    /// Free frames and the pages of kernel pools together when the test
    /// began: the same once what the test made gave back what it took.
    memory: u64,
    /// Memory objects in their pool then: those of the pages of the test's
    /// own processes.
    objects: usize,
    /// Items in the cleanup queue when the first timer interrupt came.
    queued_at_wake: Option<u64>,
    /// The counter before the thread started.
    counter: u64,
    /// SP in the first test system call of each CPU, and whether a later one had
    /// another, or one far from the top of the kernel stack. The fixture
    /// starts all zero, so FIXTURE lies in .bss and adds nothing to the
    /// kernel image (spec 3.4).
    stack: [Option<usize>; crate::arch::cpu::MAX_CPUS],
    stack_moved: bool,
    /// Timer interrupts taken at EL0, and whether one of them moved the
    /// thread past its wait loop.
    interrupts: u32,
    /// The compare value and the counter at each of the first INTERRUPT_LOG
    /// timer interrupts, for a test that counts them and says which came.
    interrupt_log: [(u64, u64); INTERRUPT_LOG],
    left_loop: bool,
    /// A process that the first timer interrupt ends, as process_exit from
    /// a thread of it at the level given would, and what the thread in
    /// slot 1 counted in x2 then.
    exit_at_interrupt: Option<(NonNull<Process>, u8)>,
    count_at_exit: Option<u64>,
    /// Values the test's start fixes for its judges.
    kept: [u64; 2],
    /// A thread the test holds no reference to, which only the kernel's
    /// reference keeps alive while it waits.
    unheld: Option<NonNull<Thread>>,
    /// Threads the test holds besides those of its slots; the teardown
    /// lets them go.
    crowd: [Option<NonNull<Thread>>; CROWD],
    /// Threads in their pools (thread::in_use) once the test was built.
    live_threads: usize,
    /// Timers the test holds besides its alarm; the teardown lets them go.
    timers: [Option<NonNull<Timer>>; BATCHED],
    /// Portions of the stage Close of a channel or of the stage Replies of
    /// a process since the test began, the most heads one took, and the
    /// levels they ran at, a bit each (`heads_taken`).
    taken: (u32, usize, u64),
    /// What the first two calls `svc #SVC_SNAP` noted, and how long after
    /// the first the test's alarm fires, if that call arms it.
    snaps: [Option<Snap>; 2],
    alarm_at_snap: Option<u64>,
    /// The thread that ran last when the first timer interrupt of the test
    /// came.
    interrupted: Option<NonNull<Thread>>,
    /// How many counter ticks after each of its timer interrupts the test's
    /// alarm fires again, if it does; then the long calls of the thread in
    /// slot 0 that such an interrupt found between two of their portions,
    /// a bit for each call's number, and the most ticks an interrupt came
    /// past its deadline.
    rearm: Option<u64>,
    cut: u32,
    waited: u64,
    /// What the start of a measuring test measured, for its judge.
    measured: [u64; 3],
}

/// The scheduler's state that `svc #SVC_SNAP` notes, right after the
/// caller's receive took a request (the fast path tests, spec 6.4).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Snap {
    /// Whether the caller runs, and the first ready thread of the top
    /// level.
    runs: bool,
    ready: Option<NonNull<Thread>>,
    /// The caller's effective priority and its x0-x10; x11, the token,
    /// grows from request to request.
    priority: u8,
    regs: [u64; 11],
    /// The states of the test's threads, in the order of their slots.
    states: [Option<State>; SLOTS],
    /// The end of the caller's quantum when it is round robin, the deadline
    /// the timer holds, and the counter at the call.
    slice_end: Option<u64>,
    armed: Option<u64>,
    now: u64,
    /// The top level of the cleanup queue, and the fast path's hits so far.
    cleanup: Option<u8>,
    hits: u64,
}

// SAFETY: the fixture's objects are reached only under the kernel's rules
// (spec 8.1): one CPU, interrupts masked inside the kernel.
unsafe impl Send for Fixture {}

impl Fixture {
    const fn new(test: usize) -> Fixture {
        Fixture {
            test,
            processes: [None; SLOTS],
            threads: [None; SLOTS],
            passed: [false; SLOTS],
            ends: [false; SLOTS],
            patterns: [Pattern::ZERO; SLOTS],
            handles: [None; SLOTS],
            data: 0,
            alarm: None,
            fired_at: None,
            idle: 0,
            idle_depth: None,
            idle_mask: None,
            portions: 0,
            interrupt_after: None,
            interrupt_every: None,
            memory: 0,
            objects: 0,
            queued_at_wake: None,
            counter: 0,
            stack: [None; crate::arch::cpu::MAX_CPUS],
            stack_moved: false,
            interrupts: 0,
            interrupt_log: [(0, 0); INTERRUPT_LOG],
            left_loop: false,
            exit_at_interrupt: None,
            count_at_exit: None,
            kept: [0; 2],
            unheld: None,
            crowd: [None; CROWD],
            live_threads: 0,
            timers: [None; BATCHED],
            taken: (0, 0, 0),
            snaps: [None; 2],
            alarm_at_snap: None,
            interrupted: None,
            rearm: None,
            cut: 0,
            waited: 0,
            measured: [0; 3],
        }
    }

    /// Which of the test's threads `thread` is.
    fn slot(&self, thread: &Thread) -> usize {
        self.threads
            .iter()
            .position(|t| t.is_some_and(|t| core::ptr::eq(t.as_ptr(), thread)))
            .expect("a thread of the running test")
    }
}

/// Whether the test expects a fault at EL0, which then ends the faulting
/// process as in a build without tests. The fault path reads it with no lock,
/// since the other CPU may hold the fixture.
static FIXTURE_FAULTS: AtomicBool = AtomicBool::new(false);

static FIXTURE: Lock<Fixture> = Lock::new(Fixture::new(0));

/// The fast path of send is off for the rest of the test (`svc #SVC_SLOW`).
static FAST_PATH_OFF: AtomicBool = AtomicBool::new(false);
/// Sends that took the fast path since the test began.
static FAST_PATH_HITS: AtomicU64 = AtomicU64::new(0);

/// Whether send takes its fast path, whose conditions hold
/// (testpoint::fast_path): not once a test turned it off; a hit counts.
pub fn fast_path() -> bool {
    if FAST_PATH_OFF.load(Relaxed) {
        return false;
    }
    FAST_PATH_HITS.fetch_add(1, Relaxed);
    let server = STALE_BUDGET.swap(core::ptr::null_mut(), Relaxed);
    if !server.is_null() {
        // SAFETY: the receiver's budget lives while its thread does, and the
        // hook runs under the scheduler's lock, which guards it.
        let stale = unsafe { make_stale(&mut *server) };
        BUDGET_WENT_STALE.store(stale, Relaxed);
    }
    let client = OVERRUN_BUDGET.swap(core::ptr::null_mut(), Relaxed);
    if !client.is_null() {
        // The client's stint began 20 ms ago, twice its budget, as if the
        // timer's interrupt had not come: its wait ends it with the budget
        // gone. The machine has run for longer than that.
        // SAFETY: as above.
        unsafe { (*client).run(timer::now().saturating_sub(timer::frequency() / 50)) };
    }
    true
}

/// The budget of the receiver of the fast path that the test has the hook
/// of `fast_path` bring into the state of a thread that waits with no
/// capacity and a flag that says it works at its own level.
static STALE_BUDGET: AtomicPtr<Server> = AtomicPtr::new(core::ptr::null_mut());
/// The budget of the client, whose stint the hook makes longer than the
/// budget.
static OVERRUN_BUDGET: AtomicPtr<Server> = AtomicPtr::new(core::ptr::null_mut());
/// Whether the hook found the budget in that state afterwards.
static BUDGET_WENT_STALE: AtomicBool = AtomicBool::new(false);

/// A stint of 50 ms that ends in a wait: the budget holds one replenishment,
/// so the whole chunk goes a period ahead and the head lies ahead of now (the
/// budget has no capacity) while the flag of the budget still says the thread
/// is not in the background. True when the budget is in that state.
fn make_stale(s: &mut Server) -> bool {
    // The stint the server ran before it began to wait for its first request
    // moved its whole chunk a period ahead: the state is there already.
    if !s.background() && s.capacity(timer::now()) == 0 {
        return true;
    }
    let mut at = timer::now();
    // The head of the queue ends up 50 ms ahead at least, so that its
    // replenishment does not come while the test runs, whatever the speed
    // of the machine.
    let step = timer::frequency() / 20;
    let now = timer::now();
    for _ in 0..8 {
        s.unblock(at);
        s.run(at);
        at += step;
        s.stop(at, true, false);
        at += step;
        if !s.background() && s.capacity(now) == 0 {
            return true;
        }
    }
    false
}

/// Runs the EL0 tests and ends the run.
pub fn run() -> ! {
    start(0)
}

/// How many TEST lines the EL0 tests print: one per test of this build,
/// and el0_tests_return_their_objects.
pub fn count() -> usize {
    tests().count() + 1
}

/// Starts the tests from `first` on: the scheduler starts each test's
/// threads and runs them. A test that cannot start fails, and the next one
/// starts. Each test finds the cleanup queue empty. After the last test the
/// pools hold no process, thread, channel, session, timer or memory
/// object: the kernel's references and the tests' own went.
fn start(first: usize) -> ! {
    for (i, test) in tests().enumerate().skip(first) {
        cleanup::drain();
        // A deadline the test before left in the timer would come as an
        // interrupt of this one while the host holds QEMU back.
        sched::forget_deadline();
        FAST_PATH_OFF.store(false, Relaxed);
        FAST_PATH_HITS.store(0, Relaxed);
        FIXTURE_FAULTS.store(false, Relaxed);
        let started = {
            let mut f = FIXTURE.lock();
            *f = Fixture::new(i);
            (test.start)(&mut f).map(|()| f.threads)
        };
        match started {
            // A test that has nothing to run on this machine passes.
            Ok(threads) if threads.iter().all(Option::is_none) => {
                report(test.name, Ok(()));
                teardown();
            }
            Ok(threads) => {
                #[cfg(feature = "stamps-detail")]
                DETAIL_START.store(
                    crate::stamps::read(0, 0, |_, _| {})
                        .expect("detail ring")
                        .head,
                    Relaxed,
                );
                for t in threads.into_iter().flatten() {
                    // A thread of the test that started before may run on
                    // another CPU by now.
                    let _section = obj::lock();
                    thread::start(t).expect("a new thread starts");
                }
                sched::resume()
            }
            Err(why) => {
                report(test.name, Err(why));
                teardown();
            }
        }
    }
    cleanup::drain();
    report(
        "el0_tests_return_their_objects",
        check(
            pools_empty(),
            "a process, a thread, a channel, a session, a timer, a memory object or a binding of the EL0 tests stayed in its pool",
        ),
    );
    finish()
}

/// Whether the pools hold no object of the EL0 tests.
fn pools_empty() -> bool {
    process::in_use() == 0
        && thread::in_use() == 0
        && channel::in_use() == 0
        && session::in_use() == 0
        && timers::in_use() == 0
        && memory::in_use() == 0
        && irq::in_use() == 0
}

/// Waits until every CPU let go of what the test before made. A thread of a
/// test on another CPU ends there, and that CPU takes it and its process
/// apart, while the next test builds its objects with no section under
/// `OBJ`: both would change the same data. The pools are empty and nothing
/// waits for a quiescent period; one more period then ends whatever section
/// a CPU was still in. At most 10 s of the counter, which the host may take
/// from a CPU of the machine for a while; once a test left an object for
/// good, the tests after it do not wait.
fn settle() -> Result<(), &'static str> {
    static LEFT: AtomicBool = AtomicBool::new(false);
    let until = timer::now() + 10 * timer::frequency();
    let quiet = || pools_empty() && !crate::qsbr::pending();
    while !LEFT.load(Relaxed) {
        cleanup::drain();
        // The commands of the portions, such as the end of a thread of
        // another CPU, go out as on the way out of the kernel.
        crate::cmd::flush_posted();
        if quiet() {
            let epoch = crate::qsbr::begin_wait();
            while !crate::qsbr::passed(epoch) && timer::now() < until {
                crate::qsbr::mark();
            }
            let passed = crate::qsbr::passed(epoch);
            crate::qsbr::end_wait();
            if passed && quiet() {
                return Ok(());
            }
        }
        if timer::now() > until {
            LEFT.store(true, Relaxed);
            return Err("an object of the test stayed in its pool");
        }
    }
    Ok(())
}

/// Ends the running test with `result` and starts the next one.
fn end(result: Result<(), &'static str>) -> ! {
    let i = FIXTURE.lock().test;
    #[cfg(feature = "stamps-detail")]
    let result = result.and_then(|()| detail_check(test(i).name));
    teardown();
    report(
        test(i).name,
        result
            .and(settle())
            .and_then(|()| lazy_pair::frames_returned()),
    );
    start(i + 1)
}

#[cfg(feature = "stamps-detail")]
static DETAIL_START: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "stamps-detail")]
fn detail_check(name: &str) -> Result<(), &'static str> {
    use abi::{STAMP_SYS_IN as IN, STAMP_SYS_OUT as OUT};
    if crate::smp::cpus() != 1
        || !matches!(
            name,
            "registers_survive_a_system_call"
                | "fast_path_is_taken"
                | "long_call_yields_to_a_pending_interrupt"
                | "fault_enters_the_open_entry_of_a_thread_that_asked"
                | "fault_without_the_request_ends_the_process"
                | "expired_timers_fire_in_portions_of_their_level"
                | "ipc_round_trip_is_measured"
        )
    {
        return Ok(());
    }
    let cursor = DETAIL_START.load(Relaxed);
    let mut last = 0;
    let mut monotone = true;
    let mut runs = 0;
    let mut pairs = [0u8; 5];
    let mut receive = None;
    let mut sent = false;
    let mut woke = false;
    let mut resumed = false;
    let mut fault = None;
    let mut timer = false;
    let mut copied = false;
    let mut points = 0u32;
    let mut pending = [None; 5];
    let mut valid = true;
    // The measurement can begin mid-call after wrap. Only a left-edge
    // return may lack its entry. Test-only SVC_DONE ends at the cut.
    let mut open = [None; SLOTS];
    let mut identities = [None; SLOTS];
    let mut consistent = true;
    super::calls::detail_records(cursor, |[tick, w]| {
        monotone &= tick >= last;
        last = tick;
        let key = w as u32;
        let point = (w >> 32) as u8;
        let id = key as u16;
        let number = (key >> 16) as u16;
        if w >> 40 != 0 || point == 0 || (point >= 8 && abi::Detail::decode(point, key).is_none()) {
            valid = false;
            return;
        }
        points |= 1 << point;
        if matches!(point, IN | OUT) && number != SVC_DONE {
            if let Some(slot) = identities.iter().position(|v| *v == Some(id)) {
                if point == IN {
                    consistent &= open[slot].replace(number).is_none();
                } else {
                    consistent &= open[slot].take() == Some(number);
                }
            } else if let Some(slot) = identities.iter().position(Option::is_none) {
                identities[slot] = Some(id);
                open[slot] = (point == IN).then_some(number);
            } else {
                consistent = false;
            }
        }
        match point {
            abi::STAMP_RUN => {
                runs += 1;
                woke |= sent && Some(id) == receive;
            }
            abi::STAMP_FAULT => fault = Some(key >> 29 & 1),
            abi::STAMP_TIMER => timer |= key >> 6 & 7 != 0,
            abi::STAMP_COPY => copied |= key >> 20 == 960,
            IN if number == Call::Send.number() && receive.is_some_and(|r| r != id) => sent = true,
            IN if number == Call::Receive.number() => receive = Some(id),
            OUT if number == Call::Receive.number() && Some(id) == receive => resumed = woke,
            IN | OUT => {
                for (i, n) in [
                    SVC_NOP,
                    Call::MemCreate.number(),
                    Call::MemMap.number(),
                    Call::MemProtect.number(),
                    Call::MemUnmap.number(),
                ]
                .into_iter()
                .enumerate()
                {
                    if n != number {
                        continue;
                    }
                    if point == IN {
                        pending[i] = Some(id)
                    } else if pending[i].take() == Some(id) {
                        pairs[i] = pairs[i].saturating_add(1)
                    }
                }
            }
            _ => {}
        }
    })?;
    check(valid, "detail: unknown point or key")?;
    kprintln!("detail: {name} points={points:x} pairs={pairs:?} runs={runs}");
    check(monotone, "detail: tick regressed")?;
    match name {
        "registers_survive_a_system_call" => {
            check(pairs[0] == 1, "detail: missing null pair")?;
            check(runs == 1, "detail: repeated RUN")
        }
        "fast_path_is_taken" => check(resumed, "detail: receive closed before wake"),
        "long_call_yields_to_a_pending_interrupt" => {
            check(pairs[1..] == [1; 4], "detail: long pairs")
        }
        "fault_enters_the_open_entry_of_a_thread_that_asked" => {
            check(fault == Some(1), "detail: delivered fault")
        }
        "fault_without_the_request_ends_the_process" => {
            check(fault == Some(0), "detail: terminal fault")
        }
        "expired_timers_fire_in_portions_of_their_level" => check(timer, "detail: empty timer"),
        _ => check(copied, "detail: no 960 byte copy"),
    }?;
    check(consistent, "detail: duplicate entry or unmatched exit")?;
    let f = FIXTURE.lock();
    for (id, number) in identities.into_iter().zip(open) {
        if let Some(number) = number {
            let blocked = f.threads.iter().flatten().any(|&t| {
                // SAFETY: the fixture holds a reference and this CPU is alone.
                let thread = unsafe { t.as_ref() };
                thread::try_index(t) == id
                    && matches!(thread.sched.state(), State::Waiting | State::Parked)
            });
            check(
                blocked
                    || number == Call::ThreadExit.number()
                    || number == Call::ProcessExit.number(),
                "detail: unfinished call at cut",
            )?;
        }
    }
    Ok(())
}

/// Drops what the test built. A thread of the test on another CPU may be in
/// its thread_exit meanwhile, which changes the same counts of references and
/// the same table of thread numbers: each change here is a section under
/// `OBJ`, as in a call. The kernel's timer stays the scheduler's:
/// the next decision arms it for the next test. A timer that goes leaves
/// the heap with its portion.
fn teardown() {
    crate::watchdog::test::disarm();
    let (handles, threads, crowd, alarm, timers, processes) = {
        let mut f = FIXTURE.lock();
        (
            core::mem::take(&mut f.handles),
            core::mem::take(&mut f.threads),
            core::mem::replace(&mut f.crowd, [None; CROWD]),
            f.alarm.take(),
            core::mem::replace(&mut f.timers, [None; BATCHED]),
            core::mem::take(&mut f.processes),
        )
    };
    for t in timers.into_iter().chain([alarm]).flatten() {
        let _section = obj::lock();
        // SAFETY: the test's reference goes, and nothing uses it afterwards.
        unsafe { timers::release(t, CAUSE) };
    }
    for (p, h) in handles.into_iter().flatten() {
        let _section = obj::lock();
        // A handle the test closed itself is bad by now, which is fine.
        let _ = process::close_handle(p, h, CAUSE);
    }
    for t in threads.into_iter().chain(crowd).flatten() {
        let _section = obj::lock();
        // SAFETY: the test's references go with it; the thread leaves the
        // scheduler first, and a thread that runs stops being the running
        // one.
        unsafe {
            // A thread that ended on another CPU stands as that CPU left it,
            // and a second end would ask that CPU for its number again. One
            // that still runs there may be anywhere in the kernel: its
            // process ends as process_kill ends it, and the stage Threads
            // waits until that CPU left the kernel.
            if t.as_ref().sched.state() != State::Dead {
                if thread::is_started(t) && !sched::is_local(t) {
                    process::end(t.as_ref().process(), ProcessState::Killed, CAUSE);
                } else {
                    sched::exit(t, CAUSE);
                }
            }
            thread::release(t, CAUSE);
        }
    }
    for p in processes.into_iter().flatten() {
        let _section = obj::lock();
        // SAFETY: as above; the threads released their references first.
        unsafe { process::release(p, CAUSE) };
    }
}

/// The test system calls; false for any other number.
pub fn syscall(thread: NonNull<Thread>, number: u16) -> bool {
    if number == SVC_TAKE {
        // Before `note_stack`, which borrows the fixture: this call runs on
        // another CPU while the judge of `takes_alone` reads the fixture.
        TAKEN.fetch_add(1, Relaxed);
        drop(obj::lock());
        syscall::set_result(thread, Ok(Values::none()));
        return true;
    }
    if number == SVC_LAZY_PAIR {
        // Both CPUs make it, and it takes no fixture.
        lazy_pair::run(thread);
        syscall::set_result(thread, Ok(Values::none()));
        return true;
    }
    if number == SVC_FLOOD {
        // Another CPU makes it, and it takes no fixture.
        lpi_gate::raise(thread);
        syscall::set_result(thread, Ok(Values::none()));
        return true;
    }
    // The fixture is a flag that does not wait: a test call that takes it
    // comes from CPU 0 only, as the hooks of `testpoint` do.
    assert!(
        here() == 0,
        "a test call that takes the fixture came from another CPU"
    );
    note_stack();
    match number {
        SVC_NOP => {}
        SVC_DONE => done(thread),
        SVC_SNAP => snap(thread),
        SVC_SLOW => FAST_PATH_OFF.store(true, Relaxed),
        SVC_RELEASE => release_crowd(thread),
        SVC_PEND => pend(thread),
        SVC_SUSPEND_SEND => {
            let p = FIXTURE.lock().processes[0].expect("the receiving process");
            process::control(p, true, PRIORITY).expect("the receiver suspends");
            syscall::dispatch(thread, Call::Send.number());
            return true;
        }
        SVC_CONTINUE_CROWD => {
            let result = {
                let f = FIXTURE.lock();
                check(
                    f.crowd
                        .iter()
                        .flatten()
                        // SAFETY: The locked fixture retains every crowd thread reference.
                        .all(|t| unsafe { t.as_ref().sched.state() == State::Parked }),
                    "a crowd thread entered EL0 before continuation",
                )
                .and_then(|()| {
                    process::control(f.processes[1].unwrap(), false, CAUSE)
                        .map_err(|_| "crowd continue failed")
                })
            };
            if result.is_err() {
                end(result);
            }
        }
        SVC_TAKES_ALONE => takes_alone(),
        SVC_LOG_RACE => log_race(),
        SVC_LAZY_WAIT => lazy_wait(),
        SVC_LAZY_PROBE => lazy_probe(),
        SVC_EXIT_ASK => exit_ask(),
        SVC_OWED_RING => owed_ring(thread),
        SVC_PENDING => {
            // The timer fires at once, and its interrupt is pending when
            // send looks.
            timer::arm(timer::now());
            while !arch::irq_pending() {}
            syscall::dispatch(thread, Call::Send.number());
            return true;
        }
        _ => return false,
    }
    syscall::set_result(thread, Ok(Values::none()));
    true
}

/// `svc #SVC_SNAP` of `thread`: the scheduler's state goes into the next
/// free place of `Fixture::snaps`. The first call arms the test's alarm
/// `Fixture::alarm_at_snap` ticks later, when the test says so.
fn snap(thread: NonNull<Thread>) {
    let view = sched::view();
    let arm = {
        let mut f = FIXTURE.lock();
        // SAFETY: the running thread is alive, and so are the test's
        // threads, which it holds.
        let (t, states) = unsafe {
            let states = f.threads.map(|t| t.map(|t| t.as_ref().sched.state()));
            (thread.as_ref(), states)
        };
        let now = timer::now();
        let snap = Snap {
            runs: view.running == Some(thread),
            ready: view.ready,
            priority: t.priority(),
            regs: t.regs.x[..11].try_into().expect("x0-x10"),
            states,
            slice_end: view.slice_end,
            armed: view.armed,
            now,
            cleanup: cleanup::top(),
            hits: FAST_PATH_HITS.load(Relaxed),
        };
        let first = f.snaps[0].is_none();
        if let Some(free) = f.snaps.iter_mut().find(|s| s.is_none()) {
            *free = Some(snap);
        }
        let delay = f.alarm_at_snap.filter(|_| first);
        f.alarm.zip(delay).map(|(alarm, delay)| {
            f.kept[0] = now + delay;
            (alarm, now + delay)
        })
    };
    if let Some((alarm, at)) = arm {
        timers::set(alarm, at, CAUSE).expect("the alarm's channel is open");
    }
}

/// `svc #SVC_RELEASE` of `thread`: the test lets thread x0 of its crowd go
/// at level x1, as a call at that level would; the thread never started,
/// so its portion of cleanup waits in the queue at that level.
fn release_crowd(thread: NonNull<Thread>) {
    // SAFETY: the running thread is alive.
    let x = unsafe { thread.as_ref() }.regs.x;
    let t = FIXTURE.lock().crowd[x[0] as usize].take();
    if let Some(t) = t {
        // SAFETY: the test's reference goes, and nothing uses it afterwards.
        unsafe { thread::release(t, x[1] as u8) };
    }
}

/// The timer's interrupt, after the scheduler's part, which fired the
/// expired timers of programs (interrupt::handle). In the interrupt test
/// the thread waits for it in a loop, and the kernel moves the thread past
/// the loop; one that comes before the thread reaches the loop leaves it
/// be, and the next quantum brings another. A thread that spins for a count
/// of interrupts (`el0_spin_for_interrupts`) finds it in x7. The first
/// interrupt of a test leaves its compare value and the length of the
/// cleanup queue for the judges, and ends the process of `exit_at_interrupt`.
pub fn timer_fired() {
    let exit = {
        let mut f = FIXTURE.lock();
        let exit = f.exit_at_interrupt.take();
        if exit.is_some() {
            f.count_at_exit = Some(counted(&f));
        }
        exit
    };
    if let Some((p, cause)) = exit {
        let exited = ProcessState::Exited { code: EXIT_CODE };
        // SAFETY: the test holds a reference to the process.
        unsafe { process::end(p, exited, cause) };
    }
    let mut f = FIXTURE.lock();
    f.interrupts += 1;
    let n = f.interrupts as usize - 1;
    if let Some(entry) = f.interrupt_log.get_mut(n) {
        *entry = (timer::cval(), timer::now());
    }
    if f.interrupts == 1 {
        f.interrupted = thread::current();
    }
    if let Some(mut thread) = thread::current() {
        // SAFETY: the thread is alive, and nothing else refers to it now.
        let regs = unsafe { &mut thread.as_mut().regs };
        if regs.elr == user_address(&raw const el0_wait_loop) as u64 {
            regs.elr += 4;
            f.left_loop = true;
        }
        let spin = user_address(&raw const el0_spin_for_interrupts) as u64
            ..user_address(&raw const el0_spin_for_interrupts_end) as u64;
        if spin.contains(&regs.elr) {
            regs.x[7] += 1;
        }
    }
    if f.fired_at.is_none() {
        f.fired_at = Some(timer::cval());
        f.queued_at_wake = Some(cleanup::len());
    }
    let now = timer::now();
    let again = f.rearm.zip(f.alarm).map(|(period, alarm)| {
        f.waited = f.waited.max(now.saturating_sub(timer::cval()));
        let long = f.threads[0]
            .filter(|&t| thread::current() == Some(t))
            .and_then(thread::long);
        if let Some(long) = long {
            f.cut |= 1 << long.call().number();
        }
        (alarm, now + period)
    });
    drop(f);
    if let Some((alarm, at)) = again {
        timers::set(alarm, at, CAUSE).expect("the alarm's channel is open");
    }
}

/// Every entry from EL0 starts at the top of the kernel stack (spec 8.1),
/// so every test system call runs with the same SP.
fn note_stack() {
    let sp: usize;
    // SAFETY: reading SP has no side effects.
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags))
    };
    let cpu = arch::cpu::this().index();
    let mut f = FIXTURE.lock();
    let first = *f.stack[cpu].get_or_insert(sp);
    f.stack_moved |= sp != first;
    // Only the boot CPU's stack is known; every CPU enters at one place.
    if cpu == 0 {
        f.stack_moved |= symbols::boot_stack().end - sp >= PAGE;
    }
}

/// The idle wait starts near the top of the kernel stack (the way out of
/// the kernel runs on the empty stack, arch::on_empty_stack), however
/// deep the path that found nothing to run; the priority mask stays open.
pub fn note_idle_stack() {
    let sp: usize;
    // SAFETY: reading SP has no side effects.
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags))
    };
    let mut f = FIXTURE.lock();
    f.idle_depth = Some(symbols::boot_stack().end - sp);
    f.idle_mask = Some(gic::priority_mask());
}

/// After each portion of cleanup (cleanup::portion): in the cleanup tests,
/// portion `interrupt_after` fires the test's alarm in timer_set, which
/// wakes the thread in slot 0, then arms the kernel's timer for now and
/// waits until its interrupt is pending, so the way out of the kernel
/// finds it at the next poll. Every `interrupt_every` portions another
/// interrupt comes the same way, with no alarm.
pub fn portion_done() {
    if PREPARING.load(Relaxed) {
        return;
    }
    let (alarm, now) = {
        let mut f = FIXTURE.lock();
        f.portions += 1;
        let first = f.interrupt_after == Some(f.portions);
        let again = f
            .interrupt_every
            .is_some_and(|n| f.portions.is_multiple_of(n));
        if !first && !again {
            return;
        }
        if first {
            f.interrupt_after = None;
        }
        (f.alarm.filter(|_| first), timer::now())
    };
    if let Some(t) = alarm {
        // A deadline that passed fires in the call (spec 10).
        timers::set(t, 0, CAUSE).expect("the alarm's channel is open");
    }
    timer::arm(now);
    while !arch::irq_pending() {}
}

/// After a portion of the stage Close or Replies (testpoint::heads_taken):
/// the test counts it, with the most heads one took and the level it ran
/// at.
pub fn heads_taken(level: u8, heads: usize) {
    if PREPARING.load(Relaxed) {
        return;
    }
    let mut f = FIXTURE.lock();
    let (portions, most, levels) = f.taken;
    f.taken = (portions + 1, most.max(heads), levels | 1 << level);
}

/// A thread's `svc #SVC_DONE`: the test judges it. Once every thread of
/// the test has passed, or this one failed, the test ends; else the thread
/// leaves the scheduler, and the scheduler runs the next.
fn done(thread: NonNull<Thread>) -> ! {
    let (result, all) = {
        let mut f = FIXTURE.lock();
        // SAFETY: the running thread is alive; nothing changes it meanwhile.
        let t = unsafe { thread.as_ref() };
        let result = check(
            !f.stack_moved,
            "an entry from EL0 did not start at the top of the kernel stack",
        )
        .and_then(|()| (test(f.test).done)(&f, t));
        let slot = f.slot(t);
        f.passed[slot] = result.is_ok();
        let all = (0..SLOTS).all(|i| f.threads[i].is_none() || f.passed[i] || f.ends[i]);
        (result, all)
    };
    match result {
        Ok(()) if !all => {
            // SAFETY: the running thread is alive.
            let cause = unsafe { thread.as_ref() }.priority();
            let section = obj::lock();
            // SAFETY: the test still holds its own reference to the thread.
            unsafe { sched::exit(thread, cause) };
            sched::resume_from(section)
        }
        result => end(result),
    }
}

/// Whether the running test expects a fault at EL0
/// (exceptions::user_fault); any other stops the machine with its report.
pub fn expects_fault() -> bool {
    FIXTURE_FAULTS.load(Relaxed)
}

/// Init's end (process::init_ended): the test judges the thread in slot 0,
/// whose process is init, and ends. A build without tests stops the
/// machine instead. An end of init through thread_exit is not tested: the
/// reference thread::exit holds would stay.
pub fn init_ended() -> ! {
    let result = {
        let f = FIXTURE.lock();
        let t = f.threads[0].expect("init's thread in slot 0");
        // SAFETY: the test holds a reference to its thread, which ended.
        (test(f.test).done)(&f, unsafe { t.as_ref() })
    };
    end(result)
}

/// The user address of a symbol in el0.S.
fn user_address(symbol: *const u8) -> usize {
    TEXT_VA + (symbol as usize - &raw const el0_programs as usize)
}

/// A process with the programs at TEXT_VA and a thread in it, as
/// `new_thread` makes it with the data page at DATA_VA. Both go into slot
/// `slot` of the fixture.
fn spawn(
    f: &mut Fixture,
    slot: usize,
    entry: *const u8,
    arg: u64,
) -> Result<NonNull<Thread>, &'static str> {
    let p = new_process(f, slot)?;
    new_thread(f, slot, p, DATA_VA, entry, arg)
}

/// A process with the programs at TEXT_VA, in slot `slot` of the fixture.
fn new_process(f: &mut Fixture, slot: usize) -> Result<NonNull<Process>, &'static str> {
    let p = process::create_root(QUOTA, HANDLE_LIMIT, CEILING).map_err(|_| "no process")?;
    with_programs(f, slot, p)
}

/// A page of a new memory object that `p` pays for, mapped at `va` of
/// `p` with `access` (process::map_whole), after `fill` wrote the frame
/// through the linear map; returns the frame. The mapping holds the
/// object, which goes with the process's stage Mappings.
fn page_of(
    p: NonNull<Process>,
    va: usize,
    access: Access,
    fill: impl FnOnce(usize),
) -> Result<u64, &'static str> {
    let mut fill = Some(fill);
    pages_of(p, va, 1, access, |_, at| {
        if let Some(fill) = fill.take() {
            fill(at)
        }
    })
}

/// The same with an object of `pages` pages, `fill` called for each with its
/// number; returns the first frame.
fn pages_of(
    p: NonNull<Process>,
    va: usize,
    pages: usize,
    access: Access,
    mut fill: impl FnMut(usize, usize),
) -> Result<u64, &'static str> {
    let m = memory::create_whole(p, pages).map_err(|_| "no memory object for a page")?;
    for i in 0..pages {
        fill(i, LINEAR_BASE + memory::frame(m, i) as usize);
    }
    let pa = memory::frame(m, 0);
    let mapped = process::map_whole(p, m, va, access);
    // SAFETY: the reference `create_whole` handed out goes; the mapping,
    // if it went in, holds the object.
    unsafe { memory::release(m, CAUSE) };
    mapped.map_err(|_| "a page of a memory object did not map")?;
    Ok(pa)
}

/// Puts `p`, a new process whose first reference the fixture takes, in
/// slot `slot` and maps the programs at TEXT_VA there, RX: the mapping
/// makes the instruction cache coherent for its pages.
fn with_programs(
    f: &mut Fixture,
    slot: usize,
    p: NonNull<Process>,
) -> Result<NonNull<Process>, &'static str> {
    f.processes[slot] = Some(p);
    let start = &raw const el0_programs as usize;
    let len = &raw const el0_programs_end as usize - start;
    assert!(
        len <= TEXT_PAGES * PAGE,
        "the EL0 programs outgrew their pages"
    );
    pages_of(p, TEXT_VA, TEXT_PAGES, Access::ReadExec, |i, text| {
        let from = i * PAGE;
        let n = len.saturating_sub(from).min(PAGE);
        if n > 0 {
            // SAFETY: the programs lie in the kernel image, and the frame
            // is new, one page, and reached through the linear map.
            unsafe {
                core::ptr::copy_nonoverlapping((start + from) as *const u8, text as *mut u8, n)
            };
        }
    })?;
    Ok(p)
}

/// A data page at `data_va` in process `p` holding the pattern of slot
/// `slot`, and a thread of `p` in that slot of the fixture that starts at
/// `entry` (a symbol in el0.S) with `arg` in x0, its stack at the end of
/// the page and the pattern's TPIDRRO_EL0. The thread is FIFO: the timer
/// stays out of its way.
fn new_thread(
    f: &mut Fixture,
    slot: usize,
    p: NonNull<Process>,
    data_va: usize,
    entry: *const u8,
    arg: u64,
) -> Result<NonNull<Thread>, &'static str> {
    let pattern = f.patterns[slot].clone();
    page_of(p, data_va, Access::ReadWrite, |data| {
        // SAFETY: the frame is new, one page, aligned for the pattern, and
        // reached through the linear map.
        unsafe { (data as *mut Pattern).write(pattern) };
    })?;
    let t = thread::create(
        p,
        user_address(entry),
        data_va + PAGE,
        arg,
        PRIORITY,
        Policy::Fifo,
    )
    .map_err(|_| "no thread")?;
    f.threads[slot] = Some(t);
    // SAFETY: the thread was just created and does not run yet.
    unsafe { (*t.as_ptr()).regs.tpidrro = f.patterns[slot].tpidrro };
    Ok(t)
}

/// Values a program loads into all its registers (el0.S, LOAD_PATTERN), at
/// the offsets it reads them from, and the TPIDRRO_EL0 that the kernel
/// gives its thread.
#[repr(C)]
#[derive(Clone)]
struct Pattern {
    x: [u64; 31],
    sp: u64,
    nzcv: u64,
    tpidr: u64,
    fpcr: u64,
    fpsr: u64,
    v: [u128; 32],
    tpidrro: u64,
}

const _: () = {
    ::core::assert!(core::mem::offset_of!(Pattern, sp) == 248);
    ::core::assert!(core::mem::offset_of!(Pattern, nzcv) == 256);
    ::core::assert!(core::mem::offset_of!(Pattern, tpidr) == 264);
    ::core::assert!(core::mem::offset_of!(Pattern, fpcr) == 272);
    ::core::assert!(core::mem::offset_of!(Pattern, fpsr) == 280);
    ::core::assert!(core::mem::offset_of!(Pattern, v) == 288);
};

/// SplitMix64: a different, well-mixed value on every call.
fn mix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl Pattern {
    const ZERO: Pattern = Pattern {
        x: [0; 31],
        sp: 0,
        nzcv: 0,
        tpidr: 0,
        fpcr: 0,
        fpsr: 0,
        v: [0; 32],
        tpidrro: 0,
    };

    /// A pattern in which no two registers hold the same value, and no
    /// register holds what the pattern of another seed puts in it. Odd and
    /// even seeds set different flags and FP control bits.
    fn new(seed: u64) -> Pattern {
        let mut state = seed;
        let odd = seed % 2 == 1;
        let mut p = Pattern::ZERO;
        for x in &mut p.x {
            *x = mix(&mut state);
        }
        for v in &mut p.v {
            *v = u128::from(mix(&mut state)) << 64 | u128::from(mix(&mut state));
        }
        p.tpidr = mix(&mut state);
        p.tpidrro = mix(&mut state);
        p.sp = (DATA_VA + PAGE - 16 * seed as usize) as u64;
        // N and V, or Z and C.
        p.nzcv = if odd { 0x9 << 28 } else { 0x6 << 28 };
        // FPCR: AHP, DN and round towards plus infinity, or FZ and round
        // towards minus infinity.
        p.fpcr = if odd { 0x0640_0000 } else { 0x0180_0000 };
        // FPSR: every cumulative exception bit and QC, or IXC and IOC.
        p.fpsr = if odd { 0x0800_009F } else { 0x11 };
        p
    }
}

/// The thread's registers are the pattern's, except x0 and up, which hold
/// `results`: a system call's result code and values.
fn check_pattern(regs: &UserRegs, p: &Pattern, results: &[u64]) -> Result<(), &'static str> {
    let mut want = p.x;
    want[..results.len()].copy_from_slice(results);
    if let Some(i) = (0..31).find(|&i| regs.x[i] != want[i]) {
        kprintln!("x{i} is {:#x}, the pattern has {:#x}", regs.x[i], want[i]);
        return Err("a general register changed");
    }
    check(regs.sp == p.sp, "SP_EL0 changed")?;
    check(regs.spsr & SPSR_NZCV == p.nzcv, "the flags changed")?;
    check(
        regs.spsr & !SPSR_NZCV == 0,
        "the thread left EL0t or masked an exception",
    )?;
    check(regs.tpidr == p.tpidr, "TPIDR_EL0 changed")?;
    check(regs.tpidrro == p.tpidrro, "TPIDRRO_EL0 changed")?;
    // The kernel never touches the FP and SIMD registers, so they still
    // hold the running thread's.
    let mut fp = FpRegs::ZERO;
    user::save_fp(&mut fp);
    if let Some(i) = (0..32).find(|&i| fp.v[i] != p.v[i]) {
        kprintln!("v{i} is {:#x}, the pattern has {:#x}", fp.v[i], p.v[i]);
        return Err("an FP or SIMD register changed");
    }
    check(fp.fpcr == p.fpcr, "FPCR changed")?;
    check(fp.fpsr == p.fpsr, "FPSR changed")
}

fn start_counter(f: &mut Fixture) -> Result<(), &'static str> {
    f.counter = timer::now();
    spawn(f, 0, &raw const el0_read_counter, 0)?;
    Ok(())
}

fn done_counter(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let (count, hz) = (t.regs.x[0], t.regs.x[1]);
    check(
        (f.counter..=timer::now()).contains(&count),
        "the counter EL0 read is not between two readings of the kernel",
    )?;
    check(
        hz == timer::frequency(),
        "EL0 reads another counter frequency",
    )
}

fn start_nop(f: &mut Fixture) -> Result<(), &'static str> {
    f.patterns[0] = Pattern::new(1);
    spawn(f, 0, &raw const el0_pattern_nop, DATA_VA as u64)?;
    Ok(())
}

fn done_nop(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check_pattern(&t.regs, &f.patterns[0], &[0])
}

/// The end of the thread's quantum brings the timer's interrupt while the
/// program loops at EL0: the thread is round robin, alone at its level.
fn start_interrupt(f: &mut Fixture) -> Result<(), &'static str> {
    f.patterns[0] = Pattern::new(1);
    let t = spawn(f, 0, &raw const el0_pattern_loop, DATA_VA as u64)?;
    sched::set_priority(t, PRIORITY, Policy::RoundRobin, false).map_err(|_| "no round robin")
}

fn done_interrupt(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(
        f.left_loop && f.interrupts >= 1,
        "the thread left its loop without the timer interrupt",
    )?;
    check(
        !gic::is_active(timer::INTID),
        "the timer interrupt did not end at the GIC",
    )?;
    check(
        sched::stats().irq_latency > 0,
        "the latency from the deadline to the thread after an interrupt at EL0 was not counted",
    )?;
    let p = &f.patterns[0];
    check_pattern(&t.regs, p, &p.x[..1])
}

/// Two processes run the same program with different patterns; each yields
/// to the other once, and each checks its registers when it runs again.
fn start_switch(f: &mut Fixture) -> Result<(), &'static str> {
    f.patterns[0] = Pattern::new(1);
    f.patterns[1] = Pattern::new(2);
    spawn(f, 0, &raw const el0_pattern_yield, DATA_VA as u64)?;
    spawn(f, 1, &raw const el0_pattern_yield, DATA_VA as u64)?;
    Ok(())
}

fn done_switch(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check_pattern(&t.regs, &f.patterns[f.slot(t)], &[0])
}

/// Two threads of one process run the same program, each with its own
/// pattern in its own data page, and yield to each other once: the switch
/// between them changes the FP and SIMD registers and leaves TTBR0 alone.
fn start_switch_within(f: &mut Fixture) -> Result<(), &'static str> {
    const SECOND: usize = DATA_VA + 2 * PAGE;
    f.patterns[0] = Pattern::new(1);
    f.patterns[1] = Pattern::new(2);
    f.patterns[1].sp += 2 * PAGE as u64;
    let p = new_process(f, 0)?;
    new_thread(
        f,
        0,
        p,
        DATA_VA,
        &raw const el0_pattern_yield,
        DATA_VA as u64,
    )?;
    new_thread(f, 1, p, SECOND, &raw const el0_pattern_yield, SECOND as u64)?;
    Ok(())
}

/// Runs after the pattern tests: their threads are gone, and the last
/// pattern is still in the FP and SIMD registers.
fn start_clear_fp(f: &mut Fixture) -> Result<(), &'static str> {
    spawn(f, 0, &raw const el0_done_at_once, 0)?;
    Ok(())
}

fn done_clear_fp(_: &Fixture, _: &Thread) -> Result<(), &'static str> {
    let mut fp = FpRegs {
        v: [u128::MAX; 32],
        fpcr: u64::MAX,
        fpsr: u64::MAX,
    };
    user::save_fp(&mut fp);
    check(
        fp.v.iter().all(|&v| v == 0) && fp.fpcr == 0 && fp.fpsr == 0,
        "a new thread found the FP or SIMD values of another",
    )
}

/// The pattern of slot 0 with `args` in x0 and up, for a program that
/// fills its registers from it and makes a call.
fn call_pattern(f: &mut Fixture, args: &[u64]) {
    f.patterns[0] = Pattern::new(1);
    f.patterns[0].x[..args.len()].copy_from_slice(args);
}

/// A handle in process `p`'s table, for the test's program.
fn give(p: NonNull<Process>, object: Object, rights: Rights) -> Result<u64, &'static str> {
    process::insert_handle(p, object, rights)
        .map(|h| h.0)
        .map_err(|_| "a handle did not go in")
}

/// The program closes a handle that is closed already: BAD_HANDLE in x0,
/// every other register as the pattern left it.
fn start_closed_handle(f: &mut Fixture) -> Result<(), &'static str> {
    let p = new_process(f, 0)?;
    let h = give(p, Object::Resource, Rights::DEBUG)?;
    process::close_handle(p, abi::Handle(h), CAUSE).map_err(|_| "the handle did not close")?;
    call_pattern(f, &[h]);
    new_thread(
        f,
        0,
        p,
        DATA_VA,
        &raw const el0_pattern_close,
        DATA_VA as u64,
    )?;
    Ok(())
}

fn done_closed_handle(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check_pattern(&t.regs, &f.patterns[0], &[Error::BadHandle.code()])
}

// Scheduling tests. The threads of each share the process in slot 0 and
// the words of its data page; their programs take their arguments in x0
// and up.

const FIFO: Policy = Policy::Fifo;
const RR: Policy = Policy::RoundRobin;

/// The quantum in counter ticks, as abi::RR_QUANTUM_NS fixes it.
fn quantum() -> u64 {
    timer::clock().ns_to_ticks(abi::RR_QUANTUM_NS)
}

/// The arguments of `el0_spin_for_interrupts` with the shared word at
/// `mark`: it ends at the interrupt number `count`, or once it ran for
/// `limit` ticks. Under TCG with no -icount the counter is the host's, and
/// a host that holds QEMU off its CPU can let a program read a time past a
/// deadline before QEMU raises the timer's line. Such a gap counts for a
/// sixteenth of a quantum, so the limit leaves QEMU time to raise it.
fn spin_args(mark: u64, count: u64, limit: u64) -> [u64; 4] {
    [mark, limit, count, quantum() / 16]
}

/// The address the programs see word `i` of the shared page at.
fn word(i: usize) -> u64 {
    (DATA_VA + 8 * i) as u64
}

/// Word `i` of the shared page, read through the linear map.
fn shared(f: &Fixture, i: usize) -> u64 {
    // SAFETY: the page belongs to the test's process, and the linear map
    // reaches it; the programs write it, so the read is volatile.
    unsafe {
        ((LINEAR_BASE + f.data as usize) as *const u64)
            .add(i)
            .read_volatile()
    }
}

/// Sets word `i` of the shared page, as `shared` reads it.
fn set_shared(f: &Fixture, i: usize, value: u64) {
    // SAFETY: as in `shared`.
    unsafe {
        ((LINEAR_BASE + f.data as usize) as *mut u64)
            .add(i)
            .write_volatile(value)
    }
}

/// The process of a scheduling test, in slot 0, with the page of shared
/// words at DATA_VA.
fn sched_process(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process_under(f, CEILING)
}

/// `sched_process` with priority ceiling `ceiling`.
fn sched_process_under(f: &mut Fixture, ceiling: u8) -> Result<(), &'static str> {
    let p = process::create_root(QUOTA, HANDLE_LIMIT, ceiling).map_err(|_| "no process")?;
    let p = with_programs(f, 0, p)?;
    f.data = page_of(p, DATA_VA, Access::ReadWrite, |_| {})?;
    Ok(())
}

/// A thread of the test's process in slot `slot` that starts at `entry`
/// (a symbol in el0.S) at `priority` under `policy`. The programs use no
/// stack.
fn sched_thread(
    f: &mut Fixture,
    slot: usize,
    entry: *const u8,
    priority: u8,
    policy: Policy,
) -> Result<NonNull<Thread>, &'static str> {
    let p = f.processes[0].expect("the test's process");
    let t = thread::create(p, user_address(entry), DATA_VA + PAGE, 0, priority, policy)
        .map_err(|_| "no thread")?;
    f.threads[slot] = Some(t);
    Ok(t)
}

/// Puts `args` in x0 and up of a thread that has not run.
fn set_args(mut t: NonNull<Thread>, args: &[u64]) {
    // SAFETY: the thread belongs to the test and does not run yet.
    unsafe { t.as_mut() }.regs.x[..args.len()].copy_from_slice(args);
}

/// A handle with MANAGE to thread `t` in the test's process; the teardown
/// closes it.
fn give_thread(f: &mut Fixture, t: NonNull<Thread>) -> Result<u64, &'static str> {
    give_kept(f, Object::Thread(t))
}

/// A handle with MANAGE to `object` in the table of the test's process,
/// which the teardown closes.
fn give_kept(f: &mut Fixture, object: Object) -> Result<u64, &'static str> {
    let p = f.processes[0].expect("the test's process");
    let h =
        process::insert_handle(p, object, Rights::MANAGE).map_err(|_| "a handle did not go in")?;
    let slot = f
        .handles
        .iter()
        .position(Option::is_none)
        .expect("room for a handle");
    f.handles[slot] = Some((p, h));
    Ok(h.0)
}

/// The test's alarm (spec 10): a channel of `p`, which a handle of `p`
/// with RECEIVE holds, and a timer on it at PRIORITY that `p` pays for,
/// armed for the counter value `at` when there is one. Returns the
/// handle's value, for the thread that waits on the channel.
fn alarm(f: &mut Fixture, p: NonNull<Process>, at: Option<u64>) -> Result<u64, &'static str> {
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let h = give(p, Object::Channel(c), Rights::RECEIVE);
    let t = timers::create(p, c, 0, PRIORITY);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel, and so does the timer.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let t = t.map_err(|_| "no timer")?;
    f.alarm = Some(t);
    if let Some(at) = at {
        timers::set(t, at, CAUSE).map_err(|_| "the alarm did not arm")?;
    }
    h
}

/// x1-x11 of a receive that took one expiry of a timer made through a
/// handle with no label, from a slot that lends `level`.
fn timer_notice(level: u8) -> [u64; 11] {
    Notification {
        source: Source::Timer,
        label: 0,
        bits: 1,
        count: 1,
        level,
    }
    .to_words()
}

/// How far ahead start_idle arms the alarm, in ns. The thread must reach
/// its receive before the deadline, or the alarm's notice waits for it and
/// the kernel never idles. That takes some 100 µs of the machine's time,
/// but under TCG with no -icount the counter is the host's: a host that
/// holds QEMU's thread off its CPU past a deadline 1 ms away failed these
/// tests about once in 20 runs. 50 ms is five quanta of a busy
/// host's scheduler; it costs 50 ms of the run per test with no -icount
/// and nothing under -icount, whose idle kernel skips to the deadline.
const IDLE_ALARM_NS: u64 = 50_000_000;

/// The thread in slot 0 fills its registers from a pattern and waits in
/// receive on the test's alarm, armed IDLE_ALARM_NS from now; nothing else
/// is ready meanwhile, so the kernel idles until the alarm's interrupt.
fn start_idle(f: &mut Fixture) -> Result<(), &'static str> {
    let p = new_process(f, 0)?;
    f.counter = timer::clock().deadline_after(timer::now(), IDLE_ALARM_NS);
    let h = alarm(f, p, Some(f.counter))?;
    call_pattern(f, &[h, 0]);
    new_thread(
        f,
        0,
        p,
        DATA_VA,
        &raw const el0_pattern_receive,
        DATA_VA as u64,
    )?;
    f.idle = sched::stats().idle;
    sched::reset_latencies();
    Ok(())
}

fn done_idle(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    reached_idle(f)?;
    check(
        f.fired_at == Some(f.counter),
        "the idle kernel did not arm the timer for the alarm",
    )?;
    check(
        t.regs.x[0] == 0 && t.regs.x[1..12] == timer_notice(PRIORITY),
        "the thread did not wake with the alarm's notification",
    )?;
    check(
        timer::now() >= f.counter,
        "the judge ran before the alarm's deadline",
    )?;
    check(
        sched::stats().idle > f.idle,
        "the kernel did not sleep in its idle wait",
    )?;
    check(
        sched::stats().idle_latency > 0,
        "the latency from the deadline to the thread after wfi was not counted",
    )?;
    check(
        f.idle_depth.is_some_and(|d| d <= 256),
        "the idle wait did not start near the top of the kernel stack",
    )
}

/// The idle wait leaves the GIC's priority mask open: every line the
/// kernel unmasked wakes it (spec 8.1).
fn done_idle_mask(f: &Fixture, _: &Thread) -> Result<(), &'static str> {
    reached_idle(f)?;
    check(
        f.idle_mask == Some(PRIORITY_MASK),
        "the idle wait changed GICC_PMR",
    )
}

/// The kernel came to its idle wait (note_idle_stack) during the test: a
/// thread that reached its receive only after the alarm's deadline finds
/// the notice there and the kernel never idles, which says nothing of the
/// idle wait itself.
fn reached_idle(f: &Fixture) -> Result<(), &'static str> {
    check(
        f.idle_depth.is_some(),
        "the kernel did not reach its idle wait before the alarm's deadline",
    )
}

/// A wait in receive through the idle kernel changes x0-x11 alone (spec
/// 11): x0 0 and the alarm's notification in x1-x11, and every other
/// register, FP and SIMD ones too, as the pattern left it.
fn done_wait_in_idle(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    reached_idle(f)?;
    let mut results = [0; 12];
    results[1..].copy_from_slice(&timer_notice(PRIORITY));
    check_pattern(&t.regs, &f.patterns[0], &results)
}

/// A FIFO thread spins for two quanta and yields: no timer interrupt comes,
/// and the timer is off while the thread runs.
fn start_timer_off(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let t = sched_thread(f, 0, &raw const el0_spin_then_yield, PRIORITY, FIFO)?;
    set_args(t, &[word(0), 2 * quantum()]);
    Ok(())
}

fn done_timer_off(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(
        f.interrupts == 0,
        "a timer interrupt came while a FIFO thread ran",
    )?;
    check(
        !timer::enabled(),
        "the timer is on while a FIFO thread runs",
    )?;
    check(t.regs.x[0] == 0, "yield failed")
}

/// A thread lowers itself below a ready thread: that thread runs before
/// the call returns, and the caller keeps its new priority.
fn start_lowering(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let me = sched_thread(f, 0, &raw const el0_set_priority, PRIORITY + 10, FIFO)?;
    let other = sched_thread(f, 1, &raw const el0_mark, PRIORITY, FIFO)?;
    let h = give_thread(f, me)?;
    set_args(me, &[h, u64::from(PRIORITY - 5), FIFO as u64, word(0)]);
    set_args(other, &[word(0)]);
    Ok(())
}

fn done_lowering(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    if f.slot(t) != 0 {
        return Ok(());
    }
    check(x[0] == 0, "thread_set_priority failed")?;
    check(
        x[4] == 0 && x[5] == 1,
        "the higher thread did not run before the call returned",
    )?;
    check(
        t.sched.base() == PRIORITY - 5 && t.sched.priority() == PRIORITY - 5,
        "the thread did not keep its new priority",
    )
}

/// A thread raises a ready thread above itself: that thread runs before
/// the call returns.
fn start_raising(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let me = sched_thread(f, 0, &raw const el0_set_priority, PRIORITY, FIFO)?;
    let other = sched_thread(f, 1, &raw const el0_mark, PRIORITY - 5, FIFO)?;
    let h = give_thread(f, other)?;
    set_args(me, &[h, u64::from(PRIORITY + 10), FIFO as u64, word(0)]);
    set_args(other, &[word(0)]);
    Ok(())
}

fn done_raising(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    if f.slot(t) != 0 {
        return Ok(());
    }
    check(x[0] == 0, "thread_set_priority failed")?;
    check(
        x[4] == 0 && x[5] == 1,
        "the raised thread did not run before the call returned",
    )
}

/// Three FIFO threads: the first and its peer at one level, a third below.
/// The first raises the third above itself and is preempted: it goes back
/// to the head of its level, and runs again before its peer.
fn start_head(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let me = sched_thread(f, 0, &raw const el0_set_priority, PRIORITY, FIFO)?;
    let peer = sched_thread(f, 1, &raw const el0_mark, PRIORITY, FIFO)?;
    let high = sched_thread(f, 2, &raw const el0_mark, PRIORITY - 5, FIFO)?;
    let h = give_thread(f, high)?;
    set_args(me, &[h, u64::from(PRIORITY + 10), FIFO as u64, word(1)]);
    set_args(peer, &[word(1)]);
    set_args(high, &[word(2)]);
    Ok(())
}

fn done_head(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(
            t.regs.x[0] == 0 && t.regs.x[5] == 0,
            "the peer ran before the preempted thread",
        ),
        // The raised thread: the kernel has the preempted one first.
        2 => check(
            sched::first(PRIORITY) == f.threads[0],
            "the preempted thread is not at the head of its level",
        ),
        _ => Ok(()),
    }
}

/// A round-robin thread alone at its level spins for three quanta: at
/// least two quanta end, each gives the thread a new one, and the FIFO
/// thread below it never runs.
fn start_lone(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let spin = sched_thread(f, 0, &raw const el0_spin_then_yield, PRIORITY, RR)?;
    let low = sched_thread(f, 1, &raw const el0_mark, PRIORITY - 5, FIFO)?;
    set_args(spin, &[word(0), 3 * quantum()]);
    set_args(low, &[word(0)]);
    Ok(())
}

fn done_lone(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    if f.slot(t) != 0 {
        return Ok(());
    }
    check(f.interrupts >= 2, "fewer than two quanta ended in three")?;
    check(
        x[3] == 0 && x[4] == 0,
        "the end of a quantum let a lower thread run",
    )
}

/// Two round-robin threads at one level and a FIFO thread below. The first
/// waits for its peer to run, which is after its own quantum ends; it goes
/// on with a new quantum after the peer's, raises the FIFO thread above
/// itself and is preempted with nearly all that quantum left. It goes back
/// to the head of its level and uses up the quantum before its peer runs
/// again.
fn start_rest(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let me = sched_thread(f, 0, &raw const el0_set_priority_after_peer, PRIORITY, RR)?;
    let peer = sched_thread(f, 1, &raw const el0_count_until, PRIORITY, RR)?;
    let high = sched_thread(f, 2, &raw const el0_mark, PRIORITY - 5, FIFO)?;
    let h = give_thread(f, high)?;
    let (count, stop) = (word(0), word(1));
    let raise = u64::from(PRIORITY + 10);
    set_args(me, &[h, raise, FIFO as u64, count, 0, 0, stop]);
    set_args(peer, &[count, stop]);
    set_args(high, &[word(2)]);
    Ok(())
}

fn done_rest(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(
            t.regs.x[0] == 0 && t.regs.x[4] == t.regs.x[5],
            "the peer ran before the preempted thread had used up its quantum",
        ),
        2 => check(
            sched::first(PRIORITY) == f.threads[0],
            "the preempted thread is not at the head of its level",
        ),
        _ => check(shared(f, 1) == 1, "the peer ended before it was let"),
    }
}

// Process and thread tests. A thread that ends without `svc #SVC_DONE` is
// marked in `Fixture::ends`; a judge below the test's other threads, in a
// process of its own, runs once they are done.

/// The judge's priority, below every other thread of a test.
const JUDGE: u8 = PRIORITY - 5;
/// Where a test gives a thread a message buffer of its own (`buffer_with`).
const BUFFER_VA: usize = 0x100_0000;
/// An entry no page of a test's child maps: a thread there faults at once.
const CHILD_ENTRY: u64 = 0x1000;
/// The code of the exit the first timer interrupt of a test makes
/// (`Fixture::exit_at_interrupt`).
const EXIT_CODE: u64 = 0x5EED_C0DE;
/// The words of its data page, past the pattern, that the grandchild's
/// thread counts in and waits on (el0_count_until).
const COUNT_WORD: usize = DATA_VA + 0x800;
const STOP_WORD: usize = DATA_VA + 0x808;

/// The judge: a thread of its own process in slot `slot` that ends at
/// once, below the test's other threads.
fn judge(f: &mut Fixture, slot: usize) -> Result<(), &'static str> {
    let t = spawn(f, slot, &raw const el0_done_at_once, 0)?;
    sched::set_priority(t, JUDGE, FIFO, false).map_err(|_| "no judge")
}

/// How the process in slot `slot` lives, or why it ended.
fn state(f: &Fixture, slot: usize) -> ProcessState {
    let p = f.processes[slot].expect("a process of the test");
    // SAFETY: the test holds a reference to its process.
    unsafe { p.as_ref() }.state()
}

/// The thread in slot `slot`, which does not run now.
fn slot_thread(f: &Fixture, slot: usize) -> &Thread {
    let t = f.threads[slot].expect("a thread of the test");
    // SAFETY: the test holds a reference to its thread.
    unsafe { t.as_ref() }
}

/// A thread that kills its own process leaves through the scheduler (spec
/// 11): the call never returns and writes no result into the thread's
/// registers, whose x0 keeps the handle; the judge in slot 1, below it,
/// runs afterwards. The end as a program sees it is the test init's
/// `process_kills_itself`.
fn start_own_kill(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let kill = sched_thread(f, 0, &raw const el0_kill, PRIORITY + 1, FIFO)?;
    let p = f.processes[0].expect("the test's process");
    let own = give_kept(f, Object::Process(p))?;
    set_args(kill, &[own]);
    f.ends[0] = true;
    judge(f, 1)
}

fn done_own_kill(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(f.slot(t) == 1, "process_kill of its own process returned")?;
    let own = f.handles[0].map(|(_, h)| h.0);
    check(
        Some(slot_thread(f, 0).regs.x[0]) == own,
        "process_kill of its own process wrote a result",
    )
}

/// The address the fault tests load from; nothing maps it.
const FAULT_ADDRESS: u64 = 0x2000;

/// A thread of slot 0 that loads from FAULT_ADDRESS with its entry
/// el0_fault_entry bound, as the kernel binds it before the thread runs:
/// `faults` is the request for entries on faults, `open` the state of the
/// entry, `stack` an alternate stack. The judge in slot 1 runs only when the
/// thread ended its process.
fn faulting_thread(
    f: &mut Fixture,
    faults: bool,
    open: bool,
    stack: Option<(usize, usize)>,
) -> Result<(), &'static str> {
    faulting_program(
        f,
        &raw const el0_fault_load,
        &raw const el0_fault_entry,
        faults,
        open,
        stack,
    )
}

/// `faulting_thread` for the program `program` and the entry `entry`.
fn faulting_program(
    f: &mut Fixture,
    program: *const u8,
    entry: *const u8,
    faults: bool,
    open: bool,
    stack: Option<(usize, usize)>,
) -> Result<(), &'static str> {
    use abi::UpcallControl as C;
    FIXTURE_FAULTS.store(true, Relaxed);
    let t = spawn(f, 0, program, FAULT_ADDRESS)?;
    // SAFETY: the thread was just created and does not run yet.
    let upcall = unsafe { &mut (*t.as_ptr()).upcall };
    upcall
        .bind(user_address(entry) as u64)
        .map_err(|_| "no entry")?;
    let mut control = |operation, x1, x2| {
        upcall
            .control(operation, x1, x2)
            .map(drop)
            .map_err(|_| "no control")
    };
    if faults {
        control(C::Faults, 1, 0)?;
    }
    if open {
        control(C::Enable, 0, 0)?;
    }
    if let Some((base, size)) = stack {
        control(C::Stack, base as u64, size as u64)?;
    }
    judge(f, 1)
}

fn start_fault_entry(f: &mut Fixture) -> Result<(), &'static str> {
    faulting_thread(f, true, true, None)
}

/// The entry of the fault, as el0_fault_entry noted it: the values of
/// Take (mask 1 and the fault flag, the faulting PC, the interrupted SP)
/// and of Query (the abort's ESR, FAR and depth 1).
fn judge_fault_entry(t: &Thread) -> Result<(), &'static str> {
    judge_entry(
        t,
        &raw const el0_fault_pc,
        esr::EC_DABT_LOWER,
        FAULT_ADDRESS,
    )
}

/// As `judge_fault_entry` for the faulting instruction at `pc` of the
/// class `class` with the address `far`.
fn judge_entry(t: &Thread, pc: *const u8, class: u8, far: u64) -> Result<(), &'static str> {
    let x = &t.regs.x;
    check(
        x[10] == 1 | kcore::upcall::TAKE_FAULT,
        "Take did not report the fault",
    )?;
    check(
        x[11] == user_address(pc) as u64,
        "Take gave another PC than the faulting one",
    )?;
    check(
        x[13] == (DATA_VA + PAGE) as u64,
        "Take gave another SP than the interrupted one",
    )?;
    check(
        x[14] == 1 && x[17] == 1,
        "Query did not see the closed entry at depth 1",
    )?;
    check(
        esr::ec(x[15]) == class && x[16] == far,
        "Query did not give the ESR and FAR of the fault",
    )
}

fn done_fault_entry(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return check(f.passed[0], "the fault ended the process, not entered");
    }
    judge_fault_entry(t)?;
    check(
        x_sp(t) == (DATA_VA + PAGE) as u64,
        "the entry moved the stack pointer without an alternate stack",
    )
}

/// The stack pointer the entry started with (el0_fault_entry kept it in x18).
fn x_sp(t: &Thread) -> u64 {
    t.regs.x[18]
}

/// A fault under a deferral: the entry is open and asked for, and the
/// deferral holds it.
fn start_fault_deferred(f: &mut Fixture) -> Result<(), &'static str> {
    f.ends[0] = true;
    faulting_program(
        f,
        &raw const el0_fault_deferred,
        &raw const el0_fault_entry,
        true,
        true,
        None,
    )
}

/// The programs el0_fault_udf and el0_fault_brk, whose entry notes the
/// classes of ESR 0 (an undefined instruction) and 0x3C with the number.
fn start_fault_udf(f: &mut Fixture) -> Result<(), &'static str> {
    faulting_program(
        f,
        &raw const el0_fault_udf,
        &raw const el0_fault_entry,
        true,
        true,
        None,
    )
}
fn done_fault_udf(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return check(f.passed[0], "the undefined instruction ended the process");
    }
    judge_entry(t, &raw const el0_fault_udf, esr::EC_UNKNOWN, 0)
}
fn start_fault_brk(f: &mut Fixture) -> Result<(), &'static str> {
    faulting_program(
        f,
        &raw const el0_fault_brk,
        &raw const el0_fault_entry,
        true,
        true,
        None,
    )
}
fn done_fault_brk(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return check(f.passed[0], "the breakpoint ended the process");
    }
    judge_entry(t, &raw const el0_fault_brk, esr::EC_BRK64, 0)?;
    check(
        esr::brk_immediate(t.regs.x[15]) == Some(5),
        "Query lost the number of the breakpoint",
    )
}

/// An abort, and inside its entry (opened again) an undefined instruction:
/// the second entry is at depth 2 and `Query` gives the second cause.
fn start_fault_nested(f: &mut Fixture) -> Result<(), &'static str> {
    faulting_program(
        f,
        &raw const el0_fault_nested,
        &raw const el0_fault_nested_entry,
        true,
        true,
        None,
    )
}
fn done_fault_nested(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return check(f.passed[0], "a nested fault ended the process");
    }
    let x = &t.regs.x;
    check(x[20] == 2, "the entry did not come twice")?;
    check(
        esr::ec(x[21]) == esr::EC_DABT_LOWER,
        "the first entry had another class than the abort",
    )?;
    check(
        x[10] == 1 | kcore::upcall::TAKE_FAULT && x[17] == 2,
        "the second entry is not a fault at depth 2",
    )?;
    check(
        esr::ec(x[15]) == esr::EC_UNKNOWN && x[16] == 0,
        "Query gave the first cause at depth 2",
    )
}

/// A thread that did not ask for faults.
fn start_fault_unasked(f: &mut Fixture) -> Result<(), &'static str> {
    f.ends[0] = true;
    faulting_thread(f, false, true, None)
}

/// A thread that asked, whose entry is closed: a fault of the entry itself.
fn start_fault_closed(f: &mut Fixture) -> Result<(), &'static str> {
    f.ends[0] = true;
    faulting_thread(f, true, false, None)
}

/// The fault ended the process as before (spec 7.9), and the judge runs.
fn done_fault_ends(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(
        f.slot(t) == 1,
        "the fault entered an entry that is not open",
    )?;
    let ProcessState::Fault { esr, far, .. } = state(f, 0) else {
        return Err("the process did not end with its fault");
    };
    check(
        esr::ec(esr) == esr::EC_DABT_LOWER && far == FAULT_ADDRESS,
        "the process ended with another fault",
    )
}

/// The alternate stack lies in the data page, below the thread's SP at the
/// top of the page.
const ALT_BASE: usize = DATA_VA + 0x400;
const ALT_SIZE: usize = 0x400;

fn start_fault_outside(f: &mut Fixture) -> Result<(), &'static str> {
    faulting_thread(f, true, true, Some((ALT_BASE, ALT_SIZE)))
}

fn done_fault_outside(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return check(f.passed[0], "the fault ended the process, not entered");
    }
    judge_fault_entry(t)?;
    check(
        x_sp(t) == (ALT_BASE + ALT_SIZE) as u64,
        "the entry did not start at the top of the alternate stack",
    )
}

/// The thread's SP (the top of its page) lies in the middle of the alternate
/// stack, which reaches past the page: nothing maps the stack.
fn start_fault_inside(f: &mut Fixture) -> Result<(), &'static str> {
    faulting_thread(f, true, true, Some((DATA_VA + PAGE - 0x400, 0x800)))
}

fn done_fault_inside(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return check(f.passed[0], "the fault ended the process, not entered");
    }
    judge_fault_entry(t)?;
    check(
        x_sp(t) == (DATA_VA + PAGE) as u64,
        "the entry left the pointer that lies in the alternate stack",
    )
}

/// A fault of init stops the machine (spec 7.9). In test builds the end
/// comes to the test (init_ended), which judges init's thread in slot 0;
/// the judge in slot 1 runs only when that does not happen.
fn start_init_fault(f: &mut Fixture) -> Result<(), &'static str> {
    FIXTURE_FAULTS.store(true, Relaxed);
    spawn(f, 0, &raw const el0_wfi, 0)?;
    f.ends[0] = true;
    judge(f, 1)?;
    process::set_init(f.processes[0].expect("init's process"));
    Ok(())
}

fn done_init_fault(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(f.slot(t) == 0, "init's fault did not stop the machine")?;
    let ProcessState::Fault { esr, .. } = state(f, 0) else {
        return Err("init did not end with its fault");
    };
    check(esr::ec(esr) == esr::EC_WFX, "init's fault is not the WFI")
}

/// The fast path of send hands CPU 0 to a FIFO receiver, which spins: the
/// timer it arms has to hold the watchdog's deadline, or nothing looks
/// (stafeto#998). The receiver spins for 300 ms, the period is 40 ms.
fn start_watchdog_after_hand_off(f: &mut Fixture) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_receive_then_spin, 0)?;
    let client = spawn(f, 1, &raw const el0_send, 0)?;
    for (t, priority) in [(server, 20), (client, 10)] {
        sched::set_priority(t, priority, FIFO, false).map_err(|_| "no priority")?;
    }
    let [p, q] = [0, 1].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    set_args(
        server,
        &[requests, arch::timer::clock().ns_to_ticks(300_000_000)],
    );
    set_args(client, &[send, REQUEST_LEN, REQUEST_WORD]);
    f.ends[1] = true;
    calls::watchdog::expect_no_firing_yet(true);
    let armed = crate::watchdog::feed(arch::timer::clock().ns_to_ticks(40_000_000));
    assert!(armed == Some(true));
    Ok(())
}

fn done_watchdog_after_hand_off(_: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let fired = calls::watchdog::firings();
    crate::watchdog::test::disarm();
    check(t.regs.x[0] == 0, "the receive failed")?;
    check(
        FAST_PATH_HITS.load(Relaxed) == 1,
        "the send did not take the fast path",
    )?;
    check(
        fired != 0,
        "the watchdog did not fire while the receiver spun",
    )
}

/// Init's exit ends the run (spec 7.9), with its code.
fn start_init_exit(f: &mut Fixture) -> Result<(), &'static str> {
    let t = spawn(f, 0, &raw const el0_exit_process, 0)?;
    set_args(t, &[7]);
    f.ends[0] = true;
    judge(f, 1)?;
    process::set_init(f.processes[0].expect("init's process"));
    Ok(())
}

fn done_init_exit(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(f.slot(t) == 0, "init's exit did not end the run")?;
    check(
        state(f, 0) == ProcessState::Exited { code: 7 },
        "init did not exit with its code",
    )
}

// Cleanup (spec 7.7). The thread in slot 1 kills a child whose table holds
// the only handles to its CHILD_THREADS stopped threads: each thread's
// last reference goes, and each takes one portion of cleanup at the
// killer's level. After INTERRUPT_AFTER portions the timer's interrupt
// comes (portion_done) and fires the test's alarm, which wakes the thread
// in slot 0 above the killer from its receive; the judge in slot 2 is
// below both.

/// The cleanup tests' threads and child.
fn start_cleanup(f: &mut Fixture) -> Result<(), &'static str> {
    killer_and_child(f, child_with_threads)
}

/// The threads of a test that kills the child `make` makes: the thread in
/// slot 0 that waits for the alarm, the killer in slot 1 with a handle to
/// the child, the judge in slot 2. The interrupt comes after
/// INTERRUPT_AFTER portions.
fn killer_and_child(
    f: &mut Fixture,
    make: fn() -> Result<NonNull<Process>, &'static str>,
) -> Result<(), &'static str> {
    sched_process(f)?;
    waiting_for_the_alarm(f)?;
    let killer = sched_thread(f, 1, &raw const el0_kill, PRIORITY, FIFO)?;
    sched_thread(f, 2, &raw const el0_done_at_once, JUDGE, FIFO)?;
    f.memory = phys::free_frames() + pages::taken() as u64;
    f.objects = memory::in_use();
    let child = make()?;
    let h = give_kept(f, Object::Process(child));
    // SAFETY: the test's reference goes; the handle, if it went in, holds
    // the child.
    unsafe { process::release(child, CAUSE) };
    set_args(killer, &[h?]);
    f.interrupt_after = Some(INTERRUPT_AFTER);
    cleanup::take_late();
    Ok(())
}

/// The thread in slot 0 of the test's process, above the others, which
/// waits in receive for the test's alarm, which is still unarmed.
fn waiting_for_the_alarm(f: &mut Fixture) -> Result<(), &'static str> {
    let p = f.processes[0].expect("the test's process");
    let h = alarm(f, p, None)?;
    let waiter = sched_thread(f, 0, &raw const el0_receive, PRIORITY + 10, FIFO)?;
    set_args(waiter, &[h, 0]);
    Ok(())
}

/// A process with CHILD_THREADS stopped threads that only handles in its
/// own table hold.
fn child_with_threads() -> Result<NonNull<Process>, &'static str> {
    let child = process::create_root(QUOTA, HANDLE_LIMIT, CEILING).map_err(|_| "no child")?;
    let made = give_threads(child);
    if made.is_err() {
        // SAFETY: the test's reference goes, and nothing uses it afterwards.
        unsafe { process::release(child, CAUSE) };
    }
    made.map(|()| child)
}

/// CHILD_THREADS stopped threads of `child` that only handles in its own
/// table hold.
fn give_threads(child: NonNull<Process>) -> Result<(), &'static str> {
    for _ in 0..CHILD_THREADS {
        thread::create(child, TEXT_VA, DATA_VA + PAGE, 0, PRIORITY, FIFO)
            .and_then(|t| {
                let h = process::insert_handle(child, Object::Thread(t), Rights::NONE);
                // SAFETY: the reference `create` handed out goes; the handle,
                // if it went in, holds the thread.
                unsafe { thread::release(t, CAUSE) };
                h
            })
            .map_err(|_| "no thread in the child")?;
    }
    Ok(())
}

/// The interrupt that came after INTERRUPT_AFTER portions was handled
/// while work was left, and no portion began while it was pending.
fn done_cleanup_yields(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => Ok(()),
        1 => check(t.regs.x[0] == 0, "process_kill failed"),
        _ => {
            check(
                f.queued_at_wake.is_some_and(|n| n > 0),
                "the interrupt waited for the cleanup to end",
            )?;
            check(
                !cleanup::take_late(),
                "a portion began while an interrupt was pending",
            )?;
            cleanup_done()
        }
    }
}

// Cleanup of a thread with a budget (spec 7.7). The thread that causes it
// runs at CLOSER, the witness at WITNESS between CLOSER and the 32 the
// cleanup goes at, and the judge at AFTER below it.

const CLOSER: u8 = 48;
const WITNESS: u8 = 40;
const AFTER: u8 = 31;
/// Pages of the object these tests let go: several portions.
const OBJECT_PAGES: usize = 96;

/// The thread `t` gets a budget of a tenth of the CPU, which the test does
/// not spend: it keeps enough replenishments for the waits of a server.
fn give_budget(f: &Fixture, t: NonNull<Thread>) -> Result<(), &'static str> {
    let p = f.processes[0].expect("the test's process");
    let c = timer::frequency() / 10;
    bind_budget(p, t, c, 10 * c, 4, here(), None)
}

/// A thread of the test's process at CLOSER with a budget, in slot `slot`.
fn budgeted(
    f: &mut Fixture,
    slot: usize,
    entry: *const u8,
) -> Result<NonNull<Thread>, &'static str> {
    let t = sched_thread(f, slot, entry, CLOSER, FIFO)?;
    give_budget(f, t)?;
    Ok(t)
}

/// Takes the counts of memory, then puts in the table of `p` the only handle
/// to a memory object of OBJECT_PAGES pages, which `p` pays for.
fn last_object(f: &mut Fixture, p: NonNull<Process>) -> Result<u64, &'static str> {
    f.memory = phys::free_frames() + pages::taken() as u64;
    f.objects = memory::in_use();
    let m = memory::create(p, OBJECT_PAGES).map_err(|_| "no memory object")?;
    while !memory::fill(m) {}
    let h = give(p, Object::Memory(m), MEMORY_RIGHTS);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the object.
    unsafe { memory::release(m, CAUSE) };
    h
}

/// The cleanup the closer queued has not run.
fn cleanup_waits() -> Result<(), &'static str> {
    check(
        cleanup::len() > 0,
        "the cleanup ran before the thread above its level",
    )
}

/// The object is gone and its frames are back.
fn object_gone(f: &Fixture) -> Result<(), &'static str> {
    check(
        cleanup::len() == 0
            && memory::in_use() == f.objects
            && phys::free_frames() + pages::taken() as u64 == f.memory,
        "the object's frames or its place did not come back",
    )
}

/// The witness and the judge of a test that closes an object.
fn witness_and_after(f: &mut Fixture, witness: usize, after: usize) -> Result<(), &'static str> {
    sched_thread(f, witness, &raw const el0_done_at_once, WITNESS, FIFO)?;
    sched_thread(f, after, &raw const el0_done_at_once, AFTER, FIFO)?;
    Ok(())
}

fn start_budgeted_close(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let closer = budgeted(f, 0, &raw const el0_close)?;
    witness_and_after(f, 1, 2)?;
    let p = f.processes[0].expect("the test's process");
    let h = last_object(f, p)?;
    set_args(closer, &[h]);
    Ok(())
}

fn done_budgeted_close(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => {
            check(t.regs.x[0] == 0, "handle_close failed")?;
            cleanup_waits()
        }
        1 => cleanup_waits(),
        _ => object_gone(f),
    }
}

/// The client at 50, of another process, sends the only handle to an object
/// to a server whose table is full.
fn start_budgeted_full_table(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let server = budgeted(f, 0, &raw const el0_receive)?;
    let client = spawn(f, 1, &raw const el0_send, 0)?;
    sched::set_priority(client, 50, FIFO, false).map_err(|_| "no priority")?;
    let [p, q] = [0, 1].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    while give(p, Object::Resource, Rights::DEBUG).is_ok() {}
    let h = last_object(f, q)?;
    buffer_with(client, q, &[h])?;
    set_args(server, &[requests, NO_WAIT]);
    set_args(
        client,
        &[send, REQUEST_LEN | 1 << HANDLES_SHIFT, REQUEST_WORD],
    );
    Ok(())
}

fn done_budgeted_full_table(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => {
            check(
                t.regs.x[0] == Error::WouldBlock.code(),
                "the receive did not start over and find an empty queue",
            )?;
            cleanup_waits()
        }
        _ => check(t.regs.x[0] != 0, "the request was not refused"),
    }
}

/// `dead_client` with the server at CLOSER with a budget: the handle of its
/// reply is the only one to an object.
fn start_budgeted_dead_client(f: &mut Fixture) -> Result<(), &'static str> {
    dead_client(f, 1 << HANDLES_SHIFT)?;
    let server = f.threads[0].expect("the service");
    let killer = f.threads[2].expect("the killer");
    sched::set_priority(server, CLOSER, FIFO, false).map_err(|_| "no priority")?;
    sched::set_priority(killer, CLOSER + 2, FIFO, false).map_err(|_| "no priority")?;
    give_budget(f, server)?;
    let p = f.processes[0].expect("the service's process");
    let h = last_object(f, p)?;
    buffer_with(server, p, &[h])?;
    Ok(())
}

fn done_budgeted_dead_client(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => {
            check(
                t.regs.x[20] == Error::PeerClosed.code(),
                "the reply to the client that ended was not PEER_CLOSED",
            )?;
            cleanup_waits()
        }
        1 => Err("the client that ended came back from send"),
        _ => check(t.regs.x[0] == 0 && t.regs.x[23] == 0, "the kill failed"),
    }
}

/// A client at 60 waits for a server with a budget, which closes the only
/// handle to an object before it replies.
fn start_budgeted_server(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let server = budgeted(f, 0, &raw const el0_receive_close_reply)?;
    let client = sched_thread(f, 1, &raw const el0_send, 60, FIFO)?;
    sched_thread(f, 2, &raw const el0_done_at_once, AFTER, FIFO)?;
    let p = f.processes[0].expect("the test's process");
    let requests = own_channel(p, Rights::SEND | Rights::RECEIVE)?;
    let h = last_object(f, p)?;
    set_args(server, &[requests, h]);
    set_args(client, &[requests, REQUEST_LEN, REQUEST_WORD]);
    Ok(())
}

fn done_budgeted_server(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(t.regs.x[0] == 0 && t.regs.x[19] == 0, "the server failed"),
        1 => {
            check(t.regs.x[0] == 0, "send failed")?;
            cleanup_waits()
        }
        _ => object_gone(f),
    }
}

/// A thread at CLOSER with a budget of 1 ms spins for 50 ms, falls to 1 and
/// closes the only handle to an object; the alarm wakes a thread at 2 while
/// portions are left.
fn start_demoted_close(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    let alarm = alarm(f, p, None)?;
    let waiter = sched_thread(f, 0, &raw const el0_receive, 2, FIFO)?;
    set_args(waiter, &[alarm, 0]);
    let closer = sched_thread(f, 1, &raw const el0_spin_then_close, CLOSER, FIFO)?;
    let ms = timer::frequency() / 1000;
    let b = crate::budget::create(p, here(), ms, 1000 * ms, 1, 1, None).map_err(|_| "no budget")?;
    let bound = crate::budget::bind(closer, b);
    // SAFETY: the reference `create` handed out goes; the binding, if it
    // went through, holds the budget.
    unsafe { crate::budget::release(b, CAUSE) };
    bound.map_err(|_| "a budget did not bind")?;
    let h = last_object(f, p)?;
    // Fifty times the budget: a host that holds the timer's interrupt back for some
    // milliseconds still delivers it within the spin.
    set_args(closer, &[h, 50 * ms]);
    f.interrupt_after = Some(INTERRUPT_AFTER);
    Ok(())
}

fn done_demoted_close(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => object_gone(f),
        _ => {
            check(t.regs.x[0] == 0, "handle_close failed")?;
            check(t.sched.priority() == 1, "the closer kept its budget")
        }
    }
}

/// A client at 50 waits in send with a handle to an object in a channel
/// whose last RECEIVE right a thread with a budget closes.
fn start_budgeted_close_channel(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let closer = budgeted(f, 0, &raw const el0_close)?;
    let client = sched_thread(f, 1, &raw const el0_send, 50, FIFO)?;
    witness_and_after(f, 2, 3)?;
    let p = f.processes[0].expect("the test's process");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let receive = give(p, Object::Channel(c), Rights::RECEIVE);
    let send = give(p, Object::Channel(c), Rights::SEND);
    // SAFETY: the reference `create` handed out goes; the handles that went
    // in hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let h = last_object(f, p)?;
    buffer_with(client, p, &[h])?;
    f.memory = phys::free_frames() + pages::taken() as u64 + OBJECT_PAGES as u64;
    f.objects = memory::in_use() - 1;
    set_args(closer, &[receive?]);
    set_args(
        client,
        &[send?, REQUEST_LEN | 1 << HANDLES_SHIFT, REQUEST_WORD],
    );
    Ok(())
}

fn done_budgeted_close_channel(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(t.regs.x[0] == 0, "handle_close failed"),
        1 => check(
            t.regs.x[0] == Error::PeerClosed.code(),
            "the close did not end the send",
        ),
        2 => {
            check(
                f.passed[1],
                "the waiter at 50 did not wake before the thread at 40",
            )?;
            cleanup_waits()
        }
        _ => check(
            cleanup::len() == 0 && memory::in_use() == f.objects,
            "the object of the request did not go",
        ),
    }
}

/// A child with no thread, with a child of its own and a memory object, whose
/// only handle a thread with a budget closes.
fn start_budgeted_close_process(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let closer = budgeted(f, 0, &raw const el0_close)?;
    witness_and_after(f, 1, 2)?;
    let p = f.processes[0].expect("the test's process");
    let quota = QUOTA + (OBJECT_PAGES * PAGE) as u64;
    let child = process::create_root(quota, HANDLE_LIMIT, AFTER).map_err(|_| "no child")?;
    let made = process::create_child(child, CHILD_QUOTA, HANDLE_LIMIT, AFTER)
        .map_err(|_| "no child of the child")
        .and_then(|inner| {
            let h = give(child, Object::Process(inner), Rights::NONE);
            // SAFETY: the reference `create_child` handed out goes; the
            // handle, if it went in, holds the process.
            unsafe { process::release(inner, CAUSE) };
            h
        })
        .and_then(|_| last_object(f, child))
        .and_then(|_| give(p, Object::Process(child), Rights::MANAGE));
    // SAFETY: the reference `create_root` handed out goes; the handle, if it
    // went in, holds the child.
    unsafe { process::release(child, CAUSE) };
    set_args(closer, &[made?]);
    Ok(())
}

fn done_budgeted_close_process(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(t.regs.x[0] == 0, "handle_close failed"),
        1 => {
            cleanup_waits()?;
            check(
                memory::in_use() > f.objects,
                "the child's memory went before the thread at 40",
            )
        }
        _ => check(cleanup::len() == 0, "the child did not go"),
    }
}

fn start_budgeted_close_exit(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let closer = budgeted(f, 0, &raw const el0_close_then_exit)?;
    witness_and_after(f, 1, 2)?;
    let p = f.processes[0].expect("the test's process");
    let h = last_object(f, p)?;
    set_args(closer, &[h]);
    f.ends[0] = true;
    Ok(())
}

fn done_budgeted_close_exit(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => Err("the closer did not end"),
        1 => {
            check(
                f.threads[0].is_some() && slot_thread(f, 0).sched.state() == State::Dead,
                "the closer did not end before the thread at 40",
            )?;
            cleanup_waits()
        }
        _ => object_gone(f),
    }
}

/// The child of `child_ends_itself` with its last started thread at CLOSER
/// with a budget, and the witness.
fn budgeted_child_ends(f: &mut Fixture, entry: usize) -> Result<(), &'static str> {
    sched_process(f)?;
    sched_thread(f, 2, &raw const el0_done_at_once, WITNESS, FIFO)?;
    let child = new_process(f, 1)?;
    give_threads(child)?;
    let t = thread::create(child, entry, DATA_VA + PAGE, 0, CLOSER, FIFO)
        .map_err(|_| "no thread in the child")?;
    f.threads[1] = Some(t);
    f.ends[1] = true;
    give_budget(f, t)
}

fn start_budgeted_exit(f: &mut Fixture) -> Result<(), &'static str> {
    budgeted_child_ends(f, user_address(&raw const el0_info_then_exit))
}

fn start_budgeted_fault(f: &mut Fixture) -> Result<(), &'static str> {
    FIXTURE_FAULTS.store(true, Relaxed);
    budgeted_child_ends(f, CHILD_ENTRY as usize)
}

fn done_budgeted_exit(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        1 => Err("the child's thread did not end the child"),
        _ => {
            check(
                matches!(
                    state(f, 1),
                    ProcessState::Fault { .. } | ProcessState::Exited { code: 0 }
                ),
                "the child did not end through its own thread",
            )?;
            cleanup_waits()
        }
    }
}

/// process_kill takes a level up to the caller's effective priority from a
/// thread with a budget, above the level of its cleanup.
fn start_budgeted_kill(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let killer = budgeted(f, 0, &raw const el0_kill_twice)?;
    let child = child_with_threads()?;
    let h = give_kept(f, Object::Process(child));
    // SAFETY: the test's reference goes; the handle, if it went in, holds
    // the child.
    unsafe { process::release(child, CAUSE) };
    set_args(killer, &[h?, u64::from(CLOSER) + 1, u64::from(WITNESS)]);
    Ok(())
}

fn done_budgeted_kill(_: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(
        t.regs.x[19] == Error::AccessDenied.code(),
        "a level above the caller's priority was taken",
    )?;
    check(
        t.regs.x[0] == 0,
        "a level under the caller's priority was refused",
    )
}

/// The cleanup runs at the killer's level: the thread above it runs while
/// work is left, the killer's call returns only after the work of its own
/// level, and the judge below comes last.
fn done_cleanup_level(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(
            cleanup::len() > 0,
            "the thread above the cause waited for the cleanup",
        ),
        1 => check(
            t.regs.x[0] == 0 && cleanup::len() == 0,
            "process_kill returned before the cleanup at its caller's level",
        ),
        _ => cleanup_done(),
    }
}

// The child ends itself, through a thread of its own in slot 1 at the
// killer's level: by a fault, or by thread_exit as its last started
// thread. The teardown runs at that thread's priority, as the kill's runs
// at the killer's (spec 7.7).

/// The fault: the child's thread starts where nothing is mapped.
fn start_fault_cleanup(f: &mut Fixture) -> Result<(), &'static str> {
    FIXTURE_FAULTS.store(true, Relaxed);
    child_ends_itself(f, CHILD_ENTRY as usize)
}

/// The exit: the child's thread makes a call that fails and exits.
fn start_exit_cleanup(f: &mut Fixture) -> Result<(), &'static str> {
    child_ends_itself(f, user_address(&raw const el0_info_then_exit))
}

#[cfg(feature = "icount")]
fn start_exit_after_close(f: &mut Fixture) -> Result<(), &'static str> {
    child_ends_itself(f, user_address(&raw const el0_close_then_exit))?;
    let p = f.processes[1].expect("the child");
    let t = f.threads[1].expect("the child's last thread");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let h = process::insert_handle(p, Object::Channel(c), Rights::NONE)
        .map_err(|_| "no channel handle")?;
    // SAFETY: the handle retains the channel; the creator's reference goes.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    set_args(t, &[h.0]);
    syscall::clear_call_maximum(Call::ThreadExit.number());
    Ok(())
}

#[cfg(feature = "icount")]
fn done_exit_after_close(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    done_own_cleanup(f, t)?;
    if f.slot(t) == 2 {
        let ticks = syscall::call_maxima()[Call::ThreadExit.number() as usize];
        kprintln!("thread exit after close ticks: {ticks}");
        check(
            ticks > 0,
            "the thread exit after channel close was not timed",
        )?;
    }
    Ok(())
}

/// The last thread of a process, made with an exit channel of another
/// process where a thread waits in receive, ends its process through
/// thread_exit (spec 6.5): the end of the process replaces the end of the
/// thread, nothing is posted, and the receiver waits on. The judge below
/// finds the process exited with code 0.
fn start_last_exit(f: &mut Fixture) -> Result<(), &'static str> {
    let receiver = spawn(f, 0, &raw const el0_receive, 0)?;
    sched::set_priority(receiver, PRIORITY + 2, FIFO, false).map_err(|_| "no receiver")?;
    let p = f.processes[0].expect("the receiver's process");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let h = give(p, Object::Channel(c), Rights::RECEIVE);
    let exit = Some((c, EXIT_LABEL, PRIORITY + 1));
    let ender = new_process(f, 1).and_then(|q| {
        let entry = user_address(&raw const el0_thread_exit);
        thread::create_with_exit(q, entry, DATA_VA + PAGE, 0, PRIORITY, FIFO, exit)
            .map_err(|_| "no thread with an exit channel")
    });
    // SAFETY: the reference `create` handed out goes; the handle and the
    // thread's source, if they were made, hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    set_args(receiver, &[h?, 0]);
    f.threads[1] = Some(ender?);
    f.ends[0] = true;
    f.ends[1] = true;
    judge(f, 2)
}

fn done_last_exit(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => Err("the end of a process's last thread was heard"),
        1 => Err("thread_exit returned"),
        _ => check(
            state(f, 1) == ProcessState::Exited { code: 0 }
                && slot_thread(f, 0).sched.state() == State::Waiting,
            "the last thread did not end its process, or the receiver did not wait on",
        ),
    }
}

/// A thread made with an exit channel ends through thread_exit while
/// another thread of its process waits in receive on that channel (spec
/// 6.5): the end wakes the receiver at the notification's priority with
/// source Exit, the handle's label and bit 0, once the thread left the
/// scheduler; its process lives on. The judge prints the cost of that
/// thread_exit under -icount, `thread exit notice ticks: N`.
#[cfg(feature = "icount")]
fn start_exit_notice(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let receiver = sched_thread(f, 0, &raw const el0_receive, PRIORITY + 2, FIFO)?;
    let p = f.processes[0].expect("the test's process");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let h = give(p, Object::Channel(c), Rights::RECEIVE);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    set_args(receiver, &[h?, 0]);
    let entry = user_address(&raw const el0_thread_exit);
    let exit = Some((c, EXIT_LABEL, PRIORITY + 1));
    let t = thread::create_with_exit(p, entry, DATA_VA + PAGE, 0, PRIORITY, FIFO, exit)
        .map_err(|_| "no thread with an exit channel")?;
    f.threads[1] = Some(t);
    f.ends[1] = true;
    judge(f, 2)?;
    syscall::clear_call_maximum(Call::ThreadExit.number());
    Ok(())
}

#[cfg(feature = "icount")]
fn done_exit_notice(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let ended = Notification {
        source: Source::Exit,
        label: EXIT_LABEL,
        bits: 1,
        count: 1,
        level: PRIORITY + 1,
    };
    match f.slot(t) {
        0 => check(
            t.regs.x[0] == 0
                && t.regs.x[1..12] == ended.to_words()
                && t.sched.priority() == PRIORITY + 2
                && slot_thread(f, 1).sched.state() == State::Dead,
            "the receiver did not take the end of the thread after it ended",
        ),
        1 => Err("thread_exit returned"),
        _ => {
            let ticks = syscall::call_maxima()[Call::ThreadExit.number() as usize];
            kprintln!("thread exit notice ticks: {ticks}");
            check(
                ticks > 0 && state(f, 0) == ProcessState::Alive,
                "the thread exit with a notice was not timed, or it ended its process",
            )
        }
    }
}

/// The thread that waits for the alarm in slot 0 and the judge in slot 2,
/// as for the kill; in slot 1 the child with the programs and
/// CHILD_THREADS stopped threads, and its thread that starts at `entry`
/// and ends it.
fn child_ends_itself(f: &mut Fixture, entry: usize) -> Result<(), &'static str> {
    sched_process(f)?;
    waiting_for_the_alarm(f)?;
    sched_thread(f, 2, &raw const el0_done_at_once, JUDGE, FIFO)?;
    let child = new_process(f, 1)?;
    give_threads(child)?;
    let t = thread::create(child, entry, DATA_VA + PAGE, 0, PRIORITY, FIFO)
        .map_err(|_| "no thread in the child")?;
    f.threads[1] = Some(t);
    f.ends[1] = true;
    f.interrupt_after = Some(INTERRUPT_AFTER);
    cleanup::take_late();
    Ok(())
}

/// The thread above the child's thread runs while work is left, and the
/// judge below comes last, once the child's thread ended the child.
fn done_own_cleanup(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(
            cleanup::len() > 0,
            "the thread above the cause waited for the cleanup",
        ),
        1 => Err("the child's thread did not end the child"),
        _ => {
            check(
                matches!(
                    state(f, 1),
                    ProcessState::Fault { .. } | ProcessState::Exited { code: 0 }
                ),
                "the child did not end through its own thread",
            )?;
            cleanup_done()
        }
    }
}

/// The child's threads went back to their pool; the child stays as a
/// shell that the test's handle holds.
fn cleanup_done() -> Result<(), &'static str> {
    check(
        cleanup::len() == 0 && cleanup::longest() > 0,
        "the cleanup queue is not empty, or no portion was measured",
    )?;
    check(
        thread::in_use() == 3 && process::in_use() == 2,
        "the killed child's threads stayed in their pool",
    )
}

/// The teardown of a child with a full table of MAX_HANDLES handles and
/// BIG_PAGES pages spread over a gigabyte (spec 7.7): it goes in portions,
/// a chunk of the table or a table of the space each, and an interrupt
/// comes every INTERRUPT_EVERY portions. None of them waits for the next
/// portion: every portion begins with no interrupt pending, and the thread
/// the first one wakes runs while work is left. Afterwards the child's
/// memory is back.
fn start_big_teardown(f: &mut Fixture) -> Result<(), &'static str> {
    killer_and_child(f, big_child)?;
    f.interrupt_after = Some(INTERRUPT_EVERY);
    f.interrupt_every = Some(INTERRUPT_EVERY);
    Ok(())
}

/// A memory object of BIG_OBJECT pages, 64 MiB, that only the table of a
/// killed child holds goes with the child's teardown in portions of at
/// most RELEASE_STEP frames (spec 7.7): at least BIG_OBJECT / RELEASE_STEP
/// portions, with an interrupt every INTERRUPT_EVERY of them. None of them
/// waits for the next portion: every portion begins with no interrupt
/// pending, and the thread the first one wakes runs while work is left.
/// Afterwards the object's frames, its place and the child are back.
fn start_memory_portions(f: &mut Fixture) -> Result<(), &'static str> {
    killer_and_child(f, memory_child)?;
    f.interrupt_after = Some(INTERRUPT_EVERY);
    f.interrupt_every = Some(INTERRUPT_EVERY);
    Ok(())
}

/// A child with a handle to a whole memory object of BIG_OBJECT pages,
/// which the child pays for, in its own table.
fn memory_child() -> Result<NonNull<Process>, &'static str> {
    let quota = QUOTA + (BIG_OBJECT * PAGE) as u64;
    let child = process::create_root(quota, HANDLE_LIMIT, CEILING).map_err(|_| "no child")?;
    let made = memory::create(child, BIG_OBJECT).and_then(|m| {
        while !memory::fill(m) {}
        let h = process::insert_handle(child, Object::Memory(m), MEMORY_RIGHTS);
        // SAFETY: the reference `create` handed out goes; the handle, if it
        // went in, holds the object.
        unsafe { memory::release(m, CAUSE) };
        h
    });
    if made.is_err() {
        // SAFETY: the test's reference goes, and nothing uses it afterwards.
        unsafe { process::release(child, CAUSE) };
        return Err("no memory object in the child");
    }
    Ok(child)
}

fn done_memory_portions(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(
            cleanup::len() > 0,
            "the interrupt waited for the object to go",
        ),
        1 => check(t.regs.x[0] == 0, "process_kill failed"),
        _ => {
            check(
                f.portions as usize >= BIG_OBJECT / RELEASE_STEP,
                "the object did not go RELEASE_STEP frames a portion",
            )?;
            check(
                !cleanup::take_late() && f.interrupts >= f.portions / INTERRUPT_EVERY,
                "a portion began while an interrupt was pending",
            )?;
            check(
                memory::in_use() == f.objects
                    && phys::free_frames() + pages::taken() as u64 == f.memory,
                "the object's frames or its place did not come back",
            )?;
            cleanup_done()
        }
    }
}

/// The big teardown's child: a page of a memory object mapped at BIG_BASE,
/// its frame mapped at every other 2 MiB of the gigabyte from there with
/// no mapping of its own (process::map_page, which only tests do), and a
/// full table. The frame stays until the stage Mappings, which comes after
/// the stage Space took the ASID and every table.
fn big_child() -> Result<NonNull<Process>, &'static str> {
    let child = process::create_root(QUOTA, MAX_HANDLES, CEILING).map_err(|_| "no child")?;
    let filled = fill_big_child(child);
    if filled.is_err() {
        // SAFETY: the test's reference goes, and nothing uses it afterwards.
        unsafe { process::release(child, CAUSE) };
    }
    filled.map(|()| child)
}

fn fill_big_child(child: NonNull<Process>) -> Result<(), &'static str> {
    let pa = page_of(child, BIG_BASE, Access::ReadWrite, |_| {})?;
    for i in 1..BIG_PAGES {
        let va = BIG_BASE + i * BLOCK_2M as usize;
        process::map_page(child, va, pa, Attrs::USER_DATA)
            .map_err(|_| "a page of the child did not map")?;
    }
    for _ in 0..MAX_HANDLES {
        process::insert_handle(child, Object::Resource, Rights::NONE)
            .map_err(|_| "a handle did not go into the child")?;
    }
    Ok(())
}

fn done_big_teardown(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => check(
            cleanup::len() > 0,
            "the interrupt waited for the teardown to end",
        ),
        1 => check(t.regs.x[0] == 0, "process_kill failed"),
        _ => {
            check(
                f.portions as usize >= MAX_CHUNKS + BIG_PAGES,
                "the teardown did not go a chunk or a table a portion",
            )?;
            check(
                !cleanup::take_late() && f.interrupts >= f.portions / INTERRUPT_EVERY,
                "a portion began while an interrupt was pending",
            )?;
            check(
                cleanup::len() == 0 && phys::free_frames() + pages::taken() as u64 == f.memory,
                "the child's frames did not come back",
            )
        }
    }
}

/// The child C of the judge's process, with ceiling CEILING, ends itself
/// from its thread in slot 2, below the grandchild's thread in slot 1,
/// which counts in x2, round robin at PRIORITY + 2 (spec 4, 7.7). The
/// thread of C never gets the processor while the grandchild's counts, so
/// at the first timer interrupt, the end of the counter's quantum, the
/// kernel ends C as process_exit from that thread would, with its
/// priority as the cause. The stage Stop runs at C's ceiling and stops the
/// grandchild's thread before it runs again: its count stays until the
/// judge in slot 0 wakes above it three quanta after the start, at its
/// alarm, and by then the teardown of both went to its end at the level of
/// the cause, and the exit notification of C, which its parent's channel
/// hears of at that level (spec 7.9), waits for the judge's receive.
fn start_descendants(f: &mut Fixture) -> Result<(), &'static str> {
    let counter = (
        &raw const el0_count_until,
        [COUNT_WORD as u64, STOP_WORD as u64],
    );
    descendants(f, CEILING, 0, counter)
}

/// What the counter of `dying_threads_stay_off_between_portions` counts to
/// before it ends: far more than a quantum's worth, so that it ends only
/// when it runs on after its process ended, and its end fails the test.
const COUNT_TO: u64 = 1 << 26;

/// Stopped threads of the grandchild of `dying_threads_stay_off_between_portions`
/// ahead of its counter in its list: the stage Threads takes them in more
/// than one portion, the counter in the last.
const DYING_CROWD: usize = 100;

/// `descendants_stop_above_the_cause` with a grandchild whose ceiling is
/// its counter's level, PRIORITY + 2, and DYING_CROWD stopped threads
/// ahead of the counter in its list (spec 7.7): the stage Threads of the
/// grandchild runs at S, that ceiling, which the counter shares, in more
/// than one portion, and the counter is in the last. The cleanup queue
/// wins over the counter at their level, so the count stays from the end
/// of the child on, between the portions too; and an interrupt comes after
/// every portion, which none waits for. The counter counts to COUNT_TO and
/// ends, which only a counter that runs on after the end reaches.
fn start_dying_threads(f: &mut Fixture) -> Result<(), &'static str> {
    let counter = (&raw const el0_count_to, [COUNT_WORD as u64, COUNT_TO]);
    descendants(f, PRIORITY + 2, DYING_CROWD, counter)?;
    f.interrupt_every = Some(1);
    cleanup::take_late();
    Ok(())
}

/// The tree of `descendants_stop_above_the_cause`, the grandchild with
/// `ceiling` and `crowd` stopped threads made after its counter, which the
/// fixture holds; the counter starts at the program of `counter` with its
/// x0 and x1 and counts in x2.
fn descendants(
    f: &mut Fixture,
    ceiling: u8,
    crowd: usize,
    (entry, args): (*const u8, [u64; 2]),
) -> Result<(), &'static str> {
    // Each thread of the crowd takes a third of a page of the grandchild's
    // pool.
    let crowd_quota = (crowd as u64).div_ceil(3) * PAGE_SIZE;
    let judge = spawn(f, 0, &raw const el0_receive, 0)?;
    sched::set_priority(judge, PRIORITY + 10, FIFO, false).map_err(|_| "no judge")?;
    let parent = f.processes[0].expect("the judge's process");
    let c = channel::create(parent, PRIORITY).map_err(|_| "no channel")?;
    let h = give(parent, Object::Channel(c), Rights::RECEIVE);
    // The judge waits in receive for the child's exit notification. A
    // timer on the same channel ends the wait after the time a host gives
    // up at, with a notification of its own and a failure that says so.
    let watchdog = timers::create(parent, c, 0, PRIORITY).and_then(|t| {
        f.alarm = Some(t);
        timers::set(
            t,
            timer::clock().deadline_after(timer::now(), JUDGE_WAIT_NS),
            CAUSE,
        )
    });
    let child = process::create_child(parent, 2 * CHILD_QUOTA + crowd_quota, HANDLE_LIMIT, CEILING);
    let heard = child.and_then(|child| {
        channel::reserve_source(c)?;
        process::set_exit(child, c, EXIT_LABEL, PRIORITY - 5);
        Ok(child)
    });
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel, and so does the child's exit.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    set_args(judge, &[h?, 0]);
    watchdog.map_err(|_| "no timer on the exit channel")?;
    let child = heard.map_err(|_| "no child")?;
    f.processes[2] = Some(child);
    let low = PRIORITY - 5;
    let t = thread::create(child, TEXT_VA, DATA_VA + PAGE, 0, low, FIFO)
        .map_err(|_| "no thread in the child")?;
    f.threads[2] = Some(t);
    f.ends[2] = true;
    let counter = process::create_child(child, CHILD_QUOTA + crowd_quota, HANDLE_LIMIT, ceiling)
        .map_err(|_| "no grandchild")
        .and_then(|grandchild| {
            let p = with_programs(f, 1, grandchild)?;
            new_thread(f, 1, p, DATA_VA, entry, 0)
        })?;
    set_args(counter, &args);
    sched::set_priority(counter, PRIORITY + 2, RR, false).map_err(|_| "no counter")?;
    let grandchild = f.processes[1].expect("the grandchild");
    for slot in &mut f.crowd[..crowd] {
        let t = thread::create(grandchild, TEXT_VA, DATA_VA + PAGE, 0, PRIORITY, FIFO)
            .map_err(|_| "no stopped thread in the grandchild")?;
        *slot = Some(t);
    }
    f.ends[1] = true;
    f.exit_at_interrupt = Some((child, low));
    Ok(())
}

/// What the thread in slot 1 counted, in x2 (el0_count_until).
fn counted(f: &Fixture) -> u64 {
    slot_thread(f, 1).regs.x[2]
}

fn done_dying_threads(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    done_descendants(f, t)?;
    check(
        !cleanup::take_late() && f.portions >= 3,
        "a portion began while an interrupt was pending, or the stage Threads took one portion",
    )
}

fn done_descendants(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(
        f.slot(t) == 0,
        "the grandchild's thread ran to its end after its parent ended",
    )?;
    check(
        t.regs.x[0] == 0 && t.regs.x[1..12] != timer_notice(PRIORITY),
        "no exit notification in 2 s",
    )?;
    check(
        t.regs.x[1..12] == exit_notice(PRIORITY - 5, EXIT_LABEL),
        "the child's exit notification did not come to its parent's channel",
    )?;
    check(
        f.count_at_exit.is_some_and(|n| n > 0),
        "the grandchild's thread did not count before its parent ended",
    )?;
    check(
        Some(counted(f)) == f.count_at_exit,
        "the grandchild's thread ran after its parent ended",
    )?;
    check(
        slot_thread(f, 1).sched.state() == State::Dead
            && state(f, 2) == ProcessState::Exited { code: EXIT_CODE },
        "the child did not end with its thread's exit, or the grandchild's thread did not stop",
    )?;
    // The notification comes at the stage Notify of the child, after the
    // grandchild gave back what it could; the rest of the teardown follows
    // the judge, and `el0_tests_return_their_objects` sees that it ended.
    let past_quota = |slot: usize| {
        matches!(
            process::progress(f.processes[slot].expect("a process")).0,
            Stage::Notify | Stage::Shell
        )
    };
    check(
        past_quota(1) && past_quota(2),
        "the child or the grandchild had not come to the end of its quota when the child's end was heard",
    )
}

// Channels (spec 6.1, 6.8, 7.7): threads that wait in receive.

/// The label of the exit channel and of the start channel of the tests'
/// children.
const EXIT_LABEL: u64 = 0xE417;

/// x1-x11 of a receive that took the exit notification of a child whose
/// exit channel carried `label` (spec 7.9), from a slot that lends `level`.
fn exit_notice(level: u8, label: u64) -> [u64; 11] {
    Notification {
        source: Source::Exit,
        label,
        bits: 1,
        count: 1,
        level,
    }
    .to_words()
}

/// x1-x11 of a receive that took one post of `bits` from the slot of label
/// 0, which lends `level`.
fn notice(level: u8, bits: u64) -> [u64; 11] {
    Notification {
        source: Source::Unlabeled,
        label: 0,
        bits,
        count: 1,
        level,
    }
    .to_words()
}

/// A thread waits in receive, in a process of its own. Below it, a thread
/// of another process, which holds the channel with RECEIVE too, kills
/// that process, notifies the channel and takes the notification back at
/// once: the kill took the waiting thread off the channel (spec 7.7), the
/// slot went to no thread that ended, and the thread that waited kept its
/// arguments in its registers.
fn start_kill_waiting(f: &mut Fixture) -> Result<(), &'static str> {
    let waiter = spawn(f, 0, &raw const el0_receive, 0)?;
    let killer = spawn(f, 1, &raw const el0_kill_notify_receive, 0)?;
    sched::set_priority(killer, JUDGE, FIFO, false).map_err(|_| "no killer")?;
    let p = f.processes[0].expect("the waiter's process");
    let q = f.processes[1].expect("the killer's process");
    let c = channel::create(q, PRIORITY).map_err(|_| "no channel")?;
    let handles = [
        give(p, Object::Channel(c), Rights::RECEIVE),
        give(q, Object::Channel(c), Rights::NOTIFY | Rights::RECEIVE),
        give(q, Object::Process(p), Rights::MANAGE),
    ];
    // SAFETY: the reference `create` handed out goes; the handles that went
    // in hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let [waiting, own, target] = handles;
    let (waiting, own) = (waiting?, own?);
    set_args(waiter, &[waiting, 0]);
    set_args(killer, &[target?, own, BITS]);
    f.kept = [waiting, 0];
    f.ends[0] = true;
    Ok(())
}

fn done_kill_waiting(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(f.slot(t) == 1, "the killed thread came back from receive")?;
    let x = &t.regs.x;
    check(x[19] == 0 && x[20] == 0, "process_kill or notify failed")?;
    check(
        x[0] == 0 && x[1..12] == notice(PRIORITY, BITS),
        "the notification did not stay in the channel for the killer",
    )?;
    let waiter = slot_thread(f, 0);
    check(
        waiter.sched.state() == State::Dead && waiter.regs.x[..2] == f.kept,
        "the killed thread got a result of receive",
    )
}

/// A thread waits in receive, and nothing but the kernel refers to it: no
/// handle, and the test let its own reference go. The kernel's reference
/// keeps it while it waits (spec 8.1): a checker below it finds it in its
/// pool and waiting. The killer below the checker kills its process; the
/// thread leaves the channel and goes with the kernel's reference before
/// the kill returns.
fn start_kernel_reference(f: &mut Fixture) -> Result<(), &'static str> {
    let p = new_process(f, 0)?;
    let q = new_process(f, 1)?;
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let held = give(p, Object::Channel(c), Rights::RECEIVE);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let entry = user_address(&raw const el0_receive_then_exit);
    let waiter = thread::create(p, entry, 0, held?, PRIORITY, FIFO).map_err(|_| "no thread")?;
    let started = thread::start(waiter);
    // SAFETY: the reference `create` handed out goes; the kernel's keeps
    // the thread once it started.
    unsafe { thread::release(waiter, CAUSE) };
    started.map_err(|_| "the waiting thread did not start")?;
    f.unheld = Some(waiter);
    let target = give(q, Object::Process(p), Rights::MANAGE)?;
    let checker = user_address(&raw const el0_done_at_once);
    let killer = user_address(&raw const el0_kill);
    for (slot, entry, arg, priority) in [(1, checker, 0, JUDGE + 1), (2, killer, target, JUDGE)] {
        let t = thread::create(q, entry, 0, arg, priority, FIFO).map_err(|_| "no thread")?;
        f.threads[slot] = Some(t);
    }
    f.live_threads = thread::in_use();
    Ok(())
}

fn done_kernel_reference(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        check(
            thread::in_use() == f.live_threads,
            "a waiting thread that nothing but the kernel refers to went",
        )?;
        // SAFETY: the kernel's reference keeps the thread, as the count
        // shows.
        let waiter = unsafe { f.unheld.expect("the waiting thread").as_ref() };
        return check(
            waiter.sched.state() == State::Waiting,
            "the thread does not wait",
        );
    }
    check(t.regs.x[0] == 0, "process_kill failed")?;
    check(
        thread::in_use() == f.live_threads - 1 && cleanup::len() == 0,
        "the thread that waited did not go with the kernel's reference",
    )
}

/// Two threads wait in receive at one level, the first ahead of the
/// second. A thread below them raises the second above the first and
/// notifies the channel: the second moved in the queue of receivers (spec
/// 6.1) and takes the notification at once; the first waits on. The
/// channel's slot, at 40, is above the waiters' ceiling, and the raised
/// thread works at the ceiling (spec 6.6).
fn start_requeue(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process_under(f, CAPPED)?;
    let first = sched_thread(f, 0, &raw const el0_receive, PRIORITY, FIFO)?;
    let second = sched_thread(f, 1, &raw const el0_receive, PRIORITY, FIFO)?;
    let raiser = sched_thread(f, 2, &raw const el0_raise_then_notify, JUDGE, FIFO)?;
    let p = f.processes[0].expect("the test's process");
    // The channel's slot is above the waiters' ceiling: its payer's is 63.
    let q = new_process(f, 1)?;
    let c = channel::create(q, 40).map_err(|_| "no channel")?;
    let h = give(p, Object::Channel(c), Rights::NOTIFY | Rights::RECEIVE);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let h = h?;
    let raised = give_thread(f, second)?;
    set_args(first, &[h, 0]);
    set_args(second, &[h, 0]);
    let above = u64::from(PRIORITY + 2);
    set_args(raiser, &[raised, above, FIFO as u64, h, BITS]);
    f.ends[0] = true;
    Ok(())
}

fn done_requeue(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    match f.slot(t) {
        0 => Err("the thread that kept its level took the notification"),
        1 => check(
            x[0] == 0
                && x[1..12] == notice(CAPPED, BITS)
                && t.sched.base() == PRIORITY + 2
                && t.sched.priority() == CAPPED,
            "the raised thread did not take the notification at its new level",
        ),
        _ => {
            check(
                x[19] == 0 && x[0] == 0,
                "thread_set_priority or notify failed",
            )?;
            check(
                slot_thread(f, 0).sched.state() == State::Waiting,
                "the first thread does not wait on",
            )
        }
    }
}

/// Threads of two processes wait in receive on one channel, a process
/// full of them each, each process with a handle with RECEIVE. The closer
/// below them closes both handles, and the last one closes the channel
/// (spec 6.8): the stage Close wakes the waiters with PEER_CLOSED, 8 a
/// portion, in CROWD.div_ceil(8) portions at their level, above the closer's (spec
/// 7.7); an interrupt comes after every portion, and none begins while one
/// is pending. The judge below the closer finds every waiter ended with
/// PEER_CLOSED.
fn start_close_portions(f: &mut Fixture) -> Result<(), &'static str> {
    let n = MAX_THREADS as usize;
    close_crowd(f, [(PRIORITY, n), (PRIORITY, n)])
}

/// The closer in slot 0 and the judge in slot 1, below it, of a process of
/// their own, and a channel the crowd waits in: a process in slot 1 and
/// one in slot 2 with a handle with RECEIVE each, and threads of the level
/// and number `crowds` gives for each. An interrupt comes after every
/// portion.
fn close_crowd(f: &mut Fixture, crowds: [(u8, usize); 2]) -> Result<(), &'static str> {
    let own = new_process(f, 0)?;
    let entry = user_address(&raw const el0_done_at_once);
    for (slot, priority) in [(0, JUDGE), (1, JUDGE - 1)] {
        let t = thread::create(own, entry, 0, 0, priority, FIFO).map_err(|_| "no thread")?;
        f.threads[slot] = Some(t);
    }
    let c = channel::create(own, PRIORITY).map_err(|_| "no channel")?;
    let made = (1..=2).try_for_each(|slot| {
        let (priority, n) = crowds[slot - 1];
        crowd_of(f, slot, c, Rights::RECEIVE, priority, n)
    });
    // SAFETY: the reference `create` handed out goes; the handles that went
    // in hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    made?;
    cleanup::take_late();
    f.interrupt_every = Some(1);
    Ok(())
}

/// A process in slot `slot` with a handle with `rights` to `c`, which the
/// test keeps, and `n` threads of it at `priority`, started, in the crowd
/// after those there: with RECEIVE they wait in receive on the channel,
/// with SEND they send a request of REQUEST_LEN bytes through it; they
/// exit once the call comes back.
fn crowd_of(
    f: &mut Fixture,
    slot: usize,
    c: NonNull<Channel>,
    rights: Rights,
    priority: u8,
    n: usize,
) -> Result<(), &'static str> {
    let p = new_process(f, slot)?;
    let h = process::insert_handle(p, Object::Channel(c), rights)
        .map_err(|_| "a handle did not go in")?;
    f.handles[slot - 1] = Some((p, h));
    let (entry, args) = if rights.contains(Rights::RECEIVE) {
        (&raw const el0_receive_then_exit, [h.0, 0, 0])
    } else {
        (
            &raw const el0_send_then_exit,
            [h.0, REQUEST_LEN, REQUEST_WORD],
        )
    };
    let first = f.crowd.iter().position(Option::is_none).unwrap_or(CROWD);
    for i in first..first + n {
        let t = thread::create(p, user_address(entry), 0, 0, priority, FIFO)
            .map_err(|_| "no thread")?;
        set_args(t, &args);
        f.crowd[i] = Some(t);
        thread::start(t).map_err(|_| "a thread did not start")?;
    }
    Ok(())
}

fn done_close_portions(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    closed_crowd(f, t, (CROWD.div_ceil(8) as u32, 8, 1 << PRIORITY))
}

/// The closer in slot 0 closes the crowd's handles, the last ones with
/// RECEIVE; the judge in slot 1 finds every thread of the crowd ended with
/// PEER_CLOSED, `taken` as the portions of the stage Close, and an
/// interrupt after each of them.
fn closed_crowd(f: &Fixture, t: &Thread, taken: (u32, usize, u64)) -> Result<(), &'static str> {
    closed_crowd_at(f, t, JUDGE, taken)
}

/// `closed_crowd` with the handles closed as a thread at `cause` would.
fn closed_crowd_at(
    f: &Fixture,
    t: &Thread,
    cause: u8,
    taken: (u32, usize, u64),
) -> Result<(), &'static str> {
    // SAFETY: the test holds a reference to each thread of the crowd.
    let crowd = || f.crowd.iter().flatten().map(|w| unsafe { w.as_ref() });
    if f.slot(t) == 0 {
        let waiting = crowd().all(|w| w.sched.state() == State::Waiting);
        for &(p, h) in f.handles.iter().flatten() {
            process::close_handle(p, h, cause).map_err(|_| "a handle did not close")?;
        }
        return check(waiting, "a thread of the crowd did not wait");
    }
    check(
        crowd().all(|w| w.sched.state() == State::Dead && w.regs.x[0] == Error::PeerClosed.code()),
        "a thread that waited did not end with PEER_CLOSED",
    )?;
    check(
        f.taken == taken,
        "the stage Close did not take the heads of one level a portion at the level expected",
    )?;
    check(
        !cleanup::take_late() && f.interrupts >= taken.0,
        "a portion began while an interrupt was pending",
    )
}

// Timers of programs (spec 10): the kernel's timer serves the nearer of
// the end of a quantum and the earliest timer of a program, and its
// interrupt fires the timers that expired.

/// A round-robin thread alone at its level spins until its quantum ends, for
/// 100 quanta of its own time at most, while a timer of a program is armed a
/// minute away: the kernel's timer serves the end of the quantum, the nearer
/// deadline (spec 8), and holds the end of the next one afterwards; the far
/// timer stays armed. The FIFO thread below never runs meanwhile.
fn start_far_timer(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let spin = sched_thread(f, 0, &raw const el0_spin_for_interrupts, PRIORITY, RR)?;
    let low = sched_thread(f, 1, &raw const el0_mark, PRIORITY - 5, FIFO)?;
    set_args(spin, &spin_args(word(0), 1, 100 * quantum()));
    set_args(low, &[word(0)]);
    let p = f.processes[0].expect("the test's process");
    f.counter = timer::clock().deadline_after(timer::now(), 60_000_000_000);
    alarm(f, p, Some(f.counter))?;
    Ok(())
}

fn done_far_timer(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 0 {
        return Ok(());
    }
    check(
        f.interrupts >= 1,
        "no quantum ended while a far timer was armed",
    )?;
    let s = sched::view();
    check(
        s.armed.is_some() && s.armed == s.slice_end,
        "the timer does not hold the end of the quantum while a far timer is armed",
    )?;
    check(
        t.regs.x[3] == 0,
        "the end of a quantum let a lower thread run",
    )?;
    check(
        f.alarm.and_then(timers::deadline) == Some(f.counter),
        "the far timer did not stay armed",
    )
}

/// A thread waits in receive for the test's alarm, 1 ms from the start,
/// while a round-robin thread below it spins at EL0 until an interrupt comes:
/// the kernel's timer serves the alarm, nearer than the end of the
/// spinner's quantum (spec 8), and its interrupt comes while a program
/// runs. The thread it wakes runs before the spinner ends, and the time
/// from the alarm's deadline to it counts, from nothing at the start, as
/// the latency of an interrupt outside idle (spec 16).
fn start_timer_latency(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let spin = sched_thread(f, 1, &raw const el0_spin_for_interrupts, PRIORITY, RR)?;
    let clock = timer::clock();
    set_args(spin, &spin_args(word(0), 1, 100 * quantum()));
    let p = f.processes[0].expect("the test's process");
    let at = clock.deadline_after(timer::now(), 1_000_000);
    let h = alarm(f, p, Some(at))?;
    let waiter = sched_thread(f, 0, &raw const el0_receive, PRIORITY + 10, FIFO)?;
    set_args(waiter, &[h, 0]);
    sched::reset_latencies();
    Ok(())
}

fn done_timer_latency(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 0 {
        return Ok(());
    }
    check(
        t.regs.x[0] == 0 && t.regs.x[1..12] == timer_notice(PRIORITY),
        "the thread did not wake with the alarm's notification",
    )?;
    check(!f.passed[1], "the alarm waited for the round-robin spinner")?;
    check(
        sched::stats().irq_latency > 0,
        "the latency from a timer of a program to the thread it woke was not counted",
    )
}

/// BATCHED timers of programs of level PRIORITY on one channel, which two
/// processes pay for, all for one deadline FIRING_DEADLINE_NS from the
/// start, while a FIFO thread in slot 0 spins at EL0 for FIRING_SPIN_NS at
/// that level. The one
/// interrupt takes no timer off: it queues the firing of the level, which
/// comes before the spinner of its level and takes FIRE_PORTION timers a
/// portion, with no other interrupt, and none pending
/// when a portion begins (spec 7.7, 10). The judge in slot 1 finds every
/// timer's slot queued in the channel, the one interrupt and the expected
/// portion count, and the portions measured for KSTATS.
fn start_firing(f: &mut Fixture) -> Result<(), &'static str> {
    let own = new_process(f, 0)?;
    let spin = new_thread(
        f,
        0,
        own,
        DATA_VA,
        &raw const el0_spin_for_interrupts,
        DATA_VA as u64,
    )?;
    let limit = timer::clock().ns_to_ticks(FIRING_SPIN_NS);
    set_args(spin, &spin_args(DATA_VA as u64, 2, limit));
    judge(f, 1)?;
    let payers = [own, f.processes[1].expect("the judge's process")];
    let c = channel::create(own, PRIORITY).map_err(|_| "no channel")?;
    let h = give(own, Object::Channel(c), Rights::RECEIVE);
    let mut margin = FIRING_DEADLINE_NS;
    let mut made = Ok(());
    for attempt in 0..FIRING_TRIES {
        made = (0..BATCHED).try_for_each(|i| {
            f.timers[i] = Some(timers::create(payers[i % 2], c, 0, PRIORITY)?);
            Ok(())
        });
        // The deadline comes once every timer is made, so that it is still
        // ahead when the last one is armed.
        let at = timer::clock().deadline_after(timer::now(), margin);
        made = made.and_then(|()| {
            f.timers
                .iter()
                .flatten()
                .try_for_each(|&t| timers::set(t, at, CAUSE))
        });
        f.kept[0] = at;
        // The property is one interrupt for the deadline, and its premise
        // that every timer was armed ahead of it. A host that held QEMU
        // back meanwhile broke the premise of the test: the timers
        // go, and the test arms them again with twice the margin.
        if made.is_err() || timer::now() < at {
            break;
        }
        if attempt + 1 < FIRING_TRIES {
            kprintln!(
                "firing: the timers were armed {} ticks past the deadline, again with {} ns",
                timer::now() - at,
                margin * 2
            );
            for t in core::mem::replace(&mut f.timers, [None; BATCHED])
                .into_iter()
                .flatten()
            {
                // SAFETY: the test's reference goes, and nothing uses it
                // afterwards.
                unsafe { timers::release(t, CAUSE) };
            }
            // The fixture is held, which the hooks of the cleanup would take.
            PREPARING.store(true, Relaxed);
            cleanup::drain();
            PREPARING.store(false, Relaxed);
            margin *= 2;
        }
    }
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel, and so do the timers.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    h?;
    made.map_err(|_| "a timer was not made or armed")?;
    check(
        timer::now() < f.kept[0],
        "the host held the timers back past their deadline three times",
    )?;
    cleanup::take_late();
    timers::reset_longest_firing();
    Ok(())
}

/// The record of the timer interrupts of the test, for a failure that says
/// which interrupt came.
fn print_interrupts(f: &Fixture) {
    kprintln!(
        "firing: deadline {}, {} interrupts, the first ones (compare value, counter):",
        f.kept[0],
        f.interrupts
    );
    for &(cval, now) in f.interrupt_log.iter().take(f.interrupts as usize) {
        kprintln!("firing:   {cval} {now}");
    }
}

fn done_firing(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 1 {
        return Ok(());
    }
    check(
        f.timers.iter().flatten().all(|&t| timers::posted(t)),
        "an expired timer did not post into its slot",
    )?;
    // An interrupt for another deadline (the scheduler's, a test's before)
    // is no part of the property and says so by its own failure.
    let deadline = f.kept[0];
    let strangers = f
        .interrupt_log
        .iter()
        .take(f.interrupts as usize)
        .any(|&(cval, _)| cval != deadline);
    if f.interrupts != 1 || strangers {
        print_interrupts(f);
    }
    check(
        !strangers,
        "a timer interrupt came for another deadline than the timers'",
    )?;
    check(
        f.interrupts == 1,
        "the expired timers took more than the one interrupt",
    )?;
    check(
        f.portions == BATCHED.div_ceil(crate::timer::FIRE_PORTION) as u32,
        "the expired timers took the wrong number of portions",
    )?;
    check(
        !cleanup::take_late(),
        "a portion of firings began while an interrupt was pending",
    )?;
    check(
        timers::longest_firing() > 0,
        "the portions of firings were not measured",
    )
}

// The departure of a side (spec 6.8, 7.7): the stage Replies of a service
// that ends wakes the clients of the requests it took with PEER_CLOSED, at
// the level of the top one; a client that ends leaves the queue its
// request stands in at once, and a reply to it is PEER_CLOSED; the stage
// Close takes heads of one level a portion, at the level of the top
// waiter. A client and a service live in processes of their own.

/// The description of the tests' requests: 8 bytes, no handles.
const REQUEST_LEN: u64 = 8;
/// Those 8 bytes, in x2.
const REQUEST_WORD: u64 = 0x5EED_C11E;

/// A channel that `p` pays for, with a handle with `rights` in its table:
/// the handle's value.
fn own_channel(p: NonNull<Process>, rights: Rights) -> Result<u64, &'static str> {
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let h = give(p, Object::Channel(c), rights);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    h
}

/// A channel that `p` pays for, with a handle with `mine` in `p`'s table
/// and one with `theirs` in `q`'s: the values of the two handles.
fn shared_channel(
    p: NonNull<Process>,
    mine: Rights,
    q: NonNull<Process>,
    theirs: Rights,
) -> Result<[u64; 2], &'static str> {
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let handles = [
        give(p, Object::Channel(c), mine),
        give(q, Object::Channel(c), theirs),
    ];
    // SAFETY: the reference `create` handed out goes; the handles that went
    // in hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let [a, b] = handles;
    Ok([a?, b?])
}

/// The exit of `p` goes as a notification with EXIT_LABEL at PRIORITY into
/// a new channel of `q` (spec 7.9): the value of the handle with RECEIVE
/// to it in `q`'s table.
fn exit_channel_of(q: NonNull<Process>, p: NonNull<Process>) -> Result<u64, &'static str> {
    let c = channel::create(q, PRIORITY).map_err(|_| "no channel")?;
    let h = give(q, Object::Channel(c), Rights::RECEIVE);
    let source = channel::reserve_source(c);
    if source.is_ok() {
        process::set_exit(p, c, EXIT_LABEL, PRIORITY);
    }
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel, and so does the exit of `p`.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    source.map_err(|_| "no slot for the exit")?;
    h
}

/// A service takes the requests of two processes, CROWD - 1 clients,
/// and ends its process without a reply: the stage Replies wakes them with
/// PEER_CLOSED, 32 a portion (24 with stamps) at its level
/// (spec 6.8, 7.7); an interrupt comes after every portion, and none
/// begins while one is pending. The judge below, the last thread of the
/// second process, finds every client ended with PEER_CLOSED.
fn start_replies_portions(f: &mut Fixture) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_take_then_exit, 0)?;
    sched::set_priority(server, PRIORITY + 1, FIFO, false).map_err(|_| "no priority")?;
    let p = f.processes[0].expect("the service's process");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let requests = give(p, Object::Channel(c), Rights::RECEIVE);
    let n = MAX_THREADS as usize;
    let made = [(1, n), (2, n - 1)]
        .into_iter()
        .try_for_each(|(slot, n)| crowd_of(f, slot, c, Rights::SEND, PRIORITY, n));
    // SAFETY: the reference `create` handed out goes; the handles that went
    // in hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    made?;
    let q = f.processes[2].expect("the second process of clients");
    let entry = user_address(&raw const el0_done_at_once);
    let judge = thread::create(q, entry, 0, 0, JUDGE, FIFO).map_err(|_| "no judge")?;
    f.threads[1] = Some(judge);
    set_args(server, &[requests?, CROWD as u64 - 1]);
    f.ends[0] = true;
    cleanup::take_late();
    f.interrupt_every = Some(1);
    Ok(())
}

fn done_replies_portions(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    const HEADS: usize = if cfg!(feature = "stamps") { 24 } else { 32 };
    check(f.slot(t) == 1, "the service came back from process_exit")?;
    // SAFETY: the test holds a reference to each thread of the crowd.
    let mut crowd = f.crowd.iter().flatten().map(|w| unsafe { w.as_ref() });
    check(
        crowd.all(|w| w.sched.state() == State::Dead && w.regs.x[0] == Error::PeerClosed.code()),
        "a client of the service that ended did not end with PEER_CLOSED",
    )?;
    check(
        f.taken
            == (
                (CROWD - 1).div_ceil(HEADS) as u32,
                HEADS,
                1 << (PRIORITY + 1),
            ),
        "the stage Replies missed its batch size or the service's level",
    )?;
    check(
        !cleanup::take_late() && f.interrupts >= (CROWD - 1).div_ceil(HEADS) as u32,
        "a portion began while an interrupt was pending",
    )
}

/// The stage Replies runs at the level of its top client (spec 7.7), and
/// a client that moved in the queue of accepted requests wakes at its new
/// level (spec 6.3): a service at 13 takes the requests of two clients at
/// 12 and waits in receive on a channel where nothing comes. A killer at 5
/// raises one client to 40 and ends the service's process: the stage
/// Replies wakes the raised client at 40, then the other at 12, a portion
/// each.
fn start_replies_level(f: &mut Fixture) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_take_then_wait, 0)?;
    let client = spawn(f, 1, &raw const el0_send, 0)?;
    let killer = spawn(f, 2, &raw const el0_raise_then_kill, 0)?;
    for (t, priority) in [(server, 13), (client, 12), (killer, JUDGE)] {
        sched::set_priority(t, priority, FIFO, false).map_err(|_| "no priority")?;
    }
    let [p, q, r] = [0, 1, 2].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    let nothing = own_channel(p, Rights::RECEIVE)?;
    let entry = user_address(&raw const el0_send_then_exit);
    let raised = thread::create(q, entry, 0, 0, 12, FIFO).map_err(|_| "no thread")?;
    set_args(raised, &[send, REQUEST_LEN, REQUEST_WORD]);
    let handles = [
        give(r, Object::Thread(raised), Rights::MANAGE),
        give(r, Object::Process(p), Rights::MANAGE),
    ];
    let started = thread::start(raised);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the thread, and the kernel's holds it once started.
    unsafe { thread::release(raised, CAUSE) };
    started.map_err(|_| "the raised client did not start")?;
    let [raise, target] = handles;
    set_args(server, &[requests, 2, nothing]);
    set_args(client, &[send, REQUEST_LEN, REQUEST_WORD]);
    set_args(killer, &[raise?, 40, target?]);
    f.ends[0] = true;
    Ok(())
}

fn done_replies_level(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    match f.slot(t) {
        1 => check(
            x[..3] == [Error::PeerClosed.code(), REQUEST_LEN, REQUEST_WORD]
                && f.taken == (2, 1, 1 << 40 | 1 << 12),
            "the stage Replies did not wake the raised client at 40 and then the other at 12",
        ),
        2 => check(
            x[19] == 0 && x[0] == 0,
            "thread_set_priority or process_kill failed",
        ),
        _ => Err("the service came back from its receive"),
    }
}

/// A client that ends while it waits for its reply gives its memory back
/// before the service answers (spec 6.8, 7.5): its request holds no
/// reference to it, and the end takes the request out of the service's
/// queue at once. A service at 13 takes the request of a thread at 12 of a
/// child of the killer's process, which nothing but the kernel holds, and
/// waits for a notice; the killer at 11 ends the child, closes its handle
/// to it and notifies the service. When the service answers, PEER_CLOSED,
/// the client's thread went back to its pool, the child's quota came back
/// to the killer's process, and the service's process holds no accepted
/// request.
fn start_dead_client_memory(f: &mut Fixture) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_reply_after_notice, 0)?;
    let killer = spawn(f, 1, &raw const el0_kill_close_notify, 0)?;
    for (t, priority) in [(server, 13), (killer, 11)] {
        sched::set_priority(t, priority, FIFO, false).map_err(|_| "no priority")?;
    }
    let [p, r] = [0, 1].map(|i| f.processes[i].expect("a process of the test"));
    let child =
        process::create_child(r, CHILD_QUOTA, HANDLE_LIMIT, CEILING).map_err(|_| "no child")?;
    // The fixture holds the child only while its programs are mapped: then
    // the killer's handle holds it.
    let mapped = with_programs(f, 2, child);
    f.processes[2] = None;
    let made = mapped.and_then(|child| client_of(p, r, child));
    // SAFETY: the test's reference goes; the killer's handle, if it went
    // in, holds the child.
    unsafe { process::release(child, CAUSE) };
    let [requests, notices, target, notify] = made?;
    set_args(server, &[requests, notices]);
    set_args(killer, &[target, notify, BITS]);
    f.kept = [process::quota(r).used(), 0];
    f.live_threads = thread::in_use();
    Ok(())
}

/// A thread of `child` at 12 that sends to the service of `p` and that only
/// the kernel holds, the service's channels and a handle to the child in
/// `r`'s table: the values of the service's handles to its requests and
/// its notices, of the handle to the child and of `r`'s handle to the
/// notices.
fn client_of(
    p: NonNull<Process>,
    r: NonNull<Process>,
    child: NonNull<Process>,
) -> Result<[u64; 4], &'static str> {
    let [requests, send] = shared_channel(p, Rights::RECEIVE, child, Rights::SEND)?;
    let [notices, notify] = shared_channel(p, Rights::RECEIVE, r, Rights::NOTIFY)?;
    let entry = user_address(&raw const el0_send);
    let client = thread::create(child, entry, 0, 0, 12, FIFO).map_err(|_| "no thread")?;
    set_args(client, &[send, REQUEST_LEN, REQUEST_WORD]);
    let started = thread::start(client);
    // SAFETY: the reference `create` handed out goes; the kernel's holds
    // the thread once it started.
    unsafe { thread::release(client, CAUSE) };
    started.map_err(|_| "the client did not start")?;
    let target = give(r, Object::Process(child), Rights::MANAGE)?;
    Ok([requests, notices, target, notify])
}

fn done_dead_client_memory(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    if f.slot(t) == 1 {
        return check(
            x[19] == 0 && x[20] == 0 && x[0] == 0,
            "process_kill, handle_close or notify failed",
        );
    }
    check(
        x[20] == Error::PeerClosed.code() && x[0] == Error::PeerClosed.code(),
        "a reply to the client that ended was not PEER_CLOSED",
    )?;
    let r = f.processes[1].expect("the killer's process");
    check(
        thread::in_use() == f.live_threads - 1
            && process::quota(r).used() == f.kept[0] - CHILD_QUOTA,
        "the memory of the client that ended waited for the reply",
    )?;
    let p = f.processes[0].expect("the service's process");
    check(
        !process::has_accepted(p),
        "the request of the client that ended stayed in the service's queue",
    )
}

/// A thread waits in send, its request in the queue of a channel. A killer
/// below it, which holds the channel with RECEIVE, kills its process,
/// notifies the channel and takes the notification back at once: the kill
/// took the sender off the channel (spec 7.7) before the sender went, so
/// the queue holds nothing of it. Nothing but the kernel holds the
/// sender, whose place is poisoned once it went (test builds).
fn start_kill_sender(f: &mut Fixture) -> Result<(), &'static str> {
    let p = new_process(f, 0)?;
    let killer = spawn(f, 1, &raw const el0_kill_notify_receive, 0)?;
    sched::set_priority(killer, JUDGE, FIFO, false).map_err(|_| "no killer")?;
    let q = f.processes[1].expect("the killer's process");
    let [own, send] = shared_channel(q, Rights::NOTIFY | Rights::RECEIVE, p, Rights::SEND)?;
    let target = give(q, Object::Process(p), Rights::MANAGE)?;
    let entry = user_address(&raw const el0_send);
    let sender = thread::create(p, entry, 0, 0, PRIORITY, FIFO).map_err(|_| "no thread")?;
    set_args(sender, &[send, REQUEST_LEN, REQUEST_WORD]);
    let started = thread::start(sender);
    // SAFETY: the reference `create` handed out goes; the kernel's holds
    // the thread once it started.
    unsafe { thread::release(sender, CAUSE) };
    started.map_err(|_| "the sender did not start")?;
    set_args(killer, &[target, own, BITS]);
    f.live_threads = thread::in_use();
    Ok(())
}

fn done_kill_sender(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    check(x[19] == 0 && x[20] == 0, "process_kill or notify failed")?;
    check(
        x[0] == 0 && x[1..12] == notice(PRIORITY, BITS),
        "the notification did not stay in the channel for the killer",
    )?;
    check(
        thread::in_use() == f.live_threads - 1,
        "the killed sender did not go",
    )
}

/// The kill of a process ends each of its threads whatever it does (spec
/// 7.7): one waits in receive, one's request waits in a channel's queue,
/// one's request was taken and it waits for the reply, the one that runs
/// kills its own process, one is ready below it and one never started.
/// Only the kernel holds the first four, and their places are poisoned
/// once they went (test builds). The service of the taken request hears of
/// the end through its exit channel: its reply is PEER_CLOSED, its queue of
/// accepted requests is empty, the queue of the sender's channel too, and a
/// notification of the receiver's channel stays there for the service; the
/// ready thread never ran.
fn start_kill_states(f: &mut Fixture) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_check_after_notice, 0)?;
    sched::set_priority(server, 16, FIFO, false).map_err(|_| "no priority")?;
    let q = f.processes[0].expect("the service's process");
    let p = new_process(f, 1)?;
    let [requests, send] = shared_channel(q, Rights::RECEIVE, p, Rights::SEND)?;
    let [queue, queued] = shared_channel(q, Rights::RECEIVE, p, Rights::SEND)?;
    let [notified, waiting] =
        shared_channel(q, Rights::NOTIFY | Rights::RECEIVE, p, Rights::RECEIVE)?;
    let exits = exit_channel_of(q, p)?;
    let own = give(p, Object::Process(p), Rights::MANAGE)?;
    let threads = [
        (&raw const el0_receive, 15, [waiting, 0, 0]),
        (&raw const el0_send, 14, [queued, REQUEST_LEN, REQUEST_WORD]),
        (&raw const el0_send, 13, [send, REQUEST_LEN, REQUEST_WORD]),
        (&raw const el0_kill, 12, [own, 0, 0]),
    ];
    for (entry, priority, args) in threads {
        let t = thread::create(p, user_address(entry), 0, 0, priority, FIFO)
            .map_err(|_| "no thread")?;
        set_args(t, &args);
        let started = thread::start(t);
        // SAFETY: the reference `create` handed out goes; the kernel's
        // holds the thread once it started.
        unsafe { thread::release(t, CAUSE) };
        started.map_err(|_| "a thread did not start")?;
    }
    // The ready thread and the one that never starts, which the test holds.
    for i in 0..2 {
        let entry = user_address(&raw const el0_mark);
        let t = thread::create(p, entry, 0, 0, 11, FIFO).map_err(|_| "no thread")?;
        f.crowd[i] = Some(t);
    }
    thread::start(f.crowd[0].expect("the ready thread")).map_err(|_| "no ready thread")?;
    set_args(server, &[requests, exits, queue, notified, BITS]);
    Ok(())
}

fn done_kill_states(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    check(
        x[20] == Error::PeerClosed.code(),
        "the reply to the killed client was not PEER_CLOSED",
    )?;
    check(
        x[21] == Error::WouldBlock.code(),
        "the request of the killed sender stayed in its channel",
    )?;
    check(
        x[22] == 0 && x[0] == 0 && x[1..12] == notice(PRIORITY, BITS),
        "the notification did not stay in the killed receiver's channel",
    )?;
    let q = f.processes[0].expect("the service's process");
    check(
        !process::has_accepted(q),
        "the request of the killed client stayed in the service's queue",
    )?;
    // SAFETY: the test holds a reference to the two threads.
    let [ready, stopped] = [0, 1].map(|i| unsafe { f.crowd[i].expect("a thread").as_ref() });
    check(
        ready.sched.state() == State::Dead
            && stopped.sched.state() == State::Dead
            && ready.regs.elr == user_address(&raw const el0_mark) as u64,
        "the ready thread ran, or a thread outlived the kill",
    )
}

/// A portion of the stage Close takes heads of one level (spec 7.7): 48
/// threads at 40 and 48 at 10 wait in receive on one channel, and the
/// closer below them closes its last handles with RECEIVE. The stage runs
/// at 40 while threads there wait, six portions of 8 heads, and then at 10,
/// six more: twelve portions; a portion that took heads of both levels
/// would leave eleven.
fn start_level_portions(f: &mut Fixture) -> Result<(), &'static str> {
    close_crowd(f, [(40, 48), (PRIORITY, 48)])
}

fn done_level_portions(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    closed_crowd(f, t, (12, 8, 1 << 40 | 1 << PRIORITY))
}

/// A thread whose priority rises while the channel it waits in closes
/// raises the stage Close to its new level (spec 7.7): a thread at 10
/// waits in receive. The closer at 5 raises a thread at 1 to 15, closes the
/// waiter's handle, the last with RECEIVE, which queues the stage Close at
/// 10, and raises the waiter to 20. The stage runs at 20, and the waiter
/// wakes with PEER_CLOSED before the thread at 15 runs.
fn start_raised_close(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    sched_thread(f, 0, &raw const el0_done_at_once, JUDGE, FIFO)?;
    let waiter = sched_thread(f, 1, &raw const el0_receive, PRIORITY, FIFO)?;
    sched_thread(f, 2, &raw const el0_done_at_once, 1, FIFO)?;
    let p = f.processes[0].expect("the test's process");
    let h = own_channel(p, Rights::RECEIVE)?;
    f.handles[0] = Some((p, Handle(h)));
    set_args(waiter, &[h, 0]);
    Ok(())
}

fn done_raised_close(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let [waiter, ready] = [1, 2].map(|i| f.threads[i].expect("a thread of the test"));
    match f.slot(t) {
        0 => {
            let (p, h) = f.handles[0].expect("the waiter's handle");
            sched::set_priority(ready, 15, FIFO, false).map_err(|_| "no priority")?;
            process::close_handle(p, h, JUDGE).map_err(|_| "the handle did not close")?;
            sched::set_priority(waiter, 20, FIFO, false).map_err(|_| "no priority")
        }
        1 => check(
            t.regs.x[0] == Error::PeerClosed.code()
                && f.taken == (1, 1, 1 << 20)
                && slot_thread(f, 2).sched.state() == State::Ready,
            "the stage Close did not follow the raised waiter to 20",
        ),
        // SAFETY: the test holds a reference to the waiter.
        _ => check(
            unsafe { waiter.as_ref() }.sched.state() == State::Dead,
            "the ready thread at 15 ran before the raised waiter",
        ),
    }
}

/// A client whose priority rises while it waits for the reply of a service
/// whose process ended raises the stage Replies to its new level (spec
/// 7.7): a service at 13 takes the request of a client at 12 of another
/// process and waits in receive on a channel where nothing comes. The
/// judge at 5 raises a thread at 1 to 15, ends the service's process, whose
/// stage Replies queues at 12, and raises the client to 20. The stage runs
/// at 20, and the client wakes with PEER_CLOSED before the thread at 15
/// runs.
fn start_raised_replies(f: &mut Fixture) -> Result<(), &'static str> {
    let judge = spawn(f, 0, &raw const el0_done_at_once, 0)?;
    let client = spawn(f, 1, &raw const el0_send, 0)?;
    for (t, priority) in [(judge, JUDGE), (client, 12)] {
        sched::set_priority(t, priority, FIFO, false).map_err(|_| "no priority")?;
    }
    let [r, q] = [0, 1].map(|i| f.processes[i].expect("a process of the test"));
    let entry = user_address(&raw const el0_done_at_once);
    let ready = thread::create(r, entry, 0, 0, 1, FIFO).map_err(|_| "no thread")?;
    f.threads[2] = Some(ready);
    let p = new_process(f, 2)?;
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    let nothing = own_channel(p, Rights::RECEIVE)?;
    let entry = user_address(&raw const el0_take_then_wait);
    let server = thread::create(p, entry, 0, 0, 13, FIFO).map_err(|_| "no service")?;
    set_args(server, &[requests, 1, nothing]);
    let started = thread::start(server);
    // SAFETY: the reference `create` handed out goes; the kernel's holds
    // the service once it started.
    unsafe { thread::release(server, CAUSE) };
    started.map_err(|_| "the service did not start")?;
    set_args(client, &[send, REQUEST_LEN, REQUEST_WORD]);
    Ok(())
}

fn done_raised_replies(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let [client, ready] = [1, 2].map(|i| f.threads[i].expect("a thread of the test"));
    match f.slot(t) {
        0 => {
            let p = f.processes[2].expect("the service's process");
            sched::set_priority(ready, 15, FIFO, false).map_err(|_| "no priority")?;
            // SAFETY: the test holds a reference to the process.
            let ended = unsafe { process::end(p, ProcessState::Killed, JUDGE) };
            check(ended, "the service's process did not end")?;
            sched::set_priority(client, 20, FIFO, false).map_err(|_| "no priority")
        }
        1 => check(
            t.regs.x[..3] == [Error::PeerClosed.code(), REQUEST_LEN, REQUEST_WORD]
                && f.taken == (1, 1, 1 << 20)
                && slot_thread(f, 2).sched.state() == State::Ready,
            "the stage Replies did not follow the raised client to 20",
        ),
        // SAFETY: the test holds a reference to the client.
        _ => check(
            unsafe { client.as_ref() }.sched.state() == State::Dead,
            "the ready thread at 15 ran before the raised client",
        ),
    }
}

/// After a portion, the stage Close goes back to the head of the higher of
/// its cause and the top level of its queue (spec 7.7): MAX_THREADS threads at 10
/// wait in receive on one channel, and the closer closes its last handles
/// with RECEIVE as a thread at 40 would. All eight portions run at 40, 8
/// heads each; a stage that went back at its waiters' level would run the
/// second at 10.
fn start_close_above(f: &mut Fixture) -> Result<(), &'static str> {
    close_crowd(f, [(PRIORITY, 32), (PRIORITY, 32)])
}

fn done_close_above(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    closed_crowd_at(f, t, 40, (8, 8, 1 << 40))
}

/// thread_set_priority that leaves a waiter at its level leaves the stage
/// Close of its channel in its place in the cleanup queue (spec 7.7): a
/// thread at 10 waits in receive on each of two channels. The closer at 5
/// closes the first channel and then the second, whose stages Close queue
/// at 10 in that order, and sets the second waiter's priority to 10 again.
/// The first channel's portion still runs first: its waiter wakes first
/// and runs before the other.
fn start_close_in_place(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    sched_thread(f, 0, &raw const el0_done_at_once, JUDGE, FIFO)?;
    let p = f.processes[0].expect("the test's process");
    for slot in 1..3 {
        let waiter = sched_thread(f, slot, &raw const el0_receive, PRIORITY, FIFO)?;
        let h = own_channel(p, Rights::RECEIVE)?;
        f.handles[slot - 1] = Some((p, Handle(h)));
        set_args(waiter, &[h, 0]);
    }
    Ok(())
}

fn done_close_in_place(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        0 => {
            for &(p, h) in f.handles.iter().flatten() {
                process::close_handle(p, h, JUDGE).map_err(|_| "a handle did not close")?;
            }
            let second = f.threads[2].expect("the second waiter");
            sched::set_priority(second, PRIORITY, FIFO, false).map_err(|_| "no priority")
        }
        1 => check(
            t.regs.x[0] == Error::PeerClosed.code()
                && slot_thread(f, 2).sched.state() == State::Ready,
            "the stage Close of the second channel ran before the first",
        ),
        _ => check(
            t.regs.x[0] == Error::PeerClosed.code()
                && slot_thread(f, 1).sched.state() == State::Dead,
            "the waiter of the second channel ran before the first",
        ),
    }
}

// Handles in messages (spec 6.1, 7.7): the handles of a request or a
// reply that no table takes go, as a closed handle does: with a reply to a
// client that ended, with the buffer of a sender that ended, and at the
// stage Close of the channel a sender waits in.

/// A message buffer for `t`, a thread of `p`, at BUFFER_VA, whose values
/// of a message's handles (abi::msgbuf::HANDLES) are `values`.
fn buffer_with(
    t: NonNull<Thread>,
    p: NonNull<Process>,
    values: &[u64],
) -> Result<(), &'static str> {
    buffer_with_at(t, p, BUFFER_VA, values)
}

/// `buffer_with` at page `va` of `p`.
fn buffer_with_at(
    t: NonNull<Thread>,
    p: NonNull<Process>,
    va: usize,
    values: &[u64],
) -> Result<(), &'static str> {
    thread::give_buffer(t, va).map_err(|_| "no message buffer")?;
    let (pa, _) = process::translate(p, va).ok_or("no message buffer")?;
    let at = (LINEAR_BASE + pa as usize + msgbuf::HANDLES) as *mut u64;
    for (i, &v) in values.iter().enumerate() {
        // SAFETY: the frame is the thread's new buffer, which the linear
        // map reaches, and the words lie in it.
        unsafe { at.add(i).write(v) };
    }
    Ok(())
}

/// The threads of `reply_to_a_dead_client_closes_the_handles`: a service
/// in slot 0 at 10 takes the request of a client in slot 1 at 30, of
/// another process, and wakes a killer in slot 2 at 40, which ends the
/// client's process; the service then answers twice with the description
/// `reply` (el0_take_notify_reply).
fn dead_client(f: &mut Fixture, reply: u64) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_take_notify_reply, 0)?;
    let client = spawn(f, 1, &raw const el0_send, 0)?;
    let killer = spawn(f, 2, &raw const el0_alarm_then, 0)?;
    for (t, priority) in [(client, 30), (killer, 40)] {
        sched::set_priority(t, priority, FIFO, false).map_err(|_| "no priority")?;
    }
    let [p, q, r] = [0, 1, 2].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    let [wake, notify] = shared_channel(r, Rights::RECEIVE, p, Rights::NOTIFY)?;
    let target = give(r, Object::Process(q), Rights::MANAGE)?;
    let kill = user_address(&raw const el0_kill) as u64;
    set_args(server, &[requests, notify, BITS, reply]);
    set_args(client, &[send, REQUEST_LEN, REQUEST_WORD]);
    set_args(killer, &[wake, 0, kill, target]);
    f.ends[1] = true;
    Ok(())
}

/// A reply to a client that ended takes its handles along (spec 6.1,
/// 6.8): a service answers a client that a killer ended (`dead_client`)
/// with two handles of its table, the only ones to a channel of its own.
/// The first reply is PEER_CLOSED, the handles leave the table, and the
/// channel goes; the second is BAD_HANDLE: its buffer names handles that
/// went.
fn start_dead_client_handles(f: &mut Fixture) -> Result<(), &'static str> {
    dead_client(f, 2 << HANDLES_SHIFT)?;
    let server = f.threads[0].expect("the service");
    let p = f.processes[0].expect("the service's process");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let rights = Rights::NOTIFY | Rights::TRANSFER;
    let handles = [
        give(p, Object::Channel(c), rights),
        give(p, Object::Channel(c), rights),
    ];
    // SAFETY: the reference `create` handed out goes; the handles that went
    // in hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let [a, b] = handles;
    buffer_with(server, p, &[a?, b?])?;
    f.kept = [channel::in_use() as u64, process::handle_counts(p).0.into()];
    Ok(())
}

fn done_dead_client_handles(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    match f.slot(t) {
        0 => {}
        1 => return Err("the client that ended came back from send"),
        _ => return check(x[23] == 0 && x[0] == 0, "receive or process_kill failed"),
    }
    check(
        x[20] == Error::PeerClosed.code() && x[0] == Error::BadHandle.code(),
        "a reply with handles to the client that ended was not PEER_CLOSED, then BAD_HANDLE",
    )?;
    let p = f.processes[0].expect("the service's process");
    check(
        channel::in_use() as u64 == f.kept[0] - 1
            && u64::from(process::handle_counts(p).0) == f.kept[1] - 2,
        "the handles of the reply to the client that ended stayed",
    )
}

/// The labels of the sessions of `killed_sender_lets_its_handles_go` and
/// `close_lets_a_labelled_sender_go`: the one a request goes through, and
/// the one it carries.
const VIA_LABEL: u64 = 0x1ABE2;
const MOVED_LABEL: u64 = 0x1ABE3;

/// A session of `c` with `label` that `payer` pays for, and a handle with
/// `rights` to it in the table of `p`, its only copy: the handle's value.
fn session_in(
    payer: NonNull<Process>,
    c: NonNull<Channel>,
    label: u64,
    p: NonNull<Process>,
    rights: Rights,
) -> Result<u64, &'static str> {
    let s = session::create(payer, c, label, PRIORITY).map_err(|_| "no session")?;
    let h = give(p, Object::Session(s), rights);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the session.
    unsafe { session::unref(s, CAUSE) };
    h
}

/// A sender that ends lets the handles of its request go, and the copy of
/// the session its request went through (spec 5.3, 6.1, 7.7): a thread of
/// a process the test holds sends through the only copy with a label of a
/// service's channel, carrying the only copy with another label, and waits
/// in the channel's queue; the service waits on the exit channel of the
/// sender's process. A killer below them ends that process: the teardown
/// lets the copy through which the request went go, and then the handle of
/// the request with the sender's buffer. The service, told of the end,
/// finds CLIENT_GONE of the one label, then of the other, and nothing
/// else; the killer finds the sender and the sessions gone.
fn start_killed_sender(f: &mut Fixture) -> Result<(), &'static str> {
    let p = new_process(f, 0)?;
    let server = spawn(f, 1, &raw const el0_notice_then_take, 0)?;
    let killer = spawn(f, 2, &raw const el0_kill, 0)?;
    for (t, priority) in [(server, 12), (killer, JUDGE)] {
        sched::set_priority(t, priority, FIFO, false).map_err(|_| "no priority")?;
    }
    let [q, r] = [1, 2].map(|i| f.processes[i].expect("a process of the test"));
    f.kept[0] = session::in_use() as u64;
    let c = channel::create(q, PRIORITY).map_err(|_| "no channel")?;
    let requests = give(q, Object::Channel(c), Rights::RECEIVE);
    let sessions = session_in(q, c, VIA_LABEL, p, Rights::SEND).and_then(|via| {
        let moved = session_in(q, c, MOVED_LABEL, p, Rights::NOTIFY | Rights::TRANSFER)?;
        Ok([via, moved])
    });
    // SAFETY: the reference `create` handed out goes; the handle and the
    // sessions, if they were made, hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let [via, moved] = sessions?;
    let exits = exit_channel_of(q, p)?;
    let target = give(r, Object::Process(p), Rights::MANAGE)?;
    let entry = user_address(&raw const el0_send);
    let sender = thread::create(p, entry, 0, 0, 11, FIFO).map_err(|_| "no thread")?;
    let ready = buffer_with(sender, p, &[moved]).and_then(|()| {
        set_args(
            sender,
            &[via, REQUEST_LEN | 1 << HANDLES_SHIFT, REQUEST_WORD],
        );
        thread::start(sender).map_err(|_| "the sender did not start")
    });
    // SAFETY: the reference `create` handed out goes; the kernel's holds
    // the thread once it started.
    unsafe { thread::release(sender, CAUSE) };
    ready?;
    set_args(server, &[exits, requests?]);
    set_args(killer, &[target]);
    f.live_threads = thread::in_use();
    Ok(())
}

fn done_killed_sender(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    if f.slot(t) == 1 {
        check(x[19] == 0, "the service heard of no end")?;
        return check(
            x[20..24] == [CLIENT_GONE, VIA_LABEL, CLIENT_GONE, MOVED_LABEL]
                && x[0] == Error::WouldBlock.code(),
            "the ended sender's labels did not come as CLIENT_GONE, in order",
        );
    }
    check(
        x[0] == 0 && f.passed[1],
        "process_kill failed, or the service did not pass",
    )?;
    check(
        thread::in_use() == f.live_threads - 1 && session::in_use() as u64 == f.kept[0],
        "the ended sender or its sessions stayed",
    )
}

/// The stage Close lets the handles of a waiting request go, and the copy
/// of the session it went through (spec 5.3, 6.1, 7.7): a service waits on
/// a channel of its own; a thread sends through the only copy with a label
/// of another channel, carrying the only copy with a label of the
/// service's channel, and waits in the queue. A closer below them closes
/// the last handle with RECEIVE: the service gets CLIENT_GONE of the
/// carried label, the sender PEER_CLOSED; the sender closes its copy, and
/// the closer finds both sessions gone.
fn start_labelled_close(f: &mut Fixture) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_receive, 0)?;
    let sender = spawn(f, 1, &raw const el0_send_close, 0)?;
    let closer = spawn(f, 2, &raw const el0_close, 0)?;
    for (t, priority) in [(server, 13), (sender, 12), (closer, JUDGE)] {
        sched::set_priority(t, priority, FIFO, false).map_err(|_| "no priority")?;
    }
    let [q, p, r] = [0, 1, 2].map(|i| f.processes[i].expect("a process of the test"));
    f.kept[0] = session::in_use() as u64;
    let e = channel::create(q, PRIORITY).map_err(|_| "no channel")?;
    let c = channel::create(q, PRIORITY);
    let made = c.map_err(|_| "no channel").and_then(|c| {
        let notices = give(q, Object::Channel(e), Rights::RECEIVE)?;
        let via = session_in(q, c, VIA_LABEL, p, Rights::SEND)?;
        let moved = session_in(q, e, MOVED_LABEL, p, Rights::NOTIFY | Rights::TRANSFER)?;
        let last = give(r, Object::Channel(c), Rights::RECEIVE)?;
        Ok([notices, via, moved, last])
    });
    // SAFETY: the references `create` handed out go; the handles and the
    // sessions that were made hold the channels.
    unsafe {
        channel::release(e, Rights::NONE, CAUSE);
        if let Ok(c) = c {
            channel::release(c, Rights::NONE, CAUSE);
        }
    }
    let [notices, via, moved, last] = made?;
    buffer_with(sender, p, &[moved])?;
    set_args(server, &[notices, 0]);
    set_args(
        sender,
        &[via, REQUEST_LEN | 1 << HANDLES_SHIFT, REQUEST_WORD],
    );
    set_args(closer, &[last]);
    Ok(())
}

fn done_labelled_close(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    match f.slot(t) {
        0 => check(
            x[0] == 0 && x[1..12] == labelled_notice(PRIORITY, MOVED_LABEL, CLIENT_GONE),
            "the carried label did not come as CLIENT_GONE",
        ),
        1 => check(
            x[19] == Error::PeerClosed.code() && x[0] == 0,
            "the sender did not get PEER_CLOSED, or its copy did not close",
        ),
        _ => {
            check(
                x[0] == 0 && f.passed[0] && f.passed[1],
                "a thread did not pass",
            )?;
            check(
                session::in_use() as u64 == f.kept[0],
                "a session of the closed request stayed",
            )
        }
    }
}

/// x1-x11 of a receive that took a notification of the session with
/// `label` of `bits`, once, from a slot that lends `level`.
fn labelled_notice(level: u8, label: u64, bits: u64) -> [u64; 11] {
    Notification {
        source: Source::Session,
        label,
        bits,
        count: 1,
        level,
    }
    .to_words()
}

/// Senders of `close_portion_counts_the_handles`.
const CARRIERS: usize = 8;

/// A portion of the stage Close counts the handles of the senders'
/// requests as work (spec 7.7): CARRIERS threads at 10 of a process wait
/// in send on one channel, each with four handles on their way, and the
/// closer below them closes the last handle with RECEIVE. A head weighs its
/// handles with it, five units of the 8 of a portion, so the stage takes one
/// head in each portion and lets the handles of one sender go in its
/// section, eight portions in all, at the senders' level; the judge below the
/// closer finds every sender ended with PEER_CLOSED.
fn start_close_handles(f: &mut Fixture) -> Result<(), &'static str> {
    let own = new_process(f, 0)?;
    let entry = user_address(&raw const el0_done_at_once);
    for (slot, priority) in [(0, JUDGE), (1, JUDGE - 1)] {
        let t = thread::create(own, entry, 0, 0, priority, FIFO).map_err(|_| "no thread")?;
        f.threads[slot] = Some(t);
    }
    let root = process::create_root(QUOTA, 64, CEILING).map_err(|_| "no process")?;
    let p = with_programs(f, 1, root)?;
    let [receive, send] = shared_channel(own, Rights::RECEIVE, p, Rights::SEND)?;
    f.handles[0] = Some((own, Handle(receive)));
    let entry = user_address(&raw const el0_send_then_exit);
    for i in 0..CARRIERS {
        let t = thread::create(p, entry, 0, 0, PRIORITY, FIFO).map_err(|_| "no thread")?;
        f.crowd[i] = Some(t);
        let [a, b, c, d] = [(); 4].map(|()| give(p, Object::Resource, Rights::TRANSFER));
        buffer_with_at(t, p, BUFFER_VA + i * PAGE, &[a?, b?, c?, d?])?;
        set_args(t, &[send, REQUEST_LEN | 4 << HANDLES_SHIFT, REQUEST_WORD]);
        thread::start(t).map_err(|_| "a thread did not start")?;
    }
    cleanup::take_late();
    f.interrupt_every = Some(1);
    Ok(())
}

fn done_close_handles(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    closed_crowd(f, t, (8, 1, 1 << PRIORITY))
}

// The fast path of send (spec 6.4): a request of registers alone goes to a
// receiver that waits and runs it at once, when nothing the next decision
// would run first is there; it leaves the state the slow path leaves.

/// A service in slot 0 that answers `rounds` requests on a new channel of
/// its process at `priority` under `policy`, noting the scheduler's state
/// at each (el0_serve_snap), and a client in slot 1 at 10, FIFO, that
/// sends twice through it (el0_send_twice), turning the fast path off in
/// between when `slow`; each in a process of its own.
fn snap_pair(
    f: &mut Fixture,
    priority: u8,
    policy: Policy,
    slow: bool,
) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_serve_snap, 0)?;
    let client = spawn(f, 1, &raw const el0_send_twice, 0)?;
    sched::set_priority(server, priority, policy, false).map_err(|_| "no priority")?;
    let [p, q] = [0, 1].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    set_args(server, &[requests, 2]);
    set_args(client, &[send, REQUEST_LEN, REQUEST_WORD, u64::from(slow)]);
    Ok(())
}

/// The fast path takes a request of registers alone to a service that
/// waits above its client (spec 6.4): the client of one process sends to
/// the service of another, which answers; the fast path counts one hit, and
/// the client gets its request back.
fn start_fast_hit(f: &mut Fixture) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_serve, 0)?;
    let client = spawn(f, 1, &raw const el0_send, 0)?;
    sched::set_priority(server, PRIORITY + 2, FIFO, false).map_err(|_| "no priority")?;
    let [p, q] = [0, 1].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    set_args(server, &[requests, 0]);
    set_args(client, &[send, REQUEST_LEN, REQUEST_WORD]);
    Ok(())
}

fn done_fast_hit(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    if f.slot(t) == 0 {
        // x19 is the description the service took: the client's level in
        // bits 32-37, which the service left out of its reply.
        return check(
            x[0] == 0 && x[19] == REQUEST_LEN | told(PRIORITY),
            "the service's reply failed, or the request did not tell the client's level",
        );
    }
    check(
        x[..3] == [0, REQUEST_LEN, REQUEST_WORD],
        "the client did not get its request back without a level",
    )?;
    check(
        FAST_PATH_HITS.load(Relaxed) == 1,
        "the request did not take the fast path",
    )
}

/// Whether the switch that `s` saw, at `slice_end` less a quantum, came
/// between `sent`, the counter the client read right before its send, and
/// the moment `s` was noted.
fn switched_between(s: &Snap, sent: u64) -> bool {
    s.slice_end
        .is_some_and(|end| (sent..=s.now).contains(&(end - quantum())))
}

/// The fast path leaves the state the slow path leaves (spec 6.4): a
/// round-robin service at 12 in one process waits; a client at 10 of
/// another sends twice, the second time with the fast path off, and a
/// thread at 9 of the client's process is ready below both. Right after
/// each receive the service notes the scheduler: the same running thread,
/// ready thread, states, priority and registers, the timer armed for the
/// end of the service's new quantum, which began after the client's send;
/// one hit of the fast path.
fn start_same_state(f: &mut Fixture) -> Result<(), &'static str> {
    snap_pair(f, PRIORITY + 2, RR, true)?;
    let q = f.processes[1].expect("the client's process");
    let entry = &raw const el0_done_at_once;
    let ready = new_thread(f, 2, q, DATA_VA + PAGE, entry, 0)?;
    sched::set_priority(ready, PRIORITY - 1, FIFO, false).map_err(|_| "no priority")
}

fn done_same_state(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    match f.slot(t) {
        0 => {
            let [Some(fast), Some(slow)] = f.snaps else {
                return Err("the service noted no state twice");
            };
            let alike = |s: &Snap| (s.runs, s.ready, s.priority, s.regs, s.states);
            check(
                alike(&fast) == alike(&slow) && fast.runs && fast.ready == f.threads[2],
                "the fast path left another scheduler or other registers",
            )?;
            check(
                [fast, slow]
                    .iter()
                    .all(|s| s.armed.is_some() && s.armed == s.slice_end),
                "the timer did not hold the end of the service's quantum",
            )?;
            let client = slot_thread(f, 1);
            check(
                switched_between(&fast, client.regs.x[20])
                    && switched_between(&slow, client.regs.x[21]),
                "the service's quantum did not begin at the switch",
            )?;
            check(
                (fast.hits, slow.hits) == (1, 1),
                "the first request did not take the fast path, or the second did",
            )
        }
        1 => check(
            x[22] == 0 && x[..3] == [0, REQUEST_LEN, REQUEST_WORD],
            "the client did not get its requests back",
        ),
        _ => check(f.passed[0] && f.passed[1], "the ready thread ran first"),
    }
}

/// The fast path arms the timer as the next decision would (spec 6.4, 8,
/// 10): a round-robin service at 12 takes a request of a client at 10 of
/// another process; the timer holds the end of the service's quantum. The
/// first note arms the test's alarm half a quantum later, and the second
/// request, on the fast path too, finds the timer armed for the alarm.
/// The alarm has to come before the quantum ends, which no margin makes
/// sure of on a busy host: the test runs under -icount only.
fn start_armed(f: &mut Fixture) -> Result<(), &'static str> {
    snap_pair(f, PRIORITY + 2, RR, false)?;
    let p = f.processes[0].expect("the service's process");
    alarm(f, p, None)?;
    f.alarm_at_snap = Some(quantum() / 2);
    Ok(())
}

fn done_armed(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 0 {
        return check(
            t.regs.x[..3] == [0, REQUEST_LEN, REQUEST_WORD],
            "the client did not get its requests back",
        );
    }
    let [Some(first), Some(second)] = f.snaps else {
        return Err("the service noted no state twice");
    };
    check(
        first.armed.is_some() && first.armed == first.slice_end && first.hits == 1,
        "the fast path did not arm the timer for the end of the service's quantum",
    )?;
    check(
        second.armed == Some(f.kept[0])
            && second.slice_end.is_some_and(|end| f.kept[0] < end)
            && second.hits == 2,
        "the fast path did not arm the timer for a nearer timer of a program",
    )
}

/// The fast path waits for cleanup at or above the receiver's level (spec
/// 6.4, 7.7): a service at 12 in a process with ceiling 12 waits. A client
/// at 11 lets a thread go at 5, below the service, and sends: the fast
/// path takes it, and the service notes the portion still queued. A client
/// at 20, woken by the alarm, lets a thread go at 12, the service's level,
/// and sends: the service works at its ceiling, 12, level with the
/// cleanup, which runs first, on the slow path. The alarm is
/// IDLE_ALARM_NS away, so that the early client sends first on a busy
/// host too.
fn start_cleanup_first(f: &mut Fixture) -> Result<(), &'static str> {
    let root = process::create_root(QUOTA, HANDLE_LIMIT, 12).map_err(|_| "no process")?;
    let s = with_programs(f, 1, root)?;
    let server = new_thread(f, 1, s, DATA_VA, &raw const el0_serve_snap, 0)?;
    let late = spawn(f, 0, &raw const el0_alarm_then, 0)?;
    let early = spawn(f, 2, &raw const el0_release_then_send, 0)?;
    for (t, priority) in [(server, 12), (late, 20), (early, 11)] {
        sched::set_priority(t, priority, FIFO, false).map_err(|_| "no priority")?;
    }
    let [p, q] = [0, 2].map(|i| f.processes[i].expect("a process of the test"));
    let entry = user_address(&raw const el0_mark);
    for i in 0..2 {
        let t = thread::create(q, entry, 0, 0, PRIORITY, FIFO).map_err(|_| "no thread")?;
        f.crowd[i] = Some(t);
    }
    let [requests, from_p] = shared_channel(s, Rights::RECEIVE, p, Rights::SEND)?;
    let from_q = give(q, Object::Channel(channel_of(s, requests)?), Rights::SEND)?;
    f.counter = timer::clock().deadline_after(timer::now(), IDLE_ALARM_NS);
    let alarmed = alarm(f, p, Some(f.counter))?;
    let then = user_address(&raw const el0_release_then_send) as u64;
    set_args(server, &[requests, 2]);
    set_args(late, &[alarmed, 0, then, 0, 12, from_p]);
    set_args(early, &[1, 5, from_q]);
    Ok(())
}

/// The channel handle `h` of `p` names.
fn channel_of(p: NonNull<Process>, h: u64) -> Result<NonNull<Channel>, &'static str> {
    // SAFETY: the test holds its process.
    unsafe { p.as_ref() }
        .lookup(Handle(h), Rights::NONE, Object::channel)
        .map_err(|_| "no channel")
}

fn done_cleanup_first(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 1 {
        return check(t.regs.x[0] == 0, "a client did not get its reply");
    }
    let [Some(below), Some(above)] = f.snaps else {
        return Err("the service noted no state twice");
    };
    check(
        below.now < f.counter,
        "the early client sent only after the late client's alarm",
    )?;
    check(
        below.cleanup == Some(5) && below.hits == 1,
        "the fast path did not pass cleanup below the service",
    )?;
    check(
        above.cleanup.is_none_or(|l| l < 12) && above.hits == 1,
        "the service ran before cleanup at its level or above",
    )
}

/// The fast path yields to a ready thread at the receiver's level (spec
/// 6.4, 8): a service, a client and a thread of one process at 12 start in
/// that order; the service waits, and the client's request goes on the
/// slow path: the woken service is at the tail of 12, behind the thread,
/// which runs first and leaves its mark.
fn start_equal_ready(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let level = PRIORITY + 2;
    let server = sched_thread(f, 0, &raw const el0_receive, level, FIFO)?;
    let client = sched_thread(f, 1, &raw const el0_send, level, FIFO)?;
    let ready = sched_thread(f, 2, &raw const el0_mark, level, FIFO)?;
    let p = f.processes[0].expect("the test's process");
    let h = own_channel(p, Rights::SEND | Rights::RECEIVE)?;
    set_args(server, &[h, 0]);
    set_args(client, &[h, REQUEST_LEN, REQUEST_WORD]);
    set_args(ready, &[word(0)]);
    f.ends[1] = true;
    Ok(())
}

fn done_equal_ready(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    match f.slot(t) {
        0 => {
            check(
                x[0] == 0 && x[1..3] == [REQUEST_LEN | told(PRIORITY + 2), REQUEST_WORD],
                "the service did not take the request at its client's level",
            )?;
            check(
                shared(f, 0) == 1 && FAST_PATH_HITS.load(Relaxed) == 0,
                "the woken service ran before the ready thread of its level",
            )
        }
        _ => Ok(()),
    }
}

/// The fast path checks the receiver's level again after the budgets'
/// operations of the meeting (Scheduler::hand_off): a service and a client
/// at 12, both with a budget, and a thread at 10 of one process; the
/// service waits. The hook of the fast path leaves the service's budget with
/// no capacity and its flag as it was (what the waits of a busy service do
/// when the queue of replenishments is full), and the client's stint longer
/// than its budget. At the send the client's wait ends its budget, so the
/// request gives the service `low` to work at (its receive tells the 12 the
/// client sent at), and the activation of the service finds no capacity: the service works at `low`, below the thread at 10, which runs
/// first and leaves its mark; the service takes the request after it and
/// the client gets its reply. A kernel that hands the CPU over by the level
/// it saw before the budgets' operations stops at the hand-off.
fn start_budget_demotes(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let level = PRIORITY + 2;
    let server = sched_thread(f, 0, &raw const el0_serve_snap, level, FIFO)?;
    let client = sched_thread(f, 1, &raw const el0_send, level, FIFO)?;
    let ready = sched_thread(f, 2, &raw const el0_mark, PRIORITY, FIFO)?;
    let p = f.processes[0].expect("the test's process");
    let h = own_channel(p, Rights::SEND | Rights::RECEIVE)?;
    set_args(server, &[h, 1]);
    set_args(client, &[h, REQUEST_LEN, REQUEST_WORD]);
    set_args(ready, &[word(0)]);
    // The service has 1 s of budget in each 10 s with one replenishment (the
    // hook makes it wait after a stint of 50 ms, which moves the whole chunk
    // a period ahead), the client 10 ms in each 100 ms with four; both fall
    // to level 1.
    let freq = timer::frequency();
    for (t, c, max) in [(server, freq, 1), (client, freq / 100, 4)] {
        let b = crate::budget::create(p, 0, c, 10 * c, 1, max, None).map_err(|_| "no budget")?;
        let bound = crate::budget::bind(t, b);
        // SAFETY: the reference `create` handed out goes; the binding, if
        // it went through, holds the budget.
        unsafe { crate::budget::release(b, CAUSE) };
        bound.map_err(|_| "a budget did not bind")?;
    }
    // SAFETY: the server has a budget, which lives while the thread does.
    let budget = unsafe { server.as_ref() }
        .sched
        .server()
        .ok_or("no budget")?;
    STALE_BUDGET.store(budget.as_ptr(), Relaxed);
    // SAFETY: the client has a budget, as above.
    let budget = unsafe { client.as_ref() }
        .sched
        .server()
        .ok_or("no budget")?;
    OVERRUN_BUDGET.store(budget.as_ptr(), Relaxed);
    BUDGET_WENT_STALE.store(false, Relaxed);
    Ok(())
}

fn done_budget_demotes(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    match f.slot(t) {
        0 => {
            check(
                BUDGET_WENT_STALE.load(Relaxed),
                "the hook did not leave the budget with no capacity",
            )?;
            let Some(snap) = f.snaps[0] else {
                return Err("the service noted no state");
            };
            check(
                snap.regs[..3] == [0, REQUEST_LEN | told(PRIORITY + 2), REQUEST_WORD],
                "the service was not told the level its client sent at",
            )?;
            check(
                snap.states[2] != Some(State::Ready),
                "the service ran before the thread above its level at `low`",
            )?;
            check(
                shared(f, 0) == 1,
                "the thread above the service at `low` did not run",
            )
        }
        1 => check(
            x[..3] == [0, REQUEST_LEN, REQUEST_WORD],
            "the client did not get its request back",
        ),
        _ => Ok(()),
    }
}

/// The level a budget of the exit tests drops its thread to, and the level
/// of the thread that waits for the CPU below it.
const SPENT_LOW: u8 = 2;
const BELOW_LOW: u8 = 1;

/// The CPU the chain of tests runs on: where the threads of a test start.
fn here() -> u8 {
    arch::cpu::this().index() as u8
}

/// Binds a new budget of `c` ticks in each `t`, which falls to SPENT_LOW and
/// keeps `max` replenishments, to the thread `thread` of the process `p`.
fn bind_budget(
    p: NonNull<Process>,
    thread: NonNull<Thread>,
    c: u64,
    t: u64,
    max: u8,
    cpu: u8,
    notice: Option<(NonNull<Channel>, u64)>,
) -> Result<(), &'static str> {
    let b = crate::budget::create(p, cpu, c, t, SPENT_LOW, max, notice).map_err(|_| "no budget")?;
    let bound = crate::budget::bind(thread, b);
    // SAFETY: the reference `create` handed out goes; the binding, if it
    // went through, holds the budget.
    unsafe { crate::budget::release(b, CAUSE) };
    bound.map_err(|_| "a budget did not bind")
}

/// A thread at PRIORITY + 2 with a budget of 1 ms in each `period` ms
/// spins until the word 1 is set. The budget runs out, and the thread falls
/// to SPENT_LOW, below the thread at PRIORITY, which sets the word 1 and
/// ends; the spinner, back at the CPU at SPENT_LOW, ends with thread_exit
/// (it ends demoted, or replenished when the period is short). The thread at
/// BELOW_LOW waits for the CPU all that time, and runs once the spinner is
/// gone. A kernel whose exit leaves the CPU stuck never gets there, and the
/// run ends by its time limit with this test as the last one named.
fn exit_spent(f: &mut Fixture, period: u64, max: u8) -> Result<(), &'static str> {
    sched_process(f)?;
    let spinner = sched_thread(f, 0, &raw const el0_count_then_exit, PRIORITY + 2, FIFO)?;
    let setter = sched_thread(f, 1, &raw const el0_mark, PRIORITY, FIFO)?;
    let after = sched_thread(f, 2, &raw const el0_mark, BELOW_LOW, FIFO)?;
    set_args(spinner, &[word(0), word(1)]);
    set_args(setter, &[word(1)]);
    set_args(after, &[word(2)]);
    let p = f.processes[0].expect("the test's process");
    let c = timer::frequency() / 1000;
    bind_budget(p, spinner, c, period * c, max, here(), None)?;
    f.ends[0] = true;
    Ok(())
}

/// The budget is spent and its replenishment is far away.
fn start_exit_spent(f: &mut Fixture) -> Result<(), &'static str> {
    exit_spent(f, 1000, 1)
}

/// The queue of replenishments holds more than one, and they come every
/// 3 ms while the thread works.
fn start_exit_pending(f: &mut Fixture) -> Result<(), &'static str> {
    exit_spent(f, 3, 4)
}

fn done_exit_spent(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 2 {
        return Ok(());
    }
    check(
        slot_thread(f, 0).sched.state() == State::Dead,
        "the spinner did not end",
    )?;
    check(
        shared(f, 0) > 0 && shared(f, 1) == 1 && shared(f, 2) == 1,
        "the thread below the spinner did not run after its exit",
    )
}

/// The spent thread has an exit channel, which the thread at BELOW_LOW
/// receives from, and its budget a place for overruns.
fn start_exit_heard(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let h = give(p, Object::Channel(c), Rights::RECEIVE);
    let n = channel::create(p, PRIORITY).map_err(|_| "no channel");
    // A handle that the teardown closes, which ends the cycle of the channel
    // and the place of the budget in it.
    let hn = n
        .as_ref()
        .map_err(|e| *e)
        .and_then(|n| give(p, Object::Channel(*n), Rights::RECEIVE));
    let slot = f
        .handles
        .iter()
        .position(Option::is_none)
        .expect("room for a handle");
    if let Ok(hn) = hn {
        f.handles[slot] = Some((p, Handle(hn)));
    }
    let entry = user_address(&raw const el0_count_then_exit);
    let exit = Some((c, EXIT_LABEL, PRIORITY + 1));
    let spinner = thread::create_with_exit(p, entry, DATA_VA + PAGE, 0, PRIORITY + 2, FIFO, exit)
        .map_err(|_| "no thread with an exit channel");
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let spinner = spinner?;
    f.threads[0] = Some(spinner);
    let setter = sched_thread(f, 1, &raw const el0_mark, PRIORITY, FIFO)?;
    let after = sched_thread(f, 2, &raw const el0_receive, BELOW_LOW, FIFO)?;
    set_args(spinner, &[word(0), word(1)]);
    set_args(setter, &[word(1)]);
    set_args(after, &[h?, 0]);
    let c = timer::frequency() / 1000;
    let n = n?;
    let bound = bind_budget(p, spinner, c, 4 * c, 4, here(), Some((n, 0)));
    // SAFETY: as above, for the channel of the place.
    unsafe { channel::release(n, Rights::NONE, CAUSE) };
    bound?;
    f.ends[0] = true;
    Ok(())
}

/// The same on another CPU, where the spinner, the setter and the thread below
/// the spinner run, with the receiver of the exit channel on CPU 0, which
/// holds the end of the test until the thread below has run: a thread that
/// ends spent on another CPU leaves that CPU free (probe `sporadic-probe`).
/// Ends at once on a machine with one CPU.
fn start_exit_remote(f: &mut Fixture) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let h = give(p, Object::Channel(c), Rights::RECEIVE);
    let entry = user_address(&raw const el0_count_then_exit);
    let exit = Some((c, EXIT_LABEL, PRIORITY + 1));
    let spinner = thread::create_with_exit(p, entry, DATA_VA + PAGE, 0, PRIORITY + 2, FIFO, exit)
        .map_err(|_| "no thread with an exit channel");
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let spinner = spinner?;
    f.threads[0] = Some(spinner);
    let setter = sched_thread(f, 1, &raw const el0_mark_then_exit, PRIORITY, FIFO)?;
    let after = sched_thread(f, 2, &raw const el0_mark_then_exit, BELOW_LOW, FIFO)?;
    let receiver = sched_thread(f, 3, &raw const el0_receive_then_poll, PRIORITY + 8, FIFO)?;
    set_args(spinner, &[word(0), word(1)]);
    set_args(setter, &[word(1)]);
    set_args(after, &[word(2)]);
    set_args(receiver, &[h?, 0]);
    // SAFETY: the thread does not run yet.
    unsafe { (*receiver.as_ptr()).regs.x[20] = word(2) };
    let other = if here() == 0 {
        crate::smp::cpus() as u8 - 1
    } else {
        0
    };
    for t in [spinner, setter, after] {
        thread::set_cpu(t, usize::from(other));
    }
    let c = timer::frequency() / 1000;
    bind_budget(p, spinner, c, 10 * c, 4, other, None)?;
    // The threads on the other CPU make no test call: they end with thread_exit.
    f.ends[0] = true;
    f.ends[1] = true;
    f.ends[2] = true;
    Ok(())
}

// The rings a section owes (qsbr::ring_owed): a program spins on CPU 1 with no
// timer armed, so nothing but a ring brings that CPU into the kernel. A program
// on CPU 0 has the kernel ask for a point of it inside a section. Each test
// ends at once on a machine with one CPU.

/// Set by `owed_ring` when the other CPU passed its point in time.
static OWED_REACHED: AtomicBool = AtomicBool::new(false);

struct OwedNode(core::cell::UnsafeCell<crate::qsbr::Deferred>);

// SAFETY: the node is retired once in a boot, by CPU 0, which frees it itself.
unsafe impl Sync for OwedNode {}

static OWED_NODE: OwedNode = OwedNode(core::cell::UnsafeCell::new(crate::qsbr::Deferred::new()));
static OWED_FREED: AtomicBool = AtomicBool::new(false);

unsafe fn owed_reclaim(_: NonNull<crate::qsbr::Deferred>) {
    OWED_FREED.store(true, Relaxed);
}

fn start_owed(f: &mut Fixture, form: u64) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    OWED_REACHED.store(false, Relaxed);
    sched_process(f)?;
    let spinner = sched_thread(f, 0, &raw const el0_count_then_exit, PRIORITY, FIFO)?;
    let asker = sched_thread(f, 1, &raw const el0_owed_ring, PRIORITY, FIFO)?;
    set_args(spinner, &[word(0), word(1)]);
    set_args(asker, &[form]);
    thread::set_cpu(spinner, usize::from(here() == 0));
    // The spinner makes no test call: it ends with thread_exit.
    f.ends[0] = true;
    Ok(())
}

fn start_owed_retire(f: &mut Fixture) -> Result<(), &'static str> {
    start_owed(f, 0)
}

fn start_owed_wait(f: &mut Fixture) -> Result<(), &'static str> {
    start_owed(f, 1)
}

/// `svc #SVC_OWED_RING`: waits until the spinner counts, then retires an
/// object (x0 = 0) or starts a wait for the spinner's CPU (x0 = 1) inside a
/// section, and passes its own points for a second at most; lets the spinner
/// end.
fn owed_ring(thread: NonNull<Thread>) {
    // SAFETY: the running thread is alive.
    let form = unsafe { thread.as_ref() }.regs.x[0];
    let data = LINEAR_BASE + FIXTURE.lock().data as usize;
    // SAFETY: the page belongs to the test's process and lives until its
    // teardown; the program and the kernel read and write the words atomically.
    let words = unsafe { &*(data as *const [AtomicU64; 2]) };
    let second = timer::frequency();
    let until = timer::now() + 2 * second;
    while words[0].load(Relaxed) == 0 && timer::now() < until {
        core::hint::spin_loop();
    }
    let other = usize::from(here() == 0);
    let running = words[0].load(Relaxed) != 0;
    let until = timer::now() + second;
    crate::qsbr::BREAKING.store(true, Relaxed);
    let reached = if form == 0 {
        {
            let _section = obj::lock();
            // SAFETY: the node is in no list and stays in place for good.
            unsafe { crate::qsbr::retire(NonNull::new_unchecked(OWED_NODE.0.get()), owed_reclaim) };
        }
        while !OWED_FREED.load(Relaxed) && timer::now() < until {
            crate::qsbr::quiesce();
        }
        OWED_FREED.load(Relaxed)
    } else {
        let cpus = 1 << other;
        let epoch = {
            let _section = obj::lock();
            crate::qsbr::begin_wait_in(cpus)
        };
        while !crate::qsbr::passed_in(epoch, cpus) && timer::now() < until {
            crate::qsbr::mark();
        }
        let passed = crate::qsbr::passed_in(epoch, cpus);
        crate::qsbr::end_wait_in();
        passed
    };
    crate::qsbr::BREAKING.store(false, Relaxed);
    OWED_REACHED.store(running && reached, Relaxed);
    words[1].store(1, Relaxed);
}

fn done_owed_ring(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 1 {
        return Ok(());
    }
    check(
        OWED_REACHED.load(Relaxed),
        "a CPU that ran a program did not pass the point a section asked for",
    )
}

/// A thread spins in EL0 on the highest CPU, and one on this CPU waits for
/// its first round: a wait for the set of the highest CPU alone is over only
/// when that CPU was rung. Ends at once on a machine with one CPU.
fn start_wait_highest(f: &mut Fixture) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    sched_process(f)?;
    let spinner = sched_thread(f, 0, &raw const el0_count_then_exit, PRIORITY, FIFO)?;
    thread::set_cpu(spinner, crate::smp::cpus() - 1);
    let waiter = sched_thread(f, 1, &raw const el0_count_until, PRIORITY, FIFO)?;
    set_args(spinner, &[word(0), word(1)]);
    set_args(waiter, &[word(2), word(0)]);
    f.ends[0] = true;
    Ok(())
}

fn done_wait_highest(f: &Fixture, _: &Thread) -> Result<(), &'static str> {
    if f.threads[0].is_none() {
        return Ok(());
    }
    let last = 1 << (crate::smp::cpus() - 1);
    let epoch = crate::qsbr::begin_wait_in(last);
    let until = timer::now() + 2 * timer::frequency();
    while !crate::qsbr::passed_in(epoch, last) && timer::now() < until {
        core::hint::spin_loop();
    }
    let passed = crate::qsbr::passed_in(epoch, last);
    crate::qsbr::end_wait_in();
    // The spinner ends, on the highest CPU.
    set_shared(f, 1, 1);
    check(
        passed,
        "the highest CPU alone did not pass a wait that named it",
    )
}

// Touches of lazy memory from two CPUs (kernel decision lazy, 2026-12-21). Two threads of one
// process run the rounds of el0_lazy_round in step on two CPUs; the page they touch, the call
// the other makes at that moment and the pages that must come out are the `Race` of the test.
// What each proves: no touch is lost (the process lives, no thread stored a failure code), each
// page that has a frame has the one frame of its place in the object and a descriptor that
// shows it (or none where the pages were unmapped), a page of a protected range is read only,
// nobody sees the bytes a frame had before (the allocator holds frames with a pattern, which a
// page must not show), and the quota of the process paid exactly what the same steps made one
// after the other pay (`calls::lazy_reference`): one page for each page that has a frame, its
// tables and the entries of the table of mappings. Ends at once on a machine with one CPU.

/// The pages of the lazy object of a race, and the address its mapping begins at.
const RACE_PAGES: u64 = 1024;
const RACE_VA: usize = 0x400_0000;
/// What the quota of an ended process still holds (measured: 4 pages, the same after every
/// touch the tests of the exit make).
const EXIT_RESIDUE: u64 = 4 * PAGE_SIZE;
/// The frames the allocator holds with a pattern when a race begins.
const RACE_DIRTY: u64 = 700;

/// What one thread of a race does in each round (el0_lazy_round).
struct Role {
    action: u64,
    first: u64,
    stride: u64,
    count: u64,
    tag: u64,
}

const TOUCH: u64 = 0;
const LOAD: u64 = 1;
const UNMAP: u64 = 2;
const PROTECT: u64 = 3;
const COMMIT: u64 = 4;
const EXIT: u64 = 5;

struct Race {
    /// The thread on the other CPU.
    other: Role,
    /// The thread on this CPU.
    here: Role,
    rounds: u64,
    /// The steps of both threads, one after the other, for the reference run.
    script: fn(&mut dyn FnMut(super::calls::LazyOp)),
    /// The pages that must have a frame at the end.
    wants: fn(usize) -> bool,
    /// The pages that must have no descriptor at the end.
    gone: fn(usize) -> bool,
    /// The pages whose descriptor, if there is one, must not allow a store.
    readonly: fn(usize) -> bool,
    /// The race ends the process (the thread on this CPU calls process_exit).
    exits: bool,
    /// The race of touches from this CPU, in the kernel, against the portions of a mem_unmap and
    /// a mem_map of 64 pages on the other (`el0_lazy_cycles`): some touch must meet the busy mapping.
    probe: bool,
}

static RACE_OBJECT: AtomicPtr<memory::Memory> = AtomicPtr::new(core::ptr::null_mut());
/// The bytes the process had paid when the threads began, and what the
/// reference run paid.
static RACE_BASE: AtomicU64 = AtomicU64::new(0);
static RACE_CHARGED: AtomicU64 = AtomicU64::new(0);
/// Set while a start (`race_start`, `start_firing`) runs the calls that clean up (the fixture is
/// held, which the hooks of the cleanup would take again).
static PREPARING: AtomicBool = AtomicBool::new(false);
/// The touches that met a busy mapping and an ended process (`lazy_refused`), the wait before the
/// section of a touch (`lazy_pause`), the process of
/// a probe and the page of the shared words.
static HITS_BUSY: AtomicU64 = AtomicU64::new(0);
static HITS_DEAD: AtomicU64 = AtomicU64::new(0);
static LAZY_PAUSE: AtomicU64 = AtomicU64::new(0);
static PROBE_PROCESS: AtomicPtr<Process> = AtomicPtr::new(core::ptr::null_mut());
static RACE_DATA: AtomicUsize = AtomicUsize::new(0);

/// The wait of the touch of the page `LAZY_PAUSE` holds (0: none) before its section: it sets the
/// word 6, on which the thread that ends the process waits, and goes on when the
/// process has ended, at most 2 s, so that the touch meets the end of its process in every run. The
/// wait takes no lock and reads nothing of the fixture, since touches come from every CPU.
pub fn lazy_pause(process: NonNull<Process>, far: u64) {
    let page = LAZY_PAUSE.load(Relaxed);
    if page != 0 && far & !(PAGE_SIZE - 1) == page {
        race_word(6).store(1, Relaxed);
        let until = timer::now() + 2 * timer::frequency();
        // SAFETY: the thread that faulted holds its process.
        while matches!(unsafe { process.as_ref() }.state(), ProcessState::Alive)
            && timer::now() < until
        {
            core::hint::spin_loop();
        }
    }
}

/// A touch was refused: the mapping was busy with a mem_unmap or mem_map, or the process had ended.
pub fn lazy_refused(busy: bool) {
    let hits = if busy { &HITS_BUSY } else { &HITS_DEAD };
    hits.fetch_add(1, Relaxed);
}

/// Word `i` of the shared page of the race, through the linear map.
fn race_word(i: usize) -> &'static AtomicU64 {
    // SAFETY: the page belongs to the test's process and lives until its teardown; the linear map
    // reaches it, and the programs and the kernel read and write the words atomically.
    unsafe { &*((RACE_DATA.load(Relaxed) as *const AtomicU64).add(i)) }
}

/// `svc #SVC_LAZY_PROBE`: takes the 64 pages of the mapping with the fault of a touch, sets the word
/// 4 for the unmapper on the other CPU, then touches them again and again, each touch in a section
/// of its own, until the unmapper has set the word 3: the touches meet the portions of its mem_unmap
/// and mem_map, which the busy mapping refuses.
fn lazy_probe() {
    let p = NonNull::new(PROBE_PROCESS.load(Relaxed)).expect("the process of the probe");
    let touch_all = || {
        for i in 0..64 {
            {
                let _section = obj::lock();
                process::lazy_fault(p, (RACE_VA + i * PAGE) as u64);
            }
            if HITS_BUSY.load(Relaxed) > 0 {
                race_word(5).store(1, Relaxed);
            }
        }
    };
    touch_all();
    race_word(4).store(1, Relaxed);
    let until = timer::now() + 4 * timer::frequency();
    while race_word(3).load(Relaxed) == 0 {
        if timer::now() > until {
            RACE_LATE.store(true, Relaxed);
            return;
        }
        touch_all();
    }
}

/// Set by `lazy_wait` when the thread on the other CPU did not end in time.
static RACE_LATE: AtomicBool = AtomicBool::new(false);

fn none(_: usize) -> bool {
    false
}

fn race_start(f: &mut Fixture, race: &Race) -> Result<(), &'static str> {
    use super::calls;
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    // A thread of the test before, on the other CPU, may still be ending: its end and the calls
    // that make the objects of this test take the same data, and the calls of the test
    // are made outside the section. Wait until the pools are empty (at most 2 s).
    PREPARING.store(true, Relaxed);
    let until = timer::now() + 2 * timer::frequency();
    while (thread::in_use() != 0 || process::in_use() != 0) && timer::now() < until {
        cleanup::drain();
    }
    PREPARING.store(false, Relaxed);
    RACE_LATE.store(false, Relaxed);
    HITS_BUSY.store(0, Relaxed);
    HITS_DEAD.store(0, Relaxed);
    // The touch of the page the process ends at waits for the end.
    LAZY_PAUSE.store(
        if race.exits {
            (RACE_VA + 40 * PAGE) as u64
        } else {
            0
        },
        Relaxed,
    );
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    RACE_DATA.store(LINEAR_BASE + f.data as usize, Relaxed);
    PROBE_PROCESS.store(p.as_ptr(), Relaxed);
    let (first_entry, second_entry) = if race.probe {
        (&raw const el0_lazy_cycles, &raw const el0_lazy_prober)
    } else {
        (&raw const el0_lazy_round, &raw const el0_lazy_round)
    };
    let other = sched_thread(f, 0, first_entry, PRIORITY, FIFO)?;
    let here_thread = sched_thread(f, 1, second_entry, PRIORITY, FIFO)?;
    PREPARING.store(true, Relaxed);
    let prepared = calls::lazy_reference(RACE_PAGES, RACE_VA, race.script)
        .and_then(|charged| calls::lazy_dirty(RACE_DIRTY).map(|()| charged));
    PREPARING.store(false, Relaxed);
    let charged = prepared?;
    let made = calls::lazy_race_setup(p, here_thread, RACE_PAGES, RACE_VA)?;
    let slot = f
        .handles
        .iter()
        .position(Option::is_none)
        .expect("room for a handle");
    f.handles[slot] = Some((p, made.own));
    RACE_OBJECT.store(made.object.as_ptr(), Relaxed);
    RACE_CHARGED.store(charged, Relaxed);
    RACE_BASE.store(process::quota(p).used(), Relaxed);
    if race.probe {
        set_args(
            other,
            &[
                word(0),
                RACE_VA as u64,
                made.own.0,
                made.memory.0,
                race.rounds,
                64,
            ],
        );
        thread::set_cpu(other, usize::from(here() == 0));
        f.ends[0] = true;
        return Ok(());
    }
    for (t, role, judge) in [
        (other, &race.other, 0),
        (here_thread, &race.here, u64::from(!race.exits)),
    ] {
        set_args(
            t,
            &[
                word(0),
                RACE_VA as u64,
                made.own.0,
                made.memory.0,
                role.action,
                race.rounds,
                role.first,
                role.stride,
                role.count,
                role.tag,
                judge,
            ],
        );
    }
    thread::set_cpu(other, usize::from(here() == 0));
    f.ends[0] = true;
    if race.exits {
        f.ends[1] = true;
        let judge = spawn(f, 2, &raw const el0_lazy_judge, 0)?;
        sched::set_priority(judge, JUDGE, FIFO, false).map_err(|_| "no judge")?;
    }
    Ok(())
}

/// `svc #SVC_LAZY_WAIT`: waits until the thread in slot 0, which runs on the
/// other CPU, has ended and the cleanup queue is empty (a process that ended
/// is torn down by then), at most 4 s.
fn lazy_wait() {
    let thread = FIXTURE.lock().threads[0];
    let Some(thread) = thread else { return };
    let until = timer::now() + 4 * timer::frequency();
    loop {
        // SAFETY: the test holds a reference to its thread.
        let ended = unsafe { thread.as_ref() }.sched.state() == State::Dead;
        // The queue is read in a section: the other CPU changes it in its own.
        let queued = {
            let _section = obj::lock();
            cleanup::len()
        };
        if ended && queued == 0 {
            return;
        }
        if timer::now() > until {
            RACE_LATE.store(true, Relaxed);
            return;
        }
        crate::qsbr::mark();
        core::hint::spin_loop();
    }
}

fn race_done(f: &Fixture, t: &Thread, race: &Race) -> Result<(), &'static str> {
    if f.threads[0].is_none() || f.slot(t) != if race.exits { 2 } else { 1 } {
        return Ok(());
    }
    let p = f.processes[0].expect("the test's process");
    // The shared page goes with the process that ended: its frame is free, and another use of
    // it may have written it, so a test of an exit reads no word of it.
    let failure = if race.exits { 0 } else { shared(f, 1) };
    if failure != 0 {
        kprintln!("a thread of the race stored the failure code {failure}");
        return Err(
            "a thread of the race failed: its wait ran out, it read stale bytes or lost a store, or a call failed",
        );
    }
    check(
        !RACE_LATE.load(Relaxed),
        "the thread on the other CPU, or the cleanup, did not end",
    )?;
    LAZY_PAUSE.store(0, Relaxed);
    if race.probe {
        kprintln!(
            "touches that met a busy mapping: {}",
            HITS_BUSY.load(Relaxed)
        );
        check(
            HITS_BUSY.load(Relaxed) > 0,
            "no touch met a mapping busy with mem_unmap or mem_map: the race did not happen",
        )?;
    }
    if race.exits {
        kprintln!(
            "touches that met the ended process: {}",
            HITS_DEAD.load(Relaxed)
        );
        // Every page and table the touches took was charged to the quota of the process,
        // and the teardown gives each back: what stays is the same for every delay.
        check(
            process::quota(p).used() <= EXIT_RESIDUE,
            "a page or a table that a touch took as the process ended was not given back",
        )?;
        check(
            HITS_DEAD.load(Relaxed) > 0,
            "no touch met the ended process within 2 s: the race did not happen",
        )?;
        return check(
            matches!(state(f, 0), ProcessState::Exited { code: 0 }),
            "the process did not end with its exit",
        );
    }
    check(
        matches!(state(f, 0), ProcessState::Alive),
        "a touch was lost: a thread of the process faulted and the process ended",
    )?;
    let object = NonNull::new(RACE_OBJECT.load(Relaxed)).expect("the object of the race");
    let mut frames = 0;
    for i in 0..RACE_PAGES as usize {
        let frame = {
            let _section = obj::lock();
            memory::lazy_frame(object, i)
        };
        let shown = process::translate(p, RACE_VA + i * PAGE);
        check(
            (frame != 0) == (race.wants)(i),
            "a page has a frame it should not have, or lacks the one it should have",
        )?;
        frames += u64::from(frame != 0);
        match shown {
            Some((pa, descriptor)) => {
                check(
                    frame != 0 && pa == frame,
                    "a page shows a frame other than the one of its place in the object",
                )?;
                check(!(race.gone)(i), "a page that was unmapped is mapped")?;
                check(
                    !(race.readonly)(i) || descriptor & (1 << 7) != 0,
                    "a page of a protected range allows a store",
                )?;
            }
            None => check(
                frame == 0 || !(race.wants)(i) || (race.gone)(i),
                "a touched page has no descriptor",
            )?,
        }
    }
    check(
        memory::info(object).pages == frames,
        "the object counts other pages than the ones that have a frame",
    )?;
    let paid = process::quota(p).used() - RACE_BASE.load(Relaxed);
    if paid != RACE_CHARGED.load(Relaxed) {
        kprintln!(
            "the race paid {paid} bytes, the same steps one after the other {}",
            RACE_CHARGED.load(Relaxed)
        );
        // What was charged past the steps goes back, so that the teardown of the test finds a
        // quota that adds up.
        if paid > RACE_CHARGED.load(Relaxed) {
            process::refund(p, paid - RACE_CHARGED.load(Relaxed));
        }
        return Err("the quota paid other than the same steps one after the other");
    }
    Ok(())
}

macro_rules! race_test {
    ($start:ident, $done:ident, $race:expr) => {
        fn $start(f: &mut Fixture) -> Result<(), &'static str> {
            race_start(f, &$race)
        }
        fn $done(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
            race_done(f, t, &$race)
        }
    };
}

use super::calls::LazyOp;

/// Both threads touch page 1 + r in round r, a store after a load.
const RACE_SAME: Race = Race {
    other: Role {
        action: TOUCH,
        first: 1,
        stride: 1,
        count: 1,
        tag: 1,
    },
    here: Role {
        action: TOUCH,
        first: 1,
        stride: 1,
        count: 1,
        tag: 2,
    },
    rounds: 64,
    script: |each| (1..65).for_each(|i| each(LazyOp::Touch(i))),
    wants: |i| (1..65).contains(&i),
    gone: none,
    readonly: none,
    exits: false,
    probe: false,
};
race_test!(start_race_same, done_race_same, RACE_SAME);

/// One thread touches page 480 + 2r and the other 481 + 2r: the pair of
/// round 16 are the last page of a table of 512 pages and the first of the next.
const RACE_NEIGHBOURS: Race = Race {
    other: Role {
        action: TOUCH,
        first: 480,
        stride: 2,
        count: 1,
        tag: 1,
    },
    here: Role {
        action: TOUCH,
        first: 481,
        stride: 2,
        count: 1,
        tag: 2,
    },
    rounds: 64,
    script: |each| (480..608).for_each(|i| each(LazyOp::Touch(i))),
    wants: |i| (480..608).contains(&i),
    gone: none,
    readonly: none,
    exits: false,
    probe: false,
};
race_test!(start_race_neighbours, done_race_neighbours, RACE_NEIGHBOURS);

/// One thread touches page 2r + 1 while the other unmaps page 2r: the
/// mapping is cut around the page the first one touches.
const RACE_UNMAP: Race = Race {
    other: Role {
        action: TOUCH,
        first: 1,
        stride: 2,
        count: 1,
        tag: 1,
    },
    here: Role {
        action: UNMAP,
        first: 0,
        stride: 2,
        count: 1,
        tag: 0,
    },
    rounds: 32,
    script: |each| {
        for r in 0..32 {
            each(LazyOp::Touch(2 * r + 1));
            each(LazyOp::Unmap(2 * r, 1));
        }
    },
    wants: |i| i < 64 && i % 2 == 1,
    gone: |i| i < 64 && i % 2 == 0,
    readonly: none,
    exits: false,
    probe: false,
};
race_test!(start_race_unmap, done_race_unmap, RACE_UNMAP);

/// One thread loads the 64 pages that the other protects to Read in round r: 4 portions
/// of mem_protect (process::maps::PORTION), so that a load comes between two of them.
const RACE_PROTECT: Race = Race {
    other: Role {
        action: LOAD,
        first: 0,
        stride: 64,
        count: 64,
        tag: 1,
    },
    here: Role {
        action: PROTECT,
        first: 0,
        stride: 64,
        count: 64,
        tag: 0,
    },
    rounds: 16,
    script: |each| {
        for r in 0..16 {
            (64 * r..64 * r + 64).for_each(|i| each(LazyOp::Touch(i)));
            each(LazyOp::Protect(64 * r, 64));
        }
    },
    wants: |i| i < 1024,
    gone: none,
    readonly: |i| i < 1024,
    exits: false,
    probe: false,
};
race_test!(start_race_protect, done_race_protect, RACE_PROTECT);

/// One thread touches the 8 pages that the other commits in round r.
const RACE_COMMIT: Race = Race {
    other: Role {
        action: TOUCH,
        first: 0,
        stride: 8,
        count: 8,
        tag: 1,
    },
    here: Role {
        action: COMMIT,
        first: 0,
        stride: 8,
        count: 8,
        tag: 0,
    },
    rounds: 32,
    script: |each| {
        for r in 0..32 {
            (8 * r..8 * r + 8).for_each(|i| each(LazyOp::Touch(i)));
            each(LazyOp::Commit(8 * r, 8));
        }
    },
    wants: |i| i < 256,
    gone: none,
    readonly: none,
    exits: false,
    probe: false,
};
race_test!(start_race_commit, done_race_commit, RACE_COMMIT);

/// The unmapper on the other CPU unmaps and maps again the first 64 pages 8 times (4 portions of
/// mem_unmap and of mem_map each), the last time only unmaps; this CPU touches them from the kernel,
/// each touch in a section of its own. A touch of a page in the mapping a portion works on must be
/// refused, and none may leave a descriptor in the range the last mem_unmap emptied.
const RACE_PROBE: Race = Race {
    other: Role {
        action: 0,
        first: 0,
        stride: 0,
        count: 0,
        tag: 0,
    },
    here: Role {
        action: 0,
        first: 0,
        stride: 0,
        count: 0,
        tag: 0,
    },
    rounds: 8,
    script: |each| {
        (0..64).for_each(|i| each(LazyOp::Touch(i)));
        each(LazyOp::Unmap(0, 64));
    },
    wants: |i| i < 64,
    gone: |i| i < 64,
    readonly: none,
    exits: false,
    probe: true,
};
race_test!(start_race_probe, done_race_probe, RACE_PROBE);

/// One thread touches page r in round r; in round 40 the other, after
/// a delay of `$delay` turns of a loop, ends the process.
macro_rules! race_exit {
    ($name:ident, $delay:expr) => {
        const $name: Race = Race {
            other: Role {
                action: TOUCH,
                first: 0,
                stride: 1,
                count: 1,
                tag: 1,
            },
            here: Role {
                action: EXIT,
                first: 40,
                stride: 0,
                count: $delay,
                tag: 0,
            },
            rounds: 400,
            script: |_| {},
            wants: none,
            gone: none,
            readonly: none,
            exits: true,
            probe: false,
        };
    };
}
race_exit!(RACE_EXIT_0, 0);
race_exit!(RACE_EXIT_1, 300);
race_exit!(RACE_EXIT_2, 1_000);
race_exit!(RACE_EXIT_3, 3_000);
race_test!(start_race_exit_0, done_race_exit_0, RACE_EXIT_0);
race_test!(start_race_exit_1, done_race_exit_1, RACE_EXIT_1);
race_test!(start_race_exit_2, done_race_exit_2, RACE_EXIT_2);
race_test!(start_race_exit_3, done_race_exit_3, RACE_EXIT_3);

/// The count of the takes of `OBJ` (`obj::takes`) is this CPU's, whatever
/// the other CPUs take meanwhile. A thread on another CPU takes `OBJ` over and
/// over (`svc #SVC_TAKE`); the thread of the test on this CPU reads the count,
/// takes one section, spins about 1 ms outside it and reads the count again
/// (`takes_alone`): the difference is 1. Ends at once on a machine with one CPU.
fn start_takes_alone(f: &mut Fixture) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    TAKES_ALONE.store(0, Relaxed);
    TAKEN.store(0, Relaxed);
    sched_process(f)?;
    let looper = sched_thread(f, 0, &raw const el0_take_loop, PRIORITY, FIFO)?;
    let judge = sched_thread(f, 1, &raw const el0_takes_alone, PRIORITY, FIFO)?;
    set_args(looper, &[word(0), word(1)]);
    set_args(judge, &[word(0), word(1), timer::frequency() / 200]);
    let other = usize::from(here() == 0);
    thread::set_cpu(looper, other);
    f.ends[0] = true;
    Ok(())
}

/// What `takes_alone` found: 0 not run, 1 the difference was 1, 2 it was not.
static TAKES_ALONE: AtomicU8 = AtomicU8::new(0);

/// How many times `svc #SVC_TAKE` took `OBJ`.
static TAKEN: AtomicU64 = AtomicU64::new(0);

/// `svc #SVC_TAKES_ALONE`: waits until the thread on the other CPU has begun
/// to take `OBJ`, then counts this CPU's takes around one section and a spin
/// of about 1 ms, in which the other CPU takes it many times.
fn takes_alone() {
    let begun = timer::now();
    // The host may hold the other CPU back for a while.
    let limit = 10 * timer::frequency();
    while TAKEN.load(Relaxed) == 0 {
        if timer::now().wrapping_sub(begun) > limit {
            TAKES_ALONE.store(2, Relaxed);
            return;
        }
    }
    let before = obj::takes();
    drop(obj::lock());
    let from = timer::now();
    while timer::now().wrapping_sub(from) < timer::frequency() / 1000 {}
    let one = obj::takes().wrapping_sub(before) == 1;
    TAKES_ALONE.store(if one { 1 } else { 2 }, Relaxed);
}

/// A thread on another CPU ends its process with process_exit while a new
/// level that this CPU asked of it is still on its way. The stage Threads of
/// the process then meets the thread a second time, since the thread is not
/// the first of the list (a thread that never starts stands before it), and
/// the command EXIT must keep the kernel's reference that the first end left
/// to it: otherwise the thread and its process stay for good, which the end
/// of the test sees (`settle`). The portion of the stage waits, after the
/// poll for an interrupt, until the command and the mark of this CPU are
/// out (`portion_pause`). Ends at once on a machine with one CPU.
fn start_exit_command(f: &mut Fixture) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    let leaver = sched_thread(f, 0, &raw const el0_wait_then_exit, PRIORITY, FIFO)?;
    set_args(leaver, &[word(0)]);
    thread::set_cpu(leaver, usize::from(here() == 0));
    let first = thread::create(p, TEXT_VA, DATA_VA + PAGE, 0, PRIORITY, FIFO)
        .map_err(|_| "no second thread")?;
    f.crowd[0] = Some(first);
    spawn(f, 1, &raw const el0_exit_ask, 0)?;
    EXIT_GO.store(LINEAR_BASE + f.data as usize, Relaxed);
    f.ends[0] = true;
    Ok(())
}

/// The shared word the leaver watches, through the linear map.
static EXIT_GO: AtomicUsize = AtomicUsize::new(0);
/// The next portion of cleanup of the other CPU waits while it is set.
static PORTION_PAUSE: AtomicBool = AtomicBool::new(false);

/// `svc #SVC_EXIT_ASK`: asks for a new level of the leaver, whose command
/// goes out on this CPU's way to EL0, and holds this CPU until the leaver
/// ended its process.
fn exit_ask() {
    let leaver = FIXTURE.lock().threads[0].expect("the leaver");
    // SAFETY: the word is in the page of the leaver's process, which the
    // linear map reaches; the leaver reads it.
    let go = unsafe { &*(EXIT_GO.load(Relaxed) as *const AtomicU64) };
    PORTION_PAUSE.store(true, Relaxed);
    {
        let _section = obj::lock();
        sched::set_priority(leaver, PRIORITY + 1, FIFO, false).expect("the leaver lives");
    }
    go.store(1, Relaxed);
    let until = timer::now() + 10 * timer::frequency();
    while timer::now() < until {
        let _section = obj::lock();
        // SAFETY: the test holds the thread.
        if unsafe { leaver.as_ref() }.sched.state() == State::Dead {
            break;
        }
    }
}

/// Before the work of a portion of cleanup: in the test of `exit_ask` the
/// portion of the other CPU waits for the judge's next call.
pub fn portion_pause() {
    if PORTION_PAUSE.load(Relaxed) && here() != 0 {
        let until = timer::now() + 10 * timer::frequency();
        while PORTION_PAUSE.load(Relaxed) && timer::now() < until {
            core::hint::spin_loop();
        }
    }
}

fn done_exit_command(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 1 {
        return Ok(());
    }
    PORTION_PAUSE.store(false, Relaxed);
    check(
        slot_thread(f, 0).sched.state() == State::Dead,
        "the thread did not end its process",
    )
}

/// The writer of the test of the log's wake (el0_log_writer) loops on debug_write on the
/// other CPU, one record each time the word 0 of the shared page is set, and the judge on
/// this CPU, in `svc #SVC_LOG_RACE`, is the listener: many armings in a row, each with a
/// record the writer races against it (one in ten waits for it), and each must give exactly
/// one notification. Ends at
/// once on a machine with one CPU.
fn start_log_race(f: &mut Fixture) -> Result<(), &'static str> {
    if crate::smp::cpus() < 2 {
        return Err(super::NEEDS_TWO_CPUS);
    }
    LOG_RACE.store(0, Relaxed);
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    let h = process::insert_handle(p, Object::Resource, Rights::DEBUG)
        .map_err(|_| "a handle did not go in")?;
    let slot = f
        .handles
        .iter()
        .position(Option::is_none)
        .expect("room for a handle");
    f.handles[slot] = Some((p, h));
    let writer = sched_thread(f, 0, &raw const el0_log_writer, PRIORITY, FIFO)?;
    let _judge = sched_thread(f, 1, &raw const el0_log_judge, PRIORITY, FIFO)?;
    set_args(writer, &[word(0), h.0]);
    thread::set_cpu(writer, usize::from(here() == 0));
    LOG_RACE_GO.store(LINEAR_BASE + f.data as usize, Relaxed);
    f.ends[0] = true;
    Ok(())
}

/// What `log_race` found: 0 not run, 1 no wake lost and none doubled, 2 otherwise.
static LOG_RACE: AtomicU8 = AtomicU8::new(0);

/// The shared word the writer watches, through the linear map.
static LOG_RACE_GO: AtomicUsize = AtomicUsize::new(0);

/// `svc #SVC_LOG_RACE`: the listener of `start_log_race`.
fn log_race() {
    // SAFETY: the word is in the page of the test's process, which the linear map reaches;
    // the writer reads it from EL0 and the listener sets it, both atomically.
    let go = unsafe { &*(LOG_RACE_GO.load(Relaxed) as *const AtomicU64) };
    // SAFETY: as above; word 1 of the page, where the writer counts its records.
    let written = unsafe { &*((LOG_RACE_GO.load(Relaxed) + 8) as *const AtomicU64) };
    written.store(0, Relaxed);
    let ok = super::calls::log_race_listener(go, written, 300);
    go.store(2, Relaxed);
    LOG_RACE.store(if ok.is_ok() { 1 } else { 2 }, Relaxed);
    if let Err(e) = ok {
        kprintln!("log race: {e}");
    }
}

fn done_log_race(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.threads[0].is_none() || f.slot(t) != 1 {
        return Ok(());
    }
    check(
        LOG_RACE.load(Relaxed) == 1,
        "a record that raced an arming was lost, or gave two notifications",
    )
}

fn done_takes_alone(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.threads[0].is_none() || f.slot(t) != 1 {
        return Ok(());
    }
    check(
        TAKES_ALONE.load(Relaxed) == 1,
        "the count of takes was not this CPU's alone",
    )
}

fn done_exit_remote(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.threads[0].is_none() || f.slot(t) != 3 {
        return Ok(());
    }
    check(
        slot_thread(f, 0).sched.state() == State::Dead && shared(f, 2) == 1,
        "the thread below the spinner did not run after its exit",
    )?;
    check(
        t.regs.x[0] == 0,
        "the end of the spent thread was not heard",
    )
}

/// A thread at PRIORITY + 8 with a budget of 1 ms in each 4 ms counts until
/// the word 3 is set. Its budget runs out and it falls to SPENT_LOW; the
/// thread at PRIORITY then raises the spent thread's base to 31 (its event of
/// replenishment stood at PRIORITY + 8) and wakes the third thread, which
/// works at 31 and yields until the count of the spent one moves: it moves
/// once the replenishment comes, which a firing at the level of the event
/// takes up before the thread at 31 (a firing runs at its level, and an
/// event that stayed at PRIORITY + 8 would wait for the thread at 31 to
/// give the CPU up, which it does not). The third thread gives up when
/// the counter reaches its limit, 0.5 s on, a bound for a kernel that
/// starves the replenishment, and fails the test.
fn start_raised_base(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let p = f.processes[0].expect("the test's process");
    let spent = sched_thread(f, 0, &raw const el0_count_until, PRIORITY + 8, FIFO)?;
    let raiser = sched_thread(
        f,
        1,
        &raw const el0_set_priority_then_notify,
        PRIORITY,
        FIFO,
    )?;
    let watcher = sched_thread(f, 2, &raw const el0_receive_then_watch, 31, FIFO)?;
    let channel = own_channel(p, Rights::RECEIVE | Rights::NOTIFY)?;
    let handle = give_thread(f, spent)?;
    set_args(spent, &[word(0), word(3)]);
    set_args(raiser, &[handle, 31, 1, channel]);
    set_args(watcher, &[channel, 0]);
    // SAFETY: the thread does not run yet.
    unsafe {
        let x = &mut (*watcher.as_ptr()).regs.x;
        x[20] = word(0);
        x[21] = word(2);
        x[22] = timer::now() + timer::frequency() / 2;
        x[23] = word(3);
    }
    let c = timer::frequency() / 1000;
    bind_budget(p, spent, c, 4 * c, 1, here(), None)
}

fn done_raised_base(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 2 {
        return Ok(());
    }
    check(
        shared(f, 2) == 1,
        "the replenishment of a spent budget whose thread raised its base was starved",
    )
}

/// A process kills another whose thread is spent: the thread at
/// PRIORITY + 2, with a budget of 1 ms, falls to SPENT_LOW; the killer at
/// PRIORITY then kills its process and ends; the judge at BELOW_LOW runs
/// when the CPU is free.
fn start_kill_spent(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let spinner = sched_thread(f, 0, &raw const el0_count_then_exit, PRIORITY + 2, FIFO)?;
    set_args(spinner, &[word(0), word(1)]);
    let p = f.processes[0].expect("the test's process");
    let c = timer::frequency() / 1000;
    bind_budget(p, spinner, c, 1000 * c, 1, here(), None)?;
    let q = new_process(f, 1)?;
    let target = give(q, Object::Process(p), Rights::MANAGE)?;
    let killer = thread::create(
        q,
        user_address(&raw const el0_kill),
        DATA_VA + PAGE,
        0,
        PRIORITY,
        FIFO,
    )
    .map_err(|_| "no killer")?;
    f.threads[1] = Some(killer);
    set_args(killer, &[target]);
    let after = thread::create(
        q,
        user_address(&raw const el0_done_at_once),
        DATA_VA + PAGE,
        0,
        BELOW_LOW,
        FIFO,
    )
    .map_err(|_| "no judge")?;
    f.threads[2] = Some(after);
    f.ends[0] = true;
    Ok(())
}

fn done_exit_heard(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 2 {
        return Ok(());
    }
    check(
        t.regs.x[0] == 0,
        "the end of the spent thread was not heard",
    )
}

fn done_kill_spent(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) != 2 {
        return Ok(());
    }
    check(
        slot_thread(f, 0).sched.state() == State::Dead,
        "the spinner did not end",
    )
}

/// The fast path gives way to a pending interrupt (spec 6.4, 8.1): a
/// service at 12 waits; a client at 10 of another process sends once the
/// timer's interrupt is pending (`svc #SVC_PENDING`). The kernel handles
/// the interrupt on its way out of the client's call, before the service
/// runs: the thread that ran last at the interrupt is the client.
fn start_pending_interrupt(f: &mut Fixture) -> Result<(), &'static str> {
    let server = spawn(f, 0, &raw const el0_receive, 0)?;
    let client = spawn(f, 1, &raw const el0_pending_send, 0)?;
    sched::set_priority(server, PRIORITY + 2, FIFO, false).map_err(|_| "no priority")?;
    let [p, q] = [0, 1].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(p, Rights::RECEIVE, q, Rights::SEND)?;
    set_args(server, &[requests, 0]);
    set_args(client, &[send, REQUEST_LEN, REQUEST_WORD]);
    f.ends[1] = true;
    Ok(())
}

fn done_pending_interrupt(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    let x = &t.regs.x;
    check(
        x[0] == 0 && x[1..3] == [REQUEST_LEN | told(PRIORITY), REQUEST_WORD],
        "the service did not take the request at its client's level",
    )?;
    check(
        f.interrupted == f.threads[1] && FAST_PATH_HITS.load(Relaxed) == 0,
        "the service ran before the pending interrupt was handled",
    )
}

/// Where the measuring program leaves its times: on its data page, past
/// the pattern.
const TIMES_VA: usize = DATA_VA + 0x900;

/// Spec 15.3: the round trip of a request is measured in counter ticks,
/// under -icount one instruction each. A client at 10 of one process times
/// ROUNDS rounds of each row: an empty call; a yield to a thread of a third
/// process at its level and back, two switches; and, once it killed that
/// process, a request of 8 bytes that a service at 11 of a second process
/// answers in kind: on the fast path, with the fast path off, of 1024
/// bytes, and with four handles each way. The judge prints the average of
/// each row less an empty round, a switch as half a yield, and the longest
/// round of each; the numbers fail nothing, but each round of the fast row
/// took the fast path.
fn start_round_trips(f: &mut Fixture) -> Result<(), &'static str> {
    let client = spawn(f, 0, &raw const el0_measure, 0)?;
    let server = spawn(f, 1, &raw const el0_serve_loop, 0)?;
    spawn(f, 2, &raw const el0_yield_loop, 0)?;
    sched::set_priority(server, PRIORITY + 1, FIFO, false).map_err(|_| "no priority")?;
    let [p, q, r] = [0, 1, 2].map(|i| f.processes[i].expect("a process of the test"));
    let [requests, send] = shared_channel(q, Rights::RECEIVE, p, Rights::SEND)?;
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let moved = [(); 4].map(|()| give(p, Object::Channel(c), Rights::TRANSFER));
    // SAFETY: the reference `create` handed out goes; the handles that went
    // in hold the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    let [a, b, d, e] = moved;
    buffer_with(client, p, &[a?, b?, d?, e?])?;
    thread::give_buffer(server, BUFFER_VA).map_err(|_| "no message buffer")?;
    let partner = give(p, Object::Process(r), Rights::MANAGE)?;
    let handles = REQUEST_LEN | 4 << HANDLES_SHIFT;
    set_args(client, &[send, partner, ROUNDS, TIMES_VA as u64, handles]);
    set_args(server, &[requests]);
    f.data = process::translate(p, DATA_VA).ok_or("no data page")?.0;
    f.ends = [false, true, true, false];
    Ok(())
}

fn done_round_trips(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(t.regs.x[0] == 0, "a call of the measurement failed")?;
    let first = (TIMES_VA - DATA_VA) / 8;
    let word = |i: usize| shared(f, first + i);
    // Rows: an empty round, null, a yield both ways, fast, slow, buffer,
    // handles; each a sum and the longest round.
    let empty = word(0) / ROUNDS;
    let average = |row: usize| (word(2 * row) / ROUNDS).saturating_sub(empty);
    let longest = |row: usize| word(2 * row + 1).saturating_sub(empty);
    kprintln!(
        "ipc round trip ticks: null={} switch={} fast={} slow={} buffer={} handles={}",
        average(1),
        average(2) / 2,
        average(3),
        average(4),
        average(5),
        average(6)
    );
    kprintln!(
        "ipc round trip longest ticks: null={} switch={} fast={} slow={} buffer={} handles={}",
        longest(1),
        longest(2) / 2,
        longest(3),
        longest(4),
        longest(5),
        longest(6)
    );
    check(
        FAST_PATH_HITS.load(Relaxed) == ROUNDS,
        "a round of the fast row did not take the fast path",
    )
}

/// A long call yields to an interrupt that comes in the middle of its
/// portions (spec 7.7): a thread at EL0 makes mem_create of LONG_PAGES
/// pages, mem_map of them RW into its own process, mem_protect to R and
/// mem_unmap (el0_long_calls), while the test's alarm fires every
/// LONG_PERIOD_NS. Each of the four calls lets a timer interrupt in between
/// two of its portions, which finds the call's progress in the thread
/// (thread::long), and no interrupt waits as long as a period for the
/// portion it came in. Only -icount makes the moments the alarm fires fall
/// in the same places of the calls on every run.
fn start_long_calls(f: &mut Fixture) -> Result<(), &'static str> {
    let quota = QUOTA + (LONG_PAGES * PAGE) as u64;
    let p = process::create_root(quota, HANDLE_LIMIT, CEILING).map_err(|_| "no process")?;
    let p = with_programs(f, 0, p)?;
    let t = new_thread(f, 0, p, DATA_VA, &raw const el0_long_calls, 0)?;
    let own = give_kept(f, Object::Process(p))?;
    set_args(t, &[(LONG_PAGES * PAGE) as u64, own, LONG_VA as u64]);
    let period = timer::clock().ns_to_ticks(LONG_PERIOD_NS);
    let first = timer::now() + period;
    alarm(f, p, Some(first))?;
    f.rearm = Some(period);
    Ok(())
}

/// The four calls of el0_long_calls passed, each let an interrupt in
/// between its portions, and none waited a period (spec 7.7).
fn done_long_calls(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    check(
        t.regs.x[20..25] == [0; 5],
        "a long call of the program failed",
    )?;
    let calls = [
        Call::MemCreate,
        Call::MemMap,
        Call::MemProtect,
        Call::MemUnmap,
    ];
    check(
        calls.iter().all(|c| f.cut & 1 << c.number() != 0),
        "a long call let no interrupt in between its portions",
    )?;
    check(
        f.rearm.is_some_and(|period| f.waited < period),
        "an interrupt waited as long as a period for a long call",
    )
}

// Interrupt bindings (spec 9).

/// The lines the tests bind: shared lines with no device behind them in
/// QEMU `virt`.
const LINE: u32 = 40;
const OTHER_LINE: u32 = 41;
/// The priority of the slots of the tests' bindings.
const DRIVER: u8 = 50;

/// A handle to `object` with `rights` in the table of the test's process,
/// which the teardown closes.
fn keep(f: &mut Fixture, object: Object, rights: Rights) -> Result<u64, &'static str> {
    let p = f.processes[0].expect("the test's process");
    let h = process::insert_handle(p, object, rights).map_err(|_| "a handle did not go in")?;
    let slot = f
        .handles
        .iter()
        .position(Option::is_none)
        .expect("room for a handle");
    f.handles[slot] = Some((p, h));
    Ok(h.0)
}

/// A channel of the test's process at PRIORITY and a handle to it with
/// RECEIVE and NOTIFY, which the teardown closes.
fn kept_channel(f: &mut Fixture) -> Result<(NonNull<Channel>, u64), &'static str> {
    let p = f.processes[0].expect("the test's process");
    let c = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let h = keep(f, Object::Channel(c), Rights::RECEIVE | Rights::NOTIFY);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(c, Rights::NONE, CAUSE) };
    Ok((c, h?))
}

/// A level-triggered binding of `line` to `c` that the test's process pays
/// for, its slot at DRIVER, with a handle the teardown closes.
fn kept_binding(f: &mut Fixture, c: NonNull<Channel>, line: u32) -> Result<(), &'static str> {
    let p = f.processes[0].expect("the test's process");
    let b = irq::bind(p, c, 0, line, DRIVER, false, 0).map_err(|_| "no binding")?;
    let h = keep(f, Object::Irq(b), OWNER_RIGHTS);
    // SAFETY: the reference `bind` handed out goes; the handle, if it went
    // in, holds the binding.
    unsafe { irq::release_handle(b, CAUSE) };
    h.map(drop)
}

/// A second line of the same priority reaches the CPU only after the EOI
/// of the first (GICv2 running priority), so the way out of the kernel
/// polls again before it begins a portion of cleanup (sched::exit_loop).
/// With the teardown of a child with threads queued above the judge and
/// two bound lines pending, both interrupts come before the first portion:
/// none begins with an interrupt pending, and both lines are masked by the
/// time the judge runs.
fn start_two_lines(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    sched_thread(f, 0, &raw const el0_done_at_once, PRIORITY, FIFO)?;
    let (c, _) = kept_channel(f)?;
    kept_binding(f, c, LINE)?;
    kept_binding(f, c, OTHER_LINE)?;
    let child = child_with_threads()?;
    // SAFETY: the test holds a reference to the child, which goes after
    // the end took its own: the teardown waits in the queue above the
    // judge.
    unsafe {
        process::end(child, ProcessState::Killed, PRIORITY + 10);
        process::release(child, PRIORITY + 10);
    }
    gic::set_pending(LINE);
    gic::set_pending(OTHER_LINE);
    cleanup::take_late();
    Ok(())
}

fn done_two_lines(_: &Fixture, _: &Thread) -> Result<(), &'static str> {
    check(
        !cleanup::take_late(),
        "a portion began while the second line was pending",
    )?;
    check(
        cleanup::len() == 0,
        "the judge ran before the teardown ended",
    )?;
    let delivered = [LINE, OTHER_LINE]
        .iter()
        .all(|&l| !gic::is_enabled(l) && irq::bound(l).is_some_and(|b| irq::info(b).masked));
    check(delivered, "a pending line was not delivered")
}

/// The path of an interrupt of a bound line to its driver (spec 15.3),
/// under -icount: the driver in slot 0 waits in receive at DRIVER, a
/// thread of another process in slot 1 below it makes the line pending,
/// the kernel notes the counter there (svc #SVC_PEND), and the driver's
/// first instruction after receive reads it again. No timer is armed. A
/// thread of that process that never runs measures besides, each in its
/// worst case: irq_bind with its checks, whose pool of bindings takes a
/// page, and irq_ack of a masked line, here; the portion of a binding
/// that goes, in svc #SVC_PEND (`pend`). The judge prints `interrupt path
/// ticks: driver=… bind=… ack=… portion=…`.
fn start_interrupt_path(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    let driver = sched_thread(f, 0, &raw const el0_receive_then_count, DRIVER, FIFO)?;
    let (c, h) = kept_channel(f)?;
    kept_binding(f, c, LINE)?;
    set_args(driver, &[h, 0]);
    spawn(f, 1, &raw const el0_pend, u64::from(LINE))?;
    let p = f.processes[1].expect("the process of slot 1");
    let aux =
        thread::create(p, TEXT_VA, DATA_VA + PAGE, 0, PRIORITY, FIFO).map_err(|_| "no thread")?;
    f.crowd[0] = Some(aux);
    let r = process::insert_handle(p, Object::Resource, Rights::DEVICE)
        .map_err(|_| "a handle did not go in")?;
    let other = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let ch = process::insert_handle(p, Object::Channel(other), Rights::RECEIVE | Rights::NOTIFY);
    // SAFETY: the reference `create` handed out goes; the handle, if it
    // went in, holds the channel.
    unsafe { channel::release(other, Rights::NONE, CAUSE) };
    let ch = ch.map_err(|_| "a handle did not go in")?;
    let bind = [r.0, OTHER_LINE.into(), ch.0, DRIVER.into(), 0, 0];
    let start = timer::now();
    let made = call(aux, Call::IrqBind.number(), &bind);
    f.measured[0] = timer::now() - start;
    let b = Handle(made.map_err(|_| "irq_bind failed")?);
    gic::set_pending(OTHER_LINE);
    let ack = (0..1000)
        .find_map(|_| gic::acknowledge())
        .ok_or("the line's interrupt did not arrive")?;
    crate::interrupt::handle(ack);
    let start = timer::now();
    let acked = call(aux, Call::IrqAck.number(), &[b.0]);
    f.measured[1] = timer::now() - start;
    acked.map_err(|_| "irq_ack failed")?;
    // The binding's slot, queued in the channel, holds it from now on.
    process::close_handle(p, b, CAUSE).map_err(|_| "the binding did not close")?;
    f.kept[1] = ch.0;
    Ok(())
}

/// svc #SVC_PEND of `thread`: the thread that measures in
/// interrupt_path_is_measured takes the slot of the binding its start
/// left queued, the binding's last reference, and the binding's portion
/// runs, the only one queued; then the counter goes into `Fixture::kept`
/// and line x0 becomes pending.
fn pend(thread: NonNull<Thread>) {
    let (aux, h) = {
        let f = FIXTURE.lock();
        (f.crowd[0], f.kept[1])
    };
    if let Some(aux) = aux {
        let taken = call(aux, Call::Receive.number(), &[h, NO_WAIT]);
        if taken.is_ok() && cleanup::len() == 1 {
            let start = timer::now();
            cleanup::portion();
            let took = timer::now() - start;
            FIXTURE.lock().measured[2] = took;
        }
    }
    // SAFETY: the running thread is alive.
    let line = unsafe { thread.as_ref() }.regs.x[0];
    FIXTURE.lock().kept[0] = timer::now();
    if line & LPI_GATED != 0 {
        lpi_gate::close_and_raise(thread, line);
        return;
    }
    // An event of an MSI device (lpi_path_is_measured): the ITS raises its
    // LPI by the command INT [G46].
    if line & LPI_PEND != 0 {
        let (device, event) = ((line >> 8) as u32 & 0xFFFF, line as u32 & 0xFF);
        let pos = arch::its::send(&[kcore::its::Command::int(device, event)]);
        arch::its::wait(pos, "INT");
        return;
    }
    gic::set_pending(line as u32);
}

/// The mark of svc #SVC_PEND's x0 that names an event of an MSI device,
/// its DeviceID in bits 23:8 and the event in bits 7:0, in place of a line.
const LPI_PEND: u64 = 1 << 32;
/// The mark with LPI_PEND: close the CPU's gate first and raise the event
/// twice (lpi_gate).
const LPI_GATED: u64 = 1 << 33;
/// The function lpi_path_is_measured makes its MSI device for: msi-map is
/// the identity on QEMU, so it is the DeviceID too.
const LPI_RID: u64 = 0xF00;

/// The path of an LPI to its driver (decision K3, section 5; spec 15.3),
/// as interrupt_path_is_measured measures a line's: the driver in slot 0
/// waits in receive at DRIVER on a channel with the binding of event 0 of
/// an MSI device, a thread of another process in slot 1 notes the counter
/// and has the ITS raise the event (INT, svc #SVC_PEND), and the driver's
/// first instruction after receive reads the counter again. The device and
/// the binding are made by the calls, so their commands go through the
/// queue as a driver's do. The judge prints `interrupt path ticks: lpi=…`
/// and `its command ticks: max=… long=… commands=…`: the longest segment
/// of a wait for the ITS so far, the waits of more than one segment, and the
/// commands sent (arch::its::stats). Without an ITS the driver ends at once.
fn start_lpi_path(f: &mut Fixture) -> Result<(), &'static str> {
    sched_process(f)?;
    if !arch::its::present() {
        sched_thread(f, 0, &raw const el0_done_at_once, PRIORITY, FIFO)?;
        return Ok(());
    }
    let driver = sched_thread(f, 0, &raw const el0_receive_then_count, DRIVER, FIFO)?;
    let (_, h) = kept_channel(f)?;
    let r = keep(f, Object::Resource, Rights::DEVICE)?;
    let p = f.processes[0].expect("the test's process");
    let aux =
        thread::create(p, TEXT_VA, DATA_VA + PAGE, 0, PRIORITY, FIFO).map_err(|_| "no thread")?;
    f.crowd[0] = Some(aux);
    let m = call(aux, Call::MsiCreate.number(), &[r, LPI_RID, 1]).map_err(|_| "no MSI device")?;
    let bind = [m, 0, h, DRIVER.into(), 0, 0];
    call(aux, Call::IrqBind.number(), &bind).map_err(|_| "irq_bind of an event failed")?;
    set_args(driver, &[h, 0]);
    spawn(f, 1, &raw const el0_pend, LPI_PEND | LPI_RID << 8)?;
    Ok(())
}

fn done_lpi_path(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(crate::ktest::NEEDS_ITS);
    }
    if f.slot(t) == 1 {
        return check(t.regs.x[0] == 0, "svc #SVC_PEND failed");
    }
    let lpi = t.regs.x[12].saturating_sub(f.kept[0]);
    let (max, long, commands) = arch::its::stats();
    kprintln!("interrupt path ticks: lpi={lpi}");
    kprintln!("its command ticks: max={max} long={long} commands={commands}");
    check(
        t.regs.x[0] == 0 && interrupt_taken(t, Some(DRIVER)),
        "the driver did not take the LPI's notification at its level",
    )
}

/// The bits of x1 that tell the level `level` (spec 6.6).
const fn told(level: u8) -> u64 {
    (level as u64) << abi::LEVEL_SHIFT
}

/// Whether `t` took the notification of an interrupt (x1-x11 as `receive`
/// leaves them), from a slot that lends `level` when it is given.
fn interrupt_taken(t: &Thread, level: Option<u8>) -> bool {
    let n = Notification::from_words(t.regs.x[1..12].try_into().expect("x1-x11"));
    n.source == Source::Interrupt && level.is_none_or(|l| n.level == l)
}

/// Call `number` for `t`, which has not run, with `args` in x0 and up:
/// x1 on success.
fn call(t: NonNull<Thread>, number: u16, args: &[u64]) -> Result<u64, Error> {
    set_args(t, args);
    super::dispatch(t, number);
    // SAFETY: the thread belongs to the test and does not run yet.
    let x = unsafe { t.as_ref() }.regs.x;
    match x[0] {
        0 => Ok(x[1]),
        code => Err(Error::from_code(code).unwrap_or(Error::InvalidArgs)),
    }
}

fn done_interrupt_path(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    if f.slot(t) == 1 {
        return check(t.regs.x[0] == 0, "svc #SVC_PEND failed");
    }
    let driver = t.regs.x[12].saturating_sub(f.kept[0]);
    let [bind, ack, portion] = f.measured;
    kprintln!("interrupt path ticks: driver={driver} bind={bind} ack={ack} portion={portion}");
    check(
        t.regs.x[0] == 0 && interrupt_taken(t, None),
        "the driver did not take the interrupt's notification",
    )?;
    check(portion > 0, "the binding's portion was not measured")
}

/// A waiting receiver is stopped immediately before the sender takes its
/// fast path. The lower judge must see it parked before it enters EL0.
fn start_suspended_fast_receiver(f: &mut Fixture) -> Result<(), &'static str> {
    let receiver = spawn(f, 0, &raw const el0_serve, 0)?;
    let p = f.processes[0].unwrap();
    let ch = channel::create(p, PRIORITY).map_err(|_| "no channel")?;
    let rh = process::insert_handle(p, Object::Channel(ch), Rights::RECEIVE)
        .map_err(|_| "no receiving handle")?;
    let sender = spawn(f, 1, &raw const el0_suspend_send, 0)?;
    let sh = process::insert_handle(f.processes[1].unwrap(), Object::Channel(ch), Rights::SEND)
        .map_err(|_| "no sending handle")?;
    // SAFETY: Both installed handles retain the channel after its creation reference goes.
    unsafe {
        channel::release(ch, Rights::NONE, CAUSE);
    }
    let judge = spawn(f, 2, &raw const el0_done_at_once, 0)?;
    sched::set_priority(receiver, 20, Policy::Fifo, false)
        .map_err(|_| "receiver priority failed")?;
    sched::set_priority(judge, 1, Policy::Fifo, false).map_err(|_| "judge priority failed")?;
    // SAFETY: The fixture retains both threads, which have not entered EL0 yet.
    unsafe {
        (*receiver.as_ptr()).regs.x[0] = rh.0;
        (*receiver.as_ptr()).regs.x[1] = 0;
        (*sender.as_ptr()).regs.x[0] = sh.0;
        (*sender.as_ptr()).regs.x[1] = 0;
    }
    Ok(())
}

fn done_suspended_fast_receiver(f: &Fixture, t: &Thread) -> Result<(), &'static str> {
    match f.slot(t) {
        2 => {
            check(
                slot_thread(f, 0).sched.state() == State::Parked
                    && FAST_PATH_HITS.load(Relaxed) == 1,
                "the fast send bypassed process suspension",
            )?;
            process::control(f.processes[0].unwrap(), false, CAUSE)
                .map_err(|_| "receiver continue failed")
        }
        _ => check(
            f.passed[2] && t.regs.x[0] == 0,
            "a sender or receiver ran before the suspension judge",
        ),
    }
}

fn start_suspended_el0_crowd(f: &mut Fixture) -> Result<(), &'static str> {
    let controller = spawn(f, 0, &raw const el0_continue_crowd, 0)?;
    sched::set_priority(controller, 1, Policy::Fifo, false)
        .map_err(|_| "controller priority failed")?;
    let p = new_process(f, 1)?;
    process::control(p, true, CAUSE).map_err(|_| "crowd stop failed")?;
    for i in 0..MAX_THREADS as usize {
        let t = thread::create(
            p,
            user_address(&raw const el0_thread_exit),
            DATA_VA,
            0,
            (i % 62 + 2) as u8,
            Policy::Fifo,
        )
        .map_err(|_| "no crowd thread")?;
        f.crowd[i] = Some(t);
        thread::start(t).map_err(|_| "crowd start failed")?;
    }
    Ok(())
}

fn done_suspended_el0_crowd(f: &Fixture, _: &Thread) -> Result<(), &'static str> {
    check(
        f.crowd
            .iter()
            .flatten()
            // SAFETY: The fixture retains every crowd thread until teardown.
            .all(|t| unsafe { t.as_ref().sched.state() == State::Dead }),
        "a crowd thread failed to resume at EL0",
    )
}
