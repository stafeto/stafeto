// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! In-kernel tests for `cargo xtask test`. Each test prints one line in the
//! format xtask parses; the run ends with the `TESTS DONE` line and PSCI
//! SYSTEM_OFF (spec 14). The tests at EL0 (`el0`) come last, as a chain
//! that never returns here.

pub mod calls;
#[cfg(feature = "el0-half")]
pub mod el0;
/// The hooks of the EL0 tests (testpoint) in the image that has none: no
/// test is running, so each does nothing, and the fast path stays on.
#[cfg(not(feature = "el0-half"))]
pub mod el0 {
    use crate::thread::Thread;
    use core::ptr::NonNull;

    pub fn portion_done() {}
    pub fn portion_pause() {}
    pub fn heads_taken(_level: u8, _heads: usize) {}
    pub fn timer_fired() {}
    pub fn note_idle_stack() {}
    pub fn expects_fault() -> bool {
        false
    }
    pub fn syscall(_thread: NonNull<Thread>, _number: u16) -> bool {
        false
    }
    pub fn init_ended() -> ! {
        panic!("init ended in an image without the EL0 tests")
    }
    pub fn fast_path() -> bool {
        true
    }
    pub fn lazy_pause(_: NonNull<crate::process::Process>, _: u64) {}
    pub fn lazy_refused(_busy: bool) {}
}
mod registers;

use crate::arch::cpu::{MAX_CPUS, SLOT};
use crate::arch::symbols;
use crate::arch::user::{FpRegs, UserRegs};
use crate::arch::{self, gic, timer};
use crate::boot::Boot;
use crate::channel;
use crate::cleanup;
use crate::memory;
use crate::mm::aspace::{self, AddressSpace, SpaceRelease};
use crate::mm::pages::{self, KernelPages};
use crate::mm::phys;
use crate::mm::phys::LinearMem;
use crate::object::Object;
use crate::process::Stage;
use crate::thread::Long;
use crate::{process, sched, session, thread, timer as timers};
use abi::{Access, Error, Policy, ProcessState, Rights};
use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use kboot::bootinfo::{Gic, GicVersion, PsciConduit, Region};
use kboot::memmap;
use kcore::PAGE_SIZE;
use kcore::frames::{MAX_ORDER, PhysMem};
use kcore::gic::{
    Ack, DEFAULT_PRIORITY, FIRST_SPI, GICD_CTLR_V3, ICC_SRE_SRE, IROUTER_ANY, PRIORITY_MASK,
    WAKER_CHILDREN_ASLEEP, WAKER_PROCESSOR_SLEEP,
};
use kcore::handles::{CHUNK, MAX_HANDLES};
use kcore::layout::{
    GIB, KERNEL_STACK_SIZE, KERNEL_VIRT, LINEAR_BASE, USER_END, frame_fits, image_pa,
};
use kcore::paging::{
    Attrs, MAIR_DEVICE, NG, PXN, PageTable, TTBR_ROOT_MASK, TableMemory, UXN, attr_index,
};
use kcore::quota::Account;
use kcore::sched::State;
use kcore::slab::Pool;
use kcore::sysreg::{self, CPACR_EL1, MDSCR_EL1, SCTLR_EL1, SPSR_EL0T};

type TestFn = fn(&Boot) -> Result<(), &'static str>;

const TESTS: &[(&str, TestFn)] = &[
    (
        "a_section_reclaims_one_address_space",
        a_section_reclaims_one_address_space,
    ),
    ("fp_switch_cost_is_measured", fp_switch_cost_is_measured),
    (
        "debug_calls_check_their_arguments",
        calls::debug_calls_check_their_arguments,
    ),
    (
        "debug_stop_waits_for_the_mask_alone",
        calls::debug_stop_waits_for_the_mask_alone,
    ),
    (
        "debug_memory_follows_the_table",
        calls::debug_memory_follows_the_table,
    ),
    (
        "debug_patch_makes_code_coherent_outside_obj",
        calls::debug_patch_makes_code_coherent_outside_obj,
    ),
    (
        "debug_memory_refuses_a_lazy_write_that_changed_in_between",
        calls::debug_memory_refuses_a_lazy_write_that_changed_in_between,
    ),
    (
        "debug_memory_lets_an_interrupt_in_between_its_sections",
        calls::debug_memory_lets_an_interrupt_in_between_its_sections,
    ),
    (
        "debug_memory_writes_a_lazy_page_at_the_cost_of_the_program",
        calls::debug_memory_writes_a_lazy_page_at_the_cost_of_the_program,
    ),
    (
        "debug_patch_shows_a_copy_to_one_process",
        calls::debug_patch_shows_a_copy_to_one_process,
    ),
    (
        "debug_close_gives_the_pages_back_before_the_gate",
        calls::debug_close_gives_the_pages_back_before_the_gate,
    ),
    (
        "debug_copies_go_with_a_process_that_ends",
        calls::debug_copies_go_with_a_process_that_ends,
    ),
    (
        "debug_registers_of_a_thread",
        calls::debug_registers_of_a_thread,
    ),
    (
        "debug_registers_of_a_waiting_thread",
        calls::debug_registers_of_a_waiting_thread,
    ),
    (
        "debug_gate_stops_and_lets_one_thread_run",
        calls::debug_gate_stops_and_lets_one_thread_run,
    ),
    (
        "debug_and_suspension_lift_in_either_order",
        calls::debug_and_suspension_lift_in_either_order,
    ),
    (
        "debug_close_lets_the_process_go",
        calls::debug_close_lets_the_process_go,
    ),
    (
        "debug_faults_give_events_and_pass_exactly_once",
        calls::debug_faults_give_events_and_pass_exactly_once,
    ),
    (
        "debug_holds_a_process_at_its_exit",
        calls::debug_holds_a_process_at_its_exit,
    ),
    (
        "debug_stop_and_resume_with_an_empty_budget",
        calls::debug_stop_and_resume_with_an_empty_budget,
    ),
    (
        "debug_a_stopped_service_stays_stopped_as_its_client_is_replenished",
        calls::debug_a_stopped_service_stays_stopped_as_its_client_is_replenished,
    ),
    (
        "debug_a_stopped_thread_gets_its_message_once",
        calls::debug_a_stopped_thread_gets_its_message_once,
    ),
    (
        "debug_a_long_call_goes_on_after_resume",
        calls::debug_a_long_call_goes_on_after_resume,
    ),
    (
        "debug_a_session_of_oneself_is_refused",
        calls::debug_a_session_of_oneself_is_refused,
    ),
    (
        "debug_the_end_of_a_process_is_told",
        calls::debug_the_end_of_a_process_is_told,
    ),
    (
        "debug_two_stops_at_once_both_end",
        calls::debug_two_stops_at_once_both_end,
    ),
    (
        "debug_a_stop_that_waits_too_long_ends_in_an_error",
        calls::debug_a_stop_that_waits_too_long_ends_in_an_error,
    ),
    (
        "debug_a_process_killed_in_the_middle_of_stop",
        calls::debug_a_process_killed_in_the_middle_of_stop,
    ),
    (
        "debug_a_holder_suspended_in_the_middle_of_stop",
        calls::debug_a_holder_suspended_in_the_middle_of_stop,
    ),
    (
        "debug_a_cpu_marks_once_for_a_wait",
        calls::debug_a_cpu_marks_once_for_a_wait,
    ),
    (
        "debug_walks_reach_the_last_thread_and_mapping",
        calls::debug_walks_reach_the_last_thread_and_mapping,
    ),
    (
        "device_tree_matches_qemu_virt",
        device_tree_matches_qemu_virt,
    ),
    (
        "boot_seed_is_taken_and_cleared_in_the_tree",
        boot_seed_is_taken_and_cleared_in_the_tree,
    ),
    (
        "identity_seed_is_taken_and_cleared_in_the_tree",
        identity_seed_is_taken_and_cleared_in_the_tree,
    ),
    ("gic_matches_the_device_tree", gic_matches_the_device_tree),
    ("every_line_is_group_1", every_line_is_group_1),
    (
        "shared_lines_route_to_this_cpu",
        shared_lines_route_to_this_cpu,
    ),
    ("redistributor_is_awake", redistributor_is_awake),
    (
        "device_window_refuses_every_gic_page",
        device_window_refuses_every_gic_page,
    ),
    (
        "boot_image_is_readable_through_linear_map",
        boot_image_is_readable_through_linear_map,
    ),
    (
        "kernel_runs_in_upper_half_with_mmu_on",
        kernel_runs_in_upper_half_with_mmu_on,
    ),
    ("identity_map_is_dropped", identity_map_is_dropped),
    (
        "brk_is_caught_and_execution_resumes",
        brk_is_caught_and_execution_resumes,
    ),
    (
        "usable_memory_leaves_the_boot_alone",
        usable_memory_leaves_the_boot_alone,
    ),
    (
        "frames_are_aligned_distinct_and_usable",
        frames_are_aligned_distinct_and_usable,
    ),
    (
        "kernel_text_is_read_only_and_data_writable",
        kernel_text_is_read_only_and_data_writable,
    ),
    (
        "only_kernel_text_is_executable",
        only_kernel_text_is_executable,
    ),
    ("stack_guard_page_is_unmapped", stack_guard_page_is_unmapped),
    (
        "command_queue_keeps_the_order",
        command_queue_keeps_the_order,
    ),
    (
        "other_cpus_have_stacks_only_when_present",
        other_cpus_have_stacks_only_when_present,
    ),
    (
        "kernel_stacks_suit_the_overflow_check",
        kernel_stacks_suit_the_overflow_check,
    ),
    (
        "physical_addresses_do_not_translate",
        physical_addresses_do_not_translate,
    ),
    ("linear_map_covers_all_ram", linear_map_covers_all_ram),
    (
        "boot_stack_linear_map_and_devices_are_not_executable",
        boot_stack_linear_map_and_devices_are_not_executable,
    ),
    ("console_is_device_memory", console_is_device_memory),
    (
        "pools_take_pages_from_the_frame_allocator",
        pools_take_pages_from_the_frame_allocator,
    ),
    (
        "virtual_counter_runs_at_the_reported_frequency",
        virtual_counter_runs_at_the_reported_frequency,
    ),
    (
        "timer_interrupt_arrives_through_the_gic",
        timer_interrupt_arrives_through_the_gic,
    ),
    ("past_deadline_fires_at_once", past_deadline_fires_at_once),
    ("far_deadline_does_not_fire", far_deadline_does_not_fire),
    (
        "spurious_interrupt_needs_no_eoi",
        spurious_interrupt_needs_no_eoi,
    ),
    (
        "timer_line_without_istatus_is_spurious",
        timer_line_without_istatus_is_spurious,
    ),
    (
        "pending_interrupt_shows_while_masked",
        pending_interrupt_shows_while_masked,
    ),
    (
        "its_wait_ends_at_a_pending_interrupt",
        its_wait_ends_at_a_pending_interrupt,
    ),
    (
        "its_mapped_waits_for_the_count_run",
        its_mapped_waits_for_the_count_run,
    ),
    (
        "asids_are_as_wide_as_tcr_allows",
        asids_are_as_wide_as_tcr_allows,
    ),
    (
        "user_pages_follow_their_rights",
        user_pages_follow_their_rights,
    ),
    (
        "switching_spaces_switches_translations",
        switching_spaces_switches_translations,
    ),
    (
        "asid_rollover_hides_old_mappings",
        asid_rollover_hides_old_mappings,
    ),
    (
        "released_asid_hides_old_mappings",
        released_asid_hides_old_mappings,
    ),
    (
        "destroying_a_space_returns_its_tables",
        destroying_a_space_returns_its_tables,
    ),
    (
        "ttbr0_is_empty_outside_processes",
        ttbr0_is_empty_outside_processes,
    ),
    ("system_registers_open_el0", system_registers_open_el0),
    (
        "kernel_memory_is_closed_to_el0",
        kernel_memory_is_closed_to_el0,
    ),
    (
        "pool_churn_stays_under_the_quota",
        pool_churn_stays_under_the_quota,
    ),
    ("shell_goes_in_portions", shell_goes_in_portions),
    (
        "paid_charge_always_finds_a_frame",
        paid_charge_always_finds_a_frame,
    ),
    (
        "processes_and_threads_return_their_memory",
        processes_and_threads_return_their_memory,
    ),
    (
        "last_reference_only_queues_the_object",
        last_reference_only_queues_the_object,
    ),
    (
        "cleanup_remove_finds_an_item_a_portion_took",
        cleanup_remove_finds_an_item_a_portion_took,
    ),
    (
        "teardown_resumes_where_it_stopped",
        teardown_resumes_where_it_stopped,
    ),
    (
        "buffers_stage_counts_the_handles",
        buffers_stage_counts_the_handles,
    ),
    (
        "thread_portion_lets_its_handles_go",
        thread_portion_lets_its_handles_go,
    ),
    (
        "parent_quota_stage_sees_children_done",
        parent_quota_stage_sees_children_done,
    ),
    (
        "stop_wave_runs_at_the_ceiling",
        stop_wave_runs_at_the_ceiling,
    ),
    ("hasten_reaches_the_children", hasten_reaches_the_children),
    (
        "a_repeated_end_of_a_child_rings_no_cpu",
        a_repeated_end_of_a_child_rings_no_cpu,
    ),
    (
        "stop_cursor_skips_a_child_that_left",
        stop_cursor_skips_a_child_that_left,
    ),
    (
        "threads_cursor_skips_a_thread_that_left",
        threads_cursor_skips_a_thread_that_left,
    ),
    (
        "children_do_not_keep_their_parent_alive",
        children_do_not_keep_their_parent_alive,
    ),
    (
        "child_quota_comes_back_in_two_parts",
        child_quota_comes_back_in_two_parts,
    ),
    (
        "memory_freed_after_the_quota_stage_reaches_the_parent",
        memory_freed_after_the_quota_stage_reaches_the_parent,
    ),
    (
        "late_refunds_through_a_dead_parent_add_up",
        late_refunds_through_a_dead_parent_add_up,
    ),
    (
        "object_info_reports_what_the_kernel_counts",
        calls::object_info_reports_what_the_kernel_counts,
    ),
    (
        "object_info_self_thread_has_exact_ownership",
        calls::object_info_self_thread_has_exact_ownership,
    ),
    (
        "object_info_refuses_a_reserved_x2_for_every_kind",
        calls::object_info_refuses_a_reserved_x2_for_every_kind,
    ),
    (
        "object_info_label_answers_the_channels_owner",
        calls::object_info_label_answers_the_channels_owner,
    ),
    (
        "object_info_cpu_reads_the_time_of_a_cpu",
        calls::object_info_cpu_reads_the_time_of_a_cpu,
    ),
    (
        "object_info_cpu_timers_reads_the_timers_of_a_cpu",
        calls::object_info_cpu_timers_reads_the_timers_of_a_cpu,
    ),
    (
        "object_info_stamps_exists_only_in_the_stamps_build",
        calls::object_info_stamps_exists_only_in_the_stamps_build,
    ),
    (
        "closing_a_handle_releases_its_object",
        calls::closing_a_handle_releases_its_object,
    ),
    (
        "stopped_thread_takes_its_new_priority",
        calls::stopped_thread_takes_its_new_priority,
    ),
    (
        "fifo_is_refused_at_the_ordinary_ceiling",
        calls::fifo_is_refused_at_the_ordinary_ceiling,
    ),
    (
        "process_create_checks_the_callers_limits",
        calls::process_create_checks_the_callers_limits,
    ),
    (
        "child_with_a_share_refuses_the_numbers_beyond_it",
        calls::child_with_a_share_refuses_the_numbers_beyond_it,
    ),
    (
        "child_without_a_share_pays_from_the_creators",
        calls::child_without_a_share_pays_from_the_creators,
    ),
    (
        "the_cpu_mask_of_a_child_is_a_subset_of_its_creators",
        calls::the_cpu_mask_of_a_child_is_a_subset_of_its_creators,
    ),
    (
        "thread_create_keeps_to_the_cpu_mask_of_the_target",
        calls::thread_create_keeps_to_the_cpu_mask_of_the_target,
    ),
    (
        "timer_places_come_off_the_share",
        calls::timer_places_come_off_the_share,
    ),
    (
        "process_create_takes_its_shares_before_the_quota",
        calls::process_create_takes_its_shares_before_the_quota,
    ),
    (
        "entry_0_of_a_child_stays_bad",
        calls::entry_0_of_a_child_stays_bad,
    ),
    (
        "table_chunks_are_paid_by_the_owner",
        calls::table_chunks_are_paid_by_the_owner,
    ),
    (
        "child_shell_is_paid_by_the_parent",
        calls::child_shell_is_paid_by_the_parent,
    ),
    (
        "thread_create_checks_the_callers_limits",
        calls::thread_create_checks_the_callers_limits,
    ),
    (
        "buffer_that_does_not_map_goes_back",
        calls::buffer_that_does_not_map_goes_back,
    ),
    (
        "process_control_checks_its_arguments",
        calls::process_control_checks_its_arguments,
    ),
    (
        "suspended_crowds_keep_waits_and_continue",
        calls::suspended_crowds_keep_waits_and_continue,
    ),
    (
        "a_continuation_runs_at_the_top_parked_level",
        calls::a_continuation_runs_at_the_top_parked_level,
    ),
    (
        "suspended_crowds_stop_again_and_die",
        calls::suspended_crowds_stop_again_and_die,
    ),
    (
        "continuation_ended_after_the_queue_gave_it_up",
        calls::continuation_ended_after_the_queue_gave_it_up,
    ),
    (
        "continuation_suspended_after_the_queue_gave_it_up",
        calls::continuation_suspended_after_the_queue_gave_it_up,
    ),
    (
        "continuation_resumed_after_the_queue_gave_it_up",
        calls::continuation_resumed_after_the_queue_gave_it_up,
    ),
    (
        "continuation_ended_between_its_sections",
        calls::continuation_ended_between_its_sections,
    ),
    (
        "continuation_ended_after_its_last_section",
        calls::continuation_ended_after_its_last_section,
    ),
    (
        "suspended_reply_keeps_its_result",
        calls::suspended_reply_keeps_its_result,
    ),
    (
        "ending_process_stops_its_threads_at_the_gate",
        calls::ending_process_stops_its_threads_at_the_gate,
    ),
    (
        "process_kill_ends_threads_in_every_state",
        calls::process_kill_ends_threads_in_every_state,
    ),
    (
        "end_takes_the_running_thread_off",
        calls::end_takes_the_running_thread_off,
    ),
    (
        "shared_channel_feeds_a_dying_receiver",
        calls::shared_channel_feeds_a_dying_receiver,
    ),
    (
        "dying_receiver_takes_a_request",
        calls::dying_receiver_takes_a_request,
    ),
    (
        "kill_hastens_a_dying_process",
        calls::kill_hastens_a_dying_process,
    ),
    (
        "channel_create_checks_the_callers_limits",
        calls::channel_create_checks_the_callers_limits,
    ),
    (
        "boost_is_capped_by_the_ceiling",
        calls::boost_is_capped_by_the_ceiling,
    ),
    (
        "wait_channel_lends_nothing",
        calls::wait_channel_lends_nothing,
    ),
    (
        "handle_duplicate_checks_the_callers_limits",
        calls::handle_duplicate_checks_the_callers_limits,
    ),
    (
        "session_is_paid_by_the_caller",
        calls::session_is_paid_by_the_caller,
    ),
    (
        "client_gone_for_a_budgeted_receiver_waits_for_a_portion",
        calls::client_gone_for_a_budgeted_receiver_waits_for_a_portion,
    ),
    (
        "sessions_of_a_closed_channel_go",
        calls::sessions_of_a_closed_channel_go,
    ),
    (
        "client_gone_when_the_holder_dies",
        calls::client_gone_when_the_holder_dies,
    ),
    (
        "teardown_level_is_at_least_the_notice",
        calls::teardown_level_is_at_least_the_notice,
    ),
    (
        "a_parent_gets_the_memory_of_an_ended_child_under_busy_work",
        calls::a_parent_gets_the_memory_of_an_ended_child_under_busy_work,
    ),
    (
        "a_shell_is_queued_no_lower_than_the_teardown",
        calls::a_shell_is_queued_no_lower_than_the_teardown,
    ),
    (
        "exit_notice_keeps_the_shell",
        calls::exit_notice_keeps_the_shell,
    ),
    (
        "notices_to_a_dying_parent_go_with_its_channel",
        calls::notices_to_a_dying_parent_go_with_its_channel,
    ),
    (
        "timer_create_checks_the_callers_limits",
        calls::timer_create_checks_the_callers_limits,
    ),
    (
        "timer_set_rounds_the_deadline_up",
        calls::timer_set_rounds_the_deadline_up,
    ),
    (
        "past_deadline_fires_within_timer_set",
        calls::past_deadline_fires_within_timer_set,
    ),
    (
        "dying_timer_does_not_fire",
        calls::dying_timer_does_not_fire,
    ),
    (
        "a_level_finishes_its_firing_first",
        calls::a_level_finishes_its_firing_first,
    ),
    (
        "call_counter_runs_out_as_bad_state",
        calls::call_counter_runs_out_as_bad_state,
    ),
    (
        "thread_limit_of_the_system",
        calls::thread_limit_of_the_system,
    ),
    ("thread_numbers_come_back", calls::thread_numbers_come_back),
    (
        "object_pays_its_budget_back_to_the_payer",
        calls::object_pays_its_budget_back_to_the_payer,
    ),
    (
        "a_lazy_page_takes_its_frame_and_its_charge_at_the_touch",
        calls::a_lazy_page_takes_its_frame_and_its_charge_at_the_touch,
    ),
    (
        "a_touch_with_the_quota_spent_is_left_to_the_fault",
        calls::a_touch_with_the_quota_spent_is_left_to_the_fault,
    ),
    (
        "a_touch_that_fails_after_its_page_was_placed_keeps_the_page_and_its_charge",
        calls::a_touch_that_fails_after_its_page_was_placed_keeps_the_page_and_its_charge,
    ),
    (
        "a_lazy_object_stays_with_its_payer_and_never_runs",
        calls::a_lazy_object_stays_with_its_payer_and_never_runs,
    ),
    (
        "mem_commit_takes_the_missing_pages_and_charges_them_whole",
        calls::mem_commit_takes_the_missing_pages_and_charges_them_whole,
    ),
    (
        "an_abandoned_commit_gives_back_the_pages_it_did_not_take",
        calls::an_abandoned_commit_gives_back_the_pages_it_did_not_take,
    ),
    (
        "protect_and_unmap_skip_the_lazy_pages_that_have_no_frame",
        calls::protect_and_unmap_skip_the_lazy_pages_that_have_no_frame,
    ),
    (
        "committed_pages_have_descriptors_and_no_touch_enters_the_kernel",
        calls::committed_pages_have_descriptors_and_no_touch_enters_the_kernel,
    ),
    (
        "a_touch_during_a_protect_resolves_and_present_checks_its_arguments",
        calls::a_touch_during_a_protect_resolves_and_present_checks_its_arguments,
    ),
    (
        "a_map_that_runs_out_of_quota_mid_portion_leaves_no_descriptor",
        calls::a_map_that_runs_out_of_quota_mid_portion_leaves_no_descriptor,
    ),
    (
        "a_foreign_read_of_a_lazy_page_with_no_frame_faults_and_charges_nothing",
        calls::a_foreign_read_of_a_lazy_page_with_no_frame_faults_and_charges_nothing,
    ),
    (
        "a_sparse_lazy_object_goes_in_bounded_portions",
        calls::a_sparse_lazy_object_goes_in_bounded_portions,
    ),
    (
        "upcall_operations_5_to_12_are_invalid_and_change_nothing",
        calls::upcall_operations_5_to_12_are_invalid_and_change_nothing,
    ),
    (
        "fault_during_a_long_call_does_not_enter",
        calls::fault_during_a_long_call_does_not_enter,
    ),
    (
        "upcall_fault_stack_adopt_and_query_check_their_arguments",
        calls::upcall_fault_stack_adopt_and_query_check_their_arguments,
    ),
    (
        "upcall_return_restores_the_native_context_exactly",
        calls::upcall_return_restores_the_native_context_exactly,
    ),
    (
        "upcall_request_refuses_a_stopped_thread",
        calls::upcall_request_refuses_a_stopped_thread,
    ),
    (
        "interrupt_leaves_an_accepted_request",
        calls::interrupt_leaves_an_accepted_request,
    ),
    (
        "raising_a_client_raises_the_thread_that_serves_it",
        calls::raising_a_client_raises_the_thread_that_serves_it,
    ),
    (
        "a_rise_stops_at_a_server_that_went_back_to_receive",
        calls::a_rise_stops_at_a_server_that_went_back_to_receive,
    ),
    (
        "a_rise_climbs_a_chain_of_requests_eight_deep",
        calls::a_rise_climbs_a_chain_of_requests_eight_deep,
    ),
    (
        "upcall_request_waits_for_the_reply",
        calls::upcall_request_waits_for_the_reply,
    ),
    (
        "upcall_requests_ring_the_cpu_of_their_target_once",
        calls::upcall_requests_ring_the_cpu_of_their_target_once,
    ),
    (
        "reply_to_a_client_that_ended",
        calls::reply_to_a_client_that_ended,
    ),
    (
        "upcall_return_keeps_unimplemented_flags_off",
        calls::upcall_return_keeps_unimplemented_flags_off,
    ),
    (
        "long_call_polls_end_the_entry_interval",
        calls::long_call_polls_end_the_entry_interval,
    ),
    (
        "mem_create_over_the_quota_is_no_memory",
        calls::mem_create_over_the_quota_is_no_memory,
    ),
    ("new_object_is_zeroed", calls::new_object_is_zeroed),
    (
        "contiguous_object_is_one_aligned_block",
        calls::contiguous_object_is_one_aligned_block,
    ),
    (
        "contiguous_object_pays_its_block_back",
        calls::contiguous_object_pays_its_block_back,
    ),
    (
        "missing_block_is_no_memory_without_a_charge",
        calls::missing_block_is_no_memory_without_a_charge,
    ),
    (
        "uncached_object_maps_as_normal_non_cacheable",
        calls::uncached_object_maps_as_normal_non_cacheable,
    ),
    (
        "contiguous_create_resumes_without_zeroing_again",
        calls::contiguous_create_resumes_without_zeroing_again,
    ),
    (
        "contiguous_portions_are_timed",
        calls::contiguous_portions_are_timed,
    ),
    (
        "object_info_tells_cleaned_memory",
        calls::object_info_tells_cleaned_memory,
    ),
    (
        "every_cleaned_page_is_passed_to_the_cleaning",
        calls::every_cleaned_page_is_passed_to_the_cleaning,
    ),
    (
        "cleaned_memory_has_no_right_to_run",
        calls::cleaned_memory_has_no_right_to_run,
    ),
    (
        "cleaned_create_goes_one_page_a_portion",
        calls::cleaned_create_goes_one_page_a_portion,
    ),
    (
        "cleaned_portions_are_timed",
        calls::cleaned_portions_are_timed,
    ),
    (
        "create_resumes_where_it_stopped",
        calls::create_resumes_where_it_stopped,
    ),
    (
        "memory_shell_and_create_portions_take_obj_once",
        calls::memory_shell_and_create_portions_take_obj_once,
    ),
    (
        "killed_creator_lets_the_object_go",
        calls::killed_creator_lets_the_object_go,
    ),
    (
        "full_table_at_the_end_lets_the_object_go",
        calls::full_table_at_the_end_lets_the_object_go,
    ),
    (
        "another_call_gives_the_long_call_up",
        calls::another_call_gives_the_long_call_up,
    ),
    (
        "a_reply_puts_the_caller_at_the_head_of_its_level",
        calls::a_reply_puts_the_caller_at_the_head_of_its_level,
    ),
    (
        "drain_serves_a_full_batch_in_one_section",
        calls::drain_serves_a_full_batch_in_one_section,
    ),
    (
        "a_local_level_cancels_an_older_ask",
        calls::a_local_level_cancels_an_older_ask,
    ),
    (
        "a_boost_of_another_cpu_is_asked_once_for_each_rise",
        calls::a_boost_of_another_cpu_is_asked_once_for_each_rise,
    ),
    (
        "ordinary_commands_wait_for_the_services_levels",
        calls::ordinary_commands_wait_for_the_services_levels,
    ),
    (
        "process_create_polls_between_its_portions",
        calls::process_create_polls_between_its_portions,
    ),
    (
        "another_call_gives_the_child_of_process_create_up",
        calls::another_call_gives_the_child_of_process_create_up,
    ),
    (
        "killed_caller_lets_the_child_of_process_create_go",
        calls::killed_caller_lets_the_child_of_process_create_go,
    ),
    (
        "map_that_does_not_fit_maps_nothing",
        calls::map_that_does_not_fit_maps_nothing,
    ),
    ("prepaid_tables_come_back", calls::prepaid_tables_come_back),
    (
        "mapping_tables_are_paid_by_the_target",
        calls::mapping_tables_are_paid_by_the_target,
    ),
    (
        "abandoned_map_keeps_its_prefix",
        calls::abandoned_map_keeps_its_prefix,
    ),
    (
        "abandoned_unmap_keeps_the_rest",
        calls::abandoned_unmap_keeps_the_rest,
    ),
    (
        "unmap_of_a_range_leaves_the_edges",
        calls::unmap_of_a_range_leaves_the_edges,
    ),
    (
        "protect_of_a_range_gives_none_to_the_middle",
        calls::protect_of_a_range_gives_none_to_the_middle,
    ),
    (
        "mapping_reference_goes_after_the_barrier",
        calls::mapping_reference_goes_after_the_barrier,
    ),
    (
        "cut_mapping_is_busy_and_needs_room",
        calls::cut_mapping_is_busy_and_needs_room,
    ),
    (
        "abandoned_range_unmap_keeps_the_edges",
        calls::abandoned_range_unmap_keeps_the_edges,
    ),
    (
        "abandoned_protect_goes_idle",
        calls::abandoned_protect_goes_idle,
    ),
    (
        "an_abandoned_protect_of_a_lazy_mapping_puts_back_the_recorded_access",
        calls::an_abandoned_protect_of_a_lazy_mapping_puts_back_the_recorded_access,
    ),
    (
        "abandoned_map_releases_through_the_point",
        calls::abandoned_map_releases_through_the_point,
    ),
    (
        "dying_target_ends_the_map",
        calls::dying_target_ends_the_map,
    ),
    (
        "map_looks_at_many_buffers_in_a_section_of_its_own",
        calls::map_looks_at_many_buffers_in_a_section_of_its_own,
    ),
    (
        "a_buffer_cannot_join_a_range_between_the_sections",
        calls::a_buffer_cannot_join_a_range_between_the_sections,
    ),
    (
        "a_target_that_ends_before_the_buffers_are_looked_at_ends_the_map",
        calls::a_target_that_ends_before_the_buffers_are_looked_at_ends_the_map,
    ),
    (
        "exec_mapping_syncs_the_instruction_cache",
        calls::exec_mapping_syncs_the_instruction_cache,
    ),
    (
        "mappings_go_after_the_asid",
        calls::mappings_go_after_the_asid,
    ),
    (
        "unmapped_page_no_longer_translates",
        calls::unmapped_page_no_longer_translates,
    ),
    (
        "boot_image_frames_never_go",
        calls::boot_image_frames_never_go,
    ),
    (
        "init_load_maps_each_part_with_its_access",
        calls::init_load_maps_each_part_with_its_access,
    ),
    (
        "delivery_masks_posts_and_ends",
        calls::delivery_masks_posts_and_ends,
    ),
    ("irq_ack_unmasks_the_line", calls::irq_ack_unmasks_the_line),
    (
        "boot_log_reads_what_the_kernel_wrote_first",
        calls::boot_log_reads_what_the_kernel_wrote_first,
    ),
    (
        "log_wake_binds_with_its_rights_and_is_born_masked",
        calls::log_wake_binds_with_its_rights_and_is_born_masked,
    ),
    (
        "log_wake_posts_once_for_each_arming",
        calls::log_wake_posts_once_for_each_arming,
    ),
    (
        "log_wake_ack_posts_at_once_for_a_record_of_another_cpu",
        calls::log_wake_ack_posts_at_once_for_a_record_of_another_cpu,
    ),
    (
        "log_wake_post_is_a_turn_of_its_own",
        calls::log_wake_post_is_a_turn_of_its_own,
    ),
    (
        "log_wake_ends_with_the_last_handle",
        calls::log_wake_ends_with_the_last_handle,
    ),
    (
        "masked_line_waits_for_irq_ack",
        calls::masked_line_waits_for_irq_ack,
    ),
    (
        "closed_channel_keeps_the_line_masked",
        calls::closed_channel_keeps_the_line_masked,
    ),
    (
        "released_binding_masks_and_frees_its_line",
        calls::released_binding_masks_and_frees_its_line,
    ),
    (
        "unbound_binding_waits_for_a_quiescent_period",
        calls::unbound_binding_waits_for_a_quiescent_period,
    ),
    (
        "last_shell_reference_comes_with_the_binding_reclaim",
        calls::last_shell_reference_comes_with_the_binding_reclaim,
    ),
    (
        "line_unbound_while_delivery_waits_for_obj_gets_nothing",
        calls::line_unbound_while_delivery_waits_for_obj_gets_nothing,
    ),
    (
        "queued_notice_does_not_hold_the_line",
        calls::queued_notice_does_not_hold_the_line,
    ),
    (
        "stray_line_is_masked_and_ended",
        calls::stray_line_is_masked_and_ended,
    ),
    (
        "edge_flag_sets_the_trigger",
        calls::edge_flag_sets_the_trigger,
    ),
    (
        "irq_bind_checks_the_callers_limits",
        calls::irq_bind_checks_the_callers_limits,
    ),
    (
        "irq_bind_takes_the_cpu_of_a_line",
        calls::irq_bind_takes_the_cpu_of_a_line,
    ),
    (
        "lpi_goes_to_the_cpu_of_its_binding",
        calls::lpi_goes_to_the_cpu_of_its_binding,
    ),
    (
        "lpi_gate_closes_after_a_batch",
        calls::lpi_gate::lpi_gate_closes_after_a_batch,
    ),
    (
        "lpi_gate_counts_unbound",
        calls::lpi_gate::lpi_gate_counts_unbound,
    ),
    (
        "lpi_gate_boot_check_takes_other_interrupts",
        calls::lpi_gate::lpi_gate_boot_check_takes_other_interrupts,
    ),
    (
        "lpi_path_ticks_are_printed",
        calls::lpi_gate::lpi_path_ticks_are_printed,
    ),
    (
        "a_discarded_event_raises_nothing",
        calls::a_discarded_event_raises_nothing,
    ),
    (
        "msi_create_checks_in_order",
        calls::msi_create_checks_in_order,
    ),
    (
        "watchdog_checks_its_call",
        calls::watchdog::watchdog_checks_its_call,
    ),
    (
        "watchdog_fires_without_a_feed_and_is_quiet_with_one",
        calls::watchdog::watchdog_fires_without_a_feed_and_is_quiet_with_one,
    ),
    (
        "watchdog_of_a_stuck_cpu_is_caught_by_another",
        calls::watchdog::watchdog_of_a_stuck_cpu_is_caught_by_another,
    ),
    (
        "budget_create_checks_in_order",
        calls::budget_create_checks_in_order,
    ),
    (
        "thread_bind_budget_checks_and_binds",
        calls::thread_bind_budget_checks_and_binds,
    ),
    (
        "a_request_that_queues_lifts_a_demoted_server_of_its_cpu",
        calls::a_request_that_queues_lifts_a_demoted_server_of_its_cpu,
    ),
    (
        "a_request_that_queues_lifts_a_demoted_server_of_another_cpu",
        calls::a_request_that_queues_lifts_a_demoted_server_of_another_cpu,
    ),
    (
        "a_request_that_queues_leaves_a_server_with_a_budget",
        calls::a_request_that_queues_leaves_a_server_with_a_budget,
    ),
    (
        "a_request_that_queues_lifts_a_server_between_the_halves_of_reply_receive",
        calls::a_request_that_queues_lifts_a_server_between_the_halves_of_reply_receive,
    ),
    (
        "a_request_that_queues_leaves_a_thread_that_went_to_another_channel",
        calls::a_request_that_queues_leaves_a_thread_that_went_to_another_channel,
    ),
    (
        "a_budget_that_runs_out_in_a_send_is_replenished_while_the_client_waits",
        calls::a_budget_that_runs_out_in_a_send_is_replenished_while_the_client_waits,
    ),
    (
        "a_replenished_client_in_the_queue_lifts_the_holder",
        calls::a_replenished_client_in_the_queue_lifts_the_holder,
    ),
    (
        "a_replenished_client_lifts_a_chain_of_three",
        calls::a_replenished_client_lifts_a_chain_of_three,
    ),
    (
        "a_replenishment_lifts_a_server_of_another_cpu",
        calls::a_replenishment_lifts_a_server_of_another_cpu,
    ),
    (
        "a_client_that_ends_takes_its_replenishment_event",
        calls::a_client_that_ends_takes_its_replenishment_event,
    ),
    (
        "a_parked_thread_is_replenished_and_stays_parked",
        calls::a_parked_thread_is_replenished_and_stays_parked,
    ),
    (
        "a_replenishment_that_a_decision_arms_is_in_its_deadline",
        calls::a_replenishment_that_a_decision_arms_is_in_its_deadline,
    ),
    (
        "a_replenishment_that_a_fast_send_arms_is_in_its_deadline",
        calls::a_replenishment_that_a_fast_send_arms_is_in_its_deadline,
    ),
    (
        "a_thread_at_63_runs_between_the_firings_of_budgets",
        calls::a_thread_at_63_runs_between_the_firings_of_budgets,
    ),
    (
        "a_lift_over_a_cycle_on_one_cpu_ends",
        calls::a_lift_over_a_cycle_on_one_cpu_ends,
    ),
    (
        "a_lift_over_a_cycle_between_two_cpus_ends",
        calls::a_lift_over_a_cycle_between_two_cpus_ends,
    ),
    (
        "a_request_that_queues_lifts_a_holder_whose_client_ended",
        calls::a_request_that_queues_lifts_a_holder_whose_client_ended,
    ),
    (
        "two_boost_asks_leave_the_larger",
        calls::two_boost_asks_leave_the_larger,
    ),
    (
        "reply_receive_takes_the_queued_request_at_its_level",
        calls::reply_receive_takes_the_queued_request_at_its_level,
    ),
    (
        "a_request_tells_its_level",
        calls::a_request_tells_its_level,
    ),
    (
        "a_request_whose_send_ends_the_budget_tells_the_level_it_was_sent_at",
        calls::a_request_whose_send_ends_the_budget_tells_the_level_it_was_sent_at,
    ),
    (
        "a_notification_tells_its_level",
        calls::a_notification_tells_its_level,
    ),
    ("a_sent_level_is_refused", calls::a_sent_level_is_refused),
    (
        "reply_receive_with_a_handle_takes_the_queued_request_in_one_entry",
        calls::reply_receive_with_a_handle_takes_the_queued_request_in_one_entry,
    ),
    (
        "reply_receive_with_a_handle_goes_on_with_its_receive_on_the_next_entry",
        calls::reply_receive_with_a_handle_goes_on_with_its_receive_on_the_next_entry,
    ),
    (
        "reply_receive_copies_a_long_reply_before_it_takes_a_long_request",
        calls::reply_receive_copies_a_long_reply_before_it_takes_a_long_request,
    ),
    (
        "reply_receive_copies_a_long_reply_before_its_receive_on_the_next_entry",
        calls::reply_receive_copies_a_long_reply_before_its_receive_on_the_next_entry,
    ),
    (
        "reply_receive_goes_on_when_the_client_ended",
        calls::reply_receive_goes_on_when_the_client_ended,
    ),
    (
        "reply_receive_refuses_before_it_replies",
        calls::reply_receive_refuses_before_it_replies,
    ),
    (
        "reply_receive_says_x1_1_when_its_receive_half_fails",
        calls::reply_receive_says_x1_1_when_its_receive_half_fails,
    ),
    (
        "reply_receive_reads_its_channel_from_x10",
        calls::reply_receive_reads_its_channel_from_x10,
    ),
    (
        "thread_bind_budget_with_x2_unbinds_and_rebinds",
        calls::thread_bind_budget_with_x2_unbinds_and_rebinds,
    ),
    (
        "unbinding_gives_a_thread_min_of_its_base_and_free",
        calls::unbinding_gives_a_thread_min_of_its_base_and_free,
    ),
    (
        "unbinding_a_server_on_loan_charges_the_open_stint_to_the_client",
        calls::unbinding_a_server_on_loan_charges_the_open_stint_to_the_client,
    ),
    (
        "unbinding_a_client_lifts_the_server_that_works_for_it",
        calls::unbinding_a_client_lifts_the_server_that_works_for_it,
    ),
    (
        "the_timer_of_an_unbound_budget_leaves_the_former_thread_alone",
        calls::the_timer_of_an_unbound_budget_leaves_the_former_thread_alone,
    ),
    (
        "a_thread_that_ends_with_an_overrun_untold_leaves_it_to_the_next_thread",
        calls::a_thread_that_ends_with_an_overrun_untold_leaves_it_to_the_next_thread,
    ),
    (
        "the_event_of_a_budget_follows_the_base_of_its_thread",
        calls::the_event_of_a_budget_follows_the_base_of_its_thread,
    ),
    (
        "the_stint_of_a_thread_that_ends_is_charged_to_its_budget",
        calls::the_stint_of_a_thread_that_ends_is_charged_to_its_budget,
    ),
    (
        "budget_create_checks_its_place_for_overruns",
        calls::budget_create_checks_its_place_for_overruns,
    ),
    (
        "an_overrun_posts_one_notification_for_each_period",
        calls::an_overrun_posts_one_notification_for_each_period,
    ),
    (
        "a_request_that_queues_lifts_a_server_that_took_a_notification",
        calls::a_request_that_queues_lifts_a_server_that_took_a_notification,
    ),
    (
        "a_notification_holder_is_not_lifted_after_its_next_receive_or_send",
        calls::a_notification_holder_is_not_lifted_after_its_next_receive_or_send,
    ),
    (
        "a_receive_that_takes_a_notification_above_a_request_keeps_the_lift",
        calls::a_receive_that_takes_a_notification_above_a_request_keeps_the_lift,
    ),
    (
        "a_reply_between_the_halves_keeps_the_lift_a_queued_request_gave",
        calls::a_reply_between_the_halves_keeps_the_lift_a_queued_request_gave,
    ),
    (
        "a_failed_reply_leaves_the_holder_at_its_level",
        calls::a_failed_reply_leaves_the_holder_at_its_level,
    ),
    (
        "a_send_that_ends_a_notification_hold_keeps_the_lift_a_queued_request_gave",
        calls::a_send_that_ends_a_notification_hold_keeps_the_lift_a_queued_request_gave,
    ),
    (
        "a_request_that_queues_lifts_a_notification_holder_of_another_cpu",
        calls::a_request_that_queues_lifts_a_notification_holder_of_another_cpu,
    ),
    (
        "a_lift_is_not_charged_to_a_sender_that_waits_on_another_channel",
        calls::a_lift_is_not_charged_to_a_sender_that_waits_on_another_channel,
    ),
    (
        "a_holder_that_runs_out_behind_a_queued_sender_takes_its_level",
        calls::a_holder_that_runs_out_behind_a_queued_sender_takes_its_level,
    ),
    (
        "a_notification_holder_that_runs_out_takes_the_level_of_a_queued_sender",
        calls::a_notification_holder_that_runs_out_takes_the_level_of_a_queued_sender,
    ),
    (
        "a_holder_that_runs_out_between_the_halves_takes_the_level_of_a_queued_sender",
        calls::a_holder_that_runs_out_between_the_halves_takes_the_level_of_a_queued_sender,
    ),
    (
        "a_holder_with_a_senders_level_pays_the_debt_of_its_own_request",
        calls::a_holder_with_a_senders_level_pays_the_debt_of_its_own_request,
    ),
    (
        "a_sender_that_rises_in_the_queue_leaves_its_level_with_the_holder",
        calls::a_sender_that_rises_in_the_queue_leaves_its_level_with_the_holder,
    ),
    (
        "a_receive_ends_the_level_of_a_sender_that_is_gone",
        calls::a_receive_ends_the_level_of_a_sender_that_is_gone,
    ),
    (
        "a_replenishment_drops_the_level_of_a_sender_that_is_gone",
        calls::a_replenishment_drops_the_level_of_a_sender_that_is_gone,
    ),
    (
        "a_dropped_level_takes_the_time_lent_for_it",
        calls::a_dropped_level_takes_the_time_lent_for_it,
    ),
    (
        "the_next_queued_sender_takes_the_payment_over",
        calls::the_next_queued_sender_takes_the_payment_over,
    ),
    (
        "a_request_under_a_notification_leaves_its_level_to_the_holder",
        calls::a_request_under_a_notification_leaves_its_level_to_the_holder,
    ),
    (
        "a_sender_of_another_cpu_under_a_notification_leaves_its_level",
        calls::a_sender_of_another_cpu_under_a_notification_leaves_its_level,
    ),
    (
        "a_reply_under_a_notification_keeps_the_lift_of_a_queued_request",
        calls::a_reply_under_a_notification_keeps_the_lift_of_a_queued_request,
    ),
    (
        "a_holder_under_a_notification_works_for_the_higher_request",
        calls::a_holder_under_a_notification_works_for_the_higher_request,
    ),
    (
        "a_recorded_sender_that_waits_elsewhere_gives_no_level",
        calls::a_recorded_sender_that_waits_elsewhere_gives_no_level,
    ),
    (
        "a_request_left_behind_a_served_one_gives_its_level",
        calls::a_request_left_behind_a_served_one_gives_its_level,
    ),
    (
        "a_served_request_leaves_no_level_under_a_notification",
        calls::a_served_request_leaves_no_level_under_a_notification,
    ),
    (
        "a_stream_of_notifications_keeps_the_level_a_queued_request_pays_for",
        calls::a_stream_of_notifications_keeps_the_level_a_queued_request_pays_for,
    ),
    (
        "a_payer_that_leaves_under_a_notification_passes_to_the_recorded_sender",
        calls::a_payer_that_leaves_under_a_notification_passes_to_the_recorded_sender,
    ),
    (
        "a_queued_sender_pays_for_a_request_whose_client_ended",
        calls::a_queued_sender_pays_for_a_request_whose_client_ended,
    ),
    (
        "a_replenishment_drops_the_level_of_a_client_that_ended",
        calls::a_replenishment_drops_the_level_of_a_client_that_ended,
    ),
    (
        "a_queued_sender_leaves_the_server_of_the_holder_named",
        calls::a_queued_sender_leaves_the_server_of_the_holder_named,
    ),
    (
        "a_sender_pays_for_a_holder_of_another_cpu",
        calls::a_sender_pays_for_a_holder_of_another_cpu,
    ),
    (
        "a_lower_sender_does_not_take_the_payment_under_a_ceiling",
        calls::a_lower_sender_does_not_take_the_payment_under_a_ceiling,
    ),
    (
        "a_reply_between_the_halves_takes_no_level_from_a_waiting_receiver",
        calls::a_reply_between_the_halves_takes_no_level_from_a_waiting_receiver,
    ),
    (
        "a_thread_with_no_budget_works_at_the_free_level",
        calls::a_thread_with_no_budget_works_at_the_free_level,
    ),
    (
        "irq_bind_event_checks_and_reports",
        calls::irq_bind_event_checks_and_reports,
    ),
    (
        "lpi_is_delivered_and_a_late_one_is_ended",
        calls::lpi_is_delivered_and_a_late_one_is_ended,
    ),
    (
        "lpis_run_out_and_come_back",
        calls::lpis_run_out_and_come_back,
    ),
    (
        "a_full_its_queue_fails_the_calls_that_need_it",
        calls::a_full_its_queue_fails_the_calls_that_need_it,
    ),
    (
        "waits_for_the_its_are_one_segment_and_portions_do_not_wait",
        calls::waits_for_the_its_are_one_segment_and_portions_do_not_wait,
    ),
    (
        "irq_ack_of_a_mapped_event_reads_no_register",
        calls::irq_ack_of_a_mapped_event_reads_no_register,
    ),
    (
        "irq_bind_refuses_lines_past_the_distributor",
        calls::irq_bind_refuses_lines_past_the_distributor,
    ),
    (
        "window_maps_as_device_memory",
        calls::window_maps_as_device_memory,
    ),
    ("window_frames_never_go", calls::window_frames_never_go),
    (
        "a_write_combined_window_maps_normal_nc_and_never_runs",
        calls::a_write_combined_window_maps_normal_nc_and_never_runs,
    ),
    (
        "a_write_combined_window_over_the_console_is_refused",
        calls::a_write_combined_window_over_the_console_is_refused,
    ),
    (
        "an_unknown_window_flag_is_refused",
        calls::an_unknown_window_flag_is_refused,
    ),
    (
        "a_pinned_object_outlives_its_last_handle_and_mapping",
        calls::a_pinned_object_outlives_its_last_handle_and_mapping,
    ),
    (
        "closing_the_device_lets_its_pins_go",
        calls::closing_the_device_lets_its_pins_go,
    ),
    (
        "dma_pin_refuses_a_window_the_boot_image_a_second_pin_and_a_full_table",
        calls::dma_pin_refuses_a_window_the_boot_image_a_second_pin_and_a_full_table,
    ),
    (
        "dma_pages_of_a_contiguous_object_follow_its_block",
        calls::dma_pages_of_a_contiguous_object_follow_its_block,
    ),
    ("pin_holder_needs_no_its", calls::pin_holder_needs_no_its),
    (
        "pin_holder_takes_cleaned_memory_alone",
        calls::pin_holder_takes_cleaned_memory_alone,
    ),
    (
        "a_held_object_outlives_its_program",
        calls::a_held_object_outlives_its_program,
    ),
    (
        "pin_holders_go_without_the_its",
        calls::pin_holders_go_without_the_its,
    ),
    (
        "a_pin_holder_fills_and_empties_twice",
        calls::a_pin_holder_fills_and_empties_twice,
    ),
    (
        "a_pin_holder_given_away_ends_with_its_receiver",
        calls::a_pin_holder_given_away_ends_with_its_receiver,
    ),
    (
        "a_pinned_object_goes_at_its_payers_level",
        calls::a_pinned_object_goes_at_its_payers_level,
    ),
    (
        "windows_of_the_running_process_are_counted",
        calls::windows_of_the_running_process_are_counted,
    ),
    (
        "the_report_of_an_serror_starts_with_the_syndrome",
        calls::the_report_of_an_serror_starts_with_the_syndrome,
    ),
    (
        "every_kind_of_cleanup_took_obj_at_most_once",
        every_kind_of_cleanup_took_obj_at_most_once,
    ),
];

/// Tests that failed so far, the EL0 tests' included.
static FAILED: AtomicU32 = AtomicU32::new(0);

/// The level of the cleanup the tests' own releases start: the tests run
/// the queue dry themselves (cleanup::drain), so any level will do.
pub const CAUSE: u8 = 1;

/// The quota of the tests' processes that have no parent: more than any
/// of them takes, a full table and a gigabyte of tables included.
pub const QUOTA: u64 = 16 << 20;
/// The quota of a child with a thread or two (spec 7.5).
pub const CHILD_QUOTA: u64 = 64 << 10;

/// Tests of the icount build besides TESTS and the EL0 tests: the first
/// checks that the run is under -icount, the others measure the portions
/// of the long calls of memory objects, the timers of programs, device
/// windows, the calls of upcalls and process_kill with a level, whose
/// counts mean instructions only there (spec 15.3).
const ICOUNT_ONLY: usize = if cfg!(feature = "icount") { 18 } else { 0 };

/// The tests of a build come in two images, which keep each under the size
/// a test image may have: the first runs TESTS and, with `icount`, the
/// measurements of the portions; the second, built with the feature
/// `el0-half`, runs the EL0 tests alone. Together they are the whole set,
/// and xtask runs both for each kind of build (`Variant::el0_half`).
#[cfg(feature = "el0-half")]
pub fn run(_: &Boot) -> ! {
    let _test = crate::obj::test_scope();
    el0::run()
}

/// How many TEST lines this image prints.
fn count() -> usize {
    #[cfg(feature = "el0-half")]
    return el0::count();
    #[cfg(not(feature = "el0-half"))]
    return ICOUNT_ONLY + TESTS.len();
}

#[cfg(not(feature = "el0-half"))]
pub fn run(boot: &Boot) -> ! {
    #[cfg(feature = "icount")]
    report(
        "virtual_time_counts_instructions",
        virtual_time_counts_instructions(),
    );
    for (name, test) in TESTS {
        report(name, test(boot));
    }
    #[cfg(feature = "icount")]
    {
        report(
            "debug_calls_are_measured",
            calls::debug_calls_are_measured(boot),
        );
        report(
            "memory_portions_are_measured",
            calls::memory_portions_are_measured(boot),
        );
        report(
            "wake_sections_are_measured",
            calls::wake_sections_are_measured(boot),
        );
        report(
            "teardown_portions_are_measured",
            calls::teardown_portions_are_measured(boot),
        );
        report(
            "timer_firing_is_measured",
            calls::timer_firing_is_measured(boot),
        );
        report(
            "budget_firing_is_measured",
            calls::budget_firing_is_measured(boot),
        );
        report(
            "budget_chain_firing_is_measured",
            calls::budget_chain_firing_is_measured(boot),
        );
        report(
            "budget_review_chain_firing_is_measured",
            calls::budget_review_chain_firing_is_measured(boot),
        );
        report(
            "drain_sections_weigh_their_threads",
            calls::drain_sections_weigh_their_threads(boot),
        );
        report(
            "budget_reply_chain_firing_is_measured",
            calls::budget_reply_chain_firing_is_measured(boot),
        );
        report(
            "lift_walks_are_measured",
            calls::lift_walks_are_measured(boot),
        );
        report(
            "budget_notice_firing_is_measured",
            calls::budget_notice_firing_is_measured(boot),
        );
        report(
            "reply_receive_is_measured",
            calls::reply_receive_is_measured(boot),
        );
        report(
            "device_windows_are_measured",
            calls::device_windows_are_measured(boot),
        );
        report(
            "upcall_calls_are_measured",
            calls::upcall_calls_are_measured(boot),
        );
        report(
            "process_kill_with_a_level_is_measured",
            calls::process_kill_with_a_level_is_measured(boot),
        );
        report(
            "suspension_paths_are_measured",
            calls::suspension_paths_are_measured(boot),
        );
    }
    finish()
}

/// What a test with nothing to run on this machine returns where another gives its
/// verdict: `report` prints `TEST <name> skipped: <why>`, which counts no
/// failure, and `cargo xtask kernel-test` on several CPUs fails a run that
/// skips for the lack of CPUs.
pub(crate) const NEEDS_TWO_CPUS: &str = "skipped: needs 2 CPUs";
pub(crate) const NEEDS_THREE_CPUS: &str = "skipped: needs 3 CPUs";
pub(crate) const NEEDS_FOUR_CPUS: &str = "skipped: needs 4 CPUs";
pub(crate) const NEEDS_ONE_CPU: &str = "skipped: needs one CPU alone";
pub(crate) const NEEDS_A_CPU_NUMBER: &str = "skipped: needs a CPU number with no CPU";
pub(crate) const NEEDS_ITS: &str = "skipped: needs an ITS";

fn report(name: &str, result: Result<(), &'static str>) {
    match result {
        Ok(()) => kprintln!("TEST {name} ok"),
        Err(why) if why.starts_with("skipped: ") => kprintln!("TEST {name} {why}"),
        Err(why) => {
            FAILED.fetch_add(1, Ordering::Relaxed);
            kprintln!("TEST {name} FAIL {why}");
        }
    }
}

/// Prints the verdict and powers the machine off (spec 14): xtask judges
/// the run by this line. The line counts the tests of the build, so that
/// xtask notices a TEST line lost in the output.
fn finish() -> ! {
    let failed = FAILED.load(Ordering::Relaxed);
    let total = count();
    // A call no test of the build made has no maximum: "not measured", so
    // that 0 does not read as a free call (debug_write, and 29, a retired
    // number).
    #[cfg(feature = "measure")]
    for (number, &ticks) in crate::syscall::call_maxima().iter().enumerate().skip(1) {
        if ticks == 0 {
            kprintln!("call maximum ticks: {number}=not measured");
        } else {
            kprintln!("call maximum ticks: {number}={ticks}");
        }
    }
    #[cfg(feature = "measure")]
    {
        let (longest, serving) = crate::obj::longest_hold();
        kprintln!("obj hold ticks: longest={longest} serving={serving}");
        for (kind, held) in crate::obj::holds_by_kind().iter().enumerate() {
            if *held != 0 {
                kprintln!("obj hold kind ticks: {kind}={held}");
            }
        }
        for (k, (took, kind)) in crate::obj::stretches_by_takes().iter().enumerate() {
            if *took != 0 {
                kprintln!("obj takes ticks: {k}={took}");
                kprintln!("obj takes kind: {k}={kind}");
            }
        }
        for (kind, (k, took)) in crate::obj::takes_by_kind().iter().enumerate() {
            if *took != 0 {
                kprintln!("obj takes of kind: {kind} k={k} ticks={took}");
            }
        }
    }
    kprintln!("TESTS DONE total={total} failed={failed}");
    crate::psci::system_off()
}

/// Call `number` of `t` as an entry makes it: in a stretch of its own for
/// the takes of OBJ (obj::stretch_begins), which the code of the test
/// before and after stays out of.
fn dispatch(t: NonNull<crate::thread::Thread>, number: u16) {
    #[cfg(feature = "measure")]
    crate::obj::stretch_begins(crate::arch::timer::now());
    crate::syscall::dispatch(t, number);
    #[cfg(feature = "measure")]
    crate::obj::stretch_ends(crate::arch::timer::now());
}

/// The portions of cleanup of every kind (spec 7.7) have run in the tests
/// before this one, and `cleanup::portion` stops the kernel at one that
/// took `OBJ` more than once: so each kind 46 to 53 takes it at most once
/// in the builds with the checks (the others leave this to xtask). The bits
/// are the kinds `obj::CLEAN_*`.
fn every_kind_of_cleanup_took_obj_at_most_once(_: &Boot) -> Result<(), &'static str> {
    #[cfg(not(obj_checks))]
    return Ok(());
    #[cfg(obj_checks)]
    every_kind_seen()
}

#[cfg(obj_checks)]
fn every_kind_seen() -> Result<(), &'static str> {
    use crate::obj::{
        CLEAN_CHANNEL, CLEAN_FIRE, CLEAN_IRQ, CLEAN_MEMORY, CLEAN_PROCESS, CLEAN_SESSION,
        CLEAN_THREAD, CLEAN_TIMER,
    };
    let seen = crate::obj::cleanups_seen();
    for kind in [
        CLEAN_THREAD,
        CLEAN_CHANNEL,
        CLEAN_SESSION,
        CLEAN_TIMER,
        CLEAN_IRQ,
        CLEAN_FIRE,
        CLEAN_MEMORY,
        CLEAN_PROCESS,
    ] {
        check(
            seen & 1 << kind != 0,
            "a kind of cleanup ran in none of the tests before this one",
        )?;
    }
    Ok(())
}

fn check(ok: bool, why: &'static str) -> Result<(), &'static str> {
    if ok { Ok(()) } else { Err(why) }
}

/// Counter cost of a switch that keeps FP state in registers and of one that
/// stores and restores it: the line is the measurement, and the check says
/// that the save and load run at all. Both loops have the same count and
/// counter reads. They run in turns and each is judged by its smallest turn: a
/// stop of the machine only adds time.
fn fp_switch_cost_is_measured(_: &Boot) -> Result<(), &'static str> {
    const ROUNDS: usize = 1_000;
    const TURNS: usize = 8;
    let mut regs = FpRegs::ZERO;
    let (mut no_fp, mut fp) = (u64::MAX, u64::MAX);
    for _ in 0..TURNS {
        let start = timer::now();
        for _ in 0..ROUNDS {
            core::hint::black_box(&mut regs);
        }
        no_fp = no_fp.min(timer::now() - start);
        let start = timer::now();
        for _ in 0..ROUNDS {
            if cfg!(feature = "break-fp-switch-skipped") {
                core::hint::black_box(&mut regs);
            } else {
                crate::arch::user::save_fp(&mut regs);
                crate::arch::user::load_fp(&regs);
            }
        }
        fp = fp.min(timer::now() - start);
    }
    kprintln!("fp switch ticks: rounds={ROUNDS} no_fp={no_fp} fp={fp}");
    check(
        fp > 2 * no_fp,
        "FP save and load cost no more than twice the control loop",
    )
}

/// RAM of the machine as the device tree reports it.
fn ram_size(boot: &Boot) -> u64 {
    boot.info.memory.as_slice().iter().map(|r| r.size).sum()
}

/// The device tree of QEMU's `virt` as xtask runs it: one bank of RAM at
/// 0x4000_0000, the PL011, the GIC of either version, the PSCI conduit of
/// the machine (qemu_psci_conduit) and the boot image.
fn device_tree_matches_qemu_virt(boot: &Boot) -> Result<(), &'static str> {
    let info = &boot.info;
    // xtask runs the tests on machines with 512 MiB and 2 GiB.
    let memory = info.memory.as_slice();
    check(
        memory.len() == 1
            && memory[0].base == 0x4000_0000
            && [512 << 20, 2 << 30].contains(&memory[0].size),
        "memory is not 512 MiB or 2 GiB at 0x4000_0000",
    )?;
    check(
        info.uart_pl011.map(|r| r.base) == Some(0x0900_0000),
        "PL011 is not at 0x0900_0000",
    )?;
    // xtask runs the tests on QEMU's GICv2 and GICv3.
    let gic = info.gic.ok_or("no GIC in the device tree")?;
    let [dist, cpu] = gic.mapped();
    check(
        dist.base == 0x0800_0000,
        "GIC distributor is not at 0x0800_0000",
    )?;
    match gic.version {
        GicVersion::V2 => check(
            cpu.base == 0x0801_0000,
            "GIC CPU interface is not at 0x0801_0000",
        )?,
        GicVersion::V3 => check(
            cpu.base == 0x080A_0000,
            "GIC redistributors are not at 0x080A_0000",
        )?,
    }
    check(
        info.psci == qemu_psci_conduit(registers::id_aa64pfr0_el1()),
        "PSCI conduit is not the one QEMU gives this machine",
    )?;
    check(info.initrd.is_some(), "no boot image in /chosen")
}

/// The PSCI conduit QEMU's `virt` gives a machine with no EL3 whose CPU
/// has ID_AA64PFR0_EL1 `pfr0`: SMC when EL2 is implemented
/// (`virtualization=on`, where an HVC would go to the hypervisor's EL2),
/// HVC when it is not. The EL2 field (bits 11:8) is 0 without EL2.
fn qemu_psci_conduit(pfr0: u64) -> PsciConduit {
    if (pfr0 >> 8) & 0xf == 0 {
        PsciConduit::Hvc
    } else {
        PsciConduit::Smc
    }
}

/// QEMU writes 32 random bytes to `/chosen/rng-seed`. `boot::take_seed`
/// moves them to the page of init's seed (abi::INIT_SEED), with their
/// length first, and leaves zeros in the tree (spec 13.3): nothing in the
/// tree gives them to a reader of it afterwards. The kernel keeps no
/// copy, so the page is the only place they are in.
fn boot_seed_is_taken_and_cleared_in_the_tree(boot: &Boot) -> Result<(), &'static str> {
    let seed = boot.info.seed.ok_or("the tree has no rng-seed")?;
    if seed.size != 32 {
        return Err("rng-seed is not 32 bytes");
    }
    let tree = (LINEAR_BASE + (boot.dtb.base + seed.base) as usize) as *const u8;
    // SAFETY: `parse` took the range from the blob, which the linear map
    // reaches.
    let before: [u8; 32] = core::array::from_fn(|i| unsafe { tree.add(i).read_volatile() });
    if before.iter().all(|&b| b == 0) {
        return Err("rng-seed is zero before it is taken");
    }
    let mut page = [0u32; 1 + abi::INIT_SEED_MAX / 4];
    // SAFETY: the page is aligned to 4 bytes and has room for the length
    // and SEED_MAX bytes; nothing else uses it.
    unsafe { crate::boot::take_seed(boot, page.as_mut_ptr().cast()) };
    // SAFETY: the page holds 4 + 64 bytes and `take_seed` wrote its first 36.
    let bytes: &[u8] = unsafe { core::slice::from_raw_parts(page.as_ptr().cast(), 4 + 32) };
    if bytes[..4] != 32u32.to_le_bytes() || bytes[4..] != before {
        return Err("the page does not hold the length and the seed");
    }
    // SAFETY: as for `before`.
    if (0..32).any(|i| unsafe { tree.add(i).read_volatile() } != 0) {
        return Err("rng-seed is still in the tree");
    }
    Ok(())
}

/// The identity seed of the loader (abi::INIT_IDENTITY): `boot::take_identity_from` moves the
/// 32 bytes of a tree of the test's own to the page, in the state READY, and leaves zeros in the
/// tree. In every other case the page holds no seed and every copy in the tree is cleared first:
/// the loader's failure code, a malformed tree (a seed of 31 or 33 bytes, two seeds), an all-zero
/// seed; no property gives NONE. The kernel keeps no copy. (The decision itself is
/// `abi::identity_state`, with host tests.)
fn identity_seed_is_taken_and_cleared_in_the_tree(_boot: &Boot) -> Result<(), &'static str> {
    use crate::boot::take_identity_from;
    let word = |page: &[u32; 10], i: usize| u32::from_le(page[i]);
    let want: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let zero_tree = |t: &[u8]| {
        t.iter().all(|b| {
            // SAFETY: a reference to a byte of the tree of this test is valid for a read.
            unsafe { core::ptr::read_volatile(b) == 0 }
        })
    };
    // READY: the seed in the page, the tree cleared.
    let mut tree = want;
    let mut page = [0u32; 10];
    // SAFETY: the page is aligned to 4 bytes and holds 8 + 32 bytes, the tree is 32 bytes and
    // both are this function's.
    let (state, clear) = unsafe {
        take_identity_from(
            &[(tree.as_mut_ptr(), 32)],
            false,
            None,
            page.as_mut_ptr().cast(),
        )
    };
    // SAFETY: the page is 40 bytes.
    let bytes: &[u8] = unsafe { core::slice::from_raw_parts(page.as_ptr().cast(), 40) };
    if state != abi::IDENTITY_READY
        || word(&page, 0) != abi::IDENTITY_READY
        || word(&page, 1) != 0
        || bytes[8..] != want
    {
        return Err("the page does not hold the state READY and the seed");
    }
    if !clear || !zero_tree(&tree) {
        return Err("the identity seed is still in the tree");
    }
    // The failure code, a short seed, a long seed, two seeds, a bad flag: FAILED, no seed in the
    // page, every copy cleared.
    let (mut a1, mut a2, mut b1, mut b2) = (want, want, want, want);
    let mut short = [0x41u8; 31];
    let mut long = [0x42u8; 33];
    /// The name, the copies of the seed in the tree, the parser's flag, the loader's code and the
    /// code that the page must hold.
    type Case<'a, 'b> = (&'a str, &'a mut [&'b mut [u8]], bool, Option<u32>, u32);
    let cases: [Case; 5] = [
        ("code", &mut [&mut a1], false, Some(2), 2),
        (
            "short",
            &mut [&mut short],
            false,
            None,
            abi::IDENTITY_FAILED_BAD_TREE,
        ),
        (
            "long",
            &mut [&mut long],
            false,
            None,
            abi::IDENTITY_FAILED_BAD_TREE,
        ),
        (
            "two",
            &mut [&mut a2, &mut b1],
            false,
            None,
            abi::IDENTITY_FAILED_BAD_TREE,
        ),
        (
            "bad",
            &mut [&mut b2],
            true,
            None,
            abi::IDENTITY_FAILED_BAD_TREE,
        ),
    ];
    for (_, trees, bad, failed, code) in cases {
        let mut copies = [(core::ptr::null_mut::<u8>(), 0usize); 4];
        for (slot, t) in copies.iter_mut().zip(trees.iter_mut()) {
            t.fill(0x5a);
            *slot = (t.as_mut_ptr(), t.len());
        }
        let n = trees.len();
        let mut page = [0xffff_ffffu32; 10];
        // SAFETY: as above.
        let (state, clear) =
            unsafe { take_identity_from(&copies[..n], bad, failed, page.as_mut_ptr().cast()) };
        // SAFETY: the page is 40 bytes.
        let bytes: &[u8] = unsafe { core::slice::from_raw_parts(page.as_ptr().cast(), 40) };
        if state != abi::IDENTITY_FAILED
            || word(&page, 0) != abi::IDENTITY_FAILED
            || word(&page, 1) != code
            || bytes[8..].iter().any(|&b| b != 0)
        {
            return Err("a failed identity leaves another state or a seed in the page");
        }
        if !clear || !trees.iter().all(|t| zero_tree(t)) {
            return Err("a failed identity leaves a copy of the seed in the tree");
        }
    }
    // An all-zero seed is FAILED with the code for it.
    let mut zero = [0u8; 32];
    let mut page = [0u32; 10];
    // SAFETY: as above.
    let (state, _) = unsafe {
        take_identity_from(
            &[(zero.as_mut_ptr(), 32)],
            false,
            None,
            page.as_mut_ptr().cast(),
        )
    };
    if state != abi::IDENTITY_FAILED || word(&page, 1) != abi::IDENTITY_FAILED_ZERO_SEED {
        return Err("an all-zero identity seed is not FAILED");
    }
    // Nothing in the tree: NONE.
    let mut page = [0u32; 10];
    // SAFETY: as above.
    let (state, _) = unsafe { take_identity_from(&[], false, None, page.as_mut_ptr().cast()) };
    if state != abi::IDENTITY_NONE || word(&page, 0) != abi::IDENTITY_NONE {
        return Err("no property is not NONE");
    }
    Ok(())
}

/// The GIC runs as the device tree names it (spec 9): the driver's version
/// is the node's, and the priority mask lets DEFAULT_PRIORITY through; on
/// a GICv3 the CPU interface is reached through system registers
/// (ICC_SRE_EL1.SRE), Group 1 is on at the CPU interface
/// (ICC_IGRPEN1_EL1) and at the distributor, with affinity routing
/// (GICD_CTLR).
fn gic_matches_the_device_tree(boot: &Boot) -> Result<(), &'static str> {
    let gic = boot.info.gic.ok_or("no GIC in the device tree")?;
    check(
        gic::version() == gic.version,
        "the GIC driver is not of the device tree's version",
    )?;
    check(
        gic::priority_mask() == PRIORITY_MASK,
        "the priority mask is not PRIORITY_MASK",
    )?;
    if gic.version == GicVersion::V2 {
        return Ok(());
    }
    check(
        registers::icc_sre_el1() & ICC_SRE_SRE != 0,
        "ICC_SRE_EL1.SRE is clear",
    )?;
    check(
        registers::icc_igrpen1_el1() & 1 != 0,
        "ICC_IGRPEN1_EL1 leaves Group 1 off",
    )?;
    check(
        gic::control() & GICD_CTLR_V3 == GICD_CTLR_V3,
        "GICD_CTLR lacks affinity routing or Group 1",
    )
}

/// On a GICv3 every line is in Group 1, which the CPU takes as IRQ; in
/// Group 0 it would come as FIQ (spec 9). A GICv2's groups stay as the
/// firmware left them.
fn every_line_is_group_1(_: &Boot) -> Result<(), &'static str> {
    check(
        gic::version() == GicVersion::V2 || (0..gic::lines()).all(gic::is_group_1),
        "a line is in Group 0",
    )
}

/// Every shared line goes to this CPU (spec 9): GICD_ITARGETSR holds this
/// CPU's interface bit on a GICv2, the byte its banked GICD_ITARGETSR0 to 7
/// hold (line 0's, kcore::gic::own_interface), or reads as zero where the
/// GIC has one CPU interface only (IHI 0048B 4.3.12, as QEMU's);
/// GICD_IROUTER holds this CPU's affinity on a GICv3, and not IROUTER_ANY.
fn shared_lines_route_to_this_cpu(_: &Boot) -> Result<(), &'static str> {
    let here = match gic::version() {
        GicVersion::V2 => gic::route(0),
        GicVersion::V3 => kcore::gic::irouter(registers::mpidr_el1()),
    };
    check(
        (FIRST_SPI..gic::lines()).all(|line| gic::route(line) == here),
        "a shared line goes to another CPU",
    )?;
    check(
        gic::version() == GicVersion::V2 || here & IROUTER_ANY == 0,
        "a shared line goes to any CPU",
    )
}

/// On a GICv3 this CPU's redistributor is awake: GICR_WAKER has neither
/// ProcessorSleep nor ChildrenAsleep.
fn redistributor_is_awake(_: &Boot) -> Result<(), &'static str> {
    check(
        gic::version() == GicVersion::V2
            || gic::waker() & (WAKER_PROCESSOR_SLEEP | WAKER_CHILDREN_ASLEEP) == 0,
        "the redistributor sleeps",
    )
}

/// No device window reaches a page of any region of the GIC's node (spec
/// 9), the first or the last, whichever the version.
fn device_window_refuses_every_gic_page(boot: &Boot) -> Result<(), &'static str> {
    let gic = boot.info.gic.ok_or("no GIC in the device tree")?;
    for r in gic.regs.as_slice() {
        let last = (r.end() - 1) & !(PAGE_SIZE - 1);
        for page in [r.base & !(PAGE_SIZE - 1), last] {
            check(
                memory::check_window(page, 1) == Err(Error::InvalidArgs),
                "a window over a page of the GIC was allowed",
            )?;
        }
    }
    Ok(())
}

fn boot_image_is_readable_through_linear_map(boot: &Boot) -> Result<(), &'static str> {
    let initrd = boot.info.initrd.ok_or("no boot image in /chosen")?;
    // SAFETY: the boot image is RAM, and the kernel page tables map all RAM.
    let head = unsafe {
        core::slice::from_raw_parts((LINEAR_BASE + initrd.base as usize) as *const u8, 8)
    };
    check(
        head == b"STAFBOOT",
        "boot image does not start with STAFBOOT",
    )
}

fn kernel_runs_in_upper_half_with_mmu_on(_: &Boot) -> Result<(), &'static str> {
    check(
        kernel_runs_in_upper_half_with_mmu_on as *const () as usize >= KERNEL_VIRT,
        "code runs below the kernel window",
    )?;
    check(registers::sctlr_el1() & 1 == 1, "SCTLR_EL1.M is clear")?;
    check(registers::current_el() == 1, "kernel is not at EL1")
}

fn identity_map_is_dropped(_: &Boot) -> Result<(), &'static str> {
    let table = (registers::ttbr0_el1() & TTBR_ROOT_MASK) as usize;
    // SAFETY: TTBR0 points at boot_empty_l0 inside the kernel image, whose GiB is in the linear map.
    let l0 = unsafe { core::slice::from_raw_parts((LINEAR_BASE + table) as *const u64, 512) };
    check(l0.iter().all(|&e| e == 0), "TTBR0 still maps something")
}

/// Immediate of the BRK marker that proves the exception return path.
const TEST_BRK: u16 = 0x51;

/// Immediate of the last BRK skipped in kernel code.
static LAST_BRK: AtomicU64 = AtomicU64::new(u64::MAX);

/// A BRK in kernel code (testpoint::skip_brk): the test marker is recorded
/// and stepped over; any other BRK stops the kernel, as in the build that
/// ships, since Rust lowers aborts and unreachable code to BRK.
pub fn brk(imm: u16) -> bool {
    if imm != TEST_BRK {
        return false;
    }
    LAST_BRK.store(u64::from(imm), Ordering::Relaxed);
    true
}

fn brk_is_caught_and_execution_resumes(_: &Boot) -> Result<(), &'static str> {
    LAST_BRK.store(u64::MAX, Ordering::Relaxed);
    // SAFETY: the exception handler records BRK and returns past it.
    unsafe { core::arch::asm!("brk #{imm}", imm = const TEST_BRK) };
    check(
        LAST_BRK.load(Ordering::Relaxed) == u64::from(TEST_BRK),
        "BRK was not recorded",
    )
}

fn usable_memory_leaves_the_boot_alone(boot: &Boot) -> Result<(), &'static str> {
    let taken = [Some(boot.kernel_image), Some(boot.dtb), boot.info.initrd];
    let mut total = 0;
    for u in boot.usable.as_slice() {
        check(
            u.base.is_multiple_of(4096) && u.size.is_multiple_of(4096),
            "usable region is not page-aligned",
        )?;
        for t in taken.iter().flatten() {
            check(
                u.end() <= t.base || u.base >= t.end(),
                "usable memory overlaps the kernel, the device tree or the boot image",
            )?;
        }
        total += u.size;
    }
    let ram = ram_size(boot);
    check(
        total > ram - (12 << 20) && total < ram,
        "usable memory is not just under the machine's RAM",
    )
}

fn frames_are_aligned_distinct_and_usable(boot: &Boot) -> Result<(), &'static str> {
    let meta = phys::metadata();
    let mut guard = phys::FRAMES.lock();
    let frames = guard.as_mut().ok_or("no frame allocator")?;
    let before = frames.free_frames();
    let a = frames.alloc(0).ok_or("out of frames")?;
    let b = frames.alloc(0).ok_or("out of frames")?;
    let big = frames.alloc(9).ok_or("no 2 MiB block")?;
    check(a != b, "two allocations returned the same frame")?;
    check(big.is_multiple_of(2 << 20), "2 MiB block is misaligned")?;
    for (pa, size) in [(a, PAGE_SIZE), (b, PAGE_SIZE), (big, 2 << 20)] {
        check(
            boot.usable
                .as_slice()
                .iter()
                .any(|u| pa >= u.base && pa + size <= u.end()),
            "a block lies outside usable RAM",
        )?;
        check(
            pa + size <= meta.base || pa >= meta.end(),
            "a block overlaps the allocator's metadata",
        )?;
    }
    for (pa, pattern) in [(a, 0xA5A5_u64), (b, 0x5A5A)] {
        let p = (LINEAR_BASE + pa as usize) as *mut u64;
        // SAFETY: the frame was just allocated and lies in the linear map.
        let back = unsafe {
            p.write_volatile(pattern);
            p.read_volatile()
        };
        check(back == pattern, "a frame does not keep what was written")?;
    }
    frames.free(a, 0);
    frames.free(b, 0);
    frames.free(big, 9);
    check(
        frames.free_frames() == before,
        "free frame count did not come back",
    )
}

/// Walks the live kernel tables through the linear map; never allocates.
struct LiveTables;

// SAFETY: it never allocates and never writes; reads reach the live
// kernel tables through the linear map.
unsafe impl TableMemory for LiveTables {
    fn alloc_table(&mut self) -> Option<u64> {
        None
    }
    fn free_table(&mut self, _: u64) {
        panic!("the live-table walk frees nothing");
    }
    fn read(&self, pa: u64) -> u64 {
        // SAFETY: the walk only reads the live kernel tables.
        unsafe { LinearMem::new() }.read(pa)
    }
    fn write(&mut self, _: u64, _: u64) {
        panic!("the live-table walk writes nothing");
    }
}

fn translates(par: u64) -> bool {
    par & 1 == 0
}

fn kernel_tables() -> PageTable {
    PageTable::from_root(registers::ttbr1_el1() & TTBR_ROOT_MASK)
}

/// Leaf descriptor of `va` in the live kernel tables.
fn kernel_descriptor(va: usize) -> Option<u64> {
    kernel_tables()
        .translate(&LiveTables, va as u64)
        .map(|(_, d)| d)
}

/// Calls `f` with the first and last page of every RAM region and the first
/// page of every GiB inside it, so a machine with more than 1 GiB also
/// probes RAM the boot page tables did not map.
fn for_each_ram_probe(
    boot: &Boot,
    mut f: impl FnMut(u64) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let ram = memmap::usable::<32>(boot.info.memory.as_slice(), boot.info.no_map.as_slice())
        .map_err(|_| "too many RAM regions")?;
    for r in ram.as_slice() {
        f(r.base)?;
        let mut gib = (r.base / GIB + 1) * GIB;
        while gib < r.end() {
            f(gib)?;
            gib += GIB;
        }
        f(r.end() - PAGE_SIZE)?;
    }
    Ok(())
}

fn kernel_text_is_read_only_and_data_writable(_: &Boot) -> Result<(), &'static str> {
    let text = kernel_text_is_read_only_and_data_writable as *const () as usize;
    check(
        translates(registers::at_s1e1r(text)),
        "kernel text is not readable",
    )?;
    check(
        !translates(registers::at_s1e1w(text)),
        "kernel text is writable",
    )?;
    let data = &LAST_BRK as *const _ as usize;
    check(
        translates(registers::at_s1e1w(data)),
        "kernel data is not writable",
    )
}

fn only_kernel_text_is_executable(_: &Boot) -> Result<(), &'static str> {
    let layout = symbols::image_layout();
    let text = kernel_descriptor(layout.start).ok_or("kernel text is unmapped")?;
    let rodata = kernel_descriptor(layout.text_end).ok_or("kernel rodata is unmapped")?;
    let data = kernel_descriptor(layout.rodata_end).ok_or("kernel data is unmapped")?;
    check(text & PXN == 0, "kernel text is not executable")?;
    check(rodata & PXN != 0, "kernel rodata is executable")?;
    check(data & PXN != 0, "kernel data is executable")
}

fn command_queue_keeps_the_order(_: &Boot) -> Result<(), &'static str> {
    crate::cmd::reader_order()
}

fn stack_guard_page_is_unmapped(_: &Boot) -> Result<(), &'static str> {
    let guard = symbols::image_layout().stack_guard;
    check(
        !translates(registers::at_s1e1r(guard)),
        "the stack guard page is mapped",
    )
}

/// The slot of each CPU the machine has besides the boot one is mapped, the
/// stack and the emergency stack below it, with the guard page between them
/// unmapped; the slots of the CPUs it has not are unmapped whole, and take no
/// memory. The stack is found at the top the CPU is given.
fn other_cpus_have_stacks_only_when_present(boot: &Boot) -> Result<(), &'static str> {
    let stacks = crate::smp::stacks();
    let listed = boot.info.cpus.as_slice().len();
    let has_psci = boot.info.psci != PsciConduit::None;
    let wanted = if has_psci {
        listed.saturating_sub(1).min(MAX_CPUS - 1)
    } else {
        0
    };
    check(stacks == wanted, "not one stack to each other CPU")?;
    let page = PAGE_SIZE as usize;
    for cpu in 1..MAX_CPUS {
        let top = karch::cpu::stack_top_of(cpu);
        let bottom = top - KERNEL_STACK_SIZE;
        let guard = bottom - page;
        let slot = top - SLOT;
        if cpu <= stacks {
            for va in [slot, guard - 8, bottom, top - 8] {
                check(
                    translates(registers::at_s1e1w(va)),
                    "a stack of another CPU is not writable",
                )?;
            }
            check(
                !translates(registers::at_s1e1r(guard)),
                "the guard page of another CPU is mapped",
            )?;
        } else {
            for va in [slot, guard - 8, bottom, top - 8] {
                check(
                    !translates(registers::at_s1e1r(va)),
                    "a CPU that is not there has a stack",
                )?;
            }
        }
    }
    Ok(())
}

/// The layout exception entry relies on (vectors.S): the boot stack aligned
/// to twice its size, the emergency stack right below the guard page and
/// inside the range where no trap frame fits, so an entry on it starts over
/// at its top; the emergency stack is writable and never executable.
fn kernel_stacks_suit_the_overflow_check(_: &Boot) -> Result<(), &'static str> {
    let stack = symbols::boot_stack();
    check(
        stack.start.is_multiple_of(2 * KERNEL_STACK_SIZE) && stack.len() == KERNEL_STACK_SIZE,
        "the boot stack is not 64 KiB aligned to 128 KiB",
    )?;
    let emergency = symbols::emergency_stack();
    check(
        emergency.end == symbols::image_layout().stack_guard,
        "the emergency stack does not end at the guard page",
    )?;
    check(
        !frame_fits(emergency.start) && !frame_fits(emergency.end - 16),
        "a trap frame fits on the emergency stack",
    )?;
    for va in [emergency.start, emergency.end - 8] {
        check(
            translates(registers::at_s1e1w(va)),
            "the emergency stack is not writable",
        )?;
        check(
            kernel_descriptor(va).is_some_and(|d| d & PXN != 0),
            "the emergency stack is executable",
        )?;
    }
    Ok(())
}

fn physical_addresses_do_not_translate(boot: &Boot) -> Result<(), &'static str> {
    check(
        !translates(registers::at_s1e1r(boot.kernel_pa as usize)),
        "the kernel's physical address still translates through TTBR0",
    )
}

fn linear_map_covers_all_ram(boot: &Boot) -> Result<(), &'static str> {
    for_each_ram_probe(boot, |pa| {
        check(
            translates(registers::at_s1e1r(LINEAR_BASE + pa as usize)),
            "RAM is missing from the linear map",
        )
    })
}

fn boot_stack_linear_map_and_devices_are_not_executable(boot: &Boot) -> Result<(), &'static str> {
    let kernel_never_executes = |va: usize| kernel_descriptor(va).is_some_and(|d| d & PXN != 0);
    let stack = symbols::boot_stack();
    for va in [stack.start, stack.end - 1] {
        check(
            kernel_never_executes(va),
            "the boot stack is unmapped or executable",
        )?;
    }
    for_each_ram_probe(boot, |pa| {
        check(
            kernel_never_executes(LINEAR_BASE + pa as usize),
            "the linear map is unmapped or executable",
        )
    })?;
    for dev in devices(boot) {
        check(
            kernel_never_executes(LINEAR_BASE + dev.base as usize),
            "a device is unmapped or executable",
        )?;
    }
    Ok(())
}

/// The devices the kernel maps: the PL011 and the GIC's blocks
/// (bootinfo::Gic::blocks).
fn devices(boot: &Boot) -> impl Iterator<Item = Region> {
    let gic = boot.info.gic.iter().flat_map(Gic::blocks);
    boot.info.uart_pl011.into_iter().chain(gic)
}

fn console_is_device_memory(boot: &Boot) -> Result<(), &'static str> {
    let uart = boot.info.uart_pl011.ok_or("no PL011 in the device tree")?;
    let d = kernel_descriptor(LINEAR_BASE + uart.base as usize).ok_or("the PL011 is unmapped")?;
    check(
        attr_index(d) == MAIR_DEVICE,
        "the PL011 is not mapped as device memory",
    )
}

fn pools_take_pages_from_the_frame_allocator(_: &Boot) -> Result<(), &'static str> {
    let before = phys::free_frames();
    let mut pool: Pool<[u64; 32]> = Pool::new();
    let mut src = KernelPages;
    let mut objects = [None; 40];
    for (i, slot) in objects.iter_mut().enumerate() {
        *slot = Some(
            pool.alloc(&mut src, [i as u64; 32])
                .map_err(|_| "out of pages")?,
        );
    }
    check(
        pool.pages() == 3,
        "40 objects of 256 bytes did not take 3 pages",
    )?;
    check(
        phys::free_frames() == before - 3,
        "pool pages did not come from the frame allocator",
    )?;
    for (i, object) in objects.iter().flatten().enumerate() {
        // SAFETY: the object is live.
        let last = unsafe { object.as_ref()[31] };
        check(last == i as u64, "an object lost its value")?;
    }
    for object in objects.iter().flatten() {
        // SAFETY: each object is live and not used afterwards.
        unsafe { pool.free(*object) };
    }
    check(
        pool.in_use() == 0,
        "objects are still in use after freeing all",
    )
}

/// CNTFRQ_EL0 is the frequency of a machine xtask runs (spec 10): 62.5
/// MHz of QEMU's cortex-a72 and cortex-a53 under TCG, or 24 MHz of Apple's
/// processor under HVF; and the counter moves.
fn virtual_counter_runs_at_the_reported_frequency(_: &Boot) -> Result<(), &'static str> {
    check(
        matches!(timer::frequency(), 62_500_000 | 24_000_000),
        "CNTFRQ_EL0 is neither the 62.5 MHz of QEMU's TCG nor the 24 MHz of HVF",
    )?;
    let start = timer::now();
    check(
        (0..1_000_000).any(|_| timer::now() > start),
        "the virtual counter does not move",
    )
}

/// Wake-ups `wait_for_timer` allows before giving up. `wfi` may end without
/// a pending interrupt; an interrupt that never comes hangs the test instead.
const WAKE_UPS: usize = 1000;

/// Sleeps with interrupts masked until the GIC hands out an interrupt, which
/// must be the timer's.
fn wait_for_timer() -> Result<Ack, &'static str> {
    for _ in 0..WAKE_UPS {
        if let Some(ack) = gic::wait() {
            if ack.intid() == timer::INTID {
                return Ok(ack);
            }
            gic::end(ack);
            return Err("an interrupt other than the timer's arrived");
        }
    }
    Err("the timer interrupt did not arrive")
}

fn timer_interrupt_arrives_through_the_gic(_: &Boot) -> Result<(), &'static str> {
    check(
        gic::is_enabled(timer::INTID) && gic::priority(timer::INTID) == DEFAULT_PRIORITY,
        "the timer line is masked or has another priority",
    )?;
    let deadline = timer::clock().deadline_after(timer::now(), 1_000_000);
    timer::arm(deadline);
    let ack = wait_for_timer()?;
    let fired = timer::now();
    let condition = timer::fired();
    let active = gic::is_active(timer::INTID);
    // The line is level-triggered: quiet the timer before the EOI.
    timer::disarm();
    gic::end(ack);
    check(fired >= deadline, "the timer fired before its deadline")?;
    check(
        condition,
        "the timer interrupt came without the timer's condition",
    )?;
    check(active, "the timer interrupt is not active before its EOI")?;
    check(
        !gic::is_active(timer::INTID),
        "the timer interrupt is still active after its EOI",
    )?;
    nothing_pending("an interrupt is pending after the EOI")
}

/// Under HVF with QEMU's GIC the virtual CPU's IRQ line keeps the state of
/// the last exit: a timer that fired and was disarmed since still shows in
/// ISR_EL1 until the next exit to QEMU, such as a read of a register of the
/// GIC. The acknowledgement is such a read, and it must find nothing.
pub(crate) fn drop_stale_signal() -> Result<(), &'static str> {
    if arch::irq_pending() {
        nothing_pending("an interrupt is pending before the call")?;
    }
    Ok(())
}

/// Err with `error` when the GIC hands out an interrupt. That interrupt
/// gets its EOI, so a failed test leaves no line active for the next.
fn nothing_pending(error: &'static str) -> Result<(), &'static str> {
    match gic::acknowledge() {
        Some(ack) => {
            gic::end(ack);
            Err(error)
        }
        None => Ok(()),
    }
}

fn past_deadline_fires_at_once(_: &Boot) -> Result<(), &'static str> {
    let clock = timer::clock();
    let start = timer::now();
    timer::arm(start.saturating_sub(clock.ns_to_ticks(1_000_000)));
    let ack = wait_for_timer()?;
    let waited = clock.ns_until(start, timer::now());
    timer::disarm();
    gic::end(ack);
    // An upper bound on time holds only where time counts instructions:
    // elsewhere a stall of the host could take longer.
    if cfg!(feature = "icount") {
        check(
            waited < 1_000_000,
            "a deadline in the past did not fire at once",
        )?;
    }
    Ok(())
}

/// A deadline centuries away must not wrap into the past: the timer stays
/// quiet while 1 ms of counter time passes.
fn far_deadline_does_not_fire(_: &Boot) -> Result<(), &'static str> {
    let clock = timer::clock();
    let start = timer::now();
    timer::arm(clock.deadline_after(start, u64::MAX));
    let later = clock.deadline_after(start, 1_000_000);
    while timer::now() < later {}
    let fired = gic::acknowledge();
    timer::disarm();
    match fired {
        Some(ack) => {
            gic::end(ack);
            Err("a deadline centuries away fired")
        }
        None => Ok(()),
    }
}

/// GICC_IAR with nothing to hand out reads a spurious INTID, which gets no
/// EOI; so does a line the distributor or the redistributor masks, and the
/// line comes once it is unmasked. Neither disturbs the next real interrupt.
/// The lines are made pending by hand: the GIC that HVF has from macOS hands
/// out the virtual timer's line while its enable is off.
fn spurious_interrupt_needs_no_eoi(_: &Boot) -> Result<(), &'static str> {
    nothing_pending("IAR handed out an interrupt with nothing pending")?;
    for intid in [SPARE_PPI, SPARE_SPI] {
        masked_line_waits_for_its_unmask(intid)?;
    }
    timer::arm(0);
    let ack = wait_for_timer()?;
    timer::disarm();
    gic::end(ack);
    check(
        !gic::is_active(timer::INTID),
        "the timer interrupt is still active after its EOI",
    )
}

/// A PPI and a shared line with no device on the machines of the tests.
const SPARE_PPI: u32 = 20;
const SPARE_SPI: u32 = 40;

fn masked_line_waits_for_its_unmask(intid: u32) -> Result<(), &'static str> {
    // Open first: the boot leaves every line masked.
    gic::unmask(intid);
    gic::mask(intid);
    gic::set_pending(intid);
    let clock = timer::clock();
    let until = clock.deadline_after(timer::now(), 100_000);
    while timer::now() < until {}
    let masked = gic::acknowledge();
    let handed_out = masked.is_some();
    if let Some(ack) = masked {
        gic::end(ack);
    }
    // The line comes now, so the mask was all that held it.
    gic::unmask(intid);
    // A poll with a bound: where the mask did not hold, the line is gone and
    // no interrupt would end a `wfi`.
    let until = clock.deadline_after(timer::now(), 100_000_000);
    let mut came = gic::acknowledge();
    while came.is_none() && timer::now() < until {
        came = gic::acknowledge();
    }
    gic::mask(intid);
    let right = came.as_ref().map(Ack::intid) == Some(intid);
    if let Some(ack) = came {
        gic::end(ack);
    }
    check(!handed_out, "IAR handed out a masked line")?;
    check(right, "a pending line did not come once it was unmasked")
}

/// On real hardware a level line may reach the GIC once more after the EOI
/// that followed a disarm. The handler then finds the timer off and treats
/// INTID 27 as spurious. The test gets an INTID 27 in hand with the timer
/// off by disarming after the acknowledgement: the GIC that HVF has from
/// macOS takes no pending state written for this line.
fn timer_line_without_istatus_is_spurious(_: &Boot) -> Result<(), &'static str> {
    timer::arm(0);
    let ack = wait_for_timer()?;
    timer::disarm();
    let fired = timer::fired();
    gic::end(ack);
    check(!fired, "a disarmed timer says its deadline has passed")?;
    check(
        !gic::is_active(timer::INTID),
        "the timer interrupt is still active after its EOI",
    )?;
    nothing_pending("an interrupt is pending after the EOI")
}

/// Long kernel operations poll for pending interrupts (spec 7.7): ISR_EL1
/// shows one while PSTATE masks it, and none once it is acknowledged.
fn pending_interrupt_shows_while_masked(_: &Boot) -> Result<(), &'static str> {
    check(
        !arch::irq_pending(),
        "ISR_EL1 shows an interrupt with nothing pending",
    )?;
    timer::arm(0);
    let seen = (0..1_000_000).any(|_| arch::irq_pending());
    let ack = wait_for_timer()?;
    // The acknowledgement shows in ISR_EL1 after a context
    // synchronization; without it HVF's GIC still shows the line.
    // SAFETY: a barrier has no other effect.
    unsafe { core::arch::asm!("isb", options(nostack, preserves_flags)) };
    let after_ack = arch::irq_pending();
    timer::disarm();
    gic::end(ack);
    check(seen, "ISR_EL1 does not show the pending timer interrupt")?;
    check(
        !after_ack,
        "ISR_EL1 still shows the interrupt after its acknowledgement",
    )?;
    check(
        !arch::irq_pending(),
        "ISR_EL1 shows an interrupt after the EOI",
    )
}

/// A segment of the wait for the ITS makes its first read whatever is
/// pending, and ends at a pending interrupt after a read that shows nothing
/// (`its::wait_once`). With `its-slow` the ITS seems slow, so the segment
/// makes exactly one read and says no; without it the first read shows the
/// command run. Nothing to test where there is no ITS.
fn its_wait_ends_at_a_pending_interrupt(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(NEEDS_ITS);
    }
    let pos = arch::its::send(&[kcore::its::Command::sync(arch::its::rdbase(0))]);
    timer::arm(0);
    let seen = (0..1_000_000).any(|_| arch::irq_pending());
    #[cfg(feature = "its-slow")]
    let before = arch::its::slow_left();
    let ran = arch::its::wait_once(pos);
    #[cfg(feature = "its-slow")]
    let reads = before.wrapping_sub(arch::its::slow_left());
    let ack = wait_for_timer()?;
    timer::disarm();
    gic::end(ack);
    arch::its::wait(pos, "SYNC");
    check(seen, "the timer interrupt did not become pending")?;
    #[cfg(feature = "its-slow")]
    {
        check(!ran, "a slow ITS showed its commands run in one read")?;
        check(
            reads == 1,
            "the wait did not end at the pending interrupt after one read",
        )?;
    }
    #[cfg(not(feature = "its-slow"))]
    check(ran, "the first read of a wait did not see the commands run")?;
    Ok(())
}

/// The check of a count (`its::mapped`, what irq_ack asks) says no for
/// commands the ITS was not told about, reading GITS_CREADR to know, and says
/// yes once they ran, with no further read. The commands sent are not the
/// commands run (kernel decision irq-ack, 2026-12-18): a check that takes
/// them for run commands loses the first MSI of a binding. Nothing to test
/// where there is no ITS.
fn its_mapped_waits_for_the_count_run(_: &Boot) -> Result<(), &'static str> {
    if !arch::its::present() {
        return Err(NEEDS_ITS);
    }
    // Everything sent so far has run, so the count seen is the count sent.
    arch::its::ring();
    arch::its::wait(
        arch::its::send(&[kcore::its::Command::sync(arch::its::rdbase(0))]),
        "SYNC",
    );
    arch::its::hold_back(1);
    let target = arch::its::stats().2;
    #[cfg(not(feature = "its-slow"))]
    let before = arch::its::creadr_reads();
    check(
        !arch::its::mapped(target),
        "a command the ITS was not told about was taken for run",
    )?;
    // With `its-slow` the ITS seems slow and answers without a read.
    #[cfg(not(feature = "its-slow"))]
    check(
        arch::its::creadr_reads() > before,
        "the check did not read GITS_CREADR for a count not seen run",
    )?;
    arch::its::ring();
    check(
        (0..10_000_000).any(|_| arch::its::mapped(target)),
        "the ITS did not run the commands it was told about",
    )?;
    let after = arch::its::creadr_reads();
    check(
        arch::its::mapped(target),
        "the commands ran and the check says they did not",
    )?;
    check(
        arch::its::creadr_reads() == after,
        "the check read GITS_CREADR for a count seen run",
    )
}

fn asids_are_as_wide_as_tcr_allows(_: &Boot) -> Result<(), &'static str> {
    check(
        registers::tcr_el1() & (1 << 36) != 0,
        "TCR_EL1.AS is clear on a CPU with 16-bit ASIDs",
    )?;
    check(
        aspace::asid_bits() == 16,
        "the ASID allocator is not 16 bits wide",
    )
}

/// A user address for the address space tests: 4 MiB, away from 0.
const USER_VA: usize = 0x40_0000;
const PAGE: usize = PAGE_SIZE as usize;

/// PAR_EL1.PA, bits [47:12], after a translation that succeeded.
const PAR_PA: u64 = 0x0000_FFFF_FFFF_F000;

/// A frame from the allocator, every word of it set to `pattern`.
fn frame_with(pattern: u64) -> Result<u64, &'static str> {
    let pa = phys::FRAMES
        .lock()
        .as_mut()
        .ok_or("no frame allocator")?
        .alloc(0)
        .ok_or("out of frames")?;
    // SAFETY: the frame was just taken from the allocator.
    let mut mem = unsafe { LinearMem::new() };
    for i in 0..PAGE_SIZE / 8 {
        mem.write(pa + i * 8, pattern);
    }
    Ok(pa)
}

fn free_frame(pa: u64) {
    phys::FRAMES
        .lock()
        .as_mut()
        .expect("frame allocator")
        .free(pa, 0);
}

/// The word at user address `va` in the active address space.
fn read_user(va: usize) -> u64 {
    // SAFETY: the caller has mapped `va` in the active space. The
    // cortex-a72 and cortex-a53 have no PAN, so EL1 reads pages that EL0
    // may read.
    unsafe { (va as *const u64).read_volatile() }
}

/// An address space that a test destroys when it is done with it, also on
/// an early return, and the quota its tables are charged to. Only `drop`
/// takes the space out.
struct TestSpace(Option<AddressSpace>, Account);

impl Drop for TestSpace {
    fn drop(&mut self) {
        if let Some(space) = self.0.take() {
            space.destroy(&mut self.1);
        }
    }
}

impl core::ops::Deref for TestSpace {
    type Target = AddressSpace;
    fn deref(&self) -> &AddressSpace {
        self.0.as_ref().expect("a test space until it drops")
    }
}

impl core::ops::DerefMut for TestSpace {
    fn deref_mut(&mut self) -> &mut AddressSpace {
        self.0.as_mut().expect("a test space until it drops")
    }
}

fn new_space() -> Result<TestSpace, &'static str> {
    let mut quota = Account::new(QUOTA);
    AddressSpace::new(&mut quota)
        .map(|space| TestSpace(Some(space), quota))
        .map_err(|_| "no frame for a root table")
}

fn map(space: &mut TestSpace, va: usize, pa: u64, attrs: Attrs) -> Result<(), &'static str> {
    let TestSpace(Some(tables), quota) = space else {
        return Err("a test space after its drop");
    };
    tables
        .map(va, pa, PAGE_SIZE, attrs, quota)
        .map_err(|_| "a user page did not map")
}

/// A retired address space, as `release_space` leaves one to qsbr.
#[repr(C)]
struct Retiree {
    /// First: `reclaim_retiree` gets the node and takes it for the whole.
    node: crate::qsbr::Deferred,
    release: Option<SpaceRelease>,
}

const RETIREES: usize = 8;

struct Retirees(UnsafeCell<([Retiree; RETIREES], [crate::qsbr::Deferred; 2])>);

// SAFETY: the tests run one at a time on CPU 0, which alone reaches it.
unsafe impl Sync for Retirees {}

static RETIRED: Retirees = Retirees(UnsafeCell::new((
    [const {
        Retiree {
            node: crate::qsbr::Deferred::new(),
            release: None,
        }
    }; RETIREES],
    [const { crate::qsbr::Deferred::new() }; 2],
)));

unsafe fn reclaim_retiree(d: NonNull<crate::qsbr::Deferred>) {
    // SAFETY: the node is the first field of a `Retiree` of RETIRED.
    let release = unsafe { &mut (*d.as_ptr().cast::<Retiree>()).release };
    release.as_mut().expect("a retired space").drop_asid();
}

unsafe fn reclaim_nothing(_: NonNull<crate::qsbr::Deferred>) {}

/// Retires RETIREES spaces that ran here and two plain objects behind them,
/// each space in a section of its own, `around` run before each.
fn retire_spaces(quota: &mut Account) -> Result<(), &'static str> {
    let all = RETIRED.0.get();
    for i in 0..RETIREES {
        let mut space = AddressSpace::new(quota).map_err(|_| "no frame for a root table")?;
        space.activate();
        // SAFETY: CPU 0 alone reaches RETIRED, and the node is in no list:
        // the last round freed it.
        unsafe {
            let retiree = &raw mut (*all).0[i];
            (*retiree).release = Some(space.retire_quiet());
            let _section = crate::obj::lock();
            crate::qsbr::retire_space(
                NonNull::new_unchecked(&raw mut (*retiree).node),
                reclaim_retiree,
            );
        }
    }
    for i in 0..2 {
        // SAFETY: as above.
        unsafe {
            let node = NonNull::new_unchecked(&raw mut (*all).1[i]);
            crate::qsbr::retire(node, reclaim_nothing);
        }
    }
    Ok(())
}

/// Gives back the tables of the spaces `retire_spaces` retired.
fn free_retired(quota: &mut Account) -> Result<(), &'static str> {
    for i in 0..RETIREES {
        // SAFETY: CPU 0 alone reaches RETIRED, and the period passed.
        let release = unsafe { &mut (*RETIRED.0.get()).0[i].release };
        let space = release.as_mut().ok_or("no retired space")?;
        for _ in 0..1024 {
            if space.step(quota) {
                break;
            }
        }
        check(space.is_spent(), "a space kept its ASID past its section")?;
        *release = None;
    }
    Ok(())
}

/// A section of the reclaim of qsbr frees one retired address space at most,
/// whose release walks the CPUs; the objects that are no space go up to
/// RECLAIM_BATCH a section as before. Under `measure` the holds of the retire
/// and of the reclaim of a space are printed for 1 CPU and for MAX_CPUS
/// marked as running: the difference is what the loops over the CPUs cost.
fn a_section_reclaims_one_address_space(_: &Boot) -> Result<(), &'static str> {
    if crate::smp::cpus() > 1 {
        return Err(NEEDS_ONE_CPU);
    }
    crate::qsbr::quiesce();
    let mut quota = Account::new(QUOTA);
    retire_spaces(&mut quota)?;
    let before = crate::obj::takes();
    crate::qsbr::quiesce();
    let sections = crate::obj::takes().wrapping_sub(before);
    free_retired(&mut quota)?;
    check(
        usize::from(sections) == RETIREES,
        "a section freed two address spaces, or a plain object took one of its own",
    )?;
    #[cfg(feature = "measure")]
    {
        let one = holds_of_a_round(&mut quota, 1)?;
        crate::mm::aspace::asid_ran_on(MAX_CPUS - 1);
        let all = holds_of_a_round(&mut quota, MAX_CPUS)?;
        kprintln!(
            "hold rows ticks: retire of a space {} with 1 CPU, {} with {MAX_CPUS} marked; \
             reclaim of one {} and {}",
            one.0,
            all.0,
            one.1,
            all.1
        );
    }
    Ok(())
}

/// The longest hold of the sections that retire a space, and of those that
/// reclaim, with `cpus` CPUs marked as running.
#[cfg(feature = "measure")]
fn holds_of_a_round(quota: &mut Account, cpus: usize) -> Result<(u64, u64), &'static str> {
    const KINDS: [u64; 2] = [0, crate::obj::ENTRY_RECLAIM];
    let saved = KINDS.map(|k| crate::obj::swap_hold(k, 0));
    crate::smp::mark_running(cpus);
    let retired = retire_spaces(quota);
    // The CPUs marked hold nothing: the periods can end.
    crate::qsbr::idle_marked(cpus);
    crate::qsbr::quiesce();
    crate::smp::mark_running(1);
    // The retire rang the marked CPUs. They never started, so their blocks
    // hold no affinity, and a GICv3 took each SGI for CPU 0: it is pending
    // here.
    let rung = calls::take_command_sgi();
    let holds = KINDS.map(|k| crate::obj::swap_hold(k, 0));
    for (k, (old, new)) in KINDS.into_iter().zip(saved.into_iter().zip(holds)) {
        crate::obj::swap_hold(k, old.max(new));
    }
    retired?;
    rung?;
    free_retired(quota)?;
    Ok((holds[0], holds[1]))
}

fn user_pages_follow_their_rights(_: &Boot) -> Result<(), &'static str> {
    let frame = frame_with(0x1111)?;
    let result = check_user_rights(frame);
    free_frame(frame);
    result
}

fn check_user_rights(frame: u64) -> Result<(), &'static str> {
    let mut space = new_space()?;
    let pages = [
        (USER_VA, Attrs::USER_RODATA),
        (USER_VA + PAGE, Attrs::USER_DATA),
        (USER_VA + 2 * PAGE, Attrs::USER_TEXT),
    ];
    for (va, attrs) in pages {
        map(&mut space, va, frame, attrs)?;
    }
    space.activate();
    for (va, attrs) in pages {
        let (_, d) = space
            .translate(va)
            .ok_or("a user page is not in the tables")?;
        check(d & NG != 0, "a user page is global")?;
        check(d & PXN != 0, "the kernel may execute a user page")?;
        check(
            (d & UXN == 0) == attrs.user_exec,
            "EL0 may execute a page it should not, or the other way round",
        )?;
        let read = registers::at_s1e0r(va);
        check(
            translates(read) && read & PAR_PA == frame,
            "EL0 cannot read its page",
        )?;
        check(
            translates(registers::at_s1e0w(va)) == attrs.write,
            "EL0 may write a page it should not, or the other way round",
        )?;
        check(
            translates(registers::at_s1e1r(va)),
            "the kernel cannot read a user page",
        )?;
    }
    check(
        !translates(registers::at_s1e0r(USER_VA + 3 * PAGE)),
        "a page nobody mapped translates",
    )
}

fn switching_spaces_switches_translations(_: &Boot) -> Result<(), &'static str> {
    let first = frame_with(0xA1)?;
    let second = frame_with(0xB2)?;
    let result = check_two_spaces(first, second);
    free_frame(first);
    free_frame(second);
    result
}

fn check_two_spaces(first: u64, second: u64) -> Result<(), &'static str> {
    let mut a = new_space()?;
    let mut b = new_space()?;
    map(&mut a, USER_VA, first, Attrs::USER_DATA)?;
    map(&mut b, USER_VA, second, Attrs::USER_DATA)?;
    a.activate();
    check(
        read_user(USER_VA) == 0xA1,
        "the first space misses its page",
    )?;
    b.activate();
    check(
        read_user(USER_VA) == 0xB2,
        "the second space sees the first one's page",
    )?;
    a.activate();
    check(
        read_user(USER_VA) == 0xA1,
        "the first space sees the second one's page",
    )?;
    let (x, y) = (a.asid(), b.asid());
    check(
        x.is_some() && y.is_some() && x != y && x != Some(0) && y != Some(0),
        "two live spaces share an ASID or run with the kernel's",
    )
}

/// Two spaces map one address to different frames and run, one after the
/// other, with the same ASID of two generations: the TLB entry the first
/// one left must not show through in the second.
fn asid_rollover_hides_old_mappings(_: &Boot) -> Result<(), &'static str> {
    let first = frame_with(0xA1)?;
    let second = frame_with(0xB2)?;
    let result = check_rollover(first, second);
    free_frame(first);
    free_frame(second);
    result
}

fn check_rollover(first: u64, second: u64) -> Result<(), &'static str> {
    let mut a = new_space()?;
    let mut b = new_space()?;
    map(&mut a, USER_VA, first, Attrs::USER_DATA)?;
    map(&mut b, USER_VA, second, Attrs::USER_DATA)?;
    let start = aspace::asid_generation();
    aspace::use_up_asids();
    a.activate();
    let first_asid = a.asid();
    check(
        aspace::asid_generation() == start + 1 && first_asid.is_some_and(|asid| asid != 0),
        "running out of ASIDs did not begin a new generation",
    )?;
    check(
        read_user(USER_VA) == 0xA1,
        "the first space misses its page",
    )?;
    aspace::use_up_asids();
    // The slow side of an activation is the one that begins a generation.
    #[cfg(feature = "measure")]
    let before = crate::obj::swap_hold(crate::obj::ENTRY_ASID, 0);
    b.activate();
    #[cfg(feature = "measure")]
    {
        let held = crate::obj::swap_hold(crate::obj::ENTRY_ASID, before);
        crate::obj::swap_hold(crate::obj::ENTRY_ASID, before.max(held));
        kprintln!("asid_rollover hold: {held}");
    }
    check(
        aspace::asid_generation() == start + 2 && b.asid() == first_asid,
        "the second rollover did not hand out the first ASID again",
    )?;
    check(
        read_user(USER_VA) == 0xB2,
        "a reused ASID shows the old space's page",
    )?;
    check(
        a.asid().is_none(),
        "an ASID of the old generation is still valid",
    )?;
    a.activate();
    check(
        a.asid().is_some_and(|asid| Some(asid) != first_asid),
        "the old space did not get a new ASID",
    )?;
    check(
        read_user(USER_VA) == 0xA1,
        "the old space lost its page in the new generation",
    )
}

/// A space goes while its ASID still tags a TLB entry; the next space gets
/// the same ASID and must not see the old page.
fn released_asid_hides_old_mappings(_: &Boot) -> Result<(), &'static str> {
    let first = frame_with(0xA1)?;
    let second = frame_with(0xB2)?;
    let result = check_released_asid(first, second);
    free_frame(first);
    free_frame(second);
    result
}

fn check_released_asid(first: u64, second: u64) -> Result<(), &'static str> {
    let mut a = new_space()?;
    let mut b = new_space()?;
    map(&mut a, USER_VA, first, Attrs::USER_DATA)?;
    map(&mut b, USER_VA, second, Attrs::USER_DATA)?;
    a.activate();
    check(
        read_user(USER_VA) == 0xA1,
        "the first space misses its page",
    )?;
    let asid = a.asid();
    // Only the ASID of `a` comes free when it goes.
    aspace::use_up_asids();
    let generation = aspace::asid_generation();
    // Destroys the space.
    drop(a);
    b.activate();
    check(
        aspace::asid_generation() == generation && b.asid() == asid,
        "the next space did not get the ASID of the one that went",
    )?;
    check(
        read_user(USER_VA) == 0xB2,
        "a released ASID shows the page of the space that went",
    )
}

fn destroying_a_space_returns_its_tables(_: &Boot) -> Result<(), &'static str> {
    let before = phys::free_frames();
    let frame = frame_with(0)?;
    let result = check_table_count(frame, before);
    free_frame(frame);
    result?;
    check(
        phys::free_frames() == before,
        "the tables did not go back to the frame allocator",
    )
}

/// Maps one frame at five addresses that need 13 tables between them, the
/// root included, each charged to the space's quota, and runs the space;
/// it is destroyed when this returns.
fn check_table_count(frame: u64, before: u64) -> Result<(), &'static str> {
    let mut space = new_space()?;
    for va in [0x1000, USER_VA, 1 << 30, 1 << 39, USER_END - PAGE] {
        map(&mut space, va, frame, Attrs::USER_RODATA)?;
    }
    check(
        phys::free_frames() == before - 14,
        "13 tables and a page did not come from the frame allocator",
    )?;
    check(
        space.1.used() == 13 * PAGE_SIZE,
        "the tables are not charged to the quota a page each",
    )?;
    space.activate();
    Ok(())
}

fn ttbr0_is_empty_outside_processes(boot: &Boot) -> Result<(), &'static str> {
    let empty = image_pa(boot.kernel_pa, symbols::empty_table());
    check(
        registers::ttbr0_el1() == empty,
        "TTBR0 is not the empty table with ASID 0 after the tests before",
    )?;
    let frame = frame_with(0xD4)?;
    let result = check_deactivate(frame, empty);
    free_frame(frame);
    result
}

fn check_deactivate(frame: u64, empty: u64) -> Result<(), &'static str> {
    let mut space = new_space()?;
    map(&mut space, USER_VA, frame, Attrs::USER_DATA)?;
    space.activate();
    check(
        registers::ttbr0_el1() >> 48 != 0,
        "an address space runs with the kernel's ASID",
    )?;
    aspace::deactivate();
    check(
        registers::ttbr0_el1() == empty,
        "deactivate did not bring back the empty table",
    )?;
    check(
        !translates(registers::at_s1e0r(USER_VA)),
        "a user page translates outside processes",
    )?;
    space.activate();
    // Destroys the running space.
    drop(space);
    check(
        registers::ttbr0_el1() == empty,
        "destroying the running space left TTBR0 on its tables",
    )
}

fn system_registers_open_el0(_: &Boot) -> Result<(), &'static str> {
    check(
        registers::sctlr_el1() == SCTLR_EL1,
        "SCTLR_EL1 is not the value for programs at EL0",
    )?;
    // The other CPUs (`cargo xtask sctlr-cpus` runs this with several).
    let others = (1..MAX_CPUS).map(crate::smp::sctlr).filter(|&v| v != 0);
    check(
        others.clone().count() == crate::smp::cpus() - 1,
        "a CPU left no SCTLR_EL1 to compare",
    )?;
    check(
        others.clone().all(|v| v == SCTLR_EL1),
        "SCTLR_EL1 of another CPU is not the value for programs at EL0",
    )?;
    check(
        registers::cpacr_el1() == CPACR_EL1,
        "FP and SIMD instructions trap",
    )?;
    check(
        registers::cntkctl_el1() == sysreg::cntkctl_el1(crate::arch::timer::frequency()),
        "EL0 cannot read the virtual counter, or can reach more timer registers",
    )?;
    check(
        registers::mdscr_el1() == MDSCR_EL1,
        "EL0 reaches the debug channel, or debug events are on",
    )?;
    check(
        !sysreg::has_pmu(registers::id_aa64dfr0_el1()) || registers::pmuserenr_el0() == 0,
        "EL0 reaches the performance monitors",
    )
}

/// EL0 reaches no kernel address: neither the image, nor the stacks, nor
/// the linear map, nor the devices.
fn kernel_memory_is_closed_to_el0(boot: &Boot) -> Result<(), &'static str> {
    // AT has no fetch variant, and AP alone does not keep EL0 from
    // fetching: every kernel page needs UXN. A probe the kernel cannot read
    // proves nothing.
    let closed = |va: usize| {
        translates(registers::at_s1e1r(va))
            && !translates(registers::at_s1e0r(va))
            && !translates(registers::at_s1e0w(va))
            && kernel_descriptor(va).is_some_and(|d| d & UXN != 0)
    };
    let layout = symbols::image_layout();
    for va in [
        layout.start,
        layout.text_end,
        layout.rodata_end,
        symbols::emergency_stack().start,
        symbols::boot_stack().start,
        symbols::boot_stack().end - 8,
    ] {
        check(closed(va), "EL0 reaches the kernel image or a kernel stack")?;
    }
    for_each_ram_probe(boot, |pa| {
        check(
            closed(LINEAR_BASE + pa as usize),
            "EL0 reaches the linear map",
        )
    })?;
    for dev in devices(boot) {
        check(
            closed(LINEAR_BASE + dev.base as usize),
            "EL0 reaches a device",
        )?;
    }
    Ok(())
}

/// A payer's pool pages stay its own (spec 7.8): a child with a quota of
/// eight pages fills its pool of threads until NO_MEMORY and lets every
/// thread go; the first block of its handle table then gets NO_MEMORY at
/// once, since the pages of the threads' pool keep its quota. Over the run
/// the pools take at most a page per page of the quota and one more, and
/// once the child goes the pages and the free frames are back. A first
/// child with nothing in it gives the root's pool of shells and its table
/// their pages.
fn pool_churn_stays_under_the_quota(_: &Boot) -> Result<(), &'static str> {
    const Q: u64 = 8 * PAGE_SIZE;
    cleanup::drain();
    let root = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let first = child_with(root, Q, 16, 63).and_then(|(_, h)| {
        process::close_handle(root, h, CAUSE).map_err(|_| "the child's handle did not close")
    });
    cleanup::drain();
    // A child whose quota does not add up would stop the kernel at its
    // stage Shell: on a failure the tree stays, and the failure is named.
    first.and_then(|()| churn(root, Q))?;
    // SAFETY: the test's reference goes, and nothing uses it afterwards.
    unsafe { process::release(root, CAUSE) };
    cleanup::drain();
    Ok(())
}

/// A child of `root` with quota `q` that only a handle in the root's table
/// holds fills its threads, lets them go and asks for a block of its
/// table; it is judged, then killed, and its handle closed. A child that
/// fails the judgement stays.
fn churn(root: NonNull<process::Process>, q: u64) -> Result<(), &'static str> {
    let (taken, frames) = (pages::taken(), phys::free_frames());
    let (child, held) = child_with(root, q, 16, 63)?;
    let mut threads = [None; abi::MAX_THREADS as usize];
    let mut last = Ok(());
    for slot in &mut threads {
        match thread::create(child, USER_VA, USER_VA, 0, 10, Policy::Fifo) {
            Ok(t) => *slot = Some(t),
            Err(e) => {
                last = Err(e);
                break;
            }
        }
    }
    for t in threads.into_iter().flatten() {
        // SAFETY: the test's reference goes; the thread never started.
        unsafe { thread::release(t, CAUSE) };
    }
    cleanup::drain();
    let grew = pages::taken() - taken;
    let block = process::insert_handle(child, Object::Resource, Rights::NONE);
    check(
        last == Err(Error::NoMemory),
        "the threads of the child did not end with NO_MEMORY",
    )?;
    check(
        block.is_err_and(|e| e == Error::NoMemory),
        "a block of the child's table found room in the quota its threads' pages hold",
    )?;
    check(
        grew as u64 <= q / PAGE_SIZE + 1,
        "the pools took more pages than the child's quota and one",
    )?;
    // SAFETY: the root's handle holds the child.
    unsafe { process::end(child, ProcessState::Killed, CAUSE) };
    process::close_handle(root, held, CAUSE).map_err(|_| "the child's handle did not close")?;
    cleanup::drain();
    check(
        pages::taken() == taken && phys::free_frames() == frames,
        "the pages of the child's pools or its frames did not come back",
    )
}

/// The pages of a process's pools go back with its shell, a portion at a
/// time (spec 7.7, 7.8): a root with 130 chunks of handles holds 66 pages
/// of blocks and a list page. Its handles go at the stage Handles and
/// leave the pages in the pool; the shell gives them back at most
/// SHELL_PORTION a portion, and the last one gives the slot back.
fn shell_goes_in_portions(_: &Boot) -> Result<(), &'static str> {
    const CHUNKS: usize = 130;
    const PORTION: usize = kcore::pagelist::FRAMES_PER_SECTION;
    cleanup::drain();
    let processes = process::in_use();
    let p = process::create_root(QUOTA, (CHUNKS * CHUNK) as u32, 63).map_err(|_| "no process")?;
    let taken = pages::taken();
    let filled = (0..CHUNKS * CHUNK)
        .try_for_each(|_| process::insert_handle(p, Object::Resource, Rights::NONE).map(|_| ()));
    let held = pages::taken() - taken;
    // SAFETY: the test's reference, the last, goes; nothing uses it
    // afterwards.
    unsafe { process::release(p, CAUSE) };
    let mut portions = [0; 16];
    let mut n = 0;
    // Only the stage Shell gives pages of pools back.
    while cleanup::top().is_some() {
        let before = pages::taken();
        cleanup::portion();
        let back = before - pages::taken();
        if back > 0 && n < portions.len() {
            portions[n] = back;
            n += 1;
        }
    }
    filled.map_err(|_| "a handle did not go in")?;
    check(
        held == (CHUNKS + 1).div_ceil(2) + 1,
        "the blocks of the table did not take a page for two of them and a list page",
    )?;
    check(
        n == held.div_ceil(PORTION)
            && portions[..n - 1].iter().all(|&pages| pages == PORTION)
            && portions[n - 1] == held - (n - 1) * PORTION,
        "the pages of a shell did not go back a portion at a time",
    )?;
    check(
        pages::taken() == taken && process::in_use() == processes,
        "the shell or pages of its pools stayed",
    )
}

/// A charge that passed always finds a frame (spec 7.8): with the free
/// frames cut down to what a root's quota leaves, the root and its three
/// children fill every kind they pay for by the page, one after another,
/// until their quotas run out: threads with their buffers and the tables
/// over them, handles, children with a page of quota, channels, and
/// sessions and timers of a channel. After every kind the free frames are
/// exactly the part of the quotas of the tree nobody used: no page was
/// taken without its charge, and none that passed its charge missed its
/// frame.
fn paid_charge_always_finds_a_frame(_: &Boot) -> Result<(), &'static str> {
    const PAGES: u64 = 160;
    cleanup::drain();
    let root =
        process::create_root(PAGES * PAGE_SIZE, MAX_HANDLES, 63).map_err(|_| "no process")?;
    let spare = PAGES - process::quota(root).used() / PAGE_SIZE;
    let held = hold_frames_but(spare);
    let result = fill_the_tree(root);
    give_frames_back(held);
    // SAFETY: the test's reference goes, and nothing uses it afterwards;
    // the root's threads would keep it alive, so it ends first.
    unsafe {
        process::end(root, ProcessState::Killed, CAUSE);
        process::release(root, CAUSE);
    }
    cleanup::drain();
    result
}

/// What a process pays for by the page, and fills in `fill_kind`.
#[derive(Clone, Copy)]
enum Kind {
    Threads,
    Handles,
    Children,
    Channels,
    Sessions,
    Timers,
}

const KINDS: [Kind; 6] = [
    Kind::Threads,
    Kind::Handles,
    Kind::Children,
    Kind::Channels,
    Kind::Sessions,
    Kind::Timers,
];

/// Three children of `root`, each filling the kinds in another order, and
/// then the root itself; the free frames are checked after each kind.
fn fill_the_tree(root: NonNull<process::Process>) -> Result<(), &'static str> {
    let mut tree = [Some(root), None, None, None];
    for i in 1..tree.len() {
        tree[i] = Some(child_with(root, 24 * PAGE_SIZE, MAX_HANDLES, 63)?.0);
        for k in 0..KINDS.len() {
            fill_kind(tree[i].expect("the child"), KINDS[(i + k) % KINDS.len()])?;
            frames_match_the_quotas(&tree)?;
        }
    }
    for kind in KINDS {
        fill_kind(root, kind)?;
        frames_match_the_quotas(&tree)?;
    }
    check(
        phys::free_frames() < 8 * tree.len() as u64,
        "the tree did not use up its quotas",
    )
}

/// Objects of `kind` for `p` until its quota runs out: the only error the
/// kind may end with is NO_MEMORY, but for threads past abi::MAX_THREADS,
/// sessions past the slots of their channel (abi::MAX_SLOTS) and timers
/// past abi::MAX_TIMERS. Handles in the table of `p` hold them; the
/// sessions and the timers are of one channel that `p` makes first.
fn fill_kind(p: NonNull<process::Process>, kind: Kind) -> Result<(), &'static str> {
    let buffers = USER_VA + 16 * PAGE;
    let mut target = None;
    for i in 0.. {
        let made = match kind {
            Kind::Handles => process::insert_handle(p, Object::Resource, Rights::NONE).map(|_| ()),
            Kind::Threads => {
                thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo).and_then(|t| {
                    let held = thread::give_buffer(t, buffers + i * PAGE)
                        .and_then(|()| process::insert_handle(p, Object::Thread(t), Rights::NONE));
                    // SAFETY: the test's reference goes; the handle, if it went
                    // in, holds the thread.
                    unsafe { thread::release(t, CAUSE) };
                    held.map(|_| ())
                })
            }
            Kind::Children => process::create_child(p, PAGE_SIZE, 16, 63).and_then(|c| {
                let held = process::insert_handle(p, Object::Process(c), Rights::NONE);
                // SAFETY: as above.
                unsafe { process::release(c, CAUSE) };
                held.map(|_| ())
            }),
            Kind::Channels => held_channel(p).map(drop),
            Kind::Sessions => match target {
                None => held_channel(p).map(|c| target = Some(c)),
                Some(c) => session::create(p, c, i as u64, 10).and_then(|s| {
                    let held = process::insert_handle(p, Object::Session(s), Rights::NONE);
                    // SAFETY: as above.
                    unsafe { session::unref(s, CAUSE) };
                    held.map(|_| ())
                }),
            },
            Kind::Timers => match target {
                None => held_channel(p).map(|c| target = Some(c)),
                Some(c) => timers::create(p, c, 0, 10).and_then(|t| {
                    let held = process::insert_handle(p, Object::Timer(t), Rights::NONE);
                    // SAFETY: as above.
                    unsafe { timers::release(t, CAUSE) };
                    held.map(|_| ())
                }),
            },
        };
        match made {
            Ok(()) => {}
            Err(Error::NoMemory) => break,
            Err(Error::LimitReached)
                if matches!(kind, Kind::Threads | Kind::Sessions | Kind::Timers) =>
            {
                break;
            }
            Err(_) => return Err("a kind ended with another error than NO_MEMORY"),
        }
    }
    cleanup::drain();
    Ok(())
}

/// A channel of `p`, which a handle of `p` with RECEIVE holds.
fn held_channel(p: NonNull<process::Process>) -> Result<NonNull<channel::Channel>, Error> {
    channel::create(p, 10).and_then(|c| {
        let held = process::insert_handle(p, Object::Channel(c), Rights::RECEIVE);
        // SAFETY: the test's reference goes; the handle, if it went in,
        // holds the channel.
        unsafe { channel::release(c, Rights::NONE, CAUSE) };
        held.map(|_| c)
    })
}

/// The free frames are the part of the quotas of `tree` that nobody used:
/// each process's grandchildren had a page of quota, which their root
/// tables took whole.
fn frames_match_the_quotas(tree: &[Option<NonNull<process::Process>>]) -> Result<(), &'static str> {
    let unused: u64 = tree
        .iter()
        .flatten()
        .map(|&p| process::quota(p))
        .map(|q| q.limit() - q.used())
        .sum();
    check(
        phys::free_frames() * PAGE_SIZE == unused,
        "the free frames are not the part of the quotas nobody used",
    )
}

/// Takes free frames, in the biggest blocks the allocator gives, until
/// only `left` are free; the blocks are linked through their first two
/// words (the next block and its order). Returns the first block.
fn hold_frames_but(left: u64) -> u64 {
    let mut guard = phys::FRAMES.lock();
    let frames = guard.as_mut().expect("frame allocator");
    // SAFETY: the blocks are the test's from their allocation to
    // `give_frames_back`.
    let mut mem = unsafe { LinearMem::new() };
    let mut first = u64::MAX;
    for order in (0..=MAX_ORDER).rev() {
        while frames.free_frames() >= left + (1 << order) {
            let Some(pa) = frames.alloc(order) else {
                break;
            };
            mem.write(pa, first);
            mem.write(pa + 8, u64::from(order));
            first = pa;
        }
    }
    first
}

/// Gives back the blocks `hold_frames_but` took.
fn give_frames_back(mut block: u64) {
    let mut guard = phys::FRAMES.lock();
    let frames = guard.as_mut().expect("frame allocator");
    // SAFETY: as in `hold_frames_but`.
    let mem = unsafe { LinearMem::new() };
    while block != u64::MAX {
        let (next, order) = (mem.read(block), mem.read(block + 8) as u8);
        frames.free(block, order);
        block = next;
    }
}

/// A process with a thread and a mapped memory object gives every frame
/// back when they go. The pools keep the page each takes for its first
/// object, so one round runs before the count.
fn processes_and_threads_return_their_memory(_: &Boot) -> Result<(), &'static str> {
    process_round()?;
    let before = phys::free_frames();
    process_round()?;
    check(
        phys::free_frames() == before,
        "a process or a thread kept frames after it went",
    )?;
    check(
        process::in_use() == 0 && thread::in_use() == 0,
        "a process or a thread is still in its pool",
    )
}

fn process_round() -> Result<(), &'static str> {
    let p = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let before = (phys::free_frames(), process::quota(p).used());
    let result = match memory::create_whole(p, 3) {
        Ok(m) => {
            let mapped = process::map_whole(p, m, USER_VA, Access::ReadWrite);
            let checked = mapped
                .map_err(|_| "three pages did not map")
                .and_then(|()| check_fresh_frames(p, m, before));
            // SAFETY: the reference `create_whole` handed out goes; the
            // mapping, if it went in, holds the object.
            unsafe { memory::release(m, CAUSE) };
            checked.and_then(|()| check_thread_start(p))
        }
        Err(_) => Err("no memory object of three pages"),
    };
    // SAFETY: the process's threads went, the test's reference is the last,
    // and nothing uses it afterwards.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result
}

/// A chain of processes, each holding the only handle to the next: the
/// last reference to the first only queues it, at the level of its cause.
/// Its portion of the stage Handles lets the next one's last reference go,
/// which queues the next at the same level and takes nothing apart inside
/// the portion (spec 7.7). Every later portion frees at most one process, and the
/// queue stays as short as it was: one teardown ends before the next
/// begins. A thread's portion lets the last reference to its process go
/// at the thread's level as well.
fn last_reference_only_queues_the_object(_: &Boot) -> Result<(), &'static str> {
    const CHAIN: usize = 16;
    const LEVEL: u8 = 7;
    cleanup::drain();
    let base = process::in_use();
    let first = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let mut last = first;
    for _ in 1..CHAIN {
        let Ok(next) = process::create_root(QUOTA, 16, 63) else {
            break;
        };
        let held = process::insert_handle(last, Object::Process(next), Rights::NONE);
        // SAFETY: the test's reference goes; the handle, if it went in,
        // holds the process.
        unsafe { process::release(next, CAUSE) };
        if held.is_err() {
            break;
        }
        last = next;
    }
    let whole = process::in_use() == base + CHAIN;
    // SAFETY: the test's reference is the last, and nothing uses it
    // afterwards.
    unsafe { process::release(first, LEVEL) };
    let result = check(whole, "the chain of processes was not built")
        .and_then(|()| portions_one_by_one(base, CHAIN, LEVEL))
        .and_then(|()| thread_portion_keeps_its_level(LEVEL));
    cleanup::drain();
    result
}

/// A thread holds the last reference to its process, and its own last
/// one goes at `level`: the thread's portion lets the process go at the
/// same level, which queues the process there.
/// The item the test below queues and takes: a bare one, which stands for
/// the continuation of a process whose portion took it off the queue.
struct BareItem(core::cell::UnsafeCell<cleanup::Item>);

// SAFETY: one test uses it, on one CPU.
unsafe impl Sync for BareItem {}

static BARE_ITEM: BareItem = BareItem(core::cell::UnsafeCell::new(cleanup::Item::new()));

/// `cleanup::remove` of a queued item takes it out and says so; once a
/// portion took the item off the queue (with no hold of `OBJ`, so that the
/// cancel of a continuation on another CPU may see it so), it says false
/// and leaves the queue alone, where it used to stop the kernel.
fn cleanup_remove_finds_an_item_a_portion_took(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 3;
    cleanup::drain();
    let item = NonNull::new(BARE_ITEM.0.get()).ok_or("no item")?;
    // SAFETY: the item is the test's own, in no queue, and stays in place.
    unsafe {
        cleanup::enqueue(item, cleanup::Work::Timers, LEVEL);
        check(cleanup::remove(item), "a queued item was not removed")?;
        check(cleanup::len() == 0, "the removal left the queue's count")?;
        cleanup::enqueue(item, cleanup::Work::Timers, LEVEL);
    }
    cleanup::portion();
    // SAFETY: as above.
    let removed = unsafe { cleanup::remove(item) };
    check(!removed, "an item a portion took was removed again")?;
    check(
        cleanup::len() == 0 && cleanup::top().is_none(),
        "the second removal touched the queue",
    )
}

fn thread_portion_keeps_its_level(level: u8) -> Result<(), &'static str> {
    let p = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo);
    // SAFETY: the test's reference goes; the thread, if it was made,
    // holds the process.
    unsafe { process::release(p, CAUSE) };
    let t = t.map_err(|_| "no thread")?;
    let threads = thread::in_use();
    // SAFETY: the test's reference to the thread is its last, and nothing
    // uses it afterwards.
    unsafe { thread::release(t, level) };
    cleanup::portion();
    check(
        thread::in_use() + 1 == threads && (cleanup::len(), cleanup::top()) == (1, Some(level)),
        "a thread's portion did not queue its process at its own level",
    )
}

/// `chain` processes above `base` go in portions at `level`, the first
/// one only queueing the next.
fn portions_one_by_one(base: usize, chain: usize, level: u8) -> Result<(), &'static str> {
    check(
        process::in_use() == base + chain && (cleanup::len(), cleanup::top()) == (1, Some(level)),
        "the last reference did more than queue the process at the level of its cause",
    )?;
    // The stages Replies and Children, with no request and no child, then
    // the stage Handles.
    for _ in 0..3 {
        cleanup::portion();
    }
    check(
        process::in_use() == base + chain && (cleanup::len(), cleanup::top()) == (2, Some(level)),
        "a portion did not queue the next process at its own level",
    )?;
    // Each process takes a handful of portions (the table of handles eight
    // entries a portion, a chunk of 64 in eight): a guard against a loop.
    for _ in 0..32 * chain {
        let before = process::in_use();
        cleanup::portion();
        check(
            process::in_use() + 1 >= before,
            "a portion took more than one process apart",
        )?;
        check(
            cleanup::top().is_none_or(|l| l == level) && cleanup::len() <= 3,
            "a portion queued work at another level, or teardowns ran side by side",
        )?;
        if cleanup::top().is_none() {
            break;
        }
    }
    check(
        process::in_use() == base,
        "a process of the chain was not taken apart",
    )
}

/// A process ends and goes in stages, one step a portion, and each portion
/// goes on where the one before stopped (spec 7.7): the end only queues
/// the process at its ceiling, where the stage Threads stops its ready and
/// its stopped thread in one portion; with no request taken and no
/// children, the stages Replies and Children take a portion each;
/// the table an eighth of a chunk a portion; the space first loses TTBR0 and its ASID,
/// and no call reaches its tables from then on, then a table a portion; the
/// buffers of the threads the end stopped in one portion, the process's
/// frames and the stage Quota in one more each. Then the shell stays for
/// the test's reference.
fn teardown_resumes_where_it_stopped(boot: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 9;
    cleanup::drain();
    let (processes, threads) = (process::in_use(), thread::in_use());
    let p = process::create_root(QUOTA, 3 * CHUNK as u32, 63).map_err(|_| "no process")?;
    let made = [0, 1].map(|_| thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo));
    let result = match made {
        [Ok(ready), Ok(stopped)] => fill_for_teardown(p, ready, stopped)
            .and_then(|()| check_stages(boot, p, [ready, stopped], LEVEL)),
        _ => Err("no thread"),
    };
    // SAFETY: the test's references go, and nothing uses them afterwards.
    unsafe {
        for t in made.into_iter().flatten() {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
        process::release(p, CAUSE);
    }
    cleanup::drain();
    result?;
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "the process or its threads stayed in their pools",
    )
}

/// Threads of `buffers_stage_counts_the_handles`.
const CARRIERS: usize = 5;

/// The stage Buffers counts the handles of the threads' requests as work
/// (spec 7.7): CARRIERS threads of a process that never ran, each with a
/// buffer and four handles on their way (Thread::transit), as a request
/// that waited in a queue leaves them. Each of the first four portions of
/// the stage gives 1 buffer back, whose units of six, a frame two and a
/// handle one, fill 6 of its 8, where the six of the next do not fit, and
/// the fifth the last one; the handles go with them, and their channel
/// then too.
fn buffers_stage_counts_the_handles(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 9;
    cleanup::drain();
    let (processes, threads, channels) = (process::in_use(), thread::in_use(), channel::in_use());
    let p = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let payer = process::create_root(QUOTA, 16, 63);
    let c = payer.map_err(|_| "no process").and_then(|payer| {
        let c = channel::create(payer, 10).map_err(|_| "no channel");
        // SAFETY: the test's reference goes; the channel holds the shell.
        unsafe { process::release(payer, CAUSE) };
        c
    });
    let mut carriers = [None; CARRIERS];
    let result = c
        .and_then(|c| give_carriers(p, c, &mut carriers))
        .and_then(|()| check_buffer_portions(p, LEVEL));
    // SAFETY: the test's references go, and nothing uses them afterwards.
    unsafe {
        if let Ok(c) = c {
            channel::release(c, Rights::NONE, CAUSE);
        }
        for t in carriers.into_iter().flatten() {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
        process::release(p, CAUSE);
    }
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use(), channel::in_use()) == (processes, threads, channels),
        "the process, its threads or the channel of their handles stayed",
    )?;
    bare_buffers_take_two_units(LEVEL)?;
    long_calls_take_a_unit_more(LEVEL)
}

/// Threads with a buffer and no handle on their way, one more than a
/// portion of the stage Buffers takes: two units of work each.
const BARE: usize = BUFFERS_PER_PORTION + 1;
const BUFFERS_PER_PORTION: usize = 4;
/// Threads in the middle of a long call, with a buffer and no handle on
/// their way, one more than a portion of the stage Buffers takes: three
/// units of work each, the frame two and the call one.
const CALLERS: usize = CALLERS_PER_PORTION + 1;
const CALLERS_PER_PORTION: usize = 2;

/// The first portion of the stage Buffers of BARE threads with no handles
/// gives back BUFFERS_PER_PORTION buffers, a frame two units of its 8,
/// and the second the last one (spec 7.7).
fn bare_buffers_take_two_units(level: u8) -> Result<(), &'static str> {
    buffers_in_two_portions(level, BARE, BUFFERS_PER_PORTION, false)
}

/// The first portion of the stage Buffers of CALLERS threads, each in the
/// middle of a mem_create, gives back CALLERS_PER_PORTION buffers, a frame
/// two units of its 8 and the call one, and the second the last one; the
/// objects the calls held go with them (spec 7.7).
fn long_calls_take_a_unit_more(level: u8) -> Result<(), &'static str> {
    let objects = memory::in_use();
    buffers_in_two_portions(level, CALLERS, CALLERS_PER_PORTION, true)?;
    check(
        memory::in_use() == objects,
        "the objects of the long calls stayed",
    )
}

/// `count` threads of a process, at most BARE, each with a buffer and no
/// handle on its way, and with `long` each in the middle of a mem_create
/// of 2 * memory::CREATE_PORTION pages, as its first portion leaves it:
/// the first portion of the stage Buffers of the process's end gives back
/// `first` buffers, and the second the last one.
fn buffers_in_two_portions(
    level: u8,
    count: usize,
    first: usize,
    long: bool,
) -> Result<(), &'static str> {
    let (processes, threads) = (process::in_use(), thread::in_use());
    let p = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let mut made = [None; BARE];
    let result = made[..count]
        .iter_mut()
        .enumerate()
        .try_for_each(|(i, slot)| {
            let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo)
                .map_err(|_| "no thread")?;
            *slot = Some(t);
            thread::give_buffer(t, USER_VA + (i + 1) * PAGE).map_err(|_| "no buffer")?;
            if long {
                let m = memory::create(p, 2 * memory::CREATE_PORTION)
                    .map_err(|_| "no memory object")?;
                thread::begin_long(t, Long::Create(m));
                check(!memory::fill(m), "a portion of mem_create made 16 pages")?;
            }
            Ok(())
        })
        .and_then(|()| {
            // SAFETY: the test holds a reference to the process.
            unsafe { process::end(p, ProcessState::Killed, level) };
            for _ in 0..64 {
                if process::progress(p).0 == Stage::Buffers {
                    break;
                }
                cleanup::portion();
            }
            let frames = phys::free_frames();
            cleanup::portion();
            let given = phys::free_frames() - frames;
            cleanup::portion();
            let then = phys::free_frames() - frames - given;
            check(
                given == first as u64 && then == 1,
                "a portion of the stage Buffers did not give back the buffers whose units fit",
            )
        });
    // SAFETY: the test's references go, and nothing uses them afterwards.
    unsafe {
        for t in made.into_iter().flatten() {
            sched::exit(t, CAUSE);
            thread::release(t, CAUSE);
        }
        process::release(p, CAUSE);
    }
    cleanup::drain();
    result?;
    check(
        (process::in_use(), thread::in_use()) == (processes, threads),
        "the process or its threads stayed",
    )
}

/// A thread's own portion lets the handles on its way go (spec 6.1, 7.7):
/// CARRIERS threads of a live process that never ran, each with a buffer
/// and four handles to a channel on their way (Thread::transit), as a
/// request that waited in a queue leaves them. Once their last references
/// go, their portions give the buffers back and release the handles, and
/// the channel goes with them.
fn thread_portion_lets_its_handles_go(_: &Boot) -> Result<(), &'static str> {
    cleanup::drain();
    let (processes, threads, channels) = (process::in_use(), thread::in_use(), channel::in_use());
    let p = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let c = channel::create(p, 10).map_err(|_| "no channel");
    let mut carriers = [None; CARRIERS];
    let result = c.and_then(|c| give_carriers(p, c, &mut carriers));
    // SAFETY: the test's references go, and nothing uses them afterwards;
    // the threads never ran, so each goes with its own portion.
    unsafe {
        if let Ok(c) = c {
            channel::release(c, Rights::NONE, CAUSE);
        }
        for t in carriers.into_iter().flatten() {
            thread::release(t, CAUSE);
        }
    }
    cleanup::drain();
    let gone = (thread::in_use(), channel::in_use()) == (threads, channels);
    // SAFETY: as above.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result?;
    check(
        gone && process::in_use() == processes,
        "the handles on their way stayed with the threads' portions",
    )
}

/// CARRIERS threads of `p` in `carriers`, each with a buffer and four
/// handles to `c` on their way.
fn give_carriers(
    p: NonNull<process::Process>,
    c: NonNull<channel::Channel>,
    carriers: &mut [Option<NonNull<thread::Thread>>; CARRIERS],
) -> Result<(), &'static str> {
    for (i, slot) in carriers.iter_mut().enumerate() {
        let t =
            thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo).map_err(|_| "no thread")?;
        *slot = Some(t);
        thread::give_buffer(t, USER_VA + (i + 1) * PAGE).map_err(|_| "no buffer")?;
        let mut values = [0; 4];
        for v in &mut values {
            *v = process::insert_handle(p, Object::Channel(c), Rights::NONE)
                .map_err(|_| "a handle did not go in")?
                .0;
        }
        // SAFETY: the thread never runs, and its handles on their way are
        // the test's to set.
        unsafe { thread::set_transit(t, process::take_handles(p, &values)) };
    }
    Ok(())
}

fn check_buffer_portions(p: NonNull<process::Process>, level: u8) -> Result<(), &'static str> {
    // SAFETY: the test holds a reference to the process.
    unsafe { process::end(p, ProcessState::Killed, level) };
    for _ in 0..64 {
        if process::progress(p).0 == Stage::Buffers {
            break;
        }
        cleanup::portion();
    }
    let frames = phys::free_frames();
    for portion in 1..CARRIERS as u64 {
        cleanup::portion();
        check(
            process::progress(p).0 == Stage::Buffers && phys::free_frames() == frames + portion,
            "a portion of the stage Buffers did not stop at 1 buffer",
        )?;
    }
    cleanup::portion();
    check(
        process::progress(p).0 == Stage::Mappings
            && phys::free_frames() == frames + CARRIERS as u64,
        "the last portion of the stage Buffers did not give the last one back",
    )
}

/// Three full chunks of handles; a page of a memory object in each of two
/// gigabytes of the space, so that six tables map them; buffers for both
/// threads, one of which is ready; and the space in TTBR0 with an ASID.
fn fill_for_teardown(
    mut p: NonNull<process::Process>,
    ready: NonNull<thread::Thread>,
    stopped: NonNull<thread::Thread>,
) -> Result<(), &'static str> {
    for _ in 0..3 * CHUNK {
        process::insert_handle(p, Object::Resource, Rights::NONE)
            .map_err(|_| "a handle did not go in")?;
    }
    for va in [USER_VA, USER_VA + GIB as usize] {
        let m = memory::create_whole(p, 1).map_err(|_| "no memory object")?;
        let mapped = process::map_whole(p, m, va, Access::ReadWrite);
        // SAFETY: the reference `create_whole` handed out goes; the
        // mapping, if it went in, holds the object.
        unsafe { memory::release(m, CAUSE) };
        mapped.map_err(|_| "a page did not map")?;
    }
    for (t, page) in [(ready, 2), (stopped, 3)] {
        thread::give_buffer(t, USER_VA + page * PAGE).map_err(|_| "no buffer")?;
    }
    thread::start(ready).map_err(|_| "the thread did not start")?;
    // SAFETY: as above.
    unsafe { p.as_mut() }.activate();
    Ok(())
}

fn check_stages(
    boot: &Boot,
    p: NonNull<process::Process>,
    threads: [NonNull<thread::Thread>; 2],
    level: u8,
) -> Result<(), &'static str> {
    let frames = phys::free_frames();
    // SAFETY: the test holds a reference to the process.
    unsafe { process::end(p, ProcessState::Killed, level) };
    // SAFETY: the test holds references to the threads.
    let states = || threads.map(|t| unsafe { t.as_ref() }.sched.state());
    check(
        states() == [State::Ready, State::Stopped]
            && sched::first(10) == Some(threads[0])
            && (cleanup::len(), cleanup::top()) == (1, Some(63))
            && process::progress(p) == (Stage::Threads, 3 * CHUNK as u32, 0),
        "the end did more than queue the process at its ceiling",
    )?;
    cleanup::portion();
    check(
        states() == [State::Dead, State::Dead] && sched::first(10).is_none(),
        "the stage Threads did not stop both threads in one portion",
    )?;
    check(
        (cleanup::len(), cleanup::top()) == (1, Some(level))
            && process::progress(p) == (Stage::Replies, 3 * CHUNK as u32, 0),
        "the stage Threads did more than stop the threads",
    )?;
    cleanup::portion();
    check(
        process::progress(p) == (Stage::Children, 3 * CHUNK as u32, 0),
        "the stage Replies of a process that took no request took more than a portion",
    )?;
    cleanup::portion();
    check(
        process::progress(p) == (Stage::Handles, 3 * CHUNK as u32, 0),
        "the stage Children of a process with no child took more than a portion",
    )?;
    // Eight portions a chunk, the table's own count of 8 entries each.
    const EIGHTH: u32 = 8;
    assert!(EIGHTH as usize * 8 == CHUNK);
    for left in (0..3 * 8).rev() {
        cleanup::portion();
        let stage = if left > 0 {
            Stage::Handles
        } else {
            Stage::Space
        };
        check(
            process::progress(p) == (stage, left * EIGHTH, 0) && cleanup::len() == 1,
            "a portion of the stage Handles did not take an eighth of a chunk",
        )?;
    }
    cleanup::portion();
    let empty = image_pa(boot.kernel_pa, symbols::empty_table());
    check(
        registers::ttbr0_el1() == empty && phys::free_frames() == frames,
        "the stage Space did not begin with TTBR0 and the ASID alone",
    )?;
    // The space is the stage's now: no call reaches its tables.
    check(
        process::translate(p, USER_VA).is_none()
            && process::map_page(p, USER_VA + 4 * PAGE, 0, Attrs::USER_DATA)
                == Err(Error::BadState),
        "the tables of the space are reachable at the stage Space",
    )?;
    check_space_steps(p, frames)?;
    cleanup::portion();
    check(
        process::progress(p).0 == Stage::Mappings && phys::free_frames() == frames + 6 + 2,
        "the stage Buffers did not give the buffers back in one portion",
    )?;
    cleanup::portion();
    check(
        process::progress(p).0 == Stage::Quota
            && cleanup::len() == 3
            && phys::free_frames() == frames + 6 + 2,
        "the stage Mappings did not let the two objects go in one portion",
    )?;
    cleanup::portion();
    check(
        process::progress(p).0 == Stage::Notify && cleanup::len() == 3,
        "the stage Quota took more than a portion",
    )?;
    cleanup::portion();
    check(
        process::progress(p).0 == Stage::Shell && cleanup::len() == 2,
        "the stage Notify took more than a portion, or the shell was queued",
    )?;
    cleanup::drain();
    check(
        phys::free_frames() == frames + 6 + 2 + 2,
        "the objects of the mappings did not give their frames back",
    )
}

/// Processes that came to their stage Quota with children still in their
/// list, since the last `take_early_quota`: none may, since the stage
/// Children waits for each.
static EARLY_QUOTA: AtomicU32 = AtomicU32::new(0);

/// The test point of the stage Quota (testpoint::quota_stage).
pub fn quota_stage(with_children: bool) {
    if with_children {
        EARLY_QUOTA.fetch_add(1, Ordering::Relaxed);
    }
}

fn take_early_quota() -> u32 {
    EARLY_QUOTA.swap(0, Ordering::Relaxed)
}

/// The end of a process ends its descendants, which go depth first
/// (spec 4, 7.7): two children, one with a child of its own whose thread
/// is ready, each child and grandchild held only by a handle in its
/// parent's table. Each process passes its stage Quota only after its
/// children passed theirs, the ready thread leaves the scheduler, and the
/// tree goes; the levels of the stages are `stop_wave_runs_at_the_ceiling`'s.
fn parent_quota_stage_sees_children_done(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 12;
    cleanup::drain();
    take_early_quota();
    let (processes, threads) = (process::in_use(), thread::in_use());
    let root = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let built = child_of(root, 4 * CHILD_QUOTA).and_then(|a| {
        child_of(root, CHILD_QUOTA)?;
        let grandchild = child_of(a, CHILD_QUOTA)?;
        ready_thread(grandchild)
    });
    let result = built.and_then(|t| check_tree_end(root, t, LEVEL));
    if result == Err(STUCK) {
        // A drain would never end: the failure is named instead, and the
        // tree stays in the pools.
        return result;
    }
    // SAFETY: the test's reference goes, and nothing uses it afterwards.
    unsafe { process::release(root, CAUSE) };
    cleanup::drain();
    result?;
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "a process or a thread of the tree stayed in its pool",
    )
}

/// The end of a process stops its descendants in a wave above the level of
/// the cause (spec 4, 7.7): a root with ceiling 40 ends at 12 with two
/// children, one with ceiling 30 and a child of its own, and a ready
/// thread in each process. The stage Threads of each process and the stage
/// Stop for each process it ends take a portion each, at the ceiling of
/// the process: the root's Threads and its two Stop portions at 40, then
/// the Threads of its child with ceiling 40 at 40, the Threads and the
/// Stop of the child with ceiling 30 and the Threads of the grandchild at
/// 30. Once they are over, no process of the tree lives and every thread
/// of it is dead; the rest of the teardown runs at 12. A second such tree
/// ends at 50, above every ceiling in it: its stages Threads and Stop run
/// at 50, as the rest of its teardown does.
fn stop_wave_runs_at_the_ceiling(_: &Boot) -> Result<(), &'static str> {
    cleanup::drain();
    let (processes, threads) = (process::in_use(), thread::in_use());
    for (level, stops) in [(12, [40, 40, 40, 40, 30, 30, 30]), (50, [50; WAVE])] {
        let root = process::create_root(QUOTA, 16, 40).map_err(|_| "no process")?;
        let tree = child_with(root, 4 * CHILD_QUOTA, 16, 30).and_then(|(a, _)| {
            let (b, _) = child_with(root, CHILD_QUOTA, 16, 40)?;
            let (g, _) = child_with(a, CHILD_QUOTA, 16, 30)?;
            let mut t = [None; 4];
            for (slot, p) in t.iter_mut().zip([root, a, b, g]) {
                *slot = Some((p, ready_thread(p)?));
            }
            Ok(t.map(|x| x.expect("a process and its thread")))
        });
        let tree = tree.inspect_err(|_| {
            // SAFETY: the test's reference goes, and nothing uses it
            // afterwards.
            unsafe { process::release(root, CAUSE) };
            cleanup::drain();
        })?;
        // A teardown at the wrong levels may never end: a failure is named,
        // and the tree stays in the pools, as in
        // `parent_quota_stage_sees_children_done`.
        check_waves(tree, level, stops)?;
        // SAFETY: the test's reference goes, and nothing uses it afterwards.
        unsafe { process::release(root, CAUSE) };
        cleanup::drain();
    }
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "a process or a thread of the tree stayed in its pool",
    )
}

/// The portions of the stages Threads and Stop of the tree of
/// `stop_wave_runs_at_the_ceiling`: Threads of each of its four processes,
/// and Stop for each of the three children.
const WAVE: usize = 7;

/// Ends the first process of `tree` at `level` and follows the portions:
/// WAVE of the stages Threads and Stop at `stops`, then the teardown at
/// `level`. When the stops are above `level`, no process of the tree lives
/// and every thread of it is dead after them.
fn check_waves(
    tree: [(NonNull<process::Process>, NonNull<thread::Thread>); 4],
    level: u8,
    stops: [u8; WAVE],
) -> Result<(), &'static str> {
    // SAFETY: the test holds a reference to the root.
    unsafe { process::end(tree[0].0, ProcessState::Killed, level) };
    let mut levels = [0; WAVE];
    for l in &mut levels {
        *l = cleanup::top().unwrap_or(0);
        cleanup::portion();
    }
    check(
        levels == stops,
        "the stages Threads and Stop did not take a portion for each process at the greater of the cause and its ceiling",
    )?;
    // Above the cause, the wave is over before the rest of the teardown
    // runs; at the cause, the stages of the tree take turns.
    let stopped = tree.iter().all(|&(p, t)| {
        // SAFETY: handles in the tree hold the processes and the threads.
        process::progress(p).0 != Stage::Whole && unsafe { t.as_ref() }.sched.state() == State::Dead
    });
    check(
        stopped || stops.iter().any(|&s| s <= level),
        "a process of the tree lives, or a thread of it did not stop, after the stage Stop",
    )?;
    for _ in 0..256 {
        let Some(top) = cleanup::top() else {
            return Ok(());
        };
        check(
            top == level,
            "the teardown after the stage Stop ran at another level than its cause",
        )?;
        cleanup::portion();
    }
    Err(STUCK)
}

/// process_kill of a child that ended, its teardown queued on another CPU,
/// interrupts that CPU when the level of the teardown rises, and at that
/// level never (spec 7.7, 8.1). The other CPU is one the machine has not:
/// nothing takes the item off its queue while the test counts.
fn a_repeated_end_of_a_child_rings_no_cpu(_: &Boot) -> Result<(), &'static str> {
    let other = MAX_CPUS - 1;
    if crate::smp::cpus() > other {
        return Err(NEEDS_A_CPU_NUMBER);
    }
    cleanup::drain();
    let processes = process::in_use();
    let here = crate::arch::cpu::this().index();
    let rung = || crate::idle::RUNG[other].load(core::sync::atomic::Ordering::Relaxed);
    let root = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let result = child_with(root, CHILD_QUOTA, 16, 10).and_then(|(child, _)| {
        // SAFETY: a handle in the root's table holds the child.
        unsafe { process::end(child, ProcessState::Killed, 2) };
        // SAFETY: as above; the item is queued, and no portion of it runs.
        unsafe { process::displace_cleanup(child, other) };
        let before = rung();
        let bared = || cleanup::BARED.load(core::sync::atomic::Ordering::Relaxed);
        let bared_before = bared();
        for _ in 0..1000 {
            // SAFETY: as above.
            unsafe { process::hasten(child, 2) };
        }
        let repeated = rung().wrapping_sub(before);
        let bare = bared().wrapping_sub(bared_before);
        // SAFETY: as above.
        unsafe { process::hasten(child, 40) };
        let raised = rung().wrapping_sub(before).wrapping_sub(repeated);
        // SAFETY: as above.
        unsafe { process::displace_cleanup(child, here) };
        check(
            bare == 0,
            "a repeated end of a child left the level of its teardown empty for a moment",
        )?;
        check(
            repeated == 0,
            "a repeated end of a child rang the CPU of its teardown",
        )?;
        check(
            raised == 1,
            "a raise of a teardown rang its CPU another count",
        )
    });
    // SAFETY: the test's reference goes, and nothing uses it afterwards.
    unsafe { process::release(root, CAUSE) };
    cleanup::drain();
    result?;
    check(process::in_use() == processes, "a process stayed")
}

/// process_kill of a process that ended hastens its descendants too
/// (spec 7.7): a root with ceiling 10 ends at 2, its stage Stop ends its
/// child at 2, and the raise to 20 takes the whole tree above 20. A stage
/// Children that raised the child without its level would find it below
/// again at each portion, and the teardown would not end.
fn hasten_reaches_the_children(_: &Boot) -> Result<(), &'static str> {
    cleanup::drain();
    let processes = process::in_use();
    let root = process::create_root(QUOTA, 16, 10).map_err(|_| "no process")?;
    let result = child_with(root, CHILD_QUOTA, 16, 10).and_then(|_| {
        // SAFETY: the test holds a reference to the root.
        unsafe { process::end(root, ProcessState::Killed, 2) };
        while cleanup::top().is_some_and(|l| l > 2) {
            cleanup::portion();
        }
        // SAFETY: as above; no portion runs.
        unsafe { process::hasten(root, 20) };
        for _ in 0..256 {
            if !cleanup::top().is_some_and(|l| l >= 20) {
                return check(
                    process::progress(root).0 == Stage::Shell && cleanup::len() == 0,
                    "the tree's teardown did not end above the level of the kill",
                );
            }
            cleanup::portion();
        }
        Err(STUCK)
    });
    if result == Err(STUCK) {
        // As in `parent_quota_stage_sees_children_done`.
        return result;
    }
    // SAFETY: the test's reference goes, and nothing uses it afterwards.
    unsafe { process::release(root, CAUSE) };
    cleanup::drain();
    result?;
    check(
        process::in_use() == processes,
        "a process of the tree stayed in its pool",
    )
}

/// Threads of the process of `threads_cursor_skips_a_thread_that_left`:
/// one more than a portion of the stage Threads takes.
const CURSOR_THREADS: usize = 13;

/// The cursor of the stage Threads moves past a thread that leaves the
/// list (spec 7.7): a process at ceiling 20 with CURSOR_THREADS stopped
/// threads ends at 12, and the first portion of its stage Threads, at 20,
/// stops the 12 newest. The oldest, at the cursor, which only the test's
/// reference holds, goes then at 30, above the stage, and its portion takes
/// it out of the list before the next portion of the stage; that portion
/// finds the cursor past the end, and the stage is over. A cursor left on
/// the thread would reach its poisoned slot.
fn threads_cursor_skips_a_thread_that_left(_: &Boot) -> Result<(), &'static str> {
    cleanup::drain();
    let (processes, threads) = (process::in_use(), thread::in_use());
    let p = process::create_root(QUOTA, 16, 20).map_err(|_| "no process")?;
    let mut made = [None; CURSOR_THREADS];
    let result = (|| {
        for slot in &mut made {
            *slot = Some(
                thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo)
                    .map_err(|_| "no thread")?,
            );
        }
        // SAFETY: the test holds a reference to the process.
        unsafe { process::end(p, ProcessState::Killed, 12) };
        cleanup::portion();
        let oldest = made[0].take().expect("the oldest thread");
        // SAFETY: the test holds the thread; the stage stopped none but the
        // 12 newest.
        let state = unsafe { oldest.as_ref() }.sched.state();
        check(
            state == State::Stopped && process::progress(p).0 == Stage::Threads,
            "the first portion of the stage Threads stopped more than 12 threads",
        )?;
        // SAFETY: the test's reference goes, the last.
        unsafe { thread::release(oldest, 30) };
        check(
            cleanup::top() == Some(30),
            "the thread was not queued above the stage",
        )?;
        cleanup::portion();
        cleanup::portion();
        check(
            process::progress(p).0 == Stage::Replies && cleanup::top() == Some(12),
            "the stage Threads did not end past the thread that left",
        )
    })();
    for t in made.into_iter().flatten() {
        // SAFETY: the test's references go.
        unsafe { thread::release(t, CAUSE) };
    }
    // SAFETY: the test's reference goes.
    unsafe { process::release(p, CAUSE) };
    cleanup::drain();
    result?;
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "a process or a thread stayed in its pool",
    )
}

/// The cursor of the stage Stop moves past a child that leaves the list
/// (spec 7.7): a root at ceiling 40 with three children ends at 12, and
/// its first portion of the stage Stop ends its newest child. The middle
/// one, which only the test's reference holds, ends then at 50, above the
/// wave; its whole teardown, the stage Quota and its shell included, runs
/// before the root's next portion, and that portion ends the oldest child.
/// A cursor left on the middle child would reach its poisoned shell.
fn stop_cursor_skips_a_child_that_left(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 12;
    cleanup::drain();
    let (processes, threads) = (process::in_use(), thread::in_use());
    let root = process::create_root(QUOTA, 16, 40).map_err(|_| "no process")?;
    let made = [0, 1, 2].map(|_| process::create_child(root, CHILD_QUOTA, 16, 40));
    let result = match made {
        [Ok(oldest), Ok(middle), Ok(newest)] => {
            let result = check_cursor(root, [oldest, middle, newest], LEVEL);
            for p in [oldest, newest] {
                // SAFETY: the test's references go, and nothing uses them
                // afterwards; the middle one went inside the check.
                unsafe { process::release(p, CAUSE) };
            }
            result
        }
        _ => Err("no child"),
    };
    // SAFETY: as above.
    unsafe { process::release(root, CAUSE) };
    cleanup::drain();
    result?;
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "a process of the test stayed in its pool",
    )
}

fn check_cursor(
    root: NonNull<process::Process>,
    [oldest, middle, newest]: [NonNull<process::Process>; 3],
    level: u8,
) -> Result<(), &'static str> {
    let live = |p: NonNull<process::Process>| {
        // SAFETY: the test holds a reference to the process.
        unsafe { p.as_ref() }.state() == ProcessState::Alive
    };
    // SAFETY: the test holds a reference to the root.
    unsafe { process::end(root, ProcessState::Killed, level) };
    cleanup::portion();
    check(
        !live(newest) && live(middle) && live(oldest),
        "the first portion of the stage Stop did not end the newest child alone",
    )?;
    let processes = process::in_use();
    // SAFETY: the test's reference, the middle child's last, goes: the
    // child ends, killed, at 50.
    unsafe { process::release(middle, 50) };
    while cleanup::top() == Some(50) {
        cleanup::portion();
    }
    check(
        process::in_use() + 1 == processes,
        "the middle child did not go before the next portion of its parent",
    )?;
    check(
        cleanup::top() == Some(40),
        "the stage Stop of the root is not next",
    )?;
    cleanup::portion();
    check(
        !live(oldest),
        "the stage Stop did not go on to the next child",
    )
}

/// A parent holds handles to its child, which holds its parent's shell,
/// and the child holds one to a grandchild: the last reference to the
/// parent ends it all the same (spec 4, 7.5), since a child's reference
/// keeps the shell and never the process, and the whole tree goes.
fn children_do_not_keep_their_parent_alive(_: &Boot) -> Result<(), &'static str> {
    cleanup::drain();
    let (processes, threads) = (process::in_use(), thread::in_use());
    let root = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let built = child_of(root, 4 * CHILD_QUOTA).and_then(|child| child_of(child, CHILD_QUOTA));
    // SAFETY: the test's reference, the root's last, goes, and nothing
    // uses it afterwards.
    unsafe { process::release(root, CAUSE) };
    cleanup::drain();
    built?;
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "the children kept their parent alive, and the tree stayed",
    )
}

/// A child of `parent` with `quota` that only a handle in `parent`'s table
/// holds.
fn child_of(
    parent: NonNull<process::Process>,
    quota: u64,
) -> Result<NonNull<process::Process>, &'static str> {
    child_with(parent, quota, 16, 63).map(|(child, _)| child)
}

/// A child of `parent` with `quota`, room for `limit` handles and priority
/// ceiling `ceiling` that only the handle returned, in `parent`'s table,
/// holds.
fn child_with(
    parent: NonNull<process::Process>,
    quota: u64,
    limit: u32,
    ceiling: u8,
) -> Result<(NonNull<process::Process>, abi::Handle), &'static str> {
    let child = process::create_child(parent, quota, limit, ceiling).map_err(|_| "no child")?;
    let held = process::insert_handle(parent, Object::Process(child), Rights::NONE);
    // SAFETY: the test's reference goes; the handle, if it went in, holds
    // the child.
    unsafe { process::release(child, CAUSE) };
    held.map(|h| (child, h))
        .map_err(|_| "a handle did not go in")
}

/// A ready thread of `p` that only a handle in `p`'s table and the
/// scheduler hold.
fn ready_thread(p: NonNull<process::Process>) -> Result<NonNull<thread::Thread>, &'static str> {
    let t = thread::create(p, USER_VA, USER_VA, 0, 10, Policy::Fifo).map_err(|_| "no thread")?;
    let held = process::insert_handle(p, Object::Thread(t), Rights::NONE)
        .map_err(|_| "a handle did not go in")
        .and_then(|_| thread::start(t).map_err(|_| "the thread did not start"));
    // SAFETY: the test's reference goes; the handle, if it went in, holds
    // the thread.
    unsafe { thread::release(t, CAUSE) };
    held.map(|()| t)
}

/// A child's quota comes back to its parent in two parts that add up to
/// it (spec 7.5). The end of the child gives back at its stage Quota
/// everything but the page of its pool of threads, where the shell of its
/// thread, which a handle in the parent's table keeps, lies; its own shell
/// is in the parent's pool (spec 7.8). The thread's shell going back
/// refunds nothing; the rest comes back when the child's shell goes, with
/// the page.
fn child_quota_comes_back_in_two_parts(_: &Boot) -> Result<(), &'static str> {
    const LEVEL: u8 = 11;
    cleanup::drain();
    let (processes, threads) = (process::in_use(), thread::in_use());
    let root = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let result = child_of(root, CHILD_QUOTA).and_then(|child| {
        let t = thread::create(child, USER_VA, USER_VA, 0, 10, Policy::Fifo)
            .map_err(|_| "no thread")?;
        let held = process::insert_handle(root, Object::Thread(t), Rights::NONE);
        // SAFETY: the test's reference goes; the handle, if it went in,
        // holds the thread.
        unsafe { thread::release(t, CAUSE) };
        let held = held.map_err(|_| "a handle did not go in")?;
        check_two_parts(root, child, held, LEVEL)
    });
    // SAFETY: the test's reference goes, and nothing uses it afterwards.
    unsafe { process::release(root, CAUSE) };
    cleanup::drain();
    result?;
    check(
        process::in_use() == processes && thread::in_use() == threads,
        "the child or its thread stayed in its pool",
    )
}

/// Ends `child`, which only the root's handles hold, together with its
/// thread's shell, `held`, and follows the root's quota as the two parts
/// come back.
fn check_two_parts(
    root: NonNull<process::Process>,
    child: NonNull<process::Process>,
    held: abi::Handle,
    level: u8,
) -> Result<(), &'static str> {
    let before = process::quota(root).used();
    // SAFETY: the root's handle holds the child.
    unsafe { process::end(child, ProcessState::Killed, level) };
    cleanup::drain();
    let q = process::quota(child);
    let rest = PAGE_SIZE;
    check(
        q.limit() == CHILD_QUOTA && q.used() == rest && q.returned() == CHILD_QUOTA - rest,
        "the stage Quota did not give back all but the page of the child's threads",
    )?;
    check(
        process::quota(root).used() == before - q.returned(),
        "the parent did not get the free part at the child's stage Quota",
    )?;
    process::close_handle(root, held, CAUSE).map_err(|_| "the thread's handle did not close")?;
    cleanup::drain();
    check(
        process::quota(child).used() == rest
            && process::quota(root).used() == before - q.returned(),
        "the thread's shell refunded its slot, or went back to the parent",
    )?;
    // The root's handle to the child is the first handle of its table.
    let first = abi::Handle::new(0, 1);
    process::close_handle(root, first, CAUSE).map_err(|_| "the child's handle did not close")?;
    cleanup::drain();
    check(
        process::quota(root).used() == before - CHILD_QUOTA,
        "the rest of the child's quota did not come back with its shell",
    )
}

/// A memory object that a child made and its parent holds outlives the
/// child. Its budget goes back once the object goes, while a handle keeps
/// the child's shell: the parent has it then (spec 7.5).
fn memory_freed_after_the_quota_stage_reaches_the_parent(_: &Boot) -> Result<(), &'static str> {
    cleanup::drain();
    let processes = process::in_use();
    let root = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
    let result = child_with(root, CHILD_QUOTA, 16, 63)
        .and_then(|(child, kept)| check_late_refund(root, child, kept));
    // SAFETY: the test's reference goes, and nothing uses it afterwards.
    unsafe { process::release(root, CAUSE) };
    cleanup::drain();
    result?;
    check(
        process::in_use() == processes,
        "the child stayed in its pool",
    )
}

fn check_late_refund(
    root: NonNull<process::Process>,
    child: NonNull<process::Process>,
    kept: abi::Handle,
) -> Result<(), &'static str> {
    let m = memory::create(child, 4).map_err(|_| "no memory object")?;
    let held = process::insert_handle(root, Object::Memory(m), Rights::NONE);
    // SAFETY: the test's reference goes; the handle, if it went in, holds
    // the object.
    unsafe { memory::release(m, CAUSE) };
    let held = held.map_err(|_| "a handle did not go in")?;
    // SAFETY: the root's handle holds the child.
    unsafe { process::end(child, ProcessState::Killed, 11) };
    cleanup::drain();
    let (charged, before) = (process::quota(child).used(), process::quota(root).used());
    process::close_handle(root, held, CAUSE).map_err(|_| "the object's handle did not close")?;
    cleanup::drain();
    let freed = charged - process::quota(child).used();
    check(
        freed >= 4 * PAGE_SIZE,
        "the object's budget did not go back",
    )?;
    check(
        process::quota(root).used() == before - freed,
        "memory freed after the stage Quota did not reach the parent",
    )?;
    process::close_handle(root, kept, CAUSE).map_err(|_| "the child's handle did not close")?;
    cleanup::drain();
    check(
        process::quota(root).used() == before - charged,
        "the child's shell did not bring the parent exactly the rest",
    )
}

/// A root, its child P and P's child C, both killed, with C's memory object
/// and both processes held by the root. What the object gives back stays in
/// P's account, one step up, and goes to the root with the next refund that
/// passes through P: the rest of C's shell. In either order of the object's
/// and C's handle the root ends with the whole quota of P, once.
fn late_refunds_through_a_dead_parent_add_up(_: &Boot) -> Result<(), &'static str> {
    cleanup::drain();
    let processes = process::in_use();
    for object_first in [true, false] {
        let root = process::create_root(QUOTA, 16, 63).map_err(|_| "no process")?;
        let result = dead_parent_case(root, object_first);
        // SAFETY: the test's reference goes, and nothing uses it afterwards.
        unsafe { process::release(root, CAUSE) };
        cleanup::drain();
        result?;
    }
    check(
        process::in_use() == processes,
        "a dead parent or its child stayed in its pool",
    )
}

fn dead_parent_case(
    root: NonNull<process::Process>,
    object_first: bool,
) -> Result<(), &'static str> {
    const P_QUOTA: u64 = 4 * CHILD_QUOTA;
    let (p, p_held) = child_with(root, P_QUOTA, 16, 63)?;
    let c = process::create_child(p, CHILD_QUOTA, 16, 63).map_err(|_| "no grandchild")?;
    let c_held = process::insert_handle(root, Object::Process(c), Rights::NONE);
    // SAFETY: the test's reference goes; the handle, if it went in, holds C.
    unsafe { process::release(c, CAUSE) };
    let c_held = c_held.map_err(|_| "a handle did not go in")?;
    let m = memory::create(c, 4).map_err(|_| "no memory object")?;
    let m_held = process::insert_handle(root, Object::Memory(m), Rights::NONE);
    // SAFETY: as above, for the object.
    unsafe { memory::release(m, CAUSE) };
    let m_held = m_held.map_err(|_| "a handle did not go in")?;
    // SAFETY: the root's handle holds P.
    unsafe { process::end(p, ProcessState::Killed, 11) };
    cleanup::drain();
    let full = process::quota(root).used();
    let close = |h| {
        process::close_handle(root, h, CAUSE).map_err(|_| "a handle did not close")?;
        cleanup::drain();
        Ok::<_, &'static str>(())
    };
    let [first, second] = if object_first {
        [m_held, c_held]
    } else {
        [c_held, m_held]
    };
    let p_used = process::quota(p).used();
    close(first)?;
    check(
        process::quota(root).used() == full,
        "the root got a refund while nothing passed through the dead parent",
    )?;
    close(second)?;
    let q = process::quota(p);
    check(
        q.used() + 4 * PAGE_SIZE <= p_used && q.used() + q.returned() == q.limit(),
        "free bytes stayed in the dead parent's account",
    )?;
    check(
        process::quota(root).used() == full - (p_used - q.used()),
        "the root did not get what left the dead parent's account",
    )?;
    close(p_held)?;
    check(
        process::quota(root).used() == full - p_used,
        "the root did not get the quota of the dead parent exactly",
    )
}

/// What `check_tree_end` says when the queue still holds work after its
/// portions: an object that goes back in front of the one it waits for.
const STUCK: &str = "the tree's teardown made no progress";

/// Ends `root` and runs the queue a portion at a time: the whole tree goes
/// in a bounded number of portions, the grandchild's thread leaves the
/// scheduler, and no process comes to its stage Quota before its
/// children.
fn check_tree_end(
    root: NonNull<process::Process>,
    t: NonNull<thread::Thread>,
    level: u8,
) -> Result<(), &'static str> {
    // SAFETY: the test holds a reference to the root.
    unsafe { process::end(root, ProcessState::Killed, level) };
    for _ in 0..256 {
        if cleanup::top().is_none() {
            break;
        }
        cleanup::portion();
    }
    let ready = sched::first(10) == Some(t);
    if ready {
        // A thread left ready would run in the tests at EL0.
        // SAFETY: a ready thread is alive; the scheduler's reference goes.
        unsafe { sched::exit(t, CAUSE) };
    }
    check(cleanup::top().is_none(), STUCK)?;
    check(!ready, "the grandchild's thread is still ready")?;
    check(
        take_early_quota() == 0,
        "a process came to its stage Quota before its children passed theirs",
    )
}

/// The stage Space frees a table a portion, at most, and keeps count; the
/// six tables go, the root last.
fn check_space_steps(p: NonNull<process::Process>, frames: u64) -> Result<(), &'static str> {
    for _ in 0..16 {
        let before = phys::free_frames();
        cleanup::portion();
        let (stage, _, tables) = process::progress(p);
        check(
            phys::free_frames() <= before + 1,
            "a portion of the stage Space freed more than one table",
        )?;
        if stage != Stage::Space {
            return check(
                stage == Stage::Buffers && phys::free_frames() == frames + 6,
                "the stage Space ended before its six tables went",
            );
        }
        check(
            tables as u64 == phys::free_frames() - frames,
            "the space does not count the tables it freed",
        )?;
    }
    Err("the stage Space did not end")
}

/// Three pages of a memory object mapped into the process translate to
/// the object's zeroed frames, and every frame the object and the mapping
/// took, three pages, the node of their list, three tables and the pages
/// of the pools, is charged to the process (spec 7.5).
fn check_fresh_frames(
    p: NonNull<process::Process>,
    m: NonNull<crate::memory::Memory>,
    (frames, used): (u64, u64),
) -> Result<(), &'static str> {
    let taken = frames - phys::free_frames();
    check(
        taken >= 3 + 1 + 3 && process::quota(p).used() == used + taken * PAGE_SIZE,
        "the object, its mapping and their tables were not charged to the process",
    )?;
    // SAFETY: the frames belong to the test's object, which nothing runs.
    let mem = unsafe { LinearMem::new() };
    for i in 0..3 {
        let pa = memory::frame(m, i);
        check(
            process::translate(p, USER_VA + i * PAGE).map(|(f, _)| f) == Some(pa),
            "a page does not show its frame of the object",
        )?;
        check(
            (0..PAGE_SIZE / 8).all(|w| mem.read(pa + w * 8) == 0),
            "the frames of a memory object are not zeroed",
        )?;
    }
    Ok(())
}

/// A new thread starts with the registers it was given and nothing else;
/// bad starts are refused.
fn check_thread_start(p: core::ptr::NonNull<process::Process>) -> Result<(), &'static str> {
    let stack = USER_VA + 3 * PAGE;
    let t = thread::create(p, USER_VA, stack, 7, 10, Policy::Fifo).map_err(|_| "no thread")?;
    // SAFETY: the thread was just created, and only this test uses it.
    let started = unsafe { t.as_ref() };
    let regs: &UserRegs = &started.regs;
    let result = check(
        regs.x[0] == 7
            && regs.x[1..].iter().all(|&x| x == 0)
            && regs.sp == stack as u64
            && regs.elr == USER_VA as u64
            && regs.spsr == SPSR_EL0T
            && regs.tpidr == 0
            && regs.tpidrro == 0
            && started.fp.v.iter().all(|&v| v == 0)
            && started.fp.fpcr == 0
            && started.fp.fpsr == 0
            && started.sched.base() == 10
            && started.sched.priority() == 10
            && started.sched.policy() == Policy::Fifo
            && started.sched.state() == State::Stopped
            && started.process() == p,
        "a new thread does not start as it was told",
    );
    // SAFETY: the thread is not running, and nothing uses it afterwards.
    unsafe { thread::release(t, CAUSE) };
    result?;
    for (entry, stack, priority) in [
        (USER_END, stack, 10),
        (USER_VA + 2, stack, 10),
        (USER_VA, stack - 8, 10),
        (USER_VA, stack, 0),
    ] {
        match thread::create(p, entry, stack, 0, priority, Policy::RoundRobin) {
            Err(Error::InvalidArgs) => {}
            Ok(t) => {
                // SAFETY: the thread never ran, and nothing uses it afterwards.
                unsafe { thread::release(t, CAUSE) };
                return Err("a thread with a bad start was created");
            }
            Err(_) => return Err("a bad start failed with another error"),
        }
    }
    Ok(())
}

/// The icount build runs under `-icount shift=4` (xtask, qemu::ICOUNT):
/// one instruction per tick of the 62.5 MHz counter. 10 000 turns of a
/// two-instruction loop then take 20 000 ticks and a few more.
#[cfg(feature = "icount")]
fn virtual_time_counts_instructions() -> Result<(), &'static str> {
    let (start, end): (u64, u64);
    // SAFETY: a counted loop between two counter reads; no memory access.
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {start}, cntvct_el0",
            "mov {n}, #10000",
            "1: subs {n}, {n}, #1",
            "b.ne 1b",
            "isb",
            "mrs {end}, cntvct_el0",
            start = out(reg) start,
            end = out(reg) end,
            n = out(reg) _,
            options(nomem, nostack),
        )
    };
    check(
        (20_000..=20_100).contains(&(end - start)),
        "the run is not under -icount: the counter does not count instructions",
    )
}

/// The marker of `xtask`'s check of the built kernel (`disasm::kernel_marker`, stafeto#1533).
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn stafeto_align_marker(bytes: &[u8; 8]) -> u64 {
    u64::from_le_bytes(*bytes)
}

#[used]
static KEEP_ALIGN_MARKER: extern "C" fn(&[u8; 8]) -> u64 = stafeto_align_marker;
