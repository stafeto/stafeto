// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The breaks that host tests catch: the tables of `ena-breaks`, `nvme-breaks`, `usb-breaks`,
//! `xhci-breaks`, `input-focus-breaks`, `keymap-breaks` and
//! `datafs-breaks`, and their runners.

use super::*;

/// The breaks of the shared focus of the input services and of the
/// compositor's side of it (package, feature, test, words of its failure).
pub(crate) const INPUT_FOCUS_BREAKS: [(&str, &str, &str, &str); 8] = [
    (
        "input-focus",
        "break-rel-unmerged",
        "ring::tests::movements_that_follow_one_another_add_up",
        "movements take one place an axis",
    ),
    (
        "input-focus",
        "break-rel-evicts",
        "ring::tests::a_movement_never_takes_the_place_of_a_key",
        "a movement pushed a key out",
    ),
    (
        "input-focus",
        "break-told-forgotten",
        "focus::tests::a_full_ring_keeps_the_changes_of_a_source_for_later",
        "the full ring took a change",
    ),
    (
        "input-focus",
        "break-reader-kept",
        "focus::tests::a_new_holder_is_told_nothing_of_the_keys_already_down",
        "a key from before the holder",
    ),
    (
        "input-focus",
        "break-new-source-muted",
        "focus::tests::a_source_plugged_in_under_a_holder_tells_its_first_key",
        "the first key of a new device",
    ),
    (
        "input-focus",
        "break-drained-early",
        "focus::tests::a_source_pulled_out_over_a_full_ring_is_drained_after_a_read",
        "the release is owed and the source was let go",
    ),
    (
        "input-focus",
        "break-loss-unsaid",
        "focus::tests::a_loss_of_a_source_reaches_the_holder_once",
        "the loss of the source went unsaid",
    ),
    (
        "compositor",
        "break-lost-keeps-keys",
        "tests::the_keys_and_buttons_of_a_lost_service_are_released",
        "the keys of the lost service",
    ),
];

/// The kernel image of `variant` and the boot image of the normal build,
/// each built once in a run of xtask, whatever number of checks takes
/// them.
/// The deliberate breaks of the PCI library, the ENA driver and the places of
/// init's table (`cargo xtask ena-breaks`): each is a feature of its crate that
/// does one wrong thing, and the host tests of the crate pass without it and
/// fail with it.
/// (package, feature, the test that must fail, words of its failure).
pub(crate) const ENA_BREAKS: [(&str, &str, &str, &str); 87] = [
    (
        "pci",
        "break-measure-console",
        "tests::the_console_function_is_never_written_to",
        "assertion `left == right` failed",
    ),
    (
        "pci",
        "break-restore-command",
        "tests::a_bar_size_is_measured_with_decoding_off_and_everything_restored",
        "assertion `left == right` failed",
    ),
    (
        "pci",
        "break-multifunction",
        "tests::the_walk_of_all_buses_reads_each_device_slot_once_and_empty_ones_read_ones",
        "assertion `left == right` failed",
    ),
    (
        "pci",
        "break-cap-limit",
        "tests::a_loop_in_the_capability_list_ends_after_48_steps",
        "assertion `left == right` failed",
    ),
    (
        "init",
        "break-init-shutdown-fixed",
        "table::pkg::tests::a_slow_drive_confirms_before_bus_mastering_goes",
        "assertion failed: crate::device::stop(&NVME_QEMU_DATA, &mut slow)",
    ),
    (
        "init",
        "break-init-shutdown-unbounded",
        "table::pkg::tests::a_named_time_stays_inside_the_bounds",
        "the wait ran",
    ),
    (
        "init",
        "break-init-gone-waits",
        "table::pkg::tests::a_controller_that_is_gone_ends_the_wait_at_once",
        "a gone controller was waited for",
    ),
    (
        "init",
        "break-init-cfs-named",
        "table::pkg::tests::a_failed_controller_gets_no_named_time",
        "a failed controller was waited for",
    ),
    (
        "init",
        "break-init-shutdown-short",
        "table::pkg::tests::a_shutdown_outside_a_stop_gets_five_seconds",
        "the shutdown of 4 s was cut off",
    ),
    (
        "nvme",
        "break-nvme-shutdown-fixed",
        "tests::a_shutdown_waits_the_time_the_controller_names",
        "the shutdown was cut off",
    ),
    (
        "nvme",
        "break-nvme-gone-waits",
        "tests::a_controller_gone_in_a_shutdown_fails_it_at_once",
        "a gone controller was waited for",
    ),
    (
        "nvme",
        "break-nvme-cfs-named",
        "tests::a_controller_failed_in_a_shutdown_gets_no_named_time",
        "a failed controller was waited for",
    ),
    (
        "init",
        "break-init-drives-in-turn",
        "table::pkg::tests::two_slow_drives_of_one_wave_both_confirm",
        "the second drive was cut off",
    ),
    (
        "init",
        "break-bar-size",
        "resolve::tests::a_window_longer_than_the_bar_is_refused",
        "called `Option::unwrap()` on a `None` value",
    ),
    (
        "init",
        "break-bar-whole",
        "table::aws::tests::the_net_window_follows_bar_0_of_the_instance_type",
        "assertion `left == right` failed: t4g.small",
    ),
    (
        "ena",
        "break-doorbell-window",
        "tests::data::a_doorbell_outside_the_window_is_refused_with_a_line",
        "the pair came up with a doorbell outside the window",
    ),
    (
        "ena",
        "break-cq-no-fallback",
        "tests::data::a_refused_polling_queue_of_sending_is_asked_for_with_interrupts",
        "the pair did not come up",
    ),
    (
        "ena",
        "break-cq-interrupt-first",
        "tests::data::a_device_that_takes_the_polling_queue_is_asked_once_for_each",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-cq-fallback-needs-vector",
        "tests::data::a_device_without_vectors_is_asked_for_interrupts_and_polls",
        "the pair did not come up",
    ),
    (
        "ena",
        "break-cq-refusal-unsaid",
        "tests::data::a_device_without_vectors_that_refuses_both_modes_says_why",
        "no line with the reason",
    ),
    (
        "ena",
        "break-msix-left-on",
        "tests::data::a_device_that_polls_turns_msix_off",
        "MSI-X stayed on",
    ),
    (
        "init",
        "break-msix-bar-zero",
        "resolve::tests::the_windows_of_msix_follow_the_capability",
        "c6gn.xlarge",
    ),
    (
        "init",
        "break-msix-size",
        "resolve::tests::a_window_of_msix_is_made_over_a_sound_range_only",
        "an entry past the end of the BAR",
    ),
    (
        "init",
        "break-bar-offset",
        "resolve::tests::a_window_in_a_bar_starts_at_the_bar_plus_its_offset",
        "assertion `left == right` failed",
    ),
    (
        "init",
        "break-table-wc-any-bar",
        "resolve::tests::a_write_combined_window_is_made_over_a_prefetchable_bar_only",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-llq-no-wmb",
        "tests::llq::no_doorbell_announces_more_lines_than_a_burst",
        "assertion `left == right` failed",
    ),
    (
        "netd",
        "break-conf-unknown-skipped",
        "config::tests::an_unknown_key_needs_the_mark_to_be_passed_over",
        "called `Result::unwrap_err()` on an `Ok` value",
    ),
    (
        "netd",
        "break-conf-dash-restricts",
        "config::tests::a_restriction_takes_no_mark",
        "called `Result::unwrap_err()` on an `Ok` value",
    ),
    (
        "netd",
        "break-zc-header-from-cell",
        "routed::tests::the_headers_of_the_line_are_the_checked_copy_whatever_the_cell_says_now",
        "assertion `left == right` failed",
    ),
    (
        "netd",
        "break-zc-cell-unchecked",
        "routed::tests::a_run_of_cells_over_the_end_of_the_array_breaks_the_ring",
        "assertion failed: at + out.len() <= self.len",
    ),
    (
        "netd",
        "break-zc-free-before-completion",
        "routed::tests::a_frame_of_a_cell_goes_with_its_headers_in_the_line_and_its_body_by_address",
        "the cell is the device's still",
    ),
    (
        "netd",
        "break-zc-unpin-in-flight",
        "routed::tests::a_consumer_that_leaves_with_a_frame_at_the_device_is_answered_after_its_completion",
        "the answer waits for the device",
    ),
    (
        "netd",
        "break-zc-copies-body",
        "routed::tests::a_step_of_large_frames_on_the_zero_copy_path_copies_only_their_headers",
        "bytes copied in one step",
    ),
    (
        "netd",
        "break-sum-uses-frame-len",
        "routed::tests::a_padded_segment_with_a_sum_goes_out_trimmed_with_the_sum_of_its_ip_packet",
        "the padding stays: false",
    ),
    (
        "netd",
        "break-sum-big-refused",
        "routed::tests::a_large_frame_with_tx_sum_reaches_the_wire_with_its_sum_right",
        ": on the wire",
    ),
    (
        "netd",
        "break-drop-tx-sum",
        "routed::tests::tx_sum_reaches_the_receiver_as_done_sum_ok",
        "TX_SUM lost",
    ),
    (
        "netd",
        "break-drop-done-sum",
        "routed::tests::tx_sum_reaches_the_receiver_as_done_sum_ok",
        "DONE_SUM_OK mismatch",
    ),
    (
        "virtio-net",
        "break-port-sum-one-entry",
        "port::tests::a_large_frame_with_a_sum_to_complete_takes_a_row_of_entries_the_first_flagged",
        "assertion `left == right` failed",
    ),
    (
        "netd",
        "break-stack-sum-ignored",
        "routed::tests::a_frame_of_the_stack_with_a_partial_sum_is_sent_for_the_device_to_sum",
        "assertion `left == right` failed",
    ),
    (
        "netd",
        "break-zc-complete-any",
        "routed::tests::the_completion_of_a_copied_frame_does_not_free_a_frame_of_cells",
        "two frames of cells are the device's still",
    ),
    (
        "netd",
        "break-zc-reset-early",
        "routed::tests::a_reset_frees_the_entries_the_device_held_only_when_the_new_pair_is_there",
        "the device is not stopped yet",
    ),
    (
        "netd",
        "break-zc-checks-twice",
        "routed::tests::a_frame_of_cells_that_goes_by_the_copy_is_checked_once",
        "assertion `left == right` failed",
    ),
    (
        "netd",
        "break-zc-fly-small",
        "routed::tests::frames_of_a_consumer_at_the_device_do_not_make_the_switch_run_again_and_again",
        "all the frames went to the device",
    ),
    (
        "ena",
        "break-llq-no-reserve",
        "tests::llq::frames_of_cells_leave_lines_of_the_queue_free_for_the_other_frames",
        "256",
    ),
    (
        "ena",
        "break-llq-no-partial",
        "tests::llq::the_sums_asked_of_the_device_are_in_the_meta_descriptor_and_the_first",
        "the field holds the sum of the pseudo-header",
    ),
    (
        "ena",
        "break-llq-burst",
        "tests::llq::no_doorbell_announces_more_lines_than_a_burst",
        "[10]",
    ),
    (
        "ena",
        "break-acq-phase",
        "tests::the_phase_of_the_completion_queue_turns_at_the_wrap",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-aenq-head",
        "tests::three_resets_in_a_minute_end_the_recovery",
        "assertion failed: ena.is_up()",
    ),
    (
        "ena",
        "break-reset-wait",
        "tests::a_fatal_status_or_event_resets_the_device",
        "assertion failed",
    ),
    (
        "ena",
        "break-dma-width",
        "tests::data::buffers_above_the_dma_width_are_refused",
        "assertion failed: matches!(ena.failure(), Some(Failure::DmaWidth { ..",
    ),
    (
        "ena",
        "break-resp-rewrite",
        "tests::llq::a_full_queue_refuses_the_frame",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-zero-early",
        "tests::a_completion_posted_while_the_reset_runs_is_not_taken_as_fresh",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-reset-reason",
        "tests::the_reset_word_puts_the_reason_in_the_top_bits",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-read-hint",
        "tests::the_read_timeout_is_the_devices_hint",
        "Some(4322000000)",
    ),
    (
        "ena",
        "break-read-retry",
        "tests::a_read_that_gets_no_answer_is_tried_again_in_the_same_mode",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-ask-lost",
        "tests::a_reset_asked_for_during_the_bring_up_is_kept_until_the_device_is_up",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-eni-gate",
        "tests::the_eni_statistics_are_asked_only_of_a_device_that_advertises_them",
        "assertion failed: !model.commands().contains(&adm::GET_STATS)",
    ),
    (
        "ena",
        "break-ask-kept",
        "tests::a_reset_that_starts_on_its_own_drops_the_request_waiting_for_it",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-tried-kept",
        "tests::the_other_read_mode_is_open_again_once_the_device_is_up",
        "assertion failed: !ena.tried_other()",
    ),
    (
        "init",
        "break-measure-twice",
        "resolve::tests::a_bar_is_measured_once_however_many_windows_name_it_and_no_other_is_touched",
        "assertion `left == right` failed",
    ),
    (
        "init",
        "break-no-enable",
        "resolve::tests::the_function_a_window_names_gets_memory_decoding_and_bus_mastering",
        "assertion `left == right` failed",
    ),
    (
        "init",
        "break-no-start",
        "table::aws::tests::a_restarted_service_finds_decoding_and_bus_mastering_on",
        "assertion `left == right` failed",
    ),
    (
        "init",
        "break-keep-master",
        "table::aws::tests::a_stop_whose_confirmation_fails_still_turns_bus_mastering_off",
        "assertion `left == right` failed",
    ),
    (
        "init",
        "break-master-left",
        "resolve::tests::a_record_whose_binding_fails_after_the_windows_leaves_bus_mastering_off",
        "the window turned the function on and the binding failed after it",
    ),
    (
        "ena",
        "break-rx-phase",
        "tests::data::frames_arrive_in_the_buffers_given_through_two_wraps_of_the_queue",
        "frame 0",
    ),
    (
        "ena",
        "break-tx-phase",
        "tests::data::a_completion_that_names_no_buffer_is_refused",
        "the buffer count is 512",
    ),
    (
        "ena",
        "break-cq-phase",
        "tests::data::frames_arrive_in_the_buffers_given_through_two_wraps_of_the_queue",
        "assertion failed: io.rx_pop().unwrap().is_none()",
    ),
    (
        "ena",
        "break-cq-head",
        "tests::llq::paired_bells_publish_both_tails_with_one_barrier",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-no-unmask",
        "tests::data::the_vector_of_the_pair_fires_once_until_it_is_unmasked",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-msix-data",
        "tests::data::the_vector_of_the_pair_fires_once_until_it_is_unmasked",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-head-zero",
        "tests::data::a_device_with_no_head_doorbell_is_never_written_at_offset_0",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-msix-order",
        "tests::data::a_frame_spread_over_several_buffers_comes_out_whole_in_the_order_of_the_wire",
        "assertion `left == right` failed",
    ),
    (
        "ena",
        "break-rx-continuation",
        "tests::data::a_frame_spread_over_several_buffers_comes_out_whole_in_the_order_of_the_wire",
        "frame 2 of 2037 bytes did not come out",
    ),
    (
        "netd",
        "break-would-block",
        "enawire::tests::the_acknowledgement_that_would_block_is_retried_and_the_vector_not_unmasked",
        "no unmask before the mapping is done",
    ),
    (
        "netd",
        "break-msix-offset",
        "enawire::tests::the_table_is_taken_at_the_offset_of_the_capability",
        "assertion `left == right` failed",
    ),
    (
        "netd",
        "break-no-txwd",
        "enawire::tests::a_stuck_queue_is_reset_by_the_watchdog_and_the_frames_flow_again",
        "the watchdog asks for a reset",
    ),
    (
        "netd",
        "break-txwd-restamp-always",
        "enawire::tests::repeated_gaps_do_not_hide_a_stuck_queue",
        "the gaps hid a stuck queue",
    ),
    (
        "netd",
        "break-txwd-restamp-kept",
        "enawire::tests::a_completion_allows_the_next_gap_to_stamp_again",
        "a reset in a flowing queue",
    ),
    (
        "netd",
        "break-epoch-unconfirmed",
        "enawire::tests::a_reset_waits_for_the_step_the_budget_cut",
        "the admin side reset the device under a step of the old pair",
    ),
    (
        "netd",
        "break-conn-scan-whole",
        "census::tests::a_step_looks_at_one_portion",
        "a step looked at",
    ),
    (
        "netd",
        "break-census-unasked",
        "census::tests::a_walk_starts_only_when_asked",
        "a walk with no STATS asked",
    ),
    (
        "netd",
        "break-census-counted-early",
        "census::tests::the_counts_say_nothing_until_every_instance_has_walked",
        "counted before any walk",
    ),
    (
        "netd",
        "break-census-wakes-each",
        "census::tests::the_instances_are_woken_only_when_a_walk_may_start",
        "wakes that start no walk",
    ),
    (
        "netd",
        "break-net-bytes-consumer",
        "routed::tests::a_frame_of_a_consumer_goes_out_on_its_account_and_the_account_closes",
        "assertion `left == right` failed",
    ),
    (
        "wgd",
        "break-count-before-mac1",
        "admit_tests::garbage_is_dropped_before_anything_is_counted",
        "assertion `left == right` failed",
    ),
    (
        "firmware-tree",
        "break-smmu-ignore",
        "tests::an_smmu_between_the_root_complex_and_the_its_folds_into_one_map_with_a_warning",
        "fails under break-smmu-ignore",
    ),
    (
        "proto-init",
        "break-cwrelay-pause",
        "relay::tests::the_pauses_before_the_next_try_for_the_user_data",
        "assertion `left == right` failed",
    ),
];

/// The breaks of the input service over USB, run with those of the focus:
/// (feature, test, words of its failure).
pub(crate) const USB_INPUT_BREAKS: [(&str, &str, &str); 2] = [
    (
        "break-usb-gone-kept",
        "tests::a_device_that_leaves_releases_what_it_held",
        "the key of the keyboard that left stayed down",
    ),
    (
        "break-usb-note-unlimited",
        "tests::a_port_says_one_thing_once_a_minute",
        "a port that stays over current filled the console",
    ),
];

pub(crate) fn input_focus_breaks() -> Result<(), String> {
    for package in ["input-focus", "compositor"] {
        let mut ok = cargo();
        ok.args(["test", "--package", package, "--lib"]);
        run_cmd(&mut ok)?;
    }
    for (package, feature, test, words) in INPUT_FOCUS_BREAKS {
        let args = ["-p", package, "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("input-focus-breaks: {feature} is caught by {test}");
    }
    let mut ok = cargo();
    ok.args(["test", "--package", "usb-input", "--lib"]);
    run_cmd(&mut ok)?;
    for (feature, test, words) in USB_INPUT_BREAKS {
        let args = ["-p", "usb-input", "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("input-focus-breaks: {feature} is caught by {test}");
    }
    Ok(())
}

pub(crate) fn ena_breaks() -> Result<(), String> {
    for package in [
        "pci",
        "ena",
        "init",
        "netd",
        "virtio-net",
        "firmware-tree",
        "wgd",
        "proto-init",
    ] {
        let mut ok = cargo();
        ok.args(["test", "--package", package, "--lib"]);
        run_cmd(&mut ok)?;
    }
    for (package, feature, test, words) in ENA_BREAKS {
        let args = ["-p", package, "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("ena-breaks: {feature} is caught by {test}");
    }
    Ok(())
}

/// The deliberate breaks of the NVMe driver (`cargo xtask nvme-breaks`): each
/// is a feature of `lib/nvme` that does one wrong thing, and its host tests
/// pass without it and fail with it. Each row: the feature, the test that must fail, words of
/// its failure.
pub(crate) const NVME_BREAKS: [(&str, &str, &str); 10] = [
    (
        "break-nvme-cq-phase",
        "tests::the_phase_and_the_heads_wrap_many_times",
        "only [] of 1 requests ended",
    ),
    (
        "break-nvme-prp2",
        "tests::a_part_of_a_cell_is_cut_at_mdts",
        "assertion `left == right` failed",
    ),
    (
        "break-nvme-dstrd",
        "tests::a_doorbell_stride_other_than_4_is_followed",
        "only [] of 1 requests ended",
    ),
    (
        "break-nvme-flush-early",
        "tests::a_flush_waits_for_the_writes_in_work_before_the_command_is_sent",
        "assertion `left == right` failed",
    ),
    (
        "break-nvme-partition",
        "tests::the_window_survives_a_reset_in_place",
        "assertion `left == right` failed",
    ),
    (
        "break-nvme-cq-head",
        "tests::the_phase_and_the_heads_wrap_many_times",
        "only [] of 1 requests ended",
    ),
    (
        "break-nvme-wmb",
        "tests::a_block_size_of_4096_is_taken",
        "assertion `left == right` failed",
    ),
    (
        "break-nvme-reset-wait",
        "tests::a_controller_that_never_clears_ready_is_reset_by_the_deadline",
        "no such event in ",
    ),
    (
        "break-nvme-sq-head",
        "tests::the_phase_and_the_heads_wrap_many_times",
        "called `Result::unwrap()` on an `Err` value: Busy",
    ),
    (
        "break-nvme-abort-early",
        "tests::requests_are_handed_back_only_after_the_controller_stopped",
        "assertion `left == right` failed",
    ),
];

/// The deliberate breaks of the USB library (`cargo xtask usb-breaks`): each is a feature of
/// `lib/usb` that does one wrong thing with the bytes of a device, and its host tests pass
/// without it and fail with it.
pub(crate) const USB_BREAKS: [HostBreak; 16] = [
    (
        "break-endpoint-reserved",
        "tests::an_address_with_a_reserved_bit_is_refused",
        "assertion `left == right` failed: address 0x91",
    ),
    (
        "break-report-room",
        "tests::a_packet_smaller_than_the_boot_report_is_refused",
        "assertion `left == right` failed: a packet of 7 bytes",
    ),
    (
        "break-low-speed-hub",
        "tests::a_hub_at_low_speed_is_refused",
        "assertion `left == right` failed",
    ),
    (
        "break-port-speed",
        "tests::a_port_names_a_speed_its_hub_can_carry",
        "assertion `left == right` failed: high speed behind a full-speed hub",
    ),
    (
        "break-hub-change",
        "tests::the_change_of_the_hub_itself_is_told",
        "bit 0 of the bitmap",
    ),
    (
        "break-new-reader",
        "tests::a_new_reader_hears_nothing_of_the_keys_already_down",
        "assertion `left == right` failed: a key held before the reader",
    ),
    (
        "break-zero-length",
        "tests::a_descriptor_of_length_zero_ends_in_an_error",
        "called `Result::unwrap_err()` on an `Ok` value",
    ),
    (
        "break-total-trusted",
        "tests::a_total_length_above_the_answer_reads_the_answer_alone",
        "out of range for slice of length",
    ),
    (
        "break-rollover-releases",
        "tests::a_roll_over_report_changes_nothing",
        "assertion `left == right` failed: a roll over released keys",
    ),
    (
        "break-short-report",
        "tests::a_short_report_is_dropped",
        "assertion `left == right` failed: a short report was taken",
    ),
    (
        "break-endpoint-shared",
        "tests::two_endpoints_of_one_address_give_one_interface_at_most",
        "assertion `left == right` failed: an address given twice",
    ),
    (
        "break-endpoint-packet",
        "tests::a_packet_of_no_bytes_or_too_many_is_refused",
        "assertion `left == right` failed: packet of 65 bytes",
    ),
    (
        "break-endpoint-interval",
        "tests::an_interval_out_of_range_is_refused",
        "assertion `left == right` failed: interval 0",
    ),
    (
        "break-hub-ports",
        "tests::a_hub_descriptor_keeps_the_limits",
        "assertion `left == right` failed: a hub of 255 ports",
    ),
    (
        "break-route-depth",
        "tests::a_chain_of_hubs_ends_at_five",
        "assertion `left == right` failed: a sixth hub",
    ),
    (
        "break-lost-unmarked",
        "tests::a_change_nobody_took_is_marked_lost",
        "assertion `left == right` failed: a press nobody saw",
    ),
];

/// The deliberate breaks of the xHCI library (`cargo xtask xhci-breaks`): each is a feature of
/// `lib/xhci` that makes the driver do one wrong thing to the controller of its model.
pub(crate) const XHCI_BREAKS: [HostBreak; 31] = [
    (
        "break-remove-names-no-port",
        "tests::a_removal_that_hangs_counts_against_its_port",
        "no port is named",
    ),
    (
        "break-poll-leaves-events",
        "tests::polled_events_past_a_step_come_at_once",
        "a report waits for another poll",
    ),
    (
        "break-reset-count-shared",
        "tests::a_device_that_hangs_and_reconnects_does_not_end_the_controller",
        "one device ended the controller",
    ),
    (
        "break-abort-once",
        "tests::a_device_that_hangs_and_reconnects_does_not_end_the_controller",
        "an abort that was confirmed needs no reset",
    ),
    (
        "break-ports-in-a-row",
        "tests::a_hub_of_slow_devices_does_not_hold_another_root_port",
        "ms for the hub",
    ),
    (
        "break-dead-left-running",
        "tests::a_controller_that_never_starts_is_given_up_and_stopped",
        "a controller that was given up still runs",
    ),
    (
        "break-start-interrupt-kept",
        "tests::an_interrupt_while_the_controller_starts_is_cleared",
        "the pending bit stayed",
    ),
    (
        "break-cycle-first",
        "tests::every_trb_is_written_before_it_is_handed_over",
        "a TRB was handed over before it was written",
    ),
    (
        "break-trbs-unpublished",
        "tests::every_trb_is_written_before_it_is_handed_over",
        "a TRB was handed over without the barrier",
    ),
    (
        "break-wait-forever",
        "tests::a_command_that_never_ends_is_aborted",
        "waits for ever",
    ),
    (
        "break-slot-reused-early",
        "tests::a_slot_that_cannot_be_disabled_keeps_its_memory",
        "two slots share a context page",
    ),
    (
        "break-tt-missing",
        "tests::a_device_behind_two_hubs_has_its_route_and_translator",
        "no device behind the translator",
    ),
    (
        "break-ehb-kept",
        "tests::the_busy_bit_is_cleared_so_that_interrupts_go_on",
        "the busy bit was kept",
    ),
    (
        "break-lost-edge",
        "tests::a_lost_interrupt_is_found_by_the_heartbeat",
        "a lost interrupt is never found",
    ),
    (
        "break-neighbour-waits",
        "tests::a_silent_device_costs_its_neighbour_nothing",
        "the neighbour waits for the silent device",
    ),
    (
        "break-abort-same-ring",
        "tests::a_late_answer_is_not_taken_for_the_next_command",
        "a late answer was taken for the next command",
    ),
    (
        "break-abort-answer-dropped",
        "tests::an_answer_that_comes_during_the_abort_is_used",
        "the answer of the command was dropped",
    ),
    (
        "break-aborted-slot-kept",
        "tests::an_aborted_enable_slot_resets_the_controller",
        "a slot of unknown number is left enabled",
    ),
    (
        "break-halt-ignored",
        "tests::an_endpoint_that_halts_before_the_stop_is_reset",
        "the endpoint stayed halted",
    ),
    (
        "break-dead-endpoint-kept",
        "tests::a_control_endpoint_that_cannot_be_repaired_takes_its_device",
        "a control endpoint that cannot be repaired is kept",
    ),
    (
        "break-silent-hub-kept",
        "tests::a_hub_that_answers_nothing_about_its_ports_is_taken_away",
        "the silent hub is kept",
    ),
    (
        "break-hubs-first",
        "tests::a_hub_that_reports_without_end_takes_turns_with_the_ports",
        "the keyboard waits for the hub",
    ),
    (
        "break-ganged-unpowered",
        "tests::a_ganged_hub_powers_its_ports",
        "a gang of ports got no power",
    ),
    (
        "break-doomed-hub-fails",
        "tests::a_repair_that_fails_on_a_hub_that_is_going_starts_nothing",
        "subtract with overflow",
    ),
    (
        "break-failures-for-ever",
        "tests::failures_far_apart_do_not_close_a_port",
        "closed at episode",
    ),
    (
        "break-reset-forgets-ports",
        "tests::a_device_that_hangs_and_reconnects_does_not_end_the_controller",
        "resets, Some(700)",
    ),
    (
        "break-reset-change-kept",
        "tests::a_port_that_loses_its_device_in_a_reset_sees_the_next_one",
        "the port does not see the next keyboard",
    ),
    (
        "break-window-unbounded",
        "tests::registers_that_do_not_fit_the_window_are_refused",
        "a register window that does not fit was taken",
    ),
    (
        "break-residual-zero",
        "tests::a_transfer_without_its_data_event_is_not_taken_as_whole",
        "a transfer without its data event was taken as whole",
    ),
    (
        "break-halt-unnoticed",
        "tests::a_controller_that_halts_without_an_error_is_reset",
        "a halted controller is left alone",
    ),
    (
        "break-lowest-port-first",
        "tests::the_ports_of_a_hub_are_looked_at_in_turn",
        "the last port waits for the first",
    ),
];

pub(crate) fn xhci_breaks() -> Result<(), String> {
    let mut ok = cargo();
    ok.args(["test", "--package", "xhci", "--lib"]);
    run_cmd(&mut ok)?;
    for (feature, test, words) in XHCI_BREAKS {
        let args = ["-p", "xhci", "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("xhci-breaks: {feature} is caught by {test}");
    }
    Ok(())
}

pub(crate) fn usb_breaks() -> Result<(), String> {
    let mut ok = cargo();
    ok.args(["test", "--package", "usb", "--lib"]);
    run_cmd(&mut ok)?;
    for (feature, test, words) in USB_BREAKS {
        let args = ["-p", "usb", "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("usb-breaks: {feature} is caught by {test}");
    }
    Ok(())
}

/// The deliberate breaks of the keyboard layouts (`cargo xtask keymap-breaks`): each is a
/// feature of `lib/keymap` that writes something wrong for a key, and its host tests pass
/// without it and fail with it.
pub(crate) const KEYMAP_BREAKS: [HostBreak; 5] = [
    (
        "break-cursor-mode",
        "tests::the_cursor_keys_follow_the_mode_of_the_terminal",
        "assertion `left == right` failed: application cursor keys",
    ),
    (
        "break-ctrl-map",
        "tests::ctrl_gives_control_characters_in_either_layout",
        "assertion `left == right` failed: Ctrl with key 30",
    ),
    (
        "break-repeat-after-release",
        "tests::a_released_key_repeats_no_more",
        "assertion `left == right` failed: a repeat after the release",
    ),
    (
        "break-toggle-after-key",
        "tests::alt_and_shift_alone_change_the_layout",
        "assertion `left == right` failed: Alt, Shift and a letter",
    ),
    (
        "break-caps-on-digits",
        "tests::caps_lock_raises_letters_alone",
        "assertion `left == right` failed: caps lock",
    ),
];

pub(crate) fn keymap_breaks() -> Result<(), String> {
    let mut ok = cargo();
    ok.args(["test", "--package", "keymap", "--lib"]);
    run_cmd(&mut ok)?;
    for (feature, test, words) in KEYMAP_BREAKS {
        let args = ["-p", "keymap", "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("keymap-breaks: {feature} is caught by {test}");
    }
    Ok(())
}

/// A break that a host test catches: the feature, the test that must fail and words of its
/// failure (`caught::host_break`).
pub(crate) type HostBreak = (&'static str, &'static str, &'static str);

/// The deliberate breaks of the data volume (`cargo xtask datafs-breaks`): each is a feature of
/// `lib/datafs` that does one wrong thing, and its host tests (a cut of the power at every sector of a
/// workload, the table of a new volume, the protocol) pass without it and fail with it.
pub(crate) const DATAFS_BREAKS: [HostBreak; 61] = [
    (
        "break-datafs-sync",
        "tests_lease::a_call_that_lapses_by_the_bound_returns_what_was_done_and_syncs_with_sync",
        "the node was synced at the lapse",
    ),
    (
        "break-datafs-consistent",
        "tests_scale::the_table_of_the_repair_of_orphans_leaves_the_disk_of_the_walk",
        "reads, the walk ",
    ),
    (
        "break-datafs-busy",
        "tests_perm::a_directory_with_an_open_directory_description_below_it_is_busy_for_rename_and_rmdir",
        "assertion `left == right` failed",
    ),
    (
        "break-datafs-gpt-order",
        "tests::a_cut_while_the_table_is_made_leaves_blank_or_a_table",
        "neither a table nor blank",
    ),
    (
        "break-datafs-relocate-order",
        "tests::volumes::a_cut_in_relocate_backup_leaves_a_disk_that_opens",
        "no backup at the end",
    ),
    (
        "break-datafs-ctz-hints",
        "tests_ctz::a_head_given_out_again_at_the_same_size_does_not_match_old_wayposts",
        "k 10 start 0",
    ),
    (
        "break-datafs-trust-prog",
        "tests_scale::the_walk_reads_about_a_block_per_block_of_data",
        "blocks is walked in ",
    ),
    (
        "break-datafs-lease-hold",
        "tests_tail::random_calls_with_steps_between_them_read_what_a_model_says",
        " at the end",
    ),
    (
        "break-datafs-lease-place",
        "tests_lease::the_part_of_a_holder_takes_the_place_of_the_oldest_job_that_waits_for_the_file",
        "assertion `left == right` failed",
    ),
    (
        "break-datafs-lease-reader",
        "tests_lease::a_new_read_lease_waits_behind_a_writer_that_waits",
        "the new read lease waits, the plain read goes",
    ),
    (
        "break-datafs-lease-renew",
        "tests_lease::the_jobs_of_a_long_call_are_progress_and_a_silent_worker_is_stuck",
        "the call held the file for ",
    ),
    (
        "break-datafs-lease-deref",
        "tests_lease::a_close_in_the_middle_of_a_call_does_not_end_it",
        "assertion `left == right` failed",
    ),
    (
        "break-datafs-lease-walk",
        "tests_live::a_part_told_walking_keeps_its_lease_through_the_walk",
        "the lease lapsed while its part waited for the walk",
    ),
    (
        "break-datafs-lease-allowance",
        "tests_lease::the_jobs_of_a_long_call_are_progress_and_a_silent_worker_is_stuck",
        "the call held the file for ",
    ),
    (
        "break-datafs-connect-counts-silent",
        "watch::tests::a_held_connect_is_progress",
        "the service ends while init holds the call",
    ),
    (
        "break-datafs-connect-unbounded",
        "watch::tests::a_connect_held_for_150_s_ends_the_service",
        "the service waits for its disk for ever",
    ),
    (
        "break-datafs-convert-mark-early",
        "tests_cut::attributes::each_flush_of_the_conversion_that_fails_leaves_no_mark",
        "a mark over an unfinished conversion",
    ),
    (
        "break-datafs-convert-passes-errors",
        "tests_cut::attributes::a_full_volume_in_the_conversion_leaves_no_mark",
        "a mark over an entry passed over",
    ),
    (
        "break-datafs-convert-full-unbounded",
        "tests_cut::attributes::a_full_volume_in_the_conversion_leaves_no_mark",
        "entries that found no block",
    ),
    (
        "break-datafs-convert-ends-at-error",
        "tests_cut::attributes::a_failing_entry_in_the_conversion_holds_up_no_other",
        "the job ended at one entry",
    ),
    (
        "break-datafs-convert-marks-after-removal",
        "tests_cut::attributes::a_removal_during_the_conversion_leaves_no_mark",
        "a mark over a skipped entry",
    ),
    (
        "break-datafs-convert-gone-dir-ends",
        "tests_cut::attributes::a_directory_removed_between_steps_is_passed_over",
        "the job ended at one entry",
    ),
    (
        "break-datafs-watch-jobs",
        "tests_lease::the_jobs_of_a_long_call_are_progress_and_a_silent_worker_is_stuck",
        "beside a call that goes on",
    ),
    (
        "break-datafs-lease-progress",
        "tests_lease::a_part_that_starts_before_the_end_of_the_last_one_ends_the_lease",
        "the lease was held for 600 s with a writer waiting",
    ),
    (
        "break-datafs-lease-turns",
        "tests_lease::parts_queued_ahead_take_turns_with_the_jobs_of_other_files",
        "assertion `left == right` failed",
    ),
    (
        "break-datafs-lease-queued",
        "admit::tests::one_queued_part_of_a_lease_is_admitted_outside_the_shares",
        "assertion `left == right` failed",
    ),
    (
        "break-datafs-walk-leased-tail",
        "tests_live::an_owed_walk_copies_the_tail_of_a_leased_file_and_runs_beside_the_lease",
        "the walk waits for the end of the call",
    ),
    (
        "break-datafs-append-end",
        "tests_lease::with_sync_a_failed_part_makes_the_parts_before_it_durable_and_so_does_every_part_without_a_lease",
        "assertion failed: lease != 0",
    ),
    (
        "break-datafs-layers-visible",
        "tests_perm::the_layers_directory_is_the_native_clients_and_no_program_sees_it",
        "assertion `left == right` failed",
    ),
    (
        "break-datafs-tail-whole",
        "tests_tail::an_unlink_and_a_rename_of_an_open_file_wait_for_the_stepped_copy",
        "unlink: [\"unlink\"]",
    ),
    (
        "break-datafs-stop-in-turn",
        "tests_tail::at_the_stop_one_large_file_is_finished_before_the_next_begins",
        "no copy ended",
    ),
    (
        "break-datafs-gone-one-open",
        "tests_tail::the_end_of_a_session_waits_for_the_copy_of_a_file_it_opened_twice",
        "the end of the session does not wait",
    ),
    (
        "break-datafs-gone-all",
        "tests_tail::the_end_of_a_session_closes_a_few_files_a_step",
        "one step closed them all",
    ),
    (
        "break-datafs-gone-whole",
        "tests_tail::the_end_of_a_session_waits_for_the_stepped_copy_and_holds_nobody_back",
        "the end of the session goes first",
    ),
    (
        "break-datafs-orphan-copied",
        "tests_tail::a_stop_that_runs_out_of_time_keeps_the_synced_file_and_unmounts",
        "a file with no name was copied",
    ),
    (
        "break-datafs-stop-tails-first",
        "tests_tail::at_the_stop_a_small_file_is_safe_before_the_tail_of_a_large_one_is_copied",
        "the small file after",
    ),
    (
        "break-datafs-numbered-any",
        "tests_window::open_numbered_and_mkdir_numbered_take_the_number_of_a_lower_file",
        "called `Result::unwrap()` on an `Err` value: Unknown(1208)",
    ),
    (
        "break-datafs-writers-any",
        "tests_writers::a_posix_session_is_refused",
        "assertion `left == right` failed",
    ),
    (
        "break-datafs-cache-stale",
        "tests_data_cache::a_rewritten_block_is_never_served_stale",
        "called `Result::unwrap()` on an `Err` value: NoSpace",
    ),
    (
        "break-datafs-data-cache-stale",
        "tests_tail::random_calls_with_steps_between_them_read_what_a_model_says",
        ": read of ",
    ),
    (
        "break-datafs-pred-reset",
        "tests_pred::a_map_that_does_not_fit_is_off_and_the_walk_answers",
        "the volumes differ",
    ),
    (
        "break-datafs-pred-insert",
        "tests_pred::a_map_that_does_not_fit_is_off_and_the_walk_answers",
        "the volumes differ",
    ),
    (
        "break-datafs-pred-error",
        "tests_pred::a_failed_flush_at_every_commit_leaves_the_disk_of_the_walk",
        "the map outlives a failed commit",
    ),
    (
        // A failed flush marks the volume by itself (#1768), so the first case that shows the
        // break is a failed read.
        "break-datafs-commit-again",
        "tests_cut::a_failed_call_of_the_device_in_a_move_leaves_one_name",
        ", Last, open false",
    ),
    (
        "break-datafs-move-half",
        "tests_cut::a_failed_call_of_the_device_in_a_move_leaves_one_name",
        "Last, open false",
    ),
    (
        "break-datafs-mount-once",
        "tests::volumes::a_disk_that_refuses_the_repair_of_the_mount_is_tried_again",
        "left: Damaged",
    ),
    (
        "break-datafs-pred-tail",
        "tests_pred::a_map_that_is_wrong_is_found_out_by_the_check_of_the_tail",
        "assertion failed: t1 == t2 && d1 == d2",
    ),
    (
        "break-datafs-step-uncapped",
        "tests_reads::a_step_of_the_worker_reads_at_most_its_ceiling_with_the_predecessor_map",
        "steps over the ceiling of 256 reads (map on)",
    ),
    (
        "break-datafs-walk-whole-tree",
        "tests_reads::a_step_of_the_worker_reads_at_most_its_ceiling_with_the_predecessor_map",
        "steps over the ceiling of 256 reads (map on)",
    ),
    (
        "break-datafs-statfs-walks",
        "tests_statfs::statfs_on_a_volume_just_mounted_reads_almost_nothing_and_says_no_more_than_there_is",
        "reads for a STATFS at the mount",
    ),
    (
        "break-datafs-window-clean-kept",
        "tests_statfs::a_change_between_the_save_and_the_stop_makes_the_next_mount_walk",
        "assertion failed: !rig.fs.window_is_clean()",
    ),
    (
        "break-datafs-walking-unanswered",
        "tests_statfs::a_volume_that_was_not_stopped_clean_is_walked_and_the_requests_that_change_it_are_answered_walking",
        "called `Result::unwrap_err()` on an `Ok` value",
    ),
    (
        "break-datafs-window-ignored",
        "tests_statfs::a_volume_that_was_stopped_clean_is_mounted_with_its_window_and_a_write_needs_no_walk",
        " against ",
    ),
    (
        "break-datafs-alloc-unmarked",
        "tests_live::a_block_allocated_during_a_walk_is_never_handed_out_twice",
        "called `Result::unwrap()` on an `Err` value: Unknown(1215)",
    ),
    (
        "break-datafs-walk-wait-never-holds",
        "walkwait::tests::a_wait_with_no_walk_is_answered_at_once_and_a_wait_during_one_is_held",
        "assertion `left == right` failed",
    ),
    (
        "break-datafs-walk-no-second-look",
        "walkwait::tests::no_waiter_stays_held_after_the_walk_ends_at_any_interleaving",
        "stranded with the worker at ",
    ),
    (
        "break-datafs-short-pick",
        "tests_owed::a_held_lease_turns_the_short_path_off_until_it_ends",
        "a job of the file waits for the lease, which only `pick` sees",
    ),
    (
        "break-datafs-work-skip",
        "tests_owed::a_tail_a_walk_and_a_walk_owed_each_owe_the_work_after_a_quiet_job",
        "assertion failed: fx.rig.server.work_owed(&fx.rig.fs)",
    ),
    (
        "break-datafs-copy-tail",
        "tests_copy::the_copy_of_the_target_is_exact_at_every_length_and_alignment",
        "from 0 to 0 n 1",
    ),
    (
        "break-datafs-stats-writes",
        "tally::tests::the_tally_counts_the_disk_and_splits_the_space",
        "assertion `left == right` failed",
    ),
    (
        "break-iostats-walk",
        "admit::tests::the_figures_of_the_volume_wait_for_no_job",
        "assertion failed: answers_at_once(Method::Stats)",
    ),
];

/// The breaks to run: every one of `DATAFS_BREAKS`, or only the ones `named` (each must be one of
/// them), so that a probe of a few fits the time limit of one job.
pub(crate) fn datafs_breaks_chosen(named: &[String]) -> Result<Vec<HostBreak>, String> {
    if named.is_empty() {
        return Ok(DATAFS_BREAKS.to_vec());
    }
    named
        .iter()
        .map(|n| {
            DATAFS_BREAKS
                .iter()
                .copied()
                .find(|(feature, ..)| feature == n)
                .ok_or_else(|| format!("datafs-breaks: {n} is not a break of lib/datafs"))
        })
        .collect()
}

/// The host tests of `lib/datafs` that cut the power at every sector of a long operation: the
/// slowest of the crate (6 to 79 s each). They leaked a `Storage` for every volume they attached, a
/// test of 5,000 to 23,000 attaches, and so held 2 to 10 GB; two at once, or one on a runner of
/// 16 GB, took the machine down (the nightly runs 47279099209 and 47290201751). The tests now
/// give the `Storage`s back (`lib/datafs/src/tests_storage.rs`) and none holds more than 0.4 GB;
/// the runs below still put them last and one at a time, so that their time is not shared with
/// the others. The names are the start of the path of a test inside the crate.
pub(crate) const DATAFS_HEAVY_TESTS: [&str; 4] = [
    "tests_scale::with_wear_levelling_the_table_leaves_the_disk_of_the_walk",
    "tests_ctz::a_cut_at_every_sector_of_a_large_write_reads_the_same_with_and_without_trust_prog",
    "tests_ctz::a_cut_at_every_sector_of_a_large_write_reads_the_same_with_and_without_wayposts",
    "tests_tail::a_cut_between_the_steps_of_a_copy_leaves_the_old_file_or_the_new",
];

/// The threads of the tests that are not heavy: the cores of a runner.
pub(crate) const DATAFS_TEST_THREADS: &str = "4";

/// The two runs of the host tests of `lib/datafs`: every test but the heavy ones with
/// `DATAFS_TEST_THREADS` at a time, then the heavy ones alone, one at a time.
pub(crate) fn datafs_test_runs() -> [Vec<String>; 2] {
    let base: Vec<String> = ["test", "--package", "datafs", "--lib", "--"]
        .map(String::from)
        .to_vec();
    let mut rest = base.clone();
    rest.extend(["--test-threads".to_owned(), DATAFS_TEST_THREADS.to_owned()]);
    for heavy in DATAFS_HEAVY_TESTS {
        rest.extend(["--skip".to_owned(), heavy.to_owned()]);
    }
    let mut heavy_runs = base;
    heavy_runs.extend(["--test-threads".to_owned(), "1".to_owned()]);
    heavy_runs.extend(DATAFS_HEAVY_TESTS.map(String::from));
    [rest, heavy_runs]
}

/// The host tests of `lib/datafs` pass with no break, then each break fails its named test.
pub(crate) fn datafs_breaks(named: &[String]) -> Result<(), String> {
    let chosen = datafs_breaks_chosen(named)?;
    for words in datafs_test_runs() {
        run_cmd(cargo().args(&words))?;
    }
    datafs_caught(chosen)
}

/// The breaks of `lib/datafs` of each job `deep datafs-N`, as places in `DATAFS_BREAKS`: the
/// job with no host test of its own takes the most.
pub(crate) const DATAFS_DEEP_BREAKS: [std::ops::Range<usize>; 3] =
    [0..6, 6..21, 21..DATAFS_BREAKS.len()];

/// The host tests of one job `deep datafs-N` (`part` 0, 1 or 2): together they are the two runs
/// of `datafs_test_runs`, so that the three jobs end near each other. The first has the heavy
/// test that walks a whole disk, which takes the most time of them and runs its cases side by
/// side; the second every other test, and the third none.
pub(crate) fn datafs_deep_runs(part: usize) -> Vec<Vec<String>> {
    let [rest, mut heavy] = datafs_test_runs();
    let walk = DATAFS_HEAVY_TESTS[0];
    match part {
        0 => {
            heavy.retain(|a| !DATAFS_HEAVY_TESTS[1..].contains(&a.as_str()));
            vec![heavy]
        }
        1 => {
            heavy.retain(|a| a != walk);
            vec![rest, heavy]
        }
        _ => Vec::new(),
    }
}

/// One job of `deep`: its host tests of `lib/datafs` pass with no break, then each break named
/// fails its test.
pub(crate) fn datafs_deep(part: usize) -> Result<(), String> {
    let chosen = DATAFS_BREAKS[DATAFS_DEEP_BREAKS[part].clone()].to_vec();
    for words in datafs_deep_runs(part) {
        run_cmd(cargo().args(&words))?;
    }
    datafs_caught(chosen)
}

fn datafs_caught(chosen: Vec<HostBreak>) -> Result<(), String> {
    for (feature, test, words) in chosen {
        let args = ["-p", "datafs", "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("datafs-breaks: {feature} is caught by {test}");
    }
    Ok(())
}

pub(crate) fn nvme_breaks() -> Result<(), String> {
    let mut ok = cargo();
    ok.args(["test", "--package", "nvme", "--lib"]);
    run_cmd(&mut ok)?;
    for (feature, test, words) in NVME_BREAKS {
        let args = ["-p", "nvme", "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("nvme-breaks: {feature} is caught by {test}");
    }
    Ok(())
}

/// The deliberate breaks of the wait of the process service for the pages of an ended process
/// (stafeto#1860), each with the test of `reaping` that catches it, run beside the breaks of
/// `Method::Debug` on the same package.
const REAPER_BREAKS: [(&str, &str); 5] = [
    (
        "break-reaper-number-zero",
        "the_last_object_of_a_process_waits_once_any_was_for_its_end",
    ),
    (
        "break-reaper-wait-exit-only",
        "the_last_object_of_a_process_waits_once_any_was_for_its_end",
    ),
    (
        "break-reaper-end-joins-nothing",
        "an_end_waits_for_the_objects_given_before_it",
    ),
    (
        "break-reaper-no-higher",
        "a_higher_object_is_seen_by_the_lower_one",
    ),
    (
        "break-reaper-keeps-taken",
        "a_place_the_thread_had_taken_is_finished_when_it_is_gone",
    ),
];

/// The deliberate breaks of the rules of `Method::Debug` (`cargo xtask debug-rule-breaks`): each
/// leaves out one rule of `posix_process_service::debug`. Each row: the feature, the test that
/// must fail, words of its failure.
const DEBUG_RULE_BREAKS: [(&str, &str, &str); 9] = [
    (
        "break-debug-any-uid",
        "debug::tests::the_superuser_debugs_a_program_beside_it_and_nobody_else_does",
        "assertion `left == right` failed",
    ),
    (
        "break-debug-ancestor",
        "debug::tests::the_caller_its_ancestors_and_its_group_are_refused",
        "assertion `left == right` failed",
    ),
    (
        "break-debug-group",
        "debug::tests::the_caller_its_ancestors_and_its_group_are_refused",
        "assertion `left == right` failed",
    ),
    (
        "break-debug-loading",
        "debug::tests::a_target_between_images_is_asked_again_and_an_ended_one_is_no_process",
        "assertion `left == right` failed",
    ),
    (
        "break-debug-init-started",
        "debug::tests::a_program_init_started_is_refused_and_its_children_are_not",
        "assertion `left == right` failed",
    ),
    (
        "break-debug-second-session",
        "debug::tests::one_session_for_a_caller",
        "assertion `left == right` failed",
    ),
    (
        "break-debug-fifth-session",
        "debug::tests::four_callers_hold_sessions_and_a_fifth_waits_for_one_of_them",
        "assertion `left == right` failed",
    ),
    (
        "break-debug-stop-at-image",
        "debug::tests::a_marked_image_stands_once_and_an_unmarked_one_never",
        "assertion `left == right` failed",
    ),
    (
        "break-debug-stop-orphan",
        "debug::tests::a_marked_image_of_an_orphaned_group_runs",
        "assertion `left == right` failed",
    ),
];

/// The breaks of `gdbstub --serial` and of the filter of its line:
/// (package, feature, the test that must fail).
const SERIAL_BREAKS: [(&str, &str, &str); 11] = [
    (
        "gdbproto",
        "break-serial-no-barrier",
        "filter::tests::a_second_copy_after_the_next_command_is_not_its_answer",
    ),
    (
        "gdbproto",
        "break-serial-resend-at-once",
        "filter::tests::a_broken_answer_is_asked_for_once_after_a_second",
    ),
    (
        "gdbproto",
        "break-serial-fixed-resend",
        "filter::tests::an_answer_among_a_line_each_second_arrives",
    ),
    (
        "gdbproto",
        "break-serial-no-acks",
        "tests::a_line_that_can_spoil_a_packet_keeps_its_acknowledgements",
    ),
    (
        "gdbstub",
        "break-serial-idle",
        "serial::tests::the_limit_counts_only_while_the_program_stands",
    ),
    (
        "gdbstub",
        "break-gdbstub-start-runs-on",
        "tests::a_lost_line_ends_a_started_program_that_never_ran",
    ),
    (
        "gdbstub",
        "break-gdbstub-entry-leaves",
        "tests::a_program_that_does_not_get_to_its_entry_says_why",
    ),
    (
        "uart",
        "break-uart-stream-repeats",
        "output::tests::a_line_of_the_log_writes_no_byte_of_a_stream_twice",
    ),
    (
        "gdbstub",
        "break-gdbstub-input-interrupted",
        "tests::a_hand_over_that_a_signal_broke_off_is_made_again",
    ),
    (
        "gdbstub",
        "break-gdb-output-late",
        "tests::the_output_goes_before_the_end",
    ),
    (
        "gdbstub",
        "break-gdbstub-output-dropped",
        "tests::a_detach_leaves_the_output_to_the_stub",
    ),
];

pub(crate) fn debug_rule_breaks() -> Result<(), String> {
    const PACKAGE: &str = "posix-process-service";
    let mut ok = cargo();
    ok.args(["test", "--package", PACKAGE, "--lib", "--features", "debug"]);
    run_cmd(&mut ok)?;
    for (feature, test, words) in DEBUG_RULE_BREAKS {
        let args = ["-p", PACKAGE, "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("debug-rule-breaks: {feature} is caught by {test}");
    }
    for (feature, name) in REAPER_BREAKS {
        let test = format!("reaping::tests::{name}");
        let args = ["-p", PACKAGE, "--lib", "--features", feature];
        caught::host_break(&args, &test, "failed")?;
        println!("debug-rule-breaks: {feature} is caught by {test}");
    }
    for (package, feature, test) in SERIAL_BREAKS {
        let args = ["-p", package, "--lib", "--features", feature];
        caught::host_break(&args, test, "failed")?;
        println!("debug-rule-breaks: {feature} is caught by {test}");
    }
    Ok(())
}
