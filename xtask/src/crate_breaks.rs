// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask crate-breaks`: the deliberate breaks of the crates that have no command of their
//! own, each judged by one host test and the words of its failure (`caught::host_break`).

use super::caught;

/// The feature as `crate/feature`, the test and the words, the rows of a crate together.
const CRATE_BREAKS: &[(&str, &str, &str)] = &[
    // bthci
    (
        "bthci/break-bt-no-cts-wait",
        "bringup::tests::a_chip_that_raises_cts_after_our_rts_is_waited_for",
        "a command was sent with no CTS",
    ),
    (
        "bthci/break-bt-unmask-error",
        "bringup::tests::a_cause_that_never_clears_ends_the_start_and_stays_masked",
        "the interrupt was opened after an error",
    ),
    (
        "bthci/break-bt-credit-wait",
        "command::tests::a_chip_with_no_credit_has_a_deadline",
        "no end of the wait for a credit",
    ),
    (
        "bthci/break-bt-deadline",
        "command::tests::a_command_waits_for_its_answer",
        "the wait has no end",
    ),
    (
        "bthci/break-bt-gap",
        "h4::tests::silence_inside_a_packet_ends_the_stream",
        "the silence was let pass",
    ),
    (
        "bthci/break-bt-scan-address",
        "filter::tests::a_scan_uses_the_random_address_and_a_window_within_its_interval",
        "a scan with the address type 0",
    ),
    (
        "bthci/break-bt-status",
        "command::tests::a_status_answers_and_a_stranger_is_a_fault",
        "a status passed for the end of a command",
    ),
    (
        "bthci/break-bt-sum",
        "hcd::tests::a_file_with_a_changed_byte_has_a_sum_nobody_knows",
        "an unknown sum was taken",
    ),
    (
        "bthci/break-bt-hcd-tail",
        "hcd::tests::nothing_but_zeros_follows_the_start",
        "a tail after the start was taken",
    ),
    (
        "bthci/break-bt-length",
        "h4::tests::data_past_the_limit_of_the_host_is_refused",
        "ACL past the limit was taken",
    ),
    (
        "bthci/break-bt-vendor-open",
        "filter::tests::the_commands_of_the_vendor_are_closed_to_a_client",
        "the vendor command 0xfc18 is open",
    ),
    // cyw
    (
        "cyw/break-cyw-slot-unchecked",
        "slot::tests::a_slot_gives_the_files_of_the_known_sums_alone",
        "a changed file was taken",
    ),
    (
        "cyw/break-no-country",
        "up::tests::the_radio_starts_after_the_table_the_country_and_its_read_back",
        "the radio was started without a country",
    ),
    (
        "cyw/break-cyw-force-ht-late",
        "load::tests::the_firmware_and_the_settings_are_written_and_the_chip_is_started",
        "before the fast clock is forced",
    ),
    (
        "cyw/break-cyw-word-alone",
        "talk::tests::a_frame_is_found_with_no_word_of_the_chip",
        "a frame with no word of the chip was left",
    ),
    (
        "cyw/break-cyw-country-default",
        "slot::tests::a_slot_has_the_country_the_owner_named_and_no_other",
        "a country was made up for an image that names none",
    ),
    (
        "cyw/break-cyw-scan-form",
        "up::tests::an_answered_read_of_the_form_of_the_scan_stops_before_up",
        "the radio was started past an answered form",
    ),
    (
        "cyw/break-cyw-scan-awake",
        "talk::tests::a_passive_scan_keeps_the_networks_until_its_end",
        "a scan with no word to stay passive",
    ),
    (
        "cyw/break-cyw-scan-left",
        "talk::tests::a_scan_with_no_end_is_told_to_end",
        "a scan with no end was left running",
    ),
    (
        "cyw/break-cyw-forecast-only",
        "load::tests::an_upload_that_grows_slow_stops_at_the_piece_that_passes_the_limit",
        "the passed time was not looked at",
    ),
    (
        "cyw/break-cyw-no-verify",
        "load::tests::a_byte_the_memory_did_not_keep_stops_the_load_before_the_start",
        "a load that had to fail",
    ),
    (
        "cyw/break-cyw-settings-overlap",
        "load::tests::settings_that_would_lie_over_the_firmware_are_refused",
        "the settings lie over the firmware",
    ),
    (
        "cyw/break-cyw-function2-early",
        "load::tests::the_firmware_and_the_settings_are_written_and_the_chip_is_started",
        "function 2 before the mailbox holds the version",
    ),
    (
        "cyw/break-cyw-fault-shows-data",
        "load::tests::a_byte_the_memory_did_not_keep_stops_the_load_before_the_start",
        "a line shows data",
    ),
    (
        "cyw/break-auth-any",
        "link::tests::authentication_frames_of_the_chosen_access_point_alone_have_a_rate",
        "a frame outside SAE was taken",
    ),
    (
        "cyw/break-data-faults",
        "link::tests::data_that_starves_is_dropped_and_ends_nothing",
        "a shut window for data ended the run",
    ),
    (
        "cyw/break-scan-address",
        "scan::tests::the_wanted_network_stays_listed",
        "a forged name replaced the wanted network",
    ),
    (
        "cyw/break-scan-drain",
        "scan::tests::the_end_of_a_scan_given_up_ends_no_other",
        "two scans run",
    ),
    (
        "cyw/break-scan-evicts",
        "scan::tests::the_wanted_network_stays_listed",
        "fakes put the wanted network out",
    ),
    (
        "cyw/break-credit",
        "link::tests::a_window_too_far_ahead_is_cut_to_two_frames",
        "a window 200 ahead was taken",
    ),
    (
        "cyw/break-deadline",
        "link::tests::an_answer_that_does_not_come_ends_the_run",
        "the wait has no end",
    ),
    (
        "cyw/break-erom-bounds",
        "erom::tests::a_core_outside_the_bus_is_refused",
        "a core outside the bus was taken",
    ),
    (
        "cyw/break-event-data",
        "link::tests::an_event_on_the_data_channel_is_not_an_event",
        "a frame of the air passed for the firmware",
    ),
    (
        "cyw/break-event-len",
        "event::tests::an_event_holds_the_data_it_tells",
        "an event that tells more data than the frame holds was taken",
    ),
    (
        "cyw/break-glom-sum",
        "link::tests::the_slots_of_a_list_fit_in_a_cell",
        "a list larger than a cell was taken",
    ),
    (
        "cyw/break-long-frame",
        "link::tests::long_frames_of_the_air_never_end_the_run",
        "a long frame of the air counted against the chip",
    ),
    (
        "cyw/break-scan-extends",
        "scan::tests::results_do_not_move_the_end_of_a_scan",
        "the scan has no end",
    ),
    (
        "cyw/break-stale-answer",
        "link::tests::one_command_is_out_and_a_stranger_is_dropped",
        "an answer to no command was taken",
    ),
    (
        "cyw/break-sticky",
        "link::tests::a_fault_stays_until_the_reset",
        "the fault was forgotten",
    ),
    (
        "cyw/break-var-length",
        "command::tests::a_variable_takes_its_own_length_alone",
        "a value of a wrong length",
    ),
    // compositor
    (
        "compositor/break-link-raises",
        "top_tests::a_link_keeps_the_depth_of_the_window",
        "the window rose with its new frame",
    ),
    // console-line
    (
        "console-line/break-line-assembly",
        "tests::one_open_line_past_the_slots_sends_the_oldest_out",
        "assertion `left == right` failed\n  left: []",
    ),
    (
        "console-line/break-line-cut",
        "tests::a_tail_whose_start_was_lost_is_marked",
        "assertion `left == right` failed: [[102, 32, 105, 116, 115, 32, 108, 111, 111, 112, 32, 115, 111, 32, 102, 97, 114, 10]]\n  left: 1",
    ),
    (
        "console-line/break-line-first",
        "tests::a_line_that_lost_its_first_of_three_pieces_is_marked",
        "assertion `left == right` failed\n  left: [104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 1",
    ),
    (
        "console-line/break-line-split",
        "tests::an_assembled_line_goes_in_calls_of_64_bytes_at_most",
        "a call is refused",
    ),
    (
        "console-line/break-line-strip",
        "tests::strip_takes_the_header_of_a_whole_piece_and_nothing_else",
        "assertion `left == right` failed\n  left: [28, 64, 64, 69, 123, 115, 101, 114, 118, 105, 99, 1",
    ),
    // datafs
    (
        "datafs/break-datafs-read-write-ignored",
        "tests_writers::read_write_takes_a_path_out_of_the_table_and_the_table_fills_again",
        "called `Result::unwrap()` on an `Err` value: Unknown(1223)",
    ),
    // dynlink
    (
        "dynlink/break-tls-library-base",
        "a_sum_that_wraps_leaves_no_offset",
        "assertion `left == right` failed\n  left: (Some(16), Some(16))",
    ),
    // gpio-bank
    (
        "gpio-bank/break-gpio-edge-wiped",
        "tests::an_edge_at_any_moment_is_told",
        "the last level",
    ),
    (
        "gpio-bank/break-gpio-line-kept",
        "tests::a_watch_within_a_pause_waits_for_its_end",
        "a message within the pause",
    ),
    (
        "gpio-bank/break-gpio-output-kept",
        "tests::a_release_turns_the_drive_off_and_leaves_the_pull",
        "the output is kept",
    ),
    (
        "gpio-bank/break-gpio-function-first",
        "tests::a_pin_an_earlier_owner_drove_is_quiet_from_the_start",
        "a pin drove",
    ),
    (
        "gpio-bank/break-gpio-enable-first",
        "tests::an_output_starts_at_the_level_it_was_given",
        "a level nobody gave",
    ),
    (
        "gpio-bank/break-gpio-pad-kept",
        "tests::a_pin_at_rest_is_an_input_with_its_pull",
        "assertion",
    ),
    (
        "gpio-bank/break-gpio-storm",
        "tests::a_storm_is_served_once_a_pause_and_then_slower",
        "takes in 100 ms",
    ),
    (
        "gpio-bank/break-gpio-no-look",
        "tests::a_message_that_is_lost_is_looked_for",
        "the edge waits for ever",
    ),
    (
        "gpio-bank/break-gpio-band-foreign",
        "tests::the_band_reaches_the_outputs_lent_to_it_alone",
        "another's pin",
    ),
    (
        "gpio-bank/break-gpio-band-stale-out",
        "tests::an_output_after_the_band_starts_at_the_level_it_was_given",
        "a level the band left behind",
    ),
    // gpio
    (
        "gpio/break-gpio-band-freed-early",
        "tests::the_pins_of_the_band_are_nobodys_while_it_lives",
        "the band drives on",
    ),
    (
        "gpio/break-gpio-foreign-pin",
        "tests::a_session_reaches_its_own_pins_alone",
        "another's pin",
    ),
    // init
    (
        "init/break-console-line-strict",
        "table::aws::tests::a_refused_line_of_the_polled_console_is_left_out",
        "the console fails",
    ),
    (
        "init/break-gate-window-blind",
        "table::pi5::tests::a_bridge_that_leads_elsewhere_leaves_the_address_of_the_controller_alone",
        "a write went through the window",
    ),
    (
        "init/break-gpio-stop-blind",
        "table::pi5::tests::the_end_of_the_pin_service_turns_every_output_off_while_the_link_is_up",
        "with the link up: false",
    ),
    (
        "init/break-fb-in-ram",
        "framebuffer::tests::a_range_in_memory_is_refused",
        "right: None(InMemory)",
    ),
    (
        "init/break-fb-reserved",
        "framebuffer::tests::a_range_the_firmware_keeps_is_refused",
        "right: None(Reserved)",
    ),
    (
        "init/break-fb-stride",
        "framebuffer::tests::a_node_that_passes_gives_its_buffer",
        "stride: 3840, format: R5g6b5",
    ),
    (
        "init/break-band-no-budget",
        "table::tests::a_record_of_the_band_keeps_its_rules",
        "assertion `left == right` failed: row 0",
    ),
    (
        "init/break-identity-keep",
        "identity::tests::the_key_bytes_are_wiped_after_the_read_and_the_rest_stays",
        "assertion `left == right` failed\n  left: [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 1",
    ),
    (
        "init/break-identity-order",
        "identity::tests::a_late_reader_never_sees_ready_over_a_wiped_key",
        "READY over a key that is partly gone (look 2)",
    ),
    (
        "init/break-init-one-holder",
        "holders::tests::every_pin_holder_is_unpinned_or_kept",
        "a holder was not unpinned",
    ),
    (
        "init/break-init-follow-counted",
        "restart::tests::the_ends_of_the_data_service_never_mark_the_layer_service_broken",
        "end 4: Broken",
    ),
    (
        "init/break-watch-busy-silent",
        "watch::tests::a_spinning_beating_thread_is_silent_while_the_first_thread_idles",
        "assertion `left == right` failed\n  left: Silent",
    ),
    // kcore
    (
        "kcore/break-lent-forgets",
        "sched::tests::a_new_base_during_the_wait_keeps_the_level_of_the_call",
        "the base became 35",
    ),
    (
        "kcore/break-lent-over-claim",
        "sched::tests::a_level_of_a_sender_that_left_is_not_told",
        "told a level nobody pays for",
    ),
    (
        "kcore/break-stamps-portion",
        "stamps::tests::a_dump_in_portions_loses_no_record_at_a_portion_edge",
        "assertion `left == right` failed\n  left: [[1000, 4294967296], [1001, 1108101562369], [1002, 2",
    ),
    (
        "kcore/break-stamps-wrap",
        "stamps::tests::a_wrapped_ring_gives_the_newest_records_and_none_that_were_written_over",
        "assertion `left == right` failed\n  left: 40",
    ),
    (
        "init/break-status-write",
        "status::tests::the_reader_of_the_status_page_may_only_read_it",
        "the reader may only read",
    ),
    (
        "init/break-mirror-write",
        "mirror::tests::the_reader_of_the_console_mirror_may_only_read_it",
        "the reader may only read",
    ),
    // layerd
    (
        "layerd/break-layerd-bounce-ignored",
        "change_tests::bounce_tests::the_loop_bounces_and_sends_again",
        "assertion failed: core.commit_returned(code, now, AFTER)",
    ),
    (
        "layerd/break-layerd-bounce-keeps-waiters",
        "change_tests::bounce_tests::a_change_job_that_waits_for_the_lock_and_has_done_nothing_answers_walking_on_a_bounce",
        "the job waits for the lock and has made no call",
    ),
    (
        "layerd/break-layerd-build-over-work",
        "tests::building::no_copy_can_make_a_name_in_work_before_the_emptying_ends",
        "the build ended with work/ not empty",
    ),
    (
        "layerd/break-layerd-chain-unlink",
        "index::tests::an_entry_that_leaves_a_directory_a_listing_holds_stays_until_the_listing_lets_go",
        "assertion `left == right` failed\n  left: 0",
    ),
    (
        "layerd/break-layerd-change-resent",
        "posted::tests::an_answer_to_another_change_is_an_error_and_never_a_new_order",
        "assertion `left == right` failed\n  left: Err(Unknown(4294901761))",
    ),
    (
        "layerd/break-layerd-copy-full-starting",
        "change_tests::a_full_table_of_copies_tells_a_rename_to_wait_for_a_place",
        "called `Result::unwrap()` on an `Err` value: Unknown(1318)",
    ),
    (
        "layerd/break-layerd-copy-recheck",
        "change_tests::a_name_deleted_during_the_copy_stays_deleted_and_the_copy_goes_to_the_reaper",
        "assertion failed: node(&core, \"/.layers/00/etc/group\").is_none()",
    ),
    (
        "layerd/break-layerd-data-no-check",
        "posted::tests::the_body_is_compared_whole",
        "assertion `left == right` failed\n  left: Ok(9)",
    ),
    (
        "layerd/break-layerd-gates-open",
        "change_tests::bounce_tests::the_loop_bounces_and_sends_again",
        "assertion failed: core.changes_answer_walking()",
    ),
    (
        "layerd/break-layerd-manifest-order",
        "walk::tests::the_order_does_not_depend_on_the_order_the_volume_lists_in",
        "assertion `left == right` failed\n  left: [48, 100, 102, 102, 52, 51, 55, 51, 53, 98, 48, 52,",
    ),
    (
        "layerd/break-layerd-move-walk-failed",
        "change_tests::walk_hold_tests::the_move_of_a_squash_that_meets_the_walk_holds_the_squash_and_does_not_fail_it",
        "assertion failed: matches!(step, crate::ops::SquashStep::Wait)",
    ),
    (
        "datafs/break-datafs-slot-unwalked",
        "tests_deep::a_short_path_is_checked_against_the_directories_on_it",
        "a file was moved past a directory of mode 0700",
    ),
    (
        "datafs/break-datafs-walk-cut-inside",
        "tests_reads::a_walk_through_a_directory_wider_than_the_cache_ends",
        "the walk does not end",
    ),
    (
        "datafs/break-datafs-walk-deep-only",
        "tests_reads::a_short_path_through_wide_directories_is_walked_in_steps",
        "0 steps",
    ),
    (
        "datafs/break-datafs-walk-turn-kept",
        "tests_reads::a_short_path_through_wide_directories_is_walked_in_steps",
        "the job ran in the turn of its walk",
    ),
    (
        "datafs/break-datafs-gone-ahead",
        "tests_deep::a_client_gone_between_the_steps_of_a_walk_leaves_no_session",
        "[1, 3, 0, 2]",
    ),
    (
        "datafs/break-datafs-walk-cut-kept",
        "tests_reads::a_short_path_through_wide_directories_is_walked_in_steps",
        "reads after a change",
    ),
    (
        "datafs/break-datafs-hint-any-chain",
        "tests_deep::a_directory_closed_after_a_walk_that_failed_hides_the_missing_name",
        "left: Err(1201)",
    ),
    (
        "datafs/break-datafs-parent-looked",
        "tests_reads::a_job_begins_at_the_parent_its_walk_found",
        "the job looked through a grandparent",
    ),
    (
        "datafs/break-datafs-gone-session",
        "tests_lease::a_job_a_lease_held_past_the_end_of_its_session_leaves_none",
        "a session of an ended label",
    ),
    (
        "datafs/break-datafs-chain-stale-mode",
        "tests_deep::a_directory_closed_after_a_deep_job_is_closed_for_the_next_one",
        "right: Err(1217)",
    ),
    (
        "datafs/break-datafs-chain-stale-mode",
        "tests_deep::an_access_time_set_between_the_turns_of_a_rename_stays",
        "the rename wrote the old access time",
    ),
    (
        "datafs/break-datafs-mkdir-two-commits",
        "tests_cut::a_cut_of_a_mkdir_leaves_no_name_without_its_record",
        "a name without its record",
    ),
    (
        "datafs/break-datafs-slash-change",
        "tests_perm::a_change_of_a_file_named_with_a_slash_is_refused",
        "the slash was not looked at",
    ),
    (
        "datafs/break-datafs-create-two-commits",
        "tests_cut::a_cut_of_a_creation_leaves_no_file_without_its_record",
        "a name without its record",
    ),
    (
        "datafs/break-datafs-create-record-kept",
        "tests_perm::a_sync_of_a_new_file_leaves_the_mode_a_chmod_gave_it",
        "the sync wrote the record of the creation again",
    ),
    (
        "datafs/break-datafs-walk-waiter-unlent",
        "admit::tests::the_worker_is_lent_what_its_jobs_its_waiters_and_the_look_ask_for",
        "assertion `left == right` failed",
    ),
    (
        "datafs/break-datafs-asked-uncapped",
        "admit::tests::a_request_above_the_programs_keeps_the_worker_at_their_top",
        "a long job runs above every program",
    ),
    (
        "datafs/break-datafs-lend-uncapped",
        "admit::tests::a_lent_level_counts_like_a_job_and_stops_at_the_top_of_the_programs",
        "a lent level runs above every program",
    ),
    (
        "layerd/break-layerd-queued-unlent",
        "orders::tests::the_orders_behind_the_one_in_hand_tell_their_level",
        "assertion `left == right` failed: not taken yet",
    ),
    (
        "datafs/break-datafs-raise-any",
        "watch::tests::a_raise_outlives_the_units_before_its_job",
        "the step after an older job ended the raise",
    ),
    (
        "datafs/break-datafs-raise-by-ticket",
        "watch::tests::a_later_job_that_runs_first_leaves_the_raise",
        "a part of a lease ended the raise of a job it went before",
    ),
    (
        "datafs/break-datafs-raise-beat",
        "watch::tests::a_beat_leaves_the_raise_of_a_job_that_is_not_begun",
        "a beat ended the raise of a job that waits",
    ),
    (
        "datafs/break-datafs-worker-unboosted",
        "watch::tests::a_worker_quiet_for_five_seconds_with_a_job_is_raised_well_before_it_is_stuck",
        "assertion failed: must_boost(false, 6 * S, 0, 0, [0])",
    ),
    (
        "layerd/break-layerd-build-starved-as-stall",
        "tests::build_watch::a_build_that_programs_keep_off_the_cpu_is_no_stall",
        "assertion failed: !watch.look(true, false, second * S, Some(7))",
    ),
    (
        "layerd/break-layerd-build-data-unlent",
        "lent::tests::the_build_lends_the_hasher_and_its_write_until_ready",
        "an order posted before the waiter",
    ),
    (
        "layerd/break-layerd-ready-waiter-unlent",
        "lent::tests::the_build_lends_the_hasher_and_its_write_until_ready",
        "the level of who waits",
    ),
    (
        "layerd/break-layerd-posted-unlent",
        "lent::tests::each_reason_makes_the_step_look_and_none_does_not",
        "Look { posted: true, pending: false, commit_busy: false, build_moved: false, waiting_moved: false }",
    ),
    (
        "layerd/break-layerd-remove-main",
        "change_tests::ops_tests::a_removal_takes_a_deferred_subtree_and_its_numbers_and_files_are_free_again",
        "assertion `left == right` failed\n  left: None",
    ),
    (
        "layerd/break-layerd-rollback-unsealed",
        "change_tests::hashing_tests::a_rollback_to_a_layer_in_its_seal_waits_in_the_queue",
        "assertion failed: core.seal_pending_for(&target)",
    ),
    (
        "layerd/break-layerd-beat-drops-lend",
        "posted::tests::the_beat_keeps_the_level_of_an_order_that_is_still_open",
        "assertion `left == right` failed: with the orders posted\n  left: [0, 0]",
    ),
    (
        "layerd/break-layerd-check-before-key",
        "change_tests::hashing_tests::a_check_with_no_key_leaves_the_check_of_the_service",
        "assertion failed: !core.hash.jobs.get(check.place).unwrap().cancelled",
    ),
    (
        "layerd/break-layerd-freeze-stops-check",
        "change_tests::hashing_tests::queued_freezes_in_a_row_leave_the_check_to_end",
        "the check of the layer 00 did not end",
    ),
    (
        "layerd/break-layerd-check-yields-for-ever",
        "change_tests::hashing_tests::the_check_ends_its_layer_after_it_gave_way_three_times",
        "assertion `left == right` failed\n  left: 6\n right: 3",
    ),
    (
        "layerd/break-layerd-held-unbounded",
        "queue::tests::a_session_with_two_keys_gets_no_third_one_and_another_session_does",
        "assertion `left == right` failed\n  left: [Ok(1), Ok(2), Ok(3)]",
    ),
    (
        "layerd/break-layerd-jobs-unreserved",
        "jobs::tests::an_aged_session_gets_the_next_free_place_before_newcomers",
        "assertion `left == right` failed: a newcomer\n  left: Ok(3)",
    ),
    (
        "layerd/break-layerd-jobs-age-lost",
        "jobs::tests::an_aged_session_that_got_a_place_is_aged_at_its_next_refusal",
        "assertion `left == right` failed\n  left: Ok(3)",
    ),
    (
        "layerd/break-layerd-seal-behind-check",
        "change_tests::hashing_tests::the_services_own_check_gives_way_to_a_seal_queued_behind_it",
        "assertion `left == right` failed\n  left: None\n right: Some(0)",
    ),
    (
        "layerd/break-layerd-sealed-unlent",
        "change_tests::hashing_tests::a_wait_for_a_seal_lends_until_it_ends_in_any_way",
        "assertion `left == right` failed: told\n  left: []",
    ),
    (
        "layerd/break-layerd-sealed-untold",
        "change_tests::hashing_tests::a_failed_seal_ends_the_wait_with_its_code",
        "assertion `left == right` failed\n  left: []",
    ),
    (
        "layerd/break-layerd-truncate-gap",
        "change_tests::a_truncate_by_path_grows_by_one_slice_at_the_most",
        "assertion `left == right` failed: 32772\n  left: None",
    ),
    (
        "layerd/break-layerd-unnamed-at-start",
        "change_tests::a_start_removes_an_empty_directory_no_row_names_and_keeps_one_that_holds_files",
        "assertion `left == right` failed\n  left: (1, 2)",
    ),
    (
        "layerd/break-layerd-verity-descriptor",
        "verity::tests::the_twelve_vectors_match_in_pieces_of_one_4095_and_65536_bytes",
        "assertion `left == right` failed: n 0 piece 1\n  left: \"efe929e1148029fe443b4b863f34a70bbc12e3565102cc9a573",
    ),
    (
        "layerd/break-layerd-walk-open-raw",
        "change_tests::walk_hold_tests::an_open_with_truncate_that_meets_the_walk_is_answered_walking_and_asked_again",
        "assertion `left == right` failed\n  left: Some(Unknown(1225))",
    ),
    (
        "layerd/break-layerd-walk-stored",
        "change_tests::walk_hold_tests::a_truncate_that_meets_the_walk_keeps_its_stage_and_truncates_at_the_next_try",
        "assertion `left == right` failed\n  left: 9",
    ),
    (
        "layerd/break-layerd-walk-swallowed",
        "change_tests::walk_hold_tests::the_unlink_of_a_mark_that_meets_the_walk_is_made_at_the_next_try",
        "assertion `left == right` failed: the unlink of the mark met the walk once\n  left: 0",
    ),
    (
        "layerd/break-layerd-work-at-start",
        "change_tests::a_start_removes_an_empty_directory_no_row_names_and_keeps_one_that_holds_files",
        "assertion failed: node(&core, \"/.layers/05\").is_none()",
    ),
    // netd
    (
        "netd/break-gem-busy-ends",
        "gemwatch::tests::a_busy_transmitter_is_tried_again_and_does_not_end_the_service",
        "assertion `left == right` failed\n  left: End",
    ),
    (
        "netd/break-gem-down-armed",
        "gemwatch::tests::a_down_link_with_an_empty_ring_stops_the_timer",
        "assertion failed: !timer_runs(false, 0)",
    ),
    (
        "netd/break-gem-full-missed",
        "gemwatch::tests::frames_a_full_stack_leaves_on_the_ring_are_no_miss",
        "assertion failed: !frames_miss(true, RX_AHEAD)",
    ),
    (
        "netd/break-gem-hresp-ignored",
        "gemwatch::tests::the_causes_of_a_bus_error_and_of_a_failed_send_are_faults",
        "assertion `left == right` failed\n  left: None",
    ),
    (
        "netd/break-gem-missed-reset",
        "gemwatch::tests::light_traffic_without_interrupts_reaches_the_fallback",
        "assertion `left == right` failed\n  left: Miss",
    ),
    (
        "netd/break-gem-no-held",
        "gemwire::tests::a_frame_of_the_wire_reaches_the_stack_with_a_zero_header_and_the_buffer_comes_back",
        "assertion `left == right` failed\n  left: 0",
    ),
    (
        "netd/break-gem-no-kick",
        "gemwatch::tests::progress_an_empty_ring_and_a_down_link_age_nothing",
        "assertion `left == right` failed\n  left: Fine",
    ),
    (
        "netd/break-gem-no-watchdog",
        "gemwatch::tests::an_idle_transmitter_with_frames_is_told_again_and_then_restarted",
        "assertion `left == right` failed\n  left: Kick",
    ),
    (
        "netd/break-gem-polled-for-good",
        "gemwatch::tests::an_interrupt_ends_the_polling_of_a_fallback",
        "assertion failed: missed.came()",
    ),
    (
        "netd/break-gem-restart-held",
        "gemwire::tests::a_failed_send_is_reported_and_a_restart_takes_every_buffer_back",
        "assertion `left == right` failed\n  left: 256",
    ),
    (
        "netd/break-gem-rx-fault",
        "gemwatch::tests::a_receiver_dead_from_the_start_is_restarted_after_a_minute",
        "assertion `left == right` failed\n  left: [11]",
    ),
    (
        "netd/break-gem-rx-no-ask",
        "gemwatch::tests::a_quiet_network_with_an_answering_gateway_is_never_restarted",
        "assertion `left == right` failed\n  left: [61, 121",
    ),
    (
        "netd/break-gem-rx-room",
        "gemwatch::tests::a_stack_with_no_room_is_no_stuck_ring",
        "assertion `left == right` failed\n  left: (15, 0)",
    ),
    (
        "netd/break-gem-rx-unlimited",
        "gemwatch::tests::a_receiver_dead_from_the_start_is_restarted_after_a_minute",
        "assertion `left == right` failed\n  left: [61, 62]",
    ),
    (
        "netd/break-gem-send-ends",
        "gemwatch::tests::failed_sends_never_end_the_service_and_the_other_faults_keep_their_limit",
        "a failed send ended the service at 8",
    ),
    (
        "netd/break-gem-send-unlimited",
        "gemwatch::tests::failed_sends_never_end_the_service_and_the_other_faults_keep_their_limit",
        "assertion `left == right` failed\n  left: 100",
    ),
    (
        "netd/break-zc-pad-oldest",
        "routed::tests::pad_waits_for_the_last_frame_before_wrap",
        "assertion `left == right` failed: release only completed cells\n  left: 61",
    ),
    (
        "netd/break-zc-pad-wait",
        "routed::tests::delayed_completions_at_a_jumbo_wrap_leave_no_empty_idle_passes",
        "assertion `left == right` failed: empty idle passes at wrap\n  left: 15",
    ),
    (
        "netd/break-switch-below-stack",
        "switchlogic::tests::the_switch_thread_is_above_the_stack",
        "the switch is above the stack",
    ),
    // nvme-blk
    (
        "nvme-blk/break-nvme-told-still-owed",
        "debt::a_flush_the_reset_interrupted_and_told_settles_it",
        "the client was told already",
    ),
    (
        "nvme-blk/break-nvme-told-before-heard",
        "debt::the_word_owes_until_the_client_has_heard",
        "a crash before the client hears drops the debt",
    ),
    (
        "nvme-blk/break-nvme-carried-needs-cache",
        "debt::a_carried_debt_stands_whatever_the_controller_says_of_its_cache",
        "the carried debt is dropped",
    ),
    (
        "nvme-blk/break-nvme-vwc-kept",
        "debt::a_reset_that_finds_a_cache_turned_on_owes_for_the_writes_after_it",
        "the cache the controller reports now is not seen",
    ),
    // pipe
    (
        "pipe/break-fifo-partner-gone",
        "named::tests::an_open_that_waits_sees_a_partner_that_came_and_went",
        "the open waits for ever",
    ),
    (
        "pipe/break-mq-notify-slot",
        "ipc::tests::the_wait_of_a_removed_registration_takes_no_notice_of_the_next",
        "assertion `left == right` failed: op 8",
    ),
    (
        "pipe/break-split-write",
        "named::tests::named_atomic_write_refusal_preserves_data_and_other_writer_reference",
        "assertion `left == right` failed\n  left: Ok(Some(4095))",
    ),
    // posix-fs
    (
        "posix-fs/break-gone-since",
        "session::tests::the_window_of_a_dead_root_runs_from_the_first_call_for_every_call",
        "assertion `left == right` failed\n  left: 17000000000",
    ),
    (
        "posix-fs/break-posix-starting-turns",
        "turns::tests::a_thread_gets_its_place_beside_the_other_threads_of_its_program",
        "3 threads, jobs of 7 ms: 59999 ms",
    ),
    (
        "posix-fs/break-session-swept-once",
        "session::tests::a_changing_call_looks_at_the_session_on_every_pass",
        "assertion failed: !sent_on_dead",
    ),
    (
        "posix-fs/break-posix-close-unran",
        "written::tests::a_close_the_service_did_not_run_says_what_the_marks_say",
        "WouldBlock",
    ),
    (
        "posix-fs/break-posix-sync-clears-after",
        "written::tests::a_synced_write_leaves_a_mark_another_thread_set_while_it_went",
        "the truncation is not durable",
    ),
    (
        "posix-fs/break-posix-short-unsynced",
        "data::tests::a_synced_write_that_loses_its_service_counts_nothing_unsynced",
        "no count off the disk",
    ),
    (
        "posix-fs/break-posix-unsynced-unconfirmed",
        "data::tests::a_synced_write_cut_by_a_signal_counts_what_it_syncs",
        "the bytes written are counted",
    ),
    (
        "posix-fs/break-posix-stranded-counted",
        "data::tests::a_synced_write_cut_by_a_signal_counts_what_it_syncs",
        "a count without the bytes that are there",
    ),
    (
        "posix-fs/break-posix-stranded-space-counted",
        "data::tests::a_full_volume_is_enospc_alone_and_eio_after_earlier_parts",
        "a count without the bytes on a full volume",
    ),
    (
        "posix-fs/break-posix-served-error-synced",
        "data::tests::a_synced_write_cut_by_a_signal_counts_what_it_syncs",
        "an FSYNC after the service's error",
    ),
    (
        "datafs/break-datafs-unsynced-unsaid",
        "tests_lease::a_part_of_a_synced_call_says_that_its_bytes_await_the_sync",
        "the layer is told",
    ),
    (
        "datafs/break-datafs-part-one-sync",
        "tests_lease::a_part_whose_sync_fails_once_answers_its_bytes",
        "the second sync",
    ),
    (
        "datafs/break-datafs-part-stranded",
        "tests_lease::a_part_that_stays_unsynced_ends_the_call_with_its_error",
        "no sum without the bytes that are there",
    ),
    (
        "datafs/break-datafs-stranded-unnamed",
        "tests_lease::a_part_with_no_lease_that_stays_unsynced_says_so",
        "the layer is not told",
    ),
    (
        "datafs/break-datafs-move-keeps-at",
        "tests_lease::a_rename_that_failed_leaves_the_next_write_at_its_place",
        "misplaced after the rename",
    ),
    (
        "datafs/break-datafs-stranded-space-lost",
        "tests_lease::a_rewrite_with_no_room_for_its_copy_says_that_the_volume_is_full",
        "the full volume is not told",
    ),
    (
        "datafs/break-datafs-sync-keeps-at",
        "tests_lease::a_synced_rewrite_that_failed_once_goes_on_at_the_right_place",
        "a byte at the wrong place",
    ),
    (
        "datafs/break-datafs-write-error-counted",
        "tests_lease::a_part_whose_write_failed_ends_the_call_with_its_error",
        "the sum leaves out bytes that may be there",
    ),
    (
        "posix-fd/break-open-number-replaced",
        "tests::a_held_number_is_taken_and_names_nothing",
        "the number is the open's",
    ),
    (
        "posix-fd/break-open-cancel-errno",
        "tests::a_helper_finishes_for_a_live_owner_and_the_owners_errno_stands",
        "Failed(5)",
    ),
    (
        "datafs/break-datafs-place-open",
        "tests_place::an_empty_place_takes_close_alone",
        "an empty place names nothing",
    ),
    (
        "datafs/break-datafs-place-pid",
        "tests_place::only_a_client_of_the_service_fills_the_place_of_the_process_it_names",
        "the place of another process",
    ),
    (
        "datafs/break-datafs-place-unlooked",
        "tests_place::an_open_into_looks_at_the_session_of_the_place_first",
        "the session of the place",
    ),
    (
        "datafs/break-datafs-into-unnamed",
        "tests_place::an_open_into_gives_the_file_its_name_in_the_same_job",
        "the file took its name",
    ),
    (
        "datafs/break-datafs-into-unbraked",
        "tests_place::a_steady_stream_of_named_opens_into_places_does_not_keep_the_walk_from_ending",
        "the walk never ends",
    ),
    (
        "datafs/break-datafs-into-replaces",
        "tests_place::a_place_takes_no_name_that_exists",
        "the name is taken",
    ),
    (
        "datafs/break-datafs-place-share",
        "tests_place::the_share_of_files_is_asked_when_a_place_is_filled",
        "the share of files",
    ),
    (
        "datafs/break-datafs-lapse-sync-dropped",
        "tests_lease::a_lapse_that_cannot_sync_says_so_to_the_late_part",
        "the sync at the lapse failed",
    ),
    (
        "posix-fs/break-posix-lapse-clears",
        "written::tests::a_part_that_found_its_lease_lapsed_keeps_the_file_marked",
        "the sync at the lapse may have failed",
    ),
    (
        "posix-fs/break-posix-stale-clears",
        "written::tests::a_request_told_stale_leaves_the_mark_of_a_lost_write",
        "the write before it is lost",
    ),
    (
        "posix-fs/break-posix-unanswered-unmarked",
        "written::tests::a_change_with_no_answer_is_marked_over_a_sync_of_another_thread",
        "the change may have come after the sync",
    ),
    // posix-map
    (
        "posix-map/break-sendfile-early",
        "cache::tests::sendfile_keeps_the_old_generation_until_last_ack_or_reset",
        "external storage still holds the old generation",
    ),
    (
        "posix-map/break-sendfile-leak",
        "cache::tests::sendfile_keeps_the_old_generation_until_last_ack_or_reset",
        "assertion `left == right` failed: last release\n  left: 2",
    ),
    (
        "posix-map/break-sendfile-wrap",
        "cache::tests::sendfile_saturation_also_protects_an_ordinary_read",
        "assertion failed: !sh.retain_external(entry)",
    ),
    // posix-process-service
    (
        "posix-process-service/break-list-full-ticks",
        "listing::tests::another_process_is_read_in_whole_hundredths",
        "assertion `left == right` failed",
    ),
    (
        "posix-process-service/break-rejoin-always-bump",
        "rejoin::tests::a_repeated_register_of_a_live_instance_starts_nothing",
        "assertion `left == right` failed\n  left: (4, 0)",
    ),
    (
        "posix-process-service/break-rejoin-keep-count",
        "rejoin::tests::a_register_starts_a_generation_with_no_sessions_taken",
        "assertion `left == right` failed\n  left: (3, 1)",
    ),
    (
        "posix-process-service/break-rejoin-leak",
        "rejoin::tests::the_end_of_a_record_keeps_its_session_counted",
        "assertion `left == right` failed\n  left: 190",
    ),
    (
        "posix-process-service/break-rejoin-refund-refused",
        "rejoin::tests::a_request_the_root_refused_keeps_its_count_and_its_turn",
        "assertion `left == right` failed\n  left: 0",
    ),
    // proto-blk
    (
        "proto-blk/break-blk-starved-lost",
        "tests::an_answer_that_waits_for_a_starved_thread_is_taken",
        "a starved thread lost the disk",
    ),
    // proto-entropy
    (
        "proto-entropy/break-once-waits",
        "reconnect::tests::a_call_that_must_not_wait_tries_once_and_never_pauses",
        "assertion `left == right` failed\n  left: (151, 150)",
    ),
    // radio-lines
    (
        "radio-lines/break-power-early-time",
        "tests::the_times_of_a_line_count_from_after_its_writes",
        "the time low counts from before the writes",
    ),
    (
        "radio-lines/break-pin-rewrite",
        "tests::a_second_start_writes_nothing",
        "a word that did not differ was written",
    ),
    (
        "radio-lines/break-power-both",
        "tests::the_end_of_one_session_leaves_the_other_line",
        "the other line fell too",
    ),
    (
        "radio-lines/break-power-kept",
        "tests::the_end_of_a_session_lowers_its_line",
        "the line stayed up with no session",
    ),
    (
        "radio-lines/break-power-neighbour",
        "tests::a_change_of_each_word_keeps_the_bits_of_its_neighbours",
        "a neighbour of ",
    ),
    // sd-window
    (
        "sd-window/break-sd-window",
        "tests::a_range_that_leaves_the_partition_has_no_blocks",
        "a range outside: 4096 1",
    ),
    (
        "sd-window/break-sd-window-align",
        "tests::a_partition_between_two_blocks_of_the_volume_is_refused",
        "assertion `left == right` failed: 4097\n  left: Ok((4097, 4095))",
    ),
    (
        "sd-window/break-sd-window-backup-writes",
        "tests::the_old_backup_of_a_larger_card_never_takes_a_write",
        "a write by the backup",
    ),
    (
        "sd-window/break-sd-window-kept-only",
        "tests::an_entry_outside_the_usable_sectors_refuses_the_table",
        "assertion `left == right` failed: 16384 65503\n  left: Ok((16384, 49120))",
    ),
    (
        "sd-window/break-sd-window-overlap",
        "tests::a_partition_that_shares_a_sector_with_another_is_refused",
        "assertion `left == right` failed: 2048 4096\n  left: Ok((4096, 4096))",
    ),
    (
        "sd-window/break-sd-window-reach",
        "tests::a_partition_past_the_reach_of_a_command_is_refused",
        "assertion `left == right` failed: 4294967288 4294967296\n  left: Ok((4294967288, 9))",
    ),
    (
        "sd-window/break-sd-window-twice",
        "tests::two_partitions_of_the_type_are_refused",
        "assertion `left == right` failed: 2\n  left: Ok((4096, 4096))",
    ),
    // sd-blk
    (
        "sd-blk/break-sd-blk-flush-first",
        "cut::a_cut_at_any_point_with_every_held_write_lost_keeps_what_was_flushed",
        "what was flushed is not there",
    ),
    (
        "sd-blk/break-sd-blk-flush-unasked",
        "cut::a_cut_at_any_point_with_every_held_write_lost_keeps_what_was_flushed",
        "what was flushed is not there",
    ),
    // xtask
    (
        "xtask/break-row-shared",
        "row_lock::tests::a_second_job_is_refused_a_name_in_use",
        "two jobs have one name",
    ),
    (
        "xtask/break-wake-counts-connects",
        "qemu::wake_tests::a_guest_that_stays_silent_fails",
        "a silent guest was counted",
    ),
    (
        "xtask/break-wake-once",
        "qemu::wake_tests::a_guest_that_sleeps_twice_is_woken_twice",
        "the second silence got no connect",
    ),
    // sdhci
    (
        "sdhci/break-sdio-no-limit",
        "sdio::tests::a_card_that_never_becomes_ready_is_given_up_in_a_second",
        "CMD5 with no end",
    ),
    (
        "sdhci/break-reset-no-restore",
        "sdio::tests::the_bus_is_powered_again_after_a_reset_of_the_controller",
        "Power(",
    ),
    (
        "sdhci/break-sdio-write-open",
        "sdio::tests::the_gate_lets_no_other_write_of_the_chip_through",
        "the register 0x7 of function 0",
    ),
    (
        "sdhci/break-sdio-no-expect",
        "sdio::tests::a_register_that_differs_from_the_board_ends_the_start_before_cmd5",
        "capabilities: Ok(",
    ),
    (
        "sdhci/break-sdio-vector-long",
        "sdio::tests::the_reset_vector_and_function_2_pass_as_opened",
        "a long write at 0 reached the card",
    ),
    (
        "sdhci/break-sdio-function2-open",
        "sdio::tests::the_reset_vector_and_function_2_pass_as_opened",
        "function 2 was enabled early",
    ),
    (
        "sdhci/break-sdio-awake-open",
        "sdio::tests::the_sleep_register_takes_the_opened_value_alone",
        "another value of the sleep register",
    ),
    (
        "sdhci/break-sdio-force-ht-open",
        "sdio::tests::the_clock_register_is_forced_with_the_opened_value_alone",
        "another value of the forced clock",
    ),
    (
        "sdhci/break-sdio-frames-open",
        "sdio::tests::a_frame_past_its_span_is_refused",
        "a frame outside what was opened went",
    ),
    (
        "sdhci/break-sdio-block-open",
        "sdio::tests::the_block_size_of_function_2_takes_512_alone_once_opened",
        "another block size went",
    ),
    (
        "sdhci/break-sdio-window-open",
        "sdio::tests::the_gate_lets_no_other_transfer_through",
        "CMD53 across the window",
    ),
    (
        "sdhci/break-sdio-memory-open",
        "sdio::tests::the_gate_lets_no_other_transfer_through",
        "a transfer the gate must stop reached the card",
    ),
    (
        "sdhci/break-read-only-open",
        "card::driver::read_only_tests::a_command_that_writes_does_not_reach_the_card",
        "CMD32 must never be sent",
    ),
    (
        "sdhci/break-cache-on",
        "tests::a_card_with_its_cache_on_is_refused",
        "the start was not refused: Up",
    ),
    (
        "sdhci/break-cid-unmasked",
        "tests::what_the_last_stop_left_in_the_response_is_no_part_of_the_card",
        "assertion `left == right` failed: the same card was taken for another",
    ),
    (
        "sdhci/break-clock-at-once",
        "tests::the_first_command_after_the_fast_clock_waits_for_the_card",
        "a command before the card's clock was ready",
    ),
    (
        "sdhci/break-clock-at-once",
        "tests::the_first_command_after_a_lower_clock_waits_for_the_card",
        "a command before the card's clock was ready",
    ),
    (
        "sdhci/break-crc-kept-fast",
        "tests::data_errors_in_three_requests_lower_the_clock",
        "assertion `left == right` failed: the clock was not lowered",
    ),
    (
        "sdhci/break-error-forgotten",
        "tests::an_error_the_card_tells_once_fails_a_flush",
        "assertion `left == right` failed: an error was swallowed",
    ),
    (
        "sdhci/break-flush-early",
        "tests::a_flush_asks_the_card_for_its_state",
        "assertion `left == right` failed: flush did not ask the card",
    ),
    (
        "sdhci/break-flush-forgets",
        "tests::a_card_that_lost_its_power_is_started_again_and_the_next_flush_fails_once",
        "assertion `left == right` failed: a flush after a new start",
    ),
    (
        "sdhci/break-late-barrier",
        "tests::the_start_takes_the_card_to_fifty_megahertz",
        "assertion `left == right` failed: the start did not finish",
    ),
    (
        "sdhci/break-late-clean",
        "tests::blocks_written_come_back_and_stay_inside_the_window",
        "the card does not hold what was written",
    ),
    (
        "sdhci/break-no-barrier",
        "tests::the_start_takes_the_card_to_fifty_megahertz",
        "assertion `left == right` failed: the start did not finish",
    ),
    (
        "sdhci/break-no-clean",
        "tests::blocks_written_come_back_and_stay_inside_the_window",
        "the card does not hold what was written",
    ),
    (
        "sdhci/break-no-dat-reset",
        "tests::an_error_of_the_line_is_retried_without_a_reset_of_the_controller",
        "a cell was given back while the DMA runs",
    ),
    (
        "sdhci/break-no-invalidate",
        "tests::what_the_card_returns_is_what_the_cell_holds",
        "the cell does not hold what the card sent",
    ),
    (
        "sdhci/break-no-read-barrier",
        "tests::what_the_card_returns_is_what_the_cell_holds",
        "a cell was dropped before the status was ordered",
    ),
    (
        "sdhci/break-no-stop",
        "tests::an_error_in_a_write_of_many_blocks_stops_it_and_writes_it_again",
        "assertion `left == right` failed: the transfer was not stopped",
    ),
    (
        "sdhci/break-other-card",
        "tests::another_card_in_the_slot_takes_no_request",
        "assertion `left == right` failed: another card answered a request",
    ),
    (
        "sdhci/break-program-unwaited",
        "tests::blocks_written_come_back_and_stay_inside_the_window",
        "a write was answered while the card still programs",
    ),
    (
        "sdhci/break-removal-ignored",
        "tests::a_card_pulled_out_takes_no_more_requests",
        "assertion `left == right` failed: a removal was forgotten",
    ),
    (
        "sdhci/break-reset-all",
        "tests::an_error_of_the_line_is_retried_without_a_reset_of_the_controller",
        "assertion `left == right` failed: the controller was reset whole",
    ),
    (
        "sdhci/break-retry-forever",
        "tests::a_request_is_tried_three_times",
        "assertion `left == right` failed: a request was tried more than three times",
    ),
    (
        "sdhci/break-start-forever",
        "tests::a_third_start_within_a_minute_puts_the_driver_down",
        "assertion `left == right` failed: a third start was made",
    ),
    (
        "sdhci/break-stop-unchecked",
        "tests::an_error_in_the_answer_to_the_stop_writes_the_blocks_again",
        "assertion `left == right` failed: the error of the stop was not seen",
    ),
    (
        "sdhci/break-switch-at-once",
        "tests::the_start_takes_the_card_to_fifty_megahertz",
        "the clock stopped within 8 clocks of a switch",
    ),
    (
        "sdhci/break-trusted-pointer",
        "tests::an_extension_page_that_lies_names_no_function",
        "index out of bounds: the len is 512 but the index is 1048",
    ),
    (
        "sdhci/break-wait-forever",
        "tests::a_card_that_stays_busy_costs_eight_seconds_at_most",
        "the driver never stops waiting",
    ),
    (
        "sdhci/break-write-unchecked",
        "tests::a_write_whose_programming_failed_is_written_again",
        "an answered write is not on the card",
    ),
    // tty
    (
        "tty/break-tty-master-any",
        "screen::tests::a_session_without_the_mark_and_a_clone_are_refused",
        "assertion failed: !needs_no_identity(label, Asks::OpenMaster)",
    ),
    // screen
    (
        "screen/break-screen-draw-per-line",
        "tests::slow_drawing_does_not_delay_intake",
        "intake waits for the picture",
    ),
    (
        "screen/break-screen-keep-region",
        "tests::a_scroll_region_of_a_line_ends_with_the_line",
        "assertion `left == right` failed: row 1",
    ),
    // textscreen
    (
        "textscreen/break-text-alpha",
        "tests::the_pixels_of_each_format_have_their_order_and_an_opaque_top_byte",
        "assertion `left == right` failed\n  left: 16744456",
    ),
    (
        "textscreen/break-text-alt",
        "tests::the_second_screen_leaves_the_first_one_and_its_cursor",
        "assertion `left == right` failed\n  left: (\"shell$\", (2, 6))",
    ),
    (
        "textscreen/break-text-budget",
        "tests::a_step_writes_about_its_budget_and_the_steps_finish",
        "step 0 wrote 81920 bytes",
    ),
    (
        "textscreen/break-text-cursor-clamp",
        "tests::a_parameter_past_the_screen_stops_at_its_edge",
        "assertion `left == right` failed\n  left: (998, 998)",
    ),
    (
        "textscreen/break-text-cursor-trail",
        "tests::a_cursor_whose_pixels_were_there_already_leaves_no_trail",
        "a cursor stayed on the screen",
    ),
    (
        "textscreen/break-text-feed-budget",
        "tests::feed_stops_at_its_bound_of_cells_and_goes_on_from_there",
        "resets in one call",
    ),
    (
        "textscreen/break-text-scroll-region",
        "tests::a_scroll_region_keeps_the_rows_outside_it",
        "assertion `left == right` failed\n  left: [\"b2\", \"c3\", \"d4\", \"e5\", \"\"]",
    ),
    (
        "textscreen/break-text-shown",
        "tests::only_cells_that_differ_from_the_pixels_are_written",
        "assertion `left == right` failed: 0 0",
    ),
    (
        "textscreen/break-text-split",
        "tests::a_stream_cut_anywhere_gives_the_same_cells",
        "assertion `left == right` failed: cut at",
    ),
    (
        "textscreen/break-text-stride",
        "tests::a_stride_shorter_than_a_row_is_refused",
        "assertion `left == right` failed\n  left: Some(Layout { width: 64, height: 64, stride: 252",
    ),
    (
        "textscreen/break-text-utf8",
        "tests::an_overlong_form_is_refused",
        "assertion `left == right` failed\n  left: \"/x\"",
    ),
    // tpm-wire
    (
        "tpm-wire/break-identity-label",
        "tests::the_label_and_the_whole_chain_match_the_fixed_vector",
        "assertion `left == right` failed\n  left: [115, 116, 97, 102, 101, 116, 111, 32, 118, 112, 110",
    ),
    // trace
    (
        "trace/break-live-torn",
        "live::wrap_and_unpublished_overwrite",
        "assertion `left == right` failed\n  left: (16, 17)",
    ),
    // traced
    (
        "traced/break-run-unbudgeted",
        "tests::no_budget_means_no_run",
        "assertion `left == right` failed\n  left: Go",
    ),
    // uart
    (
        "uart/break-mirror-terminal",
        "mirror::terminal_replay_stays_private",
        "assertion `left == right` failed\n  left: [(42, Service, [112, 114, 105, 118, 97, 116, 101]),",
    ),
    // pkgfmt
    (
        "pkgfmt/break-optional-mark",
        "meta::tests::mistakes_in_optional_lines_are_refused",
        "?size 1\n: Ok(Meta {",
    ),
    // pkgd
    (
        "pkgd/break-record-moved",
        "format_pins_tests::the_bytes_of_each_format_are_the_pinned_ones",
        "the table of the store moved",
    ),
    // uart16550
    (
        "uart16550/break-uart-no-readback",
        "tests::what_set_up_wrote_reads_back_and_a_register_that_holds_less_is_told",
        "the read back saw nothing",
    ),
    (
        "uart16550/break-uart-line-forgotten",
        "tests::an_error_seen_by_a_send_is_not_forgotten",
        "the overrun was forgotten",
    ),
    (
        "uart16550/break-uart-false-timeout",
        "tests::a_timeout_with_nothing_received_ends",
        "the line of the empty timeout stays up",
    ),
    (
        "uart16550/break-uart-no-afe",
        "tests::a_late_service_loses_no_byte",
        "left: Err(Line)",
    ),
    // v3d-probe
    (
        "v3d-probe/break-read-when-off",
        "tests::a_block_that_is_off_is_not_read",
        "assertion `left == right` failed",
    ),
    // vpn-userdata
    (
        "vpn-userdata/break-duplicate-key",
        "tests::repeats_name_the_earlier_line",
        "peer AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= 10.8.0.2",
    ),
    // v3d
    (
        "v3d/break-no-empty-table",
        "model_tests::an_empty_table_stands_between_two_programs",
        "no empty table stood between two tables",
    ),
    (
        "v3d/break-no-tlb-clear",
        "model_tests::nothing_of_the_last_table_translates_an_address",
        "a write went through an entry of the last table",
    ),
    (
        "v3d/break-no-table-cache-flush",
        "model_tests::nothing_of_the_last_table_translates_an_address",
        "a write went through an entry of the last table",
    ),
    (
        "v3d/break-no-flush",
        "model_tests::a_finished_job_has_its_writes_in_its_own_memory",
        "a job was reported done with its writes still inside the GPU",
    ),
    (
        "v3d/break-no-write-back-wait",
        "model_tests::the_table_changes_only_after_the_write_back_ended",
        "the table changed before the write-back ended",
    ),
    (
        "v3d/break-stale-lines",
        "model_tests::a_program_reads_no_cached_data_of_another",
        "a program read the cached data of another",
    ),
    (
        "v3d/break-no-slice-invalidate",
        "model_tests::a_program_reads_no_cached_data_of_another",
        "a program read the cached data of another",
    ),
    (
        "v3d/break-no-barrier",
        "model_tests::a_pool_added_to_the_standing_table_is_seen_by_the_next_job",
        "the write to the new pool was lost",
    ),
    (
        "v3d/break-idle-by-interrupt",
        "model_tests::a_list_that_runs_past_its_end_ends_in_a_reset_and_writes_nothing_of_the_next_program",
        "the list of A wrote under the table of B",
    ),
    (
        "v3d/break-faults-kept",
        "model_tests::a_fault_of_a_program_is_never_charged_to_the_next",
        "B was reset for the access of A",
    ),
    (
        "v3d/break-oom-unblamed",
        "model_tests::a_binner_with_no_chunk_left_costs_one_frame_and_counts_against_its_user",
        "one program used up the resets of all",
    ),
    (
        "v3d/break-no-user-hold",
        "model_tests::the_jobs_of_a_held_user_wait_and_none_is_told_as_over",
        "the jobs of the held user started",
    ),
    (
        "v3d/break-held-reports-done",
        "model_tests::the_jobs_of_a_held_user_wait_and_none_is_told_as_over",
        "a held job was told as over",
    ),
    (
        "v3d/break-pool-drop-early",
        "model_tests::a_dropped_pool_is_out_of_reach_before_its_pin_goes",
        "a job of the session runs",
    ),
    (
        "v3d/break-no-sms-reset",
        "model_tests::a_write_that_comes_after_the_change_of_program_is_gone_with_the_sms_reset",
        "a late write of A landed in B",
    ),
    (
        "v3d/break-release-unraised",
        "model_tests::a_user_released_from_a_hold_takes_turns_with_the_others",
        "the released user took every turn",
    ),
    (
        "v3d/break-compositor-in-clock",
        "model_tests::a_hold_that_ends_after_a_long_compositor_leaves_the_turns_shared",
        "the released user got no turn",
    ),
    (
        "v3d/break-rest-unraised",
        "model_tests::a_new_session_takes_turns_with_a_long_running_one",
        "the old program got no turn",
    ),
    (
        "v3d/break-user-time-dropped",
        "model_tests::short_sessions_gain_no_turn_on_a_busy_program",
        "the busy program starved",
    ),
    (
        "v3d/break-no-user-places",
        "model_tests::one_user_has_two_places_and_one_is_the_compositors",
        "a third session of one user",
    ),
    (
        "v3d/break-no-compositor-place",
        "model_tests::one_user_has_two_places_and_one_is_the_compositors",
        "the place of the compositor was given away",
    ),
    (
        "v3d/break-change-unpaid",
        "model_tests::the_session_that_starts_pays_for_the_change_of_program",
        "the change was paid by nobody",
    ),
];

/// The rows of the crates `named`, or every row. A name with no row is an error.
fn chosen(named: &[String]) -> Result<Vec<(&'static str, &'static str, &'static str)>, String> {
    let package = |feature: &'static str| feature.split_once('/').map_or("", |(p, _)| p);
    if let Some(n) = named
        .iter()
        .find(|n| !CRATE_BREAKS.iter().any(|r| package(r.0) == n.as_str()))
    {
        return Err(format!("crate-breaks: no break of the crate {n}"));
    }
    Ok(CRATE_BREAKS
        .iter()
        .copied()
        .filter(|r| named.is_empty() || named.iter().any(|n| n == package(r.0)))
        .collect())
}

/// `cargo xtask crate-breaks [CRATE...]`: every row runs, and the error names the ones that
/// were not caught.
pub(crate) fn run(named: &[String]) -> Result<(), String> {
    let mut missed = Vec::new();
    for (feature, test, words) in chosen(named)? {
        let package = feature.split_once('/').map_or("", |(p, _)| p);
        match caught::host_break(&["-p", package, "--features", feature], test, words) {
            Ok(()) => println!("crate-breaks: {feature} is caught by {test}"),
            Err(e) => {
                println!("crate-breaks: {e}");
                missed.push(feature);
            }
        }
    }
    if missed.is_empty() {
        Ok(())
    } else {
        Err(format!("crate-breaks: not caught: {}", missed.join(", ")))
    }
}
