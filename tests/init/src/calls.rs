// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Tests of the first calls of init, of threads and their scheduling, of
//! creating and killing processes and of object information (spec 7.5,
//! 8, 11, 13.3, 13.4).

use kboot::fdt::{Event, Fdt};

use crate::channels::{
    exit_channel, exit_notice, heard_child, receive_x0_to_x11, take_one, wait_exit,
};
use crate::harness::*;
use crate::messages::{mark_at_notice, take_token};
use crate::processes::{Kid, LEAF_QUOTA, caller_ceiling, kid_mark, reset_kid_marks};

/// The tests of this module, in the order they run.
pub(crate) const TESTS: [Test; 47] = [
    ("init_starts_fifo_at_63", init_starts_fifo_at_63),
    ("init_prints_from_el0", init_prints_from_el0),
    (
        "init_handles_have_their_fixed_values",
        init_handles_have_their_fixed_values,
    ),
    (
        "boot_image_is_a_read_only_memory_object",
        boot_image_is_a_read_only_memory_object,
    ),
    (
        "init_seed_page_holds_the_boot_seed",
        init_seed_page_holds_the_boot_seed,
    ),
    (
        "init_identity_page_is_for_init_alone",
        init_identity_page_is_for_init_alone,
    ),
    (
        "init_device_tree_is_a_read_only_copy_with_no_seed",
        init_device_tree_is_a_read_only_copy_with_no_seed,
    ),
    ("init_has_its_message_buffer", init_has_its_message_buffer),
    (
        "debug_write_checks_its_arguments",
        debug_write_checks_its_arguments,
    ),
    ("unknown_system_calls_fail", unknown_system_calls_fail),
    (
        "process_control_checks_its_arguments",
        process_control_checks_its_arguments,
    ),
    ("priority_ceilings_hold", priority_ceilings_hold),
    (
        "thread_set_priority_checks_its_arguments",
        thread_set_priority_checks_its_arguments,
    ),
    (
        "set_priority_moves_a_waiting_thread",
        set_priority_moves_a_waiting_thread,
    ),
    (
        "thread_create_checks_its_arguments",
        thread_create_checks_its_arguments,
    ),
    (
        "thread_start_and_process_kill_check_their_handles",
        thread_start_and_process_kill_check_their_handles,
    ),
    ("thread_states", thread_states),
    ("cpu_time_counts_the_stints", cpu_time_counts_the_stints),
    (
        "cpu_time_splits_user_and_kernel",
        cpu_time_splits_user_and_kernel,
    ),
    ("tail_goes_behind_equals", tail_goes_behind_equals),
    ("thread_end_is_heard_once", thread_end_is_heard_once),
    ("unheld_thread_end_is_heard", unheld_thread_end_is_heard),
    (
        "failed_thread_create_gives_its_slot_back",
        failed_thread_create_gives_its_slot_back,
    ),
    (
        "threads_of_an_ended_process_are_not_heard",
        threads_of_an_ended_process_are_not_heard,
    ),
    ("thread_limit_is_128", thread_limit_is_128),
    (
        "higher_priority_start_preempts_at_once",
        higher_priority_start_preempts_at_once,
    ),
    (
        "yield_does_not_let_lower_levels_run",
        yield_does_not_let_lower_levels_run,
    ),
    (
        "closing_a_thread_handle_does_not_stop_it",
        closing_a_thread_handle_does_not_stop_it,
    ),
    (
        "rr_threads_alternate_by_quantum",
        rr_threads_alternate_by_quantum,
    ),
    (
        "fifo_threads_do_not_alternate",
        fifo_threads_do_not_alternate,
    ),
    (
        "child_fault_reason_reaches_the_parent",
        child_fault_reason_reaches_the_parent,
    ),
    (
        "kill_takes_a_ready_thread_off_the_queue",
        kill_takes_a_ready_thread_off_the_queue,
    ),
    (
        "process_create_checks_its_arguments",
        process_create_checks_its_arguments,
    ),
    ("quota_is_enforced", quota_is_enforced),
    ("process_info_kinds", process_info_kinds),
    ("kernel_stats_need_kstats", kernel_stats_need_kstats),
    (
        "kernel_call_maxima_use_the_buffer",
        kernel_call_maxima_use_the_buffer,
    ),
    (
        "object_info_checks_its_arguments",
        object_info_checks_its_arguments,
    ),
    (
        "thread_info_reports_state_and_priorities",
        thread_info_reports_state_and_priorities,
    ),
    (
        "channel_info_reports_queue_slots_and_receivers",
        channel_info_reports_queue_slots_and_receivers,
    ),
    (
        "process_kill_returns_after_the_teardown",
        process_kill_returns_after_the_teardown,
    ),
    (
        "process_kill_takes_the_level_of_its_teardown",
        process_kill_takes_the_level_of_its_teardown,
    ),
    ("child_quota_comes_back", child_quota_comes_back),
    (
        "create_kill_cycles_leak_nothing",
        create_kill_cycles_leak_nothing,
    ),
    ("normal_build_costs", normal_build_costs),
    (
        "a_preemption_is_counted_and_costed",
        a_preemption_is_counted_and_costed,
    ),
    (
        "a_budget_overrun_adds_no_entry_time_to_the_thread",
        a_budget_overrun_adds_no_entry_time_to_the_thread,
    ),
];

/// Init's first thread is FIFO at 63 under ceiling 63 (spec 13.3): a
/// thread init starts at 63, which ceiling 63 allows, does not run at
/// once (init is not below it), nor within two quanta (init is not round
/// robin), and runs when init yields. Runs before init takes
/// TEST_PRIORITY.
fn init_starts_fifo_at_63() -> Outcome {
    reset_marks();
    let top = abi::PRIORITY_LEVELS - 1;
    let t = spawn(0, add_mark, 0, top, Policy::Fifo)?;
    let at_once = mark(0);
    let end = time::now() + 2 * time::ns_to_ticks(abi::RR_QUANTUM_NS);
    while time::now() < end {}
    let after_quanta = mark(0);
    let yielded = sys::yield_now();
    let after_yield = mark(0);
    close(t)?;
    check(at_once == 0, "a thread at 63 ran at once: init is below 63")?;
    check(
        after_quanta == 0,
        "a thread at 63 ran within two quanta: init is not FIFO",
    )?;
    check(
        yielded.is_ok() && after_yield == 1,
        "init's yield did not let the thread at 63 run",
    )
}

/// A formatted line longer than one call carries goes out in pieces;
/// xtask finds it whole.
fn init_prints_from_el0() -> Outcome {
    let printed = rt::console::write_fmt(format_args!(
        "init prints from EL0 in pieces of at most {} bytes: this line takes {} of them\n",
        abi::INLINE_MAX,
        2
    ));
    check(printed.is_ok(), "debug_write failed")
}

/// Init's first handles name what spec 13.3 gives it, with the rights
/// abi gives them: copies with abi::INIT_RESOURCE_RIGHTS and
/// abi::OWNER_RIGHTS are made.
fn init_handles_have_their_fixed_values() -> Outcome {
    check(
        sys::process_state(&own()) == Ok(ProcessState::Alive),
        "INIT_PROCESS is not a live process",
    )?;
    check(
        sys::debug_write(&resource(), b"") == Ok(0),
        "INIT_RESOURCE does not write to the console",
    )?;
    check(
        sys::process_state(&retyped(&resource())) == Err(Error::WrongType),
        "INIT_RESOURCE is not the system resource",
    )?;
    check(
        sys::thread_set_priority(&me(), TEST_PRIORITY, Policy::Fifo).is_ok(),
        "INIT_THREAD is not a thread with MANAGE",
    )?;
    check(
        sys::process_state(&retyped(&me())) == Err(Error::WrongType),
        "INIT_THREAD is a process",
    )?;
    let copies = [
        sys::handle_duplicate(&resource(), abi::INIT_RESOURCE_RIGHTS).map(close),
        sys::handle_duplicate(&own(), abi::OWNER_RIGHTS).map(close),
        sys::handle_duplicate(&me(), abi::OWNER_RIGHTS).map(close),
    ];
    check(
        copies.iter().all(|c| matches!(c, Ok(Ok(())))),
        "init's first handles do not carry every right abi gives them",
    )
}

/// The boot image is a read-only memory object (spec 13.1, 13.3):
/// INIT_BOOT_IMAGE reports its size in whole pages and no page of its own;
/// mapped R at WINDOW, besides the mapping at IMAGE the run keeps, it
/// shows `STAFBOOT` at its start, and RW and RX fail with ACCESS_DENIED
/// alone; a copy with TRANSFER is made, and its close gives no frame back.
fn boot_image_is_a_read_only_memory_object() -> Outcome {
    const N: u16 = Call::MemMap.number();
    let image = image();
    let info = sys::memory_info(&image).map_err(|_| "MEMORY of INIT_BOOT_IMAGE failed")?;
    check(
        info.size > 0 && info.size.is_multiple_of(PAGE as u64) && info.pages == 0,
        "the boot image is not whole pages of frames it does not own",
    )?;
    let denied = [Access::ReadWrite, Access::ReadExec]
        .into_iter()
        .all(|access| {
            let args = [
                own().raw().0,
                image.raw().0,
                0,
                info.size,
                WINDOW as u64,
                access.raw(),
            ];
            x0_alone::<N>(&args, Error::AccessDenied.code())
        });
    map(&image, 0, info.size, WINDOW, Access::Read)?;
    let mapped = sys::memory_info(&image).map(|i| i.mappings);
    // SAFETY: the window maps the boot image, read-only.
    let signature = unsafe { (WINDOW as *const [u8; 8]).read_volatile() };
    unmap(WINDOW, info.size)?;
    check(denied, "the boot image mapped RW or RX")?;
    check(
        mapped == Ok(2) && signature == *b"STAFBOOT",
        "the mapping of the boot image does not show its signature",
    )?;
    let travel = copy(&image, Rights::MAP_READ | Rights::TRANSFER)?;
    let before = counts()?;
    close(travel)?;
    check(
        counts()? == before,
        "the close of a copy of the boot image gave frames back",
    )
}

/// INIT_SEED is one page of memory with the seed of the boot (spec 13.3):
/// a u32 length, that many bytes of `/chosen/rng-seed` (not all zero),
/// then zeros. The length is at most abi::INIT_SEED_MAX: QEMU gives 32
/// bytes, the firmware of the Raspberry Pi 5 gives 64. The rights are those abi gives it: it maps RW
/// and travels. Mapped RX it fails with ACCESS_DENIED.
fn init_seed_page_holds_the_boot_seed() -> Outcome {
    let seed = seed();
    let info = sys::memory_info(&seed).map_err(|_| "MEMORY of INIT_SEED failed")?;
    check(
        info.size == PAGE as u64 && info.pages == 1,
        "INIT_SEED is not one page of frames it owns",
    )?;
    map(&seed, 0, PAGE as u64, WINDOW, Access::ReadWrite)?;
    // SAFETY: the window maps the seed page, which init alone holds.
    let page = unsafe { (WINDOW as *const [u8; PAGE]).read_volatile() };
    let exec = sys::mem_map(
        &own(),
        &seed,
        0,
        PAGE as u64,
        WINDOW + PAGE,
        Access::ReadExec,
    );
    unmap(WINDOW, PAGE as u64)?;
    let len = u32::from_le_bytes([page[0], page[1], page[2], page[3]]) as usize;
    let allowed = if on_pi5() {
        (1..=abi::INIT_SEED_MAX).contains(&len)
    } else {
        len == 32
    };
    check(
        allowed,
        "the seed page does not start with the seed's length",
    )?;
    check(
        page[4..4 + len].iter().any(|&b| b != 0) && page[4 + len..].iter().all(|&b| b == 0),
        "the seed page does not hold the seed and zeros",
    )?;
    check(exec.is_err(), "the seed page mapped RX")
}

/// INIT_IDENTITY is one page of memory with the identity seed of the VPN image (abi): under QEMU's
/// `-kernel` there is no loader that derives one, so its state is NONE (0), its code 0 and the
/// whole page zeros. Its rights are MAP_READ and MAP_WRITE alone: a duplicate of it, with any
/// right, is refused, so the seed cannot be given to another process.
fn init_identity_page_is_for_init_alone() -> Outcome {
    let identity = identity();
    let info = sys::memory_info(&identity).map_err(|_| "MEMORY of INIT_IDENTITY failed")?;
    check(
        info.size == PAGE as u64 && info.pages == 1,
        "INIT_IDENTITY is not one page of frames it owns",
    )?;
    map(&identity, 0, PAGE as u64, WINDOW, Access::ReadWrite)?;
    // SAFETY: the window maps the identity page, which init alone holds.
    let page = unsafe { (WINDOW as *const [u8; PAGE]).read_volatile() };
    unmap(WINDOW, PAGE as u64)?;
    check(
        page[..4] == abi::IDENTITY_NONE.to_le_bytes() && page[4..].iter().all(|&b| b == 0),
        "the identity page is not state NONE with zeros under -kernel",
    )?;
    check(
        sys::handle_duplicate(&identity, Rights::MAP_READ).is_err(),
        "the identity page can be duplicated",
    )?;
    check(
        sys::handle_duplicate(&identity, Rights::TRANSFER).is_err(),
        "the identity page can be given away",
    )
}

/// INIT_DEVICE_TREE is a copy of the device tree, made after the kernel wiped the seed in it:
/// every `/chosen/rng-seed`, which QEMU writes, reads zero there. Its right is MAP_READ alone:
/// it maps read-only and stays so, no duplicate of it with any right, and nothing maps it
/// writable or executable. Its `totalsize` covers its pages' used part and zeros follow. The
/// close gives init its memory back.
fn init_device_tree_is_a_read_only_copy_with_no_seed() -> Outcome {
    let tree = take_device_tree();
    let info = sys::memory_info(&tree).map_err(|_| "MEMORY of INIT_DEVICE_TREE failed")?;
    check(
        info.size != 0 && info.size <= abi::INIT_DEVICE_TREE_MAX as u64,
        "INIT_DEVICE_TREE has a size outside 1 page to 1 MiB",
    )?;
    for rights in [Rights::MAP_READ, Rights::TRANSFER] {
        check(
            sys::handle_duplicate(&tree, rights).is_err(),
            "INIT_DEVICE_TREE can be duplicated",
        )?;
    }
    for access in [Access::ReadWrite, Access::ReadExec] {
        check(
            sys::mem_map(&own(), &tree, 0, info.size, WINDOW, access).is_err(),
            "INIT_DEVICE_TREE mapped writable or executable",
        )?;
    }
    map(&tree, 0, info.size, WINDOW, Access::Read)?;
    // SAFETY: the window maps the whole object, read-only, until the unmap below.
    let bytes = unsafe { core::slice::from_raw_parts(WINDOW as *const u8, info.size as usize) };
    let found = seeds_of(bytes);
    // SAFETY: the window is this test's own mapping.
    let protected = unsafe { sys::mem_protect(&own(), WINDOW, info.size, Access::ReadWrite) };
    unmap(WINDOW, info.size)?;
    let (seeds, clear) = found?;
    check(seeds != 0, "the copy of the device tree has no rng-seed")?;
    check(clear, "the copy of the device tree holds the boot seed")?;
    check(
        protected.is_err(),
        "the mapping of INIT_DEVICE_TREE took write access",
    )?;
    let before = counts()?;
    close(tree)?;
    let_run()?;
    check(
        before.0 >= counts()?.0 + info.size,
        "the close of INIT_DEVICE_TREE did not give init its pages back",
    )
}

/// The count of the `rng-seed` and `stafeto,identity-seed` properties of the tree in `bytes`,
/// and whether every byte of them and every byte past the tree is zero.
fn seeds_of(bytes: &[u8]) -> Result<(u32, bool), &'static str> {
    let fdt = Fdt::new(bytes).map_err(|_| "the copy of the device tree does not parse")?;
    let total = kboot::fdt::total_size_from_header(bytes)
        .map_err(|_| "the copy of the device tree has no header")?;
    let mut seeds = 0;
    let mut clear = bytes[total..].iter().all(|&b| b == 0);
    fdt.walk(|event| {
        if let Event::Prop {
            name: "rng-seed" | "stafeto,identity-seed",
            value,
        } = event
        {
            seeds += 1;
            clear &= value.iter().all(|&b| b == 0);
        }
    })
    .map_err(|_| "the copy of the device tree does not walk")?;
    Ok((seeds, clear))
}

/// The kernel mapped the first thread's message buffer at abi::INIT_MSGBUF:
/// no new thread gets the page, and init reads and writes it.
fn init_has_its_message_buffer() -> Outcome {
    // SAFETY: as in `thread`; slot 0 is free.
    let taken = unsafe {
        sys::thread_create(
            &own(),
            add_mark,
            STACKS[0].top(),
            0,
            LOW,
            Policy::Fifo,
            abi::INIT_MSGBUF as usize,
        )
    };
    let refused = taken == Err(Error::InvalidArgs);
    if let Ok(t) = taken {
        close(t)?;
    }
    check(refused, "the page of init's message buffer is free")?;
    let word = abi::INIT_MSGBUF as *mut u64;
    // SAFETY: the page is the buffer of init's own thread, which nothing
    // else uses in milestone 1.2c.
    let read = unsafe {
        word.write_volatile(0x5354_4146);
        word.read_volatile()
    };
    check(read == 0x5354_4146, "init's message buffer lost a word")
}

/// debug_write(x0 resource with DEBUG, x1 length, x2-x9 bytes) checks the
/// length first, then the handle, its type and its rights (spec 11), and
/// changes x0 alone on an error: a length past 64 fails with INVALID_ARGS,
/// through a closed handle too; a closed handle and handle 0 fail with
/// BAD_HANDLE, a process with WRONG_TYPE, a copy of the resource without
/// DEBUG with ACCESS_DENIED. A good call writes the bytes of its length and
/// returns their count in x1 alone: all 64 bytes of x2-x9 in order, and
/// only those of a shorter length; xtask finds both lines whole.
fn debug_write_checks_its_arguments() -> Outcome {
    let gone = closed_handle()?;
    let stats = copy(&resource(), Rights::KSTATS)?;
    let result = debug_write_cases(gone, stats.raw().0);
    close(stats)?;
    result
}

fn debug_write_cases(gone: u64, no_debug: u64) -> Outcome {
    const N: u16 = Call::DebugWrite.number();
    let resource = resource().raw().0;
    let past = abi::INLINE_MAX as u64 + 1;
    let lengths = [
        (resource, past),
        (resource, u64::MAX),
        (resource, 1 << 32),
        (gone, past),
    ]
    .into_iter()
    .all(|(h, len)| x0_alone::<N>(&[h, len], Error::InvalidArgs.code()));
    let handles = [
        (gone, Error::BadHandle),
        (0, Error::BadHandle),
        (own().raw().0, Error::WrongType),
        (no_debug, Error::AccessDenied),
    ]
    .into_iter()
    .all(|(h, error)| x0_alone::<N>(&[h, 1], error.code()));
    check(
        lengths,
        "a length past 64 did not fail with INVALID_ARGS alone before the handle",
    )?;
    check(
        handles,
        "a closed handle, handle 0, a process or a copy without DEBUG did not fail alone",
    )?;
    check(
        written(LINE) && written(STOPS),
        "debug_write did not write the bytes of its length and return their count alone",
    )?;
    check(
        sys::debug_write(&crate::harness::resource(), b"\n") == Ok(1),
        "debug_write did not write a newline",
    )
}

/// debug_write of `line` with `#` past it in x2-x9 returns the length of
/// `line` in x1 and changes nothing past it.
pub(crate) fn written(line: &[u8]) -> bool {
    let mut bytes = [b'#'; abi::INLINE_MAX];
    bytes[..line.len()].copy_from_slice(line);
    let mut x = marked();
    x[..2].copy_from_slice(&[resource().raw().0, line.len() as u64]);
    x[2..].copy_from_slice(&abi::inline_words(&bytes));
    // SAFETY: debug_write only reads its registers.
    let after = unsafe { sys::raw::<{ Call::DebugWrite.number() }>(x) };
    after[..2] == [0, line.len() as u64] && after[2..] == x[2..]
}

/// Numbers no call has fail with INVALID_ARGS and change x0 alone
/// (spec 11), those of the kernel's test builds and the retired 29 too:
/// the console_poll of the VZ build, which fails so even with the system
/// resource and a byte to take, as it took them (and as debug_write,
/// its neighbour, would write one). So do the retired 35,
/// request_identity, with the token of a request init took, and the
/// retired kind 10 of object_info, PROCESS_IDENTITY, with init's process.
fn unknown_system_calls_fail() -> Outcome {
    unknown::<0>()?;
    let mut x = marked();
    x[..2].copy_from_slice(&[resource().raw().0, 1]);
    // SAFETY: no call has number 29 any more.
    let after = unsafe { sys::raw::<29>(x) };
    check(
        after[0] == Error::InvalidArgs.code() && after[1..] == x[1..],
        "the retired 29 did not fail with INVALID_ARGS alone",
    )?;
    let identity = retired_identity()?;
    check(
        identity,
        "the retired 35 with a live token did not fail with INVALID_ARGS alone",
    )?;
    let mut x = marked();
    x[..3].copy_from_slice(&[own().raw().0, 10, 0]);
    // SAFETY: object_info only reads its registers.
    let after = unsafe { sys::raw::<{ Call::ObjectInfo.number() }>(x) };
    check(
        after[0] == Error::InvalidArgs.code() && after[1..] == x[1..],
        "the retired kind 10 did not fail with INVALID_ARGS alone",
    )?;
    unknown::<{ Call::HIGHEST + 1 }>()?;
    unknown::<0xFEFF>()?;
    unknown::<{ *abi::TEST_CALLS.start() }>()?;
    unknown::<{ *abi::TEST_CALLS.end() }>()
}

/// Call 35 with the token of a request init took from a thread of its own
/// in x0: true when it changed x0 alone, to INVALID_ARGS; the request is
/// answered afterwards.
fn retired_identity() -> Result<bool, &'static str> {
    let c = channel(LEVEL)?;
    let s = session(&c, Rights::SEND, CHILD, LEVEL)?;
    let sender = spawn(0, send_empty, s.raw().0, HIGH, Policy::Fifo)?;
    let token = take_token(&c)?;
    let mut x = marked();
    x[0] = token.raw();
    // SAFETY: no call has number 35 any more.
    let after = unsafe { sys::raw::<35>(x) };
    let replied = token.reply(&[]);
    let_run()?;
    close(sender)?;
    close(s)?;
    close(c)?;
    check(replied.is_ok(), "the request was not answered")?;
    Ok(after[0] == Error::InvalidArgs.code() && after[1..] == x[1..])
}

/// A thread that sends an empty request through the session `s` and
/// exits.
extern "C" fn send_empty(s: u64) -> ! {
    let s = Handle::<Channel>::borrowed(abi::Handle(s));
    let _ = sys::send(&s, &[]);
    sys::thread_exit()
}

fn unknown<const N: u16>() -> Outcome {
    let x = marked();
    // SAFETY: no call has number N.
    let after = unsafe { sys::raw::<N>(x) };
    check(
        after[0] == Error::InvalidArgs.code() && after[1..] == x[1..],
        "an unknown number did not fail with INVALID_ARGS alone",
    )
}

/// Priorities outside 1-63, bits above a priority's byte and unknown
/// policies fail with INVALID_ARGS; a priority above the ceiling of the
/// thread's process with ACCESS_DENIED (spec 8, 12).
fn priority_ceilings_hold() -> Outcome {
    for priority in [0, abi::PRIORITY_LEVELS] {
        check(
            sys::thread_set_priority(&me(), priority, Policy::Fifo) == Err(Error::InvalidArgs),
            "priority 0 or 64 was taken",
        )?;
    }
    let set_priority = |priority: u64, policy: u64| {
        let mut x = marked();
        x[0] = me().raw().0;
        x[1] = priority;
        x[2] = policy;
        // SAFETY: thread_set_priority only reads its registers.
        let after = unsafe { sys::raw::<{ Call::ThreadSetPriority.number() }>(x) };
        after[0]
    };
    check(
        set_priority(0x100 | u64::from(TEST_PRIORITY), Policy::Fifo as u64)
            == Error::InvalidArgs.code(),
        "a priority with bits above its byte was taken",
    )?;
    check(
        set_priority(TEST_PRIORITY.into(), 2) == Error::InvalidArgs.code(),
        "policy 2 was taken",
    )?;
    check(
        sys::process_create(CHILD_QUOTA, 16, abi::PRIORITY_LEVELS) == Err(Error::InvalidArgs),
        "ceiling 64 was taken",
    )?;
    let c = child(LEVEL)?;
    let above = child_thread(&c, LEVEL + 1);
    let at = child_thread(&c, LEVEL);
    let (refused, made) = (above == Err(Error::AccessDenied), at.is_ok());
    close(c)?;
    for t in [above, at].into_iter().flatten() {
        close(t)?;
    }
    check(refused, "a thread above its process's ceiling was made")?;
    check(made, "a thread at its process's ceiling was not made")
}

/// The end of the lower half, where the addresses of programs lie
/// (spec 7.2).
pub(crate) const LOWER_END: u64 = 1 << 48;

/// thread_set_priority(x0 thread with MANAGE, x1 priority, x2 policy)
/// checks its values first, then the handle, then the ceilings, then the
/// thread's state (spec 8, 11), and changes x0 alone on an error: a
/// priority outside 1-63 or with bits past its byte and a policy other
/// than round robin and FIFO fail with INVALID_ARGS, through a closed
/// handle too; a closed handle fails with BAD_HANDLE, the system resource
/// with WRONG_TYPE, a copy without MANAGE with ACCESS_DENIED. A priority
/// above the ceiling of the thread's process, 20 here, fails with
/// ACCESS_DENIED, and still does once the process ended, before
/// BAD_STATE. So does one above the ceiling of the caller's own process:
/// a child under ceiling 30 gives a thread of a process under 63 30, and
/// 31 fails (`caller_ceiling`).
fn thread_set_priority_checks_its_arguments() -> Outcome {
    let gone = closed_handle()?;
    let c = child(20)?;
    let t = child_thread(&c, LEVEL);
    let result = match &t {
        Ok(t) => set_priority_cases(&c, t, gone),
        Err(_) => Err("thread_create in the child failed"),
    };
    close(c)?;
    if let Ok(t) = t {
        close(t)?;
    }
    result.and_then(|()| caller_ceiling(Checked::ThreadSetPriority))
}

fn set_priority_cases(c: &Handle<Process>, t: &Handle<Thread>, gone: u64) -> Outcome {
    const N: u16 = Call::ThreadSetPriority.number();
    let (rr, fifo) = (Policy::RoundRobin as u64, Policy::Fifo as u64);
    let weak = copy(t, Rights::DUPLICATE)?;
    let h = t.raw().0;
    let values = [(0, rr), (64, rr), (0x100 | 10, rr), (10, 2), (10, 1 << 32)]
        .into_iter()
        .all(|(priority, policy)| {
            [h, gone]
                .into_iter()
                .all(|h| x0_alone::<N>(&[h, priority, policy], Error::InvalidArgs.code()))
        });
    let handles = [
        (gone, Error::BadHandle),
        (resource().raw().0, Error::WrongType),
        (weak.raw().0, Error::AccessDenied),
    ]
    .into_iter()
    .all(|(h, error)| x0_alone::<N>(&[h, 10, rr], error.code()));
    let ceiling =
        x0_alone::<N>(&[h, 21, rr], Error::AccessDenied.code()) && x0_alone::<N>(&[h, 20, rr], 0);
    let killed = sys::process_kill(c);
    let ended = x0_alone::<N>(&[h, 21, fifo], Error::AccessDenied.code())
        && x0_alone::<N>(&[h, 20, fifo], Error::BadState.code());
    close(weak)?;
    check(
        values,
        "a bad priority or policy did not fail with INVALID_ARGS alone before the handle",
    )?;
    check(
        handles,
        "a closed handle, the resource or a copy without MANAGE did not fail alone",
    )?;
    check(
        ceiling,
        "the ceiling of the thread's process did not hold, or its level was refused",
    )?;
    check(
        killed.is_ok() && ended,
        "a thread whose process ended did not fail with ACCESS_DENIED above the ceiling and BAD_STATE under it",
    )
}

/// thread_create(x0 process with MANAGE, x1 entry, x2 stack, x3 argument,
/// x4 priority, x5 policy, x6 buffer) checks its values first, then the
/// handle, then the ceilings, then whether the buffer's page is free in
/// the process (spec 8, 11), and changes x0 alone on an error: an entry
/// past the lower half or off a whole instruction, a stack past it or off
/// 16 bytes, a priority outside 1-63, an unknown policy and a buffer at
/// page 0, off a whole page or past the lower half fail with INVALID_ARGS,
/// through a closed handle too; a closed handle fails with BAD_HANDLE, a
/// thread with WRONG_TYPE, a copy without MANAGE with ACCESS_DENIED. The
/// page of another thread's buffer fails with INVALID_ARGS, after the
/// ceiling of the process, 20 here. A priority above the caller's own
/// ceiling fails with ACCESS_DENIED too: a child under ceiling 30 makes no
/// thread at 31 in a process under 63 (`caller_ceiling`).
fn thread_create_checks_its_arguments() -> Outcome {
    let gone = closed_handle()?;
    let c = child(20)?;
    let t = child_thread(&c, LEVEL);
    let result = match &t {
        Ok(t) => thread_create_cases(&c, t, gone),
        Err(_) => Err("thread_create in the child failed"),
    };
    close(c)?;
    if let Ok(t) = t {
        close(t)?;
    }
    result.and_then(|()| caller_ceiling(Checked::ThreadCreate))
}

fn thread_create_cases(c: &Handle<Process>, t: &Handle<Thread>, gone: u64) -> Outcome {
    const N: u16 = Call::ThreadCreate.number();
    let weak = copy(c, Rights::DUPLICATE)?;
    let fifo = Policy::Fifo as u64;
    // The page after the child's thread's buffer is free.
    let (entry, stack, free) = (CHILD_ENTRY, 0x80_1000, CHILD_BUFFER + PAGE as u64);
    let args = |h, entry, stack, priority, policy, buffer| {
        [h, entry, stack, 7, priority, policy, buffer, 0, 0]
    };
    let exits = exit_cases(c, t, gone);
    let values = [c.raw().0, gone].into_iter().all(|h| {
        [
            args(h, LOWER_END, stack, 10, fifo, free),
            args(h, entry + 2, stack, 10, fifo, free),
            args(h, entry, stack - 8, 10, fifo, free),
            args(h, entry, LOWER_END + 16, 10, fifo, free),
            args(h, entry, stack, 0, fifo, free),
            args(h, entry, stack, 64, fifo, free),
            args(h, entry, stack, 10, 2, free),
            args(h, entry, stack, 10, fifo, free + 8),
            args(h, entry, stack, 10, fifo, LOWER_END),
            args(h, entry, stack, 10, fifo, 0),
        ]
        .iter()
        .all(|a| x0_alone::<N>(a, Error::InvalidArgs.code()))
    });
    let handles = [
        (gone, Error::BadHandle),
        (t.raw().0, Error::WrongType),
        (weak.raw().0, Error::AccessDenied),
    ]
    .into_iter()
    .all(|(h, error)| x0_alone::<N>(&args(h, entry, stack, 10, fifo, free), error.code()));
    let taken = x0_alone::<N>(
        &args(c.raw().0, entry, stack, 10, fifo, CHILD_BUFFER),
        Error::InvalidArgs.code(),
    ) && x0_alone::<N>(
        &args(c.raw().0, entry, stack, 21, fifo, CHILD_BUFFER),
        Error::AccessDenied.code(),
    );
    close(weak)?;
    check(
        values,
        "a bad entry, stack, priority, policy or buffer did not fail with INVALID_ARGS alone before the handle",
    )?;
    check(
        handles,
        "a closed handle, a thread or a copy without MANAGE did not fail alone",
    )?;
    check(
        taken,
        "a buffer on a taken page did not fail with INVALID_ARGS after the ceiling",
    )?;
    exits
}

/// x7 and x8 of thread_create, the exit channel and its priority (spec
/// 6.5, 11), each failing with x0 alone: x8 not 0 without x7, or outside
/// 1-63 with it, INVALID_ARGS before the handles; x7 closed, of another
/// kind or a copy without NOTIFY BAD_HANDLE, WRONG_TYPE and ACCESS_DENIED
/// after x0; x7 on a channel that closed PEER_CLOSED after the state of
/// the process, which a dead process fails first with BAD_STATE.
fn exit_cases(c: &Handle<Process>, t: &Handle<Thread>, gone: u64) -> Outcome {
    const N: u16 = Call::ThreadCreate.number();
    let fifo = Policy::Fifo as u64;
    let (entry, stack, free) = (CHILD_ENTRY, 0x80_1000, CHILD_BUFFER + PAGE as u64);
    let heard = channel(QUIET)?;
    let notify = copy(&heard, Rights::NOTIFY)?;
    let blind = copy(&heard, Rights::NONE)?;
    let shut = channel(QUIET)?;
    let late = copy(&shut, Rights::NOTIFY)?;
    close(shut)?;
    let dead = child(TEST_PRIORITY)?;
    let killed = sys::process_kill(&dead).is_ok();
    let (n, b, l) = (notify.raw().0, blind.raw().0, late.raw().0);
    let x = |h, x7, x8| [h, entry, stack, 7, 10, fifo, free, x7, x8];
    let p = c.raw().0;
    let values = [p, gone].into_iter().all(|h| {
        [x(h, 0, 5), x(h, n, 0), x(h, n, 64), x(h, n, 0x100 | 5)]
            .iter()
            .all(|a| x0_alone::<N>(a, Error::InvalidArgs.code()))
    });
    let handles = [
        (x(gone, n, 5), Error::BadHandle),
        (x(p, gone, 5), Error::BadHandle),
        (x(p, t.raw().0, 5), Error::WrongType),
        (x(p, b, 5), Error::AccessDenied),
        (x(dead.raw().0, l, 5), Error::BadState),
        (x(p, l, 5), Error::PeerClosed),
    ]
    .iter()
    .all(|(a, e)| x0_alone::<N>(a, e.code()));
    for h in [notify, blind, late, heard] {
        close(h)?;
    }
    close(dead)?;
    check(
        killed && values,
        "x8 without x7 or outside 1-63 did not fail with INVALID_ARGS alone before the handles",
    )?;
    check(
        handles,
        "a bad x7 did not fail alone in the order of spec 11",
    )
}

/// The exit channel and the thread whose end `heard_end` watches, raw.
static WATCHED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// A thread made with an exit channel (thread_create x7, x8; spec 6.5)
/// ends through thread_exit while init's process lives on: a watcher above
/// it, waiting on the channel, wakes with source Exit, the handle's label
/// and bit 0 once, and finds the thread ended then; nothing else comes.
/// The thread holds one of the channel's slots until its handle goes, and
/// a thread that never started gives its slot back with its handle.
fn thread_end_is_heard_once() -> Outcome {
    reset_marks();
    let c = channel(QUIET)?;
    let name = session(&c, Rights::NOTIFY, CHILD, QUIET)?;
    let sources = || sys::channel_info(&c).map(|i| i.sources);
    let before = sources();
    let ender = thread_heard(1, add_mark, 0, HIGH, (&name, NOTICE))?;
    let idle = thread_heard(2, add_mark, 3, HIGH, (&name, NOTICE))?;
    let held = sources();
    close(idle)?;
    let unstarted = sources();
    WATCHED[0].store(c.raw().0, Relaxed);
    WATCHED[1].store(ender.raw().0, Relaxed);
    let watcher = spawn(0, heard_end, 1, HIGH + 5, Policy::Fifo)?;
    let started = sys::thread_start(&ender);
    let after_end = sources();
    let rest = sys::try_receive(&c);
    close(ender)?;
    let gone = sources();
    let_run()?;
    close(watcher)?;
    close(name)?;
    close(c)?;
    let before = before.map_err(|_| "CHANNEL failed")?;
    check(
        held == Ok(before + 2) && unstarted == Ok(before + 1),
        "a thread with an exit channel took no slot, or one that never started kept it",
    )?;
    check(
        started.is_ok() && mark(0) == 1,
        "the thread with an exit channel did not run",
    )?;
    check(
        mark(1) == 1 + ThreadState::Ended.code(),
        "the end of the thread did not come once it ended",
    )?;
    check(
        rest == Err(Error::WouldBlock) && after_end == Ok(before + 1) && gone == Ok(before),
        "more than one notification came, or the slot stayed after the thread went",
    )
}

/// A thread with an exit channel whose handle went before it ended (spec
/// 6.5): its end still comes, once, though nothing but the kernel held the
/// thread when it ended, and the slot goes back with the thread once the
/// notification was taken.
fn unheld_thread_end_is_heard() -> Outcome {
    reset_marks();
    let c = channel(QUIET)?;
    let name = session(&c, Rights::NOTIFY, CHILD, QUIET)?;
    let sources = || sys::channel_info(&c).map(|i| i.sources);
    let before = sources();
    let ender = thread_heard(1, add_mark, 0, LOW, (&name, NOTICE))?;
    let started = sys::thread_start(&ender);
    close(ender)?;
    let_run()?;
    let heard = take_one(&c);
    let after = sources();
    close(name)?;
    close(c)?;
    check(
        started.is_ok() && mark(0) == 1,
        "the thread with an exit channel did not run",
    )?;
    check(
        heard.as_ref().ok() == Some(&exit_notice(CHILD)),
        "the end of a thread whose handle went was not heard once",
    )?;
    check(
        after == before,
        "the slot of a thread whose end was taken stayed",
    )
}

/// The labelled copies that fill a channel's slots in
/// `failed_thread_create_gives_its_slot_back`, raw.
static FILLERS: [AtomicU64; abi::MAX_SLOTS as usize] =
    [const { AtomicU64::new(0) }; abi::MAX_SLOTS as usize];

/// thread_create with x7 takes a slot of the channel after the limits of
/// threads and before the quota (spec 6.5, 11): a channel with no slot left
/// fails with LIMIT_REACHED, and a target whose quota falls short for its
/// pool of threads fails with NO_MEMORY and gives the slot back.
fn failed_thread_create_gives_its_slot_back() -> Outcome {
    let c = channel(QUIET)?;
    let name = session(&c, Rights::NOTIFY, CHILD, QUIET)?;
    let sources = || sys::channel_info(&c).map(|i| i.sources);
    let before = sources();
    let poor =
        sys::process_create(2 * PAGE as u64, 16, LOW).map_err(|_| "process_create failed")?;
    let make = |p: &Handle<Process>, buffer: u64| {
        let mut x = [0; 10];
        x[..9].copy_from_slice(&[
            p.raw().0,
            CHILD_ENTRY,
            0,
            0,
            LOW.into(),
            Policy::Fifo as u64,
            buffer,
            name.raw().0,
            QUIET.into(),
        ]);
        // SAFETY: the thread would run in another process; it never starts.
        unsafe { sys::raw::<{ Call::ThreadCreate.number() }>(x) }
    };
    let short = make(&poor, CHILD_BUFFER);
    let after_short = sources();
    let mut filled = 0;
    for slot in &FILLERS {
        match sys::handle_label(&c, Rights::NOTIFY, CHILD + 1 + filled as u64, QUIET) {
            Ok(h) => {
                slot.store(h.into_raw().0, Relaxed);
                filled += 1;
            }
            Err(_) => break,
        }
    }
    let kid = child(LOW)?;
    let full = make(&kid, CHILD_BUFFER);
    for slot in &FILLERS {
        let raw = slot.swap(0, Relaxed);
        if raw != 0 {
            close(Handle::<Channel>::from_raw(abi::Handle(raw)))?;
        }
    }
    // Each closed copy posted CLIENT_GONE, and its queued slot holds its
    // session until receive takes it.
    while sys::try_receive(&c).is_ok() {}
    let after = sources();
    close(kid)?;
    close(poor)?;
    close(name)?;
    close(c)?;
    check(
        short[0] == Error::NoMemory.code() && after_short == before,
        "a thread whose quota fell short kept its slot of the exit channel",
    )?;
    check(
        filled > 0 && full[0] == Error::LimitReached.code() && after == before,
        "a full exit channel did not fail with LIMIT_REACHED, or a slot stayed",
    )
}

/// Waits on the channel of WATCHED; mark `i` gets 1 + the code of the
/// state of the watched thread when the notification of its end came, 0
/// for anything else.
extern "C" fn heard_end(i: u64) -> ! {
    let c = Handle::<Channel>::borrowed(abi::Handle(WATCHED[0].load(Relaxed)));
    let t = Handle::<Thread>::borrowed(abi::Handle(WATCHED[1].load(Relaxed)));
    let got = sys::receive(&c);
    let end = Received::Notification {
        source: abi::Source::Exit,
        label: CHILD,
        bits: 1,
        count: 1,
    };
    let state = sys::thread_info(&t).map_or(0, |info| info.state.code());
    let mark = if got == Ok(end) { 1 + state } else { 0 };
    MARKS[i as usize].store(mark, Relaxed);
    sys::thread_exit()
}

/// The threads of a process that ends are not heard of (spec 6.5): a child
/// with two threads on init's exit channel, one never started, is killed;
/// no notification comes, and the slots go back with the threads' handles.
fn threads_of_an_ended_process_are_not_heard() -> Outcome {
    let c = channel(QUIET)?;
    let name = session(&c, Rights::NOTIFY, CHILD, QUIET)?;
    let sources = || sys::channel_info(&c).map(|i| i.sources);
    let before = sources();
    let kid = child(LOW)?;
    let threads = [CHILD_BUFFER, CHILD_BUFFER + PAGE as u64].map(|buffer| {
        let mut x = [0; 10];
        x[..9].copy_from_slice(&[
            kid.raw().0,
            CHILD_ENTRY,
            0,
            0,
            LOW.into(),
            Policy::Fifo as u64,
            buffer,
            name.raw().0,
            QUIET.into(),
        ]);
        // SAFETY: the thread runs in another process and touches nothing
        // of init's.
        let after = unsafe { sys::raw::<{ Call::ThreadCreate.number() }>(x) };
        (after[0] == 0).then(|| Handle::<Thread>::from_raw(abi::Handle(after[1])))
    });
    let held = sources();
    let killed = sys::process_kill(&kid);
    let heard = sys::try_receive(&c);
    let made = threads.iter().all(Option::is_some);
    for t in threads.into_iter().flatten() {
        close(t)?;
    }
    close(kid)?;
    let after = sources();
    close(name)?;
    close(c)?;
    let before = before.map_err(|_| "CHANNEL failed")?;
    check(
        made && killed.is_ok() && held == Ok(before + 2),
        "the child's threads with an exit channel were not made, or took no slots",
    )?;
    check(
        heard == Err(Error::WouldBlock) && after == Ok(before),
        "a thread of an ended process was heard of, or kept its slot",
    )
}

/// thread_start(x0 thread with MANAGE) and process_kill(x0 process with
/// MANAGE) check their handle (spec 11) and change x0 alone on an error:
/// handle 0 fails with BAD_HANDLE, a handle of the other kind with
/// WRONG_TYPE, a copy without MANAGE with ACCESS_DENIED. A stopped thread
/// of a process that ended does not start: BAD_STATE.
fn thread_start_and_process_kill_check_their_handles() -> Outcome {
    let c = child(LOW)?;
    let t = child_thread(&c, LOW);
    let result = match &t {
        Ok(t) => start_and_kill_cases(&c, t),
        Err(_) => Err("thread_create in the child failed"),
    };
    close(c)?;
    if let Ok(t) = t {
        close(t)?;
    }
    result
}

fn start_and_kill_cases(c: &Handle<Process>, t: &Handle<Thread>) -> Outcome {
    const START: u16 = Call::ThreadStart.number();
    const KILL: u16 = Call::ProcessKill.number();
    let (weak_c, weak_t) = (copy(c, Rights::DUPLICATE)?, copy(t, Rights::DUPLICATE)?);
    let refused = [
        x0_alone::<START>(&[0], Error::BadHandle.code()),
        x0_alone::<START>(&[c.raw().0], Error::WrongType.code()),
        x0_alone::<START>(&[weak_t.raw().0], Error::AccessDenied.code()),
        x0_alone::<KILL>(&[0, 0], Error::BadHandle.code()),
        x0_alone::<KILL>(&[t.raw().0, 0], Error::WrongType.code()),
        x0_alone::<KILL>(&[weak_c.raw().0, 0], Error::AccessDenied.code()),
    ];
    let killed = sys::process_kill(c);
    let late = x0_alone::<START>(&[t.raw().0], Error::BadState.code());
    close(weak_c)?;
    close(weak_t)?;
    check(
        refused.iter().all(|&ok| ok),
        "handle 0, a handle of the other kind or a copy without MANAGE did not fail alone",
    )?;
    check(
        killed.is_ok() && late,
        "a stopped thread of a process that ended did not fail with BAD_STATE alone",
    )
}

/// A new priority for a thread that waits in receive moves its slot in the
/// queue of the channel (spec 6.1, 6.3): two receivers wait, one is raised
/// above the other, lowered again and put behind it with the tail policy, and
/// the other changes its policy; then an empty request ends each of them, and
/// a new priority for one that ended fails with BAD_STATE.
fn set_priority_moves_a_waiting_thread() -> Outcome {
    let s = channel(QUIET)?;
    let a = spawn(0, echo_until_empty, s.raw().0, LOW, Policy::Fifo)?;
    let b = spawn(1, echo_until_empty, s.raw().0, LOW, Policy::Fifo)?;
    let_run()?;
    let moved = [HIGH, LEVEL, LOW]
        .iter()
        .all(|&p| sys::thread_set_priority(&a, p, Policy::Fifo).is_ok())
        && sys::thread_set_priority_tail(&b, LEVEL, Policy::Fifo).is_ok()
        && sys::thread_set_priority(&b, HIGH, Policy::RoundRobin).is_ok();
    let stopped = sys::send(&s, &[]).is_ok() && sys::send(&s, &[]).is_ok();
    let_run()?;
    let ended = sys::thread_set_priority(&a, LOW, Policy::Fifo) == Err(Error::BadState)
        && sys::thread_set_priority(&b, LOW, Policy::Fifo) == Err(Error::BadState);
    close(a)?;
    close(b)?;
    close(s)?;
    check(moved, "a new priority for a waiting thread failed")?;
    check(stopped, "an empty request did not end a waiting thread")?;
    check(
        ended,
        "a new priority for a thread that ended did not fail with BAD_STATE",
    )
}

/// Calls on a thread or a process in the wrong state fail with BAD_STATE:
/// a second start, a new priority for a thread that ended, a thread for a
/// process that ended.
fn thread_states() -> Outcome {
    reset_marks();
    let t = spawn(0, add_mark, 0, LOW, Policy::Fifo)?;
    let second = sys::thread_start(&t);
    let_run()?;
    let ended = sys::thread_set_priority(&t, LOW, Policy::Fifo);
    close(t)?;
    let c = child(LOW)?;
    let killed = sys::process_kill(&c);
    let late = child_thread(&c, LOW);
    let refused = late == Err(Error::BadState);
    close(c)?;
    if let Ok(t) = late {
        close(t)?;
    }
    check(second == Err(Error::BadState), "a thread started twice")?;
    check(
        ended == Err(Error::BadState),
        "a thread that ended took a new priority",
    )?;
    check(
        killed.is_ok() && refused,
        "a process that ended took a new thread",
    )
}

/// Burns CPU: a stint of a few hundred microseconds.
fn burn() {
    for i in 0..300_000u32 {
        core::hint::black_box(i);
    }
}

/// Spins, adds 1 to mark 0 and ends.
extern "C" fn burn_and_mark(_: u64) -> ! {
    burn();
    MARKS[0].fetch_add(1, Relaxed);
    sys::thread_exit()
}

/// CPU time (object_info THREAD_STATE x5, PROCESS_TIME): the reading of a
/// thread that spins grows, the sum of the process holds the time of a
/// thread that ended, and a process with no thread has none.
fn cpu_time_counts_the_stints() -> Outcome {
    reset_marks();
    let first = sys::thread_ran(&me()).map_err(|_| "THREAD_STATE x5 failed")?;
    burn();
    let second = sys::thread_ran(&me()).map_err(|_| "THREAD_STATE x5 failed")?;
    check(
        second > first,
        "the reading of a thread that spun did not grow",
    )?;
    let before = sys::process_time(&own()).map_err(|_| "PROCESS_TIME failed")?;
    check(
        before >= second,
        "the sum of the process is below a thread's reading",
    )?;
    let t = spawn(0, burn_and_mark, 0, LOW, Policy::Fifo)?;
    let_run()?;
    check(mark(0) == 1, "the spinning thread did not run to its end")?;
    let ran = sys::thread_ran(&t).map_err(|_| "THREAD_STATE x5 of an ended thread failed")?;
    let after = sys::process_time(&own()).map_err(|_| "PROCESS_TIME failed")?;
    close(t)?;
    check(ran > 0, "a thread that spun and ended has no time")?;
    check(
        after >= before + ran,
        "the time of a thread that ended is not in the sum of its process",
    )?;
    let c = child(LOW)?;
    let none = sys::process_time(&c).map_err(|_| "PROCESS_TIME of a child failed");
    let refused = {
        let mut x = [0; 10];
        x[..3].copy_from_slice(&[c.raw().0, abi::INFO_PROCESS_TIME, 1]);
        // SAFETY: object_info only reads its registers.
        let after = unsafe { sys::raw::<{ Call::ObjectInfo.number() }>(x) };
        after[0] == Error::InvalidArgs.code()
    };
    close(c)?;
    check(none == Ok(0), "a process with no thread has CPU time")?;
    check(refused, "PROCESS_TIME took a reserved word")
}

/// The user and the kernel time of the calling thread, in ticks: what
/// object_info THREAD_STATE x5 and x6 give (the user time is x5 less x6).
fn user_and_kernel() -> Result<(u64, u64), &'static str> {
    let (ran, kernel) = sys::thread_times(&me()).map_err(|_| "THREAD_STATE x5 and x6 failed")?;
    Ok((ran.saturating_sub(kernel), kernel))
}

/// Runs `step` in batches of `batch` until the counter has advanced
/// `ticks`: the same time under `-icount` as without it, and a batch is
/// long enough for the reading of the counter to count for little. Gives
/// the ticks that passed, a little above `ticks` by the last batch.
fn until_elapsed(ticks: u64, batch: u32, mut step: impl FnMut()) -> u64 {
    let began = rt::time::now();
    loop {
        let passed = rt::time::now().wrapping_sub(began);
        if passed >= ticks {
            return passed;
        }
        for _ in 0..batch {
            step();
        }
    }
}

/// One round of `cpu_time_splits_user_and_kernel`: the loop at EL0 with no
/// call, three times, then the loop of calls and the loop of yields; whether
/// the kernel time of the loop of calls is above 1/16 of its ticks and 50
/// times the share of the loop with no call, and whether the share of the
/// loop of yields is above 10 times that share.
fn loops_split_the_time() -> Result<(bool, bool), &'static str> {
    let four_ms = rt::time::frequency() / 250;
    // The loop with no call runs three times and the round with the least
    // kernel time per tick counts, for its share of the kernel time and for
    // the bound on it: the interrupts of the timer are all that it gets in
    // the kernel, and a host that is busy makes them slow in some rounds.
    // The user time is judged by the round that grew the most of it: a stall
    // of the host takes it from one round, and a kernel that counts none
    // leaves every round without.
    let (mut spin_user, mut spin_kernel, mut spin_elapsed) = (0, 0, 0);
    let mut most_user = 0;
    let mut kernel1 = 0;
    for round in 0..3 {
        let (user0, kernel0) = user_and_kernel()?;
        let elapsed = until_elapsed(four_ms, 1, || {});
        let (user1, kernel_end) = user_and_kernel()?;
        kernel1 = kernel_end;
        let (user, kernel) = (user1.saturating_sub(user0), kernel1.saturating_sub(kernel0));
        most_user = most_user.max(user);
        if round == 0 || kernel * spin_elapsed < spin_kernel * elapsed {
            (spin_user, spin_kernel, spin_elapsed) = (user, kernel, elapsed);
        }
    }
    check(most_user > four_ms / 2, "a loop at EL0 grew no user time")?;
    // The round with the least kernel time per tick is the one the host
    // disturbed least; a single slow interrupt of the host in the other two
    // says nothing of the kernel.
    check(
        spin_kernel < spin_user / 8,
        "a loop at EL0 with no call grew the kernel time",
    )?;
    // A call that keeps the thread on the CPU: its whole way in the kernel,
    // from the entry to the return to EL0, is the thread's own time (x6).
    let mut call_count = 0u64;
    let call_elapsed = until_elapsed(four_ms, 256, || {
        call_count += 1;
        let _ = sys::thread_times(&me());
    });
    let (_, kernel2) = user_and_kernel()?;
    let call_kernel = kernel2.saturating_sub(kernel1);
    // A `yield` is a decision: the thread's stint ends where the scheduler
    // takes it off the CPU, and the way from there to its return to EL0, the
    // switch, is the system's (spec 8), so a loop of yields grows the kernel
    // time by the entry and the call and by no more.
    let mut yield_count = 0u64;
    let yield_elapsed = until_elapsed(four_ms, 256, || {
        yield_count += 1;
        let _ = sys::yield_now();
    });
    let (_, kernel3) = user_and_kernel()?;
    let yield_kernel = kernel3.saturating_sub(kernel2);
    // A call's entry and return count as the program's own time: the stamps
    // lie inside the kernel's path, and on a slow host (TCG without
    // -icount) the exception entry and return are most of it. What the
    // loops of calls show is that the kernel time grows with the calls.
    // The loops are compared by the kernel time per tick of the counter
    // they ran (a loop of calls overshoots its 4 ms by up to a batch, more
    // on a slow host): the share of the loop of calls that stay on the CPU
    // is above 1/64, and 10 times the share of the loop with no call. The
    // way into the kernel and out of it is outside the stamps, and on a host
    // with three times more work than CPUs it left a share of 1/50 to 1/26,
    // 40 to 126 times that of the loop with no call. A kernel that drops the
    // calls leaves both loops with one share. Most
    // of a yield is its switch, which is the system's, and the cost of a
    // switch beside the cost of an entry is the host's: the loop of yields
    // grew 2 to 15 per cent of its ticks on the runners of ci. Its share is
    // therefore compared with the share of the loop with no call alone,
    // which holds what a kernel that drops the yields would leave: the
    // timer's interrupts and the one call that reads the times.
    let (spin_share, call_share) = (spin_kernel * call_elapsed, call_kernel * spin_elapsed);
    let yield_share = yield_kernel * spin_elapsed;
    let spin_share_y = spin_kernel * yield_elapsed;
    let calls_grew = call_kernel * 64 > call_elapsed && call_share > 10 * spin_share;
    let yields_grew = yield_share > 10 * spin_share_y;
    if !(calls_grew && yields_grew) {
        println!(
            "cpu_time: the loop at EL0 grew user {spin_user} and kernel {spin_kernel} in {spin_elapsed} ticks, the loop of {call_count} calls kernel {call_kernel} in {call_elapsed} ticks ({calls_grew}), the loop of {yield_count} yields kernel {yield_kernel} in {yield_elapsed} ticks ({yields_grew}) (4 ms are {four_ms} ticks)"
        );
    }
    Ok((calls_grew, yields_grew))
}

/// The CPU time splits (spec 8): a loop at EL0 with no call grows the user
/// time and next to nothing of the kernel time; a loop of calls and a loop of
/// yields grow the kernel time; the kernel time is part of the whole, and the process's sum
/// has both. Each loop runs 4 ms of the counter. The comparison of the two loops goes
/// again, up to three times, when a round of it falls short (#435): the
/// interrupts that the loop with no call takes are slow now and then on a
/// busy host with 4 CPUs, while a kernel that left the calls or the yields
/// out of the kernel time falls short every time.
fn cpu_time_splits_user_and_kernel() -> Outcome {
    let (mut calls, mut yields) = (false, false);
    for _ in 0..3 {
        (calls, yields) = loops_split_the_time()?;
        if calls && yields {
            break;
        }
    }
    check(calls, "a loop of calls grew little of the kernel time")?;
    check(yields, "a loop of yields grew little of the kernel time")?;
    let (ran, kernel) = sys::thread_times(&me()).map_err(|_| "THREAD_STATE x5 and x6 failed")?;
    check(kernel <= ran, "the kernel time is above the whole")?;
    let (sum, sum_kernel) =
        sys::process_times(&own()).map_err(|_| "PROCESS_TIME x1 and x2 failed")?;
    check(
        sum >= ran && sum_kernel >= kernel && sum_kernel <= sum,
        "the sums of the process do not hold the thread's times",
    )
}

/// Appends digit `i` to mark 0 and ends: the order the threads ran in.
extern "C" fn append_digit(i: u64) -> ! {
    let n = MARKS[0].load(Relaxed);
    MARKS[0].store(n * 10 + i, Relaxed);
    sys::thread_exit()
}

/// thread_set_priority with POLICY_TAIL (XSH 2.8.4): two ready threads at
/// one level run in the order of their list; the bit moves the first
/// behind the second, also at an unchanged level, and the call without it
/// leaves them. The running caller with the bit yields to an equal.
fn tail_goes_behind_equals() -> Outcome {
    for (tail, order) in [(false, 12), (true, 21)] {
        reset_marks();
        let x = spawn(0, append_digit, 1, LOW, Policy::Fifo)?;
        let y = spawn(1, append_digit, 2, LOW, Policy::Fifo)?;
        let moved = if tail {
            sys::thread_set_priority_tail(&x, LOW, Policy::Fifo)
        } else {
            sys::thread_set_priority(&x, LOW, Policy::Fifo)
        };
        moved.map_err(|_| "thread_set_priority failed")?;
        let_run()?;
        close(x)?;
        close(y)?;
        check(
            mark(0) == order,
            "the order of two equal threads is not the list's",
        )?;
    }
    // The caller, running, with the bit: an equal thread runs first.
    reset_marks();
    let z = spawn(2, append_digit, 3, TEST_PRIORITY, Policy::Fifo)?;
    check(
        mark(0) == 0,
        "an equal thread ran before the caller blocked",
    )?;
    sys::thread_set_priority(&me(), TEST_PRIORITY, Policy::Fifo)
        .map_err(|_| "thread_set_priority failed")?;
    check(mark(0) == 0, "an unchanged priority gave the CPU up")?;
    sys::thread_set_priority_tail(&me(), TEST_PRIORITY, Policy::Fifo)
        .map_err(|_| "thread_set_priority with TAIL failed")?;
    close(z)?;
    check(
        mark(0) == 3,
        "the caller with TAIL did not yield to an equal",
    )
}

/// A stopped thread of init's process that runs add_mark(0) on the stack
/// of slot 0, at `priority`, with its message buffer on page `page` above
/// init's own.
fn marker(page: usize, priority: u8) -> Result<Handle<Thread>, Error> {
    // SAFETY: of the threads that share the stack of slot 0 at a time, at
    // most one runs, and it ends before the next test.
    unsafe {
        sys::thread_create(
            &own(),
            add_mark,
            STACKS[0].top(),
            0,
            priority,
            Policy::Fifo,
            buffer(page),
        )
    }
}

/// A process has at most abi::MAX_THREADS threads that have not ended
/// (spec 8), init's first thread among them: past that thread_create
/// fails with LIMIT_REACHED. A thread that exits makes room again, while
/// its handle keeps its shell.
fn thread_limit_is_128() -> Outcome {
    reset_marks();
    let mut made: [Option<Handle<Thread>>; abi::MAX_THREADS as usize - 1] =
        [const { None }; abi::MAX_THREADS as usize - 1];
    for (page, slot) in made.iter_mut().enumerate() {
        *slot = marker(page, HIGH).ok();
    }
    let past = marker(made.len(), HIGH);
    // Above init, it runs and exits before thread_start returns.
    let started = made[0].as_ref().map(sys::thread_start);
    let again = marker(made.len(), HIGH);
    let all = made.iter().all(Option::is_some);
    let (refused, remade) = (past == Err(Error::LimitReached), again.is_ok());
    for h in made.into_iter().flatten().chain(past).chain(again) {
        close(h)?;
    }
    check(all, "127 threads next to init's did not fit")?;
    check(refused, "a 129th thread was made")?;
    check(
        started == Some(Ok(())) && mark(0) == 1,
        "a thread of the full process did not run to its exit",
    )?;
    check(remade, "the exit of a thread did not make room for another")
}

/// A thread started above init runs before thread_start returns.
fn higher_priority_start_preempts_at_once() -> Outcome {
    reset_marks();
    let t = thread(0, add_mark, 0, HIGH, Policy::Fifo)?;
    let started = sys::thread_start(&t);
    let ran = mark(0);
    close(t)?;
    check(started.is_ok(), "thread_start failed")?;
    check(
        ran == 1,
        "a thread above init did not run before thread_start returned",
    )
}

/// Init alone at its level yields while a thread below it is ready: the
/// yield returns at once, and the thread below does not run.
fn yield_does_not_let_lower_levels_run() -> Outcome {
    reset_marks();
    let t = spawn(0, add_mark, 0, LOW, Policy::Fifo)?;
    let yielded = sys::yield_now();
    let before = mark(0);
    let_run()?;
    close(t)?;
    check(yielded.is_ok(), "yield failed")?;
    check(before == 0, "yield let a thread below init run")?;
    check(
        mark(0) == 1,
        "the thread below init did not run once init lowered itself",
    )
}

/// Closing the only handle to a started thread does not end it.
fn closing_a_thread_handle_does_not_stop_it() -> Outcome {
    reset_marks();
    let t = spawn(0, add_mark, 0, LOW, Policy::Fifo)?;
    close(t)?;
    let_run()?;
    check(
        mark(0) == 1,
        "a thread whose handle was closed did not run to its end",
    )
}

/// Switches each thread of the alternation waits for.
const SWITCHES: u64 = 3;

/// What a thread of the alternation leaves: its count, the switches it
/// saw, and the shortest stretch that held a run of its peer.
struct Turns {
    count: AtomicU64,
    switches: AtomicU64,
    shortest: AtomicU64,
}

static TURNS: [Turns; 2] = [const {
    Turns {
        count: AtomicU64::new(0),
        switches: AtomicU64::new(0),
        shortest: AtomicU64::new(0),
    }
}; 2];

/// Two round-robin threads at one level spin without a call (spec 8).
/// Each sees the other run SWITCHES times between two turns of its loop,
/// and each such stretch, which holds the other's whole run, lasts at
/// least a quantum by the counter: the timer never fires before its
/// compare value.
fn rr_threads_alternate_by_quantum() -> Outcome {
    for t in &TURNS {
        t.count.store(0, Relaxed);
        t.switches.store(0, Relaxed);
        t.shortest.store(u64::MAX, Relaxed);
    }
    let a = spawn(0, alternate, 0, LEVEL, Policy::RoundRobin)?;
    let b = spawn(1, alternate, 1, LEVEL, Policy::RoundRobin)?;
    let_run()?;
    close(a)?;
    close(b)?;
    let quantum = time::ns_to_ticks(abi::RR_QUANTUM_NS);
    for t in &TURNS {
        check(
            t.switches.load(Relaxed) == SWITCHES,
            "a round-robin thread did not see its peer run",
        )?;
        check(
            t.shortest.load(Relaxed) >= quantum,
            "a round-robin thread ran for less than a quantum",
        )?;
    }
    Ok(())
}

/// Thread `me` (0 or 1) of the alternation. Each turn of its loop adds 1
/// to its count, reads the counter, the peer's count and the counter
/// again. When the peer's count has moved since the last turn, the peer
/// ran in between: a switch, and the stretch from the first reading of the
/// last turn to the second of this one holds that whole run. Stretches
/// after the SWITCHES-th switch do not count: a peer that is done ends its
/// run early. Ends once both threads have seen SWITCHES switches.
extern "C" fn alternate(me: u64) -> ! {
    let me = me as usize;
    let (mine, peer) = (&TURNS[me], &TURNS[1 - me]);
    let mut shortest = u64::MAX;
    let mut switches = 0;
    let mut last = time::now();
    let mut seen = peer.count.load(Relaxed);
    while switches < SWITCHES || peer.switches.load(Relaxed) < SWITCHES {
        mine.count.fetch_add(1, Relaxed);
        let first = time::now();
        let count = peer.count.load(Relaxed);
        let second = time::now();
        if count != seen {
            seen = count;
            if switches < SWITCHES {
                switches += 1;
                shortest = shortest.min(second - last);
                mine.switches.store(switches, Relaxed);
            }
        }
        last = first;
    }
    mine.shortest.store(shortest, Relaxed);
    sys::thread_exit()
}

/// Two FIFO threads at one level. The first spins for three quanta by the
/// counter while the second, ready all along, does not run; then the first
/// yields, and the second runs before the yield returns.
fn fifo_threads_do_not_alternate() -> Outcome {
    reset_marks();
    let quanta = 3 * time::ns_to_ticks(abi::RR_QUANTUM_NS);
    let spin = spawn(0, spin_then_yield, quanta, LEVEL, Policy::Fifo)?;
    let peer = spawn(1, add_mark, 0, LEVEL, Policy::Fifo)?;
    let_run()?;
    close(spin)?;
    close(peer)?;
    check(mark(1) == 0, "a FIFO thread let its peer run without yield")?;
    check(
        mark(2) == 1 && mark(3) == 1,
        "the peer did not run when the FIFO thread yielded",
    )
}

/// Spins until `ticks` counter ticks have passed, then yields. Leaves
/// mark 0 as it was before the yield in mark 1 and after it in mark 2,
/// and 1 in mark 3 when the yield succeeded.
extern "C" fn spin_then_yield(ticks: u64) -> ! {
    let end = time::now() + ticks;
    while time::now() < end {}
    MARKS[1].store(mark(0), Relaxed);
    let yielded = sys::yield_now().is_ok();
    MARKS[2].store(mark(0), Relaxed);
    MARKS[3].store(u64::from(yielded), Relaxed);
    sys::thread_exit()
}

/// Spec 15.2 (faults): a child with no code gets a thread above init whose
/// entry maps nothing. The thread runs at once and faults, which ends the
/// child; init hears of the end on the child's exit channel (spec 7.9),
/// object_info tells it why, and the kernel prints the fault, which xtask
/// reads whole.
fn child_fault_reason_reaches_the_parent() -> Outcome {
    let (exits, name) = exit_channel()?;
    let c = heard_child(&name, QUIET, HIGH)?;
    let t = child_thread(&c, HIGH).map_err(|_| "thread_create in the child failed")?;
    let started = sys::thread_start(&t);
    let heard = wait_exit(&exits, CHILD);
    let state = sys::process_state(&c);
    close(t)?;
    close(c)?;
    close(exits)?;
    close(name)?;
    check(started.is_ok(), "thread_start failed")?;
    heard?;
    let fault = ProcessState::Fault {
        esr: CHILD_FAULT_ESR,
        far: CHILD_ENTRY,
        elr: CHILD_ENTRY,
    };
    check(
        state == Ok(fault),
        "object_info does not report the fault at the child's entry",
    )
}

/// A child's thread below init is ready and has never run when init kills
/// the child (spec 7.7): the kill takes it off the queue, so when init
/// lets the threads below it run, the child, whose first act would mark
/// its start in the page of marks, marks nothing, and the reason is
/// «killed». A second kill of the dead child succeeds.
fn kill_takes_a_ready_thread_off_the_queue() -> Outcome {
    reset_kid_marks();
    let kid = Kid::load(LEAF_QUOTA, 16, LOW)?;
    let started = kid.start();
    let killed = sys::process_kill(&kid.process);
    // A thread left on the queue would run now, above init at 1.
    let_run()?;
    let state = sys::process_state(&kid.process);
    let again = sys::process_kill(&kid.process);
    let ended = kid.end();
    kid.close()?;
    check(
        started.is_ok() && killed.is_ok(),
        "thread_start or process_kill failed",
    )?;
    check(
        kid_mark(child::STARTED) == 0,
        "the child's thread ran after the kill",
    )?;
    check(
        state == Ok(ProcessState::Killed) && ended == Ok(ProcessState::Killed),
        "the child did not end as killed",
    )?;
    check(again.is_ok(), "a second kill of the dead child failed")
}

/// process_create(x0 quota, x1 table limit, x2 ceiling, x3 exit channel,
/// x4 its priority, x5 start channel) checks its values before its
/// handles (spec 7.5, 11) and changes x0 alone on an error: a quota of 0
/// or off whole pages, a limit outside 1-16384 or with bits past its word
/// and a ceiling outside 1-63 or with bits past its byte fail with
/// INVALID_ARGS, with closed handles in x3 and x5 too; so do a priority in
/// x4 without an exit channel and an exit channel without one, whatever
/// x3 holds. What x3 and x5 name is exit_channel_needs_notify and
/// start_handle_must_be_a_channel. A ceiling above the caller's own fails
/// with ACCESS_DENIED alone after the handles in x3 and x5 and before the
/// quota: 31 in a child under ceiling 30 (`caller_ceiling`).
fn process_create_checks_its_arguments() -> Outcome {
    const N: u16 = Call::ProcessCreate.number();
    let gone = closed_handle()?;
    let page = PAGE as u64;
    let values = [
        [0, 16, 20],
        [page - 1, 16, 20],
        [page + 8, 16, 20],
        [page, 0, 20],
        [page, 16_385, 20],
        [page, 1 << 32 | 16, 20],
        [page, 16, 0],
        [page, 16, 64],
        [page, 16, 1 << 16 | 20],
        [page, 16, 21 << 8 | 20],
    ]
    .into_iter()
    .all(|[quota, limit, ceiling]| {
        [[0, 0, 0], [gone, 5, gone]]
            .into_iter()
            .all(|[x3, x4, x5]| {
                x0_alone::<N>(
                    &[quota, limit, ceiling, x3, x4, x5, 0, 0, 0],
                    Error::InvalidArgs.code(),
                )
            })
    });
    let pairs = [[0, 5], [gone, 0]].into_iter().all(|[x3, x4]| {
        x0_alone::<N>(
            &[page, 16, 20, x3, x4, 0, 0, 0, 0],
            Error::InvalidArgs.code(),
        )
    });
    // The shares and the CPU mask (x6-x8) are values too: one share alone
    // or one above the system's, fail with
    // INVALID_ARGS alone; a mask with a CPU the caller lacks, ACCESS_DENIED.
    let up = sys::cpu_info(0).map_err(|_| "CPU info failed")?;
    check(
        up.allowed == abi::first_cpus(up.cpus as usize),
        "init is not on every CPU that is up",
    )?;
    let shares = [(1, 0), (0, 1), (1025, 1), (1, 8193)]
        .into_iter()
        .all(|(x6, x7)| {
            x0_alone::<N>(
                &[page, 16, 20, 0, 0, 0, x6, x7, 0],
                Error::InvalidArgs.code(),
            )
        });
    let masks = [1 << up.cpus, 0x100, 1 << 63].into_iter().all(|x8| {
        x0_alone::<N>(
            &[page, 16, 20, 0, 0, 0, 0, 0, x8],
            Error::AccessDenied.code(),
        )
    });
    check(
        shares && masks,
        "a bad share or CPU mask did not fail with its error alone",
    )?;
    check(
        values,
        "a bad quota, limit or ceiling did not fail with INVALID_ARGS alone before the handles",
    )?;
    check(
        pairs,
        "x4 without x3 or x3 without x4 did not fail with INVALID_ARGS alone",
    )?;
    caller_ceiling(Checked::ProcessCreate)
}

/// A child's quota comes off init's (spec 7.5): more than init has free
/// fails with NO_MEMORY and changes x0 alone, and so does a page, too
/// small for the child's own objects; a child that was not made gave
/// init's quota back before the call returned, although it failed only
/// at its entry 0. A child with the least quota, 8 KiB, is made; a thread
/// does not fit in it: NO_MEMORY again. A child made and closed first
/// leaves a free place in init's pool of shells, so that no call below
/// charges init a page of that pool.
fn quota_is_enforced() -> Outcome {
    close(
        sys::process_create(LEAST_QUOTA, 16, LOW)
            .map_err(|_| "a child with the least quota was not made")?,
    )?;
    let own = sys::process_memory(&own()).map_err(|_| "PROCESS_MEMORY of init failed")?;
    let over = (own.quota - own.returned - own.used + 1).next_multiple_of(PAGE as u64);
    let mut x = marked();
    x[..9].copy_from_slice(&[over, 16, LOW.into(), 0, 0, 0, 0, 0, 0]);
    // SAFETY: process_create only reads its registers.
    let after = unsafe { sys::raw::<{ Call::ProcessCreate.number() }>(x) };
    check(
        after[0] == Error::NoMemory.code() && after[1..] == x[1..],
        "a quota above init's did not fail with NO_MEMORY alone",
    )?;
    check(
        sys::process_create(PAGE as u64, 16, LOW) == Err(Error::NoMemory),
        "a child took a quota below the least",
    )?;
    check(
        sys::process_memory(&crate::harness::own()).map(|m| m.used) == Ok(own.used),
        "a child that was not made kept init's quota after the call",
    )?;
    let c = sys::process_create(LEAST_QUOTA, 16, LOW)
        .map_err(|_| "a child with the least quota was not made")?;
    let t = child_thread(&c, LOW);
    let refused = t == Err(Error::NoMemory);
    close(c)?;
    if let Ok(t) = t {
        close(t)?;
    }
    check(refused, "a thread fit in a child with the least quota")
}

/// object_info's PROCESS_MEMORY and PROCESS_HANDLES (spec 11): a new child
/// has the quota init gave it, pays for its own objects from it, the least
/// quota by the page, and returned nothing; its table is empty, entry 0
/// went back, and its limit is the one init set. A thread makes the child
/// pay for the page of its pool of threads, the buffer and the three
/// tables over it. Init's table counts the handles to both. Init's quota
/// is every frame free when it was made (spec 7.5): the frames free are
/// exactly the parts of the quotas of init and its child nobody used.
fn process_info_kinds() -> Outcome {
    let before = sys::process_handles(&own());
    let c = child(LOW)?;
    let made = sys::process_memory(&c);
    let table = sys::process_handles(&c);
    let t = child_thread(&c, LOW);
    let with_thread = sys::process_memory(&c);
    let after = sys::process_handles(&own());
    let own = sys::process_memory(&own());
    let stats = sys::kernel_stats(&resource());
    let threaded = t.is_ok();
    close(c)?;
    if let Ok(t) = t {
        close(t)?;
    }
    let Ok(made) = made else {
        return Err("PROCESS_MEMORY of the child failed");
    };
    check(
        made.quota == CHILD_QUOTA && made.used == LEAST_QUOTA && made.returned == 0,
        "a new child does not pay for its root table and its page of blocks from the quota init gave it",
    )?;
    check(
        table
            == Ok(ProcessHandles {
                live: 0,
                retired: 0,
                limit: 16,
            }),
        "a new child's table is not empty with the limit init set",
    )?;
    check(
        threaded && with_thread.is_ok_and(|m| m.used == made.used + 5 * PAGE as u64),
        "the child did not pay for the page of its threads, the buffer and three tables",
    )?;
    let (Ok(before), Ok(after)) = (before, after) else {
        return Err("PROCESS_HANDLES of init failed");
    };
    check(
        after.live == before.live + 2
            && (after.retired, after.limit) == (before.retired, before.limit),
        "init's table did not count the handles to the child and its thread",
    )?;
    let (Ok(own), Ok(stats)) = (own, stats) else {
        return Err("PROCESS_MEMORY of init or KERNEL_STATS failed");
    };
    let free = stats.free_frames * PAGE as u64;
    check(
        own.used + own.returned < own.quota
            && own.returned == 0
            && own.quota > free
            && with_thread.is_ok_and(|m| own.quota - own.used + (m.quota - m.used) == free),
        "init's quota is not the frames that were free when it was made",
    )
}

/// KERNEL_STATS takes the system resource with KSTATS (spec 11): a process
/// is WRONG_TYPE, a copy of the resource with DEBUG alone ACCESS_DENIED,
/// though it writes; init's resource gets the counts in x1-x9 and changes
/// nothing past them. Nothing waits in the cleanup queue while init runs,
/// and the frames and pool pages are there.
fn kernel_stats_need_kstats() -> Outcome {
    check(
        sys::kernel_stats(&retyped(&own())) == Err(Error::WrongType),
        "a process handle gave the kernel's counts",
    )?;
    let debug = copy(&resource(), Rights::DEBUG)?;
    let denied = sys::kernel_stats(&debug);
    let written = sys::debug_write(&debug, b"");
    close(debug)?;
    check(
        denied == Err(Error::AccessDenied) && written == Ok(0),
        "a copy of the resource without KSTATS gave the kernel's counts, or did not write",
    )?;
    let mut x = marked();
    x[..3].copy_from_slice(&[resource().raw().0, abi::INFO_KERNEL_STATS, 0]);
    // SAFETY: object_info only reads its registers.
    let after = unsafe { sys::raw::<{ Call::ObjectInfo.number() }>(x) };
    check(
        after[0] == 0 && after[10..] == x[10..],
        "KERNEL_STATS failed or changed registers past x9",
    )?;
    let stats = abi::KernelStats::from_words(after[1..10].try_into().expect("x1-x9"));
    check(
        stats.cleanup_queue == 0 && stats.free_frames > 0 && stats.pool_pages > 0,
        "the queue is not empty, or no frame or pool page is counted",
    )
}

/// The optional KERNEL_STATS buffer preserves its contents with selector
/// zero and on denied access, and selector one writes numbered call times.
fn kernel_call_maxima_use_the_buffer() -> Outcome {
    let marker = [0xa5; abi::KERNEL_CALL_SLOTS * 8];
    rt::msgbuf::write(0, &marker);
    let _ = sys::kernel_stats(&resource()).map_err(|_| "KERNEL_STATS failed")?;
    let mut bytes = [0; abi::KERNEL_CALL_SLOTS * 8];
    rt::msgbuf::read(0, &mut bytes);
    check(bytes == marker, "selector zero changed the message buffer")?;

    let debug = copy(&resource(), Rights::DEBUG)?;
    let mut x = marked();
    x[..3].copy_from_slice(&[debug.raw().0, abi::INFO_KERNEL_STATS, 1]);
    // SAFETY: the bad call only checks rights and does not touch the buffer.
    let denied = unsafe { sys::raw::<{ Call::ObjectInfo.number() }>(x) };
    close(debug)?;
    rt::msgbuf::read(0, &mut bytes);
    check(
        denied[0] == Error::AccessDenied.code() && bytes == marker,
        "KSTATS rights were not checked before the buffer write",
    )?;

    let mut maxima = [0; abi::KERNEL_CALL_SLOTS];
    let stats = sys::kernel_call_maxima(&resource(), &mut maxima)
        .map_err(|_| "KERNEL_STATS maxima failed")?;
    check(
        maxima[0] == 0 && stats.entry_to_poll > 0,
        "numbered call slots or entry-to-poll time were not recorded",
    )
}

/// object_info(x0 handle, x1 kind, x2 0) checks the kind and x2 first,
/// then the handle, its type and its rights (spec 11, 16), and changes x0
/// alone on an error: kind 0, the retired kind 10, a kind past LABEL or with bits past its word
/// and a nonzero x2 fail with INVALID_ARGS, for handle 0 too; handle 0
/// with a good kind fails with BAD_HANDLE. The kinds of a process take a
/// process handle with any rights, and the system resource or a thread is
/// WRONG_TYPE; THREAD_STATE takes a thread, CHANNEL a channel and IRQ a
/// binding, each with any rights, and a process or the system resource is
/// WRONG_TYPE; KERNEL_STATS takes the system resource with KSTATS, and a
/// process is WRONG_TYPE, a copy without KSTATS ACCESS_DENIED. A good call
/// writes nothing past its words: PROCESS_STATE, «alive» here,
/// THREAD_STATE and CHANNEL x1-x4, PROCESS_MEMORY and PROCESS_HANDLES
/// x1-x3. LOG has a test of its own
/// (devices::object_info_log_checks_its_arguments), and LABEL the kernel's
/// (object_info_label_answers_the_channels_owner).
fn object_info_checks_its_arguments() -> Outcome {
    let own = copy(&own(), Rights::NONE)?;
    let debug = copy(&resource(), Rights::DEBUG)?;
    let thread = copy(&me(), Rights::NONE)?;
    let c = channel(QUIET)?;
    let seen = copy(&c, Rights::NONE)?;
    let result = object_info_cases(own.raw().0, debug.raw().0, thread.raw().0, seen.raw().0);
    close(own)?;
    close(debug)?;
    close(thread)?;
    close(seen)?;
    close(c)?;
    result
}

fn object_info_cases(own: u64, debug: u64, thread: u64, seen: u64) -> Outcome {
    const N: u16 = Call::ObjectInfo.number();
    let (state, memory, table, stats) = (
        abi::INFO_PROCESS_STATE,
        abi::INFO_PROCESS_MEMORY,
        abi::INFO_PROCESS_HANDLES,
        abi::INFO_KERNEL_STATS,
    );
    let (thread_state, channel_kind, irq) =
        (abi::INFO_THREAD_STATE, abi::INFO_CHANNEL, abi::INFO_IRQ);
    let resource = resource().raw().0;
    let kinds = [
        [own, 0, 0],
        [own, abi::INFO_LOG + 1, 0],
        [own, abi::INFO_PROCESS_TIME + 1, 0],
        [own, state | 1 << 32, 0],
        [own, state, 8],
        [0, 0, 0],
    ]
    .into_iter()
    .chain(
        [
            memory,
            table,
            stats,
            abi::INFO_PROCESS_TIME,
            abi::INFO_MEMORY,
            thread_state,
            abi::INFO_THREAD_SELF,
            abi::INFO_THREAD_CURRENT,
            channel_kind,
            irq,
        ]
        .into_iter()
        .flat_map(|kind| {
            // THREAD_SELF takes a subset of MANAGE | DUPLICATE | TRANSFER:
            // SEND (4) is outside it.
            let bad = if kind == stats {
                2
            } else if kind == abi::INFO_THREAD_SELF {
                4
            } else {
                1
            };
            [[own, kind, bad], [0, kind, bad]]
        }),
    )
    .all(|args| x0_alone::<N>(&args, Error::InvalidArgs.code()));
    let handles = [
        (0, state, Error::BadHandle),
        (0, memory, Error::BadHandle),
        (0, table, Error::BadHandle),
        (0, stats, Error::BadHandle),
        (0, abi::INFO_PROCESS_TIME, Error::BadHandle),
        (resource, abi::INFO_PROCESS_TIME, Error::WrongType),
        (0, thread_state, Error::BadHandle),
        (0, abi::INFO_THREAD_CURRENT, Error::BadHandle),
        (own, abi::INFO_THREAD_CURRENT, Error::WrongType),
        (0, channel_kind, Error::BadHandle),
        (0, irq, Error::BadHandle),
        (resource, state, Error::WrongType),
        (thread, state, Error::WrongType),
        (resource, memory, Error::WrongType),
        (resource, table, Error::WrongType),
        (own, stats, Error::WrongType),
        (debug, stats, Error::AccessDenied),
        (own, thread_state, Error::WrongType),
        (seen, thread_state, Error::WrongType),
        (own, channel_kind, Error::WrongType),
        (thread, channel_kind, Error::WrongType),
        (resource, irq, Error::WrongType),
        (seen, irq, Error::WrongType),
    ]
    .into_iter()
    .all(|(h, kind, error)| x0_alone::<N>(&[h, kind, 0], error.code()));
    let written = [
        (own, state, 5),
        (own, memory, 4),
        (own, table, 4),
        (own, abi::INFO_PROCESS_TIME, 3),
        (thread, thread_state, 8),
        (seen, channel_kind, 5),
    ]
    .map(|(h, kind, past)| {
        let mut x = marked();
        x[..3].copy_from_slice(&[h, kind, 0]);
        // SAFETY: object_info only reads its registers.
        let after = unsafe { sys::raw::<N>(x) };
        (after[0] == 0 && after[past..] == x[past..]).then_some(after)
    });
    check(
        kinds,
        "a bad kind or x2 did not fail with INVALID_ARGS alone before the handle",
    )?;
    check(
        handles,
        "handle 0, a handle of another kind or one without KSTATS did not fail alone",
    )?;
    check(
        written.iter().all(Option::is_some),
        "a good object_info failed or wrote past its words",
    )?;
    check(
        written[0].is_some_and(|after| after[1..5] == ProcessState::Alive.to_words()),
        "PROCESS_STATE of init's process through a copy with no rights is not «alive»",
    )
}

/// What THREAD_STATE says of the thread `t`.
fn thread_info(t: &Handle<Thread>) -> Result<ThreadInfo, Error> {
    sys::thread_info(t)
}

/// A thread with `state`, `base` and effective `priority`, FIFO.
fn fifo(state: ThreadState, base: u8, priority: u8) -> Result<ThreadInfo, Error> {
    Ok(ThreadInfo {
        state,
        base,
        priority,
        policy: Some(Policy::Fifo),
    })
}

/// Spec 8, 6.6, 11: THREAD_STATE of a thread, through a handle with no
/// rights, says what it does and at which priorities. Init runs FIFO at
/// TEST_PRIORITY; a new thread at LOW, round robin, is stopped, then
/// ready behind init, then ended. A thread at LOW waits in receive; a
/// notification of priority NOTICE wakes it at NOTICE, above init, and it
/// waits in send at once, still boosted, then for the reply once init
/// took its request, and ends with the reply.
fn thread_info_reports_state_and_priorities() -> Outcome {
    reset_results();
    let own = thread_info(&me());
    let t = thread(1, add_mark, 1, LOW, Policy::RoundRobin)?;
    let seen = copy(&t, Rights::NONE)?;
    let stopped = thread_info(&seen);
    sys::thread_start(&t).map_err(|_| "thread_start failed")?;
    let ready = thread_info(&seen);
    let c = channel(NOTICE)?;
    let d = channel(QUIET)?;
    HANDLES[0].store(c.raw().0, Relaxed);
    HANDLES[1].store(d.raw().0, Relaxed);
    let w = spawn(0, wake_then_send, 0, LOW, Policy::Fifo)?;
    let_run()?;
    let ended = thread_info(&seen);
    let receiving = thread_info(&w);
    let posted = sys::notify(&c, 1);
    let sending = thread_info(&w);
    let token = take_token(&d);
    let awaiting = thread_info(&w);
    let replied = token.map(|t| t.reply(&[]));
    let gone = thread_info(&w).map(|i| i.state);
    let_run()?;
    for h in [w, seen, t] {
        close(h)?;
    }
    close(d)?;
    close(c)?;
    check(
        own == fifo(ThreadState::Running, TEST_PRIORITY, TEST_PRIORITY),
        "init is not running FIFO at its priority",
    )?;
    let round = |state| {
        Ok(ThreadInfo {
            state,
            base: LOW,
            priority: LOW,
            policy: Some(Policy::RoundRobin),
        })
    };
    check(
        stopped == round(ThreadState::Stopped)
            && ready == round(ThreadState::Ready)
            && ended == round(ThreadState::Ended),
        "a new thread was not stopped, then ready, then ended",
    )?;
    check(
        receiving == fifo(ThreadState::Receiving, LOW, LOW),
        "a thread waiting in receive was not seen so",
    )?;
    check(
        posted.is_ok() && sending == fifo(ThreadState::Sending, LOW, NOTICE),
        "a thread woken at NOTICE was not seen in send at its boost",
    )?;
    check(
        awaiting == fifo(ThreadState::AwaitingReply, LOW, NOTICE),
        "a thread whose request was taken did not await its reply",
    )?;
    check(
        replied == Ok(Ok(())) && gone == Ok(ThreadState::Ended),
        "the thread did not end with its reply",
    )
}

/// Waits in receive on the channel HANDLES holds for slot 0, then sends
/// request(0) through the one it holds for slot 1, and ends with the reply.
extern "C" fn wake_then_send(_: u64) -> ! {
    let _ = sys::receive(&handle(0));
    let _ = sys::send(&handle(1), &request(0));
    sys::thread_exit()
}

/// What CHANNEL says of a channel with `queued`, `receivers` and
/// `sources`, open.
fn open_channel(queued: u64, receivers: u64, sources: u64) -> Result<ChannelInfo, Error> {
    Ok(ChannelInfo {
        queued,
        receivers,
        sources,
        closed: false,
    })
}

/// Spec 6.3, 6.5, 11: CHANNEL of a channel, through its handle and
/// through a labelled copy with no rights, counts the slots in its queue,
/// merged posts once, the receivers that wait there, and its sources, the
/// slot of label 0 among them; once its last handle with RECEIVE went,
/// it is closed and its receivers woke.
fn channel_info_reports_queue_slots_and_receivers() -> Outcome {
    reset_marks();
    reset_results();
    let c = channel(QUIET)?;
    let fresh = sys::channel_info(&c);
    let one = session(&c, Rights::NOTIFY, 1, QUIET)?;
    let two = session(&c, Rights::NOTIFY, 2, QUIET)?;
    let seen = session(&c, Rights::NONE, 3, QUIET)?;
    let posted = [
        sys::notify(&c, 1),
        sys::notify(&one, 1),
        sys::notify(&two, 1),
        sys::notify(&c, 2),
    ];
    let queued = (sys::channel_info(&c), sys::channel_info(&seen));
    let taken = [0; 3].map(|_| sys::try_receive(&c).is_ok());
    let empty = sys::try_receive(&c) == Err(Error::WouldBlock);
    HANDLES[0].store(c.raw().0, Relaxed);
    let r = [
        spawn(0, mark_at_notice, 0, HIGH, Policy::Fifo)?,
        spawn(1, mark_at_notice, 0, HIGH, Policy::Fifo)?,
    ];
    let waiting = sys::channel_info(&seen);
    let woke = sys::notify(&c, 1).map(|()| mark(1));
    let left = sys::channel_info(&seen);
    close(c)?;
    let closed = sys::channel_info(&seen);
    let_run()?;
    for h in r {
        close(h)?;
    }
    for h in [seen, two, one] {
        close(h)?;
    }
    check(
        fresh == open_channel(0, 0, 1),
        "a new channel is not empty with one source",
    )?;
    check(
        posted.iter().all(Result::is_ok)
            && queued == (open_channel(3, 0, 4), open_channel(3, 0, 4)),
        "three slots, one merged twice, and four sources were not counted alike through both handles",
    )?;
    check(taken == [true; 3] && empty, "the three slots did not come")?;
    check(
        waiting == open_channel(0, 2, 4),
        "two waiting receivers were not counted",
    )?;
    check(
        woke == Ok(1) && left == open_channel(0, 1, 4),
        "a woken receiver was still counted",
    )?;
    check(
        closed
            == Ok(ChannelInfo {
                queued: 0,
                receivers: 0,
                sources: 4,
                closed: true,
            }),
        "the closed channel is not closed with no receiver",
    )
}

/// Init at TEST_PRIORITY kills a child with a thread: the cleanup runs at
/// init's level before the call returns (spec 7.7), so right afterwards
/// the queue is empty, the exit notification is there (spec 7.9), and the
/// child gave back all but the pages of its pools of threads and blocks,
/// which go with its shell (spec 7.8): the shell of its thread, which
/// init's handle keeps, lies in one of them.
fn process_kill_returns_after_the_teardown() -> Outcome {
    let (exits, name) = exit_channel()?;
    let c = heard_child(&name, QUIET, LOW)?;
    let t = child_thread(&c, LOW);
    let killed = sys::process_kill(&c);
    let stats = sys::kernel_stats(&resource());
    let memory = sys::process_memory(&c);
    let heard = take_one(&exits);
    let made = t.is_ok() && killed.is_ok();
    close(c)?;
    if let Ok(t) = t {
        close(t)?;
    }
    close(exits)?;
    close(name)?;
    check(made, "thread_create or process_kill failed")?;
    check(
        heard == Ok(exit_notice(CHILD)),
        "the exit notification was not there when process_kill returned",
    )?;
    check(
        stats.is_ok_and(|s| s.cleanup_queue == 0),
        "the cleanup queue was not empty when process_kill returned",
    )?;
    check(
        memory.is_ok_and(|m| m.used == 2 * PAGE as u64 && m.used + m.returned == m.quota),
        "the child's quota held more than its two pages of pools when process_kill returned",
    )
}

/// x1 of process_kill, the level of the teardown (spec 7.7, 11): above 63
/// or with bits past its byte INVALID_ARGS, before the handle; above the
/// caller's effective priority ACCESS_DENIED, after it; each changes x0
/// alone. Init at TEST_PRIORITY kills a child heard of at QUIET with level
/// 2: the call returns before the teardown, with the queue not empty and no
/// exit notification; a thread of init at LEVEL, between 2 and init, runs
/// before the teardown once init lowers itself, and the notification is
/// there once init runs again at 1.
fn process_kill_takes_the_level_of_its_teardown() -> Outcome {
    const KILL: u16 = Call::ProcessKill.number();
    const BELOW: u64 = 2;
    let (exits, name) = exit_channel()?;
    let c = heard_child(&name, QUIET, LOW)?;
    let h = c.raw().0;
    let above = u64::from(TEST_PRIORITY) + 1;
    let refused = [
        x0_alone::<KILL>(&[h, abi::PRIORITY_LEVELS.into()], Error::InvalidArgs.code()),
        x0_alone::<KILL>(&[h, 0x100 | BELOW], Error::InvalidArgs.code()),
        x0_alone::<KILL>(&[0, abi::PRIORITY_LEVELS.into()], Error::InvalidArgs.code()),
        x0_alone::<KILL>(&[0, above], Error::BadHandle.code()),
        x0_alone::<KILL>(&[h, above], Error::AccessDenied.code()),
    ];
    let alive = sys::process_state(&c) == Ok(ProcessState::Alive);
    let t = child_thread(&c, LOW);
    reset_marks();
    let killed = sys::process_kill_at(&c, BELOW as u8);
    let queued = sys::kernel_stats(&resource()).map(|s| s.cleanup_queue);
    let early = sys::try_receive(&exits);
    let between = spawn(0, queue_at_mark, 1, LEVEL, Policy::Fifo)?;
    let_run()?;
    let heard = take_one(&exits);
    let state = sys::process_state(&c);
    close(between)?;
    close(c)?;
    if let Ok(t) = t {
        close(t)?;
    }
    close(exits)?;
    close(name)?;
    check(
        refused.iter().all(|&ok| ok) && alive,
        "a level past 63 or above the caller did not fail alone in the order of spec 11",
    )?;
    check(
        killed.is_ok() && queued.is_ok_and(|n| n > 0) && early == Err(Error::WouldBlock),
        "process_kill with a level below the caller did not return before the teardown",
    )?;
    check(
        mark(1) > 1,
        "a thread between the level and the caller did not run before the teardown",
    )?;
    check(
        heard == Ok(exit_notice(CHILD)) && state == Ok(ProcessState::Killed),
        "the exit notification did not come after the teardown",
    )
}

/// Leaves the length of the cleanup queue, plus one, in mark `i`, and
/// ends.
extern "C" fn queue_at_mark(i: u64) -> ! {
    let queued = sys::kernel_stats(&resource()).map_or(0, |s| s.cleanup_queue);
    MARKS[i as usize].store(queued + 1, Relaxed);
    sys::thread_exit()
}

/// A child's quota comes back to init in two parts (spec 7.5): once the
/// child is killed, all but what the shells of the child and of its
/// thread hold, which init's handles keep; the rest once init closes the
/// handles. Then init uses what it used before the child.
fn child_quota_comes_back() -> Outcome {
    let used = || sys::process_memory(&own()).map(|m| m.used);
    let before = used();
    let c = child(LOW)?;
    let made = used();
    let t = child_thread(&c, LOW);
    let killed = sys::process_kill(&c);
    let after_kill = used();
    let child_memory = sys::process_memory(&c);
    let ended = t.is_ok() && killed.is_ok();
    if let Ok(t) = t {
        close(t)?;
    }
    let after_thread = used();
    close(c)?;
    let after = used();
    check(ended, "thread_create or process_kill failed")?;
    let (Ok(before), Ok(made), Ok(after_kill), Ok(child_memory)) =
        (before, made, after_kill, child_memory)
    else {
        return Err("PROCESS_MEMORY failed");
    };
    check(
        made == before + CHILD_QUOTA,
        "the child's quota did not come off init's",
    )?;
    check(
        child_memory
            == ProcessMemory {
                quota: CHILD_QUOTA,
                used: after_kill - before,
                returned: CHILD_QUOTA - (after_kill - before),
            }
            && child_memory.used > 0,
        "the free part of the child's quota did not come back at its end",
    )?;
    check(
        after_thread == Ok(after_kill),
        "closing the handle to the child's thread changed init's used memory",
    )?;
    check(
        after == Ok(before),
        "init did not get the rest of the child's quota with its shell",
    )
}

/// CYCLES rounds of a child with a ready thread, killed and closed, and
/// of its exit notification leave init's used memory, the free frames and
/// the pages of kernel pools as they were, exactly (spec 7.5, 7.8): each
/// child gives back every frame it took and the pages of its pools with
/// its shell, which goes once init took the notification, and the kill
/// takes the kernel's reference to the thread along. One round runs
/// first: the page of init's pool of shells that it takes stays init's.
fn create_kill_cycles_leak_nothing() -> Outcome {
    let (exits, name) = exit_channel()?;
    let result = cycles(&exits, &name);
    close(exits)?;
    close(name)?;
    result
}

fn cycles(exits: &Handle<Channel>, name: &Handle<Channel>) -> Outcome {
    cycle(exits, name)?;
    let before = counts()?;
    for _ in 0..CYCLES {
        cycle(exits, name)?;
    }
    let after = counts()?;
    check(
        after.0 == before.0,
        "init's used memory grew over the rounds",
    )?;
    check(after.1 == before.1, "frames were lost over the rounds")?;
    check(after.2 == before.2, "the pools took pages over the rounds")
}

/// A child with a started thread that init kills and forgets, and whose
/// exit notification init takes. The thread is ready below init and never
/// runs: the kill takes it off the queue.
fn cycle(exits: &Handle<Channel>, name: &Handle<Channel>) -> Outcome {
    let c = heard_child(name, QUIET, LOW)?;
    let t = child_thread(&c, LOW);
    let started = t.as_ref().map_err(|&e| e).and_then(sys::thread_start);
    let killed = sys::process_kill(&c);
    close(c)?;
    if let Ok(t) = t {
        close(t)?;
    }
    check(
        started.is_ok() && killed.is_ok(),
        "a round of create and kill failed",
    )?;
    wait_exit(exits, CHILD)
}

/// Rounds of each measurement of `normal_build_costs`.
const COST_ROUNDS: usize = 1000;
/// The bytes of the requests and replies of `normal_build_costs`.
const COST_BYTES: [u8; 8] = *b"measured";

/// Spec 15.3: what the calls of the kernel that ships cost, the least
/// counter ticks of COST_ROUNDS rounds with the least of an empty round
/// taken off: the call with number 0, which no call has (null),
/// clock_now, yield with no other thread at init's level, notify and
/// try_receive on a channel of init, and a round trip of send and reply
/// with 8 bytes to a thread of init's own process above init. Both sides
/// make raw calls (sys::raw), so the numbers are the kernel's alone,
/// whatever the profile and the code of rt. Under -icount, where a tick
/// is an instruction, it prints them on one line for xtask; elsewhere the
/// numbers mean little and it prints nothing. It fails only when a call
/// fails, never on a number.
fn normal_build_costs() -> Outcome {
    let c = channel(QUIET)?;
    let s = channel(QUIET)?;
    let t = spawn(0, echo_until_empty, s.raw().0, HIGH, Policy::Fifo)?;
    let costs = costs(c.raw(), s.raw());
    let stopped = sys::send(&s, &[]).is_ok();
    close(t)?;
    close(s)?;
    close(c)?;
    let [null, clock, yielded, notify, round_trip] = costs?;
    check(stopped, "the thread that replies did not stop")?;
    let through_rt = rt_round_trip()?;
    if under_icount() {
        println!(
            "normal build ticks: null={null} clock={clock} yield={yielded} notify={notify} round_trip={round_trip}"
        );
        println!("rt round trip ticks: round_trip={through_rt}");
    }
    Ok(())
}

/// Preemptions of the measured burn: the helper's timer fires this many
/// times in it, by the length of a burn with no helper.
const PREEMPTS: u64 = 8;
/// The helper of `a_preemption_is_counted_and_costed` is to end.
static HELPER_STOP: AtomicU64 = AtomicU64::new(0);
/// The helper ended.
static HELPER_DONE: AtomicU64 = AtomicU64::new(0);
/// How long `a_preemption_is_counted_and_costed` waits after a burn with no preemption for
/// the first one: the host's delay of an interrupt it delivers late.
const LATE_PREEMPT_NS: u64 = 1_000_000_000;
/// The `c_sw` of the last `a_preemption_is_counted_and_costed` under -icount.
static C_SW: AtomicU64 = AtomicU64::new(0);
/// The period of the helper's timer, in nanoseconds.
static HELPER_PERIOD_NS: AtomicU64 = AtomicU64::new(0);

/// What one burn of `burn` charged the calling thread: the ticks of its
/// time it added, the times it was preempted in between, and the counter
/// ticks the burn took on the clock.
fn timed_burn() -> Result<(u64, u64, u64), &'static str> {
    let ran = sys::thread_ran(&me()).map_err(|_| "THREAD_STATE x5 failed")?;
    let preempts = sys::thread_preempts(&me()).map_err(|_| "THREAD_STATE x7 failed")?;
    let start = time::now();
    burn();
    let elapsed = time::now() - start;
    let after = sys::thread_ran(&me()).map_err(|_| "THREAD_STATE x5 failed")?;
    let preempts_after = sys::thread_preempts(&me()).map_err(|_| "THREAD_STATE x7 failed")?;
    Ok((after - ran, preempts_after - preempts, elapsed))
}

/// A thread above init that arms the timer (`arg`: the timer in the high
/// half, the channel in the low) one period ahead and waits for it, over
/// and over, until HELPER_STOP. Each wake takes the CPU from init.
extern "C" fn timer_helper(arg: u64) -> ! {
    let (timer, channel) = (arg >> 32, arg & 0xffff_ffff);
    while HELPER_STOP.load(Relaxed) == 0 {
        let deadline = time::ticks_to_ns(time::now()) + HELPER_PERIOD_NS.load(Relaxed);
        let mut x = [0; 10];
        x[..2].copy_from_slice(&[timer, deadline]);
        // SAFETY: timer_set uses no memory of the program.
        if unsafe { sys::raw::<{ Call::TimerSet.number() }>(x) }[0] != 0 {
            break;
        }
        if receive_x0_to_x11(abi::Handle(channel), 0, 0, 0)[0] != 0 {
            break;
        }
    }
    HELPER_DONE.store(1, Relaxed);
    sys::thread_exit()
}

/// The count of preemptions (object_info THREAD_STATE x7) and what one
/// costs the preempted thread: a burn of init with no other thread, then
/// the same burn with a thread above it woken by a timer PREEMPTS times.
/// The time (x5) of the second burn is above the first by the save and the
/// restore of the registers around each preemption: a thread's stint ends at
/// the entry for the timer's interrupt and begins again at its return to EL0
/// (spec 8), so the entry, the handler, the wake and the decision are not
/// charged to init. The difference over the count is c_sw, the cost of one
/// EL0 preemption in this setup (the preemptor is a thread of the same
/// process on one CPU: no address-space switch, no SGI, likely no FP save),
/// about 95 ticks, and the same whatever the preemptor is; a preemption that
/// the thread's own call decides (the call wakes a higher thread) costs about
/// nothing, since the stint closes and reopens in one visit. A step measured by `thread_ran` holds once per
/// preemption. Under -icount it prints `preempt charge ticks:`; elsewhere
/// the numbers mean little and it prints nothing. On one CPU the count must
/// be above 0 (a burn with no preemption waits up to LATE_PREEMPT_NS for the first, which
/// a host that delivers the timer's interrupt late can owe), and under -icount near the
/// timer's, with the time of the second burn above the first.
fn a_preemption_is_counted_and_costed() -> Outcome {
    let (pure, none, elapsed) = timed_burn()?;
    check(none == 0, "a burn with no other thread was preempted")?;
    HELPER_STOP.store(0, Relaxed);
    HELPER_DONE.store(0, Relaxed);
    HELPER_PERIOD_NS.store(time::ticks_to_ns(elapsed) / (PREEMPTS + 1), Relaxed);
    let c = channel(QUIET)?;
    let timer = crate::timers::timer_at(&c, HIGH)?;
    let arg = timer.raw().0 << 32 | c.raw().0;
    // The helper runs at once, above init, and waits: that preemption is
    // before the burn.
    let helper = spawn(0, timer_helper, arg, HIGH, Policy::Fifo)?;
    let (charged, count, elapsed2) = timed_burn()?;
    let one_cpu = sys::cpu_info(0).map_err(|_| "CPU info failed")?.cpus == 1;
    // The helper is still armed here.
    let mut late = count;
    if one_cpu {
        // The first deadline is one period after the helper armed the timer, which was before
        // the second burn began. The interrupt of a timer that passed its deadline arrives
        // later by what the host takes to deliver it (the thread of the emulator that runs its
        // timers has to be scheduled), and on a loaded runner that can exceed a whole burn
        // (the burn of run 44078198367 lasted over two periods and was not preempted). So a
        // burn with no preemption waits for the first one, for as long as LATE_PREEMPT_NS: a
        // deadline that has passed is delivered within the stall of the host, and a stall of
        // a second would fail the run for other reasons.
        if late == 0 {
            let before = sys::thread_preempts(&me()).map_err(|_| "THREAD_STATE x7 failed")?;
            let begin = time::ticks_to_ns(time::now());
            let mut waited = 0;
            while waited < LATE_PREEMPT_NS {
                let now = sys::thread_preempts(&me()).map_err(|_| "THREAD_STATE x7 failed")?;
                waited = time::ticks_to_ns(time::now()) - begin;
                if now != before {
                    late = 1;
                    break;
                }
            }
            println!(
                "preempt late: the first preemption came {} ns after the burn (period {} ns, burn {} ns, preempted {})",
                waited,
                HELPER_PERIOD_NS.load(Relaxed),
                time::ticks_to_ns(elapsed2),
                late > 0
            );
        }
    }
    HELPER_STOP.store(1, Relaxed);
    while HELPER_DONE.load(Relaxed) == 0 {
        // A deadline that passed fires in the call itself.
        sys::timer_set(&timer, 0).map_err(|_| "timer_set failed")?;
        sys::yield_now().map_err(|_| "yield failed")?;
    }
    close(helper)?;
    close(timer)?;
    close(c)?;
    if one_cpu {
        check(
            late > 0,
            "a thread above init woken by a timer did not preempt it",
        )?;
    }
    // Under -icount the burns are the same instructions: the count is near
    // the timer's and the time of the second is above the first. Elsewhere
    // the host's time moves both.
    if under_icount() && one_cpu {
        check(
            count <= PREEMPTS + 2,
            "init was preempted far more often than the timer fired",
        )?;
        check(
            charged > pure,
            "the preemptions added nothing to the time of init",
        )?;
    }
    if under_icount() && count > 0 {
        let c_sw = charged.saturating_sub(pure) / count;
        C_SW.store(c_sw, Relaxed);
        println!(
            "preempt charge ticks: same-process one-cpu lower bound c_sw={c_sw} count={count} pure={pure} charged={charged}"
        );
    }
    Ok(())
}

/// The round trip of `normal_build_costs` through the code of rt on both
/// sides, as a client and a service make it: sys::send and the bytes of
/// its reply; sys::receive, a Writer for the reply and Token::reply. The
/// difference from the raw row is what rt costs on a round trip.
fn rt_round_trip() -> Result<u64, &'static str> {
    let s = channel(QUIET)?;
    let t = spawn(0, rt_echo_until_empty, s.raw().0, HIGH, Policy::Fifo)?;
    let empty = least(&mut || true)?;
    let mut buffer = [0; abi::MESSAGE_MAX];
    let row = least(&mut || {
        sys::send(&s, &COST_BYTES).is_ok_and(|reply| reply.bytes(&mut buffer) == COST_BYTES)
    });
    let stopped = sys::send(&s, &[]).is_ok();
    close(t)?;
    close(s)?;
    check(stopped, "the thread that replies through rt did not stop")?;
    Ok(row?.saturating_sub(empty))
}

/// As `echo_until_empty`, through the code of rt: receive, a Writer with
/// the request's bytes, reply.
extern "C" fn rt_echo_until_empty(h: u64) -> ! {
    let channel = Handle::<Channel>::borrowed(abi::Handle(h));
    while let Ok(sys::Received::Message {
        len, words, token, ..
    }) = sys::receive(&channel)
    {
        let mut reply = proto_wire::Writer::new();
        if reply.bytes(&abi::inline_bytes(&words)[..len]).is_err()
            || token.reply(reply.as_bytes()).is_err()
            || len == 0
        {
            break;
        }
    }
    sys::thread_exit()
}

/// The rows of `normal_build_costs`, in the order of its line, through
/// raw calls on channels `c` and `s`.
fn costs(c: abi::Handle, s: abi::Handle) -> Result<[u64; 5], &'static str> {
    let ok = |x: Regs| x[0] == 0;
    let mut notify = [0; 10];
    notify[..2].copy_from_slice(&[c.0, 1]);
    let mut request = [0; 10];
    request[..2].copy_from_slice(&[s.0, COST_BYTES.len() as u64]);
    request[2..].copy_from_slice(&abi::inline_words(&COST_BYTES));
    let empty = least(&mut || true)?;
    // SAFETY, for each raw call below: none of them runs code of the
    // program or uses its memory; the kernel changes x0-x9 alone.
    let rows = [
        least(&mut || unsafe { sys::raw::<0>([0; 10]) }[0] == Error::InvalidArgs.code()),
        least(&mut || ok(unsafe { sys::raw::<{ Call::ClockNow.number() }>([0; 10]) })),
        least(&mut || ok(unsafe { sys::raw::<{ Call::Yield.number() }>([0; 10]) })),
        least(&mut || {
            ok(unsafe { sys::raw::<{ Call::Notify.number() }>(notify) })
                && receive_x0_to_x11(c, abi::NO_WAIT, 0, 0)[0] == 0
        }),
        least(&mut || ok(unsafe { sys::raw::<{ Call::Send.number() }>(request) })),
    ];
    let mut costs = [0; 5];
    for (cost, row) in costs.iter_mut().zip(rows) {
        *cost = row?.saturating_sub(empty);
    }
    Ok(costs)
}

/// The least counter ticks of COST_ROUNDS rounds of `round`, which says
/// whether its calls did as they must.
fn least(round: &mut dyn FnMut() -> bool) -> Result<u64, &'static str> {
    let mut least = u64::MAX;
    for _ in 0..COST_ROUNDS {
        let start = time::now();
        let ok = round();
        let took = time::now() - start;
        check(ok, "a call of the measured rounds failed")?;
        least = least.min(took);
    }
    Ok(least)
}

/// Replies to each request on channel `h` with its bytes, until a request
/// with none, and ends; raw calls on both sides of the round trip. The
/// reply takes the request's registers as they came: x1, its length with
/// no handles and without the level the kernel tells in bits 32-37 (which
/// `reply` refuses), and its bytes in x2-x9, with the token from x11.
extern "C" fn echo_until_empty(h: u64) -> ! {
    loop {
        let x = receive_x0_to_x11(abi::Handle(h), 0, 0, 0);
        if x[0] != 0 {
            break;
        }
        let x1 = x[1] & !(abi::LEVEL_BITS << abi::LEVEL_SHIFT);
        let reply = [x[11], x1, x[2], x[3], x[4], x[5], x[6], x[7], x[8], x[9]];
        // SAFETY: reply runs no code of the program and uses none of its
        // memory for a reply of at most 64 bytes.
        let replied = unsafe { sys::raw::<{ Call::Reply.number() }>(reply) };
        if x1 == 0 || replied[0] != 0 {
            break;
        }
    }
    sys::thread_exit()
}

/// Process control at EL0, with raw register checks and the typed rt call.
fn process_control_checks_its_arguments() -> Outcome {
    const N: u16 = Call::ProcessControl.number();
    let p = child(20)?;
    let weak = copy(&p, Rights::NONE)?;
    let resource = abi::INIT_RESOURCE.0;
    let gone = closed_handle()?;
    let result = (|| {
        for (args, error) in [
            ([gone, 2, 64], Error::InvalidArgs),
            ([gone, 0, 64], Error::InvalidArgs),
            ([gone, 0, 0], Error::BadHandle),
            ([resource, 0, 0], Error::WrongType),
            ([weak.raw().0, 0, 0], Error::AccessDenied),
        ] {
            check(
                x0_alone::<N>(&args, error.code()),
                "process control changed an error register or check order",
            )?;
        }
        for suspend in [true, true, false, false] {
            check(
                sys::process_control(&p, suspend, 0).is_ok(),
                "typed process control failed",
            )?;
        }
        check(sys::process_kill(&p).is_ok(), "control target did not end")?;
        for action in 0..=1 {
            check(
                x0_alone::<N>(&[p.raw().0, action, 0], Error::BadState.code()),
                "a dead process accepted process control",
            )?;
        }
        Ok(())
    })();
    close(weak)?;
    close(p)?;
    result
}

/// The turns of the loop of `overrun_worker`: about 12 500 ticks under -icount.
const OVERRUN_SPINS: u32 = 6_000;
/// The handle of the worker, and the two budgets it works under (raw values).
static OVERRUN_HANDLES: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
/// Per run of the loop: the counter ticks it took, the time x5 grew by and the
/// count x7 grew by; then 1 when the rebind failed.
static OVERRUN_READ: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

/// The loop of the worker, twice: the second time under the budget of 50 us,
/// which runs out inside the loop. Each time it reads its own time (x5), its
/// count (x7) and the counter before and after.
extern "C" fn overrun_worker(_: u64) -> ! {
    let me = Handle::<Thread>::borrowed(abi::Handle(OVERRUN_HANDLES[0].load(Relaxed)));
    for run in 0..2 {
        if run == 1 {
            let old = Handle::<rt::handle::Budget>::borrowed(abi::Handle(
                OVERRUN_HANDLES[1].load(Relaxed),
            ));
            let new = Handle::<rt::handle::Budget>::borrowed(abi::Handle(
                OVERRUN_HANDLES[2].load(Relaxed),
            ));
            if sys::thread_rebind_budget(&me, &new, &old).is_err() {
                OVERRUN_READ[6].store(1, Relaxed);
            }
        }
        let Ok((ran, preempts)) = sys::thread_ran_preempts(&me) else {
            OVERRUN_READ[6].store(1, Relaxed);
            break;
        };
        let began = time::now();
        for i in 0..OVERRUN_SPINS {
            core::hint::black_box(i);
        }
        let wall = time::now() - began;
        let Ok((ran_after, preempts_after)) = sys::thread_ran_preempts(&me) else {
            OVERRUN_READ[6].store(1, Relaxed);
            break;
        };
        OVERRUN_READ[run * 3].store(wall, Relaxed);
        OVERRUN_READ[run * 3 + 1].store(ran_after - ran, Relaxed);
        OVERRUN_READ[run * 3 + 2].store(preempts_after - preempts, Relaxed);
    }
    sys::thread_exit()
}

/// The helper above the worker: it waits for the notification of the overrun
/// of the worker's budget, takes it and ends.
extern "C" fn overrun_helper(channel: u64) -> ! {
    let _ = receive_x0_to_x11(abi::Handle(channel), 0, 0, 0);
    HELPER_DONE.store(1, Relaxed);
    sys::thread_exit()
}

/// The most the thread's time may grow in the episode of the overrun test,
/// whatever the kernel: two preemptions at about 95 ticks each, with room.
const OVERRUN_RAN_MAX: u64 = 300;

/// A budget that runs out in the middle of a loop of EL0 costs the thread
/// no time for the entries it caused (spec 8, stafeto#498). The worker, at 40
/// with a budget and a place for its notifications, runs one loop under a
/// budget of 1 ms for each 5 ms, and one under 50 us, which runs out inside
/// the loop: the timer enters the kernel, the budget falls to its low level,
/// the event posts the overrun to the helper at 50, which runs and waits, and
/// the worker goes on. The time of the second loop is above the first by at
/// most `OVERRUN_RAN_MAX` (a fixed bound: the saves and restores of the
/// registers), the wall time by at least 1 000 ticks (the episode took place),
/// the overrun count of the second budget is 1 and x7 grew by 1, and the
/// time grew by no more than an eighth of the wall time. Under -icount
/// on one CPU; elsewhere the numbers mean little and the test checks only that
/// the calls work. Prints `overrun charge ticks:` under -icount.
fn a_budget_overrun_adds_no_entry_time_to_the_thread() -> Outcome {
    reset_marks();
    HELPER_DONE.store(0, Relaxed);
    for m in &OVERRUN_READ {
        m.store(0, Relaxed);
    }
    let c = channel(QUIET)?;
    let notice = copy(&c, Rights::NOTIFY)?;
    let first = sys::budget_create_with_notice(&resource(), 0, 1_000_000, 5_000_000, 32, &notice)
        .map_err(|_| "budget_create failed")?;
    let second = sys::budget_create_with_notice(&resource(), 0, 50_000, 5_000_000, 32, &notice)
        .map_err(|_| "budget_create failed")?;
    let helper = spawn(1, overrun_helper, c.raw().0, 50, Policy::Fifo)?;
    let worker = thread(0, overrun_worker, 0, 40, Policy::Fifo)?;
    OVERRUN_HANDLES[0].store(worker.raw().0, Relaxed);
    OVERRUN_HANDLES[1].store(first.raw().0, Relaxed);
    OVERRUN_HANDLES[2].store(second.raw().0, Relaxed);
    sys::thread_bind_budget(&worker, &first).map_err(|_| "thread_bind_budget failed")?;
    // The worker runs at once, above init, and ends.
    sys::thread_start(&worker).map_err(|_| "thread_start failed")?;
    let overruns = sys::budget_info(&second).map(|i| i.overruns);
    let overruns_first = sys::budget_info(&first).map(|i| i.overruns);
    // Whatever happened, the helper ends.
    if HELPER_DONE.load(Relaxed) == 0 {
        sys::notify(&notice, 1).map_err(|_| "notify failed")?;
        let_run()?;
    }
    close(helper)?;
    close(worker)?;
    close(first)?;
    close(second)?;
    close(notice)?;
    close(c)?;
    check(
        OVERRUN_READ[6].load(Relaxed) == 0,
        "the worker could not rebind its budget or read its time",
    )?;
    let read = |i: usize| OVERRUN_READ[i].load(Relaxed);
    let (wall1, ran1, p1, wall2, ran2, p2) = (read(0), read(1), read(2), read(3), read(4), read(5));
    check(ran1 > 0 && ran2 > 0, "the worker's loops took no time")?;
    if !under_icount() || sys::cpu_info(0).map_err(|_| "CPU info failed")?.cpus != 1 {
        return Ok(());
    }
    let wall = wall2.saturating_sub(wall1);
    let ran = ran2.saturating_sub(ran1);
    let preempts = p2.wrapping_sub(p1);
    println!("overrun charge ticks: wall={wall} ran={ran} preempts={preempts}");
    check(
        overruns == Ok(1) && overruns_first == Ok(0),
        "the second budget did not run out exactly once, or the first did",
    )?;
    check(
        wall >= 1_000,
        "the loop with the overrun was not longer on the wall",
    )?;
    check(
        p1 == 0 && preempts == 1,
        "the overrun was not counted as one preemption",
    )?;
    // The bound is fixed and holds for any kernel under test: the episode
    // holds one preemption, by the budget's end, at about the registers'
    // save and restore (95 ticks under -icount), and the entries of the
    // kernel are the system's. A kernel that charges them takes the episode
    // well above this bound.
    check(
        C_SW.load(Relaxed) > 0,
        "the preemption test measured no cost of a preemption before the overrun test",
    )?;
    check(
        ran <= OVERRUN_RAN_MAX,
        "the entries of the overrun were charged to the thread",
    )?;
    // The share of the thread's time in the episode is at most an eighth of
    // the episode's wall time, which the registers' save and restore take
    // and the entries of the kernel do not.
    check(
        ran <= wall / 8,
        "more than an eighth of the overrun's time was charged to the thread",
    )
}
