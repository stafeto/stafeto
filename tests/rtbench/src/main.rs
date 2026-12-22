// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Fixed-duration RTOS primitive throughput and periodic wakeup latency.
//! The workloads follow Thread-Metric and Zyclictest's measurement patterns.
//! It runs as init (QEMU), or as a client of init beside the console's
//! driver, which shows its lines (Apple VZ, where the kernel has no port):
//! the same layout of stacks and message buffers either way
//! (rt::loader).

#![no_std]
#![no_main]

use abi::{Policy, Source};
use core::hint::black_box;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use rt::handle::{Channel, Process, Resource, Thread};
use rt::{Handle, Stack, println, sys, time};

rt::entry!(main);

const SECOND: u64 = 1_000_000_000;
const PERIOD: u64 = 1_000_000;
const SAMPLES: usize = 1000;
const MAIN_PRIORITY: u8 = 20;
const HIGH_PRIORITY: u8 = 30;
const LOW_PRIORITY: u8 = 5;
const PAGE: usize = 4096;

static STACKS: [Stack<16384>; 4] = [const { Stack::new() }; 4];
static RUN: AtomicBool = AtomicBool::new(false);
static COUNT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

fn spawn(
    process: &Handle<Process>,
    slot: usize,
    entry: extern "C" fn(u64) -> !,
    arg: u64,
    priority: u8,
) -> Handle<Thread> {
    // SAFETY: each worker gets its own stack and message-buffer page;
    // a phase waits for every worker to exit before reusing its stack.
    let thread = unsafe {
        sys::thread_create(
            process,
            entry,
            STACKS[slot].top(),
            arg,
            priority,
            Policy::Fifo,
            abi::INIT_MSGBUF as usize + (slot + 1) * PAGE,
        )
    }
    .expect("create benchmark thread");
    sys::thread_start(&thread).expect("start benchmark thread");
    thread
}

fn finish_workers(me: &Handle<Thread>) {
    RUN.store(false, Ordering::Release);
    sys::thread_set_priority(me, 1, Policy::Fifo).expect("let workers finish");
    sys::thread_set_priority(me, MAIN_PRIORITY, Policy::Fifo).expect("restore benchmark priority");
}

extern "C" fn cooperative_worker(slot: u64) -> ! {
    let counter = &COUNT[slot as usize];
    while RUN.load(Ordering::Acquire) {
        counter.fetch_add(1, Ordering::Relaxed);
        sys::yield_now().expect("cooperative yield");
    }
    sys::thread_exit()
}

extern "C" fn notification_worker(raw: u64) -> ! {
    let channel = Handle::<Channel>::borrowed(abi::Handle(raw));
    loop {
        match sys::receive(&channel).expect("notification receive") {
            sys::Received::Notification { .. } => {
                if !RUN.load(Ordering::Acquire) {
                    break;
                }
                COUNT[0].fetch_add(1, Ordering::Relaxed);
            }
            _ => panic!("unexpected notification workload message"),
        }
    }
    sys::thread_exit()
}

extern "C" fn message_worker(raw: u64) -> ! {
    let channel = Handle::<Channel>::borrowed(abi::Handle(raw));
    loop {
        match sys::receive(&channel).expect("message receive") {
            sys::Received::Message { token, .. } => {
                token.reply(b"ok").expect("message reply");
                if !RUN.load(Ordering::Acquire) {
                    break;
                }
            }
            _ => panic!("unexpected message workload notification"),
        }
    }
    sys::thread_exit()
}

extern "C" fn load_worker(_: u64) -> ! {
    let mut value = 1u64;
    while RUN.load(Ordering::Acquire) {
        for _ in 0..1024 {
            value = black_box(value.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
    }
    black_box(value);
    sys::thread_exit()
}

fn baseline() {
    let start = now_ns();
    let deadline = start + SECOND;
    let mut ops = 0u64;
    let mut value = 1u64;
    while now_ns() < deadline {
        for _ in 0..1024 {
            value = black_box(value.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
        ops += 1024;
    }
    black_box(value);
    println!("RTBENCH baseline ops={} ns={}", ops, now_ns() - start);
}

fn cooperative(process: &Handle<Process>, me: &Handle<Thread>) {
    for count in &COUNT {
        count.store(0, Ordering::Relaxed);
    }
    RUN.store(true, Ordering::Release);
    let workers = core::array::from_fn::<_, 4, _>(|slot| {
        spawn(
            process,
            slot,
            cooperative_worker,
            slot as u64,
            MAIN_PRIORITY,
        )
    });
    let start = now_ns();
    let deadline = start + SECOND;
    let mut own = 0u64;
    while now_ns() < deadline {
        own += 1;
        sys::yield_now().expect("main cooperative yield");
    }
    let elapsed = now_ns() - start;
    finish_workers(me);
    let total = own + COUNT.iter().map(|n| n.load(Ordering::Relaxed)).sum::<u64>();
    let smallest = COUNT
        .iter()
        .map(|n| n.load(Ordering::Relaxed))
        .min()
        .unwrap()
        .min(own);
    let largest = COUNT
        .iter()
        .map(|n| n.load(Ordering::Relaxed))
        .max()
        .unwrap()
        .max(own);
    drop(workers);
    println!(
        "RTBENCH cooperative ops={} ns={} min={} max={}",
        total, elapsed, smallest, largest
    );
}

fn preemptive(process: &Handle<Process>, me: &Handle<Thread>) {
    let channel = sys::channel_create(HIGH_PRIORITY).expect("preemption channel");
    COUNT[0].store(0, Ordering::Relaxed);
    RUN.store(true, Ordering::Release);
    let worker = spawn(
        process,
        0,
        notification_worker,
        channel.raw().0,
        HIGH_PRIORITY,
    );
    let start = now_ns();
    let deadline = start + SECOND;
    let mut ops = 0u64;
    while now_ns() < deadline {
        sys::notify(&channel, 1).expect("notify higher priority thread");
        ops += 1;
    }
    let elapsed = now_ns() - start;
    RUN.store(false, Ordering::Release);
    sys::notify(&channel, 1).expect("stop notification worker");
    finish_workers(me);
    let handled = COUNT[0].load(Ordering::Relaxed);
    drop(worker);
    println!(
        "RTBENCH preemptive ops={} ns={} handled={}",
        ops, elapsed, handled
    );
}

fn messages(process: &Handle<Process>, me: &Handle<Thread>) {
    let channel = sys::channel_create(HIGH_PRIORITY).expect("message channel");
    RUN.store(true, Ordering::Release);
    let worker = spawn(process, 0, message_worker, channel.raw().0, HIGH_PRIORITY);
    let start = now_ns();
    let deadline = start + SECOND;
    let mut ops = 0u64;
    while now_ns() < deadline {
        let reply = sys::send(&channel, b"ping").expect("message round trip");
        assert_eq!(reply.len, 2);
        ops += 1;
    }
    let elapsed = now_ns() - start;
    RUN.store(false, Ordering::Release);
    sys::send(&channel, b"stop").expect("stop message worker");
    finish_workers(me);
    drop(worker);
    println!("RTBENCH messages ops={} ns={}", ops, elapsed);
}

fn allocation() {
    let start = now_ns();
    let deadline = start + SECOND;
    let mut ops = 0u64;
    while now_ns() < deadline {
        let object = sys::mem_create(PAGE as u64).expect("allocate memory object");
        drop(object);
        ops += 1;
    }
    println!("RTBENCH allocation ops={} ns={}", ops, now_ns() - start);
}

/// Where the lazy object of `lazy_touch` is shown (free in the address space of init).
const LAZY_WINDOW: usize = 0x40_0000_0000;
const LAZY_PAGES: usize = 1024;

fn ticks_ns(ticks: u64) -> u64 {
    time::ticks_to_ns(ticks)
}

/// The cost of the first touch of a lazy page (`MEM_LAZY`): a store to each of 1024 pages with no
/// frame (the fault takes the frame and the quota pays), against a store to each of 1024 pages
/// whose frames `mem_commit` took before (no fault), timed in batches of 16 stores because one
/// counter tick is 41 ns, and against one `mem_commit` call for one page. Each sample is one
/// counter read before and after.
fn lazy_touch(process: &Handle<Process>) {
    let bytes = (LAZY_PAGES * PAGE) as u64;
    let setup = || -> Result<_, abi::Error> {
        let cold = sys::mem_create_lazy(bytes)?;
        sys::mem_map(
            process,
            &cold,
            0,
            bytes,
            LAZY_WINDOW,
            abi::Access::ReadWrite,
        )?;
        let warm = sys::mem_create_lazy(bytes)?;
        sys::mem_map(
            process,
            &warm,
            0,
            bytes,
            LAZY_WINDOW + LAZY_PAGES * PAGE,
            abi::Access::ReadWrite,
        )?;
        Ok((cold, warm))
    };
    let Ok((cold, warm)) = setup() else {
        println!("RTBENCH lazy_touch unavailable");
        return;
    };
    let mut touch = [0u64; LAZY_PAGES];
    for (page, slot) in touch.iter_mut().enumerate() {
        let address = (LAZY_WINDOW + page * PAGE) as *mut u8;
        let begin = time::now();
        unsafe { address.write_volatile(1) };
        *slot = time::now().saturating_sub(begin);
    }
    touch.sort_unstable();
    let mut commit = [0u64; LAZY_PAGES];
    for (page, slot) in commit.iter_mut().enumerate() {
        let begin = time::now();
        sys::mem_commit(&warm, (page * PAGE) as u64, PAGE as u64).expect("commit one page");
        *slot = time::now().saturating_sub(begin);
    }
    commit.sort_unstable();
    const BATCH: usize = 16;
    let mut batches = [0u64; LAZY_PAGES / BATCH];
    for (index, slot) in batches.iter_mut().enumerate() {
        let begin = time::now();
        for page in index * BATCH..(index + 1) * BATCH {
            let address = (LAZY_WINDOW + (LAZY_PAGES + page) * PAGE) as *mut u8;
            unsafe { address.write_volatile(1) };
        }
        *slot = time::now().saturating_sub(begin);
    }
    batches.sort_unstable();
    println!(
        "RTBENCH lazy_touch n={} p50ns={} p99ns={} maxns={} commit_p50ns={} commit_maxns={} \
         warm_batch{}_p50ns={} warm_batch{}_maxns={}",
        LAZY_PAGES,
        ticks_ns(touch[LAZY_PAGES / 2]),
        ticks_ns(touch[LAZY_PAGES * 99 / 100]),
        ticks_ns(touch[LAZY_PAGES - 1]),
        ticks_ns(commit[LAZY_PAGES / 2]),
        ticks_ns(commit[LAZY_PAGES - 1]),
        BATCH,
        ticks_ns(batches[batches.len() / 2]),
        BATCH,
        ticks_ns(batches[batches.len() - 1]),
    );
    drop(cold);
    drop(warm);
}

fn synchronization() {
    let channel = sys::channel_create(MAIN_PRIORITY).expect("synchronization channel");
    let start = now_ns();
    let deadline = start + SECOND;
    let mut ops = 0u64;
    while now_ns() < deadline {
        sys::notify(&channel, 1).expect("signal self");
        assert!(matches!(
            sys::receive(&channel).expect("take self notification"),
            sys::Received::Notification {
                source: Source::Unlabeled,
                bits: 1,
                ..
            }
        ));
        ops += 1;
    }
    println!(
        "RTBENCH synchronization ops={} ns={}",
        ops,
        now_ns() - start
    );
}

fn percentile(histogram: &[u32], rank: usize) -> usize {
    let mut total = 0usize;
    for (bucket, count) in histogram.iter().enumerate() {
        total += *count as usize;
        if total >= rank {
            return bucket;
        }
    }
    histogram.len() - 1
}

fn timer_wakeup(process: &Handle<Process>, me: &Handle<Thread>, load: bool) {
    let channel = sys::channel_create(MAIN_PRIORITY).expect("timer channel");
    let timer = sys::timer_create(&channel, MAIN_PRIORITY).expect("periodic timer");
    let worker = if load {
        RUN.store(true, Ordering::Release);
        Some(spawn(process, 0, load_worker, 0, LOW_PRIORITY))
    } else {
        None
    };
    let mut histogram = [0u32; 4097];
    let mut maximum = 0u64;
    let mut missed = 0u64;
    let mut deadline = now_ns() + PERIOD;
    for _ in 0..SAMPLES {
        sys::timer_set(&timer, deadline).expect("arm periodic timer");
        let received = sys::receive(&channel).expect("wait for periodic timer");
        assert!(matches!(
            received,
            sys::Received::Notification {
                source: Source::Timer,
                ..
            }
        ));
        let late = now_ns().saturating_sub(deadline);
        maximum = maximum.max(late);
        histogram[(late / 1000).min(4096) as usize] += 1;
        missed += late / PERIOD;
        deadline += (late / PERIOD + 1) * PERIOD;
    }
    if load {
        finish_workers(me);
    }
    drop(worker);
    let name = if load { "timer_load" } else { "timer_idle" };
    println!(
        "RTBENCH {} n={} p50us={} p99us={} maxns={} missed={}",
        name,
        SAMPLES,
        percentile(&histogram, SAMPLES.div_ceil(2)),
        percentile(&histogram, SAMPLES * 99 / 100),
        maximum,
        missed
    );
}

extern "C" fn parked_worker(raw: u64) -> ! {
    let channel = Handle::<Channel>::borrowed(abi::Handle(raw));
    // Waits for the stop notification; a level change meanwhile is what the caller measures.
    let _ = sys::receive(&channel);
    sys::thread_exit()
}

/// The buckets of the histogram of the cost of a change of level: 100 ns each, up to 102 us (a
/// call that takes longer is counted in the last bucket, and the longest is told by itself).
const PRIORITY_BUCKETS: usize = 1024;

/// The cost of one `thread_set_priority`, the call `rt::lend` makes when the highest level of the
/// work queued for a thread changes: the call alternates the level of `target` between two values
/// below the benchmark's own, and each call is timed with the counter. The histogram is the
/// caller's, and the longest call is the result.
fn priority_samples(
    target: &Handle<Thread>,
    low: u8,
    high: u8,
    histogram: &mut [u32; PRIORITY_BUCKETS],
) -> u64 {
    histogram.fill(0);
    let mut maximum = 0u64;
    for round in 0..SAMPLES {
        let level = if round % 2 == 0 { high } else { low };
        let begin = time::now();
        sys::thread_set_priority(target, level, Policy::Fifo).expect("change the level");
        let took = time::ticks_to_ns(time::now().saturating_sub(begin));
        maximum = maximum.max(took);
        histogram[((took / 100) as usize).min(PRIORITY_BUCKETS - 1)] += 1;
    }
    maximum
}

fn priority_row(name: &str, histogram: &[u32; PRIORITY_BUCKETS], maximum: u64) {
    println!(
        "RTBENCH {} n={} p50ns={} p99ns={} maxns={}",
        name,
        SAMPLES,
        percentile(histogram, SAMPLES.div_ceil(2)) * 100,
        percentile(histogram, SAMPLES * 99 / 100) * 100,
        maximum
    );
}

/// The two rows of the cost of a change of level: of the benchmark's own thread, and of a thread
/// that stands on another CPU (when there is one).
fn priority(process: &Handle<Process>, me: &Handle<Thread>) {
    let mut histogram = [0u32; PRIORITY_BUCKETS];
    // The thread's own level, between two values below the benchmark's level, then back.
    let maximum = priority_samples(me, MAIN_PRIORITY - 2, MAIN_PRIORITY - 1, &mut histogram);
    sys::thread_set_priority(me, MAIN_PRIORITY, Policy::Fifo).expect("restore benchmark priority");
    priority_row("priority_self", &histogram, maximum);
    // A thread parked on CPU 1 (the CPU `cpu` 2 names): the call that moves it is the command of
    // the kernel to the other CPU.
    let channel = sys::channel_create(LOW_PRIORITY).expect("parked thread channel");
    // SAFETY: slot 0 is free between the phases, and its message buffer page is the benchmark's.
    let parked = unsafe {
        sys::thread_create_on(
            process,
            parked_worker,
            STACKS[0].top(),
            channel.raw().0,
            LOW_PRIORITY,
            Policy::Fifo,
            abi::INIT_MSGBUF as usize + PAGE,
            None,
            2,
        )
    };
    let Ok(parked) = parked else {
        println!("RTBENCH priority_other unavailable");
        return;
    };
    sys::thread_start(&parked).expect("start the parked thread");
    // Let it reach its receive on the other CPU.
    let wait_until = now_ns() + 10_000_000;
    while now_ns() < wait_until {
        sys::yield_now().expect("let the parked thread run");
    }
    let maximum = priority_samples(&parked, LOW_PRIORITY + 1, LOW_PRIORITY + 2, &mut histogram);
    priority_row("priority_other", &histogram, maximum);
    sys::notify(&channel, 1).expect("stop the parked thread");
    finish_workers(me);
    drop(parked);
}

fn main(_: u64) -> u64 {
    let (process, me, child) = match rt::init_handles() {
        Some(init) => {
            rt::console::set(init.resource);
            (init.process, init.thread, false)
        }
        None => {
            let mut start = rt::startup().expect("benchmark start data");
            if let Ok(console) = start.take::<Resource>("console") {
                rt::console::set(console);
            }
            (start.process, start.thread, true)
        }
    };
    sys::thread_set_priority(&me, MAIN_PRIORITY, Policy::Fifo).expect("set benchmark priority");
    println!("RTBENCH START hz={}", time::frequency());
    baseline();
    cooperative(&process, &me);
    preemptive(&process, &me);
    messages(&process, &me);
    synchronization();
    allocation();
    lazy_touch(&process);
    timer_wakeup(&process, &me, false);
    timer_wakeup(&process, &me, true);
    priority(&process, &me);
    println!("RTBENCH DONE");
    if child {
        return 0;
    }
    loop {
        sys::yield_now().expect("wait for benchmark host");
    }
}
