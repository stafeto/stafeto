// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The calls, the registers and the loop of the service (`main.rs`).

#[cfg(feature = "model")]
extern crate alloc;

use abi::{Rights, Source};
use bthci::bringup::{Bringup, RUN_NS, Todo};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use proto_init::ServiceArgs;
use proto_radio::{NAME, RAISE, VERSION};
use proto_wire::{Header, Reader, Status, Writer};
use rt::handle::{Channel, Resource, Timer};
use rt::sys::Received;
use rt::{Handle, sys, time};

rt::entry!(main);

const FAILED: u64 = 1;
/// The level of the service, its threads' channel and its timer.
const LEVEL: u8 = levels::BTHCI.level;
/// The level of the thread that asks for the power, which only waits.
const ASKER_LEVEL: u8 = LEVEL - 1;
const TIMER_LABEL: u64 = 1 << 34;
/// What the asker tells: the session answers, the power is up, or neither.
const CONNECTED: u64 = 1;
const RAISED: u64 = 2;
const REFUSED: u64 = 4;
/// A method the power service does not have: its answer says that it serves.
const ASK_NOTHING: u16 = 0x7fff;

#[cfg(not(feature = "model"))]
mod port {
    use abi::Access;
    use rt::handle::Memory;
    use rt::{mmio, sys};
    use uart16550::Bus;

    const AT: usize = 0x11_0000_0000;
    const PAGE: u64 = 4096;

    pub struct Registers;

    impl Bus for Registers {
        fn read(&mut self, reg: usize) -> u32 {
            // SAFETY: the page is mapped as device memory and holds every register.
            unsafe { mmio::read32(AT + 4 * reg) }
        }

        fn write(&mut self, reg: usize, value: u32) {
            // SAFETY: as in `read`.
            unsafe { mmio::write32(AT + 4 * reg, value) }
        }
    }

    pub fn map(s: &rt::startup::Startup, got: &mut rt::service::Registered) -> bool {
        got.take::<Memory>("uart").is_ok_and(|window| {
            sys::mem_map(&s.process, &window, 0, PAGE, AT, Access::ReadWrite).is_ok()
        })
    }
}
#[cfg(not(feature = "model"))]
type Device = port::Registers;
#[cfg(feature = "model")]
type Device = bthci::chip::Chip;

#[cfg(feature = "model")]
const KIND: bthci::chip::Kind = if cfg!(feature = "model-silent") {
    bthci::chip::Kind::Silent
} else if cfg!(feature = "model-rubbish") {
    bthci::chip::Kind::Rubbish
} else {
    bthci::chip::Kind::Answers
};
/// How often the model of the chip is moved on and its line looked at.
#[cfg(feature = "model")]
const MODEL_NS: u64 = 500_000;

#[cfg(feature = "model")]
#[global_allocator]
static HEAP: model_heap::Heap = model_heap::Heap::new();

/// The memory of the model's queues: taken from a fixed array and never given back.
#[cfg(feature = "model")]
mod model_heap {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    const LEN: usize = 64 * 1024;

    #[repr(align(16))]
    struct Bytes(UnsafeCell<[u8; LEN]>);

    pub struct Heap {
        bytes: Bytes,
        used: AtomicUsize,
    }

    // SAFETY: each byte is given once, and the model is used by one thread.
    unsafe impl Sync for Heap {}

    impl Heap {
        pub const fn new() -> Heap {
            Heap {
                bytes: Bytes(UnsafeCell::new([0; LEN])),
                used: AtomicUsize::new(0),
            }
        }
    }

    // SAFETY: a block is aligned, lies in the array and is given once.
    unsafe impl GlobalAlloc for Heap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let at = self.used.load(Relaxed).next_multiple_of(layout.align());
            if layout.align() > 16 || at + layout.size() > LEN {
                return core::ptr::null_mut();
            }
            self.used.store(at + layout.size(), Relaxed);
            // SAFETY: the block ends inside the array.
            unsafe { self.bytes.0.get().cast::<u8>().add(at) }
        }

        unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
    }
}

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

/// The handles of the asker, as raw numbers: init's channel, the channel it tells the main
/// thread on and the channel it is told to go on.
static PARENT: AtomicU64 = AtomicU64::new(0);
static TELL: AtomicU64 = AtomicU64::new(0);
static GO: AtomicU64 = AtomicU64::new(0);

static STACK: rt::GuardedStack<{ 16 * 1024 }> = rt::GuardedStack::new();
const BUFFER: usize = abi::INIT_MSGBUF as usize + 4096;

/// A handle another part of the program owns.
fn borrowed(word: &AtomicU64) -> core::mem::ManuallyDrop<Handle<Channel>> {
    Handle::borrowed(abi::Handle(word.load(Relaxed)))
}

/// `method` of the power service through `session`, and the status of its answer.
fn ask(session: &Handle<Channel>, method: u16) -> Option<Status> {
    let mut w = Writer::new();
    w.bytes(&Header::new(method, VERSION).bytes()).ok()?;
    let reply = sys::send(session, w.as_bytes()).ok()?;
    let mut buffer = [0; abi::MESSAGE_MAX];
    let mut r = Reader::new(reply.bytes(&mut buffer));
    Some(Status::from_code(r.u32().ok()?))
}

/// The asker: it waits for the power service in the place of the loop, which keeps its times.
/// The session it opens lasts as long as the process.
extern "C" fn asker(_: u64) -> ! {
    let (parent, tell, go) = (borrowed(&PARENT), borrowed(&TELL), borrowed(&GO));
    let session = rt::service::connect(&parent, NAME).ok();
    let serves = session.as_ref().and_then(|s| ask(s, ASK_NOTHING));
    match (session, serves) {
        (Some(session), Some(_)) => {
            let _ = sys::notify(&tell, CONNECTED);
            if sys::receive(&go).is_ok() {
                let up = ask(&session, RAISE) == Some(Status::Ok);
                let _ = sys::notify(&tell, if up { RAISED } else { REFUSED });
            }
            // The session is held until the process ends.
            loop {
                let _ = sys::receive(&go);
            }
        }
        _ => {
            let _ = sys::notify(&tell, REFUSED);
            loop {
                let _ = sys::receive(&go);
            }
        }
    }
}

fn start_asker(s: &rt::startup::Startup) -> bool {
    let Ok(stack) = STACK.guard(&s.process) else {
        return false;
    };
    // SAFETY: the stack and the page of the message buffer are the thread's alone and live as
    // long as the process.
    let thread = unsafe {
        sys::thread_create(
            &s.process,
            asker,
            stack,
            0,
            ASKER_LEVEL,
            abi::Policy::Fifo,
            BUFFER,
        )
    };
    thread.is_ok_and(|thread| sys::thread_start(&thread).is_ok())
}

fn say(args: core::fmt::Arguments<'_>) {
    rt::println!("{args}");
}

fn main(_: u64) -> u64 {
    let Ok(mut s) = rt::startup() else {
        return FAILED;
    };
    if let Ok(console) = s.take::<Resource>("console") {
        rt::console::set(console);
    }
    let budget = rt::budget::take(&mut s, rt::budget::SERVE);
    let Ok(args) = ServiceArgs::read(s.args()) else {
        return FAILED;
    };
    let _ = args;
    let Ok(channel) = sys::channel_create(LEVEL) else {
        return FAILED;
    };
    #[cfg_attr(feature = "model", allow(unused_variables, unused_mut))]
    let Ok(mut got) = rt::service::register(&s.parent, &channel) else {
        return FAILED;
    };
    if rt::budget::bind("bthci", rt::budget::SERVE, budget, &s.thread).is_err() {
        return FAILED;
    }
    #[cfg(not(feature = "model"))]
    let (device, irq) = {
        let irq = got.take::<rt::handle::Interrupt>("irq");
        let (true, Ok(irq)) = (port::map(&s, &mut got), irq) else {
            rt::println!("bthci: FAILED: no port");
            return FAILED;
        };
        (port::Registers, irq)
    };
    #[cfg(feature = "model")]
    let device = bthci::chip::Chip::new(KIND);
    let timer = sys::handle_label(&channel, Rights::RECEIVE, TIMER_LABEL, LEVEL)
        .and_then(|view| sys::timer_create(&view, LEVEL));
    let (Ok(timer), Ok(go)) = (timer, sys::channel_create(ASKER_LEVEL)) else {
        return FAILED;
    };
    PARENT.store(s.parent.raw().0, Relaxed);
    TELL.store(channel.raw().0, Relaxed);
    GO.store(go.raw().0, Relaxed);
    if !start_asker(&s) {
        return FAILED;
    }
    let mut run = Run {
        machine: Bringup::new(device),
        channel,
        timer,
        go,
        #[cfg(not(feature = "model"))]
        irq,
        #[cfg(feature = "model")]
        open: false,
        #[cfg(feature = "model")]
        moved: now_ns(),
    };
    let ok = run.run();
    if !ok && cfg!(feature = "break-bt-kept") {
        loop {
            let _ = sys::receive(&run.channel);
        }
    }
    // The end of the process closes the session of the power: `BT_ON` falls.
    if ok { 0 } else { FAILED }
}

struct Run {
    machine: Bringup<Device>,
    channel: Handle<Channel>,
    timer: Handle<Timer>,
    go: Handle<Channel>,
    #[cfg(not(feature = "model"))]
    irq: Handle<rt::handle::Interrupt>,
    /// The model's line is open, and the time the model was moved to.
    #[cfg(feature = "model")]
    open: bool,
    #[cfg(feature = "model")]
    moved: u64,
}

impl Run {
    fn ack(&mut self) {
        #[cfg(not(feature = "model"))]
        let _ = sys::irq_ack(&self.irq);
        #[cfg(feature = "model")]
        {
            self.open = true;
        }
    }

    /// Moves the model's chip to `now` and serves its line, when it is up and open.
    #[cfg(feature = "model")]
    fn model(&mut self, now: u64) -> Todo {
        self.machine.port().bus().advance(now - self.moved);
        self.moved = now;
        if self.open && self.machine.port().bus().port.irq() {
            self.open = false;
            return self.machine.interrupt(now, &mut say);
        }
        Todo::default()
    }

    /// Does what `todo` asks; Some once the start is over.
    fn follow(&mut self, todo: Todo) -> Option<bool> {
        if todo.raise {
            let _ = sys::notify(&self.go, 1);
        }
        if todo.ack {
            self.ack();
        }
        todo.done
    }

    fn run(&mut self) -> bool {
        // The wait for the power service to serve counts against the whole start.
        let until = now_ns().saturating_add(RUN_NS);
        let mut started = false;
        loop {
            let now = now_ns();
            let next = self.machine.next(now).unwrap_or(until);
            #[cfg(feature = "model")]
            let next = next.min(now.saturating_add(MODEL_NS));
            if sys::timer_set(&self.timer, next).is_err() {
                return false;
            }
            let Ok(Received::Notification {
                source,
                label,
                bits,
                ..
            }) = sys::receive(&self.channel)
            else {
                return false;
            };
            let now = now_ns();
            let todo = match source {
                Source::Unlabeled if bits & CONNECTED != 0 => {
                    started = true;
                    self.machine.start(now, &mut say)
                }
                Source::Unlabeled if bits & RAISED != 0 => self.machine.raised(true, now, &mut say),
                Source::Unlabeled if bits & REFUSED != 0 => {
                    if !started {
                        rt::println!("bthci: FAILED: no radio-power");
                        return false;
                    }
                    self.machine.raised(false, now, &mut say)
                }
                Source::Interrupt => self.machine.interrupt(now, &mut say),
                Source::Timer if label == TIMER_LABEL => {
                    if !started && now >= until {
                        rt::println!("bthci: FAILED: radio-power does not serve");
                        return false;
                    }
                    self.machine.tick(now, &mut say)
                }
                _ => Todo::default(),
            };
            if let Some(ok) = self.follow(todo) {
                return ok;
            }
            #[cfg(feature = "model")]
            {
                let todo = self.model(now);
                if let Some(ok) = self.follow(todo) {
                    return ok;
                }
            }
        }
    }
}
