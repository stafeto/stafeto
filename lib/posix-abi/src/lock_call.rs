// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! F_GETLK and F_SETLK, with their OFD forms and flock(2), in one request to the file
//! service. The service answers in the same step and keeps nothing, so the
//! client keeps nothing either. A reply lost to a signal costs a repeat: a
//! query changes nothing and a set is idempotent for one owner.

use crate::constants::EIO;
use proto_fs::{LockReply, LockStart};
use proto_wire::{Reader, Status, Writer};
use rt::abi::Error;

#[cfg(feature = "lock-probe")]
static HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// For the guest probes: `hook` runs after each reply, inside the deferral
/// of entries, and may raise a signal; true makes the reply count as lost.
#[cfg(feature = "lock-probe")]
pub fn probe_hook(hook: Option<fn() -> bool>) {
    HOOK.store(
        hook.map_or(0, |hook| hook as usize),
        core::sync::atomic::Ordering::Release,
    );
}
#[cfg(feature = "lock-probe")]
fn lost() -> bool {
    let raw = HOOK.load(core::sync::atomic::Ordering::Acquire);
    // SAFETY: probe_hook stores only functions of this exact type.
    raw != 0 && unsafe { core::mem::transmute::<usize, fn() -> bool>(raw) }()
}

/// A probe's stand-in for a late reply of the service. The armed thread sends
/// to a channel of the probe between the reply and the step that takes the
/// lock of the files, the forking thread takes that message before its fork
/// and answers it from inside the stop, after the look at the sender.
#[cfg(feature = "change-probe")]
mod late {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
    use rt::handle::{Channel, Handle};

    static ARMED: AtomicUsize = AtomicUsize::new(0);
    static CHANNEL: AtomicU64 = AtomicU64::new(0);
    static HELD: AtomicU32 = AtomicU32::new(0);
    static COPYING: AtomicU32 = AtomicU32::new(0);

    struct Kept(UnsafeCell<Option<rt::sys::Token>>);
    // SAFETY: one forking thread of the probe takes and answers it.
    unsafe impl Sync for Kept {}
    static TOKEN: Kept = Kept(UnsafeCell::new(None));

    fn channel() -> core::mem::ManuallyDrop<Handle<Channel>> {
        Handle::borrowed(rt::abi::Handle(CHANNEL.load(Ordering::SeqCst)))
    }

    fn mine() -> usize {
        crate::threads::own_block() as *const _ as usize
    }

    fn until(ns: u64) -> u64 {
        rt::time::ticks_to_ns(rt::time::now()) + ns
    }

    /// Arms the calling thread's next call on a file lock.
    pub fn arm() {
        let Ok(made) = rt::sys::channel_create_wait(1) else {
            return;
        };
        HELD.store(0, Ordering::SeqCst);
        COPYING.store(0, Ordering::SeqCst);
        CHANNEL.store(made.raw().0, Ordering::SeqCst);
        core::mem::forget(made);
        ARMED.store(mine(), Ordering::SeqCst);
    }

    /// Takes the armed thread's message and has the next stop of the process
    /// answer it.
    pub fn take() {
        if let Ok(rt::sys::Received::Message { token, .. }) = crate::fast::receive(&channel()) {
            // SAFETY: the forking thread alone uses the place.
            unsafe { *TOKEN.0.get() = Some(token) };
            crate::signals::arm_stop_window(ARMED.load(Ordering::SeqCst), answer);
        }
    }

    extern "C" fn answer() {
        // SAFETY: as in `take`, on the same thread.
        if let Some(token) = unsafe { (*TOKEN.0.get()).take() } {
            let _ = token.reply(&[]);
        }
    }

    /// Between the reply of the service and the step that takes the lock.
    /// After the answer the thread waits up to 200 ms for the copy to begin.
    pub(super) fn wait() {
        if ARMED.load(Ordering::SeqCst) != mine() {
            return;
        }
        let _ = rt::sys::send(&channel(), &[1]);
        let end = until(200_000_000);
        // With the entries masked: the turn holds a deferral, and the stop
        // of the fork asks for an entry, so a sleep would spin without it.
        let was_masked = rt::upcall::mask().unwrap_or(true);
        while COPYING.load(Ordering::SeqCst) == 0 && !rt::time::reached(end) {
            crate::signals::probe_sleep(1_000_000);
        }
        if !was_masked {
            // SAFETY: the entries were open when the wait began, and the
            // deferral still holds a pending request back.
            let _ = unsafe { rt::upcall::enable() };
        }
    }

    /// Under the lock of the files.
    pub(super) fn hold() {
        if ARMED.load(Ordering::SeqCst) == mine() {
            ARMED.store(0, Ordering::SeqCst);
            HELD.store(1, Ordering::SeqCst);
            // At the lowest level: a spin at the ceiling of the lock would keep
            // the CPU from the services the fork calls, and a wait in the
            // kernel returns at once under a requested entry and a deferral.
            let end = until(500_000_000);
            let me = rt::sys::self_thread_shared().ok();
            let level = me
                .as_ref()
                .and_then(|me| rt::sys::thread_info(me).ok())
                .map(|info| (info.priority, info.policy));
            if let (Some(me), Some((_, Some(policy)))) = (&me, level) {
                let _ = rt::sys::thread_set_priority(me, 1, policy);
            }
            while !rt::time::reached(end) {}
            if let (Some(me), Some((priority, Some(policy)))) = (&me, level) {
                let _ = rt::sys::thread_set_priority(me, priority, policy);
            }
        }
    }

    /// The fork, before it copies: waits up to a second for the armed thread
    /// to take the lock.
    pub(crate) fn before_copy() {
        if ARMED.load(Ordering::SeqCst) != 0 {
            COPYING.store(1, Ordering::SeqCst);
            let end = until(1_000_000_000);
            while HELD.load(Ordering::SeqCst) == 0 && !rt::time::reached(end) {
                crate::signals::probe_sleep(1_000_000);
            }
        }
    }
}
#[cfg(feature = "change-probe")]
pub(crate) use late::before_copy;
#[cfg(feature = "change-probe")]
pub use late::{arm as arm_late_reply, take as take_late_reply};

enum Turn {
    /// A signal ended the call, or the service is binding: send again.
    Again,
    Done(Result<LockReply, i32>),
}

fn send(transport: &posix_fs::Transport, wire: LockStart) -> Turn {
    let mut request = Writer::new();
    if wire.write(&mut request).is_err() {
        return Turn::Done(Err(crate::constants::EINVAL));
    }
    let files = transport.files();
    let response = match rt::fs::Files::send_on(files.sessions().0, request.as_bytes()) {
        Ok(response) => response,
        Err(Status::Kernel(Error::Interrupted)) => return Turn::Again,
        Err(_) => return Turn::Done(Err(EIO)),
    };
    if !response.handles.is_empty() || response.len > rt::abi::INLINE_MAX {
        return Turn::Done(Err(EIO));
    }
    let bytes = rt::abi::inline_bytes(&response.words);
    let bytes = &bytes[..response.len];
    let Some(&[a, b, c, d]) = bytes.first_chunk::<4>() else {
        return Turn::Done(Err(EIO));
    };
    match u32::from_le_bytes([a, b, c, d]) {
        0 => {}
        proto_fs::RESOLVING => return Turn::Again,
        code => return Turn::Done(Err(crate::lock_fields::refusal(code))),
    }
    Turn::Done(LockReply::read(Reader::new(bytes)).map_err(|_| EIO))
}

/// The copied input names no caller address. The entries of signals stay
/// deferred from the begin of the command to its end, so that a handler
/// that leaves by a jump cannot leave the command count raised.
pub(crate) fn operation(fd: u32, input: crate::lock_fields::Input) -> Result<LockReply, i32> {
    // An OFD command or a flock keeps the description of the first try for the repeats:
    // a number that another thread closed meanwhile must not hide a lock the
    // first try took. A process lock goes by the number each time, for the
    // close dropped the locks of the process on the file.
    let mut named = None;
    loop {
        let turn = (|| {
            // The turn is one section of the layer: a stop of a fork or an
            // exec waits for its end, so the thread takes no lock of the
            // layer while the memory is copied, however late the reply
            // comes (#1359). Deliberate breakage `break-fork-lock-call`: no
            // section. The section opens before the deferral, so that the
            // deferral ends first: a signal that waited for the end of the
            // section is delivered with the entries open in the kernel, and
            // a handler that leaves by a jump keeps none of them deferred.
            let _section = (!cfg!(feature = "break-fork-lock-call")).then(|| {
                posix_sync::enter();
                crate::relibc::Critical
            });
            let _entries = rt::upcall::defer_entries().map_err(|_| EIO)?;
            let (description, transport) = match named.filter(|_| input.command.described()) {
                None => crate::shared::with_fd(fd, |files| {
                    let description = files.lock_begins(fd).map_err(crate::error)?;
                    Ok((description, files.transport()))
                })?,
                Some(description) => crate::shared::with_files(|files| {
                    files.lock_begins_again();
                    Ok((description, files.transport()))
                })?,
            };
            named = Some(description);
            let turn = send(
                &transport,
                LockStart {
                    description,
                    command: input.command,
                    kind: input.kind,
                    whence: input.whence,
                    start: input.start,
                    length: input.length,
                    pid: input.pid,
                },
            );
            #[cfg(feature = "change-probe")]
            late::wait();
            crate::shared::with_files(|files| {
                #[cfg(feature = "change-probe")]
                late::hold();
                files.lock_ends();
                Ok(())
            })?;
            #[cfg(feature = "lock-probe")]
            if lost() {
                return Ok(Turn::Again);
            }
            Ok::<_, i32>(turn)
        })()?;
        match turn {
            Turn::Done(result) => return result,
            Turn::Again => {
                let _ = rt::sys::yield_now();
            }
        }
    }
}
