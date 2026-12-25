// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! debug_registers and debug_memory (crate::debug): the table of kinds of
//! memory, the copies of pages with breakpoints and every way they go back,
//! and the registers of a thread that stands or waits.

use super::*;
use abi::{
    DEBUG_MEM_PATCH as PATCH, DEBUG_MEM_READ as READ, DEBUG_MEM_UNPATCH as UNPATCH,
    DEBUG_MEM_WRITE as WRITE, DEBUG_REGS_FP, DEBUG_REGS_GET, DEBUG_REGS_SET,
};

const REGISTERS: u16 = Call::DebugRegisters.number();
const MEMORY: u16 = Call::DebugMemory.number();

/// Where the pages of the targets lie.
const CODE: usize = USER_VA;
const DATA: usize = USER_VA + 4 * PAGE;
const NONE_AT: usize = USER_VA + 8 * PAGE;
const LAZY: usize = USER_VA + 12 * PAGE;
/// The message buffer of the target's thread.
const TARGET_BUFFER: usize = USER_VA + 16 * PAGE;

/// The frame of page `i` of `m`.
fn frame_of(m: NonNull<Memory>, i: usize) -> u64 {
    memory::frame(m, i)
}

fn peek(pa: u64, word: usize) -> u64 {
    // SAFETY: the test holds the object whose frame this is.
    unsafe { ((LINEAR_BASE + pa as usize + 8 * word) as *const u64).read_volatile() }
}

fn poke(pa: u64, word: usize, value: u64) {
    // SAFETY: as above.
    unsafe { ((LINEAR_BASE + pa as usize + 8 * word) as *mut u64).write_volatile(value) }
}

/// The frame page `va` of `p` translates to, 0 for none.
fn shown(p: NonNull<Process>, va: usize) -> u64 {
    process::translate(p, va).map_or(0, |(pa, _)| pa & !(PAGE_SIZE - 1))
}

/// Word `i` of the data of the holder's buffer.
fn got_word(f: &Fixture, i: usize) -> u64 {
    let mut word = [0];
    thread::read_words(f.holder.thread, 8 * i, &mut word);
    word[0]
}

fn put_words(f: &Fixture, words: &[u64]) {
    thread::write_words(f.holder.thread, 0, words);
}

fn memory_call(f: &Fixture, action: u64, address: usize, x3: u64) -> Result<(), &'static str> {
    f.holder
        .succeeds(MEMORY, &[f.session.0, action, address as u64, x3, 0], &[])
}

fn memory_fails(
    f: &Fixture,
    action: u64,
    address: usize,
    x3: u64,
    error: Error,
) -> Result<(), &'static str> {
    f.holder
        .fails(MEMORY, &[f.session.0, action, address as u64, x3, 0], error)
}

/// The holder's buffer and the target's handle with the rights of an owner.
fn prepare(f: &Fixture) -> Result<Handle, &'static str> {
    thread::give_buffer(f.holder.thread, BUFFER as usize).map_err(|_| "no buffer")?;
    f.holder
        .insert(Object::Process(f.target.process), OWNER_RIGHTS)
}

/// One page of new memory of the holder, mapped at `va` of the process
/// behind `target` with `access`.
fn page_at(
    f: &Fixture,
    target: Handle,
    va: usize,
    access: Access,
) -> Result<(Handle, NonNull<Memory>), &'static str> {
    let (h, m) = make_memory(&f.holder, 1)?;
    map_whole(&f.holder, target, h, 1, va, access)?;
    Ok((h, m))
}

/// The table of kinds of memory: what READ and WRITE do at each, the bounds
/// of one call, and the states that refuse a write.
pub fn debug_memory_follows_the_table(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        let t = prepare(f)?;
        let (code, code_m) = page_at(f, t, CODE, Access::ReadExec)?;
        let (data, data_m) = page_at(f, t, DATA, Access::ReadWrite)?;
        let (none, _) = page_at(f, t, NONE_AT, Access::Read)?;
        f.holder.succeeds_waiting(
            Call::MemProtect.number(),
            &[t.0, NONE_AT as u64, PAGE_SIZE, Access::None.raw()],
            &[],
        )?;
        let lazy = f
            .holder
            .created(Call::MemCreate.number(), &[PAGE_SIZE, abi::MEM_LAZY])?;
        // SAFETY: the holder's process is the test's.
        let lazy_m = unsafe { f.holder.process.as_ref() }
            .lookup(lazy, abi::LAZY_MEMORY_RIGHTS, Object::memory)
            .map_err(|_| "no lazy object")?;
        thread::give_buffer(f.target.thread, TARGET_BUFFER).map_err(|_| "no target buffer")?;
        let code_frame = frame_of(code_m, 0);
        let data_frame = frame_of(data_m, 0);
        poke(code_frame, 1, 0xC0DE);
        poke(data_frame, 1, 0xDA7A);
        f.stop()?;

        memory_call(f, READ, DATA + 8, 8)?;
        check(got_word(f, 0) == 0xDA7A, "READ of a page of data")?;
        memory_call(f, READ, CODE + 8, 8)?;
        check(got_word(f, 0) == 0xC0DE, "READ of a page of code")?;
        // A read and a write of bytes at odd places and lengths.
        put_words(f, &[0x1122_3344_5566_7788]);
        memory_call(f, WRITE, DATA + 17, 3)?;
        check(
            peek(data_frame, 2) == 0x0000_0000_6677_8800,
            "WRITE of three bytes",
        )?;
        memory_call(f, READ, DATA + 18, 2)?;
        check(got_word(f, 0) & 0xFFFF == 0x6677, "READ of two bytes")?;
        memory_fails(f, WRITE, CODE, 8, Error::AccessDenied)?;
        memory_fails(f, READ, NONE_AT, 8, Error::AccessDenied)?;
        memory_fails(f, WRITE, NONE_AT, 8, Error::AccessDenied)?;
        memory_fails(f, READ, DATA + PAGE, 8, Error::InvalidArgs)?;
        memory_fails(f, READ, DATA, 0, Error::InvalidArgs)?;
        memory_fails(
            f,
            READ,
            DATA,
            abi::DEBUG_MEMORY_MAX as u64 + 1,
            Error::InvalidArgs,
        )?;
        memory_fails(f, READ, DATA + PAGE - 4, 8, Error::InvalidArgs)?;
        memory_fails(f, 4, DATA, 8, Error::InvalidArgs)?;

        // Lazy memory: a read gives zeros and takes no frame. The object of
        // another payer is mapped to be read alone.
        map_whole(&f.holder, t, lazy, 1, LAZY, Access::Read)?;
        put_words(f, &[u64::MAX]);
        memory_call(f, READ, LAZY, 8)?;
        check(got_word(f, 0) == 0, "a lazy page with no frame reads zeros")?;
        check(memory::lazy_frame(lazy_m, 0) == 0, "READ took a frame")?;
        memory_fails(f, WRITE, LAZY, 8, Error::AccessDenied)?;

        // The message buffer of a thread reads and refuses a write.
        thread::write_words(f.target.thread, 0, &[0xB0FF]);
        memory_call(f, READ, TARGET_BUFFER, 8)?;
        check(got_word(f, 0) == 0xB0FF, "READ of a message buffer")?;
        memory_fails(f, WRITE, TARGET_BUFFER, 8, Error::AccessDenied)?;

        // A WRITE waits out a mem_protect of its mapping.
        let on = process::begin_protect(f.target.process, DATA as u64, 1, Access::Read)
            .map_err(|_| "no protect")?;
        memory_fails(f, WRITE, DATA, 8, Error::BadState)?;
        memory_call(f, READ, DATA + 8, 8)?;
        // SAFETY: the call stops with nothing done; nothing uses it again.
        unsafe { process::abandon_change(on, CAUSE) };

        // A device window and uncached memory: no read and no write.
        let (window, _) = window_of(&f.holder, RTC, 1)?;
        let (uncached, _, _) = make_contiguous(&f.holder, 1, true)?;
        // Uncached memory goes first: the break of this check stops there,
        // since a read of a window through the linear map would stop the
        // kernel.
        for (h, va) in [(uncached, DATA + 3 * PAGE), (window, DATA + 2 * PAGE)] {
            map_whole(&f.holder, t, h, 1, va, Access::ReadWrite)?;
            memory_fails(f, READ, va, 4, Error::AccessDenied)?;
            memory_fails(f, WRITE, va, 4, Error::AccessDenied)?;
            unmap_whole(&f.holder, t, 1, va)?;
            f.holder.close(h)?;
        }

        // The arguments the calls have no use for are 0.
        f.holder.fails(
            MEMORY,
            &[f.session.0, READ, DATA as u64, 8, 1],
            Error::InvalidArgs,
        )?;
        let n = f.number();
        for extra in [[1, 0], [0, 1]] {
            f.holder.fails(
                REGISTERS,
                &[f.session.0, n, DEBUG_REGS_GET, extra[0], extra[1]],
                Error::InvalidArgs,
            )?;
        }

        // A session that the process it debugs holds reads and writes
        // nothing of that process.
        // SAFETY: the holder's process is the test's.
        let session = unsafe { f.holder.process.as_ref() }
            .lookup(f.session, Rights::MANAGE, Object::debug)
            .map_err(|_| "no session")?;
        let own = f
            .target
            .insert(Object::Debug(session), abi::SESSION_RIGHTS)?;
        f.target.fails(
            MEMORY,
            &[own.0, READ, TARGET_BUFFER as u64, 8, 0],
            Error::AccessDenied,
        )?;
        f.target.fails(
            REGISTERS,
            &[own.0, n, DEBUG_REGS_GET, 0, 0],
            Error::AccessDenied,
        )?;
        f.target.close(own)?;

        // A write and a patch need a process that stands.
        f.resume()?;
        memory_call(f, READ, DATA + 8, 8)?;
        memory_fails(f, WRITE, DATA, 8, Error::BadState)?;
        for h in [t, code, data, none, lazy] {
            f.holder.close(h)?;
        }
        Ok(())
    })
}

/// A lazy page of the program's own memory takes its frame when the debugger
/// writes it, at the cost of the program.
pub fn debug_memory_writes_a_lazy_page_at_the_cost_of_the_program(
    _: &Boot,
) -> Result<(), &'static str> {
    with_fixture(|f| {
        let t = prepare(f)?;
        let lazy = f
            .target
            .created(Call::MemCreate.number(), &[PAGE_SIZE, abi::MEM_LAZY])?;
        let own = f
            .target
            .insert(Object::Process(f.target.process), OWNER_RIGHTS)?;
        map_whole(&f.target, own, lazy, 1, LAZY, Access::ReadWrite)?;
        f.stop()?;
        check(
            shown(f.target.process, LAZY) == 0,
            "the page is mapped early",
        )?;
        put_words(f, &[u64::MAX]);
        memory_call(f, READ, LAZY, 8)?;
        check(got_word(f, 0) == 0, "a lazy page with no frame reads zeros")?;
        check(shown(f.target.process, LAZY) == 0, "READ took a frame")?;
        put_words(f, &[0x5A5A]);
        // A process that cannot pay for the frame refuses the write.
        with_quota_left(&f.target, 0, || {
            memory_fails(f, WRITE, LAZY, 8, Error::NoMemory)
        })?;
        check(shown(f.target.process, LAZY) == 0, "a refused WRITE mapped")?;
        memory_call(f, WRITE, LAZY, 8)?;
        let frame = shown(f.target.process, LAZY);
        check(
            frame != 0 && peek(frame, 0) == 0x5A5A,
            "WRITE of a lazy page",
        )?;
        f.holder.close(t)
    })
}

/// A session with a copy object of `pages` pages, and two processes that map
/// one object of code: the target of the session and another one.
struct Patched<'a> {
    f: &'a mut Fixture,
    other: Caller,
    target: Handle,
    copy: NonNull<Memory>,
    code: NonNull<Memory>,
    handles: [Handle; 2],
}

fn with_patched(
    body: impl FnOnce(&mut Patched) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let sessions = debug::in_use();
    let mut f = Fixture::new()?;
    let result = (|| {
        let target = prepare(&f)?;
        let other = Caller::new()?;
        (|| {
            let second = f
                .holder
                .insert(Object::Process(other.process), OWNER_RIGHTS)?;
            let (code_h, code) = make_memory(&f.holder, 2)?;
            poke(frame_of(code, 0), 0, 0x1111_1111);
            poke(frame_of(code, 1), 0, 0x2222_2222);
            map_whole(&f.holder, target, code_h, 2, CODE, Access::ReadExec)?;
            map_whole(&f.holder, second, code_h, 2, CODE, Access::ReadExec)?;
            let (copy_h, copy) = make_memory(&f.holder, 2)?;
            f.holder.close(f.session)?;
            cleanup::drain();
            let p = f
                .holder
                .insert(Object::Process(f.target.process), Rights::DEBUG)?;
            f.session = f
                .holder
                .created(ATTACH, &[p.0, f.channel.0, LEVEL.into(), 0, copy_h.0])?;
            f.holder.close(p)?;
            f.stop()?;
            let mut patched = Patched {
                f: &mut f,
                other,
                target,
                copy,
                code,
                handles: [code_h, copy_h],
            };
            let result = body(&mut patched);
            release_target(patched.other);
            result
        })()
    })();
    f.release();
    check(
        result.is_err() || debug::in_use() == sessions,
        "a session did not go",
    )?;
    result
}

impl Patched<'_> {
    /// The frame the target sees at page `i` of its code.
    fn seen(&self, i: usize) -> u64 {
        shown(self.f.target.process, CODE + i * PAGE)
    }

    fn patch(&self, i: usize, copy_page: u64) -> Result<(), &'static str> {
        memory_call(self.f, PATCH, CODE + i * PAGE, copy_page)
    }

    fn original(&self, i: usize) -> u64 {
        frame_of(self.code, i)
    }
}

/// PATCH shows the copy to the target alone, UNPATCH gives the page back,
/// and unmap and protect of a shown page drop the copy.
pub fn debug_patch_shows_a_copy_to_one_process(_: &Boot) -> Result<(), &'static str> {
    with_patched(|p| {
        let copy = frame_of(p.copy, 0);
        poke(copy, 0, 0xD420_0000);
        code_watch(true);
        p.patch(0, 0)?;
        check(
            code_synced_has(copy),
            "PATCH did not make the code coherent",
        )?;
        code_watch(false);
        check(p.seen(0) == copy, "PATCH did not show the copy")?;
        check(p.seen(1) == p.original(1), "PATCH changed another page")?;
        check(
            shown(p.other.process, CODE) == p.original(0),
            "PATCH changed the code of another process",
        )?;
        check(
            peek(p.original(0), 0) == 0x1111_1111,
            "PATCH wrote into the object",
        )?;
        memory_call(p.f, READ, CODE, 8)?;
        check(got_word(p.f, 0) == 0xD420_0000, "READ of a shown copy")?;
        // The same page again, after a change of the copy.
        p.patch(0, 0)?;
        memory_fails(p.f, PATCH, CODE, 1, Error::BadState)?;
        memory_fails(p.f, PATCH, CODE + PAGE, 0, Error::BadState)?;
        memory_fails(p.f, PATCH, CODE, 2, Error::InvalidArgs)?;
        memory_fails(p.f, PATCH, CODE + 4, 0, Error::InvalidArgs)?;
        memory_fails(p.f, PATCH, DATA, 1, Error::InvalidArgs)?;
        let (data, _) = page_at(p.f, p.target, DATA, Access::ReadWrite)?;
        memory_fails(p.f, PATCH, DATA, 1, Error::AccessDenied)?;

        // A BRK on a shown copy is never given to the program.
        check(
            debug::fault(p.f.target.thread, BRK, 0, CODE as u64),
            "not taken",
        )?;
        let number = p.f.number();
        p.f.control(DEBUG_RESUME, number, DEBUG_PASS)?;
        check(
            debug::fault(p.f.target.thread, BRK, 0, CODE as u64),
            "a BRK of a copy went to the program",
        )?;
        p.f.stop()?;

        // A BRK that the program has of its own at the same place as the
        // copy goes to the program on a PASS.
        p.f.resume()?;
        p.f.stop()?;
        poke(p.original(0), 1, 0xD420_0000);
        poke(copy, 1, 0xD420_0000);
        let own = CODE as u64 + 8;
        check(debug::fault(p.f.target.thread, BRK, 0, own), "not taken")?;
        p.f.control(DEBUG_RESUME, number, DEBUG_PASS)?;
        check(
            !debug::fault(p.f.target.thread, BRK, 0, own),
            "the program's own BRK did not go to the program",
        )?;
        p.f.stop()?;

        memory_call(p.f, UNPATCH, CODE, 0)?;
        check(p.seen(0) == p.original(0), "UNPATCH did not give the page")?;
        memory_fails(p.f, UNPATCH, CODE, 0, Error::InvalidArgs)?;

        // mem_protect of a shown page drops the copy.
        p.patch(0, 0)?;
        p.f.holder.succeeds_waiting(
            Call::MemProtect.number(),
            &[p.target.0, CODE as u64, PAGE_SIZE, Access::Read.raw()],
            &[],
        )?;
        check(p.seen(0) == p.original(0), "mem_protect kept the copy")?;
        memory_fails(p.f, UNPATCH, CODE, 0, Error::InvalidArgs)?;
        // mem_unmap of a shown page drops the copy and its place.
        // The protect of one page made two mappings of the range.
        p.patch(1, 1)?;
        unmap_whole(&p.f.holder, p.target, 1, CODE + PAGE)?;
        unmap_whole(&p.f.holder, p.target, 1, CODE)?;
        check(p.seen(1) == 0, "mem_unmap left the page")?;
        memory_fails(p.f, READ, CODE + PAGE, 8, Error::InvalidArgs)?;
        map_whole(
            &p.f.holder,
            p.target,
            p.handles[0],
            2,
            CODE,
            Access::ReadExec,
        )?;
        p.patch(0, 1)?;
        p.f.holder.close(data)
    })
}

/// Runs a call of the holder in the middle of another of its calls, whose
/// registers it puts back.
fn in_between(
    f: &Fixture,
    call: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut t = f.holder.thread;
    // SAFETY: the test's thread never runs.
    let saved = unsafe { t.as_ref() }.regs.x;
    let result = call();
    // The takes of OBJ by the test's own code are no part of the stretch of
    // the call it ran in.
    #[cfg(feature = "measure")]
    crate::obj::stretch_drop();
    // SAFETY: as above.
    unsafe { t.as_mut() }.regs.x = saved;
    result
}

/// PATCH makes the copy coherent outside OBJ, and shows nothing when the
/// process ran again or the session closed meanwhile.
pub fn debug_patch_makes_code_coherent_outside_obj(_: &Boot) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_patched(|p| {
        code_watch(true);
        p.patch(0, 0)?;
        check(code_synced_has(frame_of(p.copy, 0)), "no coherence")?;
        check(
            code_synced_under_obj() == 0,
            "PATCH made the code coherent under OBJ",
        )?;
        code_watch(false);
        let mut ran = Err("nothing ran in between");
        let f = &*p.f;
        at_next_sync(&mut || ran = in_between(f, || f.resume()), || {
            memory_fails(f, PATCH, CODE + PAGE, 1, Error::BadState)
        })?;
        ran?;
        check(p.seen(1) == p.original(1), "a process that ran was patched")?;
        p.f.stop()?;
        let mut ran = Err("nothing ran in between");
        let f = &*p.f;
        at_next_sync(
            &mut || ran = in_between(f, || f.holder.close(f.session)),
            || memory_fails(f, PATCH, CODE + PAGE, 1, Error::BadHandle),
        )?;
        ran?;
        cleanup::drain();
        check(p.seen(1) == p.original(1), "a closed session patched")?;
        // The fixture closes a handle it has.
        p.f.session =
            p.f.holder
                .created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
        Ok(())
    })?;
    cleanup::drain();
    check(memory::in_use() == objects, "PATCH kept an object")
}

/// A WRITE of a lazy page and a PATCH poll for an interrupt between their two
/// sections: with one pending the call starts over, its next entry does the
/// second section, and another call drops what the first one held.
pub fn debug_memory_lets_an_interrupt_in_between_its_sections(
    _: &Boot,
) -> Result<(), &'static str> {
    let objects = memory::in_use();
    with_patched(|p| {
        let lazy =
            p.f.target
                .created(Call::MemCreate.number(), &[PAGE_SIZE, abi::MEM_LAZY])?;
        let own =
            p.f.target
                .insert(Object::Process(p.f.target.process), OWNER_RIGHTS)?;
        map_whole(&p.f.target, own, lazy, 1, LAZY, Access::ReadWrite)?;
        let f = &*p.f;
        let session = f.session.0;
        // The first entry of the call with an interrupt pending.
        let first = |action: u64, va: usize, x3: u64| {
            let mut got = [0; 10];
            with_interrupt_pending(|| {
                got = f.holder.call(MEMORY, &[session, action, va as u64, x3, 0]);
                Ok(())
            })?;
            check(
                thread::long(f.holder.thread).is_some() && got[0] == session,
                "no poll between the sections",
            )
        };
        let second = || {
            let got = f.holder.again(MEMORY);
            check(
                thread::long(f.holder.thread).is_none() && got[0] == 0,
                "the second section failed",
            )
        };
        put_words(f, &[0x5A5A]);
        first(WRITE, LAZY, 8)?;
        check(
            shown(f.target.process, LAZY) == 0,
            "the first section took a frame",
        )?;
        second()?;
        let frame = shown(f.target.process, LAZY);
        check(
            frame != 0 && peek(frame, 0) == 0x5A5A,
            "WRITE of a lazy page",
        )?;
        first(PATCH, CODE, 0)?;
        check(p.seen(0) == p.original(0), "the first section patched")?;
        second()?;
        check(p.seen(0) != p.original(0), "PATCH showed no copy")?;
        // Another call of the thread gives the long call up.
        first(PATCH, CODE + PAGE, 1)?;
        f.resume()?;
        check(
            thread::long(f.holder.thread).is_none(),
            "another call kept the long call",
        )?;
        check(p.seen(1) == p.original(1), "a dropped PATCH patched")
    })?;
    cleanup::drain();
    check(memory::in_use() == objects, "PATCH kept an object")
}

/// The second section of a WRITE of a lazy page asks everything again: the
/// process that ran in between, the mapping that went (its place taken by
/// another one) and the process that ended each refuse the write, which takes
/// no frame and leaves no long call.
pub fn debug_memory_refuses_a_lazy_write_that_changed_in_between(
    _: &Boot,
) -> Result<(), &'static str> {
    with_fixture(|f| {
        let t = prepare(f)?;
        let lazy = f
            .target
            .created(Call::MemCreate.number(), &[PAGE_SIZE, abi::MEM_LAZY])?;
        let large = f
            .target
            .created(Call::MemCreate.number(), &[16 * PAGE_SIZE, abi::MEM_LAZY])?;
        let own = f
            .target
            .insert(Object::Process(f.target.process), OWNER_RIGHTS)?;
        map_whole(&f.target, own, lazy, 1, LAZY, Access::ReadWrite)?;
        // A second thread of the debugger, for what happens between the two
        // sections of the first one's call.
        let second = thread::create(f.holder.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
            .map_err(|_| "no thread")?;
        let other = Caller {
            process: f.holder.process,
            thread: second,
        };
        let session = f.session.0;
        let refused = |disturb: &dyn Fn() -> Result<(), &'static str>| {
            let mut got = [0; 10];
            with_interrupt_pending(|| {
                got = f.holder.call(MEMORY, &[session, WRITE, LAZY as u64, 8, 0]);
                Ok(())
            })?;
            check(
                thread::long(f.holder.thread).is_some() && got[0] == session,
                "no poll between the sections",
            )?;
            disturb()?;
            let got = f.holder.again(MEMORY);
            check(
                thread::long(f.holder.thread).is_none() && got[0] == Error::BadState.code(),
                "a WRITE went on after a change",
            )
        };
        let result = (|| {
            f.stop()?;
            refused(&|| other.succeeds(CONTROL, &[session, DEBUG_RESUME, 0, 0, 0], &[]))?;
            check(shown(f.target.process, LAZY) == 0, "a refused WRITE mapped")?;
            f.stop()?;
            refused(&|| {
                unmap_whole(&f.target, own, 1, LAZY)?;
                let at = (LAZY - 2 * PAGE) as u64;
                let args = [own.0, large.0, 0, PAGE_SIZE, at, Access::ReadWrite.raw()];
                f.target.succeeds(Call::MemMap.number(), &args, &[])
            })?;
            check(shown(f.target.process, LAZY) == 0, "a refused WRITE mapped")?;
            map_whole(&f.target, own, lazy, 1, LAZY, Access::ReadWrite)?;
            refused(&|| {
                // SAFETY: the process is the test's, and nothing runs it.
                unsafe { process::end(f.target.process, ProcessState::Killed, CAUSE) };
                Ok(())
            })
        })();
        // SAFETY: the test's reference goes; the thread never ran.
        unsafe { thread::release(second, CAUSE) };
        result?;
        f.holder.close(t)
    })
}

/// A session that closes gives every page back, one in each portion of the
/// cleanup, and only then lets the process go.
pub fn debug_close_gives_the_pages_back_before_the_gate(_: &Boot) -> Result<(), &'static str> {
    with_patched(|p| {
        p.f.start_and_park()?;
        p.patch(0, 0)?;
        p.patch(1, 1)?;
        p.f.holder.close(p.f.session)?;
        let restored = |p: &Patched| {
            usize::from(p.seen(0) == p.original(0)) + usize::from(p.seen(1) == p.original(1))
        };
        check(restored(p) == 0, "the close gave a page back at once")?;
        let closed = |p: &Patched| process::debug_gate_closed(p.f.target.process);
        check(closed(p), "the gate opened first")?;
        // While pages go back the process keeps its session.
        check(
            process::debug_session(p.f.target.process).is_some(),
            "the session left before its pages",
        )?;
        cleanup::portion();
        check(restored(p) == 1, "one portion did not give one page")?;
        check(closed(p), "the gate opened with a copy shown")?;
        // The gate opens once no page is a copy, whatever the portions do.
        for _ in 0..16 {
            if p.f.state() != ThreadState::Parked {
                break;
            }
            cleanup::portion();
        }
        check(restored(p) == 2, "the gate opened early")?;
        cleanup::drain();
        check(
            p.f.state() == ThreadState::Ready,
            "the process did not go on",
        )?;
        check(
            process::debug_session(p.f.target.process).is_none(),
            "the session stayed",
        )?;
        // A BRK taken before the page went back is retried.
        check(
            !debug::stale(p.other.thread, BRK, CODE as u64 + 4, 0),
            "a process that was never patched retries",
        )?;
        check(
            debug::stale(p.f.target.thread, BRK, CODE as u64, 0),
            "a BRK of a page that went back is not retried",
        )?;
        check(
            debug::stale(p.f.target.thread, DATA_ABORT, CODE as u64, CODE as u64 + 8),
            "a translation fault of a mapped page is not retried",
        )?;
        check(
            !debug::stale(p.f.target.thread, DATA_ABORT, CODE as u64, DATA as u64),
            "a translation fault of no page is retried",
        )?;
        // An address past the lower half is no page's, whatever its low
        // bits say.
        for far in [
            0x0100_0000_0000_0000u64,
            0xFFFF_0000_0000_0000,
            0x0001_0000_0000_0000,
        ] {
            check(
                !debug::stale(
                    p.f.target.thread,
                    DATA_ABORT,
                    CODE as u64,
                    far | (CODE as u64 + 8),
                ),
                "a fault of an address past the lower half is retried",
            )?;
        }
        // The fixture closes a handle it has.
        p.f.session =
            p.f.holder
                .created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
        Ok(())
    })
}

/// A process that ends with copies shown takes them with it, and the session
/// that closes later does nothing to it.
pub fn debug_copies_go_with_a_process_that_ends(_: &Boot) -> Result<(), &'static str> {
    with_patched(|p| {
        p.patch(0, 0)?;
        // SAFETY: the test holds its target.
        unsafe { process::end(p.f.target.process, ProcessState::Killed, CAUSE) };
        cleanup::drain();
        Ok(())
    })
}

/// The registers of a thread that stands: GET gives them and SET changes
/// them; a thread that waits keeps them.
pub fn debug_registers_of_a_thread(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        prepare(f)?;
        let n = f.number();
        let mut t = f.target.thread;
        // SAFETY: the test's thread never runs.
        let regs = unsafe { &mut t.as_mut().regs };
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = 0x100 + i as u64;
        }
        regs.tpidr = 0x7E57;
        // SAFETY: as above.
        unsafe { t.as_mut() }.fp.v[3] = 0x1234_5678_9ABC_DEF0_0000_0000_0000_0042;
        let get = |f: &Fixture| {
            f.holder.succeeds(
                REGISTERS,
                &[f.session.0, n, DEBUG_REGS_GET, 0, 0],
                &[DEBUG_REGS_FP],
            )
        };
        f.holder.fails(
            REGISTERS,
            &[f.session.0, n, DEBUG_REGS_GET, 0, 0],
            Error::BadState,
        )?;
        f.stop()?;
        get(f)?;
        check(
            got_word(f, 0) == 0x100 && got_word(f, 30) == 0x11E,
            "x0 to x30",
        )?;
        check(
            got_word(f, 31) == USER_VA as u64 && got_word(f, 32) == USER_VA as u64,
            "SP and PC",
        )?;
        check(got_word(f, 34) == 0x7E57, "TPIDR_EL0")?;
        check(
            got_word(f, 42) == 0x42 && got_word(f, 43) == 0x1234_5678_9ABC_DEF0,
            "v3",
        )?;
        let mut all = [0; 102];
        thread::read_words(f.holder.thread, 0, &mut all);
        all[5] = 0xFACE;
        all[32] = USER_VA as u64 + 16;
        all[36] = 0x77;
        all[100] = 0x0200_0000;
        let set = [f.session.0, n, DEBUG_REGS_SET, 0, 0];
        put_words(f, &all);
        f.holder.succeeds(REGISTERS, &set, &[DEBUG_REGS_FP])?;
        // SAFETY: as above.
        let thread = unsafe { t.as_ref() };
        check(
            thread.regs.x[5] == 0xFACE && thread.regs.elr == USER_VA as u64 + 16,
            "SET did not write the registers",
        )?;
        check(
            thread.fp.v[0] == 0x77 && thread.fp.fpcr == 0x0200_0000,
            "SET did not write FP",
        )?;
        for (word, bad) in [(33, 0x3C5), (35, 8), (32, 2)] {
            let mut refused = all;
            refused[word] = bad;
            put_words(f, &refused);
            f.holder.fails(REGISTERS, &set, Error::InvalidArgs)?;
        }
        put_words(f, &all);
        f.holder.fails(
            REGISTERS,
            &[f.session.0, 99, DEBUG_REGS_GET, 0, 0],
            Error::BadState,
        )?;
        f.holder
            .fails(REGISTERS, &[f.session.0, n, 2, 0, 0], Error::InvalidArgs)?;
        // A thread inside a long call keeps its registers.
        thread::begin_long(t, crate::thread::Long::Receive(0));
        f.holder.fails(REGISTERS, &set, Error::BadState)?;
        get(f)?;
        thread::end_long(t);
        f.resume()?;
        f.holder.fails(
            REGISTERS,
            &[f.session.0, n, DEBUG_REGS_GET, 0, 0],
            Error::BadState,
        )
    })
}

/// A thread that waits in receive reads and refuses a write of its registers:
/// the end of its wait writes them.
pub fn debug_registers_of_a_waiting_thread(_: &Boot) -> Result<(), &'static str> {
    with_fixture(|f| {
        prepare(f)?;
        let n = f.number();
        let c = f
            .target
            .created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
        let channel = channel_of(&f.target, c)?;
        thread::start(f.target.thread).map_err(|_| "no start")?;
        pick(f.target.thread)?;
        channel::receive(f.target.thread, channel, true).map_err(|_| "it did not wait")?;
        check(thread::waits(f.target.thread), "the target does not wait")?;
        f.stop()?;
        f.holder.succeeds(
            REGISTERS,
            &[f.session.0, n, DEBUG_REGS_GET, 0, 0],
            &[DEBUG_REGS_FP],
        )?;
        f.holder.fails(
            REGISTERS,
            &[f.session.0, n, DEBUG_REGS_SET, 0, 0],
            Error::BadState,
        )
    })
}

/// Runs `body` and gives its result with the longest hold of OBJ by a
/// section of the debugger in it, in ticks.
#[cfg(feature = "icount")]
fn held<T>(body: impl FnOnce() -> Result<T, &'static str>) -> Result<(T, u64), &'static str> {
    let kind = crate::obj::KIND_DEBUG;
    let before = crate::obj::swap_hold(kind, 0);
    let result = body();
    let hold = crate::obj::swap_hold(kind, 0);
    crate::obj::swap_hold(kind, before.max(hold));
    Ok((result?, hold))
}

/// The calls of the debugger at their largest: a process with
/// abi::MAX_THREADS threads, abi::MAX_MAPPINGS mappings and
/// abi::DEBUG_COPIES shown pages, the addresses and the thread each call
/// names last in their walks. Prints the ticks of each call and the longest
/// hold of OBJ in it; no number fails it (spec 15.3).
#[cfg(feature = "icount")]
pub fn debug_calls_are_measured(_: &Boot) -> Result<(), &'static str> {
    let mut f = Fixture::new()?;
    let result = (|| {
        let t = prepare(&f)?;
        let copies = abi::DEBUG_COPIES;
        let size = copies * PAGE_SIZE as usize;
        // The measured mappings lie above the others, so that a walk in
        // the order of addresses meets them last.
        let base = USER_VA + 1024 * PAGE;
        let code = base;
        let data = base + 2 * copies * PAGE;
        let lazy = data + 2 * PAGE;
        let fillers = abi::MAX_MAPPINGS as usize - 3;
        let (filler, _) = make_memory(&f.holder, 1)?;
        for i in 0..fillers {
            map_whole(
                &f.holder,
                t,
                filler,
                1,
                USER_VA + 2 * i * PAGE,
                Access::Read,
            )?;
        }
        let (code_h, _) = make_memory(&f.holder, copies as u64)?;
        map_whole(&f.holder, t, code_h, copies as u64, code, Access::ReadExec)?;
        let (data_h, _) = make_memory(&f.holder, 1)?;
        map_whole(&f.holder, t, data_h, 1, data, Access::ReadWrite)?;
        let lazy_h = f
            .target
            .created(Call::MemCreate.number(), &[PAGE_SIZE, abi::MEM_LAZY])?;
        let own = f
            .target
            .insert(Object::Process(f.target.process), OWNER_RIGHTS)?;
        map_whole(&f.target, own, lazy_h, 1, lazy, Access::ReadWrite)?;
        let mut threads = [None; abi::MAX_THREADS as usize - 1];
        let buffers = lazy + 2 * PAGE;
        let mut last = f.target.thread;
        for (i, slot) in threads.iter_mut().enumerate() {
            let made = thread::create(f.target.process, USER_VA, USER_VA, 0, LEVEL, Policy::Fifo)
                .map_err(|_| "no thread")?;
            *slot = Some(made);
            thread::give_buffer(made, buffers + i * PAGE).map_err(|_| "no buffer")?;
            last = made;
        }
        let (copy_h, _) = make_memory(&f.holder, copies as u64)?;
        f.holder.close(f.session)?;
        cleanup::drain();
        let p = f
            .holder
            .insert(Object::Process(f.target.process), Rights::DEBUG)?;
        f.session = f
            .holder
            .created(ATTACH, &[p.0, f.channel.0, LEVEL.into(), 0, copy_h.0])?;
        f.holder.close(p)?;
        f.stop()?;
        let session = f.session.0;
        let ticks = |number: u16, args: &[u64]| {
            held(|| timed_entries(&f.holder, number, args).map(|(first, rest, _)| first.max(rest)))
        };
        let memory =
            |action: u64, va: usize, x3: u64| ticks(MEMORY, &[session, action, va as u64, x3, 0]);
        let most = abi::DEBUG_MEMORY_MAX as u64;
        let read = memory(READ, data, most)?;
        let read_buffer = memory(READ, buffers + (threads.len() - 1) * PAGE, most)?;
        let write = memory(WRITE, data, most)?;
        let write_lazy = memory(WRITE, lazy, most)?;
        let mut patch = (0, 0);
        for i in 0..copies {
            let (took, hold) = memory(PATCH, code + i * PAGE, i as u64)?;
            patch = (patch.0.max(took), patch.1.max(hold));
        }
        let unpatch = memory(UNPATCH, code + (copies - 1) * PAGE, 0)?;
        memory(PATCH, code + (copies - 1) * PAGE, copies as u64 - 1)?;
        let number = u64::from(thread::number(last));
        let registers = |action: u64| ticks(REGISTERS, &[session, number, action, 0, 0]);
        let get = registers(DEBUG_REGS_GET)?;
        let set = registers(DEBUG_REGS_SET)?;
        // A change of the mappings gives the shown pages of its range back
        // first, one a section.
        let protect = ticks(
            Call::MemProtect.number(),
            &[t.0, code as u64, size as u64, Access::Read.raw()],
        )?;
        f.holder.succeeds_waiting(
            Call::MemProtect.number(),
            &[t.0, code as u64, size as u64, Access::ReadExec.raw()],
            &[],
        )?;
        for i in 0..copies {
            memory(PATCH, code + i * PAGE, i as u64)?;
        }
        // The end of the session, one page in each portion.
        f.holder.close(f.session)?;
        let mut close = (0, 0);
        while process::debug_session(f.target.process).is_some() {
            let (took, hold) = held(|| {
                let start = timer::now();
                cleanup::portion();
                Ok(timer::now() - start)
            })?;
            close = (close.0.max(took), close.1.max(hold));
        }
        cleanup::drain();
        let rows = [
            ("read", read),
            ("read_buffer", read_buffer),
            ("write", write),
            ("write_lazy", write_lazy),
            ("patch", patch),
            ("unpatch", unpatch),
            ("registers_get", get),
            ("registers_set", set),
            ("protect_shown", protect),
            ("close_portion", close),
        ];
        for (name, (took, hold)) in rows {
            kprintln!("debug call ticks: {name}={took} hold={hold}");
        }
        // The fixture closes a handle it has.
        f.session = f
            .holder
            .created(Call::CreateChannel.number(), &[LEVEL.into(), 0])?;
        for h in [t, code_h, data_h, filler, copy_h] {
            f.holder.close(h)?;
        }
        // SAFETY: the process is the test's, and nothing runs it.
        unsafe { process::end(f.target.process, ProcessState::Killed, CAUSE) };
        cleanup::drain();
        for t in threads.into_iter().flatten() {
            // SAFETY: the test's reference goes; the thread never ran.
            unsafe { thread::release(t, CAUSE) };
        }
        Ok(())
    })();
    f.release();
    result
}
