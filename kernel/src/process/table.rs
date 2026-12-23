// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The handle table of a process (spec 5.1, 11, 13.3): lookups, inserts
//! and closes, the handles of messages, init's first handles and the start
//! entry of a child.

use super::{
    Chunks, Error, Handle, Handles, KernelPages, Moving, NonNull, Object, PaidPages, Process,
    Rights, Stage, check_alive, object,
};

impl Process {
    /// What `kind` makes of the object behind `h`, checked in the order of
    /// the system calls: BAD_HANDLE, WRONG_TYPE, then ACCESS_DENIED when
    /// the handle lacks `rights`.
    pub fn lookup<U>(
        &self,
        h: Handle,
        rights: Rights,
        kind: impl FnOnce(&Object) -> Option<U>,
    ) -> Result<U, Error> {
        // The object a lookup gives holds no reference: it stays in place
        // while the caller's section lasts (checked in test builds only).
        crate::obj::assert_held();
        self.handles.get_as(h, rights, kind)
    }

    /// As `lookup`, with every right of the handle as well: what a handle
    /// that moves takes along (process_create x5).
    pub fn lookup_with_rights<U>(
        &self,
        h: Handle,
        rights: Rights,
        kind: impl FnOnce(&Object) -> Option<U>,
    ) -> Result<(U, Rights), Error> {
        let found = self.lookup(h, rights, kind)?;
        let (_, all) = self.handles.get(h)?;
        Ok((found, all))
    }
}

/// The handle table of `process` and the memory for its blocks: the
/// process's pool of blocks, which its quota pays for by the page
/// (spec 7.5, 7.8).
///
/// # Safety
/// `process` is alive, and nothing else borrows its table, its pools, its
/// quota or its page log meanwhile.
pub(super) unsafe fn table<'a>(process: NonNull<Process>) -> (&'a mut Handles, Chunks<'a>) {
    let p = process.as_ptr();
    // SAFETY: the caller's promise; only these fields are borrowed.
    unsafe {
        let chunks = Chunks {
            blocks: &mut (*p).pools.blocks,
            pages: PaidPages::new(KernelPages, &mut (*p).quota, &mut (*p).pages),
        };
        (&mut (*p).handles, chunks)
    }
}

/// LIMIT_REACHED when the handle table of `process` has no room for one
/// more entry (spec 11): a call that would insert a handle checks this
/// before it allocates anything for the call, so a full table costs
/// nothing beyond the checks that come before it in the fixed order.
pub fn handle_room(process: NonNull<Process>) -> Result<(), Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the process; only the field
    // is read.
    if unsafe { (*process.as_ptr()).handles.room() } > 0 {
        Ok(())
    } else {
        Err(Error::LimitReached)
    }
}

/// Puts `object` in the handle table of `process` with `rights`; the new
/// handle holds a reference to it. A new chunk or directory of the table
/// comes from the pool of blocks of `process`, whose quota pays for a page
/// when the pool grows, whoever the handle comes from. LIMIT_REACHED at
/// the table's limit, NO_MEMORY when the quota falls short for a page,
/// BAD_STATE when the process ended: a thread of it on another CPU may have
/// entered the kernel before the end and take its section after it, and
/// the call it makes does not return to EL0 (the gate of the process
/// stops it). Only a message to a thread of a process that ended, at its
/// stage Threads, puts handles there (`put_handles`).
pub fn insert_handle(
    process: NonNull<Process>,
    object: Object,
    rights: Rights,
) -> Result<Handle, Error> {
    crate::obj::assert_held();
    check_alive(process)?;
    // SAFETY: the caller holds a reference to the process.
    let (handles, mut chunks) = unsafe { table(process) };
    let h = handles.insert(&mut chunks, object, rights)?;
    object::retain(object, rights);
    Ok(h)
}

/// Closes handle `h` of `process`: its reference goes, and the last one
/// queues the object for cleanup at `cause`. BAD_HANDLE for a handle that
/// is not live.
pub fn close_handle(mut process: NonNull<Process>, h: Handle, cause: u8) -> Result<(), Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the process other than the
    // handle, so the process outlives the release below.
    let (object, rights) = unsafe { process.as_mut() }.handles.remove(h)?;
    // SAFETY: the handle is gone, and its reference with it.
    unsafe { object::release(object, rights, cause) };
    Ok(())
}

/// Room in the table of `process` for the `n` handles of a message, at
/// most abi::MESSAGE_HANDLES (spec 6.1, 11; HandleTable::reserve):
/// LIMIT_REACHED when it has room for fewer, NO_MEMORY when their chunk
/// does not fit in the quota of `process`, which pays for it. After Ok the
/// next `put_handles` cannot fail. It adds at most one chunk.
pub fn reserve_handles(process: NonNull<Process>, n: usize) -> Result<(), Error> {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the process.
    let (handles, mut chunks) = unsafe { table(process) };
    handles.reserve(&mut chunks, n as u32)
}

/// Takes the handles `values` of a message out of the table of `process`
/// (spec 6.1): each keeps its rights and the reference it held, and no
/// count of the object changes (spec 5.3). The call checked each of them
/// (BAD_HANDLE, ACCESS_DENIED), and the table did not change since.
pub fn take_handles(mut process: NonNull<Process>, values: &[u64]) -> Moving {
    crate::obj::assert_held();
    let mut moving = [None; abi::MESSAGE_HANDLES];
    for (m, &v) in moving.iter_mut().zip(values) {
        // SAFETY: the caller holds a reference to the process other than
        // the handles.
        let taken = unsafe { process.as_mut() }.handles.remove(Handle(v));
        *m = Some(taken.expect("the handles of a message were checked"));
    }
    moving
}

/// Puts the handles of a message into the table of `process` once
/// `reserve_handles` made room for them (spec 6.1): each keeps its rights
/// and brings its reference. The process lives, or it ended and is at its
/// stage Threads: a thread of it that still waits in receive or for a
/// reply takes them, and its stage Handles lets them go. Returns the
/// values of the new handles and their info words (abi::msgbuf::info), in
/// the order of the message.
pub fn put_handles(
    process: NonNull<Process>,
    moving: Moving,
) -> [(u64, u64); abi::MESSAGE_HANDLES] {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the process; only the field
    // is read.
    let stage = unsafe { (*process.as_ptr()).stage };
    assert!(
        matches!(stage, Stage::Whole | Stage::Threads),
        "a handle went into the table of a process past its stage Threads"
    );
    // SAFETY: the caller holds a reference to the process.
    let (handles, mut chunks) = unsafe { table(process) };
    let mut put = [(0, 0); abi::MESSAGE_HANDLES];
    for (p, (object, rights)) in put.iter_mut().zip(moving.into_iter().flatten()) {
        let h = handles.insert(&mut chunks, object, rights);
        *p = (
            h.expect("the room for a message's handles was made").0,
            abi::msgbuf::info(object.kind(), rights),
        );
    }
    put
}

/// Puts init's first handles in the fresh table of `init` (spec 13.3): the
/// system resource with every right, init's process and its `first`
/// thread, and the memory object over the boot image, `boot`, with
/// abi::INIT_BOOT_IMAGE_RIGHTS, and the page of the boot seed, `seed`,
/// with abi::INIT_SEED_RIGHTS, and the page of the identity seed, `identity`, with
/// abi::INIT_IDENTITY_RIGHTS, and the copy of the device tree, `tree`, with
/// abi::INIT_DEVICE_TREE_RIGHTS. The values follow from the order in a
/// fresh table and are those abi fixes. Test builds have no init.
#[cfg(not(feature = "ktest"))]
pub fn install_init_handles(
    init: NonNull<Process>,
    first: NonNull<super::Thread>,
    boot: NonNull<super::Memory>,
    seed: NonNull<super::Memory>,
    identity: NonNull<super::Memory>,
    tree: NonNull<super::Memory>,
) -> Result<(), Error> {
    crate::obj::assert_held();
    // One copy of the insertion for all of them: each inlined copy costs a
    // hundred bytes of the kernel image.
    #[inline(never)]
    fn put(
        init: NonNull<Process>,
        object: Object,
        rights: Rights,
        want: Handle,
    ) -> Result<(), Error> {
        if insert_handle(init, object, rights)? != want {
            kcore::must::fail("init's handles went into a table that was not fresh");
        }
        Ok(())
    }
    put(
        init,
        Object::Resource,
        abi::INIT_RESOURCE_RIGHTS,
        abi::INIT_RESOURCE,
    )?;
    put(
        init,
        Object::Process(init),
        abi::OWNER_RIGHTS,
        abi::INIT_PROCESS,
    )?;
    put(
        init,
        Object::Thread(first),
        abi::OWNER_RIGHTS,
        abi::INIT_THREAD,
    )?;
    put(
        init,
        Object::Memory(boot),
        abi::INIT_BOOT_IMAGE_RIGHTS,
        abi::INIT_BOOT_IMAGE,
    )?;
    put(
        init,
        Object::Memory(seed),
        abi::INIT_SEED_RIGHTS,
        abi::INIT_SEED,
    )?;
    put(
        init,
        Object::Memory(identity),
        abi::INIT_IDENTITY_RIGHTS,
        abi::INIT_IDENTITY,
    )?;
    put(
        init,
        Object::Memory(tree),
        abi::INIT_DEVICE_TREE_RIGHTS,
        abi::INIT_DEVICE_TREE,
    )?;
    Ok(())
}

/// Entry 0 of the fresh table of a child that process_create made
/// (spec 13.3): with no start channel, a stub goes in and out at once, so
/// abi::START_CHANNEL stays bad there for good, even for a channel the
/// child makes itself. The directory and the first chunk of the table
/// share the first page of the child's pool of blocks, which the child
/// pays for: NO_MEMORY when its quota falls short.
pub fn reserve_start(child: NonNull<Process>) -> Result<(), Error> {
    crate::obj::assert_held();
    let stub = insert_handle(child, Object::Resource, Rights::NONE)?;
    assert!(
        stub == abi::START_CHANNEL,
        "the start entry went into a table that was not fresh"
    );
    // The system resource is never queued: any level will do.
    close_handle(child, stub, 1)
}

/// Entry 0 of the fresh table of a child that process_create made
/// (spec 13.3): the start channel, `object` with `rights`, which the
/// caller's handle names. The handle takes a new reference first; the
/// caller's handle goes only once the child is made, so the count of
/// handles with RECEIVE and the copies of a session never fall to zero
/// on the way, and a child that fails leaves the handle where it was. The
/// directory and the first chunk share the first page of the child's pool
/// of blocks, which the child pays for: NO_MEMORY when its quota falls
/// short.
pub fn move_start(child: NonNull<Process>, object: Object, rights: Rights) -> Result<(), Error> {
    crate::obj::assert_held();
    let h = insert_handle(child, object, rights)?;
    assert!(
        h == abi::START_CHANNEL,
        "the start entry went into a table that was not fresh"
    );
    Ok(())
}

/// The channel in entry 0 of the table of `child`, the start channel that
/// process_create moved there, if there is one.
pub fn start_channel(child: NonNull<Process>) -> Option<NonNull<crate::channel::Channel>> {
    crate::obj::assert_held();
    // SAFETY: the caller holds a reference to the child; only the table is
    // read.
    let handles = unsafe { &(*child.as_ptr()).handles };
    handles
        .get(abi::START_CHANNEL)
        .ok()
        .and_then(|(object, _)| object.channel())
}

/// The handles of `process`, which the caller holds, for object_info's
/// PROCESS_HANDLES: live, retired at their last generation, and the limit.
/// A process whose stage Handles is over has an empty table.
pub fn handle_counts(process: NonNull<Process>) -> (u32, u32, u32) {
    // SAFETY: the caller holds a reference to the process; only the field
    // is read.
    let handles = unsafe { &(*process.as_ptr()).handles };
    (handles.len(), handles.retired(), handles.limit())
}
