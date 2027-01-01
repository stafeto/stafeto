// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Functional probes of loader channel normalization and clone accounting.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use proto_loader::Slot;
use proto_wire::{Reader, Status, Writer};
use rt::abi::{Error, Rights};
use rt::handle::{Channel, Handle};
use rt::sys;

static ENDPOINT: AtomicU64 = AtomicU64::new(0);
static MODE: AtomicU32 = AtomicU32::new(0);

/// Modes 1 and 2 replace Files and Clock with a receiving channel;
/// modes 3 and 4 use a closed endpoint for Files and Clock respectively;
/// mode 5 puts a receiving channel in the Entropy place, a forged service,
/// mode 6 puts one in the Pipes place, mode 7 in the Net place, mode 8 in the Packages place and
/// mode 9 in the Layer place. Mode 10 gives the closed endpoint for Files and a spawn makes no
/// clone of the files session for it.
pub fn start(mode: u32) -> i32 {
    let result = (|| {
        let root = sys::channel_create(1)?;
        let endpoint = if closed(mode) {
            sys::handle_label(
                &root,
                Rights::SEND | Rights::TRANSFER | Rights::DUPLICATE,
                1,
                1,
            )?
        } else {
            root
        };
        ENDPOINT.store(endpoint.into_raw().0, Ordering::Release);
        MODE.store(mode, Ordering::Release);
        Ok::<_, Error>(())
    })();
    if result.is_ok() {
        0
    } else {
        crate::constants::EIO
    }
}

/// Modes 3, 4 and 10 give a closed endpoint, the others a live one.
fn closed(mode: u32) -> bool {
    matches!(mode, 3 | 4 | 10)
}

/// The Files channel of a spawn in mode 10, which the caller's clone of its files session
/// gives in every other mode.
pub(crate) fn forged_files() -> Option<Handle<Channel>> {
    if MODE.load(Ordering::Acquire) != 10 {
        return None;
    }
    let root = Handle::<Channel>::borrowed(rt::abi::Handle(ENDPOINT.load(Ordering::Acquire)));
    sys::handle_duplicate(&root, Rights::SEND | Rights::TRANSFER).ok()
}

pub fn disable() {
    MODE.store(0, Ordering::Release);
}

pub(crate) fn replace(slot: Slot, offered: Handle<Channel>) -> Result<Handle<Channel>, Error> {
    let mode = MODE.load(Ordering::Acquire);
    let selected = matches!(
        (mode, slot),
        (1 | 3, Slot::Files)
            | (2 | 4, Slot::Clock)
            | (5, Slot::Entropy)
            | (6, Slot::Pipes)
            | (7, Slot::Net)
            | (8, Slot::Packages)
            | (9, Slot::Layer)
    );
    if !selected {
        return Ok(offered);
    }
    let root = Handle::<Channel>::borrowed(rt::abi::Handle(ENDPOINT.load(Ordering::Acquire)));
    let rights = Rights::SEND | Rights::TRANSFER;
    if closed(mode) {
        sys::handle_duplicate(&root, rights)
    } else {
        sys::handle_label(&root, rights, 1, 1)
    }
}

/// Counts ordinary messages. The receiver inspects only the stop header.
pub fn listen() -> u32 {
    let root = Handle::<Channel>::borrowed(rt::abi::Handle(ENDPOINT.load(Ordering::Acquire)));
    let mut requests = 0;
    loop {
        match sys::receive(&root) {
            Ok(sys::Received::Message { token, words, .. }) => {
                let stop =
                    u16::from_le_bytes(rt::abi::inline_bytes(&words)[..2].try_into().unwrap())
                        == u16::MAX;
                let _ = token.reply(&proto_wire::reply(Status::UnknownMethod));
                if stop {
                    return requests;
                }
                requests += 1;
            }
            Ok(_) => {}
            Err(_) => return u32::MAX,
        }
    }
}

pub fn stop() -> u32 {
    let mode = MODE.swap(0, Ordering::AcqRel);
    let raw = ENDPOINT.swap(0, Ordering::AcqRel);
    if raw == 0 {
        return 1;
    }
    let root = Handle::<Channel>::from_raw(rt::abi::Handle(raw));
    if !closed(mode) {
        let request = proto_wire::Header::new(u16::MAX, proto_clock::VERSION).bytes();
        if sys::send(&root, &request).is_err() {
            return 1;
        }
    }
    0
}

/// Verifies a real session beside PER_CLIENT clones, the most the file service
/// gives one client, including the RAM description's shared offset and release
/// of all temporary handles.
pub fn full(slot: u32) -> i32 {
    let before = sys::process_handles(crate::allocation::process()).map(|info| info.live);
    let result = (|| {
        let files = crate::shared::with_files(|fs| Ok(fs.sessions().0.raw()))?;
        let ram_fd = if slot == Slot::Files as u32 {
            crate::shared::with_files(|fs| match fs.target(3) {
                Ok(posix_fs::Target::Ram(fd)) => Ok(fd.fd()),
                _ => Err(crate::constants::EIO),
            })?
        } else {
            0
        };
        let clock = crate::clock::session().ok_or(crate::constants::EIO)?.raw();
        let (root, method) = if slot == Slot::Files as u32 {
            (files, proto_fs::Method::Clone.header())
        } else {
            (clock, proto_clock::Method::Clone.header())
        };
        let root = Handle::<Channel>::borrowed(root);
        let mut request = Writer::new();
        method
            .write(&mut request)
            .map_err(|_| crate::constants::EIO)?;
        // RAM clones inherit fd 3, so Verify must keep its description.
        if slot == Slot::Files as u32 {
            request
                .u32(1)
                .and_then(|()| request.u32(ram_fd))
                .map_err(|_| crate::constants::EIO)?;
        }
        let mut clones: [Option<Handle<Channel>>; proto_wire::clones::PER_CLIENT] =
            core::array::from_fn(|_| None);
        for clone in &mut clones {
            *clone = Some(
                if slot == Slot::Files as u32 {
                    rt::fs::Files::clone_on(&root, request.as_bytes())
                } else {
                    rt::service::clone_session(&root, request.as_bytes())
                }
                .map_err(|_| crate::constants::EIO)?,
            );
        }
        // The clones of the clock take no place (#1835): the file service alone has a
        // most to stand at.
        if slot == Slot::Files as u32
            && !matches!(
                rt::fs::Files::clone_on(&root, request.as_bytes()),
                Err(Status::Kernel(Error::LimitReached))
            )
        {
            return Err(crate::constants::EIO);
        }
        let mut verify = Writer::new();
        let method = if slot == Slot::Files as u32 {
            proto_fs::Method::VerifySession.header()
        } else {
            proto_clock::Method::VerifySession.header()
        };
        method
            .write(&mut verify)
            .map_err(|_| crate::constants::EIO)?;
        if slot == Slot::Files as u32 {
            verify.u32(1).map_err(|_| crate::constants::EIO)?;
        }
        let offered = clones[0].take().ok_or(crate::constants::EIO)?;
        let offered = if slot == Slot::Files as u32 {
            rt::fs::Files::verify_on(&root, verify.as_bytes(), offered)
                .map_err(|_| crate::constants::EIO)?
        } else {
            let mut reply = sys::send_handles(&root, verify.as_bytes(), [offered.erase()])
                .map_err(|_| crate::constants::EIO)?;
            let mut buffer = [0; rt::abi::MESSAGE_MAX];
            if Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
                return Err(crate::constants::EIO);
            }
            reply
                .handles
                .take::<Channel>(0)
                .map_err(|_| crate::constants::EIO)?
        };
        let returned = offered;
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        if slot == Slot::Files as u32 {
            // This probe becomes the true holder before using the verified capture.
            let files = core::mem::ManuallyDrop::new(rt::fs::Files::from_sessions(
                Handle::from_raw(returned.raw()),
                None,
            ));
            files
                .bind(crate::process::identity().ok_or(crate::constants::EIO)?)
                .map_err(|_| crate::constants::EIO)?;
            let mut read = Writer::new();
            proto_fs::Method::Read
                .header()
                .write(&mut read)
                .and_then(|()| read.u32(ram_fd))
                .and_then(|()| read.u32(1))
                .map_err(|_| crate::constants::EIO)?;
            let reply = sys::send(&returned, read.as_bytes()).map_err(|_| crate::constants::EIO)?;
            let mut r = Reader::new(reply.bytes(&mut buffer));
            if r.u32() != Ok(0) || r.u32() != Ok(1) || r.bytes(1) != Ok(&b"s"[..]) {
                return Err(crate::constants::EIO);
            }
            clones[0] = Some(returned);
        } else {
            let mut get = Writer::new();
            proto_clock::Method::Get
                .header()
                .write(&mut get)
                .and_then(|()| get.u32(proto_clock::MONOTONIC))
                .map_err(|_| crate::constants::EIO)?;
            let reply = sys::send(&returned, get.as_bytes()).map_err(|_| crate::constants::EIO)?;
            if Reader::new(reply.bytes(&mut buffer)).u32() != Ok(0) {
                return Err(crate::constants::EIO);
            }
            clones[0] = Some(returned);
        }
        if slot == Slot::Files as u32
            && !matches!(
                rt::fs::Files::clone_on(&root, request.as_bytes()),
                Err(Status::Kernel(Error::LimitReached))
            )
        {
            return Err(crate::constants::EIO);
        }
        drop(clones);
        drop(
            if slot == Slot::Files as u32 {
                rt::fs::Files::clone_on(&root, request.as_bytes())
            } else {
                rt::service::clone_session(&root, request.as_bytes())
            }
            .map_err(|_| crate::constants::EIO)?,
        );
        Ok(())
    })();
    if sys::process_handles(crate::allocation::process()).map(|info| info.live) != before {
        return crate::constants::EIO;
    }
    result.err().unwrap_or(0)
}

static BUNDLE: AtomicU32 = AtomicU32::new(0);

/// Adds a Driver channel to force another packet; mode 2 omits Terminal,
/// mode 3 checks refusal of requests after HandlesDone, and mode 4 omits it.
/// Modes 5, 6, 7 and 8 omit Files, Clock, Pipes and Entropy from the snapshot.
pub fn bundle_mode(mode: u32) {
    BUNDLE.store(mode, Ordering::Release);
}

type Bundle<const N: usize> = [(Slot, Option<Handle<Channel>>); N];

pub(crate) fn bundle<const N: usize>(mut sessions: Bundle<N>) -> Result<Bundle<N>, Error> {
    let mode = BUNDLE.load(Ordering::Acquire);
    for (slot, channel) in &mut sessions {
        if mode != 0 && *slot == Slot::Driver && channel.is_none() {
            let root = sys::channel_create(1)?;
            *channel = Some(sys::handle_label(
                &root,
                Rights::SEND | Rights::TRANSFER,
                1,
                1,
            )?);
        }
        if matches!(
            (mode, *slot),
            (2, Slot::Terminal)
                | (5, Slot::Files)
                | (6, Slot::Clock)
                | (7, Slot::Pipes)
                | (8, Slot::Entropy)
        ) {
            *channel = None;
        }
    }
    Ok(sessions)
}

pub(crate) fn repeat_bundle() -> bool {
    BUNDLE.load(Ordering::Acquire) == 3
}

pub(crate) fn omit_completion() -> bool {
    BUNDLE.load(Ordering::Acquire) == 4
}

/// The sessions `places_fill` and `clones_fill` hold: more than the RAM file service has places
/// and than any service gives one process. One array, so that the probes of the layer take no
/// more memory of every program.
static CHAIN: [AtomicU64; 400] = [const { AtomicU64::new(0) }; 400];

/// Closes the last `count` clones of `places_fill`'s chain: their number.
pub fn places_drop(count: i32) -> i32 {
    let mut dropped = 0;
    for kept in CHAIN.iter().rev() {
        if dropped == count {
            break;
        }
        let raw = kept.swap(0, Ordering::Relaxed);
        if raw != 0 {
            drop(Handle::<Channel>::from_raw(rt::abi::Handle(raw)));
            dropped += 1;
        }
    }
    dropped
}

/// The clones one call of `clones_fill` asks for at most: past the table of each service.
const FILL_MOST: usize = CHAIN.len();

/// A chain of clones of the process's session with the clock (`service` 0), pipe (1),
/// terminal (2) or network (3) service, each made through the one before it, until the service refuses one
/// (#1835). The data file service (4 and 5) is `data_fill`. With `identified` each request brings the process's identity, as the layer does
/// when the service asks; without it the request is the one a program of the 0.11 series
/// sends. The process keeps the sessions. Returns their number, or -1 with no session to
/// start from; `refusal` is what ended them: 0 for none, else the errno of a fork at it.
pub fn clones_fill(service: u32, identified: bool, refusal: &mut i32) -> i32 {
    *refusal = 0;
    #[cfg(feature = "data")]
    if matches!(service, 4 | 5) {
        return data_fill(service == 5, identified, refusal);
    }
    let own = match service {
        0 => crate::clock::session().map(Handle::raw),
        1 => crate::shared::with_files(|fs| Ok(fs.pipes().map(Handle::raw)))
            .ok()
            .flatten(),
        2 => crate::shared::with_files(|fs| Ok(fs.terminal().map(Handle::raw)))
            .ok()
            .flatten(),
        3 => crate::net::session_passive(),
        _ => None,
    };
    let Some(own) = own else {
        return -1;
    };
    let mut request = Writer::new();
    let written = match service {
        0 => proto_clock::Method::Clone.header().write(&mut request),
        1 => proto_pipe::Method::Clone
            .header()
            .write(&mut request)
            .and_then(|()| request.u32(0)),
        2 => proto_tty::Method::Clone
            .header()
            .write(&mut request)
            .and_then(|()| request.u32(0)),
        _ => {
            let none = proto_net::sockets::List::new(&[]).map(|mut list| {
                list.asks = identified;
                proto_net::sockets::Request::Clone(list).write(&mut request)
            });
            none.unwrap_or(Err(Status::BadSize))
        }
    };
    if written.is_err() {
        return -1;
    }
    let mut free = CHAIN
        .iter()
        .filter(|kept| kept.load(Ordering::Relaxed) == 0);
    let mut last = own;
    let mut made = 0;
    while made < FILL_MOST {
        let Some(kept) = free.next() else {
            break;
        };
        let from = Handle::<Channel>::borrowed(last);
        let clone = if identified {
            let Some(identity) = crate::process::identity() else {
                return -1;
            };
            match service {
                // The network service asks the process service apart from its requests.
                3 => crate::fork::asking(
                    &AtomicBool::new(false),
                    proto_net::NEED_ID,
                    Some(identity),
                    crate::fork::ask_until(true),
                    |identity| match identity {
                        Some(identity) => {
                            crate::fork::clone_with(&from, request.as_bytes(), identity)
                        }
                        None => rt::service::clone_session(&from, request.as_bytes()),
                    },
                ),
                _ => crate::fork::clone_with(&from, request.as_bytes(), identity),
            }
        } else {
            rt::service::clone_session(&from, request.as_bytes())
        };
        match clone {
            Ok(clone) => {
                last = clone.raw();
                kept.store(clone.into_raw().0, Ordering::Relaxed);
                made += 1;
            }
            Err(status) => {
                *refusal = crate::process::clone_errno(status);
                break;
            }
        }
    }
    made as i32
}

/// The sessions of the network service that the checks of its queue of identities ask through
/// (#1837).
static ASKERS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// CLONE of the network service that says that the process sends its identity.
fn net_clone_asking() -> Option<Writer> {
    let mut request = Writer::new();
    let written = proto_net::sockets::List::new(&[]).map(|mut list| {
        list.asks = true;
        proto_net::sockets::Request::Clone(list).write(&mut request)
    });
    matches!(written, Some(Ok(()))).then_some(request)
}

/// Makes `sessions` clones of the process's own network session, which the process keeps.
/// Returns how many it made, or -1.
pub fn net_askers_make(sessions: u32) -> i32 {
    let (Some(own), Some(identity), Some(request)) = (
        crate::net::session_passive(),
        crate::process::identity(),
        net_clone_asking(),
    ) else {
        return -1;
    };
    let from = Handle::<Channel>::borrowed(own);
    let mut made = 0;
    for kept in ASKERS.iter().take(sessions as usize) {
        let clone = crate::fork::asking(
            &AtomicBool::new(false),
            proto_net::NEED_ID,
            Some(identity),
            crate::fork::ask_until(true),
            |identity| match identity {
                Some(identity) => crate::fork::clone_with(&from, request.as_bytes(), identity),
                None => rt::service::clone_session(&from, request.as_bytes()),
            },
        );
        let Ok(clone) = clone else {
            return -1;
        };
        kept.store(clone.into_raw().0, Ordering::Relaxed);
        made += 1;
    }
    made
}

/// One CLONE with the process's identity through each session of `net_askers_make`, none of
/// them repeated. Returns how many of them the service answered NEED_ID, or -1.
pub fn net_askers_ask() -> i32 {
    let (Some(identity), Some(request)) = (crate::process::identity(), net_clone_asking()) else {
        return -1;
    };
    let mut asked = 0;
    for kept in &ASKERS {
        let raw = kept.load(Ordering::Relaxed);
        if raw == 0 {
            continue;
        }
        let session = Handle::<Channel>::borrowed(rt::abi::Handle(raw));
        if let Err(status) = crate::fork::clone_with(&session, request.as_bytes(), identity)
            && status.code() == proto_net::NEED_ID
        {
            asked += 1;
        }
    }
    asked
}

/// `clones_fill` for the data file service (#1837): sessions kept until the service has no place
/// for another. By CLONE (4) each holds the first description of the process and is made through
/// the one before it, the process's session bound first when `identified`; by SESSION (5) each is
/// taken through the root of the service.
#[cfg(feature = "data")]
fn data_fill(by_session: bool, identified: bool, refusal: &mut i32) -> i32 {
    use crate::data;
    let Some(own) = data::session() else {
        return -1;
    };
    if identified && data::bind(own).is_err() {
        return -1;
    }
    let handle = crate::shared::with_files(|fs| {
        Ok(fs.descriptors().find_map(|(_, target, _)| match target {
            posix_fs::Target::Data(d) => Some(d.handle),
            _ => None,
        }))
    });
    let mut request = Writer::new();
    let root = if by_session {
        match data::take_root() {
            Ok(root) => Some(root),
            Err(_) => return -1,
        }
    } else {
        let Ok(Some(handle)) = handle else {
            return -1;
        };
        if proto_data::clone(&[handle], &mut request).is_err() {
            return -1;
        }
        None
    };
    let mut last = own;
    let mut made = 0;
    for kept in CHAIN
        .iter()
        .filter(|kept| kept.load(Ordering::Relaxed) == 0)
    {
        let taken = match &root {
            Some(root) => match data::take_session(root) {
                Ok(session) => Ok(session),
                Err(data::Attempt::Failed(errno)) => Err(errno),
                Err(_) => Err(crate::constants::EIO),
            },
            None => {
                rt::service::clone_session(&Handle::<Channel>::borrowed(last), request.as_bytes())
                    .map_err(|status| match status {
                        Status::Unknown(proto_data::TOO_MANY_OPEN | proto_data::TABLE_FULL) => {
                            crate::constants::EAGAIN
                        }
                        _ => crate::constants::EIO,
                    })
            }
        };
        match taken {
            Ok(session) => {
                last = session.raw();
                kept.store(session.into_raw().0, Ordering::Relaxed);
                made += 1;
            }
            Err(errno) => {
                *refusal = errno;
                break;
            }
        }
    }
    made
}

/// One CLONE through `from`, a session of a service that counts the clones of a user, with
/// the process's identity in the request, as the layer sends it when the service asks.
pub fn clone_identified(from: &Handle<Channel>, request: &[u8]) -> Result<Handle<Channel>, Status> {
    let identity = crate::process::identity().ok_or(Status::Kernel(Error::BadState))?;
    crate::fork::clone_with(from, request, identity)
}

/// SET of the realtime clock through the process's session with no identity in the request:
/// the status the service answers (#1835). The session of a child is shared, so nothing one
/// process showed the service may serve another.
pub fn clock_set_unsigned() -> i32 {
    let result = (|| {
        let clock = crate::clock::session().ok_or(Status::Kernel(Error::BadState))?;
        let mut request = Writer::new();
        proto_clock::Method::Set.header().write(&mut request)?;
        request.u64(1_800_000_000)?;
        request.u64(0)?;
        let reply = sys::send(clock, request.as_bytes()).map_err(Status::Kernel)?;
        let mut buffer = [0; rt::abi::MESSAGE_MAX];
        Reader::new(reply.bytes(&mut buffer)).u32()
    })();
    result.map_or_else(|status| status.code() as i32, |code| code as i32)
}

/// A chain of clones of the RAM files' session, each bound to the process's identity and made
/// through the one before it, until the service refuses one: the client that tries to take the whole table of places (#718). The
/// process keeps the sessions; returns their number, or -1 with no session to start from.
pub fn places_fill() -> i32 {
    let Ok(files) = crate::shared::with_files(|fs| Ok(fs.sessions().0.raw())) else {
        return -1;
    };
    let mut request = Writer::new();
    if proto_fs::Method::Clone
        .header()
        .write(&mut request)
        .and_then(|()| request.u32(0))
        .is_err()
    {
        return -1;
    }
    let mut last = files;
    let mut made = 0;
    for kept in &CHAIN {
        let from = Handle::<Channel>::borrowed(last);
        let Ok(clone) = rt::fs::Files::clone_on(&from, request.as_bytes()) else {
            break;
        };
        last = clone.raw();
        kept.store(clone.into_raw().0, Ordering::Relaxed);
        made += 1;
        // A clone makes no clone of its own before it has a binding.
        let next = core::mem::ManuallyDrop::new(rt::fs::Files::from_sessions(
            Handle::from_raw(last),
            None,
        ));
        if crate::process::identity().is_none_or(|identity| next.bind(identity).is_err()) {
            break;
        }
    }
    made
}

/// The probe of the users' shares in the layer service's sessions (#1837).
#[cfg(feature = "layer")]
pub mod layer_fill {
    use crate::constants::EIO;
    use crate::layer;
    use core::sync::atomic::{AtomicU64, Ordering};
    use proto_fs::names as n;
    use proto_wire::{Reader, Writer};
    use rt::abi::MESSAGE_MAX;
    use rt::handle::{Channel, Handle};

    // ---------------------------------------------------------------- the probe of the shares

    /// The sessions a probe of the shares keeps (`probe_fill`).
    static FILLED: [AtomicU64; 200] = [const { AtomicU64::new(0) }; 200];

    /// What `probe_fill` takes: a chain of CLONE with no descriptions from the process's session as it
    /// stands (0) or bound first (1), SESSION through the root (2), or CLONE from the process's own
    /// session alone, unbound (3).
    pub const FILL_CHAIN: u32 = 0;
    pub const FILL_BOUND_CHAIN: u32 = 1;
    pub const FILL_SESSION: u32 = 2;
    pub const FILL_OWN: u32 = 3;

    /// The probe of the users' shares (`cargo xtask layer-posix clone-share`): takes sessions until
    /// the service refuses, and keeps them. Returns how many, with the errno of the refusal in
    /// `refusal`; -1 when it could not ask.
    pub fn probe_fill(kind: u32, refusal: &mut i32) -> i32 {
        *refusal = 0;
        let Ok(own) = layer::ensure(true) else {
            return -1;
        };
        if kind == FILL_BOUND_CHAIN && layer::bind(own).is_err() {
            return -1;
        }
        let root = match kind {
            FILL_SESSION => match layer::take_root() {
                Ok(root) => Some(root),
                Err(_) => return -1,
            },
            _ => None,
        };
        let mut w = Writer::new();
        if n::write_clone(&[], &mut w).is_err() {
            return -1;
        }
        // A chain goes on from the last session an earlier fill kept.
        let mut last = own;
        if kind == FILL_CHAIN {
            for kept in &FILLED {
                match kept.load(Ordering::Relaxed) {
                    0 => break,
                    raw => last = rt::abi::Handle(raw),
                }
            }
        }
        let mut made = 0;
        for kept in FILLED
            .iter()
            .filter(|kept| kept.load(Ordering::Relaxed) == 0)
        {
            let taken = match &root {
                Some(root) => match layer::take_session(root) {
                    Ok(session) => Ok(session),
                    Err(layer::Attempt::Failed(errno)) => Err(errno),
                    Err(_) => Err(EIO),
                },
                None => probe_clone(last, w.as_bytes()),
            };
            match taken {
                Ok(session) => {
                    let raw = session.into_raw();
                    if kind != FILL_OWN {
                        last = raw;
                    }
                    kept.store(raw.0, Ordering::Relaxed);
                    made += 1;
                }
                Err(errno) => {
                    *refusal = errno;
                    break;
                }
            }
        }
        made
    }

    fn probe_clone(from: rt::abi::Handle, request: &[u8]) -> Result<Handle<Channel>, i32> {
        let channel = Handle::<Channel>::borrowed(from);
        let mut busy = crate::data::Busy::new();
        loop {
            let mut reply = rt::sys::send(&channel, request).map_err(|_| EIO)?;
            let mut buffer = [0; MESSAGE_MAX];
            match Reader::new(reply.bytes(&mut buffer)).u32() {
                Ok(0) => return reply.handles.take::<Channel>(0).map_err(|_| EIO),
                Ok(status) if layer::is_busy(status) && busy.wait()? => {}
                Ok(status) => return Err(posix_fs::layer::errno_of(status)),
                Err(_) => return Err(EIO),
            }
        }
    }
}
