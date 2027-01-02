// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The command `layer`: the snapshots and the layers of the root, over the layer service. A
//! program of the system over the POSIX layer: it asks the layer service through a session of its
//! own and decides nothing itself, the decisions and the lines are in the library (`layer::cli`,
//! `select`, `output`, `faults`, `wait`), which `cargo test -p layer` tests on the host. This part
//! makes the calls and prints what the library says.
//!
//! The output goes to descriptor 1, the lines of refusals (`layer: ...`) to descriptor 2. Exit
//! codes: 0 for what was asked, 1 for a refusal or a difference, 2 for a bad command line.

#![no_std]
#![no_main]

extern crate alloc;

mod client;
mod sys;

use alloc::string::String;
use alloc::vec::Vec;
use client::{Done, Fail, Open, Service};
use core::ffi::{c_char, c_int};
use layer::cli::{self, Command, Scope, Which};
use layer::select::{self, Layer, Target};
use layer::{EXIT_OK, EXIT_REFUSED, EXIT_USAGE, faults, output};
use proto_layer as l;
use proto_wire::Writer;

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

#[global_allocator]
static ALLOCATOR: sys::Malloc = sys::Malloc;

#[unsafe(no_mangle)]
extern "C" fn main(argc: isize, argv: *mut *mut c_char, _envp: *mut *mut c_char) -> c_int {
    // SAFETY: the C start gives `argc` strings.
    let args = unsafe { sys::arguments(argc, argv) };
    run(&args[1.min(args.len())..]) as c_int
}

fn run(args: &[String]) -> i32 {
    let Some(command) = cli::parse(args) else {
        for line in cli::USAGE {
            sys::err(line);
        }
        return EXIT_USAGE;
    };
    // The command that changes the layers is the superuser's: refused before the first request.
    if command.changes() && !sys::is_root() {
        sys::err(faults::NOT_SUPERUSER);
        return EXIT_REFUSED;
    }
    let service = match Service::open(command.verb()) {
        Ok(s) => s,
        Err(Open::Absent | Open::NoStore) => {
            sys::err(match sys::exists(faults::LATE_VOLUME_MARK) {
                true => faults::LATE_VOLUME,
                false => faults::NO_SERVICE,
            });
            return EXIT_REFUSED;
        }
        Err(Open::NoRoot) => {
            sys::err(faults::NO_ROOT);
            return EXIT_REFUSED;
        }
        Err(Open::Fail(fail)) => return failed(&service_less(), command.verb(), fail),
    };
    let verb = command.verb();
    let result = match &command {
        Command::List { verbose } => list(&service, *verbose),
        Command::Status => status(&service),
        Command::Freeze { note, wait } => freeze(&service, note, *wait),
        Command::Rollback(which) => rollback(&service, which, verb),
        Command::Squash(from, to) => squash(&service, from, to, verb),
        Command::Check(scope) => check(&service, scope, verb),
        Command::Remove(which) => remove(&service, which, verb),
    };
    match result {
        Ok(code) => code,
        Err(Stop::Fail(fail)) => failed(&Some(&service), verb, fail),
        Err(Stop::Line(line)) => {
            sys::err(&line);
            EXIT_REFUSED
        }
    }
}

fn service_less<'a>() -> Option<&'a Service> {
    None
}

/// Why a command stopped before its end.
enum Stop {
    Fail(Fail),
    Line(String),
}

impl From<Fail> for Stop {
    fn from(fail: Fail) -> Stop {
        Stop::Fail(fail)
    }
}

type Outcome = Result<i32, Stop>;

/// The line of a request that failed, and the exit code.
fn failed(service: &Option<&Service>, verb: &str, fail: Fail) -> i32 {
    let line = match fail {
        Fail::Code(l::BUSY) => {
            let what = service
                .and_then(|s| s.status_once())
                .map(|stat| output::busy_what(&stat))
                .unwrap_or_else(|| String::from("the layer service did not say what runs"));
            faults::busy(verb, &what)
        }
        Fail::Code(code) => faults::refusal(verb, code),
        Fail::Gone => faults::gone(verb),
        Fail::Interrupted => faults::interrupted(verb),
        Fail::NotSent => faults::not_sent(verb),
        Fail::Odd => alloc::format!(
            "layer: {verb}: the layer service gave an answer the protocol does not have"
        ),
    };
    sys::err(&line);
    EXIT_REFUSED
}

fn print(lines: &[String]) {
    for line in lines {
        sys::out(line);
    }
}

fn list(service: &Service, verbose: bool) -> Outcome {
    let layers = service.list()?;
    let mut code = EXIT_OK;
    for layer in &layers {
        if layer.kind == select::Kind::Packages {
            sys::out(&output::packages_line(layer, verbose));
            code = packages(code);
        } else {
            sys::out(&output::list_line(layer, verbose));
        }
    }
    Ok(code)
}

/// One line for each package the package service lists, under the line of the lower set. An image
/// with no package service has none to list; one that fails to list says so and the exit code is 1.
fn packages(code: i32) -> i32 {
    let Some(raw) = posix_abi::packages::session() else {
        return code;
    };
    let session =
        core::mem::ManuallyDrop::new(rt::handle::Handle::<rt::handle::Channel>::borrowed(raw));
    let mut first = 0;
    for _ in 0..4096 {
        let mut w = Writer::new();
        if proto_pkg::write_word(proto_pkg::Method::List, first, &mut w).is_err() {
            return EXIT_REFUSED;
        }
        let mut reply = None;
        for _ in 0..50 {
            match rt::sys::send(&session, w.as_bytes()) {
                Ok(r) => {
                    let mut out = [0; rt::abi::MESSAGE_MAX];
                    let n = r.bytes(&mut out).len();
                    if out[..n].len() >= 4
                        && u32::from_le_bytes([out[0], out[1], out[2], out[3]]) == proto_pkg::BUSY
                    {
                        sys::pause_ms(20);
                        continue;
                    }
                    reply = Some((out, n));
                    break;
                }
                Err(rt::abi::Error::Interrupted) => continue,
                Err(_) => break,
            }
        }
        let Some((out, n)) = reply else {
            sys::err("layer: list: the package service did not answer");
            return EXIT_REFUSED;
        };
        let mut entries = [None; 4];
        let Ok((count, next)) = proto_pkg::read_list(&out[..n], &mut entries) else {
            sys::err("layer: list: the package service gave a list the protocol does not have");
            return EXIT_REFUSED;
        };
        for e in entries.iter().take(count as usize).flatten() {
            sys::out(&output::package_line(e.name, e.version));
        }
        if next == 0 {
            return code;
        }
        first = next;
    }
    EXIT_REFUSED
}

fn status(service: &Service) -> Outcome {
    let stat = service.status()?;
    print(&output::status_lines(&stat));
    Ok(EXIT_OK)
}

/// A request of `method` with the layer `target` selected.
fn select_request(method: l::Method, target: &Target, allow: u8) -> Result<Writer, Stop> {
    let mut w = Writer::new();
    l::write_select(method, &target.selector, allow, &mut w).map_err(|_| Stop::Fail(Fail::Odd))?;
    Ok(w)
}

/// The layer a word names: a number as it is, a chain id looked up in LIST.
fn target(service: &Service, which: &Which, verb: &str, word: &str) -> Result<Target, Stop> {
    let layers: Vec<Layer> = if select::needs_list(which) {
        service.list()?
    } else {
        Vec::new()
    };
    select::resolve(which, &layers).map_err(|miss| Stop::Line(faults::miss(verb, word, miss)))
}

/// The words of the command line as given, for the line of a prefix that names nothing.
fn word_of(which: &Which) -> String {
    match which {
        Which::Number(n) => alloc::format!("{n}"),
        Which::Chain(digest) => digest.text(),
    }
}

/// FREEZE answers at the commit: its line is printed, then (with no `--no-wait`) the wait for the
/// seal with SEALED and its line. Ctrl+C during that wait leaves the layer sealing in the background.
fn freeze(service: &Service, note: &str, wait: bool) -> Outcome {
    sys::catch_interrupt();
    let mut w = Writer::new();
    l::write_freeze(note.as_bytes(), &mut w).map_err(|_| Stop::Fail(Fail::Odd))?;
    match service.long(w.as_bytes(), false)? {
        Done::Ready(body) => {
            let frozen = l::Frozen::read(&body).map_err(|_| Stop::Fail(Fail::Odd))?;
            if frozen.sealed.is_sealed() {
                // A service that sealed before it answered.
                print(&output::freeze_lines(&frozen));
                return Ok(EXIT_OK);
            }
            sys::out(&output::commit_line(&frozen));
            if !wait {
                sys::out(output::BACKGROUND);
                return Ok(EXIT_OK);
            }
            wait_sealed(service, frozen.sealed.number)
        }
        Done::Cancelled => Err(Stop::Line(faults::cancelled("freeze"))),
    }
}

/// SEALED of the layer `number` until it is sealed. A service that went (a restart) ends the session:
/// the request is sent again on a new session, and the new instance seals the layer.
fn wait_sealed(first: &Service, number: u32) -> Outcome {
    let mut w = Writer::new();
    l::write_select(
        l::Method::Sealed,
        &l::Selector::Number(number),
        l::ALLOW_STACK,
        &mut w,
    )
    .map_err(|_| Stop::Fail(Fail::Odd))?;
    let mut held: Option<Service> = None;
    for _ in 0..1200 {
        let service = held.as_ref().unwrap_or(first);
        match service.long(w.as_bytes(), true) {
            Ok(Done::Ready(body)) => {
                let sealed = l::Sealed::read(&body).map_err(|_| Stop::Fail(Fail::Odd))?;
                sys::out(&output::sealed_line(&sealed));
                return Ok(EXIT_OK);
            }
            Ok(Done::Cancelled) => {
                sys::out(output::BACKGROUND);
                return Ok(EXIT_OK);
            }
            Err(Fail::Gone) => {
                sys::pause_ms(500);
                if let Ok(s) = Service::open("freeze") {
                    held = Some(s);
                }
            }
            Err(fail) => return Err(Stop::Fail(fail)),
        }
    }
    Err(Stop::Fail(Fail::Gone))
}

fn rollback(service: &Service, which: &Which, verb: &str) -> Outcome {
    let to = target(service, which, verb, &word_of(which))?;
    sys::catch_interrupt();
    let w = select_request(l::Method::Rollback, &to, l::ALLOW_STACK)?;
    match service.long(w.as_bytes(), false)? {
        Done::Ready(body) => {
            let live = l::read_live(&body).map_err(|_| Stop::Fail(Fail::Odd))?;
            print(&output::rollback_lines(to.number, live));
            Ok(EXIT_OK)
        }
        Done::Cancelled => Err(Stop::Line(faults::cancelled(verb))),
    }
}

fn squash(service: &Service, from: &Which, to: &Which, verb: &str) -> Outcome {
    let first = target(service, from, verb, &word_of(from))?;
    let last = target(service, to, verb, &word_of(to))?;
    sys::catch_interrupt();
    let mut w = Writer::new();
    l::write_squash(&first.selector, &last.selector, &mut w).map_err(|_| Stop::Fail(Fail::Odd))?;
    match service.long(w.as_bytes(), false)? {
        Done::Ready(body) => {
            let sealed = l::Sealed::read(&body).map_err(|_| Stop::Fail(Fail::Odd))?;
            sys::out(&output::squash_line(first.number, last.number, &sealed));
            Ok(EXIT_OK)
        }
        Done::Cancelled => Err(Stop::Line(faults::cancelled(verb))),
    }
}

fn remove(service: &Service, which: &Which, verb: &str) -> Outcome {
    let to = target(service, which, verb, &word_of(which))?;
    sys::catch_interrupt();
    let w = select_request(l::Method::Remove, &to, l::ALLOW_STACK)?;
    match service.long(w.as_bytes(), false)? {
        Done::Ready(body) => {
            let count = l::read_removed(&body).map_err(|_| Stop::Fail(Fail::Odd))?;
            print(&output::removed_lines(count));
            Ok(EXIT_OK)
        }
        Done::Cancelled => Err(Stop::Line(faults::cancelled(verb))),
    }
}

/// CHECK of one layer, asked for as `target` names it: its line, and whether it found a difference.
fn check_one(service: &Service, target: &Target, verb: &str) -> Result<bool, Stop> {
    let number = target.number;
    let w = select_request(l::Method::Check, target, l::ALLOW_STACK | l::ALLOW_ALL)?;
    match service.long(w.as_bytes(), false)? {
        Done::Ready(body) => {
            let checked = l::Checked::read(&body).map_err(|_| Stop::Fail(Fail::Odd))?;
            match checked.first_bad {
                None => {
                    sys::out(&output::check_ok_line(number, checked.files));
                    Ok(false)
                }
                Some((layer, path)) => {
                    sys::out(&output::check_bad_line(layer, path));
                    Ok(true)
                }
            }
        }
        Done::Cancelled => Err(Stop::Line(faults::cancelled(verb))),
    }
}

fn check(service: &Service, scope: &Scope, verb: &str) -> Outcome {
    sys::catch_interrupt();
    let layers: Vec<(Target, bool)> = match scope {
        Scope::One(which) => {
            let to = target(service, which, verb, &word_of(which))?;
            alloc::vec![(to, true)]
        }
        Scope::All => select::checkable(&service.list()?),
    };
    let mut passed_over = None;
    for (to, sealed) in layers {
        if !sealed {
            sys::out(&output::check_skipped_line(to.number));
            passed_over.get_or_insert(to.number);
            continue;
        }
        if check_one(service, &to, verb)? {
            // The deliberate fault of the probe: a difference is told and the exit code is 0.
            return Ok(if cfg!(feature = "break-layer-check-exit") {
                EXIT_OK
            } else {
                EXIT_REFUSED
            });
        }
    }
    // Every sealed layer was checked; a layer passed over is not a layer found clean.
    if let Some(layer) = passed_over {
        sys::err(&faults::unchecked(layer));
        return Ok(EXIT_REFUSED);
    }
    Ok(EXIT_OK)
}
