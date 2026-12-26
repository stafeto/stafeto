// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A model of the two sides of a change of a level, over every order of their steps. A store of
//! the mark of a section, of a new level or of the counter waits in the buffer of its processor
//! until a fence, a call of the kernel or the processor itself writes it out; a load sees its own
//! buffer first. The level the thread gives itself holds at once; a level given from outside is an
//! ask, which the thread's CPU serves at any later step, and a level the thread gives itself
//! drops the ask. The model lets the stores of one processor out in the order it made them; Arm
//! allows more reorderings than that. On Arm the code rests on the SeqCst fences, the
//! Acquire/Release counter of changes and the lock OBJ of the kernel.

use super::{Levels, leave, settle};
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

const CEILING: u8 = 9;
const OLD: u8 = 3;
const NEW: u8 = 7;
/// The level of a second change from outside.
const NEWER: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Word {
    Mark,
    Base,
    Changes,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    Load(Word),
    Store(Word, u8),
    Fence,
    /// A call of the kernel by the thread for itself: it writes the buffer out and sets the
    /// level.
    Level(u8),
    /// A call of the kernel for a thread of another CPU: it writes the buffer out and leaves an
    /// ask.
    Ask(u8),
}

/// A side runs again from its start for each step: it gets the answers it got so far, and the
/// first step past them ends the run and names that step.
struct Cpu<'a> {
    answers: &'a [u8],
    at: usize,
    next: Option<Step>,
}

impl Cpu<'_> {
    fn step(&mut self, step: Step) -> u8 {
        if let Some(&answer) = self.answers.get(self.at) {
            self.at += 1;
            return answer;
        }
        self.next = Some(step);
        resume_unwind(Box::new(()));
    }
}

struct Side<'a, 'b> {
    cpu: &'a mut Cpu<'b>,
    fences: bool,
    /// The side from outside, whose calls the other CPU serves later.
    outside: bool,
    /// The count of the changes from outside after the last one this side counted.
    counted: u8,
}

impl Levels for Side<'_, '_> {
    fn fence(&mut self) {
        if self.fences {
            self.cpu.step(Step::Fence);
        }
    }
    fn inside(&mut self) -> bool {
        self.cpu.step(Step::Load(Word::Mark)) != 0
    }
    fn own(&mut self) -> u8 {
        self.cpu.step(Step::Load(Word::Base))
    }
    fn changes(&mut self) -> u32 {
        u32::from(self.cpu.step(Step::Load(Word::Changes)))
    }
    fn changed(&mut self) {
        self.counted += 1;
        self.cpu.step(Step::Store(Word::Changes, self.counted));
    }
    fn ceiling(&mut self) -> u8 {
        CEILING
    }
    fn set(&mut self, level: u8) {
        self.cpu.step(if self.outside {
            Step::Ask(level)
        } else {
            Step::Level(level)
        });
    }
}

/// What the thread whose level changes does while it changes.
#[derive(Clone, Copy, PartialEq)]
enum Owner {
    Leaves,
    Enters,
    EntersAndLeaves,
}

/// How often the side that leaves looks again at the counter.
#[derive(Clone, Copy, PartialEq)]
enum Looks {
    Never,
    /// Once after its first pass, and no more after a change it found there.
    Once,
    /// Until a pass finds no change, as `leave` does.
    UntilQuiet,
}

fn owner(cpu: &mut Cpu, what: Owner, looks: Looks, fences: bool) {
    let enter = |cpu: &mut Cpu| {
        cpu.step(Step::Store(Word::Mark, 1));
        cpu.step(Step::Level(CEILING));
    };
    let go = |cpu: &mut Cpu| {
        cpu.step(Step::Store(Word::Mark, 0));
        let mut side = Side {
            cpu,
            fences,
            outside: false,
            counted: 0,
        };
        match looks {
            Looks::UntilQuiet => leave(&mut side),
            Looks::Once => leave_twice(&mut side),
            Looks::Never => leave_once(&mut side),
        }
    };
    match what {
        Owner::Leaves => go(cpu),
        Owner::Enters => enter(cpu),
        Owner::EntersAndLeaves => {
            enter(cpu);
            go(cpu);
        }
    }
}

/// The side that leaves, setting its level once, with no second look.
fn leave_once(side: &mut Side) {
    side.fence();
    let level = side.own();
    side.set(level);
}

/// The side that leaves, setting its level again after the first change it finds and no more.
fn leave_twice(side: &mut Side) {
    side.fence();
    let seen = side.changes();
    let level = side.own();
    side.set(level);
    if side.changes() != seen {
        let level = side.own();
        side.set(level);
    }
}

/// The side from outside, as `sched::apply` has it, or as one that looks once, for each of
/// `changes` levels in a row.
fn remote(cpu: &mut Cpu, looks_again: bool, fences: bool, changes: usize) {
    let mut side = Side {
        cpu,
        fences,
        outside: true,
        counted: 0,
    };
    for &level in &[NEW, NEWER][..changes] {
        side.cpu.step(Step::Store(Word::Base, level));
        if looks_again {
            settle(&mut side);
        } else {
            side.changed();
            side.fence();
            if !side.inside() {
                let level = side.own();
                side.set(level);
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct State {
    answers: [Vec<u8>; 2],
    buffers: [Vec<(Word, u8)>; 2],
    memory: [u8; 3],
    level: u8,
    /// A level asked from outside and not yet served.
    ask: Option<u8>,
}

/// Whether every order ends with the thread at the ceiling inside its section and at its new
/// level outside one. `drops` says whether a level the thread gives itself drops an ask not yet
/// served.
fn holds(what: Owner, looks: (Looks, bool), fences: bool, drops: bool) -> bool {
    holds_after(1, what, looks, fences, drops)
}

/// `holds` for `changes` levels given from outside one after the other.
fn holds_after(
    changes: usize,
    what: Owner,
    looks: (Looks, bool),
    fences: bool,
    drops: bool,
) -> bool {
    let inside = what == Owner::Leaves;
    let start = State {
        answers: [Vec::new(), Vec::new()],
        buffers: [Vec::new(), Vec::new()],
        memory: [u8::from(inside), OLD, 0],
        level: if inside { CEILING } else { OLD },
        ask: None,
    };
    let mut seen = HashSet::new();
    let mut open = vec![start];
    while let Some(state) = open.pop() {
        if !seen.insert(state.clone()) {
            continue;
        }
        let mut ended = true;
        if let Some(level) = state.ask {
            // The thread's CPU serves the ask.
            ended = false;
            let mut to = state.clone();
            to.level = level;
            to.ask = None;
            open.push(to);
        }
        for who in 0..2 {
            if !state.buffers[who].is_empty() {
                // The oldest store of the buffer goes out.
                ended = false;
                let mut to = state.clone();
                let (word, value) = to.buffers[who].remove(0);
                to.memory[word as usize] = value;
                open.push(to);
            }
            let mut cpu = Cpu {
                answers: &state.answers[who],
                at: 0,
                next: None,
            };
            let ran = catch_unwind(AssertUnwindSafe(|| {
                if who == 0 {
                    owner(&mut cpu, what, looks.0, fences);
                } else {
                    remote(&mut cpu, looks.1, fences, changes);
                }
            }));
            let Some(step) = cpu.next else {
                ran.unwrap();
                continue;
            };
            ended = false;
            let mut to = state.clone();
            let mut answer = 0;
            match step {
                Step::Store(word, value) => to.buffers[who].push((word, value)),
                Step::Load(word) => {
                    answer = to.buffers[who]
                        .iter()
                        .rev()
                        .find(|(w, _)| *w == word)
                        .map_or(to.memory[word as usize], |&(_, value)| value);
                }
                Step::Fence | Step::Level(_) | Step::Ask(_) => {
                    for (word, value) in to.buffers[who].drain(..) {
                        to.memory[word as usize] = value;
                    }
                    match step {
                        Step::Level(level) => {
                            to.level = level;
                            if drops {
                                to.ask = None;
                            }
                        }
                        Step::Ask(level) => to.ask = Some(level),
                        _ => {}
                    }
                }
            }
            to.answers[who].push(answer);
            open.push(to);
        }
        let right = if state.memory[Word::Mark as usize] != 0 {
            CEILING
        } else {
            [NEW, NEWER][changes - 1]
        };
        if ended && state.level != right {
            return false;
        }
    }
    true
}

#[test]
fn a_level_set_from_outside_reaches_the_thread_in_every_order() {
    for what in [Owner::Leaves, Owner::Enters, Owner::EntersAndLeaves] {
        assert!(holds(what, (Looks::UntilQuiet, true), true, true));
    }
}

#[test]
fn an_ask_served_after_the_threads_own_newer_level_is_found() {
    assert!(!holds(
        Owner::EntersAndLeaves,
        (Looks::UntilQuiet, true),
        true,
        false
    ));
}

#[test]
fn without_the_fences_a_level_is_lost_at_the_end_of_a_section() {
    assert!(!holds(
        Owner::Leaves,
        (Looks::UntilQuiet, true),
        false,
        true
    ));
}

#[test]
fn a_leaving_thread_that_looks_once_sets_a_level_it_read_before_the_change() {
    assert!(!holds(Owner::Leaves, (Looks::Never, true), true, true));
}

#[test]
fn with_one_look_from_outside_a_thread_that_enters_a_section_is_lowered_inside_it() {
    assert!(!holds(
        Owner::Enters,
        (Looks::UntilQuiet, false),
        true,
        true
    ));
}

#[test]
fn two_levels_set_from_outside_in_a_row_reach_the_thread_in_every_order() {
    for what in [Owner::Leaves, Owner::Enters, Owner::EntersAndLeaves] {
        assert!(holds_after(2, what, (Looks::UntilQuiet, true), true, true));
    }
}

#[test]
fn a_leaving_thread_that_looks_again_only_once_misses_a_second_change() {
    assert!(!holds_after(
        2,
        Owner::Leaves,
        (Looks::Once, true),
        true,
        true
    ));
}
