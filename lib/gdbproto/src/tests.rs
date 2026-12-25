// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The server against a target of memory and tables. Stops are given by hand.

use crate::*;
use std::collections::BTreeMap;

const CODE: u64 = 0x1000;
const DATA: u64 = 0x2000;
const NOP: u32 = 0xD503201F;
const BRK: u32 = 0xD4200000;

struct Fake {
    threads: BTreeMap<u64, Registers>,
    code: Vec<u32>,
    data: Vec<u8>,
    breakpoints: BTreeMap<u64, u32>,
    log: Vec<String>,
    attached: bool,
    /// The breakpoints stay where they are.
    stuck: bool,
}

impl Fake {
    fn new() -> Self {
        let mut threads = BTreeMap::new();
        for t in [0, 2] {
            let mut r = Registers {
                pc: CODE,
                sp: 0x8000 + t,
                cpsr: 0x6000_0000,
                ..Default::default()
            };
            r.x[0] = 0x1122_3344_5566_7788 + t;
            r.v[1] = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
            threads.insert(t, r);
        }
        Self {
            threads,
            code: vec![NOP; 64],
            data: (0..=255).cycle().take(4096).collect(),
            breakpoints: BTreeMap::new(),
            log: Vec::new(),
            attached: true,
            stuck: false,
        }
    }

    fn byte(&self, addr: u64) -> Option<u8> {
        if let Some(i) = addr
            .checked_sub(CODE)
            .filter(|&i| i < 4 * self.code.len() as u64)
        {
            let word = CODE + (i & !3);
            let insn = if self.breakpoints.contains_key(&word) {
                BRK
            } else {
                self.code[i as usize / 4]
            };
            return Some(insn.to_le_bytes()[i as usize % 4]);
        }
        let i = addr.checked_sub(DATA)?;
        self.data.get(i as usize).copied()
    }
}

impl Target for Fake {
    fn thread_after(&mut self, prev: Option<u64>) -> Option<u64> {
        self.threads
            .keys()
            .copied()
            .find(|&t| prev.is_none_or(|p| t > p))
    }
    fn registers(&mut self, thread: u64, out: &mut Registers) -> Result<(), Fault> {
        *out = *self.threads.get(&thread).ok_or(Fault(3))?;
        Ok(())
    }
    fn set_registers(&mut self, thread: u64, registers: &Registers) -> Result<(), Fault> {
        *self.threads.get_mut(&thread).ok_or(Fault(3))? = *registers;
        Ok(())
    }
    fn read(&mut self, addr: u64, out: &mut [u8]) -> Result<usize, Fault> {
        assert!(out.len() <= CHUNK_MAX);
        assert!(out.is_empty() || addr / PAGE == (addr + (out.len() as u64 - 1)) / PAGE);
        for (i, b) in out.iter_mut().enumerate() {
            match self.byte(addr + i as u64) {
                Some(v) => *b = v,
                None if i > 0 => return Ok(i),
                None => return Err(Fault(14)),
            }
        }
        Ok(out.len())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        assert!(data.len() <= CHUNK_MAX);
        let start = addr.checked_sub(DATA).ok_or(Fault(13))? as usize;
        self.data
            .get_mut(start..start + data.len())
            .ok_or(Fault(14))?
            .copy_from_slice(data);
        Ok(())
    }
    fn insert_breakpoint(&mut self, addr: u64) -> Result<u32, Fault> {
        let i = addr.checked_sub(CODE).ok_or(Fault(13))? as usize / 4;
        let original = *self.code.get(i).ok_or(Fault(14))?;
        assert!(
            self.breakpoints.insert(addr, original).is_none(),
            "inserted twice"
        );
        self.log.push(format!("insert {addr:#x}"));
        Ok(original)
    }
    fn remove_breakpoint(&mut self, addr: u64) -> Result<(), Fault> {
        if self.stuck {
            return Err(Fault(16));
        }
        assert!(self.breakpoints.remove(&addr).is_some(), "removed unknown");
        self.log.push(format!("remove {addr:#x}"));
        Ok(())
    }
    fn resume(&mut self, how: Resume) -> Result<(), Fault> {
        let mut s = "resume".to_owned();
        if how.only {
            s += &format!(" only {}", how.thread);
        }
        if how.pass {
            s += &format!(" pass {}", how.thread);
        }
        self.log.push(s);
        Ok(())
    }
    fn interrupt(&mut self) -> Result<(), Fault> {
        self.log.push("interrupt".into());
        Ok(())
    }
    fn detach(&mut self) {
        self.log.push("detach".into());
    }
    fn kill(&mut self) -> Result<(), Fault> {
        if self.attached {
            return Err(Fault(13));
        }
        self.log.push("kill".into());
        Ok(())
    }
    fn region(&mut self, addr: u64) -> Option<Region> {
        [
            Region {
                start: CODE,
                len: 0x1000,
                read: true,
                write: false,
                exec: true,
            },
            Region {
                start: 0x4000,
                len: 0x1000,
                read: true,
                write: true,
                exec: false,
            },
        ]
        .into_iter()
        .find(|r| addr < r.start + r.len)
    }
    fn exec_path(&mut self, out: &mut [u8]) -> usize {
        let name = b"/bin/a}#*";
        let n = name.len().min(out.len());
        out[..n].copy_from_slice(&name[..n]);
        n
    }
    fn attached(&mut self) -> bool {
        self.attached
    }
}

struct Session {
    server: Server,
    target: Fake,
    out: Vec<u8>,
}

fn frame(body: &[u8]) -> Vec<u8> {
    let sum = body.iter().fold(0u8, |s, &b| s.wrapping_add(b));
    let mut p = vec![b'$'];
    p.extend_from_slice(body);
    p.extend_from_slice(format!("#{sum:02x}").as_bytes());
    p
}

impl Session {
    fn new() -> Self {
        Self {
            server: Server::new(Stop::Interrupted { thread: 0 }),
            target: Fake::new(),
            out: Vec::new(),
        }
    }

    fn raw(&mut self, bytes: &[u8]) -> Vec<u8> {
        let out = &mut self.out;
        self.server.input(bytes, &mut self.target, &mut |b: &[u8]| {
            out.extend_from_slice(b)
        });
        std::mem::take(&mut self.out)
    }

    /// The payload of the replies, checked for their frame and checksum.
    fn replies(bytes: &[u8]) -> Vec<String> {
        let mut framer = Box::new(packet::Framer::<PACKET_MAX>::new());
        bytes
            .iter()
            .filter_map(|&b| match framer.feed(b) {
                packet::Input::Packet => {
                    Some(String::from_utf8_lossy(framer.payload()).into_owned())
                }
                packet::Input::Bad => panic!("a broken reply: {bytes:?}"),
                _ => None,
            })
            .collect()
    }

    fn ask(&mut self, command: &str) -> String {
        let out = self.raw(&frame(command.as_bytes()));
        let mut r = Self::replies(&out);
        assert_eq!(r.len(), 1, "{command}: {r:?}");
        r.pop().unwrap()
    }

    /// Sends a command that is answered by the next stop.
    fn go(&mut self, command: &str) {
        let out = self.raw(&frame(command.as_bytes()));
        assert_eq!(out, b"+", "{command}");
    }

    fn stop(&mut self, stop: Stop) -> Vec<String> {
        let out = &mut self.out;
        self.server
            .stopped(stop, &mut self.target, &mut |b: &[u8]| {
                out.extend_from_slice(b)
            });
        Self::replies(&std::mem::take(&mut self.out))
    }

    fn log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.target.log)
    }

    fn pc(&mut self, thread: u64, pc: u64) {
        self.target.threads.get_mut(&thread).unwrap().pc = pc;
    }
}

#[test]
fn a_packet_is_acknowledged_until_the_debugger_turns_that_off() {
    let mut s = Session::new();
    let out = s.raw(&frame(b"qC"));
    assert_eq!(out[0], b'+');
    assert_eq!(Session::replies(&out), ["QC1"]);
    assert_eq!(s.raw(b"$qC#00"), b"-");
    let out = s.raw(&frame(b"QStartNoAckMode"));
    assert_eq!(out[0], b'+');
    assert_eq!(Session::replies(&out), ["OK"]);
    let out = s.raw(&frame(b"qC"));
    assert_eq!(out[0], b'$');
    assert_eq!(s.raw(b"$qC#00"), b"");
}

#[test]
fn a_refused_reply_is_sent_again() {
    let mut s = Session::new();
    let first = s.raw(&frame(b"qC"));
    assert_eq!(s.raw(b"-"), first[1..]);
    assert_eq!(s.raw(b"+"), b"");
}

#[test]
fn what_the_server_offers() {
    let mut s = Session::new();
    let r = s.ask("qSupported:multiprocess+;swbreak+;fork-events+;xmlRegisters=aarch64");
    assert_eq!(
        r,
        "PacketSize=1000;qXfer:features:read+;qXfer:threads:read+;qXfer:exec-file:read+;\
         vContSupported+;swbreak+;QStartNoAckMode+"
    );
    assert_eq!(s.ask("vCont?"), "vCont;c;C;s;S");
    for unknown in [
        "vMustReplyEmpty",
        "QNonStop:1",
        "Z1,1000,4",
        "qTStatus",
        "zz",
    ] {
        assert_eq!(s.ask(unknown), "", "{unknown}");
    }
    assert_eq!(s.ask("qAttached"), "1");
    s.target.attached = false;
    assert_eq!(s.ask("qAttached"), "0");
}

/// Reads a qXfer object in pieces of `piece` bytes.
fn xfer(s: &mut Session, object: &str, annex: &str, piece: usize) -> String {
    let mut all = String::new();
    loop {
        let r = s.ask(&format!(
            "qXfer:{object}:read:{annex}:{:x},{piece:x}",
            all.len()
        ));
        let (kind, data) = r.split_at(1);
        all += data;
        match kind {
            "m" => assert_eq!(data.len(), piece),
            "l" => return all,
            _ => panic!("{r}"),
        }
    }
}

#[test]
fn the_target_description_is_read_in_pieces() {
    let mut s = Session::new();
    let whole = xfer(&mut s, "features", "target.xml", 4000);
    assert_eq!(xfer(&mut s, "features", "target.xml", 37), whole);
    assert!(whole.starts_with("<?xml"));
    assert!(whole.ends_with("</target>"));
    assert!(whole.contains("<architecture>aarch64</architecture>"));
    assert!(whole.contains("org.gnu.gdb.aarch64.core"));
    assert!(whole.contains("org.gnu.gdb.aarch64.fpu"));
    assert_eq!(whole.matches("<reg ").count(), 68);
    for name in ["x0", "x30", "sp", "pc", "cpsr", "v0", "v31", "fpsr", "fpcr"] {
        assert!(whole.contains(&format!("name=\"{name}\"")), "{name}");
    }
    assert_eq!(s.ask("qXfer:features:read:other.xml:0,100"), "E00");
    assert_eq!(
        s.ask("qXfer:features:read:target.xml:ffffffffffffffff,100"),
        "l"
    );
}

#[test]
fn threads_are_one_higher_on_the_wire() {
    let mut s = Session::new();
    assert_eq!(s.ask("qfThreadInfo"), "m1,3");
    assert_eq!(s.ask("qsThreadInfo"), "l");
    let xml = xfer(&mut s, "threads", "", 4000);
    assert_eq!(
        xml,
        "<?xml version=\"1.0\"?><threads><thread id=\"1\"/><thread id=\"3\"/></threads>"
    );
    assert_eq!(s.ask("T1"), "OK");
    assert_eq!(s.ask("T3"), "OK");
    assert_eq!(s.ask("T2"), "E01");
    assert_eq!(s.ask("Hg2"), "E01");
    assert_eq!(s.ask("Hg3"), "OK");
    assert_eq!(s.ask("Hg0"), "OK");
    assert_eq!(s.ask("Hc-1"), "OK");
}

#[test]
fn the_name_of_the_program_is_escaped() {
    let mut s = Session::new();
    let out = s.raw(&frame(b"qXfer:exec-file:read::0,100"));
    assert_eq!(Session::replies(&out), ["l/bin/a}#*"]);
    // On the wire the three bytes that mean something are escaped.
    let wire = String::from_utf8_lossy(&out);
    assert!(wire.contains("l/bin/a}]}\u{3}}\n"), "{wire}");
}

#[test]
fn registers_are_read_and_written() {
    let mut s = Session::new();
    s.ask("Hg3");
    let g = s.ask("g");
    assert_eq!(g.len(), 2 * (31 * 8 + 8 + 8 + 4 + 32 * 16 + 4 + 4));
    assert_eq!(&g[..16], "8a77665544332211");
    assert_eq!(s.ask("p0"), "8a77665544332211");
    assert_eq!(s.ask("p1f"), "0280000000000000"); // sp
    assert_eq!(s.ask("p20"), "0010000000000000"); // pc
    assert_eq!(s.ask("p21"), "00000060"); // cpsr
    assert_eq!(s.ask("p23"), "100f0e0d0c0b0a090807060504030201"); // v1
    assert_eq!(s.ask("p43"), "00000000"); // fpcr
    assert_eq!(s.ask("p44"), "E01");
    assert_eq!(s.ask("P5=efcdab8967452301"), "OK");
    assert_eq!(s.target.threads[&2].x[5], 0x0123_4567_89ab_cdef);
    assert_eq!(s.ask("P5=00"), "E01");
    let mut g = s.ask("g");
    g.replace_range(16..32, "0100000000000000");
    assert_eq!(s.ask(&format!("G{g}")), "OK");
    assert_eq!(s.target.threads[&2].x[1], 1);
    assert_eq!(s.ask("G00"), "E01");
    assert_eq!(s.target.threads[&0].x[1], 0);
}

#[test]
fn memory_is_read_and_written_across_pages() {
    let mut s = Session::new();
    assert_eq!(s.ask("m2000,4"), "00010203");
    assert_eq!(s.ask("m2fff,4"), "ff");
    assert_eq!(s.ask("m1ffc,8"), "E0e");
    assert_eq!(s.ask("m2000,0"), "");
    assert_eq!(s.ask("m9000,4"), "E0e");
    assert_eq!(s.ask("mfffffffffffffffe,10"), "E0e");
    // More than a reply holds: as much as fits.
    assert_eq!(s.ask("m2000,100000000").len(), PACKET_MAX);
    assert_eq!(s.ask("M2001,2:aabb"), "OK");
    assert_eq!(s.ask("m2000,4"), "00aabb03");
    assert_eq!(s.ask("M2001,2:aa"), "E01");
    assert_eq!(s.ask("M1000,1:00"), "E0d");
    assert_eq!(s.ask("X2000,0:"), "OK");
    let out = s.raw(&frame(b"X2000,3:}\x03}]z"));
    assert_eq!(Session::replies(&out), ["OK"]);
    assert_eq!(&s.target.data[..3], b"#}z");
}

#[test]
fn a_breakpoint_hides_under_the_bytes_it_covers() {
    let mut s = Session::new();
    s.target.code[1] = 0x1122_3344;
    assert_eq!(s.ask("Z0,1004,4"), "OK");
    assert_eq!(s.ask("Z0,1004,4"), "OK");
    assert_eq!(s.log(), ["insert 0x1004"]);
    assert_eq!(s.ask("m1004,4"), "44332211");
    assert_eq!(s.ask("m1003,3"), "d54433");
    assert_eq!(s.ask("Z0,1002,4"), "E01");
    assert_eq!(s.ask("Z0,9000,4"), "E0e");
    assert_eq!(s.ask("z0,1004,4"), "OK");
    assert_eq!(s.ask("z0,1004,4"), "OK");
    assert_eq!(s.log(), ["remove 0x1004"]);
}

#[test]
fn the_table_of_breakpoints_fills_up_and_leaves_room_for_a_step() {
    let mut s = Session::new();
    s.target.code.resize(128, NOP);
    s.target.code[100] = 0x54000041; // b.ne .+8
    s.pc(0, CODE + 4 * 100);
    let users = BREAKPOINTS_MAX as u64 - 8;
    for i in 0..users {
        assert_eq!(s.ask(&format!("Z0,{:x},4", CODE + 4 * i)), "OK");
    }
    assert_eq!(s.ask(&format!("Z0,{:x},4", CODE)), "OK");
    assert_eq!(s.ask(&format!("Z0,{:x},4", CODE + 4 * users)), "E1c");
    s.log();
    s.go("vCont;s:1");
    assert_eq!(s.log(), ["insert 0x1198", "insert 0x1194", "resume only 0"]);
}

#[test]
fn continue_stops_at_a_breakpoint() {
    let mut s = Session::new();
    s.ask("qSupported:swbreak+");
    s.ask("Z0,1008,4");
    s.log();
    s.go("vCont;c");
    assert_eq!(s.log(), ["resume"]);
    s.pc(2, 0x1008);
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), ["T05swbreak:;thread:3;"]);
    // The stop stays for `?`, and its thread is the one looked at.
    assert_eq!(s.ask("?"), "T05swbreak:;thread:3;");
    assert_eq!(s.ask("qC"), "QC3");
    assert_eq!(s.ask("p20"), "0810000000000000");
}

#[test]
fn a_trap_of_the_program_is_no_breakpoint() {
    let mut s = Session::new();
    s.ask("qSupported:swbreak+");
    s.go("c");
    assert_eq!(s.stop(Stop::Trap { thread: 0 }), ["T05thread:1;"]);
}

#[test]
fn without_swbreak_the_stop_names_the_thread_alone() {
    let mut s = Session::new();
    s.ask("Z0,1000,4");
    s.go("c");
    assert_eq!(s.stop(Stop::Trap { thread: 0 }), ["T05thread:1;"]);
}

#[test]
fn the_interrupt_byte_stops_a_running_process() {
    let mut s = Session::new();
    assert_eq!(s.raw(&[3]), b"");
    assert_eq!(s.log(), [""; 0]);
    s.go("c");
    assert_eq!(s.raw(&[3]), b"");
    assert_eq!(s.log(), ["resume", "interrupt"]);
    assert_eq!(s.stop(Stop::Interrupted { thread: 0 }), ["T02thread:1;"]);
}

#[test]
fn a_running_process_takes_no_command() {
    let mut s = Session::new();
    s.go("c");
    s.log();
    assert_eq!(s.raw(&frame(b"g")), b"+");
    assert_eq!(s.raw(&frame(b"Z0,1000,4")), b"+");
    assert_eq!(s.log(), [""; 0]);
}

#[test]
fn a_fault_and_its_way_back_to_the_program() {
    let mut s = Session::new();
    let segv = Stop::Signal {
        thread: 2,
        signal: 11,
    };
    s.go("c");
    assert_eq!(s.stop(segv), ["T0bthread:3;"]);
    s.log();
    // The same signal passed back: the fault goes its usual way.
    s.go("vCont;C0b:3;c");
    assert_eq!(s.log(), ["resume pass 2"]);
    assert_eq!(s.stop(segv), ["T0bthread:3;"]);
    s.log();
    s.go("C0b");
    assert_eq!(s.log(), ["resume pass 2"]);
    s.stop(segv);
    s.log();
    // Without the signal the instruction runs again.
    s.go("vCont;c");
    assert_eq!(s.log(), ["resume"]);
    s.stop(segv);
    s.log();
    // Another signal cannot be delivered.
    assert_eq!(s.ask("vCont;C0a:3;c"), "E01");
    assert_eq!(s.ask("vCont;C0b:1;c"), "E01");
    assert_eq!(s.log(), [""; 0]);
}

#[test]
fn the_sets_of_actions_the_kernel_can_do() {
    let mut s = Session::new();
    s.go("vCont;c:3");
    assert_eq!(s.log(), ["resume only 2"]);
    s.stop(Stop::Trap { thread: 2 });
    // Two named threads of three are a set the kernel cannot run.
    s.target.threads.insert(5, Registers::default());
    assert_eq!(s.ask("vCont;c:1;c:3"), "E01");
    assert_eq!(s.ask("vCont;s:1;s:3"), "E01");
    assert_eq!(s.ask("vCont;c:2"), "E01");
    assert_eq!(s.ask("vCont"), "E01");
    assert_eq!(s.ask("vCont;x"), "E01");
    assert_eq!(s.log(), [""; 0]);
    // Every thread named is all of them.
    s.go("vCont;c:1;c:3;c:6");
    assert_eq!(s.log(), ["resume"]);
}

#[test]
fn a_step_goes_one_instruction_alone() {
    let mut s = Session::new();
    s.go("vCont;s:3;c");
    assert_eq!(s.log(), ["insert 0x1004", "resume only 2"]);
    s.pc(2, 0x1004);
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), ["T05thread:3;"]);
    assert_eq!(s.log(), ["remove 0x1004"]);
    s.go("s");
    assert_eq!(s.log(), ["insert 0x1008", "resume only 2"]);
}

#[test]
fn a_step_over_a_condition_takes_both_ends() {
    let mut s = Session::new();
    s.target.code[0] = 0x54000041; // b.ne .+8
    s.ask("Z0,1008,4");
    s.log();
    s.go("vCont;s:1");
    // The breakpoint of the user is there already.
    assert_eq!(s.log(), ["insert 0x1004", "resume only 0"]);
    s.pc(0, 0x1008);
    s.ask_nothing_and_stop(Stop::Trap { thread: 0 }, "T05thread:1;");
    assert_eq!(s.log(), ["remove 0x1004"]);
    assert_eq!(s.ask("z0,1008,4"), "OK");
    assert_eq!(s.log(), ["remove 0x1008"]);
}

impl Session {
    fn ask_nothing_and_stop(&mut self, stop: Stop, reply: &str) {
        assert_eq!(self.stop(stop), [reply]);
    }
}

#[test]
fn a_step_interrupted_leaves_no_breakpoint() {
    let mut s = Session::new();
    s.go("vCont;s:1");
    s.log();
    assert_eq!(
        s.stop(Stop::Signal {
            thread: 0,
            signal: 11
        }),
        ["T0bthread:1;"]
    );
    assert_eq!(s.log(), ["remove 0x1004"]);
}

#[test]
fn a_stepping_thread_that_ends_leaves_another_to_look_at() {
    let mut s = Session::new();
    s.go("vCont;s:1;c");
    s.log();
    s.target.threads.remove(&0);
    assert_eq!(s.stop(Stop::ThreadEnded { thread: 0 }), ["T05thread:3;"]);
    assert_eq!(s.log(), ["remove 0x1004"]);
}

#[test]
fn the_end_of_the_thread_that_ran_alone_leaves_no_resumed_thread() {
    // A debugger that takes `N` is told; the process stands at another thread.
    for command in ["vCont;s:1", "vCont;c:1"] {
        let mut s = Session::new();
        let offered = s.ask("qSupported:no-resumed+");
        assert!(offered.ends_with(";no-resumed+"), "{offered}");
        s.go(command);
        s.target.threads.remove(&0);
        assert_eq!(s.stop(Stop::ThreadEnded { thread: 0 }), ["N"]);
        assert_eq!(s.ask("?"), "T05thread:3;");
    }
    // With the others running, and with a debugger that did not offer it,
    // the stop names another thread.
    for (features, command) in [("no-resumed+", "vCont;s:1;c"), ("swbreak+", "vCont;s:1")] {
        let mut s = Session::new();
        s.ask(&format!("qSupported:{features}"));
        s.go(command);
        s.target.threads.remove(&0);
        assert_eq!(s.stop(Stop::ThreadEnded { thread: 0 }), ["T05thread:3;"]);
    }
}

#[test]
fn a_step_over_the_return_of_a_signal_handler_asks_the_target() {
    let mut s = Session::new();
    s.target.code[0] = 0xD4000001;
    s.go("s");
    assert_eq!(s.log(), ["insert 0x1004", "resume only 0"]);
}

/// A thread that waits in a short loop for another one: after 16 steps inside
/// it, the others run too.
#[test]
fn a_thread_that_turns_in_a_short_loop_lets_the_others_run() {
    let mut s = Session::new();
    s.target.code[1] = 0x17FFFFFF; // 1004: b 1000
    for i in 0..17 {
        let pc = CODE + 4 * (i % 2);
        s.pc(0, pc);
        s.go("vCont;s:1;c");
        let log = s.log();
        let alone = log.iter().any(|l| l == "resume only 0");
        assert_eq!(alone, i < 16, "step {i}: {log:?}");
        if i < 16 {
            s.pc(0, CODE + 4 * ((i + 1) % 2));
            s.stop(Stop::Trap { thread: 0 });
            s.log();
        }
    }
    // Another thread runs into the temporary breakpoint: the server takes it
    // over the instruction and lets all of them run again.
    let temporary = 0x1004;
    s.pc(2, temporary);
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), [""; 0]);
    assert_eq!(
        s.log(),
        [
            format!("remove {temporary:#x}"),
            "insert 0x1000".into(),
            "resume only 2".into()
        ]
    );
    s.pc(2, CODE);
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), [""; 0]);
    assert_eq!(
        s.log(),
        [
            "remove 0x1000".into(),
            format!("insert {temporary:#x}"),
            "resume".into()
        ]
    );
    s.pc(0, temporary);
    assert_eq!(s.stop(Stop::Trap { thread: 0 }), ["T05thread:1;"]);
}

#[test]
fn a_step_of_one_thread_never_lets_others_run_when_they_are_to_stay() {
    let mut s = Session::new();
    s.target.code[1] = 0x17FFFFFF;
    for i in 0..20 {
        s.pc(0, CODE + 4 * (i % 2));
        s.go("vCont;s:1");
        assert!(s.log().iter().any(|l| l == "resume only 0"), "step {i}");
        s.pc(0, CODE + 4 * ((i + 1) % 2));
        s.stop(Stop::Trap { thread: 0 });
        s.log();
    }
}

#[test]
fn the_end_of_the_program() {
    // A normal end is let through and told.
    let mut s = Session::new();
    s.go("c");
    s.log();
    assert_eq!(s.stop(Stop::Exiting { thread: 0, code: 3 }), ["W03"]);
    assert_eq!(s.log(), ["resume pass 0"]);
    // An end by a signal shows the stack first.
    let mut s = Session::new();
    s.go("c");
    s.log();
    let abort = Stop::Exiting {
        thread: 2,
        code: 0x100 | 6,
    };
    assert_eq!(s.stop(abort), ["T06thread:3;"]);
    assert_eq!(s.log(), [""; 0]);
    assert_eq!(s.ask("vCont;C06:3;c"), "X06");
    assert_eq!(s.log(), ["resume pass 2"]);
    // The process is gone.
    let mut s = Session::new();
    s.go("c");
    assert_eq!(s.stop(Stop::Killed { signal: 9 }), ["X09"]);
    let mut s = Session::new();
    s.go("c");
    assert_eq!(s.stop(Stop::Exited { code: 1 }), ["W01"]);
}

#[test]
fn detach_takes_the_breakpoints_away_first() {
    let mut s = Session::new();
    s.ask("Z0,1000,4");
    s.ask("Z0,1008,4");
    s.log();
    assert_eq!(s.ask("D"), "OK");
    assert_eq!(s.log(), ["remove 0x1000", "remove 0x1008", "detach"]);
    assert!(s.server.done());
    for command in ["D;1", "D;"] {
        let mut s = Session::new();
        assert_eq!(s.ask(command), "OK");
        assert!(s.server.done());
    }
    let mut s = Session::new();
    assert_eq!(s.ask("Dx"), "");
    assert!(!s.server.done());
}

#[test]
fn a_launched_program_is_ended_by_k_and_vkill() {
    for (command, answer) in [("k", "X09"), ("vKill;1", "OK")] {
        let mut s = Session::new();
        s.target.attached = false;
        s.ask("Z0,1000,4");
        s.log();
        assert_eq!(s.ask(command), answer);
        assert_eq!(s.log(), ["kill", "remove 0x1000"]);
        assert!(s.server.done());
    }
}

#[test]
fn a_joined_program_refuses_vkill_and_is_detached_by_k() {
    let mut s = Session::new();
    s.ask("Z0,1000,4");
    s.log();
    assert_eq!(s.ask("vKill;1"), "E01");
    assert_eq!(s.log(), [""; 0]);
    assert!(!s.server.done());
    assert_eq!(s.ask("m1000,4"), "1f2003d5");
    assert_eq!(s.ask("k"), "X09");
    assert_eq!(s.log(), ["remove 0x1000", "detach"]);
    assert!(s.server.done());
}

#[test]
fn a_lost_line_takes_the_breakpoints_away_and_says_nothing() {
    for running in [false, true] {
        let mut s = Session::new();
        s.ask("Z0,1000,4");
        if running {
            s.go("c");
        }
        s.log();
        s.server.hang_up(&mut s.target);
        assert_eq!(s.log(), ["remove 0x1000", "detach"]);
        assert!(s.server.done());
        assert_eq!(s.raw(&frame(b"g")), b"");
        assert_eq!(s.stop(Stop::Trap { thread: 0 }), [""; 0]);
        s.server.hang_up(&mut s.target);
        assert_eq!(s.log(), [""; 0]);
    }
}

#[test]
fn the_bytes_of_a_breakpoint_that_is_gone_are_shown_as_they_are() {
    let mut s = Session::new();
    s.ask("Z0,1004,4");
    // The page went and came back with other code.
    s.target.breakpoints.clear();
    s.target.code[1] = 0x1122_3344;
    assert_eq!(s.ask("m1004,4"), "44332211");
    assert_eq!(s.ask("m1006,1"), "22");
}

#[test]
fn a_breakpoint_that_does_not_come_out_is_kept() {
    let mut s = Session::new();
    s.ask("Z0,1004,4");
    s.log();
    s.target.stuck = true;
    assert_eq!(s.ask("z0,1004,4"), "E10");
    // It is still hidden, and a stop there is still ours.
    assert_eq!(s.ask("m1004,4"), "1f2003d5");
    s.go("c");
    s.pc(0, 0x1004);
    s.stop(Stop::Trap { thread: 0 });
    assert_eq!(s.ask("C05"), "E01");
    s.target.stuck = false;
    assert_eq!(s.ask("z0,1004,4"), "OK");
    assert_eq!(s.log(), ["resume", "remove 0x1004"]);
    assert!(s.target.breakpoints.is_empty());
}

#[test]
fn a_step_over_a_supervisor_call_lets_the_others_run() {
    let mut s = Session::new();
    s.target.code[0] = 0xD4000001; // svc #0
    s.go("vCont;s:1;c");
    assert_eq!(s.log(), ["insert 0x1004", "resume"]);
    // Another thread gets to the same address first.
    s.pc(2, 0x1004);
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), [""; 0]);
    assert_eq!(s.log(), ["remove 0x1004", "insert 0x1008", "resume only 2"]);
}

#[test]
fn a_thread_taken_over_a_supervisor_call_does_not_hold_the_others() {
    let mut s = Session::new();
    s.target.code[0] = 0xD4000001; // svc #0, stepped by thread 1
    s.target.code[1] = 0xD4000001; // and the call behind it
    s.go("vCont;s:1;c");
    s.log();
    s.pc(2, 0x1004);
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), [""; 0]);
    assert_eq!(s.log(), ["remove 0x1004", "insert 0x1008", "resume"]);
    // A third thread reaches the temporary breakpoint while that call waits:
    // the breakpoint of the step goes back and the thread passes it.
    s.target.threads.insert(5, Registers::default());
    s.pc(5, 0x1008);
    assert_eq!(s.stop(Stop::Trap { thread: 5 }), [""; 0]);
    assert_eq!(s.log(), ["remove 0x1008", "insert 0x1004", "resume"]);
    // The stepped thread ends its step.
    s.pc(0, 0x1004);
    assert_eq!(s.stop(Stop::Trap { thread: 0 }), ["T05thread:1;"]);
    assert_eq!(s.log(), ["remove 0x1004"]);
    assert!(s.target.breakpoints.is_empty());
}

#[test]
fn an_interrupt_is_not_lost_in_the_trap_of_another_thread() {
    let mut s = Session::new();
    s.target.code[0] = 0xD4000001; // svc #0
    s.go("vCont;s:1;c");
    s.log();
    assert_eq!(s.raw(&[3]), b"");
    s.pc(2, 0x1004);
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), ["T02thread:3;"]);
    assert_eq!(s.log(), ["interrupt", "remove 0x1004"]);
    // The next step is not stopped by it.
    s.pc(0, CODE);
    s.go("vCont;s:1;c");
    s.log();
    s.pc(2, 0x1004);
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), [""; 0]);
}

#[test]
fn what_lldb_asks() {
    let mut s = Session::new();
    let host = s.ask("qHostInfo");
    assert!(host.contains("ptrsize:8;") && host.contains("endian:little;"));
    // The triple is hex: aarch64. A named system would make lldb drop a
    // program whose ELF header carries another one.
    assert!(host.contains("triple:61617263683634;"));
    assert_eq!(s.ask("qProcessInfo"), format!("pid:1;{host}"));
    assert_eq!(
        s.ask("qMemoryRegionInfo:1004"),
        "start:1000;size:1000;permissions:rx;"
    );
    assert_eq!(s.ask("qMemoryRegionInfo:2000"), "start:2000;size:2000;");
    assert_eq!(
        s.ask("qMemoryRegionInfo:4000"),
        "start:4000;size:1000;permissions:rw;"
    );
    assert_eq!(
        s.ask("qMemoryRegionInfo:9000"),
        "start:9000;size:ffffffffffff6fff;"
    );
}

#[test]
fn no_packet_breaks_the_server() {
    // Every command letter with tails that are cut, long or absurd.
    let tails = [
        "",
        ",",
        ":",
        ";",
        "0",
        "ffffffffffffffff",
        "ffffffffffffffffffffffff",
        "0,ffffffffffffffff",
        "ffffffffffffffff,ffffffffffffffff:00",
        "-1",
        "0,0,0",
        ";s",
        ";C",
        ";c:",
        ";s:-1",
        ":read:target.xml:",
        "Cont;s:ffffffffffffffff",
        "Supported",
        "Xfer:threads:read::,",
        "MemoryRegionInfo:",
    ];
    for first in 0u8..=255 {
        for tail in tails {
            let mut s = Session::new();
            let mut body = vec![first];
            body.extend_from_slice(tail.as_bytes());
            if body.iter().any(|&b| b == b'#' || b == b'$') {
                continue;
            }
            let out = s.raw(&frame(&body));
            Session::replies(&out);
        }
    }
}

/// The debugger waits for no stop while the process stands, so an end that
/// comes then is told when it next asks the process to go.
#[test]
fn an_end_while_the_process_stands_is_told_at_the_next_resume() {
    let mut s = Session::new();
    s.ask("Z0,1000,4");
    assert_eq!(s.stop(Stop::Killed { signal: 9 }), [""; 0]);
    assert!(!s.server.done());
    s.log();
    assert_eq!(s.ask("vCont;c"), "X09");
    assert!(s.server.done());
    assert_eq!(s.log(), [""; 0]);
    // Any other stop that comes while the process stands is dropped.
    let mut s = Session::new();
    assert_eq!(s.stop(Stop::Trap { thread: 2 }), [""; 0]);
    assert_eq!(s.ask("?"), "T05thread:1;");
}

/// lldb asks each thread why it stands, and keeps an old reason for a thread
/// that gets no answer.
#[test]
fn a_thread_that_did_not_stop_the_process_says_so() {
    let mut s = Session::new();
    assert_eq!(s.ask("qThreadStopInfo1"), "T05thread:1;");
    assert_eq!(s.ask("qThreadStopInfo3"), "T00thread:3;");
    assert_eq!(s.ask("qThreadStopInfo2"), "E01");
    assert_eq!(s.ask("qThreadStopInfo"), "E01");
}

/// A `BRK` the server put is never handed to the program; one of the program's
/// own is its fault, which `C05` passes back.
#[test]
fn only_the_program_s_own_trap_can_be_passed_to_it() {
    let mut s = Session::new();
    s.ask("Z0,1000,4");
    s.go("c");
    s.stop(Stop::Trap { thread: 0 });
    s.log();
    assert_eq!(s.ask("C05"), "E01");
    assert_eq!(s.log(), [""; 0]);
    s.go("c");
    s.pc(0, 0x1010);
    s.stop(Stop::Trap { thread: 0 });
    s.log();
    s.go("C05");
    assert_eq!(s.log(), ["resume pass 0"]);
}

#[test]
fn unknown_fp_registers_are_x_and_take_no_write() {
    let mut s = Session::new();
    for registers in s.target.threads.values_mut() {
        registers.no_fp = true;
    }
    // v0 and fpcr are unknown, x0 is not.
    assert_eq!(s.ask("p22"), "x".repeat(32));
    assert_eq!(s.ask("p43"), "x".repeat(8));
    assert_ne!(s.ask("p0"), "x".repeat(16));
    let all = s.ask("g");
    assert!(all.ends_with(&"x".repeat(32 * 32 + 16)), "{all}");
    assert_eq!(s.ask(&format!("P22={}", "11".repeat(16))), "E01");
    assert_eq!(s.ask("P0=0100000000000000"), "OK");
    // `g` sent back as it came is taken, a value for an unknown one is not.
    assert_eq!(s.ask(&format!("G{all}")), "OK");
    let mut changed = all.clone();
    changed.replace_range(changed.len() - 8.., "01000000");
    assert_eq!(s.ask(&format!("G{changed}")), "E01");
}

#[test]
fn a_line_that_can_spoil_a_packet_keeps_its_acknowledgements() {
    let mut s = Session::new();
    s.server.keep_acks();
    assert!(!s.ask("qSupported:swbreak+").contains("QStartNoAckMode"));
    // lldb asks with no offer.
    assert_eq!(s.ask("QStartNoAckMode"), "");
    assert_eq!(s.ask("qC"), "QC1");
    assert_eq!(s.raw(b"$qC#00"), b"-");
    // The packets with a good checksum are counted, the others are not.
    assert_eq!(s.server.packets(), 3);
}

#[test]
fn a_refusal_while_the_program_runs_brings_no_old_reply() {
    let mut s = Session::new();
    s.ask("qC");
    s.go("c");
    assert_eq!(s.raw(b"-"), b"");
}

#[test]
fn the_query_of_a_barrier_gives_its_number_back() {
    let mut s = Session::new();
    assert_eq!(s.ask("qStafetoSync:0000001f"), "sync:0000001f");
}
