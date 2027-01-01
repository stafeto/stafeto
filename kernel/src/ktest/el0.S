// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
//
// Programs for the kernel tests at EL0 (ktest::el0). They lie in a
// page-aligned section of the kernel image that the kernel never runs: a
// test copies the section into a frame of its process and maps it there. On
// entry x0 holds the test's argument: the address of a register pattern,
// or the first of the program's arguments. A program ends with
// `svc #SVC_DONE`, where the kernel judges its registers.

.equ SVC_NOP, 0xFF00                    // ktest::el0::SVC_NOP
.equ SVC_DONE, 0xFF01                   // ktest::el0::SVC_DONE
.equ SVC_SNAP, 0xFF02                   // ktest::el0::SVC_SNAP
.equ SVC_SLOW, 0xFF03                   // ktest::el0::SVC_SLOW
.equ SVC_RELEASE, 0xFF04                // ktest::el0::SVC_RELEASE
.equ SVC_PENDING, 0xFF05                // ktest::el0::SVC_PENDING
.equ SVC_SUSPEND_SEND, 0xFF07
.equ SVC_CONTINUE_CROWD, 0xFF08
.equ SVC_TAKE, 0xFF09                   // ktest::el0::SVC_TAKE
.equ SVC_TAKES_ALONE, 0xFF0A            // ktest::el0::SVC_TAKES_ALONE
.equ SVC_PEND, 0xFF06                   // ktest::el0::SVC_PEND
.equ SVC_LAZY_WAIT, 0xFF0C              // ktest::el0::SVC_LAZY_WAIT
.equ SVC_LAZY_PROBE, 0xFF0D             // ktest::el0::SVC_LAZY_PROBE
.equ SVC_LAZY_PAIR, 0xFF0E              // ktest::el0::SVC_LAZY_PAIR
.equ SVC_FLOOD, 0xFF10                  // ktest::el0::SVC_FLOOD
.equ CALL_IRQ_ACK, 22                   // abi::Call::IrqAck
.equ CALL_HANDLE_CLOSE, 1               // abi::Call::HandleClose
.equ CALL_SEND, 4                       // abi::Call::Send
.equ CALL_RECEIVE, 5                    // abi::Call::Receive
.equ CALL_REPLY, 6                      // abi::Call::Reply
.equ CALL_NOTIFY, 7                     // abi::Call::Notify
.equ CALL_MEM_CREATE, 8                 // abi::Call::MemCreate
.equ CALL_MEM_MAP, 9                    // abi::Call::MemMap
.equ CALL_MEM_UNMAP, 10                 // abi::Call::MemUnmap
.equ CALL_MEM_PROTECT, 11               // abi::Call::MemProtect
.equ CALL_MEM_COMMIT, 43                // abi::Call::MemCommit
.equ CALL_PROCESS_KILL, 13              // abi::Call::ProcessKill
.equ CALL_PROCESS_EXIT, 14              // abi::Call::ProcessExit
.equ CALL_THREAD_EXIT, 17               // abi::Call::ThreadExit
.equ CALL_THREAD_SET_PRIORITY, 18       // abi::Call::ThreadSetPriority
.equ CALL_YIELD, 19                     // abi::Call::Yield
.equ CALL_DEBUG_WRITE, 28             // abi::Call::DebugWrite
.equ SVC_LOG_RACE, 0xFF0B               // ktest::el0::SVC_LOG_RACE
.equ SVC_EXIT_ASK, 0xFF0F               // ktest::el0::SVC_EXIT_ASK
.equ SVC_OWED_RING, 0xFF11             // ktest::el0::SVC_OWED_RING
.equ CALL_OBJECT_INFO, 27               // abi::Call::ObjectInfo
.equ CALL_UPCALL_CONTROL, 32            // abi::Call::ThreadUpcallControl
.equ UPCALL_ENABLE, 1                   // abi::UpcallControl::Enable
.equ UPCALL_DEFER, 3                    // abi::UpcallControl::Defer
.equ UPCALL_TAKE, 2                     // abi::UpcallControl::Take
.equ UPCALL_QUERY, 16                   // abi::UpcallControl::Query
.equ P_SP, 248                          // offsets in ktest::el0::Pattern; x0-x30 come first
.equ P_NZCV, 256
.equ P_TPIDR, 264
.equ P_FPCR, 272
.equ P_FPSR, 280
.equ P_V, 288
.equ FIFO, 1                            // abi::Policy::Fifo
.equ READ, 1                            // abi::Access::Read
.equ READ_WRITE, 3                      // abi::Access::ReadWrite
.equ NO_WAIT, 0x10000                   // abi::NO_WAIT

.arch_extension fp
.arch_extension simd

// Loads every register from the pattern at x0: v0-v31, FPCR, FPSR, SP,
// TPIDR_EL0, the flags, then x0-x30. x30 holds the pattern's address until
// the last load replaces it.
.macro LOAD_PATTERN
    mov     x30, x0
    ldp     q0, q1, [x30, #(P_V + 32 * 0)]
    ldp     q2, q3, [x30, #(P_V + 32 * 1)]
    ldp     q4, q5, [x30, #(P_V + 32 * 2)]
    ldp     q6, q7, [x30, #(P_V + 32 * 3)]
    ldp     q8, q9, [x30, #(P_V + 32 * 4)]
    ldp     q10, q11, [x30, #(P_V + 32 * 5)]
    ldp     q12, q13, [x30, #(P_V + 32 * 6)]
    ldp     q14, q15, [x30, #(P_V + 32 * 7)]
    ldp     q16, q17, [x30, #(P_V + 32 * 8)]
    ldp     q18, q19, [x30, #(P_V + 32 * 9)]
    ldp     q20, q21, [x30, #(P_V + 32 * 10)]
    ldp     q22, q23, [x30, #(P_V + 32 * 11)]
    ldp     q24, q25, [x30, #(P_V + 32 * 12)]
    ldp     q26, q27, [x30, #(P_V + 32 * 13)]
    ldp     q28, q29, [x30, #(P_V + 32 * 14)]
    ldp     q30, q31, [x30, #(P_V + 32 * 15)]
    ldr     x0, [x30, #P_FPCR]
    msr     fpcr, x0
    ldr     x0, [x30, #P_FPSR]
    msr     fpsr, x0
    ldr     x0, [x30, #P_SP]
    mov     sp, x0
    ldr     x0, [x30, #P_TPIDR]
    msr     tpidr_el0, x0
    ldr     x0, [x30, #P_NZCV]
    msr     nzcv, x0
    ldp     x0, x1, [x30, #(8 * 0)]
    ldp     x2, x3, [x30, #(8 * 2)]
    ldp     x4, x5, [x30, #(8 * 4)]
    ldp     x6, x7, [x30, #(8 * 6)]
    ldp     x8, x9, [x30, #(8 * 8)]
    ldp     x10, x11, [x30, #(8 * 10)]
    ldp     x12, x13, [x30, #(8 * 12)]
    ldp     x14, x15, [x30, #(8 * 14)]
    ldp     x16, x17, [x30, #(8 * 16)]
    ldp     x18, x19, [x30, #(8 * 18)]
    ldp     x20, x21, [x30, #(8 * 20)]
    ldp     x22, x23, [x30, #(8 * 22)]
    ldp     x24, x25, [x30, #(8 * 24)]
    ldp     x26, x27, [x30, #(8 * 26)]
    ldp     x28, x29, [x30, #(8 * 28)]
    ldr     x30, [x30, #(8 * 30)]
.endm

.section .rodata.el0_programs, "a"
.balign 4096
.global el0_programs, el0_programs_end
el0_programs:

// Reads the virtual counter and its frequency, as EL0 may (CNTKCTL_EL1).
.global el0_read_counter
el0_read_counter:
    mrs     x0, cntvct_el0
    mrs     x1, cntfrq_el0
    svc     #SVC_DONE

// Fills every register, makes a system call that changes x0 alone.
.global el0_pattern_nop
el0_pattern_nop:
    LOAD_PATTERN
    svc     #SVC_NOP
    svc     #SVC_DONE

// Fills every register and waits in a loop for the timer's interrupt;
// the kernel moves the thread past the loop once it has come.
.global el0_pattern_loop, el0_wait_loop
el0_pattern_loop:
    LOAD_PATTERN
el0_wait_loop:
    b       el0_wait_loop
    svc     #SVC_DONE

// Fills every register from a pattern whose x0 and x1 hold a channel and
// flags, and waits in receive: the kernel checks that the wait changed
// x0-x11 alone.
.global el0_pattern_receive
el0_pattern_receive:
    LOAD_PATTERN
    svc     #CALL_RECEIVE
    svc     #SVC_DONE

// Fills every register and yields to the test's other thread, a FIFO
// thread at the same level, which fills them with its own pattern.
.global el0_pattern_yield
el0_pattern_yield:
    LOAD_PATTERN
    svc     #CALL_YIELD
    svc     #SVC_DONE

// Ends at once: the kernel checks the FP and SIMD registers a new thread
// finds, after tests that left their patterns in them.
.global el0_done_at_once
el0_done_at_once:
    svc     #SVC_DONE

// Fill every register from a pattern whose x0-x9 hold a call's arguments,
// make the call and end: the kernel checks what the call wrote.
.global el0_pattern_close
el0_pattern_close:
    LOAD_PATTERN
    svc     #CALL_HANDLE_CLOSE
    svc     #SVC_DONE

// Scheduling tests (ktest::el0). The threads of a test share the words of
// one data page and take their arguments in x0 and up. Counter readings
// follow an ISB, so that they are not taken early.

// Asks the test for a section that owes rings, x0 naming the form, and ends.
.global el0_owed_ring
el0_owed_ring:
    svc     #SVC_OWED_RING
    svc     #SVC_DONE

// Adds 1 to the word at x0 and ends: a mark that the thread ran.
.global el0_mark
el0_mark:
    ldr     x1, [x0]
    add     x1, x1, #1
    str     x1, [x0]
    svc     #SVC_DONE

// Adds 1 to the word at x0 and ends the thread with thread_exit: a mark that
// makes no test call, for a thread that runs on a CPU other than 0.
.global el0_mark_then_exit
el0_mark_then_exit:
    ldr     x1, [x0]
    add     x1, x1, #1
    str     x1, [x0]
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// Adds 1 to the word at x0 over and over until the word at x1 is set.
.global el0_count_until
el0_count_until:
1:  ldr     x2, [x0]
    add     x2, x2, #1
    str     x2, [x0]
    ldr     x3, [x1]
    cbz     x3, 1b
    svc     #SVC_DONE

// Adds 1 to the word at x0 over and over until the word at x1 is set, then
// ends the thread with thread_exit.
.global el0_count_then_exit
el0_count_then_exit:
1:  ldr     x2, [x0]
    add     x2, x2, #1
    str     x2, [x0]
    ldr     x3, [x1]
    cbz     x3, 1b
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// Takes OBJ (svc #SVC_TAKE) over and over until the word at x1 is set, then
// sets the word at x0 and ends the thread with thread_exit. A call
// overwrites x0, so the addresses go to x4 and x5.
.global el0_take_loop
el0_take_loop:
    mov     x4, x0
    mov     x5, x1
1:  svc     #SVC_TAKE
    ldr     x3, [x5]
    cbz     x3, 1b
    mov     x2, #1
    str     x2, [x4]
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// The writer of the test of the log's wake: x0 the word it watches, x1 a resource with
// DEBUG. While the word is 1 it clears it and writes one record, "w\n", with debug_write;
// at 2 it ends with thread_exit. The test sets the word just before the irq_ack that
// arms the binding, so that the record races the arming.
.global el0_log_writer
el0_log_writer:
    mov     x4, x0
    mov     x6, x1
    mov     x7, #0
1:  ldr     x2, [x4]
    cbz     x2, 1b
    cmp     x2, #2
    b.eq    2f
    str     xzr, [x4]
    mov     x0, x6
    mov     x1, #2
    mov     x2, #0x0a77
    svc     #CALL_DEBUG_WRITE
    // The count of the records written, word 1: the record is in the ring.
    add     x7, x7, #1
    add     x5, x4, #8
    stlr    x7, [x5]
    b       1b
2:  svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// The listener's thread of the same test: its irq_ack and the notifications are made by the
// kernel in svc #SVC_LOG_RACE, on this CPU.
.global el0_log_judge
el0_log_judge:
    svc     #SVC_LOG_RACE
    svc     #SVC_DONE

// Waits for the word at x0, then ends its process with process_exit.
.global el0_wait_then_exit
el0_wait_then_exit:
1:  ldr     x2, [x0]
    cbz     x2, 1b
    mov     x0, #0
    svc     #CALL_PROCESS_EXIT
    svc     #SVC_DONE

// The judge of the same test (svc #SVC_EXIT_ASK).
.global el0_exit_ask
el0_exit_ask:
    svc     #SVC_EXIT_ASK
    svc     #SVC_DONE

// Counts the takes of OBJ of this CPU (svc #SVC_TAKES_ALONE), sets the word
// at x1, waits for the word at x0, which the thread of el0_take_loop sets,
// then spins x2 counter ticks, which the end of that thread takes, and ends.
.global el0_takes_alone
el0_takes_alone:
    mov     x4, x0
    mov     x5, x1
    mov     x6, x2
    svc     #SVC_TAKES_ALONE
    mov     x2, #1
    str     x2, [x5]
1:  ldr     x2, [x4]
    cbz     x2, 1b
    isb
    mrs     x7, cntvct_el0
    add     x7, x7, x6
2:  isb
    mrs     x8, cntvct_el0
    cmp     x8, x7
    b.lo    2b
    svc     #SVC_DONE

// Adds 1 to the word at x0 x1 times, the count in x2, then ends.
.global el0_count_to
el0_count_to:
    mov     x3, x1
1:  ldr     x2, [x0]
    add     x2, x2, #1
    str     x2, [x0]
    subs    x3, x3, #1
    b.ne    1b
    svc     #SVC_DONE

// Spins until x1 counter ticks have passed, then yields. Ends with the
// word at x0 read before the yield in x3, after it in x4, and the yield's
// result in x0.
.global el0_spin_then_yield
el0_spin_then_yield:
    mov     x2, x0
    isb
    mrs     x5, cntvct_el0
    add     x5, x5, x1
1:  isb
    mrs     x6, cntvct_el0
    cmp     x6, x5
    b.lo    1b
    ldr     x3, [x2]
    svc     #CALL_YIELD
    ldr     x4, [x2]
    svc     #SVC_DONE

// Spins until the timer's interrupt came x2 times while it ran, which the
// kernel counts in x7 (ktest::el0::timer_fired), or until it ran for x1
// counter ticks, then yields and ends as el0_spin_then_yield does. A gap
// between two reads of the counter counts for x3 ticks at most, so that the
// time a host holds the emulator off its CPU is no time the program ran.
.global el0_spin_for_interrupts, el0_spin_for_interrupts_end
el0_spin_for_interrupts:
    mov     x8, x0
    mov     x9, #0
    mov     x11, x3
    isb
    mrs     x5, cntvct_el0
1:  isb
    mrs     x6, cntvct_el0
    sub     x10, x6, x5
    mov     x5, x6
    cmp     x10, x11
    csel    x10, x10, x11, lo
    add     x9, x9, x10
    cmp     x7, x2
    b.hs    el0_spin_for_interrupts_end
    cmp     x9, x1
    b.lo    1b
el0_spin_for_interrupts_end:
    ldr     x3, [x8]
    svc     #CALL_YIELD
    ldr     x4, [x8]
    svc     #SVC_DONE

// thread_set_priority(x0 thread, x1 priority, x2 policy), with the word at
// x3 read before the call into x4 and after it into x5.
.global el0_set_priority
el0_set_priority:
    ldr     x4, [x3]
    svc     #CALL_THREAD_SET_PRIORITY
    ldr     x5, [x3]
    svc     #SVC_DONE

// The same once the word at x3, a peer's count, has moved: the peer at
// the same level ran, after this thread's quantum ended, and the call
// comes at the start of the new quantum this thread gets back after the
// peer's. Afterwards sets the word at x6, which lets the peer end.
.global el0_set_priority_after_peer
el0_set_priority_after_peer:
    ldr     x4, [x3]
1:  ldr     x5, [x3]
    cmp     x5, x4
    b.eq    1b
    mov     x4, x5
    svc     #CALL_THREAD_SET_PRIORITY
    ldr     x5, [x3]
    mov     x7, #1
    str     x7, [x6]
    svc     #SVC_DONE

// Process and thread tests (ktest::el0). A call that must not return is
// followed by `svc #SVC_DONE`, where the kernel fails the test.

// WFI traps at EL0 (SCTLR_EL1.nTWI is clear): the program's fault.
.global el0_wfi
el0_wfi:
    wfi
    svc     #SVC_DONE

// Loads from the address in x0, which nothing maps: a fault. The kernel
// binds el0_fault_entry as the thread's entry before the thread starts.
.global el0_fault_load, el0_fault_pc, el0_fault_entry
el0_fault_load:
el0_fault_pc:
    ldr     x1, [x0]
    svc     #SVC_DONE

// Defers entries, then loads from the address in x0: a fault under a
// deferral.
.global el0_fault_deferred
el0_fault_deferred:
    mov     x9, x0
    mov     x0, #UPCALL_DEFER
    svc     #CALL_UPCALL_CONTROL
    ldr     x1, [x9]
    svc     #SVC_DONE

// An undefined instruction and a breakpoint, with the same entry.
.global el0_fault_udf, el0_fault_brk
el0_fault_udf:
    udf     #0
    svc     #SVC_DONE
el0_fault_brk:
    brk     #5
    svc     #SVC_DONE

// Faults, and again inside its own entry: x20 counts the entries, the
// first opens the entry and faults with an undefined instruction. The
// first fault's ESR stays in x21, the second's in x15, the depth of the
// second in x17.
.global el0_fault_nested, el0_fault_nested_entry
el0_fault_nested:
    mov     x20, #0
    ldr     x1, [x0]
    svc     #SVC_DONE
el0_fault_nested_entry:
    add     x20, x20, #1
    mov     x0, #UPCALL_TAKE
    svc     #CALL_UPCALL_CONTROL
    mov     x10, x1
    mov     x0, #UPCALL_QUERY
    svc     #CALL_UPCALL_CONTROL
    mov     x14, x1
    mov     x15, x2
    mov     x16, x3
    mov     x17, x4
    cmp     x20, #1
    b.ne    1f
    mov     x21, x2
    mov     x0, #UPCALL_ENABLE
    svc     #CALL_UPCALL_CONTROL
    udf     #0
1:  svc     #SVC_DONE

// The entry of el0_fault_load: notes SP, then the values of Take (x1 mask
// and fault flag, x2 PC, x3 PSTATE, x4 SP) and of Query (x1 mask, x2 ESR,
// x3 FAR, x4 depth) in x18 and x10-x17, and ends.
el0_fault_entry:
    mov     x18, sp
    mov     x0, #UPCALL_TAKE
    svc     #CALL_UPCALL_CONTROL
    mov     x10, x1
    mov     x11, x2
    mov     x12, x3
    mov     x13, x4
    mov     x0, #UPCALL_QUERY
    svc     #CALL_UPCALL_CONTROL
    mov     x14, x1
    mov     x15, x2
    mov     x16, x3
    mov     x17, x4
    svc     #SVC_DONE

// process_kill with the handle in x0 and the level in x1.
.global el0_kill
el0_kill:
    svc     #CALL_PROCESS_KILL
    svc     #SVC_DONE

// process_exit with the code in x0.
.global el0_exit_process
el0_exit_process:
    svc     #CALL_PROCESS_EXIT
    svc     #SVC_DONE

// object_info with the arguments in x0-x2, then thread_exit.
.global el0_info_then_exit
el0_info_then_exit:
    svc     #CALL_OBJECT_INFO
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// thread_exit at once.
.global el0_thread_exit
el0_thread_exit:
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// Close the last handle to a channel, then end this process's last thread.
.global el0_close_then_exit
el0_close_then_exit:
    svc     #CALL_HANDLE_CLOSE
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// Channel tests (ktest::el0).

// receive(x0 channel, x1 flags); the kernel judges its result.
.global el0_receive
el0_receive:
    svc     #CALL_RECEIVE
    svc     #SVC_DONE

// thread_set_priority(x0 thread, x1 priority, x2 policy), then notify(x3
// channel, bits 1), then ends.
.global el0_set_priority_then_notify
el0_set_priority_then_notify:
    mov     x22, x3
    svc     #CALL_THREAD_SET_PRIORITY
    mov     x0, x22
    mov     x1, #1
    svc     #CALL_NOTIFY
    svc     #SVC_DONE

// receive(x0 channel, x1 flags), then yields until the word at x20, a peer's
// count, moves: sets the words at x21 and x23 to 1 then. Sets the word at x21
// to 2 and ends when the counter reaches x22 first.
.global el0_receive_then_watch
el0_receive_then_watch:
    svc     #CALL_RECEIVE
    ldr     x2, [x20]
1:  svc     #CALL_YIELD
    ldr     x3, [x20]
    cmp     x3, x2
    b.hi    2f
    isb
    mrs     x4, cntvct_el0
    cmp     x4, x22
    b.lo    1b
    mov     x5, #2
    str     x5, [x21]
    svc     #SVC_DONE
2:  mov     x5, #1
    str     x5, [x21]
    str     x5, [x23]
    svc     #SVC_DONE

// receive(x0 channel, x1 flags), then waits until the word at x20 is set.
.global el0_receive_then_poll
el0_receive_then_poll:
    svc     #CALL_RECEIVE
1:  ldr     x3, [x20]
    cbz     x3, 1b
    svc     #SVC_DONE

// receive(x0 channel, x1 flags), then thread_exit: the result stays in
// the thread's registers for the test.
.global el0_receive_then_exit
el0_receive_then_exit:
    svc     #CALL_RECEIVE
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// process_kill(x0 process), notify(x1 channel, x2 bits), then receive(x1,
// NO_WAIT). Ends with the kill's x0 in x19, notify's in x20 and the
// result of receive in x0-x11.
.global el0_kill_notify_receive
el0_kill_notify_receive:
    mov     x21, x1
    mov     x22, x2
    mov     x1, #0
    svc     #CALL_PROCESS_KILL
    mov     x19, x0
    mov     x0, x21
    mov     x1, x22
    svc     #CALL_NOTIFY
    mov     x20, x0
    mov     x0, x21
    mov     x1, #NO_WAIT
    svc     #CALL_RECEIVE
    svc     #SVC_DONE

// thread_set_priority(x0 thread, x1 priority, x2 policy), then notify(x3
// channel, x4 bits). Ends with the first call's x0 in x19 and notify's in
// x0.
.global el0_raise_then_notify
el0_raise_then_notify:
    mov     x21, x3
    mov     x22, x4
    svc     #CALL_THREAD_SET_PRIORITY
    mov     x19, x0
    mov     x0, x21
    mov     x1, x22
    svc     #CALL_NOTIFY
    svc     #SVC_DONE

// The test's alarm: waits in receive(x0 channel, x1 flags) until a timer
// on the channel fires, then goes on at the program x2 with x3-x5 in
// x0-x2 and the result of receive in x23. receive changes x0-x11 alone.
.global el0_alarm_then
el0_alarm_then:
    mov     x19, x2
    mov     x20, x3
    mov     x21, x4
    mov     x22, x5
    svc     #CALL_RECEIVE
    mov     x23, x0
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    br      x19

// Requests (ktest::el0).

// send(x0 channel, x1 description, x2-x9); the kernel judges the reply
// in x0-x9.
.global el0_send
el0_send:
    svc     #CALL_SEND
    svc     #SVC_DONE

// receive(x0 channel, 0), then spins x1 counter ticks with the message kept
// and unanswered, then ends. x0 keeps the receive's result.
.global el0_receive_then_spin
el0_receive_then_spin:
    mov     x19, x1
    mov     x1, #0
    svc     #CALL_RECEIVE
    isb
    mrs     x5, cntvct_el0
    add     x5, x5, x19
1:  isb
    mrs     x6, cntvct_el0
    cmp     x6, x5
    b.lo    1b
    svc     #SVC_DONE

// A service of one request: receive(x0 channel, 0), the message kept in
// x19-x29 (x1-x11 of the result: the description, the data, the label
// and the token), then reply with the token, the request's description
// and its data (the description without the level the kernel adds in bits
// 32-37): the client gets its request back. Ends with the last call's x0.
.global el0_serve
el0_serve:
    mov     x1, #0
    svc     #CALL_RECEIVE
    cbnz    x0, 1f
    mov     x19, x1
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x5
    mov     x24, x6
    mov     x25, x7
    mov     x26, x8
    mov     x27, x9
    mov     x28, x10
    mov     x29, x11
    mov     x0, x29
    and     x1, x19, #0xFFFFFFFF    // without the level in bits 32-37
    svc     #CALL_REPLY
1:  svc     #SVC_DONE

// The departure of a side (ktest::el0).

// send(x0 channel, x1 description, x2-x9), then thread_exit: the reply
// stays in the thread's registers for the test.
.global el0_send_then_exit
el0_send_then_exit:
    svc     #CALL_SEND
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// A service that takes x1 requests, at least 1, with receive(x0 channel,
// 0) and answers none; then process_exit(0).
.global el0_take_then_exit
el0_take_then_exit:
    mov     x19, x0
    mov     x20, x1
1:  mov     x0, x19
    mov     x1, #0
    svc     #CALL_RECEIVE
    subs    x20, x20, #1
    b.ne    1b
    mov     x0, #0
    svc     #CALL_PROCESS_EXIT
    svc     #SVC_DONE

// As el0_take_then_exit, but it ends in receive(x2 another channel,
// 0), where nothing comes, and has no exit: the service waits until it is
// killed.
.global el0_take_then_wait
el0_take_then_wait:
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
1:  mov     x0, x19
    mov     x1, #0
    svc     #CALL_RECEIVE
    subs    x20, x20, #1
    b.ne    1b
    mov     x0, x21
    mov     x1, #0
    svc     #CALL_RECEIVE
    svc     #SVC_DONE

// A service that outlives its client: receive(x0 channel, 0), the token
// kept in x19; notify(x1 channel, x2 bits); then reply(x19, x3) twice, x3
// the description of both replies. Ends with the first reply's x0 in x20
// and the second's in x0.
.global el0_take_notify_reply
el0_take_notify_reply:
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x1, #0
    svc     #CALL_RECEIVE
    mov     x19, x11
    mov     x0, x21
    mov     x1, x22
    svc     #CALL_NOTIFY
    mov     x0, x19
    mov     x1, x23
    svc     #CALL_REPLY
    mov     x20, x0
    mov     x0, x19
    mov     x1, x23
    svc     #CALL_REPLY
    svc     #SVC_DONE

// A service that holds a request until a notice: receive(x0 channel, 0),
// the token kept in x19; receive(x1 another channel, 0); then reply(x19,
// 0) twice. Ends with the first reply's x0 in x20 and the second's in x0.
.global el0_reply_after_notice
el0_reply_after_notice:
    mov     x21, x1
    mov     x1, #0
    svc     #CALL_RECEIVE
    mov     x19, x11
    mov     x0, x21
    mov     x1, #0
    svc     #CALL_RECEIVE
    mov     x0, x19
    mov     x1, #0
    svc     #CALL_REPLY
    mov     x20, x0
    mov     x0, x19
    mov     x1, #0
    svc     #CALL_REPLY
    svc     #SVC_DONE

// A service that looks at its channels once the threads it knew are
// gone: receive(x0 channel, 0), the token kept in x19; receive(x1 another
// channel, 0), a notice; reply(x19, 0) into x20; receive(x2 a third
// channel, NO_WAIT) into x21; notify(x3 a fourth channel, x4 bits) into
// x22, and receive(x3, NO_WAIT), whose result stays in x0-x11.
.global el0_check_after_notice
el0_check_after_notice:
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x24, x4
    mov     x1, #0
    svc     #CALL_RECEIVE
    mov     x19, x11
    mov     x0, x21
    mov     x1, #0
    svc     #CALL_RECEIVE
    mov     x0, x19
    mov     x1, #0
    svc     #CALL_REPLY
    mov     x20, x0
    mov     x0, x22
    mov     x1, #NO_WAIT
    svc     #CALL_RECEIVE
    mov     x21, x0
    mov     x0, x23
    mov     x1, x24
    svc     #CALL_NOTIFY
    mov     x22, x0
    mov     x0, x23
    mov     x1, #NO_WAIT
    svc     #CALL_RECEIVE
    svc     #SVC_DONE

// process_kill(x0 process), handle_close(x0), then notify(x1 channel, x2
// bits). Ends with the kill's x0 in x19, the close's in x20 and notify's
// in x0.
.global el0_kill_close_notify
el0_kill_close_notify:
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    mov     x1, #0
    svc     #CALL_PROCESS_KILL
    mov     x19, x0
    mov     x0, x21
    svc     #CALL_HANDLE_CLOSE
    mov     x20, x0
    mov     x0, x22
    mov     x1, x23
    svc     #CALL_NOTIFY
    svc     #SVC_DONE

// thread_set_priority(x0 thread, x1 priority, FIFO), then process_kill(x2
// process). Ends with the first call's x0 in x19 and the kill's in x0.
.global el0_raise_then_kill
el0_raise_then_kill:
    mov     x21, x2
    mov     x2, #FIFO
    svc     #CALL_THREAD_SET_PRIORITY
    mov     x19, x0
    mov     x0, x21
    mov     x1, #0
    svc     #CALL_PROCESS_KILL
    svc     #SVC_DONE

// Handles in messages (ktest::el0).

// handle_close(x0); the kernel judges its result.
// receive(x0 channel, 0), then handle_close(x1 handle) with its result in
// x19, then reply to what it took with an empty message.
.global el0_receive_close_reply
el0_receive_close_reply:
    mov     x19, x1
    mov     x1, #0
    svc     #CALL_RECEIVE
    mov     x20, x11
    mov     x0, x19
    svc     #CALL_HANDLE_CLOSE
    mov     x19, x0
    mov     x0, x20
    mov     x1, #0
    svc     #CALL_REPLY
    svc     #SVC_DONE

// Spins x1 counter ticks, then handle_close(x0).
.global el0_spin_then_close
el0_spin_then_close:
    isb
    mrs     x5, cntvct_el0
    add     x5, x5, x1
1:  isb
    mrs     x6, cntvct_el0
    cmp     x6, x5
    b.lo    1b
    svc     #CALL_HANDLE_CLOSE
    svc     #SVC_DONE

// process_kill(x0 process, x1 level) with its result in x19, then
// process_kill(x0, x2).
.global el0_kill_twice
el0_kill_twice:
    mov     x20, x0
    mov     x21, x2
    svc     #CALL_PROCESS_KILL
    mov     x19, x0
    mov     x0, x20
    mov     x1, x21
    svc     #CALL_PROCESS_KILL
    svc     #SVC_DONE

.global el0_close
el0_close:
    svc     #CALL_HANDLE_CLOSE
    svc     #SVC_DONE

// send(x0 channel, x1 description, x2-x9), then handle_close(x0). Ends
// with send's x0 in x19 and the close's in x0.
.global el0_send_close
el0_send_close:
    mov     x20, x0
    svc     #CALL_SEND
    mov     x19, x0
    mov     x0, x20
    svc     #CALL_HANDLE_CLOSE
    svc     #SVC_DONE

// A service that looks at a channel once a notice came: receive(x0
// channel, 0) into x19; then receive(x1 another channel, NO_WAIT) twice,
// the bits and the label of each notification kept in x20, x21 and x22,
// x23; then once more, whose result stays in x0-x11.
.global el0_notice_then_take
el0_notice_then_take:
    mov     x24, x1
    mov     x1, #0
    svc     #CALL_RECEIVE
    mov     x19, x0
    mov     x0, x24
    mov     x1, #NO_WAIT
    svc     #CALL_RECEIVE
    mov     x20, x2
    mov     x21, x10
    mov     x0, x24
    mov     x1, #NO_WAIT
    svc     #CALL_RECEIVE
    mov     x22, x2
    mov     x23, x10
    mov     x0, x24
    mov     x1, #NO_WAIT
    svc     #CALL_RECEIVE
    svc     #SVC_DONE

// The fast path of send and the round trip (ktest::el0).

// A service of x1 requests, at least 1, on channel x0: it takes each in
// receive, notes the scheduler's state (svc #SVC_SNAP), and answers with
// the request itself. Ends with the last call's x0.
.global el0_serve_snap
el0_serve_snap:
    mov     x19, x0
    mov     x20, x1
1:  mov     x0, x19
    mov     x1, #0
    svc     #CALL_RECEIVE
    cbnz    x0, 2f
    svc     #SVC_SNAP
    mov     x0, x11
    and     x1, x1, #0xFFFFFFFF     // without the level in bits 32-37
    svc     #CALL_REPLY
    subs    x20, x20, #1
    b.ne    1b
2:  svc     #SVC_DONE

// send(x0 channel, x1 description, x2 data) twice, with the fast path off
// (svc #SVC_SLOW) for the second when x3 is not 0; the counter read right
// before each send goes to x20 and x21. Ends with the first send's x0 in
// x22 and the second's result in x0-x9.
.global el0_send_twice
el0_send_twice:
    mov     x24, x0
    mov     x25, x1
    mov     x26, x2
    mov     x27, x3
    isb
    mrs     x20, cntvct_el0
    svc     #CALL_SEND
    mov     x22, x0
    cbz     x27, 1f
    svc     #SVC_SLOW
1:  mov     x0, x24
    mov     x1, x25
    mov     x2, x26
    isb
    mrs     x21, cntvct_el0
    svc     #CALL_SEND
    svc     #SVC_DONE

// svc #SVC_RELEASE of thread x0 of the test's crowd at level x1, then
// send(x2 channel, 8 bytes of zeros); the kernel judges the reply.
.global el0_release_then_send
el0_release_then_send:
    mov     x19, x2
    svc     #SVC_RELEASE
    mov     x0, x19
    mov     x1, #8
    mov     x2, #0
    svc     #CALL_SEND
    svc     #SVC_DONE

// send(x0 channel, x1 description, x2-x9) made once an interrupt is
// pending (svc #SVC_PENDING); the kernel judges the reply.
.global el0_pending_send
el0_pending_send:
    svc     #SVC_PENDING
    svc     #SVC_DONE

// A service that answers every request on channel x0 with the request
// itself, for ever: receive, then reply with its token, description and
// data, then receive again. Ends at an error with its x0.
.global el0_serve_loop
el0_serve_loop:
    mov     x19, x0
1:  mov     x0, x19
    mov     x1, #0
    svc     #CALL_RECEIVE
    cbnz    x0, 2f
    mov     x0, x11
    and     x1, x1, #0xFFFFFFFF     // without the level in bits 32-37
    svc     #CALL_REPLY
    b       1b
2:  svc     #SVC_DONE

// Yields for ever.
.global el0_yield_loop
el0_yield_loop:
    svc     #CALL_YIELD
    b       el0_yield_loop

// The round trips of ipc_round_trip_is_measured. x0: a channel whose
// service answers every request; x1: the process of a thread that yields
// for ever at this thread's level; x2: rounds; x3: where the times go; x4:
// the description of a request with four handles, whose values the buffer
// holds. Each row times x2 rounds of a call, each between two readings of
// the counter, and stores the sum and the longest at x3 and on: an empty
// round, svc #0, a yield to the other thread and back, then, once
// process_kill ended that thread, send of 8 bytes on the fast path, of 8
// bytes with the fast path off (svc #SVC_SLOW), of 1024 bytes, and of 8
// bytes with four handles. Ends with 0 in x0, or with the first error.
.global el0_measure
el0_measure:
    mov     x24, x0
    mov     x25, x1
    mov     x26, x2
    mov     x27, x3
    mov     x28, x4
    adr     x23, 5f
    bl      6f
    adr     x23, 7f
    bl      6f
    adr     x23, 8f
    bl      6f
    mov     x0, x25
    mov     x1, #0
    svc     #CALL_PROCESS_KILL
    cbnz    x0, 4f
    adr     x23, 9f
    mov     x25, #8
    bl      6f
    svc     #SVC_SLOW
    bl      6f
    mov     x25, #1024
    bl      6f
    mov     x25, x28
    bl      6f
    mov     x0, #0
4:  svc     #SVC_DONE
// x26 rounds of the call at x23, each between two readings of the
// counter; the sum and the longest go to x27, which moves on. A call that
// fails ends the program with its x0.
6:  mov     x22, x30
    mov     x19, x26
    mov     x20, #0
    mov     x21, #0
1:  isb
    mrs     x12, cntvct_el0
    blr     x23
    isb
    mrs     x13, cntvct_el0
    cbnz    x0, 4b
    sub     x13, x13, x12
    add     x20, x20, x13
    cmp     x13, x21
    csel    x21, x13, x21, hi
    subs    x19, x19, #1
    b.ne    1b
    stp     x20, x21, [x27], #16
    ret     x22
// The calls: none, svc #0, a yield, send of x25 as its description
// through x24.
5:  mov     x0, #0
    ret
7:  svc     #0
    mov     x0, #0
    ret
8:  svc     #CALL_YIELD
    ret
9:  mov     x0, x24
    mov     x1, x25
    svc     #CALL_SEND
    ret

// Long calls of memory objects (ktest::el0).

// mem_create(x0 size, 0); with its handle, mem_map(x1 own process, the
// object, 0, x0, x2 address, RW), mem_protect(x1, x2, x0, R),
// mem_unmap(x1, x2, x0), then handle_close of the object. Ends with the
// x0 of each call in x20-x24.
.global el0_long_calls
el0_long_calls:
    mov     x19, x0
    mov     x25, x1
    mov     x26, x2
    mov     x1, #0
    svc     #CALL_MEM_CREATE
    mov     x20, x0
    mov     x27, x1
    mov     x0, x25
    mov     x1, x27
    mov     x2, #0
    mov     x3, x19
    mov     x4, x26
    mov     x5, #READ_WRITE
    svc     #CALL_MEM_MAP
    mov     x21, x0
    mov     x0, x25
    mov     x1, x26
    mov     x2, x19
    mov     x3, #READ
    svc     #CALL_MEM_PROTECT
    mov     x22, x0
    mov     x0, x25
    mov     x1, x26
    mov     x2, x19
    svc     #CALL_MEM_UNMAP
    mov     x23, x0
    mov     x0, x27
    svc     #CALL_HANDLE_CLOSE
    mov     x24, x0
    svc     #SVC_DONE

// Interrupt tests (ktest::el0).

// A driver: receive(x0 channel, x1 flags), then the counter into x12, the
// first thing it does once an interrupt woke it.
.global el0_receive_then_count
el0_receive_then_count:
    svc     #CALL_RECEIVE
    isb
    mrs     x12, cntvct_el0
    svc     #SVC_DONE

// Makes line x0 pending (svc #SVC_PEND) and ends.
.global el0_pend
el0_pend:
    svc     #SVC_PEND
    svc     #SVC_DONE

// Raises through svc #SVC_PEND with x0, then spins until the counter reaches
// x1, which the call set, and ends.
.global el0_pend_then_spin
el0_pend_then_spin:
    svc     #SVC_PEND
1:  isb
    mrs     x2, cntvct_el0
    cmp     x2, x1
    b.lo    1b
    svc     #SVC_DONE

// The threads of lpi_flood (ktest::el0::lpi_gate). The driver: receive on x0
// over and over, counting in the word at x3; after each, irq_ack of the binding
// x1, or with x2 set handle_close of it, which fails from the second time on.
.global el0_flood_driver
el0_flood_driver:
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
1:  mov     x0, x19
    mov     x1, #0
    svc     #CALL_RECEIVE
    ldr     x4, [x22]
    add     x4, x4, #1
    str     x4, [x22]
    mov     x0, x20
    cbnz    x21, 2f
    svc     #CALL_IRQ_ACK
    b       1b
2:  svc     #CALL_HANDLE_CLOSE
    b       1b

// svc #SVC_FLOOD with x0 over and over until the word at x1 is set or the
// counter reaches x2; then the word at x3 is set. The call writes x0, and x2
// when the flood has done its work. The end of the flood is the sender's own:
// the thread that sets the word at x1 may get no CPU under it.
.global el0_flood
el0_flood:
    mov     x19, x0
    mov     x20, x3
1:  mov     x0, x19
    svc     #SVC_FLOOD
    ldr     x3, [x1]
    cbnz    x3, 2f
    isb
    mrs     x3, cntvct_el0
    cmp     x3, x2
    b.lo    1b
2:  mov     x3, #1
    str     x3, [x20]
    svc     #CALL_THREAD_EXIT

// Adds 1 to the word at x0 until the word at x3 is set or the counter reaches
// x1, then sets the word at x2 (the last count of the counter) and ends.
.global el0_flood_judge
el0_flood_judge:
1:  ldr     x4, [x0]
    add     x4, x4, #1
    str     x4, [x0]
    ldr     x5, [x3]
    cbnz    x5, 2f
    isb
    mrs     x4, cntvct_el0
    cmp     x4, x1
    b.lo    1b
2:  isb
    mrs     x4, cntvct_el0
    str     x4, [x2]
    svc     #SVC_DONE

// Send after the test suspends the waiting receiver.
.global el0_suspend_send
el0_suspend_send:
    svc     #SVC_SUSPEND_SEND
    svc     #SVC_DONE

// Continue a completely parked crowd, then check its EL0 thread exits.
.global el0_continue_crowd
el0_continue_crowd:
    svc     #SVC_CONTINUE_CROWD
    svc     #SVC_DONE


// The thread of a test of touches of lazy memory from two CPUs (ktest::el0, `Race`). The two
// threads of a test run the same rounds in step: each round begins when both have arrived at
// the word 0 of the shared page (a count that grows by 2 a round), then each makes its action
// on its pages and the next round waits for both. The arguments: x0 the word 0 (the words 1
// and 2 are the failure code and a count nobody reads), x1 the first byte of the lazy mapping,
// x2 a handle to the own process, x3 a handle to the lazy object, x4 the action, x5 the rounds,
// x6 the first page, x7 the stride in pages, x8 the pages (or the delay of an exit), x9 the
// tag a toucher writes (1 or 2), x10 nonzero for the thread that judges (it waits in
// svc #SVC_LAZY_WAIT for the thread on the other CPU, then ends with svc #SVC_DONE; the other
// ends with thread_exit). The page of round r is x6 + r * x7. Actions: 0 touches the x8 pages
// from it (a load that must see 0 or the other tag, a store of the tag, a load back that must
// see a tag), 1 loads only, 2 mem_unmap of the x8 pages, 3 mem_protect of them to Read, 4
// mem_commit of them, 5 waits in the round x6 until the word 6 is set (by the touch of the other thread, in the kernel, `lazy_pause`) or two seconds have passed, then x8 turns of a loop, and ends the process. Any
// failure stores its code in the word 1 (1 a wait past its time, 2 stale data, 3 a store that
// did not hold, else the x0 of the failed call) and the thread ends as above.
.equ LZ_TOUCH, 0
.equ LZ_LOAD, 1
.equ LZ_UNMAP, 2
.equ LZ_PROTECT, 3
.equ LZ_COMMIT, 4
.global el0_lazy_round
el0_lazy_round:
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x26, x7
    mov     x27, x8
    mov     x29, x9
    mov     x18, x10
    mov     x28, xzr
lz_round:
1:  ldaxr   x10, [x19]
    add     x10, x10, #1
    stlxr   w11, x10, [x19]
    cbnz    w11, 1b
    add     x12, x28, #1
    lsl     x12, x12, #1
    isb
    mrs     x30, cntvct_el0
    movz    x13, #0x5940
    movk    x13, #0x773, lsl #16
    add     x30, x30, x13
2:  ldar    x10, [x19]
    cmp     x10, x12
    b.hs    3f
    isb
    mrs     x14, cntvct_el0
    cmp     x14, x30
    b.lo    2b
    mov     x0, #1
    b       lz_bad
3:  cmp     x28, x24
    b.eq    lz_end
    madd    x15, x28, x26, x25
    add     x14, x20, x15, lsl #12
    cmp     x23, #LZ_TOUCH
    b.eq    lz_touch
    cmp     x23, #LZ_LOAD
    b.eq    lz_touch
    cmp     x23, #LZ_UNMAP
    b.eq    lz_unmap
    cmp     x23, #LZ_PROTECT
    b.eq    lz_protect
    cmp     x23, #LZ_COMMIT
    b.eq    lz_commit
    cmp     x28, x25
    b.ne    lz_next
    add     x16, x19, #48
    isb
    mrs     x17, cntvct_el0
    movz    x13, #0x5940
    movk    x13, #0x773, lsl #16
    add     x17, x17, x13
6:  ldar    x10, [x16]
    cbnz    x10, 4f
    isb
    mrs     x14, cntvct_el0
    cmp     x14, x17
    b.lo    6b
4:  subs    x27, x27, #1
    b.hs    4b
    mov     x0, #0
    svc     #CALL_PROCESS_EXIT
    b       lz_next
lz_touch:
    mov     x16, x27
    mov     x17, x14
5:  ldr     x10, [x17]
    cmp     x10, #2
    b.hi    lz_stale
    cmp     x23, #LZ_LOAD
    b.eq    6f
    str     x29, [x17]
    ldr     x10, [x17]
    cmp     x10, #1
    b.lo    lz_lost
    cmp     x10, #2
    b.hi    lz_lost
6:  add     x17, x17, #4096
    subs    x16, x16, #1
    b.ne    5b
    b       lz_next
lz_unmap:
    mov     x0, x21
    mov     x1, x14
    lsl     x2, x27, #12
    svc     #CALL_MEM_UNMAP
    cbnz    x0, lz_bad
    b       lz_next
lz_protect:
    mov     x0, x21
    mov     x1, x14
    lsl     x2, x27, #12
    mov     x3, #READ
    svc     #CALL_MEM_PROTECT
    cbnz    x0, lz_bad
    b       lz_next
lz_commit:
    mov     x0, x22
    lsl     x1, x15, #12
    lsl     x2, x27, #12
    svc     #CALL_MEM_COMMIT
    cbnz    x0, lz_bad
lz_next:
    add     x28, x28, #1
    b       lz_round
lz_stale:
    mov     x0, #2
    b       lz_bad
lz_lost:
    mov     x0, #3
lz_bad:
    str     x0, [x19, #8]
lz_end:
    cbz     x18, 7f
    svc     #SVC_LAZY_WAIT
    svc     #SVC_DONE
7:  svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// The judge of a test that ends its process (`Race::exits`): waits in svc #SVC_LAZY_WAIT for
// the process, the thread on the other CPU and the cleanup, then ends.
.global el0_lazy_judge
el0_lazy_judge:
    svc     #SVC_LAZY_WAIT
    svc     #SVC_DONE

// The unmapper of the test of touches against the portions of mem_unmap and mem_map (ktest::el0,
// `Race::probe`), on the other CPU from the prober (el0_lazy_prober). x0 the word 0 (the word 1 holds
// a failure code, the word 3 is set at the end, the word 4 is set by the prober when it begins and
// the word 5 when a touch met a busy mapping), x1 the lazy mapping, x2 a handle to the own process,
// x3 a handle to the lazy object, x5 the pages of the mapping to unmap. It unmaps the pages and maps
// them again until the word 5 is set or two seconds have passed, and ends with them unmapped.
.global el0_lazy_cycles
el0_lazy_cycles:
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x24, x5
    add     x10, x19, #32
0:  ldar    x9, [x10]
    cbz     x9, 0b
    isb
    mrs     x30, cntvct_el0
    movz    x13, #0x5940
    movk    x13, #0x773, lsl #16
    add     x30, x30, x13
    add     x11, x19, #40
1:  mov     x0, x21
    mov     x1, x20
    lsl     x2, x24, #12
    svc     #CALL_MEM_UNMAP
    cbnz    x0, 3f
    ldar    x9, [x11]
    cbnz    x9, 2f
    isb
    mrs     x14, cntvct_el0
    cmp     x14, x30
    b.hs    2f
    mov     x0, x21
    mov     x1, x22
    mov     x2, #0
    lsl     x3, x24, #12
    mov     x4, x20
    mov     x5, #READ_WRITE
    svc     #CALL_MEM_MAP
    cbnz    x0, 3f
    b       1b
3:  str     x0, [x19, #8]
2:  mov     x0, #1
    str     x0, [x19, #24]
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// The prober: touches the pages from the kernel on this CPU (svc #SVC_LAZY_PROBE) while the
// unmapper works, then waits for the other thread and ends.
.global el0_lazy_prober
el0_lazy_prober:
    svc     #SVC_LAZY_PROBE
    svc     #SVC_LAZY_WAIT
    svc     #SVC_DONE

// The programs of the pair tests (ktest::el0::lazy_pair): two threads on two CPUs that run the
// rounds of one race in the kernel (svc #SVC_LAZY_PAIR; x0 says which of the two is calling),
// or, for the race with mem_unmap, a thread that makes the calls itself.
.global el0_pair_here
el0_pair_here:
    mov     x0, #0
    svc     #SVC_LAZY_PAIR
    svc     #SVC_LAZY_WAIT
    svc     #SVC_DONE

.global el0_pair_other
el0_pair_other:
    mov     x0, #1
    svc     #SVC_LAZY_PAIR
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// The unmapper of the race of a touch with mem_unmap, on the other CPU from the toucher. x0 the
// words of the shared page (word 1 holds a failure code, word 2 the round the toucher reached,
// word 3 the round this thread reached, word 5 the rounds to make, which the toucher raises
// between sweeps, the words 16 and up the wait before the call of each round, in turns of a
// loop, the words 256 and up the x0 of its calls), x1 the first byte of the lazy mapping, x2 a
// handle to the own process, x6 the bytes one round unmaps. In round r it reaches r + 1, waits
// until the toucher has, ends when r reached word 5, waits its turns, and unmaps the x6 bytes
// from x1 + r * x6.
.global el0_pair_unmapper
el0_pair_unmapper:
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x25, x6
    mov     x28, xzr
    add     x26, x19, #128
    add     x27, x19, #2048
    add     x22, x19, #16
    add     x23, x19, #24
    add     x24, x19, #40
pu_round:
    add     x12, x28, #1
    stlr    x12, [x23]
    isb
    mrs     x30, cntvct_el0
    movz    x13, #0x5940
    movk    x13, #0x773, lsl #16
    add     x30, x30, x13
1:  ldar    x10, [x22]
    cmp     x10, x12
    b.hs    2f
    isb
    mrs     x14, cntvct_el0
    cmp     x14, x30
    b.lo    1b
    mov     x0, #1
    str     x0, [x19, #8]
    b       pu_end
2:  ldar    x10, [x24]
    cmp     x28, x10
    b.hs    pu_end
    ldr     x14, [x26, x28, lsl #3]
3:  cbz     x14, 4f
    sub     x14, x14, #1
    b       3b
4:  madd    x1, x28, x25, x20
    mov     x0, x21
    mov     x2, x25
    svc     #CALL_MEM_UNMAP
    str     x0, [x27, x28, lsl #3]
    add     x28, x28, #1
    b       pu_round
pu_end:
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

// The reader of a lazy page across the mem_unmap of another CPU. x0 the words of the shared
// page (word 2 says the reader holds the page, word 3 that the unmap ended), x1 the page. It
// reads the page, which places its frame, and reads it again, so that the TLB of this CPU holds
// the translation. Then it raises word 2 and spins until word 3: no call and no switch lies
// between the reads, and the maintenance of mem_unmap alone drops the entry. The read that
// follows faults. One that succeeds reaches SVC_DONE; both threads then end and the process
// ends as Exited. A side that waits 2 s, and a mem_unmap that fails, end the process with a BRK.
.global el0_stale_reader
el0_stale_reader:
    mov     x19, x0
    mov     x20, x1
    ldr     x9, [x20]
    ldr     x9, [x20]
    add     x22, x19, #16
    add     x23, x19, #24
    mov     x12, #1
    stlr    x12, [x22]
    isb
    mrs     x30, cntvct_el0
    mrs     x13, cntfrq_el0
    lsl     x13, x13, #1
    add     x30, x30, x13
1:  ldar    x10, [x23]
    cbnz    x10, 2f
    isb
    mrs     x14, cntvct_el0
    cmp     x14, x30
    b.lo    1b
    brk     #0
2:  ldr     x9, [x20]
    svc     #SVC_DONE

// The unmapper of el0_stale_reader, on the other CPU. x0 the words of the shared page, x1 the
// page, x2 a handle to the own process, x3 the bytes to unmap. Once word 2 is set it unmaps and
// raises word 3.
.global el0_stale_unmapper
el0_stale_unmapper:
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x23, x19, #16
    isb
    mrs     x30, cntvct_el0
    mrs     x13, cntfrq_el0
    lsl     x13, x13, #1
    add     x30, x30, x13
1:  ldar    x10, [x23]
    cbnz    x10, 2f
    isb
    mrs     x14, cntvct_el0
    cmp     x14, x30
    b.lo    1b
    brk     #0
2:  mov     x0, x21
    mov     x1, x20
    mov     x2, x22
    svc     #CALL_MEM_UNMAP
    cbz     x0, 3f
    brk     #0
3:  add     x23, x19, #24
    mov     x12, #1
    stlr    x12, [x23]
    svc     #CALL_THREAD_EXIT
    svc     #SVC_DONE

el0_programs_end:
