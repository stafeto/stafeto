// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The kernel time budgets of the service's threads (kernel spec 8, init's table
//! `NETD_BUDGETS`). Init makes them and gives them in the start data: `switch` for the switch
//! thread and `stackN` for the stack instance on CPU N. The thread that has one runs at its
//! own level for at most its budget in each period and at level 1 for the rest of the period,
//! so the processes below the service always get what the budgets leave, however much the
//! wire and the consumers send. The thread is bound before it starts, so it never runs
//! without. The service has no pause of its own for this.

use rt::handle::{Budget, Thread};
use rt::startup::Startup;
use rt::{Handle, sys};

/// The names of the stack budgets by CPU (the names in init's table).
const STACKS: [&str; 8] = [
    "stack0", "stack1", "stack2", "stack3", "stack4", "stack5", "stack6", "stack7",
];

/// The budgets init gave: the switch thread's, and one for each CPU the service has an
/// instance on.
pub struct Budgets {
    switch: Option<Handle<Budget>>,
    stacks: [Option<Handle<Budget>>; STACKS.len()],
}

impl Budgets {
    /// Takes them from the start data. A record without budgets (a service with two devices)
    /// has none, and the threads run without.
    pub fn take(s: &mut Startup) -> Budgets {
        if cfg!(feature = "break-budget-unbound") {
            return Budgets {
                switch: None,
                stacks: [const { None }; STACKS.len()],
            };
        }
        Budgets {
            switch: s.take::<Budget>("switch").ok(),
            stacks: STACKS.map(|name| s.take::<Budget>(name).ok()),
        }
    }

    /// The switch thread's.
    pub fn switch(&self) -> Option<&Handle<Budget>> {
        self.switch.as_ref()
    }

    /// The budget of the switch thread in nanoseconds in each period, as the kernel has it (one
    /// reading at start-up, before the thread is bound); none for a record with no budget.
    pub fn switch_c_ns(&self) -> Option<u64> {
        let info = sys::budget_info(self.switch.as_ref()?).ok()?;
        Some(rt::time::ticks_to_ns(info.budget))
    }

    /// The share of the consumers in each period of the switch (`ring::consumer_share`), told in
    /// a line.
    pub fn consumer_share_ns(&self) -> u64 {
        let c = self.switch_c_ns();
        let share = netd::ring::consumer_share(c);
        match c {
            Some(c) => rt::println!(
                "netd: the consumers' share is {} us of each 1000 us (budget {} us)",
                share / 1_000,
                c / 1_000
            ),
            None => rt::println!(
                "netd: the consumers' share is {} us of each 1000 us (no budget)",
                share / 1_000
            ),
        }
        share
    }

    /// The budget of the instance on CPU `cpu`.
    pub fn stack_on(&self, cpu: Option<u32>) -> Option<&Handle<Budget>> {
        self.stacks.get(cpu? as usize)?.as_ref()
    }
}

/// Binds `budget`, if there is one, to `thread`, which has not started: the kernel keeps the
/// budget for the life of the thread, so the handle may go. The result is told in a line. A
/// budget the kernel refuses (its CPU is not the thread's) is an error: the thread would run
/// without a limit, and with no pause of its own in the service nothing else would protect the
/// levels below it, so the caller does not start the thread and the service does not start.
pub fn bind(
    what: &str,
    budget: Option<&Handle<Budget>>,
    thread: &Handle<Thread>,
) -> Result<(), ()> {
    let Some(budget) = budget else {
        rt::println!("net: {what} has no budget");
        return Ok(());
    };
    match sys::thread_bind_budget(thread, budget) {
        Ok(()) => {
            rt::println!("net: {what} runs under its budget");
            Ok(())
        }
        Err(e) => {
            rt::println!("net: the budget of {what} is refused: {e:?}");
            Err(())
        }
    }
}
