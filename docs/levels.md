# Levels of the services, workers and drivers

A level is the fixed priority of a thread in the kernel's scheduler: a number from 1 to 63, and the thread with the higher number runs first on its CPU (level 0 holds no thread: the kernel idles when none is ready). A budget is a time allowance of a thread: it may run C of each period T at its own level, and once the C is spent it works at the level `low` until the next period begins, giving a long-run foreground share C/T; interference can concentrate work in a shorter interval. The period T of a budget and the level together give the thread's place in the schedule of its CPU; this page lists them for every service, worker and driver of the system as the code writes them today.

The table is the table of the crate `lib/levels`. The records of `services/init` (the priority, the ceiling, the budgets), the service loops, the workers and the helper threads take their numbers from that crate, and a host test (`cargo test -p xtask levels_doc`) fails when a row of this page differs from the crate. A second test in the crate holds the order of the levels the tree relies on today (a worker above the programs, the hasher below the worker it calls, a driver above the service it serves).

This page records the levels as the code writes them. The first change of the new map (#752) is in them: the switch of the network service stands above the services (section "The first change of the map"). Where the page says "today", it means the tree it stands in.

## The table of today's levels

The columns:

- `level` is the level the thread is created at, or stands at when it has no work; `ceiling` is the highest level it works at (the ceiling of the record in the tables of init for a service, the cap for a thread that follows its clients).
- `other level` is the second level the thread moves to by its own rule (the way is the column `how it moves`); `-` for none.
- `C`, `T` and `low` are the budget in microseconds and the level after it is spent; `CPU` is the CPU the budget stands on; `-` for a thread with no budget.
- `where it is set` is the file that writes the row's numbers. A name with `-frame` is the same thread in the image of the frame probe, which has smaller budgets for the network service.

| thread | level | ceiling | other level | C (us) | T (us) | low | CPU | how it moves | where it is set |
|---|---|---|---|---|---|---|---|---|---|
| `idle` | 0 | 0 | - | - | - | - | - | fixed | kernel/src/idle.rs |
| `init` | 63 | 63 | - | - | - | - | - | fixed | services/init/src/serve.rs |
| `init-worker` | 1 | 57 | - | - | - | - | - | set by the highest job | services/init/src/work.rs |
| `uart` | 56 | 56 | - | 150 | 10000 | 32 | 0 | fixed | services/init/src/table/ramfs.rs |
| `posix` | 52 | 52 | 49 | - | - | - | - | lowered to the other level for terminal walks | services/init/src/table/ramfs.rs |
| `posix-reaper` | 52 | 52 | - | - | - | - | - | set by the highest job | services/process/src/reaper.rs |
| `posix-copy` | 52 | 52 | - | - | - | - | - | raised to the client's level | services/process/src/make.rs |
| `posix-rejoiner` | 48 | 48 | - | - | - | - | - | fixed | services/process/src/rejoiner.rs |
| `tty` | 50 | 50 | - | 75 | 5000 | 32 | 0 | fixed | services/init/src/table/ramfs.rs |
| `ramfs` | 48 | 48 | - | 250 | 5000 | 32 | 0 | fixed | services/init/src/table/ramfs.rs |
| `ramfs-mapper` | 1 | 31 | - | - | - | - | - | raised to the client's level | lib/rt/src/mapper.rs |
| `pipe` | 48 | 48 | - | 75 | 5000 | 32 | 0 | fixed | services/init/src/table/ramfs.rs |
| `pipe-registrar` | 31 | 31 | - | - | - | - | - | held at the ceiling by the kernel | services/pipe/src/main.rs |
| `clock` | 48 | 48 | - | - | - | - | - | fixed | services/init/src/table/ramfs.rs |
| `power` | 45 | 45 | - | - | - | - | - | fixed | services/init/src/table/aws.rs |
| `power-poll` | 20 | 45 | 45 | - | - | - | - | raised to the other level by its service while overdue | services/wdog/src/main.rs |
| `blk` | 39 | 39 | - | - | - | - | - | fixed | services/init/src/table/pkg.rs |
| `nvme` | 39 | 39 | - | 100 | 10000 | 32 | 0 | fixed | services/init/src/table/pkg.rs |
| `rng` | 49 | 49 | - | - | - | - | - | fixed | services/init/src/table/entropy.rs |
| `netd-switch` | 58 | 58 | - | 400 | 1000 | 1 | 0 | fixed | services/init/src/table/net.rs |
| `netd-stack0` | 48 | 58 | - | 200 | 1000 | 1 | 0 | fixed | services/init/src/table/net.rs |
| `netd-stack1` | 48 | 58 | - | 200 | 1000 | 1 | 1 | fixed | services/init/src/table/net.rs |
| `netd-switch-frame` | 58 | 58 | - | 150 | 1000 | 1 | 0 | fixed | services/init/src/table/frame.rs |
| `netd-stack0-frame` | 48 | 58 | - | 75 | 1000 | 1 | 0 | fixed | services/init/src/table/frame.rs |
| `netd-stack1-frame` | 48 | 58 | - | 75 | 1000 | 1 | 1 | fixed | services/init/src/table/frame.rs |
| `entropy` | 48 | 48 | - | - | - | - | - | fixed | services/init/src/table/entropy.rs |
| `datafs` | 36 | 36 | - | 100 | 10000 | 32 | 0 | fixed | services/init/src/table/pkg.rs |
| `datafs-worker` | 30 | 33 | 33 | 3000 | 10000 | 1 | 1 | the other level once the budget is bound | services/datafs/src/worker.rs |
| `datakey` | 30 | 30 | - | - | - | - | - | fixed | services/init/src/table/pkg.rs |
| `layerd` | 33 | 34 | - | 50 | 10000 | 32 | 0 | fixed | services/init/src/table/pkg.rs |
| `layerd-worker` | 33 | 34 | 29 | 500 | 10000 | 30 | 1 | base level, lent the level of the highest request it serves | services/layerd/src/worker.rs |
| `layerd-hasher` | 33 | 34 | 29 | 1500 | 10000 | 1 | 1 | base level, lent the level of the highest request it serves | services/layerd/src/hasher.rs |
| `layerd-data` | 33 | 34 | 29 | 25 | 10000 | 30 | 1 | base level, lent the level of the highest request it serves | services/layerd/src/datathread.rs |
| `layerd-changes` | 33 | 34 | 29 | 25 | 10000 | 30 | 1 | base level, lent the level of the highest request it serves | services/layerd/src/changethread.rs |
| `layerd-registrar` | 31 | 31 | - | - | - | - | - | held at the ceiling by the kernel | services/layerd/src/main.rs |
| `traced` | 2 | 3 | - | 100 | 10000 | 1 | 0 | fixed | services/init/src/table/net.rs |
| `cwrelay` | 32 | 33 | - | 500 | 25000 | 1 | 0 | fixed | services/init/src/table/aws.rs |
| `wgd-main` | 33 | 44 | - | - | - | - | - | fixed | services/init/src/table/net.rs |
| `wgd-data` | 44 | 44 | - | 300 | 1000 | 1 | 1 | fixed | services/init/src/table/net.rs |
| `wgd-shake` | 36 | 44 | - | 2000 | 10000 | 1 | 1 | fixed | services/init/src/table/net.rs |
| `pkgd` | 32 | 32 | - | - | - | - | - | fixed | services/init/src/table/pkg.rs |
| `pkgd-worker` | 30 | 30 | - | - | - | - | - | fixed | services/pkgd/src/worker.rs |
| `input` | 34 | 34 | - | - | - | - | - | fixed | services/init/src/table/input.rs |
| `display` | 33 | 33 | - | - | - | - | - | fixed | services/init/src/table/gpu.rs |
| `compositor` | 32 | 32 | - | - | - | - | - | fixed | services/init/src/table/comp.rs |
| `compositor-prep` | 1 | 31 | - | - | - | - | - | raised to the client's level | services/compositor/src/prep.rs |
| `desk` | 22 | 23 | - | - | - | - | - | fixed | services/init/src/table/desk.rs |
| `posix-program` | 1 | 31 | - | - | - | - | - | set by the program within its ceiling | services/init/src/table.rs |

The levels of the programs are 1 to 31 (the shell stands at 30). The `free` level of a record is the highest level its threads without a budget work at. A record with no budgets has `free` 0, which means no cut: all its threads work at its own level, so `clock` (48), `entropy` (48), the process service (52), `pkgd` (32) and `netd` (48 for the stack and its first thread, 58 for the switch) stand there with every thread they make. A record that has budgets has `free` 31 (`uart`, `ramfs`, `pipe`, `tty`, `nvme`, `datafs` and `layerd`), so only its threads with no budget (the one that maps layers, the registrars, the worker and hasher while no budget is bound) stand at 31 or below, the programs' ceiling. The registrar threads take their levels from the base level of their service when they are created, and the table records the levels that result in the images of this tree. The switch of the network service takes its level from this table (`levels::NETD_SWITCH`) in every place of the service.

The budget of `wgd-shake` is sized for a core that runs at least three instructions in a
nanosecond (`SPEEDUP` in `services/wgd/src/admit.rs`; Neoverse N1 is estimated at 2.5 to 3.5
and has not been measured). The admission of handshake work refills its credit at the share of
the CPU that the budget grants and holds one whole handshake. On a slower core the work needs
more than the budget: the thread runs at level 1 until the budget is replenished and the work
waits for it. The measurement of the speed on the hardware replaces the estimate.

### The power service (`power`, level 45)

The row `power` stands for the power service of EC2 and of the Raspberry Pi 5 (`services/wdog`). Level 45 is above every program (1 to 31) and above the level a service falls to when its budget is spent (32), so a long computation of a program never stops the feed of the hardware watchdog; it is below the core services (48 and up), so a service that keeps its CPU for good stops the feed, and the board resets. Real-time threads above 45 belong on CPUs 2 and 3. The feed itself follows one rule (`docs/pi5-boot.md`): init answered the last HEARTBEAT with status 0 and the time limit from the boot has not passed. The thread `power-poll` is the look at `/run/reboot`, and no part of the feed.

### The CloudWatch reporter (`cwrelay`, level 32)

The reporter of an EC2 instance stands at 32, just above every program (1 to 31), so that its report goes up while programs keep every CPU busy (#1301). Its budget is 500 us of each 25 ms on CPU 0, and once that is spent it works at level 1 until the budget comes back: a long-run share of 2 % of CPU 0 at most. It delays nothing above level 33, so no driver, no network switch and no service above 33. At 33 (the loop of the layer service `layerd`) it can delay only while it holds a lock of the layer, within its portion. No real-time thread above 45 on CPUs 2 and 3 is touched. It does delay the programs' threads on CPU 0, a SCHED_FIFO thread of a program as well (the shell stands at 30, so 30 is the highest level its children reach), by 1 ms at most in a short window (two portions in a row). Work with a deadline gets a level above 32 from its record in the tables of init, and the reporter does not preempt it. Programs have no guaranteed share of a CPU: the budgets of the records above level 32 take at most 75 % of a CPU with the reserve, which protects the levels at 33 and above, and the budgets of the records at levels 2 to 32 at most 3 % (the reporter 2 %, the exporter `traced` 1 %). The services that have spent their budgets work at 32 with no limit. While it holds a lock of the layer the reporter stands at its ceiling, 33, for no longer than its portion, so the response analysis counts it as interference for level 33 too. Threads of the reporter without a budget (the resolver of libcurl) stand at 30 at most, the `free` of the record. The process service gives the same `free` to its children of fork and spawn (up to their ceilings) and to its images after exec, so the kernel holds the share whatever the program does (`cargo xtask posix-procs free`); an endless SCHED_FIFO thread at 30 stops the resolution of a name, and a report that needs a new connection does not go. The reporter is in the AWS images alone and ends at once without the opt-in block, so no other machine pays for it.

The slowest named machine for it is an EC2 t4g (Neoverse N1). The first request to an endpoint parses the root certificates, about 27 ms of CPU time there by an estimate from instruction counts, which at 2 % takes 1.35 s; the connect timeout of the endpoints is 4 s and the whole request has 6 s. A report that does not fit in one portion goes on in the next period.

## Conditional response times

<!-- claim:response-analysis -->

The VPN switch checks the metadata address once per consumer IPv4 wire
header. Echo steering takes one UDP port lookup and at most one consumer
slot check. No payload scan, allocation or extra sweep runs in the switch.
TCP admission compares a generation's existing count against half the
usable capacity, including reassignments to a new owner. The usable
capacity is half the hash slots. The checks run within the existing
250 us consumer share of the 400 us switch budget per millisecond.
The share is checked between entries. A final entry can cross that
boundary. The response calculation assumes demand within budget, except for a declared burst that can exhaust it (see the section on bursts below).

Run `cargo xtask rta` on the host. Each group lists zero-based indices in `init::table::ALL_TABLES` with identical server sets. The frame probe and the two explicit layered tables have labels. The scenario uses the two CPU partitions in `lib/levels`. Each record's CPU, allowance, period and low level must match its role. It includes optional devices listed in the table, even when discovery could skip them, for example the NVMe data disk. Diagnostic spinners run separately and are excluded. The calculation follows the table placement, including `uart` on CPU 0. At startup `init::table::budget_cpu` can move the console to CPU 1. Uncontracted roles show possible CPUs from record masks or explicit assumptions. Their arrival rates remain unknown.

[contracts.toml](contracts.toml) gives demand C, deadline D or `none`, external release delay E, burst B and source for one activation per period T. B is the most demand that arrives in any window of length T (a sliding window, wherever the periods of the server begin), 0 for one activation per period. A figure marked `mean` is a measured mean, and `unmeasured` is a demand of several activations with no figure, which gets no bound. Where `2B > C` the response is the burst bound of the section on bursts below. All times are integer nanoseconds. Only the switch has a deadline, 1 ms in both variants. The scenario spends the full allowance with E = 0. Observed overruns of `pipe` and `datafs` fall outside that demand assumption.

The simple periodic interference formula for a Sprunt sporadic server requires a replenishment rule that the kernel cannot guarantee under preemption. The [budget example](kani.md#limits) fits 27 foreground ticks in T = 27 with C = 14. Start with `J_j = E_j` and update every server's interference jitter to `R_j - C_j` after each pass until all agree. This admits work delayed by preemption beside a later release and permits waits longer than a period. Charge all same-CPU peers at or above the target level, including ties. `rt::lend` work is charged at base priority; the data worker uses the level with its budget bound.

Unused capacity can cross a period boundary. In `kcore/src/budget.rs`, `Server::stop` splits only on blocking. Preemption preserves the head's activation time and `check` advances an exhausted head by T from that time. The kernel arms the server's event (`kernel/src/budget.rs`); it never expires an unused head at a period boundary. With C = 2 and T = 5, run from 0 to 1, then preempt until 11. The remaining tick and the chunks due at 5 and 10 fill [11,16). Capping jitter at T - C would charge only `ceil((5 + 3) / 5) * 2 = 4` ticks there. The test `preemption_can_carry_capacity_past_two_periods` checks all five ticks.

Following Joseph and Pandya, Audsley et al. and Tindell et al., consider jobs q starting at zero in the level-i busy period. Start each solve at `B + (q+1) C_i` and iterate `w' = B + (q+1) C_i + sum_j ceil((w + J_j) / T_j) C_j` to equality for the other servers. Record `R(q) = w + E_i - q T_i`. Stop at the first `R(q) <= T_i`; the next job begins outside this busy period. Use `R_i = max_q R(q)` even with no deadline or `D_i > T_i`. Slack is `D_i - R_i` only where D is specified. Overflow or failure to converge gives an error.

For two CPUs, [kernel blocking](non-preemptible-paths.md) is `B = (TERM_B + OBJ_HOLD_MAX) * 16 ns`. This mixes QEMU `-icount` instructions at 16 ns each with network budgets informed by N1 measurements. The figures compare demand scenarios and cannot certify hardware deadlines. The calculation assumes quiet uncontracted roles. It excludes background execution, loans, boosts, remote commands, message copying outside B, the interrupts of lines and timers, context switches and cache refill.

The last column adds the message interrupts of each CPU at the kernel's limit of 16 in a window of W = 250 us (`docs/smp.md`): I_lpi(w) = (ceil(w / W) + 1) * (16 * C_lpi + C_gate) on every CPU and for every level. C_lpi is the cost of one LPI from the entry of the kernel to EL0 with no switch of threads, and C_gate the cost of closing and opening the gate; both are estimates (2 us and 1 us, `xtask/src/rta.rs`) until they are measured on a Neoverse N1. A role with no fixed point shows `unbounded`. The column bounds the count of LPIs and their own cost alone: on two CPUs it leaves out the waits of LPIs for `OBJ` (one hold of the other CPU for each), the switches of the drivers they wake and the delay of an LPI the gate holds (up to 250 us, more beside a flooding neighbour). The deadline of `netd-switch` is missed without any LPI (its burst bound below), and a measured C_lpi does not change that. The threshold for C_lpi asks that the switch still gets its budget with the LPIs at the limit: L(C) <= T, where L(C) is the time the switch (the top level of CPU 0, C = 400 us, T = 1 ms) needs to run its whole budget, blocking and LPIs included. Without that its burst has no bound at all. L(C) is 955,560 ns at the estimate of 2 us, 995,560 ns at 2.5 us and 999,960 ns at 2.555 us; at 2.556 us a sixth batch falls into the window and there is no bound (C_gate = 1 us in all four). So a measured 99.9th percentile times 1.5 has to stay at or under 2.5 us, about 1.7 us measured. A limit of 32 a window would break even at 1.277 us. With the estimates the last column gives the switch 1,828,560 ns, which is 165,000 ns above its burst bound without LPIs.

CPU 0 in the layered set spends `0.400 + 0.200 + 0.015 + 0.015 + 0.050 + 0.015 = 0.695` of its long-run capacity at level 48 and above. In a synchronous example with one initial block and no further jitter, the switch, console, terminal, RAM and pipe take 950 us plus 390.56 us of blocking before the stack. After another switch activation the stack gets its first 200 us allowance in the second millisecond. Long-run capacity covers further allowances; jitter can still bunch them. The stack has no per-period deadline. The first jitter update puts `ramfs` at 4.89056 ms; the peer delays continue to grow until the fixed point below.

`cargo test -p xtask rta::tests` checks the generated block and the blocking allowance. Refresh the block from the end of the command output after reviewing changes.

<!-- rta:start -->
Maximum conditional response across image sets, B = 390560 ns.

| Role | CPU | R (ns) | D (ns) | Slack (ns) | Result | Burst (ns) | Foreground (ns) | Burst result | R, LPI at the limit (ns) |
|---|---:|---:|---:|---:|---|---:|---:|---|---:|
| `cwrelay` | 0 | 9565560 | - | - | no deadline | 0 | - | - | 27195560 |
| `datafs` | 0 | 7365560 | - | - | no deadline | 0 | - | - | 20404560 |
| `datafs-worker` | 1 | 12940560 | - | - | no deadline | 0 | - | - | 50905560 |
| `layerd` | 0 | 9515560 | - | - | no deadline | 0 | - | - | 32288560 |
| `layerd-changes` | 1 | 29065560 | - | - | no deadline | 0 | - | - | 210742560 |
| `layerd-data` | 1 | 29065560 | - | - | no deadline | 0 | - | - | 210742560 |
| `layerd-hasher` | 1 | 17240560 | - | - | no deadline | 0 | - | - | 80216560 |
| `layerd-worker` | 1 | 24190560 | - | - | no deadline | 0 | - | - | 139054560 |
| `netd-stack0` | 0 | 3065560 | - | - | no deadline | 0 | - | - | 5424560 |
| `netd-stack0-frame` | 0 | 1315560 | - | - | no deadline | 0 | - | - | 1729560 |
| `netd-stack1` | 1 | 590560 | - | - | no deadline | 0 | - | - | 722560 |
| `netd-stack1-frame` | 1 | 465560 | - | - | no deadline | 0 | - | - | 597560 |
| `netd-switch` | 0 | 1663560 | 1000000 | -663560 | miss | 273000 (mean) | 127000 | exhausts, R is conditional on B, a measured mean | 1828560 miss |
| `netd-switch-frame` | 0 | - | 1000000 | - | no bound | unmeasured | - | burst not measured | - |
| `nvme` | 0 | 6565560 | - | - | no deadline | 0 | - | - | 17225560 |
| `pipe` | 0 | 6115560 | - | - | no deadline | 0 | - | - | 15211560 |
| `ramfs` | 0 | 5365560 | - | - | no deadline | 0 | - | - | 11366560 |
| `traced` | 0 | 8065560 | - | - | no deadline | 0 | - | - | 23242560 |
| `tty` | 0 | 1415560 | - | - | no deadline | 0 | - | - | 2145560 |
| `uart` | 0 | 1340560 | - | - | no deadline | 0 | - | - | 2070560 |
| `wgd-data` | 1 | 1090560 | - | - | no deadline | 0 | - | - | 1321560 |
| `wgd-shake` | 1 | 5890560 | - | - | no deadline | 0 | - | - | 8345560 |

The R of `netd-switch` is a burst bound and rests on four assumptions. First, B bounds the work that becomes ready in any window of T (observed maxima from an emulated machine are in [The observed demand of the switch](#the-observed-demand-of-the-switch), and no figure from the hardware exists, #1259). Second, the thread does not block while it has ready work. Third, the timer that ends the budget is on time. Fourth, the thread owes no time of a loan. R starts when the work is released, which with E = 0 is when it becomes ready. A frame also meets three waits of the switch before its work is ready: the polling period, the consumers' share and the retry of an acknowledgement. No bound for a frame is claimed.
<!-- rta:end -->

### Bursts and the full replenishment queue

A sporadic server holds at most `MAX_REPLENISHMENTS` = 4 pending replenishments (`kcore/src/budget.rs`). When the thread blocks, `split` makes what it used a replenishment at its activation plus T. With four entries already pending and a remnant left, the remnant stays available and what was used merges into the last entry at `max(last.time, activation + T)`. A demand that arrives as many short activations in one period (the switch of the network service wakes about 34 times in a millisecond at the nginx-fast ceiling) therefore returns everything beyond the first two chunks together, at the last activation plus T. The last entry holds the replenishment of the third chunk, so the merging starts at the fourth activation. That time falls in the next window.

The analysis models this with the burst B of a contract, the most demand that arrives in any window of length T. Aligned periods would miss bursts late in one period and early in the next: with B = C/2 per aligned period such a pattern exhausted the kernel server more than 50 times in 300 periods, and with no window of T holding more than B the sim shows no exhaustion at 2B <= C. With no levels above, the next window starts with the foreground capacity `Fg = max(0, C - B)`. The held amount is at most B: the first two chunks return on time, so the bound is exact only when the chunks are small. The server can exhaust its budget in a period when `B > Fg`, that is `2B > C`.

With a queue limit of 3 or 4, `2B <= C` leaves the server capacity whenever it has work, however finely the burst is cut. The argument: a chunk returns within 2T of its activation. A full queue merges what was used into the last entry, at the activation plus T. The two or more entries ahead of it are due by then, the first activation after that merges them into the head, the queue has room again, and the entry stops taking merges, so it was moved only by activations less than T later. The budget not in hand was therefore used by activations of the last 2T, whose demand is at most `2B <= C`, and that demand includes the work now waiting. The argument takes the work of an activation as arriving with it; with levels above the thread, work can wait into a later period, and there the claim rests on the comparison with the kernel's server. With a limit of 1 or 2 the claim is false: with limit 1, C = 4, T = 5 and B = 2, work of one tick at 3, 9 and 10 makes the last one wait 5 ticks while `L(C)` = 4. The analysis takes the limit of 4 that `init`'s budgets have, and below 3 it gives every burst the burst bound.

The mean demand has no part in the condition: the switch at 22 % of the CPU (220 us in each ms, below C/T = 40 %) exhausts a budget of 400 us in most periods (#969, AWS 2026-12-18), and the contract declares B = 273 us (a measured mean per millisecond, a lower bound of the sliding maximum, so the conclusion stands), so `2B = 546 us > 400 us` and the report says "exhausts". A step 6 demand of 66 us per ms gives `2B = 132 us <= 400 us`: no exhaustion.

What the merge costs the server is wait, and the report gives that wait its own bound. The `ceil` response of a periodic task holds only while the demand fits the budget, so for a row whose burst can exhaust it (`2B > C`) the column R is the **burst bound**: the longest time from the moment a unit of work is ready to its end.

`R = E + T + L(B)`, where `L(v)` is the least `w = Bk + v + sum_j ceil((w + J_j) / T_j) C_j` over the servers at the level of the server and above, and `Bk` is the blocking of the kernel. It holds for `B <= C` and `L(C) <= T`.

Why. The server's rules in `kcore/src/budget.rs` give two facts. First, no replenishment in the queue is ever later than T from now: a new one is the time of the head (not after now) plus T, a full queue takes the later of two such times, and every other move goes to an earlier time or by time already run. Second, a thread that does not block while it has ready work splits no chunk, and a running thread's check moves only what was used. So take the start x of a busy interval, the moment the thread gets ready work after having none. All the budget it has not used since x is due by x + T. Work of W <= C therefore meets no exhaustion after x + T: all its waiting for replenishments lies in the first T, and after that it needs at most L(W) at its own level. The thread may be demoted to `low` while it waits; what it runs there only helps, and the bound counts none of it, since any program above `low` can take it away.

Later arrivals of the same busy interval wait no longer. Unit n arrives at `x + (ceil(n / B) - 1) T` at the earliest. Each ns of budget comes back T after its own time, so the h-th exhaustion ends by x + hT with at least (h - 1) C done, and work of `W = (m - 1) C + r` ends by `x + max_h (hT + L(W - (h - 1) C))`. With `L(C) <= T` the maximum is at h = m, and a unit waits at most `T + L(B)`. The queue limit of the budget (1 to 4) has no part in it.

**Where there is no bound** the report says `no bound` and prints no R: with `B > C` more work arrives in each T than the server is promised at its level, and the background gives no guarantee; with `L(C) > T` the levels above keep the server from its budget.

For the switch: `R = 1000 + 390.56 + 273 = 1663.56 us` against a deadline of 1 ms, `miss`. With T = D no burst that can exhaust the budget is shown to meet the deadline of 1 ms. The figure is conditional on B, and 273 us is what #969 measured as the mean in each millisecond at the ceiling, a lower bound of the sliding maximum ([The observed demand of the switch](#the-observed-demand-of-the-switch)). Demand by the recipe of the model of #969 passes C = 400 us in some window of 1 ms, where the switch has no bound at all. The miss stands either way.

The assumptions of the burst bound:

1. B bounds the work that becomes ready in any window of T. B counts the times at which work becomes ready. What has been observed of the sliding maximum is in [The observed demand of the switch](#the-observed-demand-of-the-switch) (#1259).
2. The thread does not block while it has ready work. The switch ends a run only when a step has no more work.
3. The timer that ends the budget is on time. An overrun of d ns moves the next replenishment by d and takes d from it; the bound then needs `B <= C - d` and grows by d.
4. The thread owes no time of a loan.

R starts when the work is released, E before it is ready; with E = 0, as in every contract today, that is the moment it becomes ready. The switch has three waits of its own before work is ready, and they are no part of E or R:

- the polling period of 250 us: a frame can just miss a pass that is itself late, and the timer is armed only when that run ends;
- the share of the consumers: once it is spent the entries wait for the next period, and a backlog can wait several periods;
- the retry of an acknowledgement, 200 us, which has no limit on its repeats.

No bound for a frame is claimed.

The switch of the frame probe (150 us of each 1 ms) has no bound here. It wakes many times in a period and its demand in a window is not measured. If its whole budget came in pieces, `2B > C` and the burst bound would be `1000 + 390.56 + 150 = 1540.56 us`, past its deadline.

The interference on the levels below is the periodic bound `ceil((w + J) / T) * C` in every case. Merging moves a replenishment later, the amounts always add up to C, and a chunk that was used returns at least T after its activation, so a full queue never brings more work into a window. J is unchanged: the merge lengthens the wait of the server, and the lag of the work it does stays as it was. The test `full_queue_interference_stays_periodic` checks this on the kernel's own `Server` for bursts of 150 to 400 us.

Tests of the burst bound (`xtask/src/rta.rs`, on the kernel's own `Server` in steps of one tick, with nothing to run on at `low` in the worst case): `burst_bounds_by_hand` and `no_bound_where_the_model_has_none`; `every_small_arrival_pattern_stays_within_the_burst_bound` tries every arrival pattern of several small servers with queue limits 1, 2 and 4; `random_arrivals_and_levels_above_stay_within_the_burst_bound` adds levels above, blocking and background time; both also check that no replenishment stands more than T ahead. The longest observed waits reach 0.91 (patterns) and 0.98 (random runs) of the bound, one tick short of it, in cases with a queue limit of 1. With the switch's numbers and its limit of 4, `a_full_queue_of_four_makes_a_burst_wait_past_a_periodic_server` waits 1008 us against the bound of 1273 us without blocking. `demand_like_969_held_to_the_declared_burst_illustrates_the_bound` is an illustration on demand like that of #969. The deliberate break `cargo test -p xtask --features break-rta-exhaust-bound rta::` waits T - C for the replenishment, as for a budget that was used just before, and the comparisons catch it. `half_the_budget_is_enough_from_a_queue_limit_of_three` and `half_the_budget_is_not_enough_below_a_queue_limit_of_three` hold the claim on `2B <= C` and its counterexamples.

Tests of the exhaustion itself: `switch_969_mean_below_budget_still_exhausts` (mean demand 22 %, the kernel server exhausts in more than a tenth of the periods, the contract predicts it), `the_kernel_never_exhausts_when_twice_the_burst_fits`, `the_kernel_exhausts_above_half_in_fine_chunks`, `bursts_straddling_a_period_boundary_exhaust`. The deliberate break `cargo test -p xtask --features break-rta-no-merge rta::` makes the analysis ignore the merge (`held = 0`) and fails `supply_formula`, `the_kernel_exhausts_above_half_in_fine_chunks`, `bursts_straddling_a_period_boundary_exhaust`, `switch_969_mean_below_budget_still_exhausts`, `no_bound_where_the_model_has_none` and the page check.

Still left out: the burst is a declared bound that real arrivals stay under, and the loans, the preemption by level 63 (`init` has no budget and is absent from `L`), the interrupts, the context switches and the cache refill are not modelled.

Sources: Joseph and Pandya, [Finding Response Times in a Real-Time System](https://doi.org/10.1093/comjnl/29.5.390); Audsley et al., [Applying New Scheduling Theory to Static Priority Pre-emptive Scheduling](https://www.cs.york.ac.uk/rts/publications/Audsley1993.html); Tindell, Burns and Wellings, [An Extendible Approach for Analyzing Fixed Priority Hard Real-Time Tasks](https://doi.org/10.1007/BF01088593) (1994); Sprunt, Sha and Lehoczky, [Aperiodic Task Scheduling for Hard-Real-Time Systems](https://doi.org/10.1007/BF02341920). Test examples: Burns and Wellings, [Real-Time Systems and Programming Languages](https://www.cs.york.ac.uk/rts/books/RTSBookFourthEdition.html), fourth edition, section 11.5, Task Set D table on chapter slide 39, and [Design and Analysis of Time-Critical Systems](https://embedded.cs.uni-saarland.de/lectures/acaces17/ResponseTimeAnalysis.pdf), example schedule.

### The observed demand of the switch

`cargo xtask netd-demand` records every activation of the switch thread, from its wake to the moment before it blocks, with the time the kernel charged to the thread since the block before, at any level (#1259). The service takes windows that begin with each activation and slide over the whole record, with no sampling and no fixed grid, and a record that dropped anything gives no figure. **B of the contract is the figure "by begin"**: the most time charged to the activations that begin in one window, which is how the analysis above books demand. It can pass the width of the window, since an activation that begins near its end runs on. The record also gives the most charge that lies inside one window (never more than its width) and A, the longest time from a wake to the block that follows, preemption included. An analysis that books work at the start of an activation can miss work that arrives during a long one, so the demand to take for a width W is the one observed for W + A.

The figures below are maxima observed in runs of 3 s. None of them bounds another run, and none is from the hardware the contract speaks of: one guest CPU under HVF on an Apple M4 Pro, QEMU's user network (frames of 1500 bytes, no offload, so no large frames), nginx-fast with four workers serving 10 kB over HTTP, 25 December 2026. The one-minute load of the host was 2.5 to 7 in the ceiling and half runs and 10 to 22 in the flood runs, where compilers ran beside the guest. The exits of the emulated device are charged to the thread, so the figures do not carry over to Graviton or the Pi 5.

| run | activations | 0.25 ms | 0.5 ms | 1 ms | 2 ms | 4 ms | 8 ms | 16 ms | 1 ms inside | largest activation | A |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ceiling (29,000 requests/s) | 8,049 | 709 | 943 | 1065 | 1616 | 2870 | 5323 | 9726 | 982 | 603 | 1134 |
| ceiling, again | 8,280 | 686 | 913 | 1060 | 1671 | 2906 | 5313 | 9628 | 991 | 606 | 1114 |
| half (14,500 requests/s) | 46,768 | 565 | 731 | 921 | 1568 | 2791 | 5052 | 9540 | 861 | 411 | 846 |
| half, again (the load generator fell behind) | 39,909 | 768 | 1015 | 1347 | 2095 | 3684 | 6426 | 12004 | 997 | 767 | 995 |
| flood of 18-byte datagrams | 37,320 | 1217 | 1435 | 1845 | 2651 | 4256 | 7565 | 14186 | 1000 | 1024 | 1223 |
| flood, again | 22,703 | 13507 | 13555 | 13601 | 13601 | 16095 | 20267 | 25137 | 1000 | 13409 | 13497 |

Times are in microseconds. In the second flood run the thread did not block for 13.4 ms: while frames keep arriving it has work, spends its budget and goes on at its low level on a CPU nobody else wants. Nothing caps the frames of the wire (the share of the consumers caps theirs), so B of a flood has no bound. At the ceiling the kernel counted 1.62 s to the thread in 3.0 s and 1.12 s to its budget at its own level: about 37 per cent of the CPU inside the budget and 16 per cent below it. 3,700 of 8,000 activations were cut by the budget.

The observed 1 ms figures are above the budget of 400 us, where the burst bound gives no bound. The contract keeps the mean of #969 until the sliding maximum is measured on the hardware.

A cap on the work of the wire in each period, beside the consumers' share, would give B a bound: the consumers' share plus the cap plus the fixed work of a pass. This is a proposal and nothing of it is built. Its price: frames beyond the cap wait in the ring of receiving for the next period (up to 1 ms more), the ring drops them when it fills, and the ceiling of the network becomes the cap. The cap has to be chosen from the cost of a frame on each machine.

The record costs 0.35 to 0.44 us an activation on this host. At the ceiling the runs with and without it served the same (28,964 and 28,721 against 28,903 and 27,864 requests a second), and at half load the one usable pair had the same latencies (median 352 and 379 us, 99th centile 1.97 and 2.45 ms).

## The first change of the map (#752)

The first change moves one thread and what stands around it, and nothing else:

- The switch of the network service (period 1 ms, budget 400 us) stands at 58, above every service that has no deadline of its own; only `init` (63) stands above it (the console driver stood at 60 until #1033 and now stands at 56, under the switch). The stack and the first thread of the service stand at 48, the record of the service has the ceiling 58, and the worker of `init` works at 57 at most (`WORKER_MAX`), so that no job of `init` holds the switch back. The switch, its channel and its timer take the level from this table in every place of the service, the ENA service included; the deliberate fault `break-switch-below-stack` puts the switch at 47, one below the stack.
- A record of `init` has a field `calls_at`: the highest level of its threads that call services, at their start too (a service starts again after a failure, and the network service reads a key from the entropy service each time). Rule 6.6 holds a service to the `calls_at` of its clients and to their ceiling when it is 0. The network service says 48: its first thread and its stack call the RAM file service and the entropy service, and its switch calls none. So the RAM file service, the pipe service, the terminal service, the clock and the process service stay where they were (48 to 52), the entropy service goes up to 48, its driver to 49 and the rejoiner of the process service follows the entropy service.
- The sum of the budgets of each CPU is the same: no budget moved.
- The statement of the network service that its switch calls no service is held by a text test (`the_switch_thread_calls_no_service` in `xtask/src/levels_doc.rs`): the kernel lends a level to a service only up to the service's own ceiling, so a call of the switch at 58 to the RAM file service or the entropy service (48) would wait behind the levels 49 to 57.

The reason is the order the deadlines ask for: the switch has a period of 1 ms and the file, pipe and terminal services have none. The measurements below say what the change gives in QEMU, which is less than the computed worst case suggested.

## What was measured in QEMU

<!-- claim:switch-response -->

All numbers come from the probe `cargo xtask switch-response` (QEMU 11.1, Apple M4 Pro, the machine shared with other work: the load of the host at the start of each run is in the report of the step, `reports/2026-12-04-switch-level-step8.md` of the design repository). They are not numbers of the real hardware, and the bound computed for the switch's response on 2026-12-04, 1.58 ms from other terms (budgets of all the services above it spent at once, two CPUs), was neither confirmed nor refuted by them. The current figure is the burst bound of 1,663,560 ns, which misses the deadline of 1 ms ([Conditional response times](#conditional-response-times)).

One CPU under `-icount` (the guest's clock counts its instructions, 16 ns each). The consumer writes 4 entries a wake, one step of the switch, half its budget. The longest response of a period the timer began, in microseconds, in the three runs of each side:

| phase | before | after |
|---|---|---|
| rest | 311, 315, 315 | 300, 289, 310 |
| load without pauses | 950, 492, 616 | 352, 324, 338 |
| load paced at 100 us | 468, 477, 483 | 333, 333, 427 |
| control (rest again) | 308, 273, 308 | 181, 181, 206 |

The longest response of any period in a run was 950, 820 and 773 us before and 483, 549 and 573 us after; no period was late, and the budget of the switch never ran out in a rest phase. A budget spent once in a phase of load happened in some runs on both sides and was told, without a late period.

The runs of 25 December 2026 (the same probe, QEMU 11.1.2) give figures that depend on the host. On the Apple M4 Pro at commit b0704974e the longest response of a period in the quiet and load phases was 273 to 479 us in seven runs, with no late period. The budget of the switch ran out in the rest phases of one of the seven runs (4 times in the quiet phase, 3 in the control). The three runs with the full phase `aligned` gave 380 to 783 us there. On an arm64 Linux runner of GitHub at commit 57b6f0eaa three runs had rest responses up to 794 us, the budget ran out 15 to 22 times in each rest phase, and the phase `aligned` gave 761 to 904 us, with no late period. The same commit on the Mac had no spend in a rest phase in one run. The gate of the mode `one` refuses a spend in a rest phase, so the probe fails on that runner (#1310). The cause of the difference between the hosts is unknown.

One CPU cannot show the worst case the computation describes: the clients stand at 30 and 31, below the switch, and call the services synchronously, so no service has more than one request in its queue and the switch finds its turn after the request in progress. The phase `aligned` of the probe builds the coincidence on purpose (100 repetitions of 60 threads released together 23 us before a deadline of the switch's timer, the budgets of the RAM file, pipe, terminal and data file services and of the console driver spent in every repetition) and the longest response was 540 to 602 us.

Two CPUs under MTTCG (no `-icount`: the numbers are those of the host's moment). The clients stand on CPU 1 and the services and the switch on CPU 0, and the repetitions release 60 threads together before every second point of a grid of 100 ms. The share of the periods the timer began at those points that were late (over 1 ms), and the same share at the same points of the control phase of the run (no clients); runs whose control was over 1 percent are left out, because the host disturbed them:

| | before | after |
|---|---|---|
| late periods at the windows of the barrier, each valid run | 43.6, 8.7, 11.5, 18.0, 15.4, 21.2, 12.1 percent | 4.8, 12.8, 0.0, 2.9, 1.9, 1.0, 1.0 percent |
| mean | 18.6 percent | 3.5 percent |

The gate for this table is the rank rule of `cargo xtask switch-response aligned-gate`, and it was restated after these numbers were seen: the first form, that each of the first three valid runs after the change is at most 5 percent, would have been decided by a single stall of the host, and a rule that picks runs cannot be applied to both sides alike. The rule takes every valid run in order (a run is valid when its control phase has at most 1 percent late periods and the load of the host at its start is at most 16; at least 7 valid runs on each side) and passes when the median after is at most 5 percent and at most a third of the median before, at most one run in each 7 after is above 5 percent, and the one-sided test of Mann and Whitney at 0.01 finds the shares after lower (U at most 6 for 7 and 7). The largest response is not judged; the stalls of the host inside the windows are told. The result for the runs above: the median after is 1.9 percent against 15.4 before (a third of it is 5.1), one run after is above 5 percent (12.8; it contains a stop of the host of 105 ms), and U is 3 against the critical 6: the gate passes. The change moves the share of late windows from a median of 15 percent to a median of 2.

## The bound of an overload

The switch is a periodic task of the budget C = 400 us in each period T = 1 ms. Which bound its response has depends on its burst B, the most demand in any window of T (the section on bursts above): the periodic response while `2B <= C`, the burst bound while `B <= C`, and none with `B > C`. With demand above the budget (a consumer that writes into the switch's ring faster than the budget lets it take) the budget lets a user count on one thing: the switch receives a long-run foreground share C / T under continuous demand and adequate CPU supply (one window can hold more after preemption or as little as about 150 of 400 us for a thread that blocks between its steps), and beyond that only the time at the level 1 that nothing above wants. What follows for the network under a load beyond the budget: the frames are taken at the rate that share of the CPU gives and the rest waits in the ring of receiving and is dropped when it fills; the thread does not go back to `receive` while it has work, so its timer (the sweep, the next period of the consumers' share) is served after the end of the run. With a consumer that wrote four times the demand of the budget the first step of a run waited from 10 ms in a rest phase to 550 ms under load before it ended, with no step of the run itself longer than 0.2 ms of its own time. The share of the consumers inside the service was 800 us in each 1 ms, counted by the wall clock, twice the kernel budget of the switch; it follows the budget now (#877, below).

Measured at the ceiling of nginx-fast (AWS c6g.medium, 2026-12-18, #969): the mean demand of the switch is 22 per cent of the CPU with large frames and 27 per cent without them (3.0 and 4.5 us an answer), and its budget runs out in most windows of ten seconds under load, in the windows of an open load at 50 per cent as well. The cause is the bursts of demand inside a millisecond and the merging of replenishments when the queue of the budget (4 entries) is full. Frames are not lost (no frame was dropped); they wait for the replenishment, a pass is delayed by up to 0.5 ms (measured). The throughput changes little (an estimate; the measurement of the section 7 of the decision is to confirm it). The budget stays 400 us in each period of 1 ms in every image, the image of the measurement included; the remedy is the work of step 6 of the parity plan (0.8 us an answer, which by the model leaves no overrun), and its gate has the count of overruns of the budget of the switch in windows of an open load at 50 per cent equal to zero. The declared burst of 273 us is above half the budget, so the analysis shows a miss of the deadline of 1 ms (the section on bursts above).

The switch gives the entries of the consumers' rings at most a share S of each millisecond, set below the kernel budget of the thread: S is `levels::consumer_share_ns`, the budget less 150 us for the wire (`levels::SWITCH_WIRE_RESERVE_NS`) and at least a quarter of the budget (250 us of 400 us; 37.5 us in the image of the frame probe); a service with no budget keeps 800 us. The service counts it by the wall time around each entry, which is never less than the thread's own time now that only `init`, the console driver and the interrupts stand above the switch.

## Large frames in the step of the switch (step 4 of the parity plan)

With `jumbo 1` in `netd.conf` the ENA device is given the MTU of the VPC (9 001) and the consumers' interfaces take frames up to 9 015 bytes. Without the row nothing here applies: every length, ring layout and bound is the old one. The QEMU Virtio path has no large frames, and the images that count steps (`steps`) never meet one.

What a large frame costs the step. A frame longer than a buffer of sending (2 036 bytes) is copied twice, as every frame is: from the consumer's cells into the scratch and from there into up to five buffers of the device (sending), or from up to five buffers into the scratch and from there into a chain of cells (receiving). Up to 9 015 bytes each time. By the price of `COPY_TICKS` (900 ticks for 1 514 bytes under -icount) that is about 10 800 ticks for the two copies and 1 800 for the header work, `ring::BIG_TICKS` = 12 600. A large frame weighs the whole base share of its kind (`ring::BIG_WEIGHT` = `SWITCH_BASE`), like a frame with a software sum. After the base share a step takes more only while it has used less than the soft share (`SWITCH_SOFT`). In the images that count steps the share is 5 600 ticks and the first large frame ends it. In every other image it is 7 000 raw ticks of the counter, 57 us on N1, and two copies of 9 KB do not reach it, so the image of the measurement takes up to three large frames of each kind in a step (weights 8, 5 and 2 of the eight units of a step). Every other frame of the step costs what it cost.

Zero-copy transmit (kernel decision llq, 2026-12-18). With the queue of sending in the device (`llq 1`, `docs/ena.md`) a large frame of a consumer is no longer copied twice: the switch copies and checks its headers (at most 94 bytes) and the device reads the body from the cell, so the frame weighs one frame in the base share and the soft share of a step (`BIG_WEIGHT` applies to the copy path and to receiving only), and its cost in the step is the same as that of a small frame. The step of the switch with three large frames of each kind therefore copies, for sending, at most 94 bytes a frame (a host test pins it: `tx_copied` of `routed.rs`, which a copy of the body breaks), and for receiving the 2 x 3 x 9 015 bytes it copied before; the bound of 108 180 bytes is the bound of the copy path, and the rule of the step in ticks covers the jumbo step again once the sending half stops costing `BIG_TICKS`. The measure of the first 108 180 bytes stays the measure for a device whose queue lies in the host's memory. Receiving keeps its copy (one copy for each piece, `docs/ena.md`).

Step bound. The step rule counts ticks under -icount and does not cover large frames: for one large frame of each kind the rest of the step (3 300), the two large frames (2 x 12 600) and the tail (3 000) make 31 500 ticks, over the margin of 18 369, and the image of the measurement takes three of each kind, 81 900 ticks of the model. No image that checks the rule has a large frame, and the constants say so (`BIG_TICKS`). The model overstates the copies by about ten times against a real processor (0.6 tick a byte under -icount, about 0.11 to 0.13 ns a byte on N1). The bound is therefore stated in bytes and in time. A step copies at most 108 180 bytes (three frames of 9 015 bytes of each kind, each copied twice); a host test of the switch pins it (`STEP_COPY_BOUND` in `routed.rs`). In time that work is 15 to 20 us with a warm cache and up to 45 us with a cold one, against the 770 us of `ring::SWITCH_STEP_BOUND_NS`. The bench image reports the mean step (6.9 us at 62 000 answers a second) and the longest step of the switch thread (`switch_max` of the line `net: cost`, 171 us with the preemption by the console lines); an AWS session of the bench marks `switch` a run by the overruns of the budget of the switch thread in the session (`net: cost o`) and by the charged time of its longest sampled pass (`net: split`, over 50 us); the wall time of the longest pass stays in the report for information (#969, decision of 2026-12-18). The division of the copy of a large frame belongs to step 6 of the parity plan.

Consumer response. The bound of the section below, P + 2 R_step for a frame a consumer wrote under the conditions named there, holds with R_step the longest step, and the measurement of 2026-12-18 (AWS c6g.medium, nginx-fast at the ceiling, every 17th pass sampled) puts the work charged to the longest pass of a window at 6.6 to 21.2 us. Its wall time, up to 483 us, holds the wait at level 1 after the budget ran out and one or two preemptions. R_step as the bound of the work of a step stays within 15 to 45 us, and P + 2 R_step for a frame of a consumer holds as long as the budget is not spent (#969). The budget of the thread (400 us) and the share of the consumers (`consumer_share_ns`) bound the work a period holds as before: the share counts the wall time around each entry, a large frame included, so a consumer that sends large frames is stopped by its share like one that sends small ones. The wire's own frames have no share: a flood of large frames from the wire is taken at 8 a step (one heavy frame in the base share), and the ring of receiving fills and the device drops the rest. <!-- claim:switch-frame-wait -->

Left out, as in the rest of the page: context switches, cache refill, the interrupts of other devices and the jitter of the timer. The frames of the stack of the service stay at 1 500: a large frame for the stack is dropped and counted (`lane_oversize`).

## The switch of the ENA device with the interrupt closed (step 2 of the parity plan)

The figures P + 2 R_step below count one wait of each kind, under these conditions: the polling runs, the budget of the switch and the share of the consumers are not spent, and no acknowledgement is retried. Under load these conditions break (#969), so they are no bound for a frame in general; see [Bursts and the full replenishment queue](#bursts-and-the-full-replenishment-queue).

While a consumer runs, the switch of the ENA device keeps the interrupt of the queue pair closed: the interrupt that found the consumer running is not acknowledged and the device's vector is not unmasked (`netd::ena_switch::settle`, `Routed::step`). The passes come from three sources: the timer of the period P = `BATCH_PERIOD_NS` = 250 us (armed once, at the first pass that polls, and again only by the pass the timer itself started), a consumer that is about to sleep (it pokes the switch once, the word of its ring is `SWITCH_POLLING`), and the stack of the service (as before). The polling ends, and the interrupt opens again by the old sequence (`irq_ack`, one write to unmask, one more look at the queue), when every consumer sleeps at a pass or when `BATCH_QUIET` = 2 passes in a row move no frame.

The response of the other users of the switch, by the analysis of the level of the switch (58) under its budget C = 400 us in T = 1 ms:

- **A frame of the wire for a consumer or for the stack** waits for the next pass and then for the pass: the timer is armed in `settle`, at the end of the run the timer started, so the gap between two timer passes is P plus that run (at most R_step), and the frame waits at most P + R_step for the pass to begin and R_step for it to end, R = P + 2 R_step, where R_step is the response of one step as before (the work of the step and what stands above it: `init` at 63, B of the kernel, and the console driver at 56 for the network service's stack and the first thread, which stand at 48). Before the change the frame brought an interrupt and waited for R_step alone. The bound holds while the polling runs; a polling that ends leaves the old bound.
- **A frame a consumer wrote into its TX ring** waits at most P + R_step (the consumer's flush pokes nothing while the switch polls; the gap between timer passes is P plus the run, as above) and then R_step, so P + 2 R_step. A consumer that sleeps in the loop of the F-Stack layer (`ff_stafeto_sleep`) or in the `epoll` path of the POSIX layer (`fast_round`) pokes at once, after `vnet_port_sleep_begin` and a last look at the queues; both go through one place (`poke_before_sleep` of `ff_stafeto_if.c`). A consumer that sleeps without that poke (the probes and the VPN service of today) waits for the timer: P + 2 R_step. A race between a consumer that goes to sleep and the pass that starts the polling is closed by the timer: one more P.
- **The demand of the switch on its budget** does not rise: the passes by the timer are at most 1 / P = 4 in a millisecond, each at most the step of today, and the passes of the interrupt (unbounded before at a frame an interrupt) fall away while the polling lasts. The interference to the levels below 58 is less than before.
- **What the polling cannot do:** it does not start for a consumer that sleeps (that consumer is woken by the pass of the interrupt, and the interrupt opens as before), so the response of a consumer at a low rate is the old one. A consumer that runs without taking frames costs two quiet passes (2 P) and then the interrupt is open again. A consumer that is attached but died with its idle flag down counts as running (`Routed::consumer_awake`), so every interrupt polls for 2 P until it is detached.

Left out of the numbers, as in the rest of this page: the cost of the context switches, the refill of the caches, the jitter of the timer, and the interrupts of other devices.

## Loans and budgets

Under web load, `datafs` (100 us per 10 ms) and `pipe` (75 us per 5 ms) repeatedly exhaust their `serve` budgets: in one run `init` reported cumulative kernel counts of 4,025 and 1,486 overruns respectively.

A thread that runs out waits for its replenishment whether it is ready or waits for something else: the kernel arms the event of its budget each time the budget goes to the background. A client that runs out inside `send` waits for its reply at `low` until that replenishment, which gives it its level back and lifts the server that works for it, or the holder of the channel it queues in, along the chain (kernel, `channel::requeue`). Its response time includes that wait, at most T of its own budget plus the overrun. Replenishments that fall due together at one level come one portion of cleanup each. One case stays open (stafeto#1303): a holder whose budget runs out after a higher sender has queued behind it is lifted at the next `send` only, so that sender waits at most for the holder's own replenishment, one period of its budget.

For a window of l ticks the conditional analysis charges each interfering server ceil((l + J) / T) times C. Loans require separate accounting. A loan is the work a server does for a client above `low`: once the server has spent its own budget it works for the client at the client's level until its reply, and the debt goes to the client's budget afterwards (`take_loan`, `owe`). A client with a budget that sends a request in the window adds up to one request of its server's work, S_srv, to what the levels above `low` take in l. The loan stops at a server with no budget: it runs at its own level, `settle_loan` of the kernel returns at once for it, and no budget pays its work. The requests of a client are limited by the client's own budget, so the work such a server does in one period is at most (C / C_send) times S_srv, with C_send the cost of one send. The response-time analysis counts that work as ordinary work above the level that has no budget (rule 6.6).

## What is wrong with today's map

The decision for the new map is written in the design (the note of 4 December 2026, kept with the design documents of the project). The defects it starts from are these, each with the issue that carries it:

- **Four ways of raising a worker (#752).** The process service lowers its own loop for the walks of the terminal and raises its reaper and the copy of an image to the level of the client, the compositor steers its image thread by the level of the top window, `init` sets its worker to one above the highest ceiling among its jobs, and `rt::mapper` raises its thread to the level of the client and cuts it at `free`. The worker of the data file service holds a level that depends on whether a budget is bound, and the worker of the package service holds one level for good. The layer service no longer raises its worker to a fixed level: its loop, worker and hasher stand at the floor of the services (33) and `rt::lend` gives each worker the level of the highest request it serves while work is queued for it, cut at the ceiling of the process; a thread whose budget is refused stands at 29 and is lent the same way.
- **The levels the data and change threads of the layer service hold until the beat (#910), a bounded exception.** The loop of the layer service lends each of its two threads that send orders to the data file service (`layerd-data` for the reads, `layerd-changes` for the changes) the level of the request an order is for. A change of a level is a call of the kernel of some thousand ticks, and a step of the loop that paid for one at each order and each answer went over the gates of the steps, so the loop counts the highest level it posted itself and the thread keeps that level until the beat of the service (the heartbeat, `maintenance`), and goes back to its base then. Between two beats an idle thread at a lent level takes no time, and an order of a client of a lower level may run at the higher level for up to one beat. That is bounded by the budget of the thread, 25 us of each 10 ms on CPU 1 (0.25 % of the CPU), after which it works at the level 30 whatever it was lent, so the longest a lower client can be held back by it is one beat of that share. The commit and the reaper lend 33.
- **The layer service's fixed level (#829), now closed in the layer service.** The worker of the layer service stood at 29 and went to 30 while a program waited for it, whatever the level of that client, which the issue records as a starved service. It stands at 33 under a budget of 0.5 ms of each 10 ms on CPU 1 (30 once spent) and takes the level of the request it serves; `cargo xtask layer-load` holds the case (two busy loops, a freeze and a seal).
- **File, pipe and terminal services above the network switch (stafeto-design#746; removed by the first change of the map, above).** The RAM file service, the pipe service and the terminal service stand at 48 to 50, above the switch of the network service at 36, whose period is 1 ms. The order is the reverse of deadline-monotonic order: a service without a deadline of its own stands above a thread with one. Rule 6.6 of the kernel specification (a service's base is not below the ceiling of any of its clients) explains two of the levels: the network service (ceiling 36) reads its configuration from the file service and a key from the entropy service, so `ramfs` and `entropy` stand at 36 or above. It explains no more: `pipe` and `clock` take their 48 by copying the record of `ramfs` (`RAM_BASE`), and `tty` has its own record at 50, above the level the process service's loop lowers itself to for the walks of the terminal (52 less 3).
- **The inversion in `pthread_create` (stafeto-design#490).** After it starts the thread, the creator takes the lock `synchronization_mutex` of the C library, which the new thread holds until it has set up its thread-local storage, written its thread number and entered its signal handling; the creator waits for that, at the level of the new thread. It then enters the thread in the table `OS_TID_TO_PTHREAD` (under a second lock) and sets `registered`, which the new thread waits for before it runs the program's code. A new thread below its creator can be held back by any thread between them while the creator waits for it, and a new thread above its creator waits for the creator to enter it in the table, which a middle thread can delay. Neither lock lends a level, so neither wait has a bound that the level of the waiting thread can promise.

## What comes next

The new map is decided in the design: one rule for the levels, one way of lending a level through a request, and the changes of the kernel and of the services that follow from them. It arrives in later changes, each of which changes this page with it. The response times in the design are computed from the step limits and the budgets of the services; they are not measured, and this page promises none of them.
