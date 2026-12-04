# Levels of the services, workers and drivers

A level is the fixed priority of a thread in the kernel's scheduler: a number from 1 to 63, and the thread with the higher number runs first on its CPU (level 0 is the idle thread of the kernel). A budget is a time allowance of a thread: it may run C of each period T at its own level, and once the C is spent it works at the level `low` until the next period begins, so a thread that spins cannot hold back the levels below it for longer than C of each T. The period T of a budget and the level together give the thread's place in the schedule of its CPU; this page lists them for every service, worker and driver of the system as the code writes them today.

The table is the table of the crate `lib/levels`. The records of `services/init` (the priority, the ceiling, the budgets), the service loops, the workers and the helper threads take their numbers from that crate, and a host test (`cargo test -p xtask levels_doc`) fails when a row of this page differs from the crate. A second test in the crate holds the order of the levels the tree relies on today (a worker above the programs, the hasher below the worker it calls, a driver above the service it serves).

This page records the levels as they are. It changes none of them.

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
| `init-worker` | 1 | 62 | - | - | - | - | - | set by the highest job | services/init/src/work.rs |
| `uart` | 60 | 60 | - | 150 | 10000 | 32 | 0 | fixed | services/init/src/table/ramfs.rs |
| `posix` | 52 | 52 | 49 | - | - | - | - | lowered to the other level for terminal walks | services/init/src/table/ramfs.rs |
| `posix-reaper` | 52 | 52 | - | - | - | - | - | set by the highest job | services/process/src/reaper.rs |
| `posix-copy` | 52 | 52 | - | - | - | - | - | raised to the client's level | services/process/src/make.rs |
| `posix-rejoiner` | 36 | 36 | - | - | - | - | - | fixed | services/process/src/rejoiner.rs |
| `tty` | 50 | 50 | - | 75 | 5000 | 32 | 0 | fixed | services/init/src/table/ramfs.rs |
| `ramfs` | 48 | 48 | - | 250 | 5000 | 32 | 0 | fixed | services/init/src/table/ramfs.rs |
| `ramfs-mapper` | 1 | 31 | - | - | - | - | - | raised to the client's level | lib/rt/src/mapper.rs |
| `pipe` | 48 | 48 | - | 75 | 5000 | 32 | 0 | fixed | services/init/src/table/ramfs.rs |
| `pipe-registrar` | 31 | 31 | - | - | - | - | - | held at the ceiling by the kernel | services/pipe/src/main.rs |
| `clock` | 48 | 48 | - | - | - | - | - | fixed | services/init/src/table/ramfs.rs |
| `power` | 45 | 45 | - | - | - | - | - | fixed | services/init/src/table/aws.rs |
| `blk` | 39 | 39 | - | - | - | - | - | fixed | services/init/src/table/pkg.rs |
| `nvme` | 39 | 39 | - | 100 | 10000 | 32 | 0 | fixed | services/init/src/table/pkg.rs |
| `rng` | 37 | 37 | - | - | - | - | - | fixed | services/init/src/table/entropy.rs |
| `netd-switch` | 36 | 36 | - | 400 | 1000 | 1 | 0 | base plus one | services/init/src/table/net.rs |
| `netd-stack0` | 35 | 36 | - | 200 | 1000 | 1 | 0 | fixed | services/init/src/table/net.rs |
| `netd-stack1` | 35 | 36 | - | 200 | 1000 | 1 | 1 | fixed | services/init/src/table/net.rs |
| `netd-switch-frame` | 36 | 36 | - | 150 | 1000 | 1 | 0 | base plus one | services/init/src/table/frame.rs |
| `netd-stack0-frame` | 35 | 36 | - | 75 | 1000 | 1 | 0 | fixed | services/init/src/table/frame.rs |
| `netd-stack1-frame` | 35 | 36 | - | 75 | 1000 | 1 | 1 | fixed | services/init/src/table/frame.rs |
| `entropy` | 36 | 36 | - | - | - | - | - | fixed | services/init/src/table/entropy.rs |
| `datafs` | 36 | 36 | - | 100 | 10000 | 32 | 0 | fixed | services/init/src/table/pkg.rs |
| `datafs-worker` | 30 | 33 | 33 | 3000 | 10000 | 1 | 1 | the other level once the budget is bound | services/datafs/src/worker.rs |
| `datakey` | 30 | 30 | - | - | - | - | - | fixed | services/init/src/table/pkg.rs |
| `layerd` | 33 | 34 | - | 50 | 10000 | 32 | 0 | fixed | services/init/src/table/pkg.rs |
| `layerd-worker` | 33 | 34 | 29 | 500 | 10000 | 30 | 1 | base level, lent the level of the highest request it serves | services/layerd/src/worker.rs |
| `layerd-hasher` | 33 | 34 | 29 | 1950 | 10000 | 1 | 1 | base level, lent the level of the highest request it serves | services/layerd/src/hasher.rs |
| `layerd-data` | 33 | 34 | 29 | 50 | 10000 | 30 | 1 | base level, lent the level of the highest request it serves | services/layerd/src/datathread.rs |
| `layerd-registrar` | 31 | 31 | - | - | - | - | - | held at the ceiling by the kernel | services/layerd/src/main.rs |
| `pkgd` | 32 | 32 | - | - | - | - | - | fixed | services/init/src/table/pkg.rs |
| `pkgd-worker` | 30 | 30 | - | - | - | - | - | fixed | services/pkgd/src/worker.rs |
| `input` | 34 | 34 | - | - | - | - | - | fixed | services/init/src/table/input.rs |
| `display` | 33 | 33 | - | - | - | - | - | fixed | services/init/src/table/gpu.rs |
| `compositor` | 32 | 32 | - | - | - | - | - | fixed | services/init/src/table/comp.rs |
| `compositor-prep` | 1 | 31 | - | - | - | - | - | raised to the client's level | services/compositor/src/prep.rs |
| `desk` | 22 | 23 | - | - | - | - | - | fixed | services/init/src/table/desk.rs |
| `posix-program` | 1 | 31 | - | - | - | - | - | set by the program within its ceiling | services/init/src/table.rs |

The levels of the programs are 1 to 31 (the shell stands at 30). The `free` level of a record is the highest level its threads without a budget work at. A record with no budgets has `free` 0, which means no cut: all its threads work at its own level, so `clock` (48), `entropy` (36), the process service (52), `pkgd` (32) and `netd` (35 and 36) stand there with every thread they make. A record that has budgets has `free` 31 (`uart`, `ramfs`, `pipe`, `tty`, `nvme`, `datafs` and `layerd`), so only its threads with no budget (the one that maps layers, the registrars, the worker and hasher while no budget is bound) stand at 31 or below, the programs' ceiling. The switch of the network service and the registrar threads take their levels from the base level of their service when they are created, and the table records the levels that result in the images of this tree.

## What is wrong with today's map

The decision for the new map is written in the design (the note of 4 December 2026, kept with the design documents of the project). The defects it starts from are these, each with the issue that carries it:

- **Four ways of raising a worker (#752).** The process service lowers its own loop for the walks of the terminal and raises its reaper and the copy of an image to the level of the client, the compositor steers its image thread by the level of the top window, `init` sets its worker to one above the highest ceiling among its jobs, and `rt::mapper` raises its thread to the level of the client and cuts it at `free`. The worker of the data file service holds a level that depends on whether a budget is bound, and the worker of the package service holds one level for good. The layer service no longer raises its worker to a fixed level: its loop, worker and hasher stand at the floor of the services (33) and `rt::lend` gives each worker the level of the highest request it serves while work is queued for it, cut at the ceiling of the process; a thread whose budget is refused stands at 29 and is lent the same way.
- **The layer service's fixed level (#829), now closed in the layer service.** The worker of the layer service stood at 29 and went to 30 while a program waited for it, whatever the level of that client, which the issue records as a starved service. It stands at 33 under a budget of 0.5 ms of each 10 ms on CPU 1 (30 once spent) and takes the level of the request it serves; `cargo xtask layer-load` holds the case (two busy loops, a freeze and a seal).
- **File, pipe and terminal services above the network switch (stafeto-design#746).** The RAM file service, the pipe service and the terminal service stand at 48 to 50, above the switch of the network service at 36, whose period is 1 ms. The order is the reverse of deadline-monotonic order: a service without a deadline of its own stands above a thread with one. Rule 6.6 of the kernel specification (a service's base is not below the ceiling of any of its clients) explains two of the levels: the network service (ceiling 36) reads its configuration from the file service and a key from the entropy service, so `ramfs` and `entropy` stand at 36 or above. It explains no more: `pipe` and `clock` take their 48 by copying the record of `ramfs` (`RAM_BASE`), and `tty` has its own record at 50, above the level the process service's loop lowers itself to for the walks of the terminal (52 less 3).
- **The inversion in `pthread_create` (stafeto-design#490).** After it starts the thread, the creator takes the lock `synchronization_mutex` of the C library, which the new thread holds until it has set up its thread-local storage, written its thread number and entered its signal handling; the creator waits for that, at the level of the new thread. It then enters the thread in the table `OS_TID_TO_PTHREAD` (under a second lock) and sets `registered`, which the new thread waits for before it runs the program's code. A new thread below its creator can be held back by any thread between them while the creator waits for it, and a new thread above its creator waits for the creator to enter it in the table, which a middle thread can delay. Neither lock lends a level, so neither wait has a bound that the level of the waiting thread can promise.

## What comes next

The new map is decided in the design: one rule for the levels, one way of lending a level through a request, and the changes of the kernel and of the services that follow from them. It arrives in later changes, each of which changes this page with it. The response times in the design are computed from the step limits and the budgets of the services; they are not measured, and this page promises none of them.
