# The layered root

The layered root is the default root of the shell images. The files of the image are its lower set, a data volume holds the layers above it (`/.layers/NN`, one directory for each layer, and the file `COMPOSITION` that lists them), and the layer service (`layerd`) merges them for every path of the root. The newest layer is the live layer: every new name, every changed file and every deletion lands in it. FREEZE turns the live layer into a frozen snapshot and starts a new live layer; SQUASH joins frozen layers; ROLLBACK and REMOVE drop them. The rules of the data service under the layers are in `docs/data.md`, and the departures from POSIX are in `docs/posix-coverage.md`.

This file states what the layered root can hold and what a program or a tool sees at each limit. Every number below is read from the constants of the crates by the host test `limits_doc` in `xtask` (`cargo test -p xtask limits_doc`), which runs in the group `host` of `ci` and fails when a number of this file or of `docs/data.md` differs from the code.

## Limits

### On a volume

The layers, the live layer and the volume under `/data` share one volume, so the caps of the data service apply to the layered root as well: the directories of every layer count against them.

| Limit | Value | At the limit |
|---|---|---|
| Layers on a volume, the live layer among them | 16 | FREEZE and a ROLLBACK that keeps a live layer with names answer TOO_MANY (1307) |
| Snapshots (FREEZE) a new volume takes before a layer must go | 15 | the 16th FREEZE answers TOO_MANY: SQUASH or REMOVE a layer first |
| Lines of COMPOSITION | 17 | the 16 layers and the target of a SQUASH under way |
| Highest layer number | 99 | numbers wrap and skip the ones in use; with all 100 taken, FREEZE answers TOO_MANY |
| Entries (names and marks of deletion) in the index of all layers | 10,240 | a creation answers NO_SPACE, which the program sees as ENOSPC; a volume that already holds more still starts |
| Bytes of names in the index | 262,144 | a creation answers NO_SPACE (ENOSPC), unless compaction makes room: the call answers STARTING and the client asks again |
| Removed entries that open listings still hold | 2,048 | a creation answers NO_SPACE (ENOSPC) until the listings are closed |
| Marks and opaque markers a SQUASH accepts | 1,024 | the SQUASH ends with NO_SPACE and changes no layer, since it builds its list before the first move |
| Bytes of the paths of those marks | 49,152 | the same NO_SPACE, reached sooner with long paths |
| Directories on the volume | 1,024 | mkdir is ENOSPC |
| Metadata pairs on the volume | 2,048 | mkdir, a creation and a rename into another directory are ENOSPC |
| Entries in a directory | 1,024 | a creation is ENOSPC |

### In the services

| Limit | Value | At the limit |
|---|---|---|
| Sessions of the data file service | 64 | a new session is refused with TABLE_FULL (ENFILE) |
| Descriptions open in the data file service | 128 | ENFILE |
| Descriptions one session of the data file service holds | 32 | EMFILE |
| Files of the volume open at once | 64 | ENFILE |
| Directories of the volume open at once | 32 | ENFILE |
| Clones of one process tree in the data file service | 32 | EAGAIN |
| Sessions of the layer service | 192 | ENFILE for a CLONE, which leaves the last 4 places free |
| Sessions one process holds in the layer service | 16 | ENFILE |
| Places of a table of sessions kept for the root of a service | 4 | only the root's own session and the clones a verification through the root makes take them |
| Directory descriptions in the layer service | 128 | ENFILE |
| Directory descriptions one session of the layer service holds | 16 | ENFILE |
| Directory descriptions the sessions of one process hold | 32 | ENFILE |
| Jobs the layer service holds at once | 8 | STARTING: the client asks again |
| Jobs one session holds | 2 | STARTING: the client asks again |
| Seconds the build of the index may go on with no step that made progress | 60 | the service ends (exit code 8) and init starts a new instance; the programs that wait for READY then take a session of the new one |
| Programs that wait for the end of the build of the index | 16 | the names answer BUILDING and the program sends WAIT for the event READY (a session holds 4 of the places); the waiter the table has no place for is answered STARTING and pauses (1 to 16 ms) and asks again, with no window; the places are those of the programs that wait for a copy, which are free during a build |
| Sessions of the network service | 324 | a client tree at its share of clones gets the refusal it had before; the last 4 places stay for the root |
| Sockets of the network service | 1,280 | `socket` is ENOBUFS |
| Descriptors of one process | 1,024 | EMFILE |
| Clones of one root in the network service | 255 | the clone is refused (LimitReached of the kernel) |
| Backlog of `listen` | 16 | the queue of a stream socket holds 16 at most |

A tree of processes is bounded by its share of clones (`ROOT_CLONES` of the service) and holds at most one verified reserved place. A tree at its share gets the refusal of the service, as before the reserve; the places kept for the root stay free for the SESSION through the root with which a loader gives a started program (a set-ID program among them) its session, so a client that fills the table cannot stop the next start.

### Sizes

| Limit | Value | At the limit |
|---|---|---|
| Size of a file | 2,147,483,647 | EFBIG |
| Path of a name in the live layer | 495 | ENAMETOOLONG: the path of the volume, which has the 11 bytes of `/.layers/NN` in front, may not pass 506 |
| Path of a symbolic link in the live layer | 483 | ENAMETOOLONG: the link is a file `.wh..wh.lnk.<name>`, 12 bytes longer |
| Path of the RAM file service | 511 | ENAMETOOLONG |
| Path below `/data` | 506 | ENAMETOOLONG |
| Name | 255 | ENAMETOOLONG |
| LINK_MAX of the layered root and of `/data` | 1 | `link` is EMLINK |
| LINK_MAX of the RAM file service | 384 | the share of names of one account ends first |
| Pages of a process's quota that the layer client takes | 36 | the tables of the layered images give each process these pages beside its plain quota |

`<limits.h>` has no LINK_MAX (it varies by path): a program asks `pathconf(path, _PC_LINK_MAX)`.

#### What the layer client costs a process

The client (`lib/posix-abi/src/layer.rs`, with the data client under it) lives in the image of every program of the layered root, so it takes pages of the process's own quota: the quota counts the pages of the loaded segments with the heap and the mappings. The client maps nothing at the start and takes no object of its own: its session with the layer service is a handle the loader gives, and the window for the large calls on `/data` (32 pages of the process's quota) is made at the first large call on `/data` only. What it takes is the code of the two clients (about 17 pages with the protocol code they carry) and their tables of descriptions in the data segment: the 24 directory descriptions of the layer client (`DIRS`, 38,024 bytes) and the 16 listings of the data client (`LISTINGS`, 17,032 bytes), one buffer of a message for each, which come to about 14 pages. An Open POSIX test links to 171 pages of segments on the RAM root and 204 on the layered root: 33 pages, and the largest shared mapping of `mmap/1-2`'s kind that fits the quota (1,312 pages) is 4,144 KiB on the RAM root and was 4,032 KiB on the layered root before the allowance below. The symbols of the client fill 29 to 34 pages in the programs of the test image (34 when a program uses all of it), and the allowance is 36: the 34 and two pages for the rounding of the three loaded segments.

The tables of the layered images (`OS_TEST_LAYER_TABLE`, `TABLE_LAYERED` and `QEMU_TABLE_LAYERED` of init) give every process that many pages beside its plain quota, in the record that starts the programs and in the pool of the process service that holds their quotas, so a program that fits the quota on the RAM root fits it on the layered root. `proto_fs::names::CLIENT_PAGES` holds the number, and the build of a layered image (`cargo xtask`, `layer_client::check_pages`) adds up the sizes of the symbols of the client in each static program and fails when they come to more pages than that.

### What is surprising

- **FREEZE refuses while a file is open for writing.** If any description of a file of the live layer is open for writing, FREEZE (and ROLLBACK) are refused with WRITERS (1320), and the command prints `WRITERS: a file of the live layer is open for writing; close it or stop the program that holds it, then try again`. The refusal does not end by itself, so the service does not wait for it. The layer service asks the data service (WRITERS) for the number of such descriptions under the live layer. A program that keeps a log open for writing blocks every snapshot until it closes the file.
- **FREEZE freezes an empty live layer.** A FREEZE with no change since the last one makes a layer with no names and uses one of the 16 places (two FREEZEs in a row do it). The service does not refuse it: the tests of the service freeze empty layers as their start, and an empty layer is cheap to seal. SQUASH joins such layers when the places run short.
- **Sixteen layers, then a squash.** The live layer counts among the 16, so a new volume takes 15 FREEZE calls and the 16th is TOO_MANY. SQUASH joins two or more frozen, sealed layers that follow one another, and REMOVE takes only deferred layers, so SQUASH is the way to get room.
- **A squash fails past 1,024 deletion marks.** The SQUASH of a range reads the marks and the opaque markers of all its layers into one table of 1,024 places and 48 KiB of paths before it moves anything. A range that holds more fails with NO_SPACE and leaves the layers as they were. A volume that holds 16 layers with more than 1,024 marks in the whole stack can still squash a shorter range with fewer marks; until one range goes, FREEZE stays TOO_MANY.
- **Deletions take room.** A mark of deletion is an entry of the index like a name, so a tree that is removed from the lower set takes as many entries as it has names, and the 10,240 are shared by the names and the marks of all layers.
- **No hard links.** `link` is EMLINK on the layered root and on `/data`.
- **The first write of a lower file copies it.** The copy of the whole file comes before the write (about 8 MiB/s on gp3); a program of the lower set is never copied (EROFS).

## The command `layer`

`/bin/layer` (`apps/layer`) is the native command of the layers. It is in every shell image beside `pkg` (the images of the try-out on EC2 and on QEMU, `boot-base.img` and `boot-full.img`); in an image whose init table has no layer service it prints `layer: this image has no layer service` and exits with 1. It speaks the protocol of the layer service (`proto_layer`) through a session of its own: TakeRoot for the root of the service, then SESSION with a copy of the process's identity session. The decisions (the command line, the layers a word names, the waits, every line it prints) are in the library of the crate, which `cargo test -p layer` tests on the host.

### Commands

| Command | What it does and prints |
|---|---|
| `layer list [-v]` | One line for each layer, bottom up: the number, the state (`frozen`, `live`, `deferred`, `removing` for a layer whose files go, or `squash` for the new layer of a squash under way), `sealed` or `unsealed`, the first 12 hex digits of the root and of the chain id (`-` for a layer that is not sealed), the bytes, the time as `YYYY-MM-DD hh:mm:ss` in UTC (`-` for the live layer), `damaged` when the last check found a difference, and the note. The lower set comes first as `[packages]` with its root, and a line for each package of the package service under it. `-v` prints the whole root and chain id. Open to every user. |
| `layer status` | The live layer, the counts of names added and deleted (`-` for the changed names and the bytes, which the service does not count and reports as 0),  the layers held of 16, the job that runs with its progress, the jobs that wait, a line `queue: N, first waits on <cause>` when orders wait in the queue of the service (the cause is `an order in progress`, `a seal or a check`, `jobs` or `the index build`), and the flags in words (`starting`, `no store`, `unsealed`, `degraded (until the next start)`, `partial`). Open to every user. |
| `layer freeze [-m <note>]` | Takes a snapshot and waits for its seal. Prints `froze layer NN, root <hex>, chain <hex>, live layer MM`. The note is at most 63 printable ASCII bytes. When the standard error is a terminal and the seal takes more than a second, the line `waiting for the seal; Ctrl+C leaves it sealing in the background` is printed. |
| `layer rollback <layer>` | Goes back to a frozen or deferred layer. Prints `rolled back to layer NN, live layer MM` and `programs that hold directories of the root get EIO; a reboot is the clean way`. |
| `layer squash <from> <to>` | Joins the frozen, sealed layers from the first to the last into one. Prints `squashed layers FF to TT into layer NN, root <hex>, chain <hex>`. |
| `layer check [<layer>\|all]` | Checks the files of a layer (or of every frozen layer of the main stack) against its MANIFEST, one layer after another. Prints `layer NN: N files match` for each layer, or `layer NN: <path> differs` for the first difference and exits with 1 (the layer is then marked `damaged`, and the root of the stack stays as it is). A layer whose seal is not done is passed over with `layer NN: not sealed yet, not checked`; after the other layers are checked the command prints `layer: check: UNSEALED: layer NN not checked, try again when the seal is done` and exits with 1. |
| `layer remove <layer>` | Removes a deferred layer and the deferred layers on it. Prints `removed N layers` and `the files go in the background`. |

A layer is named by its number (one or two digits) or by its chain id: all 64 hex digits, or the first 12 or more, which the command looks up in LIST and which must begin the chain id of one layer. The commands that change the layers (`freeze`, `rollback`, `squash`, `check`, `remove`) are the superuser's: any other user gets `layer: only the superuser changes the layers` before a request is sent. `diff`, `export`, `import` and `run` are not in the usage yet.

### Exit codes and refusals

| Code | Meaning |
|---|---|
| 0 | the command did what it was asked (a check that found no difference included) |
| 1 | a refusal, a failure or a difference: one line on the standard error names the code of the layer service (`NOT_ALLOWED`, `BUSY`, `WRITERS`, `NOT_FOUND`, `UNSEALED`, `NOT_FROZEN`, `BAD_RANGE`, `TOO_MANY`, `NO_SPACE`, `NO_STORE`, `DAMAGED`, `STARTING` after its window, `IO`), for example `layer: rollback: NOT_FOUND: no layer has that number or chain id` |
| 2 | a bad command line: the usage on the standard error |

**What BUSY (1302) means.** `freeze`, `rollback`, `remove` and `squash` that find the service busy with another order, a seal, a check, a change of names or a write of COMPOSITION are not refused: the service takes the order, answers with the key of a long operation and starts the order when its turn comes (a queue of four orders, one for each session, the one that waited longest first). The command waits with the TAKE it uses for every long request, so a `rollback` sent while a seal of a large layer runs ends when the seal and the rollback are done, with no second try. Ctrl+C while the order waits takes it out of the queue: the line says that nothing was changed. A restart of the service drops the queue, and the command meets the EIO line below. BUSY remains for the cases where the service cannot hold the order: the session has an order in the queue already, the queue holds four, or the service holds eight long operations. The command sends such a request again, ten times, a second apart, and when it is still BUSY after the last send the line says what STATUS shows running. The causes that need the operator have a code of their own (WRITERS above; NOT_FOUND, NOT_FROZEN, BAD_RANGE, TOO_MANY, IN_USE for the layer or the volume), and an order that waited gets its refusal from TAKE. The start of a waiting order runs in a step of its own (kind 65 of the service, one order at most in a step), asked for by the requests and the notifications that may free the service, so no other step carries a start. A finished order (a FREEZE sealed, a ROLLBACK or REMOVE or SQUASH done, a CHECK ended) holds no lock and no turn: the service keeps its result for its client until TAKE or CANCEL asks for it, or the session ends, and the next order starts at once. A client that never takes its result stops nobody.

**A rollback or a remove that waits for jobs.** The service has change jobs in flight for as long as programs write: each create, rename, unlink, open for writing or long walk is a job of its table of eight. A ROLLBACK or a REMOVE that is first in the queue and and that nothing but those jobs blocks (no other order, seal, check, write of COMPOSITION or reaping is in the way) holds new jobs. The hold lasts until the order starts or leaves the head of the queue (a CANCEL, the end of its session, a refusal when its turn comes, a FREEZE ahead of it), so it does not open again when the last job ends; while a copy up is in work the hold is lighter: no new copy up starts (a change that needs one is answered STARTING with the cause `order`, waits up to 6.2 s and then fails with EIO), and other changes go on until the last copy ends, since a copy of a large file (about 2.9 MiB/s on a t4g.small) outlasts the window of the clients; an order whose turn comes with no job in flight holds new jobs for the one step (kind 65) that starts it. The two places that admit a job (`place_for` for a change and `defer_walk` for an open or a walk of a long path) answer STARTING with the cause `order` (the count `order` in the line `layerd: STARTING answered`). The programs already ask a STARTING answer again (the layered root of a process for 6.2 s from the first answer, with a pause that doubles from a millisecond to 32 ms), so no client changes. The jobs in flight are at most eight and each is a bounded number of steps, so the drain ends; once the order has started the lock of the changes and the rebuild of the index answer with the cause `build`: the code BUILDING of the names (STARTING for the operations of `layer`). The end of the last job asks for the step of the orders (kind 65), which starts the order, and the rebuild of the index after a ROLLBACK answers BUILDING (see below). The service prints `layerd: a rollback holds new jobs, N in flight` (`a remove` for a REMOVE) once for each wait. Behind a FREEZE, a SQUASH, a seal, a write of COMPOSITION or the reaper nothing is held: those end by themselves, and holding the programs out for them would stall writes that need not stall. Behind a check nothing is held either, whoever asked for it. The check the service queues itself (after READY and a day later, at a quiet moment, 16 to 19 s on a volume of 8,192 names) gives way to a queued ROLLBACK, REMOVE, SQUASH or FREEZE that nothing else holds back: the order step stops it (its job at the hasher ends at the end of the file it hashes), the line `layerd: the check of the layers gave way to a <order> at layer NN` says where, and the next check goes on from that layer at the next quiet moment (the layers before it were checked, the layer it was at is checked again). A check a session asked for has a client and does not give way: the order waits for it, and the status shows the cause 2. What a program sees is that a changing call, an open or a walk waits for the drain, then for the rollback and for the build of the index: the measured ROLLBACK to READY is 0.35 to 0.39 s on a t4g.small for 5,110 names, so a call is held for that and the drain at most, well inside the 6.2 s of the window. That window is a limit: a changing call, an open or a walk waits at most 6.2 s for the service, and when it is still answered STARTING after that, the POSIX layer returns EIO to the program (`call_full` maps the last STARTING to EIO). On a large volume a ROLLBACK whose index build takes longer than the window makes the calls made during it fail with EIO. A STAT or an ACCESS of a name of the layer is a job too, whatever the length of the path, since its call to the data file service is made in a step of the job and no step of a request waits for that service: it takes a place of the table, is held like an open, and a program sees it wait as an open does and fail with EIO after the window (the programs ask a STARTING answer again in `call_full`, and the stat, fstatat, access and faccessat of the POSIX layer are the only callers of these two methods). A STAT or an ACCESS of a name of the lower set, of an absent name, of a link or of a name the caller may not search is answered in its request, calls no data file service and is not held; neither is a read of a directory or a listing. `layer status` shows the orders in the queue and what the first of them waits for (the record STATUS carries `orders` and `waits`: 0 nothing, 1 an order in progress, 2 a seal, a check or a write of COMPOSITION, 3 jobs, 4 the index build). The 0.8.0 plan admits read-only jobs during the drain.

A request answered STARTING (the layer service builds its index, or another cause that asks the client to ask again) is sent again for the window of the command. Ctrl+C during a long request sends CANCEL and prints what the service answers: before the commit nothing is done and the line says so (exit 1); after the commit of a `freeze` the layer is there and not sealed yet, the line says `sealing goes on in the background` and the exit code is 0. A rollback or a remove past its commit and a squash whose merge has begun cannot stop: the command prints `layer: <command>: past its commit, it runs to its end`, and a second Ctrl+C leaves the command while the job goes on in the service. A Ctrl+C before the request went prints `interrupted, nothing was sent`.

**A restart of the service.** A change of the layers is not sent again once the service may have taken it (the rule of the POSIX layer for a call that changes). When the service goes and comes back while a request is in it, the command prints a line with `IO` and `EIO` that says the request may or may not have been done, and tells the operator to check the state with `layer status` and `layer list`; the exit code is 1. The service keeps `STATUS_DEGRADED` in memory only, so `layer status` stops saying `degraded` after a restart.

### Limits of the command

| Limit | Value | At the limit |
|---|---|---|
| Seconds the command waits for a service that builds its index | 9 | the line `STARTING` and exit 1 |
| Sends of a request that is answered BUSY | 10 | the line `BUSY` with what runs, and exit 1 (BUSY comes only when the queue of the service is full) |
| Seconds between two sends of a BUSY request | 1 | |
| Orders that wait in the queue of the service | 4 | one for each session; the next is BUSY |
| Bytes of the note of `freeze -m` | 63 | the usage and exit 2 |
| Digits of a chain id the command accepts at least | 12 | the usage and exit 2 |

The window of 9 s is just under twice the 4.69 s the service takes from its start to READY on a t4g.small with 8,192 names (the repeat of the measurement of 3 December 2026), and it is provisional: the first session of that day, before the fix of #837, had a rebuild of 30.6 s after the service was killed under load (about 62 s from the kill to READY), and the formula of #675 moved to 0.8.0. A command that ends with `STARTING` after a restart of the service means "run it again". The other times of the repeat are what an operator waits for: the first build of the index of 8,192 names took 8.3 s, a rollback to READY 0.35 and 0.39 s and a restart to READY 0.43 to 0.47 s (both on 5,110 names), a FREEZE of a small layer 55 ms to the commit and 90 ms to the seal, a FREEZE of a layer with copies of 16 MiB 19.5 and 35.1 s to its seal on a quiet machine (the first FREEZE under two busy loops sealed after 71 and 73 s, #846), and a check of all layers (4,859 files) 16 s. A long request does not use the window: the command asks TAKE until the service says READY, with a pause that grows from 2 ms to 64 ms.

The client of the layer service costs the process the pages that the section "What the layer client costs a process" says, and the build of a layered image holds the command to them as it holds every static program.

### Advice

- The notes of the layers are readable by every user, since LIST and STATUS are open: no secret goes into a note.
- Name a layer by its chain id in `rollback` and `remove`. Layer numbers are reused (the next number skips only those still on the volume), so a number may name another layer than it did a while ago; the command resolves a prefix of the chain id of 12 digits or more.
- After a rollback, `cd /` in a shell that is open: its current directory is a description of the old index and answers EIO until the shell opens a directory again.

### The build of the index (#675)

While the service builds its index (the start, and the rebuild after a ROLLBACK) the names answer BUILDING (1321 of `proto_layer`), a code of its own for the cause `build`, and the operations of `layer` (`status`, `list`, the freeze and the check) answer STARTING as before. A program of the layered root that gets BUILDING does not ask again for a window: it sends WAIT with the ticket of the event READY (`proto_fs::names::READY_TICKET`, place 255 of the tickets, which the table of copies does not have) and the copy of its own channel, as it does for a copy up, and waits in `receive` on its channel. The service holds the copy in the table of waiters (the same sixteen places, four for each session, free during a build since no copy runs then), answers BUILDING while the build goes on, and tells every waiter in one step when it ends (`layerd: READY told to N waiting programs`); the program asks WAIT once more, gets 0 and sends its request again. A waiter asks again by itself every 250 ms, so a waiter whose service ended (its copy of the channel went with it) finds the next instance or the end of the build with no notification. A WAIT that finds no place is answered STARTING, and the program pauses (1 ms doubling to 16 ms) and asks again, with no window, since the build ends in its own time. A signal ends the wait by the rules of every long wait of the layer (a handler without SA_RESTART gives EINTR, with SA_RESTART the wait goes on). The window of 6.2 s is for the other causes of STARTING (a full table of jobs, a lock, a compaction). `layerd` says READY to init before the build, so init starts the programs that wait for it while the index is built, and the start deadline of init covers only the calls of the start. The write guard of the RAM file service is switched on at the end of the build, as before, and until then the names answer BUILDING, so no write passes the layers through the service.

The start after a stop of the data file service that was not clean. The data file service then walks its volume (about 106,000 reads on 1 GiB) and answers WALKING to every call that changes the tree until the walk ends; the layer service empties `work/` in the first steps of the build (at most two calls a step), takes WALKING back without waiting and asks again at its next notice, so READY goes to init at once (8.8 s and 11.5 s after the start on EC2, with the walk running beside the reads of the start). A change job, the commit job, the reaper and the moves of a SQUASH keep their stage and make the same step again at the next notice. The names `c<place>-<generation>` of `work/` start again with each instance, and no request is served before the emptying ends (the names answer BUILDING until the build, which the emptying precedes, is over), so a stale entry cannot be taken for a new one. The bound of the time of the walk is its reads multiplied by the measured time per read on gp3 (0.63 ms on a t4g.small) and by 2: 106,421 reads took 66.6 s, and a step of 256 reads at most 0.32 s.

A build that never ends is noticed by the service itself, since READY went to init before it and the heartbeat is answered by the loop whatever the build does: while the index is built the service records the time of the last step that made progress (a step that waits for the answer of an order made none), and when none has for 60 s it prints `layerd: the build of the index made no progress for 60 s, ending for a new instance` and ends with the exit code 8, so init starts a new instance. The waiters have no window of their own, so this watch is what ends their wait. Init restarts the instance (the record `broken_after` is (8, 3, 120 s): the exit code, the count in a row and the healthy span, a life of that length or longer starts the count again) and marks the layer service broken at the third exit with the code 8 in a row: it prints `init: layerd ended: exit code 8; exit code 8 3 times in a row, marked broken` and starts no more instance. A stalled instance lives about 66 s, so three stalls take about 3.3 minutes of a stuck build. After the mark the programs of the layered root get EIO from their dead session, a program that asks for the root again fails with EIO when the retries of `NO_ROOT_TRIES` (5000) run out, and the recovery is a reboot. `layerd: build made ... the longest gap between two steps that made progress N ms` tells the longest gap of a build.

The probe `cargo xtask layer-posix building` shows it with a build of 40 s (the service built with `probe-slow-build`): twelve threads of one session wait with no EIO, a signal ends the wait without SA_RESTART and does not with it, and init keeps the service. `layer-posix building breaks` has the three breaks.
