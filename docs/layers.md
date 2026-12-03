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

`<limits.h>` has no LINK_MAX (it varies by path): a program asks `pathconf(path, _PC_LINK_MAX)`.

### What is surprising

- **FREEZE refuses while a file is open for writing.** If any description of a file of the live layer is open for writing, FREEZE (and ROLLBACK) answer BUSY (1302). The layer service asks the data service (WRITERS) for the number of such descriptions under the live layer. A program that keeps a log open for writing blocks every snapshot until it closes the file.
- **Sixteen layers, then a squash.** The live layer counts among the 16, so a new volume takes 15 FREEZE calls and the 16th is TOO_MANY. SQUASH joins two or more frozen, sealed layers that follow one another, and REMOVE takes only deferred layers, so SQUASH is the way to get room.
- **A squash fails past 1,024 deletion marks.** The SQUASH of a range reads the marks and the opaque markers of all its layers into one table of 1,024 places and 48 KiB of paths before it moves anything. A range that holds more fails with NO_SPACE and leaves the layers as they were. A volume that holds 16 layers with more than 1,024 marks in the whole stack can still squash a shorter range with fewer marks; until one range goes, FREEZE stays TOO_MANY.
- **Deletions take room.** A mark of deletion is an entry of the index like a name, so a tree that is removed from the lower set takes as many entries as it has names, and the 10,240 are shared by the names and the marks of all layers.
- **No hard links.** `link` is EMLINK on the layered root and on `/data`.
- **The first write of a lower file copies it.** The copy of the whole file comes before the write (about 8 MiB/s on gp3); a program of the lower set is never copied (EROFS).
