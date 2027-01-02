# The change to littlefs 2.11.3

The sources in this directory are the release v2.11.3 of littlefs (tag commit
`6cb4e86540eca0d9ba62500a298385c9d863c8be`) with the changes below. The change is also in
`stafeto-changes.patch`, a unified diff against the release. The licence (BSD-3-Clause,
`LICENSE.md`) is that of the release and stays as it is: the change adds code to `lfs.c` and
`lfs.h` under the same licence and under the same copyright notice, and `LICENSE.md` asks only
that the notice and the disclaimer stay with the sources, which they do. This file states that
the copy is modified, so that the notice is not read as saying it is the release.

## What was added

Four functions that only read (the change of the repair, further down, is the one that writes). They add no field to any structure of the release (the later changes do: see their sections), and change
nothing on the disk: a volume written by the release reads with the change and the other way
round. One function of the release, `lfs_dir_find`, is split to carry the third (below): its body
becomes `lfs_dir_find_` with one more argument, and `lfs_dir_find` calls it with that argument
NULL, so every caller of the release behaves as before.

- `lfs_dir_read_attr(lfs, dir, info, type, buffer, size, &res)` in `lfs.h` and `lfs.c`. It does what
  `lfs_dir_read` does (it calls `lfs_dir_read_`), and then reads the user attribute `type` of the
  entry it returned from the metadata pair the iterator already holds (`dir->m`, the entry's id
  is `dir->id - 1`, because `lfs_dir_read_` has advanced `dir->id` past the entry). `*res` is the
  size of the attribute on disk, or `LFS_ERR_NOATTR` when the entry has none, which is always so
  for `.` and `..` (they are not entries of a pair). The return value is that of `lfs_dir_read`:
  positive for an entry, 0 at the end, negative for an error.
- `lfs_stat_attr(lfs, path, info, type, buffer, size, &res)` in `lfs.h` and `lfs.c`. It does what
  `lfs_stat` does and then reads the attribute with `lfs_dir_get` from the pair the lookup found,
  with the root as `lfs_getattr` handles it: one `lfs_dir_find` and the gets of the name, of the
  structure and of the attribute. `*res` as above; the return value is 0 or a negative error.
- `lfs_path_attrs(lfs, path, info, type, out, buffer, size, capacity, &count)` in `lfs.h` and
  `lfs.c`, with `struct lfs_path_attr {res, type}`. It does `lfs_stat_attr` for the root and for
  every entry of the path in one walk: `lfs_dir_find_` calls `lfs_path_walk_visit` for the root and
  right after it matches each entry, when the pair that holds the entry is still the one it
  fetched, and the visit reads the attribute from that pair into the caller's `out` (the kind and
  the size of the attribute) and `buffer` (`size` bytes for each entry). Entries that `.` and
  `..` make the path skip are never matched and have no place. `*count` is the number of places
  filled also when the call fails, so that a caller still has the attributes of the directories
  above a missing name (`LFS_ERR_NOENT`) or a file in the middle of the path (`LFS_ERR_NOTDIR`);
  a path of more entries than `capacity` gives `LFS_ERR_NAMETOOLONG`. The status of the last entry
  is returned as `lfs_stat` does. A walk of a path of depth d costs about what an `lfs_stat` of it costs, 3 reads for each
  component with the read size of 4096 (26 against 27 at depth 8), where a lookup of each prefix
  repeats from the root.
- A private helper, `lfs_dir_getattr_`, which they use: the tail of `lfs_getattr_` over a pair
  and an id.
- `lfs_fs_pairs(lfs, &pairs, &dirs)` in `lfs.h` and `lfs.c`: the number of metadata pairs, the length of
  the threaded list of pairs that `lfs_fs_traverse_` walks (the superblock's pair first), and the
  number of directories, by one `lfs_dir_fetch` for each pair with the cycle check of the
  traversal. A pair whose tail is a hard tail (`dir.split`) continues its directory with the
  next pair; any other tail is a soft tail and the next pair begins a directory; the first pair is
  the root. About two reads for each pair, where `lfs_fs_pred` (which a removal of a directory uses
  to find the pair before the one it removes) walks the same list from its head. The data service
  caps the pairs and the directories of a volume with it.

Each of the four has the public wrapper with `LFS_LOCK` and `LFS_TRACE` and the private function with a
trailing underscore, as the functions around them do. The attribute buffer is read as
`lfs_getattr` reads it (padded with zeros, truncated to `size` and to `LFS_ATTR_MAX`).

## Why

The data file service (`lib/datafs`) keeps the owner, the mode, the times and the file number of
every entry as one user attribute of 48 bytes, and a directory listing needs it for every
entry. The release reads an attribute by path (`lfs_getattr`), which looks the path up again.
Measured on the host (`lib/datafs/src/tests_entry_attr.rs`), with the read size of the data
service, a block of 4096 bytes, and the device reads counted on a volume just mounted: listing a
directory of 1,000 entries that have no attribute costs 42 reads, and with the attribute of each
entry by path 24,492. For entries that carry the 48-byte attribute, as the service keeps them,
the listing alone costs 140 reads (123 to 146 after the attributes were rewritten three times) and
with `lfs_dir_read_attr` the same, where the attribute of each entry by path costs 72,602. A `stat`
with its attribute at depth 2 costs 9 reads, the same as the stat alone, and 18 as two lookups.
The cost depends on the layout of the pairs: with the read size of one sector of 512 bytes the
listing of the same directory cost 1,791 reads (5,505 after three rewrites), and the iterator
added about 0.9 read for each entry. The plan of the service caps a directory at 1,024 entries,
which these figures cover.

The path walk was added because a check of search permission on each directory of a path needs
the attribute of every ancestor, and a lookup of each prefix from the root costs the square of the
depth: 60,301 reads for the 201 prefixes of a path of depth 200, against 602 for the walk (8 and 26
reads at depth 2 and 8, against 10 and 109).

## A change to the repair after a power loss

One more change, to the write path, the first of its kind here: `lfs_fs_deorphan`, which the volume
runs after a power loss that left an orphan (`lfs_fs_mkconsistent`, called by the data service at
every mount), asks `lfs_fs_parent` for the parent of every head of a directory, and each ask walks the list
of metadata pairs from its head: a repair costs about two walks for each directory, so D
directories in a list of P pairs cost about 2*D*P fetches. Measured on the host
(`scale_orphan_mount` in `lib/datafs/src/tests_scale.rs`), the dearest mount after a cut inside
RMDIR or RENAME over a directory, with the parents of the directories far from the head of the list: 79,587
reads at 135 directories and 256 pairs, 1,443,988 at 539 and 1,024, 6,003,785 at 1,077 and 2,048
(10 minutes at 10,000 reads a second).

- `struct lfs_config` has two more fields at its end, `orphan_buffer` and `orphan_size`. With NULL
  (the default of a zeroed configuration) nothing changes. With a table of 4-byte alignment, the repair
  after a power loss (`lfs_fs_deorphan(lfs, true)`) walks the list once and writes into the table, for
  every directory entry, the pair that the entry names and the pair that holds the entry, under each of the
  entry's two blocks (the release's `lfs_pair_cmp` calls two pairs that share a block equal). Each ask
  for a parent is then answered from the table: no entry names the pair (the answer of the walk,
  `LFS_ERR_NOENT`), or the one holder the table names is fetched with the very match `lfs_fs_parent`
  uses, which gives the tag and the parent. A key that has two holders (a move a power loss left
  half done has the entry under both names, and so has a directory moved since its old parent's log
  was compacted: the replaced entry is still in the log), a fetch that finds no match or fails (the entry was deleted later
  in the log of its pair) and a key that did not fit in a full table are answered by `lfs_fs_parent`
  itself, so every answer is the one the release gives; a key that is in a full table is still
  answered from it. A pair that cannot be read while the table is built ends the table (every ask is then
  the walk of the release, which meets the same pair after it has repaired the heads before it).
  The table is three quarters full at most, 12 bytes a cell; a cell holds one block that a
  directory entry names, and the entries of the whole log of a pair count, the replaced ones too.
- The table is scratch for one call of `lfs_fs_deorphan`, built again after each commit of the repair
  and not kept. A write that fails ends the call with its error and leaves nothing behind; the next
  mount starts with no table. The repair that runs with no power loss (`lfs_fs_deorphan(lfs, false)`,
  after a relocation) does not use the table.
- Two parts of the table are needed for a reason that no test pins down yet, and stay. The rebuild after
  each commit of the repair is needed when one pair is moved twice within the repair ({a,b}, then
  the swap {b,a}, then {b,c}): the pair then keeps no block of the stale table, so a missing key would
  answer `LFS_ERR_NOENT` and make a live directory an orphan. The key of the second block of a
  child (`child[1]`) is needed when the block that a half-orphan shares with its entry is the
  entry's second block (a swap by a compaction, then a relocation, then a cut before the parent is
  updated). The tests did not reach either case (breaking them leaves the tests passing); a disk
  image built by hand for each is a task after the release.
- Nothing changes on the disk: the repair makes the same commits, in the same order, with or without the table
  (the test below compares the disks byte for byte).
- The data service gives the table 48 KiB (4,096 cells, 3,072 blocks: the 1,024 directories of
  the plan with their replaced entries), `ORPHAN_CELLS` in `lib/datafs/csrc/glue.c`. The keys of a
  volume with more are repaired with the walk.
- Measured (`scale_orphan_table`): the dearest mount after a cut is 26,159 reads at 540 directories
  and 1,024 pairs and 53,996 at 1,077 and 2,048 (5.4 s at 10,000 reads a second, against 600 s);
  with 500 of the directories moved to another parent before the cut, 53,627. Tests:
  `the_table_of_the_repair_of_orphans_leaves_the_disk_of_the_walk` (a cut at every sector of MKDIR, RMDIR and
  RENAME over a directory, four sets of surviving sectors: the disk after the mount is the same with the
  table and without it; also with a table of 8 and 60 cells, with directories moved before the cut, with
  wear levelling on, and with a cut at every sector of the repair itself) and `scale_orphan_table` (the same at the scale of the plan, by name).

## A change to the read of a file: wayposts in the skip list

One more change, to the read path of a file, that writes nothing. Reading a file in order finds
the block of each new position with `lfs_ctz_find`, which walks the skip list of the file back from
its last block: about log2(n) reads of a pointer for the n-th block, a pointer being 4 bytes inside a
block of 4096 that is read whole (the read size). Measured on the host (`scale_ctz_read` in
`lib/datafs/src/tests_ctz.rs`), the reads of the device for each block of a file read from its
start to its end (the pointers and the block of data), the same for calls of 4 KiB and of 64 KiB:

| file | blocks | the release | with 16 wayposts | with 8 | with 4 |
|---:|---:|---:|---:|---:|---:|
| 1 MiB | 257 | 4.98 | 1.99 | 1.99 | 2.18 |
| 4 MiB | 1,027 | 6.98 | 2.00 | 2.01 | 2.43 |
| 16 MiB | 4,105 | 7.99 | 2.00 | 2.02 | 2.56 |
| 64 MiB | 16,417 | 8.99 | 2.00 | 2.03 | 2.69 |

- `struct lfs_config` has one more field at its end, `ctz_hints`: the number of wayposts an open
  file keeps, at most `LFS_CTZ_HINTS_MAX` (16, overridable at build time). Zero (the default of a
  zeroed configuration) leaves the release's walk, so a build that does not set it behaves as the
  release does. The data service sets 16 (`CTZ_HINTS` in `lib/datafs/csrc/glue.c`).
- `lfs_file_t` has one more member, `hints`: the pair (`ctz.head`, `ctz.size`) the wayposts were
  recorded for, and up to `LFS_CTZ_HINTS_MAX` wayposts, each the index of a block in the skip list
  and its block number (8 bytes each; the structure grows by 144 bytes). The change adds a field to a
  structure of the release here, which the four functions of the first section do not.
- `lfs_ctz_find_hinted`, which `lfs_file_flushedread` calls where it called `lfs_ctz_find` (that
  function is unchanged, and the other calls to it, in the write and truncate paths, stay as they
  are). It forgets the wayposts if the pair of the file is not the one they were recorded for,
  forgets those with an index below the target, starts from the waypost of the smallest index that
  is not below the target (or from the head when there is none), walks as `lfs_ctz_find` does, and
  records every block it passes. With 16 wayposts a read in order finds the next block from the
  waypost the last find left next to it, with one read of a pointer; with 0 it is the release's walk.
- The wayposts are right because the blocks of a skip list never change while the list is live:
  littlefs writes a changed file to new blocks (copy on write) and the old list stays as it was until the
  new head replaces it in the directory. The pair (`ctz.head`, `ctz.size`) is not enough to tell lists
  apart: the head of an old list is freed once the new one is synced, and the allocator can hand it out
  again at the same size with other blocks inside. The main guard is therefore the drop: the wayposts
  are emptied by `lfs_file_write_` and `lfs_file_truncate_` when they start and where `file->ctz` is
  assigned (the flush of a write, and the two paths of a truncation), and `lfs_file_opencfg_` starts
  them empty. The pair is a cheap fallback that forgets wayposts recorded for another pair. A
  block that another handle frees under a reader is no hazard: after a sync by another handle
  littlefs marks the others `LFS_F_DUSTY`, and the walk of the allocator counts the `ctz` of every
  such handle, so the blocks of the old snapshot, where the wayposts sit, are not given out while
  the handle is open; the snapshot is protected by `LFS_F_DUSTY`.
- Nothing changes on the disk. The tests compare, for the same random operations (reads, seeks
  forward and backward, writes in place, past the end and at the end, truncations shorter and longer,
  syncs, reopening, remounting) on volumes with 0, 1, 3 and 16 wayposts, every answer with a model of
  the file in memory and with each other, and the media byte for byte at the end
  (`random_operations_read_the_same_bytes_with_and_without_wayposts`); the file after a truncation and
  after rewrites in place (`reads_after_a_truncation_and_a_rewrite_in_place`); and the file as a reader
  sees it after a power cut at every sector of a large write, with three sets of surviving sectors,
  with and without wayposts (`a_cut_at_every_sector_of_a_large_write_reads_the_same_with_and_without_wayposts`).
  `a_read_in_order_costs_at_most_three_reads_for_each_block` keeps the figure of the table.
  `a_head_given_out_again_at_the_same_size_does_not_match_old_wayposts` (a volume of 48 blocks, a file of
  40,000 bytes rewritten with a sync k times with a second file of varying length in between, no read
  during the rewrites) fails at k 10 when the drops are removed: only the drop covers every change of the
  file alone, the pair does not. `a_reader_keeps_the_old_snapshot_while_another_handle_rewrites_the_file`
  rewrites the file through a second handle while the first has wayposts and the allocator is
  busy, with 0 and with 16 wayposts: the reader goes on reading its snapshot. The build feature
  `break-datafs-ctz-hints` of `lib/datafs` defines `LFS_CTZ_HINTS_NO_DROP`, which makes the drop a
  no-op (for the host tests only), and `cargo xtask datafs-breaks` checks that the probe above fails
  with it. A wrong bound of the search (`index + 1 >= target` for the forgetting of the wayposts
  behind the target) was checked by hand and fails every test of `tests_ctz.rs`.

## A change to the write of a block: no read back, the block stays in the read cache

One more change, to `lfs_bd_flush`, which writes nothing different to the disk. After a program of
a block of data the release reads the block back and compares it with what it wrote (the
`validate` argument), which costs one read of the block for each block written, and drops the read
cache, so the next read of a pointer of the skip list of the file reads a block again. The reads
of the device for each block of a file of 1 MiB written in calls of 64 KiB (`write_cost` in
`lib/datafs/src/tests_ctz.rs`, 257 blocks): 388 reads with the release's read back (1.51 for each
block, and 258 programs) and 131 reads with the change (0.51 for each block, the same 258 programs).

- `struct lfs_config` has one more field at its end, after `ctz_hints`, `trust_prog`: nonzero says
  that the device reports every failed program (a disk with a status for each write, never raw
  flash). Zero (the default of a zeroed configuration) is the release. The data service sets 1
  (`datafs_setup` in `lib/datafs/csrc/glue.c`): its disk answers every write with a status.
- With `trust_prog` nonzero `lfs_bd_flush` does not read the block back. It copies what it
  programmed into the read cache and marks the cache as holding that range of the block, so the
  next read of the block is a hit. Without the copy the pointers of the skip list at the head of
  the block that was just written miss the cache and the reads of a write go from 0.5 to 1.0 for
  each block.
- The metadata commits do not use `validate` here (the pair's commit has its own read back of the
  CRC, `lfs_dir_commitcrc`), and it stays.
- The disk is the same with or without the change, byte for byte, and a cut of the power at every sector of
  a large write leaves the same medium and the same reads (`tests_ctz.rs`:
  `random_operations_leave_the_same_disk_with_and_without_trust_prog` and
  `a_cut_at_every_sector_of_a_large_write_reads_the_same_with_and_without_trust_prog`). A failed
  program still reaches littlefs as an error from the device, so a write that the disk refuses is
  not taken for a success.
- The build feature `break-datafs-trust-prog` of `lib/datafs` defines `LFS_TRUST_PROG_NO_COPY`,
  which marks the read cache as holding the block without copying the bytes into it (for the host
  tests only), and `cargo xtask datafs-breaks` checks that the host tests fail with it.

## A change to the removal and the move of a directory: a map of predecessors

`lfs_fs_pred` finds the pair before a pair by walking the list of metadata pairs from its head, and the release calls it for the removal of a directory (`lfs_remove_`), for a rename over a directory (`lfs_rename_`), for a commit that empties a pair (`lfs_dir_relocatingcommit`) and when a pair moves to another block (`lfs_dir_orphaningcommit`). A removal costs the walk of the volume: two reads for each pair, 6,033 reads at 2,048 pairs, and a tree of 1,010 directories 2,967,201 reads (issue #646).

- `struct lfs_config` has two more fields at its end, `pred_buffer` and `pred_size`. With NULL (the default of a zeroed configuration) nothing changes. With a table of 4-byte alignment the number of cells is the largest power of two of 12 bytes that fits, and at most 53 in 100 are used (4,096 cells hold 2,170 pairs). `lfs_t` has one more field, `pred`, with the cells, their count, the state (off, valid, invalid) and a short list of pairs waiting to be linked.
- The map holds, for every pair of the list but the first, the pair before it. The key is the smaller block of the pair, and the end of the list has a key of its own, so that a pair is found by one probe (at most 32 probes, linear, with the cells closed up after a removal). `lfs_mount` fills it in the walk it makes already for the global state, with no read of its own (`lfs_pred_put` after each pair); `lfs_format` leaves it invalid.
- Every successful commit of a pair (`lfs_dir_relocatingcommit`, which is now a wrapper of the release's function of that name with a trailing underscore) tells `lfs_pred_commit` the pair and its tail before and after. A pair that is not in the map is a new one (a directory that `lfs_mkdir_` has just written, a pair that a split wrote): it is put on the list of the waiting, at most 8, with its tail (`lfs_dir_split` does the same for the pairs it writes). A pair that is in the map has three possible changes of its tail: none (nothing to do); the pair after it was taken out and the pair after that one follows it (a removal, a rename over a directory, the repair of an orphan: the cell of the pair taken out is deleted and the cell of the next pair names this one); new pairs follow it (a `mkdir`, a split, the expansion of the superblock): the chain of the waiting pairs from the new tail to the old tail is put in the map one after the other. Any other change, a pair that moved to another block (the two blocks are compared as a set, so the swap a compaction makes is no change), a map that does not fit and a failed commit make the map invalid (the failed ones in `lfs_dir_relocatingcommit`, `lfs_dir_commit` and `lfs_fs_forceconsistency`, also when the data is on the disk and only the flush after the checksum failed). The next `lfs_fs_pred` builds the map again with one walk. A map that does not fit (more pairs than cells, a probe of more than 32) is off until the next mount.
- `lfs_fs_pred` fetches the pair the map names and answers when its tail is the pair that was asked for (the two blocks as a set); a miss, a pair that cannot be fetched (which also makes the map invalid) and a pair whose tail is another are answered by the walk of the release (`lfs_fs_pred_walk`, which is the release's function), and a mismatch makes the map invalid. A pair that is not in the list (a new pair) is a miss, and the answer of the walk is `LFS_ERR_NOENT`, as in the release.
- Nothing changes on the disk and no write is added or dropped: the commits are the same, in the same order, with or without the map (`lib/datafs/src/tests_pred.rs` compares the disks byte for byte, for random calls, with a cut of the power at every sector, with a failed write, a bad block and a failed flush at every write of each call that changes the list).
- With `LFS_PRED_CHECK` defined (the dev profile of the host tests, and the feature `pred-check` of `lib/datafs`) and `lfs->pred.check` set, the map is compared with a walk of the list after every commit and a difference fails the commit with `LFS_ERR_CORRUPT`; a lookup also compares its answer with the walk's. The check adds reads, so it is off by default in the tests that count reads (`DATAFS_PRED_CHECK=1` turns it on for all of them). The macros `LFS_PRED_BREAK_RESET`, `LFS_PRED_BREAK_INSERT`, `LFS_PRED_BREAK_ERROR` and `LFS_PRED_BREAK_TAIL` are the deliberate breaks of the map (a removal keeps the key of the pair it took out; a new pair is not put in the map; a failed commit does not invalidate; a lookup does not check the tail), which `cargo xtask datafs-breaks` shows the host tests catch. The state `lfs->pred.builds` counts the walks that built the map again after an invalid state.
- The data service gives the map 48 KiB (4,096 cells), `PRED_CELLS` in `lib/datafs/csrc/glue.c`, and the memory of the service grows by that much (`STORAGE_BYTES`, `DATAFS_STATICS_PAGES` in `services/init/src/table/aws.rs`). Measured on the host (`scale_pred` in `lib/datafs/src/tests_pred.rs`, `DATAFS_PRED_MAP=0` for the walk of the release) at 2,048 pairs: `rmdir` 6,033 reads against 26, a rename over a directory 6,063 against 62, the dearest of 400 unlinks 2,720 against 48; `rm -rf` of 1,010 directories 2,967,201 against 2,369.

## Nothing is committed after a commit the device refused

A program, an erase or a sync that fails inside a commit leaves the release with a state in memory that the disk may or may not have, and it goes on. Host tests of the data service (`a_failed_call_of_the_device_in_a_move_leaves_one_name` in `lib/datafs/src/tests_cut.rs`) lost and doubled names that way: `lfs_rename` between two directories writes the move into the global state with its first commit and clears it with its second, so the next commit of any file wrote the move of a failed first commit (the old name was hidden and then deleted, with no new one) or cleared that of a failed second one (two names). A split of the target directory told the move as written when only its tail was, a drop of a pair counted the state of the pair twice, and the refused commit stayed in the program cache, where the next flush wrote it.

- `struct lfs` has `programs`, a count of the programs and erases, and `commit_failed`. `lfs_dir_relocatingcommit`, through which every commit goes, sets the second when a commit fails for another reason than room after the device was asked to write, and then refuses every later commit with `LFS_ERR_IO` until the next `lfs_mount`. A failure of the second commit of a move sets it whatever the reason, since the first one is on the disk. The mount finds what a loss of the power would leave, which the release handles. The caller has to mount again before it trusts what it reads: the ids of the entries beside a half made move are shifted in memory.
- After any failed commit `gdisk` is what it was before, `gdelta` is zero and the program cache is empty.
- A commit that finds no room (`LFS_ERR_NOSPC`), or whose reads fail before it writes, has left nothing on the disk, and the volume goes on. `lfs_fs_undomove` takes the move of such a first commit out of the state in memory.

## An open file follows its name

`lfs_rename` moves the entry of a file with two tags in one commit, or in two commits for two directories, and the one that deletes the old entry sets the pair of every open handle of it to null: no later sync of the handle commits anything. A caller that wants the handle at the new name has to sync, close and open again, and a file that is being grown has a size that must not be committed (stafeto#1702).

- `lfs_file_attach(lfs, file, path)` in `lfs.h` and `lfs.c` looks the entry at `path` up and gives its pair and its id to the open handle. It writes nothing, and the list, the buffer and the flags of the handle stay as they are. After an error the handle has no entry (its pair is null). It relies on the handle standing in `lfs->mlist` (every later commit then moves its pair and its id) and on `lfs_file_sync_` naming the entry by `m` and `id` alone.

## A change to the flush of a file: the copy of the tail in steps

`lfs_file_flush` of the release, run by the first seek, read, sync or close after a write in the middle of a file, copies everything the file has past the last byte written from the old list of blocks to the new one in one call. The cost is the size of the tail (about a second per MiB on QEMU, bounded only by `LFS_FILE_MAX`), and the data service runs it inside the job of whoever came next, which stalls the jobs of other files too (issue #626).

- `lfs_file_flush_step(lfs, file, blocks)` and `lfs_file_tail(lfs, file)` in `lfs.h` and `lfs.c`. The first copies at most `blocks` blocks (1 at the least) of the tail and returns 1 when more is left and 0 when the copy is done (the file then has the new list and `LFS_F_DIRTY`, as after `lfs_file_flush`, and the next sync commits it), or a negative error. `flush_pos` and `LFS_F_FLUSHING` are set before the first byte of a step is copied, so an error inside a step leaves the file with the position it had; any error sets `LFS_F_ERRED`, and `lfs_file_close` does not sync a file with that flag, so a caller that needs the error of a step to reach the close keeps it itself (the data service does). A `blocks` that would overflow the product with the block size is clamped to `file_max`. The second returns the bytes the next flush would copy, 0 when none. `lfs_file_flush` is now `lfs_file_flush_blocks` with no limit, so the release's callers copy the whole tail as before.
- `lfs_file_t` has one more field, `flush_pos`, and a flag `LFS_F_FLUSHING` (0x00200000) says that a copy has begun and is not done. While it is set `file->pos` is the part copied, and `flush_pos` is the position the file has (the `pos` that the release kept in a local of the flush). The old list is `file->ctz`, which a copy does not change, and its read position is `file->pos` again, so the next call builds the reader from the file and the read cache is dropped between steps: nothing else is kept. `lfs_file_seek`, `lfs_file_write`, `lfs_file_truncate` and `lfs_file_tell` finish a flush that is half done first (`lfs_file_finish_flush`; `tell` answers `flush_pos`), and read, sync and close do it through `lfs_file_flush`, so a call that meets a half done copy is right whichever it is.
- The allocator protects the copy as it protects any write of the file: a commit of another file in the middle runs the walk of `lfs_fs_traverse_`, which counts the new list of a file with `LFS_F_WRITING` (`f->block`, `f->pos`, the part copied) and the old list while it is the entry of the directory (or the file is `LFS_F_DIRTY` or `LFS_F_DUSTY`). The blocks of the new list are taken with `lfs_alloc_ckpoint` at the boundaries of the writes of one byte, where they are all reachable from the file, which is the state the release's loop has between its bytes.
- A cut of the power in the middle of the copy leaves the old file whole: the entry of the directory names the old list until the commit of the sync, and the blocks of the new list are not reachable from any entry (the next walk of the allocator counts them free).
- Nothing changes on the disk. The tests are `lib/datafs/src/tests_tail.rs`: a rewrite from the middle of a file of 1 MiB read by another file between the steps, a sequence of calls with steps in random places against a model in memory on a volume where the allocator wraps, a call that meets a half done copy, and a cut of the power at every third sector of a sequence that has a commit of another file between two steps. The build feature `break-datafs-tail-whole` of `lib/datafs` stops the service from beginning copies in steps, and `cargo xtask datafs-breaks` checks that the host tests fail with it.

## A change to the reads: file data is marked for the cache of metadata blocks

The data service keeps the metadata blocks it reads in a cache of its own, in the read function of its configuration (`lib/datafs/csrc/glue.c`, `dev_read`), and the cache must not fill with the blocks of file data (a file read from end to end would push the pairs of the directories out). The release's read function cannot tell the two apart, so the change marks the reads of data. The service keeps the blocks of data in a second cache, a share of its own that works inside its read call alone (stafeto#951); `lfs.c` is the same for it.

- `lfs_t` has one more field at its end (before the migration field), `data_read`, one byte. It is 1 while `lfs_bd_read_data` runs and 0 otherwise; the configuration's read function reads it as the hint that the block holds file data.
- `lfs_bd_read_data` is `lfs_bd_read` with the field set around the call. Seven reads call it, where the release calls `lfs_bd_read` for the six it has: the reads of the skip list and the bytes of a file (`lfs_ctz_find`, `lfs_file_flushedread`, and `lfs_ctz_find_hinted`, which this change set adds), the copy of a block when a list is extended or a block is moved (`lfs_ctz_extend` twice, `lfs_file_relocate`) and the walk of a list (`lfs_ctz_traverse`). Every other read is taken for metadata, which three of them are not exactly: the read back of a program that `lfs_bd_flush` makes when `trust_prog` is off (it compares a block of data or of metadata), the read of the revision of a block `lfs_dir_alloc` is about to use, and the reads of the migration from version 1 (`LFS_MIGRATE`, off in the service). None of them changes the disk; the service has `trust_prog` on, and a block read once as a revision or a comparison is at worst a block of the cache that is not metadata, dropped by its erase when it is reused.
- Nothing changes on the disk and no read or write of the device is added or dropped: the field only describes the read being made. A device that ignores it behaves as the release does.

## A change to the open of a directory: by its pair, with no second walk

The data service looks a path up (`lfs_path_attrs`, one walk with the attributes of every entry) and then, for an open of a directory, opened the path again (`lfs_dir_open` walks it a second time, about 3 reads for each component). The change gives the second step the pair the first found.

- `lfs_path_attrs` has one more argument at its end, `lfs_block_t *last` (NULL is allowed): when the path names a directory it receives the two blocks of that directory's metadata pair (`lfs->root` for the root, else the structure tag of its entry in the pair that holds it, read with `lfs_dir_get` from the pair the walk already fetched). It is untouched for a file and for a failed walk, so a caller sets it to a block that no pair has before the call.
- `lfs_dir_open_pair(lfs, dir, pair)` in `lfs.h` and `lfs.c` is the tail of `lfs_dir_open_`: it fetches the pair, sets the iterator up and adds the directory to the list of open ones. A caller that passes a pair of an earlier walk must not have written to the volume since (a rename or a removal could have moved the directory).
- Nothing changes on the disk. `lib/datafs/src/tests_entry_attr.rs` (`a_directory_named_by_a_walk_opens_by_its_pair_for_a_few_reads`) lists the same entries by the pair and by the path and counts the reads (at most 4 against over 100 at depth 100).

## Changes for the reads of a step: hints, the count of moved pairs and the walk in steps (#749)

The data service bounds the device reads of each step of its loop (`lib/datafs/src/reads.rs`). Three changes to `lfs.c` and `lfs.h` carry that, and none changes the disk.

- Hints for `lfs_dir_find_`. `lfs->hints` (two entries, `nhints`, `hint_next`) names directories of a path by the bytes that lead to them (length, depth, `lfs_crc`) and their metadata pair. A walk of a path whose leading bytes match a hint begins at that directory, and `count` and `pairs` start at its place. `lfs_dir_find_` also gives back the pairs of the directories it entered (`pairs`, `pairs_capacity`), also when the call fails, so that the service steps a deep path over several jobs. With `nhints` 0 the walk is the release's.
- `lfs->relocations` counts the commits that moved the pair of a directory to a new block because a program or an erase answered `LFS_ERR_CORRUPT`. A caller that kept pairs from before compares the number and drops them when it changed.
- `lfs_walk_begin` and `lfs_walk_step` with `struct lfs_walk` walk the tree as `lfs_fs_traverse` does, in units a caller can stop between: a pair, an entry, a block of a list. A step that fails (the device answers an error, as the budget of reads of a step does) leaves the walk at the last whole unit, and the next call goes on. Pass 0 counts the blocks the lists of the files claim from the sizes of the files, with no read of a file block, so the used count is exact after about two reads for each pair. Pass 1 marks every block in a bitmap. The marks are idempotent and the counters advance after a success, so a restart of a unit changes nothing. A walk that runs while the tree changes (#632) sets `lfs_t.alloc_marks` to the bitmap it builds: `lfs_alloc` marks every block it hands out there, so the bitmap the walk makes does not count such a block free. `lfs_walk_remove` removes an entry and moves the walk's place by one when the entry was in the pair the walk stands in and below its place (ids count per pair, so another pair is left alone). A move of an entry makes the caller call `lfs_walk_rewind`, which starts the pass again from the first pair and keeps the marks; `lfs_walk_rewind_dir` goes through the entries of the directory again. A step fetches the directory it stands in again and takes the next pair from it (a commit may have split the directory), and a pair address that lies outside the volume ends the step with `LFS_ERR_CORRUPT`, which the caller treats as the cue to rewind.
- `lfs_walk_file(lfs, walk, file, cursor, reads)` marks in the bitmap of a walk the blocks an open file holds that no entry of the tree names: the list of a file with `LFS_F_DIRTY` or `LFS_F_DUSTY` and the list being written of a file with `LFS_F_WRITING`, as `lfs_fs_traverse_` does for the open files. It commits nothing, so the service calls it for a file whose sync fails (#1698) and for a file that grows (#1671). It works in steps: at most `reads` reads at a call, with the place in the lists in `struct lfs_walk_cursor`, and it answers 1 while more is left.

## A directory and its attribute in one commit

`lfs_mkdir_attr(lfs, path, type, buffer, size)` in `lfs.h` and `lfs.c` is `lfs_mkdir` and `lfs_setattr` of the new directory in one commit, so a power cut leaves the name with the attribute or no name. `lfs_mkdir_` takes the attribute as three more arguments, and `lfs_mkdir` passes none. The tag of the attribute stands after `CREATE` and `DIRSTRUCT` and before `SOFTTAIL`: a search from the end of a commit stops at the `CREATE`, so a tag that stood before it would not be found. A size over `attr_max` is `LFS_ERR_NOSPC` before anything is allocated, as in `lfs_setattr_`. Nothing changes on the disk: the tag is the one `lfs_setattr` writes.

When the last commit fails with `LFS_ERR_NOSPC` in a parent of several metadata pairs, the pair of the new directory is on the list already, as with `lfs_mkdir` of the release. The count of orphans is 0 in memory then and 1 on the disk, so the next commit that succeeds clears the mark on the disk and `lfs_fs_deorphan` returns at once: the pair (2 blocks) stays until a later repair finds the mark set, and the count of pairs of the service does not hold it meanwhile (stafeto#1958).

## A file and its attribute in one commit

`lfs_file_opencfg_attr(lfs, file, path, flags, config, created)` is `lfs_file_opencfg`, and when the open creates the file, the attribute `created` goes in the commit that creates the name, so a power cut leaves the name with the attribute or no name. `lfs_file_opencfg_` takes it as a last argument, and `lfs_file_open` and `lfs_file_opencfg` pass none. The attribute stays out of `config->attrs` on purpose: every sync of the open file writes those, and an old record would then replace a newer one. The tag stands after `CREATE` in the commit, as for a directory. A size over `attr_max` is `LFS_ERR_NOSPC` before the commit, and a commit that finds no room with an attribute stays `LFS_ERR_NOSPC` (without one, the release turns it into `LFS_ERR_NAMETOOLONG`). Nothing changes on the disk.

## A known defect of the release that the service works around

With `inline_max = -1` (no inlined files) littlefs 2.11.3, with or without this change, loses a write at the start or in the middle of an existing inline file (a file that an earlier configuration kept inside the pair of its directory): moving the file out (`lfs_file_outline`, `lfs_file_relocate`) copies only the bytes before the write position, flushing the rest then fails, and the close answers `LFS_ERR_CORRUPT`; the write is lost and the old bytes stay. Appending, `O_TRUNC` and truncating down work. The service moves every inline file out before a write can meet this: open for writing, seek to the end and write no byte (one commit, the whole file moves), by the conversion job after the mount and, for a file the job has not reached, at the first open of the path for writing or truncation. The test that reproduces the defect is `without_the_move_out_a_write_in_the_middle_of_an_old_inline_file_is_lost` in `lib/datafs/src/tests_perm.rs`: it fails when a release stops losing the write, and then the move-out can go. The release's own message about it is not sent yet.

## Against which release

littlefs v2.11.3 (`LFS_VERSION` 0x0002000b, disk format 2.1). Checksums of the files of the
release and of the two changed files:

```
a36d6a095785ddea9571d541d68d3e4ef01d5b255a99d17d3f07fb6ea60ea132  lfs.c (release)
b1befd7288d08815accc8f9af744c55686c0b9e3ac0061c32ceee38a1b3eb96d  lfs.h (release)
f2fbde533670560434bd9f5a547174cc7c5a4670a02c47b4bd85180dced8b2ec  lfs_util.c
548d46aa524dc7449e16739286c1a422a52f9de727ff0be0c2ffc5593f5ca981  lfs_util.h
0cb4ff1daf5fdc1359c6a6ee3116092f08fc100c9d58b1b77ab17bfd801f856d  LICENSE.md
6dd74dfc58ac93589f8e002bb73c0830a59206912cfe8c951c07eb2bd5fccad0  SPEC.md
2a8b3459d74b9fa8bdd947738522c46331739405b1fc3d70f057f636a1dea768  DESIGN.md
cebab0ffaec7d92ce5d0178cc1711df3ef38dcb6388dd8f04dfe624125643765  lfs.c (with the change)
8a33197b16b0ff20e2b288e6345cfa5953cc4282edf05ff3a0a59fd62e5c84d4  lfs.h (with the change)
```

`tools/check-littlefs.py` (run by `cargo xtask ci` as "littlefs sources") fails when a file of the
release differs from its checksum, when `lfs.c` or `lfs.h` differs from the release plus the
change, or when `stafeto-changes.patch` applied backwards to them does not give the release.

## How to carry it to a new release

1. Unpack the new release and copy its `lfs.c`, `lfs.h`, `lfs_util.c`, `lfs_util.h`,
   `LICENSE.md`, `SPEC.md` and `DESIGN.md` here. Check its `LFS_VERSION`, and that `lfs_dir_read_`,
   `lfs_stat_`, `lfs_getattr_`, `lfs_dir_get` and `lfs_dir_getinfo` still have the shape the
   change relies on (`lfs_dir_read_` leaves `dir->id` one past the entry; the attribute is a tag
   of the same pair as the entry's name). Take the new release's `lfs_dir_find` and split it
   again as the change does, and never copy the old body over it: the new body becomes
   `lfs_dir_find_` with the `walk` argument, `lfs_dir_find` calls it with NULL, and the two
   places that call `lfs_path_walk_visit` are right after the empty-path check (the root) and
   right after the loop that matches the name (the entry just found, while `dir` is still the
   pair that holds it). The rest of the body must equal the release's.
   `lfs_fs_pairs` relies on three things of the release: the threaded list of metadata pairs
   starts at the superblock's pair `{0, 1}` and each pair's `tail` names the next (the list
   `lfs_fs_traverse_` walks); `lfs_tortoise_detectcycles` is the cycle check of that walk; and
   `lfs_dir_fetch` of a pair gives the `tail` of the directory it holds, the same shape as in
   `lfs_fs_pred`; the count of directories relies on `dir.split` being true exactly when the
   pair's tail is a hard tail (a continuation of the same directory) and false for a soft tail.
   The table of the repair relies on `lfs_fs_parent` and `lfs_fs_parent_match` (the match on `LFS_TYPE_DIRSTRUCT` with the mask `LFS_MKTAG(0x7ff, 0, 0x3ff)`) and on the two commits of `lfs_fs_deorphan` that follow a repair; keep the table's answer equal to `lfs_fs_parent`'s.
   The wayposts rely on `lfs_ctz_index` and `lfs_ctz_find` (the walk of the skip list, which `lfs_ctz_find_hinted` repeats with the wayposts added), on `lfs_file_flushedread` calling `lfs_ctz_find` once for each new block, on `LFS_F_DUSTY` and the allocator's walk keeping the blocks of an open handle's list, and on every place that assigns `file->ctz` (`lfs_file_flush`, `lfs_file_truncate_`) or writes (`lfs_file_write_`) calling `lfs_ctz_hints_drop`.
   The map of predecessors relies on `lfs_dir_relocatingcommit` being the one place where every commit of a pair ends (the wrapper calls the release's body and then `lfs_pred_commit`), on `lfs_dir_split` and `lfs_mkdir_` writing a new pair before the pair that links it, on the two commits `lfs_dir_drop` and the drop of an empty pair in `lfs_dir_orphaningcommit` taking a pair out with a commit of the tail of the pair before it, and on `lfs_mount_` walking the list from `{0, 1}` along the tails with `lfs_dir_fetchmatch`; keep `lfs_fs_pred_walk` equal to the release's `lfs_fs_pred`.
   Check that the new release's `lfs_fs_traverse_` still begins its walk with
   `dir.tail = {0, 1}`, runs the cycle check before each fetch and goes on to `dir.tail`, and keep
   the function in step with it.
2. Apply `stafeto-changes.patch` with `patch -p1` from the root of the repository (or by hand if
   the context moved) to the new `lfs.c` and `lfs.h`.
3. Rebuild the patch (`diff -u` of the new release against the files here) as
   `stafeto-changes.patch`, put the checksums of the new release and of the changed files in
   this file, in `README.md` and in `tools/check-littlefs.py`, and change the version in
   `Cargo.toml` and `src/lib.rs`.
4. Run `cargo test -p datafs`: `tests_entry_attr.rs` compares the attribute of every entry of
   a directory with `lfs_getattr` by path, across several metadata pairs, and
   `tests_scale.rs` compares the disk after the repair of orphans with and without the table, and
   `tests_ctz.rs` compares the reads with and without the wayposts and counts the reads for each block, and the disk and the reads with and without `trust_prog`.
5. When a release has the same functions, delete the change: remove the patch, this file, the use
   of the four functions, the table of the repair, the map of predecessors, the wayposts and `trust_prog` in `lib/datafs/csrc/glue.c` and `lib/datafs/src/fs.rs`, and the check.
