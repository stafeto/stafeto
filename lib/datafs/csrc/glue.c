// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

// The flat interface of littlefs the Rust side calls: one volume in one block of memory the
// caller owns, every buffer inside it (littlefs never allocates here), files and directories as
// slot numbers. The device is behind five functions of the Rust side (datafs_rs_*).
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "lfs.h"

// The label of a cache that holds no block (littlefs's own LFS_BLOCK_NULL, which lfs.c keeps private).
#define NO_BLOCK ((lfs_block_t)-1)
#define BLOCK 4096u
#define SECTOR 512u
// The allocator's window holds one bit for every block of the volume, up to this many bytes (the
// whole of a 4 GiB volume). With a window of the volume's size the allocator walks the file system
// once for all the free space; a smaller window made it walk again after every 8 * size blocks,
// dozens of times inside one call of the service on a volume half full.
#define LOOKAHEAD_MAX (128u * 1024u)

// The table of the repair of orphans after a power loss (lfs_config.orphan_buffer): a cell of 12
// bytes holds one block that a directory entry names. A directory has two blocks and its entry is
// in the log of its parent's pair, where the entries that a later commit replaced count too, so
// the cells are 4 times the 1,024 directories of the plan (`proto_data::DIRS_MAX`) and the table
// is used up to three quarters: 4,096 cells, 48 KiB, 3,072 blocks. A volume with more blocks than
// that is repaired for the keys that did not fit with the walk of the release.
#define ORPHAN_CELLS 4096u

// The map of predecessors (lfs_config.pred_buffer): a cell of 12 bytes maps one pair of the list of
// metadata pairs to the pair before it. At most 53 cells in 100 are used, so 4,096 cells hold 2,170
// pairs, the 2,048 of the plan (`proto_data::PAIRS_MAX`) with room. 48 KiB.
#define PRED_CELLS 4096u

// The wayposts each open file keeps for finding the blocks of a read (lfs_config.ctz_hints, at most
// LFS_CTZ_HINTS_MAX). The disk is the same with any number, 0 included.
#define CTZ_HINTS 16u

// The cache of metadata blocks (the device's read function below): 128 sets of 4 ways, 512 blocks of
// 4 KiB (2 MiB), the least recently used way of a set goes first. A path walked from the root again
// and again reads the same pairs, so the blocks of the directories on the paths in use are what the
// cache holds: the 246 directories of the chain of the scale volume are 492 blocks, with `/` and
// `/.layers` just under the 512. The limit is the working set: past 512 blocks of the paths in use
// the walks read about one walk of pairs from the device for each directory (about 90,000 reads for
// the build of the scale volume).
#define MCACHE_SETS 128u
#define MCACHE_WAYS 4u
#define MCACHE_BLOCKS (MCACHE_SETS * MCACHE_WAYS)

// The cache of the blocks of file data, a share of its own beside the one of metadata: 64 sets of 4
// ways, 256 blocks of 4 KiB (1 MiB). A share of its own because the working set of metadata of the
// scale volume is 492 blocks of 512, and any read of data in the same share would push pairs of
// directories out (about 90,000 reads for the build of that volume). It works inside datafs_read
// only: the other entry points (writes, the flush of a tail, a truncate, the walks, the repair at
// the mount, the outline of old inline files) neither look in it nor put anything in it. A read
// looks in it for a file of any size and puts a block in it for a file of up to DCACHE_FILE_MAX
// that is not being written: a long sequential file (the hash of a layer, a 64 MiB read) cannot push
// the hot pages out, and a file of 64 KiB takes at most a sixteenth of the share.
#define DCACHE_SETS 64u
#define DCACHE_WAYS 4u
#define DCACHE_BLOCKS (DCACHE_SETS * DCACHE_WAYS)
#define DCACHE_FILE_MAX (16u * BLOCK)

#ifndef DATAFS_FILES
#define DATAFS_FILES 128
#endif
#ifndef DATAFS_DIRS
#define DATAFS_DIRS 32
#endif

int datafs_rs_read(void *ctx, uint32_t block, uint32_t off, void *buffer, uint32_t size);
int datafs_rs_prog(void *ctx, uint32_t block, uint32_t off, const void *buffer, uint32_t size);
int datafs_rs_sync(void *ctx);
int datafs_rs_check(void *ctx);

struct datafs {
    lfs_t lfs;
    struct lfs_config cfg;
    void *ctx;
    uint8_t read_cache[BLOCK];
    uint8_t prog_cache[BLOCK];
    uint8_t lookahead[LOOKAHEAD_MAX];
    // The window as a walk found it: a walk that is stopped puts it back (datafs_walk).
    uint8_t lookahead_kept[LOOKAHEAD_MAX];
    uint32_t orphans[ORPHAN_CELLS * 3u];
    uint32_t preds[PRED_CELLS * 3u];
    lfs_file_t file[DATAFS_FILES];
    struct lfs_file_config file_cfg[DATAFS_FILES];
    uint8_t file_cache[DATAFS_FILES][BLOCK];
    uint8_t file_used[DATAFS_FILES];
    struct lfs_attr file_attr[DATAFS_FILES];
    uint8_t file_attr_data[DATAFS_FILES][64];
    uint32_t erases;
    // The host tests only: the program call (counted from the call that set it, 1 is the next) that
    // answers with a bad block (LFS_ERR_CORRUPT), once; 0 is none.
    uint32_t bad_prog;
    // The walk of the volume in steps (datafs_walk_begin and datafs_walk_step): the walk, whether
    // one is under way, and the bits it marks (the scratch of the window until the walk ends).
    struct lfs_walk walk;
    uint8_t walk_active;
    // The walk runs beside the changes: the window stays in use and every block handed out is
    // marked in the bits of the walk (lfs.alloc_marks).
    uint8_t walk_live;
    lfs_dir_t dir[DATAFS_DIRS];
    uint8_t dir_used[DATAFS_DIRS];
    // The cache of metadata blocks: the block each slot holds, the time of its last use (0 for an
    // empty slot), the clock, the hits and misses so far, whether the cache is on, and the blocks.
    uint32_t mc_block[MCACHE_BLOCKS];
    uint32_t mc_stamp[MCACHE_BLOCKS];
    uint32_t mc_clock;
    uint32_t mc_hits;
    uint32_t mc_misses;
    uint32_t mc_off;
    // The cache of data blocks (the same fields), the hits and the blocks it took in, whether it is
    // off, and the two flags datafs_read sets for the length of one call: a read may look in the
    // cache (dc_use) and may put a block in it (dc_admit). reads_all counts every call of the device's
    // read function, whatever answered it.
    uint32_t dc_block[DCACHE_BLOCKS];
    uint32_t dc_stamp[DCACHE_BLOCKS];
    uint32_t dc_clock;
    uint32_t dc_hits;
    uint32_t dc_inserts;
    uint32_t dc_off;
    uint32_t reads_all;
    uint8_t dc_use;
    uint8_t dc_admit;
    // Set while datafs_walk runs: a read the cache answers asks the device for its stop points.
    uint32_t walking;
    // The programs and erases littlefs has asked for: a walk that wrote (the repair of a half-done
    // remove or rename that lfs_fs_gc makes first) cannot give its saved window back (datafs_walk).
    uint32_t writes;
    uint8_t mc_data[MCACHE_BLOCKS][BLOCK];
    uint8_t dc_data[DCACHE_BLOCKS][BLOCK];
};

size_t datafs_state_size(void) { return sizeof(struct datafs); }
size_t datafs_state_align(void) { return _Alignof(struct datafs); }
int datafs_files(void) { return DATAFS_FILES; }
int datafs_dirs(void) { return DATAFS_DIRS; }

// littlefs labels a read cache with the block, offset and size of a read before it calls the
// device, and keeps the label when the read fails, so the next read of that block would take the
// stale bytes of the cache for the block. When a read fails, the caches that carry its block lose
// the label: the cache of the volume, and the cache of an open file that is reading (a file that is
// writing keeps its cache: that holds data waiting to be written). Every entry point of this file that
// reads goes through here, so a failed read (a device that failed, a walk stopped on purpose, a
// stop notice) leaves a state that can be used on.
static void forget_failed_read(struct datafs *d, lfs_block_t block)
{
    if (d->lfs.rcache.block == block) {
        d->lfs.rcache.block = NO_BLOCK;
    }
    for (int i = 0; i < DATAFS_FILES; i++) {
        if (d->file_used[i] && (d->file[i].flags & LFS_F_READING) &&
            d->file[i].cache.block == block) {
            d->file[i].cache.block = NO_BLOCK;
        }
    }
}

// The cache of metadata blocks. littlefs reads a pair of metadata blocks again for each step of
// each path, and a block of a directory's pair is read from the device in 4 KiB each time with no
// other cache than the one block of `rcache`. A block that a read for metadata loaded (lfs_t's
// `data_read` clear) is kept here, whole. It is written through: the device's program function
// writes the device first and then the same bytes into the copy, the erase function drops the copy,
// and a program that fails drops it, so that what the cache holds is always what the device holds
// (the order of the writes to the device, and with it what a power cut leaves, is the one of a
// volume with no cache). The memory is lost with the service, so a restart after a cut reads the
// device.
// One share of the cache: the labels, the clock, the blocks and the number of the sets as a shift.
struct bcache {
    uint32_t *block;
    uint32_t *stamp;
    uint32_t *clock;
    uint8_t (*data)[BLOCK];
    uint32_t shift;
    uint32_t ways;
    uint32_t slots;
};

static struct bcache meta_share(struct datafs *d)
{
    struct bcache c = {d->mc_block, d->mc_stamp, &d->mc_clock, d->mc_data, 32u - 7u, MCACHE_WAYS,
                       MCACHE_BLOCKS};
    return c;
}

static struct bcache data_share(struct datafs *d)
{
    struct bcache c = {d->dc_block, d->dc_stamp, &d->dc_clock, d->dc_data, 32u - 6u, DCACHE_WAYS,
                       DCACHE_BLOCKS};
    return c;
}

static uint32_t bc_first(const struct bcache *c, lfs_block_t block)
{
    // The top bits of the product are the set.
    return (((uint32_t)block * 2654435761u) >> c->shift) * c->ways;
}

// The slot that holds `block`, or -1.
static int bc_find(const struct bcache *c, lfs_block_t block)
{
    uint32_t first = bc_first(c, block);
    for (uint32_t w = 0; w < c->ways; w++) {
        uint32_t i = first + w;
        if (c->stamp[i] != 0 && c->block[i] == block) {
            return (int)i;
        }
    }
    return -1;
}

static void bc_touch(const struct bcache *c, uint32_t slot)
{
    (*c->clock)++;
    if (*c->clock == 0) {
        *c->clock = 1;
    }
    c->stamp[slot] = *c->clock;
}

// Keeps the block, in an empty slot of its set or in the one used least recently.
static void bc_insert(const struct bcache *c, lfs_block_t block, const void *bytes)
{
    uint32_t first = bc_first(c, block);
    uint32_t slot = first;
    uint32_t oldest = 0;
    for (uint32_t w = 0; w < c->ways; w++) {
        uint32_t i = first + w;
        uint32_t age = c->stamp[i] == 0 ? 0xffffffffu : *c->clock - c->stamp[i];
        if (age >= oldest) {
            oldest = age;
            slot = i;
        }
    }
    c->block[slot] = block;
    memcpy(c->data[slot], bytes, BLOCK);
    bc_touch(c, slot);
}

static void bc_drop(const struct bcache *c, lfs_block_t block)
{
    int slot = bc_find(c, block);
    if (slot >= 0) {
        c->stamp[slot] = 0;
    }
}

static void bc_clear(const struct bcache *c)
{
    for (uint32_t i = 0; i < c->slots; i++) {
        c->stamp[i] = 0;
    }
}

// What the device was asked to program is the same bytes in the copy of the block; a program that
// failed or ran past the block drops the copy.
static void bc_prog(const struct bcache *c, lfs_block_t block, lfs_off_t off, const void *buffer,
                    lfs_size_t size, int err)
{
    int slot = bc_find(c, block);
    if (slot >= 0) {
        if (err || off + size > BLOCK) {
            c->stamp[slot] = 0;
        } else {
            memcpy(c->data[slot] + off, buffer, size);
        }
    }
}

static void mc_clear(struct datafs *d)
{
    struct bcache m = meta_share(d);
    struct bcache x = data_share(d);
    bc_clear(&m);
    bc_clear(&x);
}

static int dev_read(const struct lfs_config *c, lfs_block_t block, lfs_off_t off, void *buffer,
                    lfs_size_t size)
{
    struct datafs *d = c->context;
    d->reads_all++;
    struct bcache m = meta_share(d);
    struct bcache x = data_share(d);
    int is_data = d->lfs.data_read;
    int cached = !d->mc_off && !is_data;
    // A read of file data inside datafs_read looks in the share of metadata first (the block may be
    // there as metadata, and the copy is right), then in the share of data.
    int data_cached = is_data && d->dc_use && !d->dc_off;
    if (cached || data_cached) {
        const struct bcache *share = &m;
        int slot = d->mc_off ? -1 : bc_find(&m, block);
        if (slot < 0 && data_cached) {
            share = &x;
            slot = bc_find(&x, block);
        }
        if (slot >= 0 && off + size <= BLOCK) {
            if (d->walking && share == &m) {
                int stop = datafs_rs_check(d->ctx);
                if (stop) {
                    forget_failed_read(d, block);
                    return stop;
                }
            }
            memcpy(buffer, share->data[slot] + off, size);
            bc_touch(share, (uint32_t)slot);
            if (share == &m) {
                d->mc_hits++;
            } else {
                d->dc_hits++;
            }
            return 0;
        }
    }
    int err = datafs_rs_read(d->ctx, block, off, buffer, size);
    if (err) {
        forget_failed_read(d, block);
    } else if (cached && off == 0 && size == BLOCK) {
        d->mc_misses++;
        bc_insert(&m, block, buffer);
    } else if (data_cached && d->dc_admit && off == 0 && size == BLOCK) {
        d->dc_inserts++;
        bc_insert(&x, block, buffer);
    }
    return err;
}

static int dev_prog(const struct lfs_config *c, lfs_block_t block, lfs_off_t off,
                    const void *buffer, lfs_size_t size)
{
    struct datafs *d = c->context;
    d->writes++;
    if (d->bad_prog && --d->bad_prog == 0) {
        return LFS_ERR_CORRUPT;
    }
    int err = datafs_rs_prog(d->ctx, block, off, buffer, size);
#ifndef DATAFS_BREAK_CACHE_STALE
    struct bcache m = meta_share(d);
    bc_prog(&m, block, off, buffer, size, err);
#endif
#ifndef DATAFS_BREAK_DATA_CACHE_STALE
    struct bcache x = data_share(d);
    bc_prog(&x, block, off, buffer, size, err);
#endif
    return err;
}

// The blocks need no erase: the device overwrites in place.
// The count is what the host measurements read: how many erases littlefs asks for.
static int dev_erase(const struct lfs_config *c, lfs_block_t block)
{
    struct datafs *d = c->context;
    d->erases++;
    d->writes++;
#ifndef DATAFS_BREAK_CACHE_STALE
    struct bcache m = meta_share(d);
    bc_drop(&m, block);
#endif
#ifndef DATAFS_BREAK_DATA_CACHE_STALE
    struct bcache x = data_share(d);
    bc_drop(&x, block);
#endif
    return 0;
}

static int dev_sync(const struct lfs_config *c)
{
    struct datafs *d = c->context;
    int e = datafs_rs_sync(d->ctx);
#ifndef DATAFS_BREAK_FLUSH_GOES_ON
    // The disk may have dropped writes it had answered, and littlefs still counts on the blocks
    // it put there: a later sync of an open file would commit a list of blocks the disk does not
    // hold. Nothing is committed after a failed flush, and the next mount starts from what the
    // medium holds (stafeto#1768).
    if (e) {
        d->lfs.commit_failed = true;
    }
#endif
    return e;
}

// Sets the volume up over a device of `blocks` blocks of 4 KiB. Nothing is read.
void datafs_setup(struct datafs *d, uint32_t blocks)
{
    // All but the blocks of the caches: a slot's stamp says whether its block is there (and the
    // blocks are 3 MiB, which a clear would touch page by page).
    memset(d, 0, offsetof(struct datafs, mc_data));
    d->cfg.context = d;
    d->cfg.read = dev_read;
    d->cfg.prog = dev_prog;
    d->cfg.erase = dev_erase;
    d->cfg.sync = dev_sync;
    // A read of a block is one request of the device (8 sectors in one cell of the disk service).
    // With a read size of one sector, a metadata get that walks back through the log of a pair
    // reads once for each sector it crosses: up to 24 reads for each entry of a directory listing.
    d->cfg.read_size = BLOCK;
    d->cfg.prog_size = SECTOR;
    d->cfg.block_size = BLOCK;
    d->cfg.block_count = blocks;
    // A virtual disk wears no block out: no relocation by erase count.
    d->cfg.block_cycles = -1;
    d->cfg.cache_size = BLOCK;
    // No data inside a pair of metadata: a file of any size has a block of its own. A file of up to
    // 500 bytes or so lived in the pair of its directory, which made a directory of 1,024 small
    // files 513 pairs and a removal in it walk the list of pairs. A volume of an older release (or
    // of a build with inline data on) that has such a file reads it as before, but a write at its
    // start or in its middle is lost with LFS_ERR_CORRUPT: only an append, O_TRUNC or a truncation
    // moves it out safely. The mount work therefore moves every inline file out (`datafs_outline`)
    // before the first request and marks the volume (the format mark 4).
    d->cfg.inline_max = (lfs_size_t)-1;
    // One bit for each block, a multiple of 8 bytes, at least 8 and at most LOOKAHEAD_MAX.
    uint32_t window = ((blocks + 63u) / 64u) * 8u;
    if (window < 8u) {
        window = 8u;
    }
    if (window > LOOKAHEAD_MAX) {
        window = LOOKAHEAD_MAX;
    }
    d->cfg.lookahead_size = window;
    // lfs_fs_gc must not compact metadata: the walk of the allocator is all it is asked for.
    d->cfg.compact_thresh = (lfs_size_t)-1;
    d->cfg.read_buffer = d->read_cache;
    d->cfg.prog_buffer = d->prog_cache;
    d->cfg.lookahead_buffer = d->lookahead;
    d->cfg.orphan_buffer = d->orphans;
    d->cfg.orphan_size = sizeof(d->orphans);
#ifndef DATAFS_PRED_MAP_OFF
    d->cfg.pred_buffer = d->preds;
    d->cfg.pred_size = sizeof(d->preds);
#endif
    // The wayposts of an open file for the blocks of a read in order (a file read from start to end
    // costs a few reads of the disk for each block, and about log2(n) without them).
    d->cfg.ctz_hints = CTZ_HINTS;
    // The disk service answers every program with a status, so a program is not read back: the
    // block it wrote stays in the read cache (lfs_config.trust_prog).
    d->cfg.trust_prog = 1;
    for (int i = 0; i < DATAFS_FILES; i++) {
        d->file_cfg[i].buffer = d->file_cache[i];
    }
}

// The host measurements only: the allocator's window over a buffer the caller owns (`size` bytes,
// a multiple of 8), set between `datafs_setup` and the next format or mount. The service never
// calls this.
void datafs_set_lookahead(struct datafs *d, uint8_t *buffer, uint32_t size)
{
    d->cfg.lookahead_size = size;
    d->cfg.lookahead_buffer = buffer;
}

// The host tests only: the table of the repair of orphans on (the service's) or off (the walk of the
// release), set between `datafs_setup` and the next mount.
void datafs_set_orphan_table(struct datafs *d, int on)
{
    d->cfg.orphan_buffer = on ? d->orphans : NULL;
    d->cfg.orphan_size = on ? sizeof(d->orphans) : 0;
}

// The host tests only: the map of predecessors on (the service's) or off (the walk of the release),
// set between `datafs_setup` and the next mount.
void datafs_set_pred_map(struct datafs *d, int on)
{
    d->cfg.pred_buffer = on ? d->preds : NULL;
    d->cfg.pred_size = on ? sizeof(d->preds) : 0;
}

// The same with `cells` cells (at most PRED_CELLS), for the tests of a map that does not fit.
void datafs_set_pred_cells(struct datafs *d, uint32_t cells)
{
    if (cells > PRED_CELLS) {
        cells = PRED_CELLS;
    }
    d->cfg.pred_buffer = cells ? d->preds : NULL;
    d->cfg.pred_size = cells * 12u;
}

// The host tests only: the check of the map against a walk of the list after every commit (a build
// without LFS_PRED_CHECK has none: the answer is 0), and the state of the map as of now:
// out[0] the state (0 off, 1 valid, 2 invalid), out[1] the pairs in it, out[2] the times a lookup
// built it again.
int datafs_set_pred_check(struct datafs *d, int on)
{
#ifdef LFS_PRED_CHECK
    d->lfs.pred.check = on != 0;
    return 1;
#else
    (void)d;
    (void)on;
    return 0;
#endif
}

void datafs_set_bad_prog(struct datafs *d, uint32_t n)
{
    d->bad_prog = n;
}

// The host tests only: two cells of the map swap their pairs, so that the map is wrong. Answers 1
// when the map has two cells with different pairs.
int datafs_pred_poison(struct datafs *d)
{
    struct lfs_pred_cell *first = NULL;
    for (lfs_size_t i = 0; i < d->lfs.pred.n; i++) {
        struct lfs_pred_cell *c = &d->lfs.pred.cells[i];
        if (c->key == NO_BLOCK) {
            continue;
        }
        if (!first) {
            first = c;
        } else if (c->pair[0] != first->pair[0]) {
            lfs_block_t a = c->pair[0], b = c->pair[1];
            c->pair[0] = first->pair[0];
            c->pair[1] = first->pair[1];
            first->pair[0] = a;
            first->pair[1] = b;
            return 1;
        }
    }
    return 0;
}

// The pairs of the volume as the map of predecessors knows them (one entry for each pair of the
// list), with no read; -1 when the map is not valid (off, or invalid until the next lookup).
int64_t datafs_pred_pairs(const struct datafs *d)
{
    return d->lfs.pred.state == 1 ? (int64_t)d->lfs.pred.used : -1;
}

void datafs_pred_state(const struct datafs *d, uint32_t *out)
{
    out[0] = d->lfs.pred.state;
    out[1] = d->lfs.pred.used;
    out[2] = d->lfs.pred.builds;
}

// The host tests only: wear levelling on (a pair of metadata moves to a new block every `cycles`
// compactions), which makes the half-done relocations the repair of orphans must find.
void datafs_set_block_cycles(struct datafs *d, int32_t cycles)
{
    d->cfg.block_cycles = cycles;
}

// The host tests only: the number of wayposts of an open file, 0 for none (the release's walk of the
// skip list), set between `datafs_setup` and the next mount.
void datafs_set_ctz_hints(struct datafs *d, uint32_t hints)
{
    d->cfg.ctz_hints = hints;
}

// The host tests only: 1 (the service's) leaves a program unread and its block in the read cache, 0
// is the release's read back, set between `datafs_setup` and the next mount.
void datafs_set_trust_prog(struct datafs *d, uint32_t on)
{
    d->cfg.trust_prog = on;
}

// The same with a table of `cells` cells (at most ORPHAN_CELLS), for the tests of a full table.
void datafs_set_orphan_cells(struct datafs *d, uint32_t cells)
{
    if (cells > ORPHAN_CELLS) {
        cells = ORPHAN_CELLS;
    }
    d->cfg.orphan_buffer = cells ? d->orphans : NULL;
    d->cfg.orphan_size = cells * 12u;
}

// The host measurements and tests: the cache of metadata blocks off (0) or on (1), and the hits and
// misses it has counted since the setup (out[0], out[1]).
// This one turns both shares (metadata and file data).
void datafs_set_cache(struct datafs *d, uint32_t on)
{
    d->mc_off = on ? 0 : 1;
    d->dc_off = on ? 0 : 1;
    mc_clear(d);
}

// The same for the share of file data alone.
void datafs_set_data_cache(struct datafs *d, uint32_t on)
{
    d->dc_off = on ? 0 : 1;
    mc_clear(d);
}

// out[0] hits and out[1] blocks taken in by the share of metadata, out[2] and out[3] the same for
// the share of data, out[4] every call of the device's read function (what answered it or not).
void datafs_cache_stats(const struct datafs *d, uint32_t *out)
{
    out[0] = d->mc_hits;
    out[1] = d->mc_misses;
    out[2] = d->dc_hits;
    out[3] = d->dc_inserts;
    out[4] = d->reads_all;
}

// The host tests only: the slots of the share of metadata (out[0]) and of the share of data (out[1])
// that hold a block, whatever the setting of the shares. A setup leaves both at 0.
void datafs_cache_held(const struct datafs *d, uint32_t *out)
{
    out[0] = 0;
    out[1] = 0;
    for (uint32_t i = 0; i < MCACHE_BLOCKS; i++) {
        out[0] += d->mc_stamp[i] != 0;
    }
    for (uint32_t i = 0; i < DCACHE_BLOCKS; i++) {
        out[1] += d->dc_stamp[i] != 0;
    }
}

// The size of the window the volume was set up with, in blocks.
uint32_t datafs_window_blocks(const struct datafs *d) { return d->cfg.lookahead_size * 8u; }

// The erases littlefs has asked for since the setup.
uint32_t datafs_erases(const struct datafs *d) { return d->erases; }

// The first block, the next block to hand out and the size in blocks of the allocator's window.
// The next block goes back to 0 at each walk of the volume.
void datafs_window_state(const struct datafs *d, uint32_t *out)
{
    out[0] = d->lfs.lookahead.start;
    out[1] = d->lfs.lookahead.next;
    out[2] = d->lfs.lookahead.size;
}

// The blocks of the window that are free and still to be handed out (the zero bits from `next` to the
// end of the window), read from memory with no device access. With a window as large as the volume
// that is the free count of the volume as of the last walk, less what has been given out since.
int64_t datafs_window_free(const struct datafs *d)
{
    // A write asks for this count (the room it may take), so it counts a word of 32 bits at a time:
    // a bit at a time cost a loop of a million rounds for a volume of 4 GiB at each part of a write.
    const uint8_t *buffer = d->lfs.lookahead.buffer;
    lfs_block_t i = d->lfs.lookahead.next;
    const lfs_block_t size = d->lfs.lookahead.size;
    int64_t free_blocks = 0;
    while (i < size && (i % 32u) != 0) {
        free_blocks += !(buffer[i / 8] & (1U << (i % 8)));
        i++;
    }
    while (i + 32u <= size) {
        uint32_t word = (uint32_t)buffer[i / 8] | ((uint32_t)buffer[i / 8 + 1] << 8) |
                        ((uint32_t)buffer[i / 8 + 2] << 16) | ((uint32_t)buffer[i / 8 + 3] << 24);
        free_blocks += 32 - (int64_t)lfs_popc(word);
        i += 32u;
    }
    while (i < size) {
        free_blocks += !(buffer[i / 8] & (1U << (i % 8)));
        i++;
    }
    return free_blocks;
}

// Walks the file system once and fills the allocator's window from it, at a point where no
// operation is half done (littlefs counts the blocks of the open files in the walk, so a file that
// is written and awaits its sync keeps its blocks; so does a file whose flush of the tail is half
// done between two steps: the part copied is counted through f->block and f->pos, the old list
// through the directory entry). The window is dropped first, so the walk is made
// whether or not the window was full. lfs_fs_gc compacts no metadata here (`compact_thresh` is
// off), so the walk reads and writes only when it repairs a half-done operation.
int datafs_walk(struct datafs *d, void *ctx)
{
    d->ctx = ctx;
    // A window that holds blocks is kept for a walk that does not end: a request that takes a block
    // from an empty window walks the whole volume inside itself, so a try that a queued job stops
    // must not leave the window empty for that request to pay for (stafeto#683). The bits are kept
    // as they were, which is safe: they say what was in use at the last walk and what the allocator
    // handed out since, and the blocks given back since are the walk's to find.
    const uint32_t had = d->lfs.lookahead.size;
    const lfs_block_t had_start = d->lfs.lookahead.start;
    const lfs_block_t had_next = d->lfs.lookahead.next;
    const lfs_block_t had_ckpoint = d->lfs.lookahead.ckpoint;
    if (had != 0) {
        memcpy(d->lookahead_kept, d->lfs.lookahead.buffer, d->cfg.lookahead_size);
    }
    d->lfs.lookahead.size = 0;
    d->lfs.lookahead.next = 0;
    d->lfs.lookahead.ckpoint = d->lfs.block_count;
    const uint32_t writes = d->writes;
    d->walking = 1;
    int err = lfs_fs_gc(&d->lfs);
    d->walking = 0;
    if (err) {
        // A walk that failed (or was stopped) leaves the window empty (littlefs drops it) and
        // no cache labelled with a block it did not load. The window it found comes back when the
        // walk wrote nothing.
        d->lfs.rcache.block = NO_BLOCK;
        // Only when the walk wrote nothing: lfs_fs_gc first finishes a move or an orphan that a
        // failed commit left in memory, and that repair may take a block from the emptied window and
        // make it live; the saved bits do not know it, so they would hand it out a second time.
        if (had != 0 && d->writes == writes) {
            memcpy(d->lfs.lookahead.buffer, d->lookahead_kept, d->cfg.lookahead_size);
            d->lfs.lookahead.start = had_start;
            d->lfs.lookahead.next = had_next;
            d->lfs.lookahead.size = had;
            d->lfs.lookahead.ckpoint = had_ckpoint;
        }
    }
    return err;
}

// Starts the walk of the volume in steps, for a window that is empty: pass 0 counts the blocks the
// tree claims, pass 1 marks them in the scratch of the window, and the window is the volume's when
// the last step ends. Changes of the tree must wait for the end.
void datafs_walk_begin(struct datafs *d)
{
    lfs_walk_begin(&d->lfs, &d->walk, d->lookahead_kept);
    d->walk_active = 1;
    d->walk_live = 0;
}

// Starts the walk beside the changes: the window in use stays the allocator's until the walk ends,
// and every block the allocator hands out meanwhile is marked in the bits the walk builds, so the
// window the walk makes cannot hand it out again.
void datafs_walk_begin_live(struct datafs *d)
{
    lfs_walk_begin(&d->lfs, &d->walk, d->lookahead_kept);
    d->walk_active = 1;
    d->walk_live = 1;
#ifndef LFS_ALLOC_UNMARKED_BREAK
    d->lfs.alloc_marks = d->lookahead_kept;
#else
    d->lfs.alloc_marks = NULL;
#endif
}

// Ends a walk that is under way with no window made.
void datafs_walk_cancel(struct datafs *d)
{
    d->lfs.alloc_marks = NULL;
    d->walk_active = 0;
    d->walk_live = 0;
}

// A removal or a move of an entry: the walk comes to its first pair again (the blocks it marked,
// and the blocks handed out, stay marked).
void datafs_walk_rewind_dir(struct datafs *d)
{
    if (d->walk_active && d->walk_live) {
        lfs_walk_rewind_dir(&d->walk);
    }
}

void datafs_walk_rewind(struct datafs *d)
{
    if (d->walk_active && d->walk_live) {
        lfs_walk_rewind(&d->walk);
    }
}

// One step: 1 when the walk has ended (the window is made), 0 when more is to do, or a negative
// error (a device that failed: the budget of a step ends it so, and the next call goes on).
int datafs_walk_step(struct datafs *d, void *ctx)
{
    d->ctx = ctx;
    if (!d->walk_active) {
        return 1;
    }
    int err = lfs_walk_step(&d->lfs, &d->walk);
    if (err) {
        // no cache labelled with a block it did not load
        d->lfs.rcache.block = NO_BLOCK;
        return err;
    }
    // The window is the whole volume: the bits of the walk.
    memcpy(d->lfs.lookahead.buffer, d->lookahead_kept, (d->lfs.block_count + 7) / 8);
    d->lfs.lookahead.start = 0;
    d->lfs.lookahead.next = 0;
    d->lfs.lookahead.size = d->lfs.block_count;
    d->lfs.lookahead.ckpoint = d->lfs.block_count;
    d->walk_active = 0;
    d->walk_live = 0;
    d->lfs.alloc_marks = NULL;
    return 1;
}

// The runs of free blocks of the window as (start, length) pairs of words, for saving it: the window
// must be the whole volume (as long as it, from any start). The blocks the allocator has handed out
// (before `next`) are used, and the first `margin` free blocks are left out, so that what the
// commit that saves the runs takes from the window is not in them. When more runs than `max` are
// free, the longest `max` or fewer are kept and *truncated is set. Returns the runs, or -1 when the
// window is not the whole volume.
static uint32_t window_runs(const struct datafs *d, uint32_t margin, uint32_t min, uint32_t *out,
                            uint32_t max, uint32_t *total)
{
    const uint8_t *buf = d->lfs.lookahead.buffer;
    const uint32_t n = d->lfs.block_count;
    const uint32_t start = d->lfs.lookahead.start;
    const uint32_t next = d->lfs.lookahead.next;
    // The index of a block in the window: the allocator hands blocks out in the order of the index,
    // from `next`, so the blocks before it are used and the first `margin` free ones are kept back.
    uint32_t limit = next, kept = 0;
    while (kept < margin && limit < n) {
        if (!(buf[limit / 8] & (1U << (limit % 8)))) {
            kept++;
        }
        limit++;
    }
    uint32_t count = 0, runs = 0, b = 0;
    while (b < n) {
        uint32_t idx = (b + n - start) % n;
        if (idx < limit || (buf[idx / 8] & (1U << (idx % 8)))) {
            b++;
            continue;
        }
        uint32_t first = b;
        while (b < n) {
            idx = (b + n - start) % n;
            if (idx < limit || (buf[idx / 8] & (1U << (idx % 8)))) {
                break;
            }
            b++;
        }
        uint32_t len = b - first;
        runs++;
        if (len >= min) {
            if (out && count < max) {
                out[2 * count] = first;
                out[2 * count + 1] = len;
            }
            count++;
        }
    }
    *total = runs;
    return count;
}

int datafs_window_extents(struct datafs *d, uint32_t *out, uint32_t max, uint32_t margin,
                          uint32_t *truncated)
{
    if (d->lfs.lookahead.size != d->lfs.block_count) {
        return -1;
    }
    uint32_t total = 0;
    uint32_t min = 1;
    uint32_t count = window_runs(d, margin, min, NULL, 0, &total);
    while (count > max) {
        min *= 2;
        count = window_runs(d, margin, min, NULL, 0, &total);
    }
    window_runs(d, margin, min, out, max, &total);
    *truncated = count != total;
    return (int)count;
}

// Installs the runs as the window: every block is used but the runs. Returns 0, or -1 for a run
// outside the volume.
int datafs_window_import(struct datafs *d, const uint32_t *runs, uint32_t count)
{
    const uint32_t n = d->lfs.block_count;
    for (uint32_t k = 0; k < count; k++) {
        if (runs[2 * k] >= n || runs[2 * k + 1] > n - runs[2 * k]) {
            return -1;
        }
    }
    memset(d->lfs.lookahead.buffer, 0xff, (n + 7) / 8);
    for (uint32_t k = 0; k < count; k++) {
        for (uint32_t b = runs[2 * k]; b < runs[2 * k] + runs[2 * k + 1]; b++) {
            d->lfs.lookahead.buffer[b / 8] &= (uint8_t)~(1U << (b % 8));
        }
    }
    d->lfs.lookahead.start = 0;
    d->lfs.lookahead.next = 0;
    d->lfs.lookahead.size = n;
    d->lfs.lookahead.ckpoint = n;
    return 0;
}

// What the walk has found: out[0] whether one is under way, out[1] its pass (0 counts, 1 marks),
// out[2] the blocks the tree claims so far (the pairs and the lists of the files; all of them when
// the pass is 1), out[3] the pairs passed.
void datafs_walk_info(const struct datafs *d, uint32_t *out)
{
    out[0] = d->walk_active;
    out[1] = d->walk.pass;
    out[2] = d->walk.claimed;
    out[3] = d->walk.pairs;
    out[4] = d->walk.state;
    out[5] = d->walk.id;
    out[6] = d->walk.dir.count;
}

int datafs_format(struct datafs *d, void *ctx)
{
    d->ctx = ctx;
    d->walk_active = 0;
    d->walk_live = 0;
    d->lfs.alloc_marks = NULL;
    mc_clear(d);
    return lfs_format(&d->lfs, &d->cfg);
}

// Mounts and finishes what a cut of the power left half done (a rename between two directories
// that was committed in the first and not yet in the second, a directory made and not linked):
// until that is done a listing of a directory with a pending move skips an entry after the moved
// one. The writes of the repair are the ones of the next operation, made now.
int datafs_mount(struct datafs *d, void *ctx)
{
    d->ctx = ctx;
    d->walk_active = 0;
    d->walk_live = 0;
    d->lfs.alloc_marks = NULL;
    mc_clear(d);
    int err = lfs_mount(&d->lfs, &d->cfg);
    if (err < 0) {
        return err;
    }
#ifdef DATAFS_BREAK_CONSISTENT
    err = 0;
#else
    err = lfs_fs_mkconsistent(&d->lfs);
#endif
    if (err < 0) {
        lfs_unmount(&d->lfs);
    }
    return err;
}

// Whether the device refused a part of a commit since the mount: nothing is committed after it.
int datafs_commit_failed(const struct datafs *d) { return d->lfs.commit_failed; }

int datafs_unmount(struct datafs *d, void *ctx)
{
    d->ctx = ctx;
    d->walk_active = 0;
    d->walk_live = 0;
    d->lfs.alloc_marks = NULL;
    return lfs_unmount(&d->lfs);
}

// The blocks in use, or a negative error.
int64_t datafs_used(struct datafs *d, void *ctx)
{
    d->ctx = ctx;
    return lfs_fs_size(&d->lfs);
}

// The metadata pairs of the volume (the pairs of the directories, the pairs that large directories
// split into, and the superblock's) and its directories, in out[0] and out[1]: 0, or a negative
// error. One fetch of each pair.
int datafs_pairs(struct datafs *d, void *ctx, uint32_t *out)
{
    d->ctx = ctx;
    lfs_size_t pairs = 0, dirs = 0;
    int err = lfs_fs_pairs(&d->lfs, &pairs, &dirs);
    if (err == 0) {
        out[0] = pairs;
        out[1] = dirs;
    }
    return err;
}

// Whether the file at `path` is inline (its bytes are in the pair of its directory) and not empty,
// and with `dry` zero it is moved out to blocks of its own: 1 for such a file, 0 for any other, or a
// negative error. A write at the start or in the middle of an inline file fails at close with
// LFS_ERR_CORRUPT when inline data is off (littlefs 2.11.3 copies only the bytes before the write
// when it moves the file out), so a volume made with inline data on is made safe first: open the
// file for writing, seek to its end and write no byte, which moves the whole file out in one commit
// (the old file or the moved one is there after a cut). A file already in a block is not touched.
int datafs_outline(struct datafs *d, void *ctx, const char *path, int dry)
{
    d->ctx = ctx;
    int slot = -1;
    for (int i = 0; i < DATAFS_FILES; i++) {
        if (!d->file_used[i]) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        return LFS_ERR_NOMEM;
    }
    int err = lfs_file_opencfg(&d->lfs, &d->file[slot], path, dry ? LFS_O_RDONLY : LFS_O_RDWR,
                               &d->file_cfg[slot]);
    if (err < 0) {
        return err;
    }
    int result = 0;
    if ((d->file[slot].flags & LFS_F_INLINE) && lfs_file_size(&d->lfs, &d->file[slot]) > 0) {
        result = 1;
        if (!dry) {
            lfs_soff_t at = lfs_file_seek(&d->lfs, &d->file[slot], 0, LFS_SEEK_END);
            lfs_ssize_t wrote = at < 0 ? at : lfs_file_write(&d->lfs, &d->file[slot], "", 0);
            if (wrote < 0) {
                result = (int)wrote;
            }
        }
    }
    int closed = lfs_file_close(&d->lfs, &d->file[slot]);
    return result >= 0 && closed < 0 ? closed : result;
}

// A file: the slot, or a negative error (LFS_ERR_NOMEM when every slot is open).
int datafs_open(struct datafs *d, void *ctx, const char *path, int flags)
{
    d->ctx = ctx;
    for (int i = 0; i < DATAFS_FILES; i++) {
        if (!d->file_used[i]) {
            int err = lfs_file_opencfg(&d->lfs, &d->file[i], path, flags, &d->file_cfg[i]);
            if (err < 0) {
                return err;
            }
            d->file_used[i] = 1;
            return i;
        }
    }
    return LFS_ERR_NOMEM;
}

// datafs_open, with an attribute that goes in the commit of the name when the file is made.
int datafs_create(struct datafs *d, void *ctx, const char *path, int flags, uint8_t type,
                  const void *buffer, uint32_t size)
{
    d->ctx = ctx;
    struct lfs_attr created = {.type = type, .buffer = (void *)buffer, .size = size};
    for (int i = 0; i < DATAFS_FILES; i++) {
        if (!d->file_used[i]) {
            int err = lfs_file_opencfg_attr(&d->lfs, &d->file[i], path, flags, &d->file_cfg[i],
                                            &created);
            if (err < 0) {
                return err;
            }
            d->file_used[i] = 1;
            return i;
        }
    }
    return LFS_ERR_NOMEM;
}

// The host measurements and a break only: a file opened with one user attribute in its configuration, which
// littlefs writes when the file is synced.
int datafs_open_attr(struct datafs *d, void *ctx, const char *path, int flags, uint8_t type,
                     const void *buffer, uint32_t size)
{
    d->ctx = ctx;
    if (size > sizeof(d->file_attr_data[0])) {
        return LFS_ERR_INVAL;
    }
    for (int i = 0; i < DATAFS_FILES; i++) {
        if (!d->file_used[i]) {
            for (uint32_t j = 0; j < size; j++) {
                d->file_attr_data[i][j] = ((const uint8_t *)buffer)[j];
            }
            d->file_attr[i].type = type;
            d->file_attr[i].buffer = d->file_attr_data[i];
            d->file_attr[i].size = size;
            d->file_cfg[i].attrs = &d->file_attr[i];
            d->file_cfg[i].attr_count = 1;
            int err = lfs_file_opencfg(&d->lfs, &d->file[i], path, flags, &d->file_cfg[i]);
            if (err < 0) {
                d->file_cfg[i].attrs = NULL;
                d->file_cfg[i].attr_count = 0;
                return err;
            }
            d->file_used[i] = 1;
            return i;
        }
    }
    return LFS_ERR_NOMEM;
}

static int file_ok(struct datafs *d, int slot)
{
    return slot >= 0 && slot < DATAFS_FILES && d->file_used[slot];
}

// Whether the open file in `slot` is inline and not empty (see `datafs_outline`).
int datafs_file_inline(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return (d->file[slot].flags & LFS_F_INLINE) && lfs_file_size(&d->lfs, &d->file[slot]) > 0;
}

int datafs_close(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    d->file_used[slot] = 0;
    int err = lfs_file_close(&d->lfs, &d->file[slot]);
    d->file_cfg[slot].attrs = NULL;
    d->file_cfg[slot].attr_count = 0;
    return err;
}

int64_t datafs_read(struct datafs *d, void *ctx, int slot, void *buffer, uint32_t size)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
#ifndef DATAFS_BREAK_DATA_CACHE_OFF
    // The share of data works inside this call only. A file that is being written flushes first, and
    // the reads of that flush belong to the write.
    d->dc_use = 1;
    d->dc_admit = d->file[slot].ctz.size <= DCACHE_FILE_MAX && !(d->file[slot].flags & LFS_F_WRITING);
#endif
    int64_t n = lfs_file_read(&d->lfs, &d->file[slot], buffer, size);
    d->dc_use = 0;
    d->dc_admit = 0;
    return n;
}

int64_t datafs_write(struct datafs *d, void *ctx, int slot, const void *buffer, uint32_t size)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_file_write(&d->lfs, &d->file[slot], buffer, size);
}

int datafs_sync(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_file_sync(&d->lfs, &d->file[slot]);
}

// The bytes a flush of the file would copy now (0: none), and one step of that copy of at most
// `blocks` blocks: 1 when more is left, 0 when done (see lfs_file_flush_step).
int64_t datafs_tail(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_file_tail(&d->lfs, &d->file[slot]);
}

// The blocks of the open file `slot` that no entry of the tree names, marked in the walk beside the
// changes: no commit, so it works for a file whose sync fails.
int datafs_walk_file(struct datafs *d, void *ctx, int slot, struct lfs_walk_cursor *cursor,
                     uint32_t reads)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_walk_file(&d->lfs, &d->walk, &d->file[slot], cursor, reads);
}

// Closes a file with no commit of what was written since its last sync.
int datafs_discard(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    d->file[slot].flags |= LFS_F_ERRED;
    return datafs_close(d, ctx, slot);
}

// The open file takes the entry at `path`, where a rename put it (see lfs_file_attach).
int datafs_attach(struct datafs *d, void *ctx, int slot, const char *path)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_file_attach(&d->lfs, &d->file[slot], path);
}

int datafs_flush_step(struct datafs *d, void *ctx, int slot, uint32_t blocks)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_file_flush_step(&d->lfs, &d->file[slot], blocks);
}

int64_t datafs_seek(struct datafs *d, void *ctx, int slot, int32_t offset, int whence)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_file_seek(&d->lfs, &d->file[slot], offset, whence);
}

int datafs_truncate(struct datafs *d, void *ctx, int slot, uint32_t size)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_file_truncate(&d->lfs, &d->file[slot], size);
}

int64_t datafs_size(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!file_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_file_size(&d->lfs, &d->file[slot]);
}

int datafs_mkdir(struct datafs *d, void *ctx, const char *path)
{
    d->ctx = ctx;
    return lfs_mkdir(&d->lfs, path);
}

int datafs_mkdir_attr(struct datafs *d, void *ctx, const char *path, uint8_t type,
                      const void *buffer, uint32_t size)
{
    d->ctx = ctx;
    return lfs_mkdir_attr(&d->lfs, path, type, buffer, size);
}

int datafs_remove(struct datafs *d, void *ctx, const char *path)
{
    d->ctx = ctx;
    if (d->walk_active && d->walk_live) {
        return lfs_walk_remove(&d->lfs, &d->walk, path);
    }
    return lfs_remove(&d->lfs, path);
}

int datafs_rename(struct datafs *d, void *ctx, const char *from, const char *to)
{
    d->ctx = ctx;
    return lfs_rename(&d->lfs, from, to);
}

// The type (1 file, 2 directory), the size and the name (256 bytes) of `path`.
int datafs_stat(struct datafs *d, void *ctx, const char *path, uint8_t *type, uint32_t *size,
                char *name)
{
    struct lfs_info info;
    // lfs_stat leaves the size of a directory and of the root as it was: start from zero.
    memset(&info, 0, sizeof(info));
    d->ctx = ctx;
    int err = lfs_stat(&d->lfs, path, &info);
    if (err < 0) {
        return err;
    }
    *type = info.type;
    *size = info.size;
    for (size_t i = 0; i <= LFS_NAME_MAX; i++) {
        name[i] = info.name[i];
    }
    return 0;
}

// The directory whose metadata pair is `pair0` and `pair1` (from the `pair` of datafs_path_attrs),
// opened with no walk of its path: the slot, or a negative error.
int datafs_opendir_pair(struct datafs *d, void *ctx, uint32_t pair0, uint32_t pair1)
{
    d->ctx = ctx;
    lfs_block_t pair[2] = {pair0, pair1};
    for (int i = 0; i < DATAFS_DIRS; i++) {
        if (!d->dir_used[i]) {
            int err = lfs_dir_open_pair(&d->lfs, &d->dir[i], pair);
            if (err < 0) {
                return err;
            }
            d->dir_used[i] = 1;
            return i;
        }
    }
    return LFS_ERR_NOMEM;
}

// Where the next walks of a path begin (`struct lfs_find_hint`): the hint `slot` (0 or 1, in the
// order of the lfs_dir_find calls of the next operation) names the directory that the first `len`
// bytes of its path give, `depth` components deep, whose metadata pair is `pair0` and `pair1`.
// `hash` is `datafs_hint_hash` of those bytes. A hint that does not match the path of its call is
// left unused. The caller clears the hints after the call.
void datafs_set_hint(struct datafs *d, uint32_t slot, uint32_t len, uint32_t depth, uint32_t hash,
                     uint32_t pair0, uint32_t pair1)
{
    if (slot > 1) {
        return;
    }
    d->lfs.hints[slot].len = len;
    d->lfs.hints[slot].depth = depth;
    d->lfs.hints[slot].hash = hash;
    d->lfs.hints[slot].pair[0] = pair0;
    d->lfs.hints[slot].pair[1] = pair1;
    if (d->lfs.nhints <= slot) {
        d->lfs.nhints = (uint8_t)(slot + 1);
    }
    d->lfs.hint_next = 0;
}

// How many times a commit moved the pair of a directory (`lfs->relocations`).
uint32_t datafs_relocations(const struct datafs *d)
{
    return d->lfs.relocations;
}

void datafs_clear_hints(struct datafs *d)
{
    d->lfs.nhints = 0;
    d->lfs.hint_next = 0;
    d->lfs.hints[0].len = 0;
    d->lfs.hints[1].len = 0;
}

uint32_t datafs_hint_hash(const char *bytes, uint32_t len)
{
    return lfs_crc(0, bytes, len);
}

int datafs_opendir(struct datafs *d, void *ctx, const char *path)
{
    d->ctx = ctx;
    for (int i = 0; i < DATAFS_DIRS; i++) {
        if (!d->dir_used[i]) {
            int err = lfs_dir_open(&d->lfs, &d->dir[i], path);
            if (err < 0) {
                return err;
            }
            d->dir_used[i] = 1;
            return i;
        }
    }
    return LFS_ERR_NOMEM;
}

static int dir_ok(struct datafs *d, int slot)
{
    return slot >= 0 && slot < DATAFS_DIRS && d->dir_used[slot];
}

int datafs_closedir(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!dir_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    d->dir_used[slot] = 0;
    return lfs_dir_close(&d->lfs, &d->dir[slot]);
}

// The next entry of a directory: 1 with the entry in the outputs, 0 at the end.
int datafs_readdir(struct datafs *d, void *ctx, int slot, uint8_t *type, uint32_t *size,
                   char *name)
{
    struct lfs_info info;
    d->ctx = ctx;
    if (!dir_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    int res = lfs_dir_read(&d->lfs, &d->dir[slot], &info);
    if (res > 0) {
        *type = info.type;
        *size = info.size;
        for (size_t i = 0; i <= LFS_NAME_MAX; i++) {
            name[i] = info.name[i];
        }
    }
    return res;
}

// The position of the iterator of a directory (the entries it has gone past), and a move to such a
// position: the iterator of a read that failed has advanced, and the listing goes back to where it was.
int64_t datafs_tell_dir(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!dir_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_dir_tell(&d->lfs, &d->dir[slot]);
}

int datafs_seek_dir(struct datafs *d, void *ctx, int slot, uint32_t off)
{
    d->ctx = ctx;
    if (!dir_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_dir_seek(&d->lfs, &d->dir[slot], off);
}

// Tests: the inline limit of the configuration, for the next mount (0 is littlefs's default, which
// keeps a small file in its directory's pair: the layout of the volumes an older release made).
void datafs_set_inline(struct datafs *d, uint32_t max)
{
    d->cfg.inline_max = max;
}

int datafs_rewinddir(struct datafs *d, void *ctx, int slot)
{
    d->ctx = ctx;
    if (!dir_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    return lfs_dir_rewind(&d->lfs, &d->dir[slot]);
}

// The user attribute `type` of the file or directory at `path` (the root is "/"): its size and the
// bytes (at most `size`), or a negative error (LFS_ERR_NOATTR when there is none).
int datafs_getattr(struct datafs *d, void *ctx, const char *path, uint8_t type, void *buffer,
                   uint32_t size)
{
    d->ctx = ctx;
    return lfs_getattr(&d->lfs, path, type, buffer, size);
}

// Sets the attribute in one commit of the directory that holds the entry.
int datafs_setattr(struct datafs *d, void *ctx, const char *path, uint8_t type, const void *buffer,
                   uint32_t size)
{
    d->ctx = ctx;
    return lfs_setattr(&d->lfs, path, type, buffer, size);
}

int datafs_removeattr(struct datafs *d, void *ctx, const char *path, uint8_t type)
{
    d->ctx = ctx;
    return lfs_removeattr(&d->lfs, path, type);
}

// The entries of a directory with the attribute `attr` of each, and the status of a path with its
// attribute, from the functions of the change to littlefs (third-party/littlefs/STAFETO-CHANGES.md).

// As datafs_readdir, and for an entry the user attribute `attr` of the entry: its size in
// *attr_res (LFS_ERR_NOATTR when there is none, always for "." and ".."), the bytes in `buffer`
// (at most `bufsize`).
int datafs_readdir_attr(struct datafs *d, void *ctx, int slot, uint8_t *type, uint32_t *size,
                        char *name, uint8_t attr, void *buffer, uint32_t bufsize,
                        int32_t *attr_res)
{
    struct lfs_info info;
    lfs_ssize_t found = LFS_ERR_NOATTR;
    d->ctx = ctx;
    if (!dir_ok(d, slot)) {
        return LFS_ERR_BADF;
    }
    int res = lfs_dir_read_attr(&d->lfs, &d->dir[slot], &info, attr, buffer, bufsize, &found);
    if (res > 0) {
        *type = info.type;
        *size = info.size;
        for (size_t i = 0; i <= LFS_NAME_MAX; i++) {
            name[i] = info.name[i];
        }
        *attr_res = (int32_t)found;
    }
    return res;
}

// As datafs_stat, and the user attribute `attr` of the entry as datafs_readdir_attr gives it.
int datafs_stat_attr(struct datafs *d, void *ctx, const char *path, uint8_t *type, uint32_t *size,
                     char *name, uint8_t attr, void *buffer, uint32_t bufsize, int32_t *attr_res)
{
    struct lfs_info info;
    lfs_ssize_t found = LFS_ERR_NOATTR;
    memset(&info, 0, sizeof(info));
    d->ctx = ctx;
    int err = lfs_stat_attr(&d->lfs, path, &info, attr, buffer, bufsize, &found);
    if (err < 0) {
        return err;
    }
    *type = info.type;
    *size = info.size;
    for (size_t i = 0; i <= LFS_NAME_MAX; i++) {
        name[i] = info.name[i];
    }
    *attr_res = (int32_t)found;
    return 0;
}

// The status of `path` and the user attribute `attr` of the root and of every entry of the path in
// one walk of it (lfs_path_attrs): `out` and `buffer` (`each` bytes for an entry) have room for
// `capacity` entries, and *count says how many are filled, also when the call fails. When the path
// names a directory, `pair` receives the two blocks of its metadata pair, else NO_BLOCK in both.
int datafs_path_attrs(struct datafs *d, void *ctx, const char *path, uint8_t *type, uint32_t *size,
                      char *name, uint8_t attr, struct lfs_path_attr *out, uint8_t *buffer,
                      uint32_t each, uint32_t capacity, uint32_t *count, uint32_t *pair,
                      uint32_t *pairs, uint32_t pairs_capacity)
{
    struct lfs_info info;
    lfs_size_t filled = 0;
    memset(&info, 0, sizeof(info));
    d->ctx = ctx;
    pair[0] = NO_BLOCK;
    pair[1] = NO_BLOCK;
    int err = lfs_path_attrs(&d->lfs, path, &info, attr, out, buffer, each, capacity, &filled, pair,
                             pairs, pairs_capacity);
    *count = filled;
    if (err < 0) {
        return err;
    }
    *type = info.type;
    *size = info.size;
    for (size_t i = 0; i <= LFS_NAME_MAX; i++) {
        name[i] = info.name[i];
    }
    return 0;
}
