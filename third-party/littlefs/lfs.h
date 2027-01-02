/*
 * The little filesystem
 *
 * Copyright (c) 2022, The littlefs authors.
 * Copyright (c) 2017, Arm Limited. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef LFS_H
#define LFS_H

#include "lfs_util.h"

#ifdef __cplusplus
extern "C"
{
#endif


/// Version info ///

// Software library version
// Major (top-nibble), incremented on backwards incompatible changes
// Minor (bottom-nibble), incremented on feature additions
#define LFS_VERSION 0x0002000b
#define LFS_VERSION_MAJOR (0xffff & (LFS_VERSION >> 16))
#define LFS_VERSION_MINOR (0xffff & (LFS_VERSION >>  0))

// Version of On-disk data structures
// Major (top-nibble), incremented on backwards incompatible changes
// Minor (bottom-nibble), incremented on feature additions
#define LFS_DISK_VERSION 0x00020001
#define LFS_DISK_VERSION_MAJOR (0xffff & (LFS_DISK_VERSION >> 16))
#define LFS_DISK_VERSION_MINOR (0xffff & (LFS_DISK_VERSION >>  0))


/// Definitions ///

// Type definitions
typedef uint32_t lfs_size_t;
typedef uint32_t lfs_off_t;

typedef int32_t  lfs_ssize_t;
typedef int32_t  lfs_soff_t;

typedef uint32_t lfs_block_t;

// Maximum name size in bytes, may be redefined to reduce the size of the
// info struct. Limited to <= 1022. Stored in superblock and must be
// respected by other littlefs drivers.
#ifndef LFS_NAME_MAX
#define LFS_NAME_MAX 255
#endif

// Maximum size of a file in bytes, may be redefined to limit to support other
// drivers. Limited on disk to <= 2147483647. Stored in superblock and must be
// respected by other littlefs drivers.
#ifndef LFS_FILE_MAX
#define LFS_FILE_MAX 2147483647
#endif

// Maximum size of custom attributes in bytes, may be redefined, but there is
// no real benefit to using a smaller LFS_ATTR_MAX. Limited to <= 1022. Stored
// in superblock and must be respected by other littlefs drivers.
#ifndef LFS_ATTR_MAX
#define LFS_ATTR_MAX 1022
#endif

// Possible error codes, these are negative to allow
// valid positive return values
enum lfs_error {
    LFS_ERR_OK          = 0,    // No error
    LFS_ERR_IO          = -5,   // Error during device operation
    LFS_ERR_CORRUPT     = -84,  // Corrupted
    LFS_ERR_NOENT       = -2,   // No directory entry
    LFS_ERR_EXIST       = -17,  // Entry already exists
    LFS_ERR_NOTDIR      = -20,  // Entry is not a dir
    LFS_ERR_ISDIR       = -21,  // Entry is a dir
    LFS_ERR_NOTEMPTY    = -39,  // Dir is not empty
    LFS_ERR_BADF        = -9,   // Bad file number
    LFS_ERR_FBIG        = -27,  // File too large
    LFS_ERR_INVAL       = -22,  // Invalid parameter
    LFS_ERR_NOSPC       = -28,  // No space left on device
    LFS_ERR_NOMEM       = -12,  // No more memory available
    LFS_ERR_NOATTR      = -61,  // No data/attr available
    LFS_ERR_NAMETOOLONG = -36,  // File name too long
};

// File types
enum lfs_type {
    // file types
    LFS_TYPE_REG            = 0x001,
    LFS_TYPE_DIR            = 0x002,

    // internally used types
    LFS_TYPE_SPLICE         = 0x400,
    LFS_TYPE_NAME           = 0x000,
    LFS_TYPE_STRUCT         = 0x200,
    LFS_TYPE_USERATTR       = 0x300,
    LFS_TYPE_FROM           = 0x100,
    LFS_TYPE_TAIL           = 0x600,
    LFS_TYPE_GLOBALS        = 0x700,
    LFS_TYPE_CRC            = 0x500,

    // internally used type specializations
    LFS_TYPE_CREATE         = 0x401,
    LFS_TYPE_DELETE         = 0x4ff,
    LFS_TYPE_SUPERBLOCK     = 0x0ff,
    LFS_TYPE_DIRSTRUCT      = 0x200,
    LFS_TYPE_CTZSTRUCT      = 0x202,
    LFS_TYPE_INLINESTRUCT   = 0x201,
    LFS_TYPE_SOFTTAIL       = 0x600,
    LFS_TYPE_HARDTAIL       = 0x601,
    LFS_TYPE_MOVESTATE      = 0x7ff,
    LFS_TYPE_CCRC           = 0x500,
    LFS_TYPE_FCRC           = 0x5ff,

    // internal chip sources
    LFS_FROM_NOOP           = 0x000,
    LFS_FROM_MOVE           = 0x101,
    LFS_FROM_USERATTRS      = 0x102,
};

// File open flags
enum lfs_open_flags {
    // open flags
    LFS_O_RDONLY = 1,         // Open a file as read only
#ifndef LFS_READONLY
    LFS_O_WRONLY = 2,         // Open a file as write only
    LFS_O_RDWR   = 3,         // Open a file as read and write
    LFS_O_CREAT  = 0x0100,    // Create a file if it does not exist
    LFS_O_EXCL   = 0x0200,    // Fail if a file already exists
    LFS_O_TRUNC  = 0x0400,    // Truncate the existing file to zero size
    LFS_O_APPEND = 0x0800,    // Move to end of file on every write
#endif

    // internally used flags
#ifndef LFS_READONLY
    LFS_F_DIRTY   = 0x00010000, // File does not match storage due to write
    LFS_F_DUSTY   = 0x00020000, // File does not match storage due to desync
    LFS_F_WRITING = 0x00040000, // File has been written since last flush
#endif
    LFS_F_READING = 0x00080000, // File has been read since last flush
#ifndef LFS_READONLY
    LFS_F_ERRED   = 0x00100000, // An error occurred during write
    // stafeto: the copy of the tail of a rewrite has begun and is not done
    LFS_F_FLUSHING = 0x00200000,
#endif
    LFS_F_INLINE  = 0x01000000, // Currently inlined in directory entry
};

// File seek flags
enum lfs_whence_flags {
    LFS_SEEK_SET = 0,   // Seek relative to an absolute position
    LFS_SEEK_CUR = 1,   // Seek relative to the current file position
    LFS_SEEK_END = 2,   // Seek relative to the end of the file
};


// Configuration provided during initialization of the littlefs
struct lfs_config {
    // Opaque user provided context that can be used to pass
    // information to the block device operations
    void *context;

    // Read a region in a block. Negative error codes are propagated
    // to the user.
    int (*read)(const struct lfs_config *c, lfs_block_t block,
            lfs_off_t off, void *buffer, lfs_size_t size);

    // Program a region in a block. The block must have previously
    // been erased. Negative error codes are propagated to the user.
    // May return LFS_ERR_CORRUPT if the block should be considered bad.
    int (*prog)(const struct lfs_config *c, lfs_block_t block,
            lfs_off_t off, const void *buffer, lfs_size_t size);

    // Erase a block. A block must be erased before being programmed.
    // The state of an erased block is undefined. Negative error codes
    // are propagated to the user.
    // May return LFS_ERR_CORRUPT if the block should be considered bad.
    int (*erase)(const struct lfs_config *c, lfs_block_t block);

    // Sync the state of the underlying block device. Negative error codes
    // are propagated to the user.
    int (*sync)(const struct lfs_config *c);

#ifdef LFS_THREADSAFE
    // Lock the underlying block device. Negative error codes
    // are propagated to the user.
    int (*lock)(const struct lfs_config *c);

    // Unlock the underlying block device. Negative error codes
    // are propagated to the user.
    int (*unlock)(const struct lfs_config *c);
#endif

    // Minimum size of a block read in bytes. All read operations will be a
    // multiple of this value.
    lfs_size_t read_size;

    // Minimum size of a block program in bytes. All program operations will be
    // a multiple of this value.
    lfs_size_t prog_size;

    // Size of an erasable block in bytes. This does not impact ram consumption
    // and may be larger than the physical erase size. However, non-inlined
    // files take up at minimum one block. Must be a multiple of the read and
    // program sizes.
    lfs_size_t block_size;

    // Number of erasable blocks on the device. Defaults to block_count stored
    // on disk when zero.
    lfs_size_t block_count;

    // Number of erase cycles before littlefs evicts metadata logs and moves
    // the metadata to another block. Suggested values are in the
    // range 100-1000, with large values having better performance at the cost
    // of less consistent wear distribution.
    //
    // Set to -1 to disable block-level wear-leveling.
    int32_t block_cycles;

    // Size of block caches in bytes. Each cache buffers a portion of a block in
    // RAM. The littlefs needs a read cache, a program cache, and one additional
    // cache per file. Larger caches can improve performance by storing more
    // data and reducing the number of disk accesses. Must be a multiple of the
    // read and program sizes, and a factor of the block size.
    lfs_size_t cache_size;

    // Size of the lookahead buffer in bytes. A larger lookahead buffer
    // increases the number of blocks found during an allocation pass. The
    // lookahead buffer is stored as a compact bitmap, so each byte of RAM
    // can track 8 blocks.
    lfs_size_t lookahead_size;

    // Threshold for metadata compaction during lfs_fs_gc in bytes. Metadata
    // pairs that exceed this threshold will be compacted during lfs_fs_gc.
    // Defaults to ~88% block_size when zero, though the default may change
    // in the future.
    //
    // Note this only affects lfs_fs_gc. Normal compactions still only occur
    // when full.
    //
    // Set to -1 to disable metadata compaction during lfs_fs_gc.
    lfs_size_t compact_thresh;

    // Optional statically allocated read buffer. Must be cache_size.
    // By default lfs_malloc is used to allocate this buffer.
    void *read_buffer;

    // Optional statically allocated program buffer. Must be cache_size.
    // By default lfs_malloc is used to allocate this buffer.
    void *prog_buffer;

    // Optional statically allocated lookahead buffer. Must be lookahead_size.
    // By default lfs_malloc is used to allocate this buffer.
    void *lookahead_buffer;

    // Optional upper limit on length of file names in bytes. No downside for
    // larger names except the size of the info struct which is controlled by
    // the LFS_NAME_MAX define. Defaults to LFS_NAME_MAX or name_max stored on
    // disk when zero.
    lfs_size_t name_max;

    // Optional upper limit on files in bytes. No downside for larger files
    // but must be <= LFS_FILE_MAX. Defaults to LFS_FILE_MAX or file_max stored
    // on disk when zero.
    lfs_size_t file_max;

    // Optional upper limit on custom attributes in bytes. No downside for
    // larger attributes size but must be <= LFS_ATTR_MAX. Defaults to
    // LFS_ATTR_MAX or attr_max stored on disk when zero.
    lfs_size_t attr_max;

    // Optional upper limit on total space given to metadata pairs in bytes. On
    // devices with large blocks (e.g. 128kB) setting this to a low size (2-8kB)
    // can help bound the metadata compaction time. Must be <= block_size.
    // Defaults to block_size when zero.
    lfs_size_t metadata_max;

    // Optional upper limit on inlined files in bytes. Inlined files live in
    // metadata and decrease storage requirements, but may be limited to
    // improve metadata-related performance. Must be <= cache_size, <=
    // attr_max, and <= block_size/8. Defaults to the largest possible
    // inline_max when zero.
    //
    // Set to -1 to disable inlined files.
    lfs_size_t inline_max;

#ifdef LFS_MULTIVERSION
    // On-disk version to use when writing in the form of 16-bit major version
    // + 16-bit minor version. This limiting metadata to what is supported by
    // older minor versions. Note that some features will be lost. Defaults to 
    // to the most recent minor version when zero.
    uint32_t disk_version;
#endif

    // stafeto: optional statically allocated table of orphan_size bytes (4-byte
    // aligned) for the repair of orphans after a power loss. With it
    // lfs_fs_deorphan finds the parent of every directory from one walk of the
    // list of metadata pairs, where the release walks the list for each
    // directory. A cell of 12 bytes holds one block that a directory entry
    // names, with the pair that holds the entry; every entry of every log
    // of a pair counts, the entries that a later commit replaced too, and
    // each live directory has two blocks. At most three quarters of the cells
    // are used; a key that does not fit, and any key with two holders, is
    // answered by the walk of the release. NULL leaves the release's walk.
    // The disk is the same with or without the table.
    void *orphan_buffer;
    lfs_size_t orphan_size;

    // stafeto: the number of wayposts (at most LFS_CTZ_HINTS_MAX) that an open
    // file keeps for finding the block of a position it reads. A read in
    // order finds each new block with the reads of a few pointers where the
    // release walks the skip list of the file back from its last block, about
    // log2(n) reads for the n-th block. Zero (the default of a zeroed
    // configuration) leaves the release's walk. The disk is the same with or
    // without the wayposts, and the file structure has the room either way.
    lfs_size_t ctz_hints;

    // stafeto: nonzero: the device reports every failed program (a disk with a
    // status for each write, never raw flash). A program is not read back and
    // compared, and the block it wrote stays in the read cache. Zero is the
    // release.
    lfs_size_t trust_prog;

    // stafeto: optional statically allocated table of pred_size bytes (4-byte
    // aligned) that maps each pair of the list of metadata pairs to the pair
    // before it, so that removing or moving a directory finds that pair
    // (lfs_fs_pred) without walking the list from its head. A cell is 12
    // bytes, the number of cells is the largest power of two that fits, and at
    // most 53 in 100 are used: 4,096 cells hold 2,170 pairs. A volume with
    // more pairs, and any answer the map cannot give, is served by the walk of
    // the release. NULL leaves the release's walk. The disk is the same with or
    // without the table.
    void *pred_buffer;
    lfs_size_t pred_size;
};

// File info structure
struct lfs_info {
    // Type of the file, either LFS_TYPE_REG or LFS_TYPE_DIR
    uint8_t type;

    // Size of the file, only valid for REG files. Limited to 32-bits.
    lfs_size_t size;

    // Name of the file stored as a null-terminated string. Limited to
    // LFS_NAME_MAX+1, which can be changed by redefining LFS_NAME_MAX to
    // reduce RAM. LFS_NAME_MAX is stored in superblock and must be
    // respected by other littlefs drivers.
    char name[LFS_NAME_MAX+1];
};

// Filesystem info structure
struct lfs_fsinfo {
    // On-disk version.
    uint32_t disk_version;

    // Size of a logical block in bytes.
    lfs_size_t block_size;

    // Number of logical blocks in filesystem.
    lfs_size_t block_count;

    // Upper limit on the length of file names in bytes.
    lfs_size_t name_max;

    // Upper limit on the size of files in bytes.
    lfs_size_t file_max;

    // Upper limit on the size of custom attributes in bytes.
    lfs_size_t attr_max;
};

// Custom attribute structure, used to describe custom attributes
// committed atomically during file writes.
struct lfs_attr {
    // 8-bit type of attribute, provided by user and used to
    // identify the attribute
    uint8_t type;

    // Pointer to buffer containing the attribute
    void *buffer;

    // Size of attribute in bytes, limited to LFS_ATTR_MAX
    lfs_size_t size;
};

// Optional configuration provided during lfs_file_opencfg
struct lfs_file_config {
    // Optional statically allocated file buffer. Must be cache_size.
    // By default lfs_malloc is used to allocate this buffer.
    void *buffer;

    // Optional list of custom attributes related to the file. If the file
    // is opened with read access, these attributes will be read from disk
    // during the open call. If the file is opened with write access, the
    // attributes will be written to disk every file sync or close. This
    // write occurs atomically with update to the file's contents.
    //
    // Custom attributes are uniquely identified by an 8-bit type and limited
    // to LFS_ATTR_MAX bytes. When read, if the stored attribute is smaller
    // than the buffer, it will be padded with zeros. If the stored attribute
    // is larger, then it will be silently truncated. If the attribute is not
    // found, it will be created implicitly.
    struct lfs_attr *attrs;

    // Number of custom attributes in the list
    lfs_size_t attr_count;
};


/// internal littlefs data structures ///
typedef struct lfs_cache {
    lfs_block_t block;
    lfs_off_t off;
    lfs_size_t size;
    uint8_t *buffer;
} lfs_cache_t;

typedef struct lfs_mdir {
    lfs_block_t pair[2];
    uint32_t rev;
    lfs_off_t off;
    uint32_t etag;
    uint16_t count;
    bool erased;
    bool split;
    lfs_block_t tail[2];
} lfs_mdir_t;

// littlefs directory type
typedef struct lfs_dir {
    struct lfs_dir *next;
    uint16_t id;
    uint8_t type;
    lfs_mdir_t m;

    lfs_off_t pos;
    lfs_block_t head[2];
} lfs_dir_t;

// stafeto: the wayposts of one open file, see lfs_config.ctz_hints
#ifndef LFS_CTZ_HINTS_MAX
#define LFS_CTZ_HINTS_MAX 16
#endif

// the count of wayposts is a byte
typedef char lfs_ctz_hints_fit_in_a_byte[(LFS_CTZ_HINTS_MAX) <= 255 ? 1 : -1];

// littlefs file type
typedef struct lfs_file {
    struct lfs_file *next;
    uint16_t id;
    uint8_t type;
    lfs_mdir_t m;

    struct lfs_ctz {
        lfs_block_t head;
        lfs_size_t size;
    } ctz;

    uint32_t flags;
    lfs_off_t pos;
    lfs_block_t block;
    lfs_off_t off;
    lfs_cache_t cache;

    const struct lfs_file_config *cfg;

    // stafeto: the position of the file while LFS_F_FLUSHING is set (pos is
    // then the length of the part copied so far), see lfs_file_flush_step
    lfs_off_t flush_pos;

    // stafeto: blocks of the skip list of the file (the pair ctz) that the last
    // reads passed, each with its index in the list. They are valid while the
    // file is the same pair (head, size), and are dropped by every write and
    // truncation of the file.
    struct lfs_ctz_hints {
        struct lfs_ctz ctz;
        uint8_t count;
        struct lfs_ctz_hint {
            lfs_block_t block;
            lfs_size_t index;
        } at[LFS_CTZ_HINTS_MAX];
    } hints;
} lfs_file_t;

typedef struct lfs_superblock {
    uint32_t version;
    lfs_size_t block_size;
    lfs_size_t block_count;
    lfs_size_t name_max;
    lfs_size_t file_max;
    lfs_size_t attr_max;
} lfs_superblock_t;

typedef struct lfs_gstate {
    uint32_t tag;
    lfs_block_t pair[2];
} lfs_gstate_t;

// The littlefs filesystem type
// The pairs a split or a new directory wrote that no pair links yet (a change of stafeto).
#define LFS_PRED_PENDING 8

typedef struct lfs {
    lfs_cache_t rcache;
    lfs_cache_t pcache;

    lfs_block_t root[2];
    struct lfs_mlist {
        struct lfs_mlist *next;
        uint16_t id;
        uint8_t type;
        lfs_mdir_t m;
    } *mlist;
    uint32_t seed;

    lfs_gstate_t gstate;
    lfs_gstate_t gdisk;
    lfs_gstate_t gdelta;

    // A change of stafeto: how many programs and erases were asked of the device, and whether one
    // of them, or the sync after them, failed inside a commit. Nothing is committed after that.
    uint32_t programs;
    bool commit_failed;

    struct lfs_lookahead {
        lfs_block_t start;
        lfs_block_t size;
        lfs_block_t next;
        lfs_block_t ckpoint;
        uint8_t *buffer;
    } lookahead;

    const struct lfs_config *cfg;
    lfs_size_t block_count;
    lfs_size_t name_max;
    lfs_size_t file_max;
    lfs_size_t attr_max;
    lfs_size_t inline_max;

    // Set while a read is for the data of a file, clear for metadata: the read function of
    // the configuration may keep metadata blocks only (a change of stafeto).
    uint8_t data_read;

    // Where the next walks of a path may begin (a change of stafeto, see lfs_dir_find_): up to
    // two hints, used in order by the next calls of lfs_dir_find and set and cleared by the caller.
    struct lfs_find_hint {
        // the bytes of the path that name the directory (up to the slash that follows them, which is left out), and the
        // components they hold
        lfs_size_t len;
        lfs_size_t depth;
        // lfs_crc of those bytes
        uint32_t hash;
        // the metadata pair of the directory
        lfs_block_t pair[2];
    } hints[2];
    uint8_t nhints;
    uint8_t hint_next;

    // How many times a commit moved the pair of a directory to a new block because a program or an
    // erase reported LFS_ERR_CORRUPT (a change of stafeto): a pair a caller kept from before is the
    // pair of nothing when this has changed.
    uint32_t relocations;

    // While a walk of the volume runs beside the changes (lfs_walk_step), the bits it builds:
    // every block lfs_alloc hands out is marked in them (a change of stafeto), so that a block
    // given out after the walk began is never counted free by it. NULL when no such walk runs.
    uint8_t *alloc_marks;

    // The map of predecessors (a change of stafeto, see lfs_fs_pred in lfs.c):
    // the cells, how many there are (a power of two) and how many are used, the
    // state (off, valid, invalid), and the pairs that a split or a new
    // directory wrote and that no pair links yet.
    struct lfs_pred {
        struct lfs_pred_cell {
            lfs_block_t key;
            lfs_block_t pair[2];
        } *cells;
        lfs_size_t n;
        lfs_size_t used;
        uint8_t state;
        uint8_t npending;
        // how many times a lookup built the map again after it was made invalid
        uint32_t builds;
#ifdef LFS_PRED_CHECK
        uint8_t check;
#endif
        struct lfs_pred_pending {
            lfs_block_t pair[2];
            lfs_block_t tail[2];
        } pending[LFS_PRED_PENDING];
    } pred;

#ifdef LFS_MIGRATE
    struct lfs1 *lfs1;
#endif
} lfs_t;


/// Filesystem functions ///

#ifndef LFS_READONLY
// Format a block device with the littlefs
//
// Requires a littlefs object and config struct. This clobbers the littlefs
// object, and does not leave the filesystem mounted. The config struct must
// be zeroed for defaults and backwards compatibility.
//
// Returns a negative error code on failure.
int lfs_format(lfs_t *lfs, const struct lfs_config *config);
#endif

// Mounts a littlefs
//
// Requires a littlefs object and config struct. Multiple filesystems
// may be mounted simultaneously with multiple littlefs objects. Both
// lfs and config must be allocated while mounted. The config struct must
// be zeroed for defaults and backwards compatibility.
//
// Returns a negative error code on failure.
int lfs_mount(lfs_t *lfs, const struct lfs_config *config);

// Unmounts a littlefs
//
// Does nothing besides releasing any allocated resources.
// Returns a negative error code on failure.
int lfs_unmount(lfs_t *lfs);

/// General operations ///

#ifndef LFS_READONLY
// Removes a file or directory
//
// If removing a directory, the directory must be empty.
// Returns a negative error code on failure.
int lfs_remove(lfs_t *lfs, const char *path);
#endif

#ifndef LFS_READONLY
// Rename or move a file or directory
//
// If the destination exists, it must match the source in type.
// If the destination is a directory, the directory must be empty.
//
// Returns a negative error code on failure.
int lfs_rename(lfs_t *lfs, const char *oldpath, const char *newpath);
#endif

// The walk of the volume in steps (a change of stafeto)
//
// lfs_walk_step goes through the tree as lfs_fs_traverse does, but a call that fails (the device
// answers an error, as the budget of reads of a step does) leaves the walk where it was and the
// next call goes on. Pass 0 counts the blocks the lists of the files claim (a list of `n` blocks
// is known from the size of the file) and 2 for each pair of the list, and reads no block of a
// file: the used count is exact when it ends. Pass 1 marks every block the tree refers to in
// `bits` (one bit for each block of the volume). A change of the tree between two calls makes
// the walk wrong: the caller holds the changes back until it ends.
struct lfs_walk {
    uint8_t pass;
    // 0 at a pair of the list, 1 in the entries of a directory, 2 in the list of a file
    uint8_t state;
    uint8_t done;
    lfs_mdir_t dir;
    // the pair of the list to fetch next
    lfs_block_t tail[2];
    uint16_t id;
    // the next block of the list of the file, and its index
    lfs_block_t head;
    lfs_off_t index;
    uint8_t *bits;
    struct {
        lfs_block_t pair[2];
        lfs_size_t i;
        lfs_size_t period;
    } tortoise;
    // pairs passed in this pass, blocks claimed (pass 0), blocks newly marked (pass 1)
    uint32_t pairs;
    uint32_t claimed;
    uint32_t marked;
    // the blocks claimed when the walk came to the directory it is in (pass 0)
    uint32_t claimed_dir;
};

// Starts a walk: `bits` holds (block_count + 7) / 8 bytes, zeroed here.
void lfs_walk_begin(lfs_t *lfs, struct lfs_walk *walk, uint8_t *bits);

// Goes on with the walk: 0 when it has ended (`walk->done`), or a negative error code with the
// walk left at the last whole unit (a pair, an entry, a block of a list).
int lfs_walk_step(lfs_t *lfs, struct lfs_walk *walk);

// stafeto: the place of a step in the lists of an open file (lfs_walk_file)
struct lfs_walk_cursor {
    uint32_t started;
    uint32_t lists;
    lfs_block_t head[2];
    lfs_off_t index[2];
};

// stafeto: marks the blocks of an open file that no entry names, at most
// `reads` reads at a call: 1 when more is left, 0 when done
int lfs_walk_file(lfs_t *lfs, struct lfs_walk *walk, lfs_file_t *file,
        struct lfs_walk_cursor *cursor, uint32_t reads);

// Starts the pass the walk is in again from the first pair, keeping the bits marked: a change that
// removes or moves an entry (an unlink, a rename) may have put one the walk has not come to into a
// place it has passed. The blocks marked stay marked.
void lfs_walk_rewind(struct lfs_walk *walk);

// The walk goes through the entries of the directory it is in again (the marks stay).
void lfs_walk_rewind_dir(struct lfs_walk *walk);

// lfs_remove, for a volume with a walk beside the changes: the entries that follow the removed one in
// its directory take lower ids, and the walk's place in that directory moves with them, so that it
// misses no entry. Pass walk NULL when none runs.
int lfs_walk_remove(lfs_t *lfs, struct lfs_walk *walk, const char *path);

// Find info about a file or directory
//
// Fills out the info structure, based on the specified file or directory.
// Returns a negative error code on failure.
int lfs_stat(lfs_t *lfs, const char *path, struct lfs_info *info);

// The kind and the custom attribute of one entry of a path
//
// stafeto: see lfs_path_attrs. res is the size of the attribute on disk, or
// LFS_ERR_NOATTR when the entry has none.
struct lfs_path_attr {
    lfs_ssize_t res;
    uint8_t type;
};

// Find info about a file or directory and the custom attributes of every entry of its path
//
// stafeto: lfs_stat_attr for the root and for each entry the path passes, in one
// walk of the path with no lookup repeated: the cost is about that of one lfs_stat, 3 reads
// for each component, where lfs_stat_attr of each prefix costs a lookup from the root for
// each and grows with the square of the depth. The attribute of the given type of the
// root and of each entry the walk matches, in the order of the path, goes to out (its kind and
// the size of the attribute on disk, or LFS_ERR_NOATTR) and to buffer (size bytes for each,
// as lfs_getattr fills them); entries that "." and ".." make the path skip are not matched
// and have no place. *count is the number of places filled, also when the call fails. The
// last place is the entry of the path itself, and info is filled for it as lfs_stat does.
//
// Returns 0, or a negative error code: LFS_ERR_NOENT for a missing entry and LFS_ERR_NOTDIR
// for a file in the middle of the path, with *count counting the entries that were found
// before it (the root and the directories above the missing name), and LFS_ERR_NAMETOOLONG
// for a path with more entries than capacity (*count is capacity then). When the path names a
// directory and last is not NULL, last receives the blocks of its metadata pair, which
// lfs_dir_open_pair opens with no walk of the path.
//
// stafeto: the blocks of the metadata pair of each directory the walk entered (the root first,
// two blocks each) go to pairs, up to pairs_capacity directories, also when the call fails; a
// hint (lfs->hints) makes the walk begin at a directory of the path, and then count and pairs
// start at its place: the entry after the hinted directory has the place depth + 1.
int lfs_path_attrs(lfs_t *lfs, const char *path, struct lfs_info *info,
        uint8_t type, struct lfs_path_attr *out, void *buffer, lfs_size_t size,
        lfs_size_t capacity, lfs_size_t *count, lfs_block_t *last,
        lfs_block_t *pairs, lfs_size_t pairs_capacity);

// Find info about a file or directory and one of its custom attributes
//
// stafeto: lfs_stat and lfs_getattr of the same path in one lookup. Fills out
// the info structure, then reads the attribute of the given type as lfs_getattr
// does. *res is the size of the attribute on disk, or LFS_ERR_NOATTR when the
// entry has none, and the buffer is as lfs_getattr leaves it. Returns 0, or a
// negative error code on failure.
int lfs_stat_attr(lfs_t *lfs, const char *path, struct lfs_info *info,
        uint8_t type, void *buffer, lfs_size_t size, lfs_ssize_t *res);

// Get a custom attribute
//
// Custom attributes are uniquely identified by an 8-bit type and limited
// to LFS_ATTR_MAX bytes. When read, if the stored attribute is smaller than
// the buffer, it will be padded with zeros. If the stored attribute is larger,
// then it will be silently truncated. If no attribute is found, the error
// LFS_ERR_NOATTR is returned and the buffer is filled with zeros.
//
// Returns the size of the attribute, or a negative error code on failure.
// Note, the returned size is the size of the attribute on disk, irrespective
// of the size of the buffer. This can be used to dynamically allocate a buffer
// or check for existence.
lfs_ssize_t lfs_getattr(lfs_t *lfs, const char *path,
        uint8_t type, void *buffer, lfs_size_t size);

#ifndef LFS_READONLY
// Set custom attributes
//
// Custom attributes are uniquely identified by an 8-bit type and limited
// to LFS_ATTR_MAX bytes. If an attribute is not found, it will be
// implicitly created.
//
// Returns a negative error code on failure.
int lfs_setattr(lfs_t *lfs, const char *path,
        uint8_t type, const void *buffer, lfs_size_t size);
#endif

#ifndef LFS_READONLY
// Removes a custom attribute
//
// If an attribute is not found, nothing happens.
//
// Returns a negative error code on failure.
int lfs_removeattr(lfs_t *lfs, const char *path, uint8_t type);
#endif


/// File operations ///

#ifndef LFS_NO_MALLOC
// Open a file
//
// The mode that the file is opened in is determined by the flags, which
// are values from the enum lfs_open_flags that are bitwise-ored together.
//
// Returns a negative error code on failure.
int lfs_file_open(lfs_t *lfs, lfs_file_t *file,
        const char *path, int flags);

// if LFS_NO_MALLOC is defined, lfs_file_open() will fail with LFS_ERR_NOMEM
// thus use lfs_file_opencfg() with config.buffer set.
#endif

// Open a file with extra configuration
//
// The mode that the file is opened in is determined by the flags, which
// are values from the enum lfs_open_flags that are bitwise-ored together.
//
// The config struct provides additional config options per file as described
// above. The config struct must remain allocated while the file is open, and
// the config struct must be zeroed for defaults and backwards compatibility.
//
// Returns a negative error code on failure.
int lfs_file_opencfg(lfs_t *lfs, lfs_file_t *file,
        const char *path, int flags,
        const struct lfs_file_config *config);

#ifndef LFS_READONLY
// lfs_file_opencfg, and when the open creates the file, the custom attribute
// `created` goes in the commit that creates the name, so a power cut leaves
// the name with the attribute or no name.
//
// The attribute is written this once: the open file does not keep it. It is
// ignored when the file exists. Returns LFS_ERR_NOSPC when it is larger than
// attr_max or the commit has no room, and any other error of lfs_file_opencfg.
int lfs_file_opencfg_attr(lfs_t *lfs, lfs_file_t *file,
        const char *path, int flags,
        const struct lfs_file_config *config, const struct lfs_attr *created);
#endif

// Close a file
//
// Any pending writes are written out to storage as though
// sync had been called and releases any allocated resources.
//
// Returns a negative error code on failure.
int lfs_file_close(lfs_t *lfs, lfs_file_t *file);

// Synchronize a file on storage
//
// Any pending writes are written out to storage.
// Returns a negative error code on failure.
int lfs_file_sync(lfs_t *lfs, lfs_file_t *file);

// stafeto: the bytes that a flush of the file would copy now (what lies past
// the last byte written, when the file is rewritten from the middle), 0 when
// there is nothing to copy
lfs_ssize_t lfs_file_tail(lfs_t *lfs, lfs_file_t *file);

// stafeto: the flush of lfs_file_sync in steps. Copies at most `blocks` blocks
// (at least 1) of the tail and returns 1 when more is left, 0 when the flush
// is done (the file then waits for lfs_file_sync to commit it), or a negative
// error. Any other call on the file finishes a flush that is half done.
int lfs_file_flush_step(lfs_t *lfs, lfs_file_t *file, lfs_size_t blocks);

// stafeto: gives an open file the entry at path, after lfs_rename moved the
// entry it was opened at. Nothing is written, and what was written to the file
// since its last sync stays uncommitted. A negative error code on failure: the
// file then has no entry, and only a close is left.
int lfs_file_attach(lfs_t *lfs, lfs_file_t *file, const char *path);

// Read data from file
//
// Takes a buffer and size indicating where to store the read data.
// Returns the number of bytes read, or a negative error code on failure.
lfs_ssize_t lfs_file_read(lfs_t *lfs, lfs_file_t *file,
        void *buffer, lfs_size_t size);

#ifndef LFS_READONLY
// Write data to file
//
// Takes a buffer and size indicating the data to write. The file will not
// actually be updated on the storage until either sync or close is called.
//
// Returns the number of bytes written, or a negative error code on failure.
lfs_ssize_t lfs_file_write(lfs_t *lfs, lfs_file_t *file,
        const void *buffer, lfs_size_t size);
#endif

// Change the position of the file
//
// The change in position is determined by the offset and whence flag.
// Returns the new position of the file, or a negative error code on failure.
lfs_soff_t lfs_file_seek(lfs_t *lfs, lfs_file_t *file,
        lfs_soff_t off, int whence);

#ifndef LFS_READONLY
// Truncates the size of the file to the specified size
//
// Returns a negative error code on failure.
int lfs_file_truncate(lfs_t *lfs, lfs_file_t *file, lfs_off_t size);
#endif

// Return the position of the file
//
// Equivalent to lfs_file_seek(lfs, file, 0, LFS_SEEK_CUR)
// Returns the position of the file, or a negative error code on failure.
lfs_soff_t lfs_file_tell(lfs_t *lfs, lfs_file_t *file);

// Change the position of the file to the beginning of the file
//
// Equivalent to lfs_file_seek(lfs, file, 0, LFS_SEEK_SET)
// Returns a negative error code on failure.
int lfs_file_rewind(lfs_t *lfs, lfs_file_t *file);

// Return the size of the file
//
// Similar to lfs_file_seek(lfs, file, 0, LFS_SEEK_END)
// Returns the size of the file, or a negative error code on failure.
lfs_soff_t lfs_file_size(lfs_t *lfs, lfs_file_t *file);


/// Directory operations ///

#ifndef LFS_READONLY
// Create a directory
//
// Returns a negative error code on failure.
int lfs_mkdir(lfs_t *lfs, const char *path);

// stafeto: Create a directory with a user attribute, in one commit
//
// A power cut leaves the name with the attribute or no name.
//
// Returns a negative error code on failure.
int lfs_mkdir_attr(lfs_t *lfs, const char *path,
        uint8_t type, const void *buffer, lfs_size_t size);
#endif

// Open a directory
//
// Once open a directory can be used with read to iterate over files.
// Returns a negative error code on failure.
int lfs_dir_open(lfs_t *lfs, lfs_dir_t *dir, const char *path);

// Open a directory by the blocks of its metadata pair
//
// stafeto: the open of lfs_dir_open without the walk of a path, for a pair that
// lfs_path_attrs gave a moment ago (nothing may have been written since).
// Returns a negative error code on failure.
int lfs_dir_open_pair(lfs_t *lfs, lfs_dir_t *dir, const lfs_block_t pair[2]);

// Close a directory
//
// Releases any allocated resources.
// Returns a negative error code on failure.
int lfs_dir_close(lfs_t *lfs, lfs_dir_t *dir);

// Read an entry in the directory
//
// Fills out the info structure, based on the specified file or directory.
// Returns a positive value on success, 0 at the end of directory,
// or a negative error code on failure.
int lfs_dir_read(lfs_t *lfs, lfs_dir_t *dir, struct lfs_info *info);

// Read an entry in the directory and one of its custom attributes
//
// stafeto: lfs_dir_read and lfs_getattr of the entry it returns, without a
// lookup of its path. Returns a positive value on success, 0 at the end of
// directory, or a negative error code on failure. After a positive return *res
// is the size of the attribute of the entry on disk, or LFS_ERR_NOATTR when
// the entry has none: always for "." and "..", which are not entries of a
// metadata pair.
//
// When reading the attribute fails with an error of the device, the iterator
// has already advanced past the entry: a caller that wants to try again must
// take lfs_dir_tell before the call and lfs_dir_seek back to it.
int lfs_dir_read_attr(lfs_t *lfs, lfs_dir_t *dir, struct lfs_info *info,
        uint8_t type, void *buffer, lfs_size_t size, lfs_ssize_t *res);

// Change the position of the directory
//
// The new off must be a value previous returned from tell and specifies
// an absolute offset in the directory seek.
//
// Returns a negative error code on failure.
int lfs_dir_seek(lfs_t *lfs, lfs_dir_t *dir, lfs_off_t off);

// Return the position of the directory
//
// The returned offset is only meant to be consumed by seek and may not make
// sense, but does indicate the current position in the directory iteration.
//
// Returns the position of the directory, or a negative error code on failure.
lfs_soff_t lfs_dir_tell(lfs_t *lfs, lfs_dir_t *dir);

// Change the position of the directory to the beginning of the directory
//
// Returns a negative error code on failure.
int lfs_dir_rewind(lfs_t *lfs, lfs_dir_t *dir);


/// Filesystem-level filesystem operations

// Find on-disk info about the filesystem
//
// Fills out the fsinfo structure based on the filesystem found on-disk.
// Returns a negative error code on failure.
int lfs_fs_stat(lfs_t *lfs, struct lfs_fsinfo *fsinfo);

// Finds the current size of the filesystem
//
// Note: Result is best effort. If files share COW structures, the returned
// size may be larger than the filesystem actually is.
//
// Returns the number of allocated blocks, or a negative error code on failure.
lfs_ssize_t lfs_fs_size(lfs_t *lfs);

// Counts the metadata pairs of the filesystem and its directories: the length
// of the threaded list of pairs, the superblock's first, and the pairs that
// begin a directory (a pair that goes on with a hard tail belongs to the
// directory before it; the root is the first). Each pair is fetched once, no
// entry is read, so the cost grows with the number of pairs only.
//
// Returns 0 and the two counts, or a negative error code on failure.
int lfs_fs_pairs(lfs_t *lfs, lfs_size_t *pairs, lfs_size_t *dirs);

// Traverse through all blocks in use by the filesystem
//
// The provided callback will be called with each block address that is
// currently in use by the filesystem. This can be used to determine which
// blocks are in use or how much of the storage is available.
//
// Returns a negative error code on failure.
int lfs_fs_traverse(lfs_t *lfs, int (*cb)(void*, lfs_block_t), void *data);

#ifndef LFS_READONLY
// Attempt to make the filesystem consistent and ready for writing
//
// Calling this function is not required, consistency will be implicitly
// enforced on the first operation that writes to the filesystem, but this
// function allows the work to be performed earlier and without other
// filesystem changes.
//
// Returns a negative error code on failure.
int lfs_fs_mkconsistent(lfs_t *lfs);
#endif

#ifndef LFS_READONLY
// Attempt any janitorial work
//
// This currently:
// 1. Calls mkconsistent if not already consistent
// 2. Compacts metadata > compact_thresh
// 3. Populates the block allocator
//
// Though additional janitorial work may be added in the future.
//
// Calling this function is not required, but may allow the offloading of
// expensive janitorial work to a less time-critical code path.
//
// Returns a negative error code on failure. Accomplishing nothing is not
// an error.
int lfs_fs_gc(lfs_t *lfs);
#endif

#ifndef LFS_READONLY
// Grows the filesystem to a new size, updating the superblock with the new
// block count.
//
// If LFS_SHRINKNONRELOCATING is defined, this function will also accept
// block_counts smaller than the current configuration, after checking
// that none of the blocks that are being removed are in use.
// Note that littlefs's pseudorandom block allocation means that
// this is very unlikely to work in the general case.
//
// Returns a negative error code on failure.
int lfs_fs_grow(lfs_t *lfs, lfs_size_t block_count);
#endif

#ifndef LFS_READONLY
#ifdef LFS_MIGRATE
// Attempts to migrate a previous version of littlefs
//
// Behaves similarly to the lfs_format function. Attempts to mount
// the previous version of littlefs and update the filesystem so it can be
// mounted with the current version of littlefs.
//
// Requires a littlefs object and config struct. This clobbers the littlefs
// object, and does not leave the filesystem mounted. The config struct must
// be zeroed for defaults and backwards compatibility.
//
// Returns a negative error code on failure.
int lfs_migrate(lfs_t *lfs, const struct lfs_config *cfg);
#endif
#endif


#ifdef __cplusplus
} /* extern "C" */
#endif

#endif
