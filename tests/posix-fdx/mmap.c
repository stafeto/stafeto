/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* mmap: the coherence of a shared mapping of a file with the reads of the file. */

#include "fdx.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE 4096

/* A new file of one page: /tmp, or the root where the image has no /tmp. */
static int make_file(char *path, size_t size) {
    snprintf(path, size, "/tmp/fdx-shared-map-%d", (int)getpid());
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        snprintf(path, size, "/fdx-shared-map-%d", (int)getpid());
        fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    }
    return fd;
}

/* A byte written through a MAP_SHARED mapping of a file is there for a read of the file at once
 * (Linux's page cache is one); in the guest the object of the mapping is a copy that reaches the
 * file at msync and munmap, so a read of the file before them misses the byte. */
static void shared_read_coherent(void) {
    char path[64];
    int fd = make_file(path, sizeof path), ok = 0;
    if (fd >= 0 && ftruncate(fd, PAGE) == 0) {
        char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p != MAP_FAILED) {
            p[10] = 'X';
            char c = 0;
            ok = pread(fd, &c, 1, 10) == 1 && c == 'X';
            munmap(p, PAGE);
        }
    }
    if (fd >= 0) {
        close(fd);
        unlink(path);
    }
    row("mmap.shared-read-coherent", ok);
}

void fdx_mmap(void) { shared_read_coherent(); }
