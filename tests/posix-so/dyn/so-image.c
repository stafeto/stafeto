/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The mappings of the objects of libc.so as the layer's map shows them:
 * the code of printf and a string of the read-only data. Prints the number
 * of mappings of each object (a process that shares libc.so with live ones
 * shows one more than each of them) and the layer's mark of the image. */
#define _GNU_SOURCE
#include <errno.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern int stafeto_probe_image(uintptr_t address, uint64_t *out);

/* A program without thread-locals is module 0 of dl_iterate_phdr and libc.so
 * module 1, with errno in its block. */
static int module(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    int *seen = data;
    uintptr_t at = (uintptr_t)info->dlpi_tls_data;
    uintptr_t length = 0;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_TLS) length = info->dlpi_phdr[i].p_memsz;
    int good = *seen == 0 ? info->dlpi_tls_modid == 0 && at == 0
                          : info->dlpi_tls_modid == 1 && (uintptr_t)&errno >= at &&
                                (uintptr_t)&errno < at + length;
    if (!good)
        printf("so-image: module %zu of object %d\n", (size_t)info->dlpi_tls_modid, *seen);
    *seen += 1;
    return !good;
}

int main(void) {
    int objects = 0;
    if (dl_iterate_phdr(module, &objects) != 0 || objects != 2) return 2;
    uint64_t code[5] = {0}, data[5] = {0};
    /* strsignal gives a string of libc.so's read-only data. */
    const char *text = strsignal(2);
    int code_found = stafeto_probe_image((uintptr_t)&printf, code);
    int data_found = stafeto_probe_image((uintptr_t)text, data);
    printf("so-image: found=%d%d code=%llu data=%llu write=%llu%llu image=%llu%llu\n", code_found,
           data_found, (unsigned long long)code[0], (unsigned long long)data[0],
           (unsigned long long)code[2], (unsigned long long)data[2],
           (unsigned long long)code[4], (unsigned long long)data[4]);
    return code_found == 1 && data_found == 1 ? 0 : 1;
}
