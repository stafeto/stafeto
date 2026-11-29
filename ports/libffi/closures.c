/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The closure allocator of libffi for a system that has no memory which is
 * writable and executable at once: ffi_closure_alloc answers NULL, as libffi's
 * own answer on a system whose allocator fails, and ffi_closure_free has
 * nothing to release. libwayland calls ffi_prep_cif and ffi_call only
 * (src/connection.c) and never makes a closure, so the file replaces
 * src/closures.c of libffi, which would need mmap with PROT_EXEC. */

#include <fficonfig.h>
#include <ffi.h>
#include <ffi_common.h>
#include <stddef.h>

/* The code address of a closure's data address: the same address when no
 * memory is mapped twice (ffi_common.h, used by the AArch64 closure code). */
void *
ffi_data_to_code_pointer (void *data)
{
  return data;
}

/* The AArch64 closure code (ffi_prep_closure_loc) clears the instruction cache
 * of the trampoline it writes. No closure can exist here, since
 * ffi_closure_alloc answers NULL, so the call is never reached; a weak empty
 * definition lets a program link with no compiler runtime library, and one
 * that has the real function keeps it. */
__attribute__((weak)) void
__clear_cache (void *begin, void *end)
{
  (void) begin;
  (void) end;
}

void *
ffi_closure_alloc (size_t size, void **code)
{
  (void) size;
  if (code != NULL)
    *code = NULL;
  return NULL;
}

void
ffi_closure_free (void *ptr)
{
  (void) ptr;
}
