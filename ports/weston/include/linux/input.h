/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The part of the Linux kernel header <linux/input.h> that weston includes for
 * the codes of keys and buttons. The sysroot of relibc has no kernel headers;
 * the codes come from <linux/input-event-codes.h>, which tools/build-weston.py
 * puts beside the generated headers from a BSD-2-Clause header of the evdev
 * interface, and the structure of an input event is the kernel's.
 */

#ifndef STAFETO_WESTON_LINUX_INPUT_H
#define STAFETO_WESTON_LINUX_INPUT_H

#include <sys/time.h>
#include <linux/types.h>
#include <linux/input-event-codes.h>

struct input_event {
	struct timeval time;
	__u16 type;
	__u16 code;
	__s32 value;
};

#endif
