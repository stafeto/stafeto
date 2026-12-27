/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * <sys/reboot.h> for BusyBox's `poweroff` and `reboot`, which call reboot()
 * with -f. There is one way to stop the system, the signal to PID 1 that the
 * applets send without -f, so -f takes it too and the system still stops in
 * order. */
#ifndef STAFETO_COMPAT_SYS_REBOOT_H
#define STAFETO_COMPAT_SYS_REBOOT_H

#include <signal.h>

#define RB_AUTOBOOT 0x01234567
#define RB_HALT_SYSTEM 0xcdef0123
#define RB_POWER_OFF 0x4321fedc

static inline int reboot(int how)
{
	return kill(1, how == RB_AUTOBOOT ? SIGTERM : SIGUSR2);
}

#endif
