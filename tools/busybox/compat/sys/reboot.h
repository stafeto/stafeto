/* SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
 *
 * <sys/reboot.h> for BusyBox's `poweroff` and `reboot`. There is one way to stop
 * the system, the signal to PID 1. The applets send it without -f and call
 * reboot() with -f, so both come here: halt.c includes this header, and its
 * kill() of PID 1 is the function below. The system stops in order either way.
 *
 * A caller that may not stop the system gets the refusal alone. One that may is
 * shown a note first, where the image has one: for `reboot` the line about the
 * starts in a row that the boot script wrote for it, for `poweroff` what the machine
 * does where it cannot switch off. */
#ifndef STAFETO_COMPAT_SYS_REBOOT_H
#define STAFETO_COMPAT_SYS_REBOOT_H

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#define RB_AUTOBOOT 0x01234567
#define RB_HALT_SYSTEM 0xcdef0123
#define RB_POWER_OFF 0x4321fedc

/* The note never stands in the way of the stop: it is read from a regular file
 * alone, standard error is written without blocking, a reader that is gone
 * raises no SIGPIPE, a session that closes during the wait no SIGHUP, and a
 * terminal with `tostop` no SIGTTOU for a command in the background. */
static inline void stafeto_note(const char *path)
{
	char text[512];
	ssize_t n, shown = 0;
	struct stat is;
	int flags, fd = open(path, O_RDONLY | O_NONBLOCK);
	if (fd < 0)
		return;
	if (fstat(fd, &is) != 0 || !S_ISREG(is.st_mode)) {
		close(fd);
		return;
	}
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	signal(SIGTTOU, SIG_IGN);
	flags = fcntl(STDERR_FILENO, F_GETFL);
	if (flags >= 0 && fcntl(STDERR_FILENO, F_SETFL, flags | O_NONBLOCK) == 0) {
		while ((n = read(fd, text, sizeof text)) > 0)
			if (write(STDERR_FILENO, text, n) != n)
				break;
			else
				shown += n;
		/* The flags are those of the open file, which others may hold. */
		fcntl(STDERR_FILENO, F_SETFL, flags);
	}
	close(fd);
	/* The stop ends the SSH server at once: a second lets it send the note on. */
	if (shown > 0)
		sleep(1);
}

static inline int stafeto_stop(pid_t pid, int sig)
{
	if (pid != 1)
		return kill(pid, sig);
	/* Signal 0 asks whether the signal below would be allowed. */
	if (kill(1, 0) != 0) {
		int why = errno;
		static const char text[] = "only root may stop the system\n";
		if (why == EPERM && write(STDERR_FILENO, text, sizeof text - 1) < 0)
			why = errno;
		errno = why;
		return -1;
	}
	stafeto_note(sig == SIGTERM ? "/run/reboot-note" : "/etc/poweroff-note");
	return kill(1, sig);
}

static inline int reboot(int how)
{
	return stafeto_stop(1, how == RB_AUTOBOOT ? SIGTERM : SIGUSR2);
}

#define kill(pid, sig) stafeto_stop(pid, sig)

#endif
