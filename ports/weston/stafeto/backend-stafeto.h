/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The settings of the backend of stafeto: one output of weston is one window
 * of the composition service of the system (plan G8v, decision 5). The
 * backend draws with the pixman renderer straight into the buffers of the
 * window and posts the damage after each repaint.
 */

#ifndef WESTON_COMPOSITOR_STAFETO_H
#define WESTON_COMPOSITOR_STAFETO_H

#ifdef  __cplusplus
extern "C" {
#endif

#include <stdint.h>

#include <libweston/libweston.h>

#define WESTON_STAFETO_BACKEND_CONFIG_VERSION 1

struct weston_stafeto_backend_config {
	struct weston_backend_config base;

	/** The number of buffers of the window (the default is 3). */
	int buffers;

	/** The refresh rate of the output in mHz (the default is the clock of
	 * the composition service, 60000). */
	int refresh;

	/** The path of the keymap text handed to the seat's keyboard (the
	 * default is /usr/share/weston/keymap-us.xkb). */
	const char *keymap_path;
};

#ifdef  __cplusplus
}
#endif

#endif /* WESTON_COMPOSITOR_STAFETO_H */
