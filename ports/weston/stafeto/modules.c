/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The table of the modules linked into the program of weston. The system has
 * no dlopen, so weston_load_module (libweston/compositor.c, patched by
 * ports/weston/patches/modules.patch) asks stafeto_find_module first: a module
 * name and its entry point give the function of the same name in the program.
 *
 * Every module of weston defines an entry point with one name for all
 * (weston_backend_init, wet_shell_init); the build renames each with -D
 * (tools/build-weston.py), and this table maps the pair back.
 *
 * The backend of stafeto is a later part of the plan: its entry point is a weak
 * reference, so the table links without the module and the lookup of
 * "stafeto-backend.so" answers NULL until the module is in the program.
 */

#include <stddef.h>
#include <string.h>

struct weston_compositor;
struct weston_backend_config;

int weston_backend_init_headless(struct weston_compositor *compositor,
				 struct weston_backend_config *config_base);
int weston_backend_init_stafeto(struct weston_compositor *compositor,
				struct weston_backend_config *config_base)
	__attribute__((weak));
int wet_shell_init_kiosk(struct weston_compositor *compositor,
			 int *argc, char *argv[]);

struct module_entry {
	const char *file;
	const char *entry;
	void *function;
};

void *
stafeto_find_module(const char *name, const char *entrypoint)
{
	const struct module_entry table[] = {
		{ "headless-backend.so", "weston_backend_init", (void *) weston_backend_init_headless },
		{ "stafeto-backend.so", "weston_backend_init", (void *) weston_backend_init_stafeto },
		{ "kiosk-shell.so", "wet_shell_init", (void *) wet_shell_init_kiosk },
	};
	const char *base;
	size_t i;

	if (name == NULL || entrypoint == NULL)
		return NULL;
	base = strrchr(name, '/');
	base = base ? base + 1 : name;
	for (i = 0; i < sizeof table / sizeof table[0]; i++) {
		if (strcmp(table[i].file, base) == 0 &&
		    strcmp(table[i].entry, entrypoint) == 0)
			return table[i].function;
	}
	return NULL;
}
