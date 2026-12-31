#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build pinned BusyBox objects for the stafeto guest probes, with
relibc's headers (target/relibc/sysroot, cargo xtask relibc) and the Linux
AArch64 C ABI they describe."""

from hashlib import sha256
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys

import build_paths
import buildlog
import netfetch
import pkgdesc


PACKAGE = pkgdesc.load("busybox")
VERSION = PACKAGE["version"]
SHA256 = PACKAGE["sha256"]
ROOT = Path(__file__).resolve().parents[1]
# Two builds of the same source: the one the probes use (the applets they
# run) and the one of the shell image of the utilities (the applets of XCU),
# which is much bigger: it carries the time zone data of relibc that date and
# the others pull in.
WORK = ROOT / "target" / "busybox"
WORK_UTILITIES = ROOT / "target" / "busybox-utils"
# The utilities' build once more with the deliberate break of cargo xtask
# net-ntp breaks in ntpd (`build-busybox.py --ntpd-break`), in a directory of
# its own, so that the objects other programs link stay as they are.
WORK_BREAK = ROOT / "target" / "busybox-utils-break"
# The third build, `su` and `passwd` alone, for the two set-user-ID programs
# of the image (/bin/su and /bin/passwd). BusyBox's own set-user-ID support
# is on here (FEATURE_SUID) and there is no table of applets (no
# /etc/busybox.conf): the two applets are the only ones the program has, and
# the program has a main of its own (tools/busybox/suid-main.c) with none of
# the console branches of the main of the shell's program.
WORK_SUID = ROOT / "target" / "busybox-suid"
# The ready-made utilities BusyBox lacks (tools/build-ready-utils.py), built
# from their own sources apart from BusyBox's and linked with its second build.
WORK_READY = ROOT / "target" / "ready-utils"
SOURCE = WORK / "source"
ARCHIVE = WORK / f"busybox-{VERSION}.tar.bz2"
RELIBC = ROOT / "target" / "relibc" / "sysroot"
# Headers BusyBox includes on Linux that relibc lacks; searched after
# relibc's own (-idirafter).
COMPAT = ROOT / "tools" / "busybox" / "compat"
# BusyBox sources of our own, copied into the tree by directory: the
# applets login-probe, which the tests of getlogin and utmpx run, and
# crypt-probe, which those of crypt, /etc/shadow and newgrp run.
OWN = ROOT / "tools" / "busybox" / "stafeto"
LOG = WORK / "build.log"
STAMP = WORK / "config"
# Cortex-A53 erratum 835769 (the PinePhone's A64): a nop between a memory
# access and a 64-bit multiply-accumulate. The objects go into a Rust
# program, whose aarch64-unknown-none link passes --fix-cortex-a53-843419.
A53_ERRATA = "-mfix-cortex-a53-835769"
# Keep compiler-generated async rows for C frames; outlining is reserved
# for the native Rust policy, whose helper rows the linker validates.
UNWIND_CFLAGS = ("-fasynchronous-unwind-tables", "-mllvm", "-enable-machine-outliner=never")
# Every object is position independent: the dynamic program of the images
# (tools/build-libc-so.py programs, spec 2, 3.12.3) links them against
# libc.so, and the static probes link the same objects.
PIC = "-fPIC"
# BusyBox's main becomes applets_main: the probe's own C main, which relibc
# calls, chooses the applet and its arguments.
PATCH = "wget-nslookup utilities echo cat wc sleep head-c mktemp ash-random ash-job-control ash-builtins ash-interruptible-traps ntpd-limits ntpd-frequency names-nofork-cat math test printf getopts alias command kill ash ls-nofork relibc main-renamed a53-835769 sockets nc timeout"


def relibc_commit() -> str:
    """The relibc commit tools/build-relibc.py pins, for the stamp."""
    spec = importlib.util.spec_from_file_location(
        "build_relibc", ROOT / "tools" / "build-relibc.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.COMMIT
# libbb keeps BusyBox's own list of objects (alloc_affinity.o, the one that
# reads the mask of sched_getaffinity, is among them: nproc and taskset
# use it); objects a program does not name stay out of the link.
# Nothing of BusyBox's own is written here: an applet BusyBox lacks is not
# provided (login-probe and crypt-probe, the guest tests of the C library, are
# the exceptions).
EXCLUDED_OBJECTS = ()
# The small build keeps the objects of libbb it always had: the others pull
# in more of relibc (syslog, and with it the time zone data) than the probes
# have room for.
BASE_OBJECTS = (
    "appletlib.o", "xfuncs_printf.o", "xfuncs.o", "full_write.o",
    "process_escape_sequence.o", "ptr_to_globals.o", "messages.o",
    "verror_msg.o", "compare_string_array.o", "xfunc_die.o",
    "perror_msg.o", "safe_write.o", "default_error_retval.o",
    "bb_cat.o", "copyfd.o", "getopt32.o", "wfopen_input.o",
    "read.o", "safe_strncpy.o", "llist.o", "xatonum.o",
    "get_last_path_component.o",
    "const_hack.o", "endofname.o", "bb_strtonum.o", "sysconf.o",
    "parse_mode.o", "time.o", "signals.o", "read_printf.o",
    "u_signal_names.o",
    "safe_poll.o", "single_argv.o", "skip_whitespace.o", "bb_getgroups.o",
    "common_bufsiz.o", "concat_path_file.o", "printable_string.o",
    "xreadlink.o", "mode_string.o",
    "last_char_is.o", "auto_string.o",
    "vfork_daemon_rexec.o",
    "wfopen.o", "fclose_nonstdin.o", "fflush_stdout_and_exit.o",
    "perror_nomsg_and_die.o", "get_line_from_file.o",
    # The applets on names (mv, rm, mkdir, ln, readlink).
    "ask_confirmation.o", "make_directory.o", "copy_file.o", "inode_hash.o",
    "concat_subpath_file.o", "isdirectory.o", "recursive_action.o", "xgetcwd.o",
    "remove_file.o",
    # nc: connections over the loopback of the socket service.
    "xconnect.o", "inet_common.o", "executable.o", "bb_do_delay.o",
)

# The directories BusyBox's archives come from; build.rs links each.
DIRECTORIES = ("libbb", "coreutils", "coreutils/libcoreutils", "shell", "procps",
               "networking", "archival", "archival/libarchive", "editors",
               "findutils", "miscutils", "util-linux", "sysklogd", "libpwdgrp",
               "console-tools", "loginutils", "init")


# What ntpd takes from a server (#1000), changes to networking/ntpd.c.
#
# The limits of an offset, added to update_local_clock after its test of the
# sample's age. Until the clock was once set from a server (STA_PLL, which the
# kernel keeps until a reboot, so a restarted daemon finds it), an offset of any
# size is applied when more than half of the servers that answered are within
# 1 s of it; the daemon waits for two answers of every server, or 20 s. After
# that an offset over 1000 s is dropped. A time before the floor of the clock
# service (rtc::FLOOR, 2026-01-01) is never applied.
NTPD_ANCHOR = 'return 0; /* "leave poll interval as is" */\n\t}\n'
NTPD_LIMITS = NTPD_ANCHOR + """
	{
		struct timex now;
		struct timeval tvl;

		memset(&now, 0, sizeof(now));
		if (adjtimex(&now) < 0)
			bb_simple_perror_msg_and_die("adjtimex");
		if (now.status & STA_PLL) {
			if (fabs(offset) > 1000) {
				bb_error_msg("offset %+f s from %s is over 1000 s: sample left out",
						offset, p->p_dotted);
				return 0;
			}
		} else {
			static unsigned since;
			llist_t *item;
			unsigned answered = 0, agree = 0, ready = 0;

			if (!since)
				since = monotonic_sec();
			for (item = G.ntp_peers; item != NULL; item = item->link) {
				peer_t *pp = (peer_t *) item->data;

				if (!pp->reachable_bits)
					continue;
				answered++;
				if (pp->reachable_bits & (pp->reachable_bits - 1))
					ready++;
				if (fabs(pp->filter_offset - offset) <= 1)
					agree++;
			}
			if (ready < G.peer_cnt && monotonic_sec() - since < 20)
				return 0;
			if (2 * agree <= answered) {
				bb_error_msg("no majority of the servers is at %+f s: sample left out",
						offset);
				return 0;
			}
		}
		xgettimeofday(&tvl);
		if (tvl.tv_sec + offset < 1767225600) {
			bb_error_msg("time of %s is before 2026: sample left out", p->p_dotted);
			return 0;
		}
	}
"""

# Two servers at one address and different ports are two servers.
NTPD_DUPLICATE = "if (pp->p_dotted && strcmp(p->p_dotted, pp->p_dotted) == 0) {"
NTPD_DUPLICATE_PORT = """if (pp->p_lsa && pp->p_lsa->len == p->p_lsa->len
			 && memcmp(&pp->p_lsa->u.sa, &p->p_lsa->u.sa, p->p_lsa->len) == 0) {"""

# The cookie of a query, which the reply must carry back.
NTPD_RAND = ("\tp->p_xmt_msg.m_xmttime.int_partl = rand();\n"
             "\tp->p_xmt_msg.m_xmttime.fractionl = rand();\n")
NTPD_COOKIE = """	if (getrandom(&p->p_xmt_msg.m_xmttime, sizeof(p->p_xmt_msg.m_xmttime), 0)
			!= sizeof(p->p_xmt_msg.m_xmttime)) {
		bb_simple_perror_msg("getrandom");
		close(p->p_fd);
		p->p_fd = -1;
		set_next(p, RETRY_INTERVAL);
		return;
	}
"""
NTPD_INCLUDE = "#include <sys/timex.h>\n"
NTPD_INCLUDES = NTPD_INCLUDE + "#include <sys/random.h>\n"

# A reply is taken from the address and port the query went to, in the mode of a server.
NTPD_RECV = "\tsize = recv(p->p_fd, &msg, sizeof(msg), MSG_DONTWAIT);\n"
NTPD_RECV_FROM = """	{
		len_and_sockaddr from;
		socklen_t length = sizeof(from.u);
		int ours;

		memset(&from, 0, sizeof(from));
		size = recvfrom(p->p_fd, &msg, sizeof(msg), MSG_DONTWAIT, &from.u.sa, &length);
		ours = from.u.sa.sa_family == p->p_lsa->u.sa.sa_family;
		if (ours && from.u.sa.sa_family == AF_INET)
			ours = from.u.sin.sin_port == p->p_lsa->u.sin.sin_port
				&& from.u.sin.sin_addr.s_addr == p->p_lsa->u.sin.sin_addr.s_addr;
#if ENABLE_FEATURE_IPV6
		else if (ours)
			ours = from.u.sin6.sin6_port == p->p_lsa->u.sin6.sin6_port
				&& memcmp(&from.u.sin6.sin6_addr, &p->p_lsa->u.sin6.sin6_addr,
					sizeof(from.u.sin6.sin6_addr)) == 0;
#endif
		if (size >= 0 && !ours) {
			bb_error_msg("reply from another address than %s: left out", p->p_dotted);
			return;
		}
	}
"""
# The frequency of the clock by measurement, once, for a daemon that finds it
# zero. BusyBox holds the frequency for its first updates and the loop then
# learns it over hours; RFC 5905 measures it at start from two offsets.
NTPD_UPDATE = "\trc = adjtimex(&tmx);\n\tif (rc < 0)\n"
NTPD_MEASURE = """	{
		/* What the server's clock gained over the calendar: the offset beyond
		 * what was left of the last one ordered, and the rate applied, over
		 * intervals of one server with no step and no jump between. The two
		 * round trips at the ends bound the error of the figure. */
		static peer_t *from;
		static double span, gained, last_time, first_delay, last_delay;
		static int done, intervals, window;
		struct timex now;
		double delay = p->p_raw_delay;

		memset(&now, 0, sizeof(now));
		if (adjtimex(&now) < 0)
			bb_simple_perror_msg_and_die("adjtimex");
		if (!window) {
			const char *set = getenv("NTPD_FREQUENCY_SECONDS");

			window = set && atoi(set) > 0 ? atoi(set) : 300;
			done = now.freq != 0;
		}
		if (!done) {
			int whole = offset != 0 && fabs(offset) < SLEW_THRESHOLD;

			if (p != from || !whole)
				last_time = 0;
			from = p;
			if (last_time != 0) {
				double dt = recv_time - last_time;
				double moved = offset - now.offset / 1e6 + now.freq / 65536e6 * dt;

				/* An interval further from the others than the round
				 * trips allow is a jump of the clock. */
				if (span > 0 && fabs(moved - gained * dt / span) > (last_delay + delay) / 2
						+ dt * ((first_delay + last_delay) / 2 / span + 0.00001))
					last_time = 0;
				else {
					span += dt;
					gained += moved;
					intervals++;
				}
			}
			if (last_time != 0) {
				last_time = recv_time;
			} else {
				span = gained = 0;
				intervals = 0;
				if (whole && delay < 0.004) {
					first_delay = delay;
					last_time = recv_time;
				}
			}
			last_delay = delay;
			/* The ends bound the error to 3 ppm of a span of 300 s. */
			if (span >= window && intervals >= 3
					&& (first_delay + delay) / 2 <= span * 0.0009 / window) {
				double freq = gained / span;

				if (fabs(freq) > 0.0005) {
					last_time = 0;
					span = gained = 0;
					intervals = 0;
				} else {
					tmx.modes |= ADJ_FREQUENCY;
					tmx.freq = (long)(freq * 65536e6);
					/* The loop adds nothing on top of the measured figure. */
					tmx.status |= STA_FREQHOLD;
					done = 1;
				}
			}
		}
	}
""" + NTPD_UPDATE

NTPD_ANSWER = "\t\t/* Somebody else's packet */\n\t\treturn;\n\t}\n"
NTPD_SERVER_MODE = NTPD_ANSWER + """	if ((msg.m_status & MODE_MASK) != MODE_SERVER) {
		bb_error_msg("reply from %s is no server's answer: left out", p->p_dotted);
		return;
	}
"""

def patch_ntpd(path: Path, broken: bool) -> None:
    # The break: a reply from any address in any mode, and the first setting by
    # one server alone.
    limits = NTPD_LIMITS
    if broken:
        limits = limits.replace("if (ready < G.peer_cnt", "if (0 && ready < G.peer_cnt")
        limits = limits.replace("if (2 * agree <= answered)", "if (0 && 2 * agree <= answered)")
    replace(path, NTPD_ANCHOR, limits)
    replace(path, NTPD_DUPLICATE, NTPD_DUPLICATE_PORT)
    replace(path, NTPD_RAND, NTPD_COOKIE)
    replace(path, NTPD_INCLUDE, NTPD_INCLUDES)
    replace(path, NTPD_UPDATE, NTPD_MEASURE)
    if not broken:
        replace(path, NTPD_RECV, NTPD_RECV_FROM)
        replace(path, NTPD_ANSWER, NTPD_SERVER_MODE)


# The CONFIG names of the XCU utilities BusyBox has and the shell does not
# hold, those of our own applets, and the features their pages ask for.
OWN_CONFIGS = tuple(sorted(
    line.rsplit(" ", 1)[-1].strip()
    for source in (ROOT / "tools" / "busybox" / "stafeto").rglob("*.c")
    for line in source.read_text().splitlines()
    if line.startswith("//config:config ")))
UTILITIES = tuple(name.upper() for name in (
    "awk basename bc chgrp chmod chown cksum cmp comm cp crontab cut date dd df diff dirname "
    "du ed env expand expr false find fold grep head id kill ln logger logname mesg mkdir "
    "mkfifo mv nice nohup od paste patch printf pwd readlink realpath renice rm rmdir sed "
    "sleep sort split strings stty tail tee test time timeout touch tr true tsort tty uname "
    "uncompress unexpand uniq uudecode uuencode xargs zcat busybox desktop ntpd feature_ntpd_conf httpd wget feature_wget_https feature_wget_timeout nslookup feature_nslookup_big dnsd ps feature_ps_wide feature_ps_long feature_ps_time feature_ps_additional_columns feature_ls_username feature_seamless_z feature_seamless_gz "
    "feature_awk_libm feature_awk_gnu_extensions feature_date_compat "
    "feature_date_isofmt feature_date_nano feature_dd_ibs_obs feature_dd_status feature_df_fancy "
    "feature_diff_dir feature_find_amin feature_find_atime "
    "feature_find_cmin feature_find_ctime feature_find_delete feature_find_depth "
    "feature_find_empty feature_find_exec feature_find_exec_ok feature_find_exec_plus "
    "feature_find_executable feature_find_group feature_find_inum feature_find_links "
    "feature_find_maxdepth feature_find_mmin feature_find_mtime feature_find_newer "
    "feature_find_not feature_find_paren feature_find_path feature_find_perm "
    "feature_find_print0 feature_find_prune feature_find_quit feature_find_regex "
    "feature_find_samefile feature_find_size feature_find_type feature_find_user "
    "feature_find_xdev feature_grep_context feature_readlink_follow feature_sort_big "
    "feature_split_fancy feature_test_64 feature_touch_susv3 feature_tr_classes "
    "feature_tr_equiv feature_xargs_support_args_file feature_xargs_support_confirmation "
    "feature_xargs_support_quotes feature_xargs_support_repl_str feature_xargs_support_termopt "
    "feature_xargs_support_zero_term feature_preserve_hardlinks feature_human_readable "
    # The features BusyBox's defconfig turns on for these utilities and that
    # fit the layer. ls sorts its names, shows the times (-c -t -u, the date of
    # -l), marks the types (-F -p), follows links (-H -L) and recurses (-R);
    # -w and -T take the width;
    # du counts in 1K blocks; the others are the usual extras of cat, cp,
    # cut, dd, echo, mesg, sleep, tail, tee, wc, xargs and ash's arithmetic.
    "feature_ls_sortfiles feature_ls_timestamps feature_ls_filetypes "
    "feature_ls_followlinks feature_ls_recursive feature_ls_width "
    "feature_du_default_blocksize_1k feature_fancy_echo feature_fancy_sleep "
    "feature_fancy_tail feature_catn feature_catv feature_cut_regex "
    "feature_dd_signal_handling feature_dd_third_status_line "
    "feature_tee_use_block_io feature_wc_large feature_xargs_support_parallel "
    "feature_mesg_enable_only_group feature_bc_interactive feature_sh_math_64 "
    "feature_sh_math_base feature_sh_read_frac feature_sh_histfilesize "
    # The size of the window and the table of processes: resize asks
    # the terminal for its size, top reads /proc/stat, meminfo, loadavg
    # and the files of each process.
    "resize feature_resize_print top feature_top_cpu_usage_percentage feature_top_cpu_global_percents "
    "feature_top_interactive "
    # The CPUs: nproc counts the mask of sched_getaffinity, taskset reads and
    # sets it (-p, -c and a command to run under a mask).
    "nproc taskset feature_taskset_fancy feature_taskset_cpulist "
    # The end of the system: each signals PID 1, which the process service turns into a request
    # to init (services/process, `init_pid`).
    "poweroff reboot "
    # The screen editor: colon commands, yank and marks, search, the dot command, the read-only
    # mode and the settings, the signals of the terminal. No undo. The query for
    # the size of a terminal is set below.
    "vi feature_vi_colon feature_vi_yankmark feature_vi_search feature_vi_dot_cmd "
    "feature_vi_readonly feature_vi_setopts feature_vi_set feature_vi_use_signals "
    # The accounts: the applets root runs (no password hash is ever made by libc's `crypt`:
    # BusyBox's own MD5 and SHA-256/512, with SHA-512 as the default) and the checks of names.
    "adduser addgroup deluser delgroup chpasswd feature_shadowpasswds use_bb_crypt "
    "use_bb_crypt_sha feature_adduser_to_group feature_del_user_from_group "
    "feature_check_names "
    "").split()) + OWN_CONFIGS


# What the set-user-ID build holds: `su` and `passwd`, with shadow passwords and the program's
# own hashes. `su` does not check /etc/shells (relibc has no getusershell).
SUID_NAMES = ("SU", "PASSWD", "FEATURE_SHADOWPASSWDS", "USE_BB_CRYPT", "USE_BB_CRYPT_SHA",
              "FEATURE_SUID", "FEATURE_VERBOSE_USAGE")
# The ranges of the identifiers `adduser` and `addgroup` take (BusyBox's own defaults).
ID_RANGES = (("LAST_ID", "0", "60000"), ("FIRST_SYSTEM_ID", "0", "100"),
             ("LAST_SYSTEM_ID", "0", "999"))


def run(*args: str, cwd: Path | None = None) -> None:
    with LOG.open("a") as log:
        result = subprocess.run(args, cwd=cwd, stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        buildlog.report(LOG, 70)
        raise SystemExit(f"command failed: {' '.join(args)}")


# The handlers of vi only note the signal, and the wait for a key does the work: the handler of a new
# size and that of a stop took memory for the drawing, and that of an interrupt jumped out of whatever
# ran, so one that came inside malloc left vi waiting for its own lock and its text unsaved
# (stafeto#1787). Outside the wait the three stand until the next key is asked for; ppoll lets them in
# and looks for a key in one step.
VI_WAIT = """#if ENABLE_FEATURE_VI_USE_SIGNALS
static volatile sig_atomic_t vi_resized, vi_interrupted, vi_stopped;
static void redraw(int full_screen);
static void vi_stop(void);
// Returns when a key, the end of the input or an error waits, with the signals held: each of them would
// stretch the time in which a key after an escape makes one sequence with it.
static void wait_for_key(sigset_t *before)
{
\tstruct pollfd key = { .fd = STDIN_FILENO, .events = POLLIN };
\tsigset_t held;

\tsigemptyset(&held);
\tsigaddset(&held, SIGWINCH);
\tsigaddset(&held, SIGINT);
\tsigaddset(&held, SIGTSTP);
\tsigprocmask(SIG_BLOCK, &held, before);
\tfor (;;) {
\t\tif (vi_interrupted) {
\t\t\tvi_interrupted = 0;
\t\t\tsiglongjmp(restart, SIGINT);
\t\t}
\t\tif (vi_stopped) {
\t\t\tvi_stopped = 0;
\t\t\tvi_stop();
\t\t\tfflush_all();
\t\t}
\t\tif (vi_resized) {
\t\t\tvi_resized = 0;
\t\t\tquery_screen_dimensions();
\t\t\tnew_screen(rows, columns);
\t\t\tredraw(TRUE);
\t\t\tfflush_all();
\t\t\t// Sizes that come faster than a drawing leave the keys their turn.
\t\t\tif (poll(&key, 1, 0) > 0)
\t\t\t\tbreak;
\t\t}
\t\tif (readbuffer[0] > 0)
\t\t\tbreak;
\t\tif (ppoll(&key, 1, NULL, before) >= 0 || errno != EINTR)
\t\t\tbreak;
\t}
}
#endif
"""


def patch_vi(path: Path) -> None:
    head = "static int readit(void) // read (maybe cursor) key from stdin\n"
    replace(path, head, VI_WAIT + head)
    # A sequence of keys that means nothing ends the look with EAGAIN, and the wait begins anew.
    replace(path, " again:\n\tc = safe_read_key(STDIN_FILENO, readbuffer, /*timeout:*/ -1);\n",
            " again:\n"
            "#if ENABLE_FEATURE_VI_USE_SIGNALS\n"
            "\t{\n"
            "\t\tsigset_t before;\n"
            "\t\tint error;\n"
            "\t\twait_for_key(&before);\n"
            "\t\tc = safe_read_key(STDIN_FILENO, readbuffer, /*timeout:*/ 0);\n"
            "\t\terror = errno;\n"
            "\t\tsigprocmask(SIG_SETMASK, &before, NULL);\n"
            "\t\terrno = error;\n"
            "\t}\n"
            "#else\n"
            "\tc = safe_read_key(STDIN_FILENO, readbuffer, /*timeout:*/ -1);\n"
            "#endif\n")
    # The size is asked for at each drawing too, which may come before the wait has seen the signal.
    replace(path, "#if ENABLE_FEATURE_VI_USE_SIGNALS\n\t\tfull_screen |= (c - columns) | (r - rows);\n#else\n",
            "")
    replace(path, "\t\t\tnew_screen(rows, columns);\n\t\t}\n#endif\n", "\t\t\tnew_screen(rows, columns);\n\t\t}\n")
    replace(path,
            "\tint save_errno = errno;\n"
            "\t// FIXME: do it in main loop!!!\n"
            "\tsignal(SIGWINCH, winch_handler);\n"
            "\tquery_screen_dimensions();\n"
            "\tnew_screen(rows, columns);\t// get memory for virtual screen\n"
            "\tredraw(TRUE);\t\t// re-draw the screen\n"
            "\terrno = save_errno;\n",
            "\tvi_resized = 1;\n")
    replace(path, "static void tstp_handler(int sig UNUSED_PARAM)\n{\n",
            "static void tstp_handler(int sig UNUSED_PARAM)\n{\n\tvi_stopped = 1;\n}\n"
            "static void vi_stop(void)\n{\n")
    replace(path, "\tsignal(SIGINT, int_handler);\n\tsiglongjmp(restart, sig);\n", "\tvi_interrupted = 1;\n")
    replace(path, "static void int_handler(int sig)\n", "static void int_handler(int sig UNUSED_PARAM)\n")
    # An open of a FIFO nobody has at its other end is given up.
    replace(path, "\tsignal(SIGINT, int_handler);\n#endif\n",
            "\tsignal_no_SA_RESTART_empty_mask(SIGINT, int_handler);\n#endif\n")


def replace(path: Path, old: str, new: str) -> None:
    content = path.read_text()
    if content.count(old) != 1:
        raise SystemExit(f"expected one occurrence of {old!r} in {path}")
    path.write_text(content.replace(old, new))


def tool(name: str, brew_formula: str | None = None) -> Path:
    if brew_formula:
        path = Path(f"/opt/homebrew/opt/{brew_formula}/bin/{name}")
        if path.exists():
            return path
    found = shutil.which(name)
    if found is None:
        raise SystemExit(f"missing {name}; install LLVM, lld and GNU Make")
    return Path(found).absolute()


def ready_utilities() -> None:
    """The archive of getconf, join, pathchk, file, iconv and compress, whose
    flags are those of BusyBox's objects."""
    spec = importlib.util.spec_from_file_location(
        "build_ready_utils", ROOT / "tools" / "build-ready-utils.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.build(WORK_READY, WORK_READY / "ready.a", [A53_ERRATA, PIC, *UNWIND_CFLAGS],
                 RELIBC / "include", f"relibc {relibc_commit()}")


def main() -> None:
    if sys.argv[1:] == ["--ntpd-break"]:
        build(utilities=True, broken=True)
        return
    if sys.argv[1:]:
        raise SystemExit("usage: build-busybox.py [--ntpd-break]")
    build(utilities=False)
    build(utilities=True)
    build(utilities=False, suid=True)
    ready_utilities()


def build(utilities: bool, suid: bool = False, broken: bool = False) -> None:
    global SOURCE, LOG, STAMP
    work = WORK_SUID if suid else WORK_UTILITIES if utilities else WORK
    if broken:
        work = WORK_BREAK
    SOURCE, LOG, STAMP = work / "source", work / "build.log", work / "config"
    # The builds with all of libbb: the shell's and the set-user-ID one.
    full = utilities or suid
    names = SUID_NAMES if suid else UTILITIES if utilities else ()
    headers = sorted(COMPAT.rglob("*.h"))
    compatibility = sha256(b"".join(path.read_bytes() for path in headers)).hexdigest()
    # The script is part of the stamp: a patch it makes changes the objects.
    script = sha256(Path(__file__).read_bytes() + Path(build_paths.__file__).read_bytes()).hexdigest()
    own = sorted(OWN.rglob("*.c")) if utilities else []
    own_sources = sha256(b"".join(path.read_bytes() for path in own)).hexdigest()
    config_stamp = f"{VERSION} {SHA256} {PATCH} {sha256(" ".join(EXCLUDED_OBJECTS + BASE_OBJECTS + DIRECTORIES + names).encode()).hexdigest()} {compatibility} {own_sources} {script} relibc {relibc_commit()} unwind {" ".join(UNWIND_CFLAGS)} {PIC} ntpd-break={broken}\n"
    if (STAMP.exists() and STAMP.read_text() == config_stamp
            and all((SOURCE / d / "lib.a").exists() for d in DIRECTORIES)):
        print(f"BusyBox objects ready: {SOURCE}")
        return
    work.mkdir(parents=True, exist_ok=True)
    LOG.write_text("")
    netfetch.download(PACKAGE["url"], ARCHIVE, sha256=SHA256)
    if SOURCE.exists():
        shutil.rmtree(SOURCE)
    run("tar", "-xjf", str(ARCHIVE), "-C", str(work))
    (work / f"busybox-{VERSION}").rename(SOURCE)
    # The small build of the probes has no process to fork for these
    # applets, so they run inside ash without a fork. The shell image forks
    # them like BusyBox does: an applet that runs in the shell leaves its
    # state in bb_common_bufsiz1 (ls, cat -v), and the applets the shell
    # forks (ps) start from a buffer they take for zero.
    if not full:
        replace(SOURCE / "coreutils/cat.c",
                "APPLET(cat, BB_DIR_BIN, BB_SUID_DROP)",
                "APPLET_NOFORK(cat, cat, BB_DIR_BIN, BB_SUID_DROP, cat)")
        for applet in ("ls", "mv", "rm", "ln", "chmod"):
            replace(SOURCE / f"coreutils/{applet}.c",
                    f"APPLET_NOEXEC({applet}, {applet}, BB_DIR_BIN, BB_SUID_DROP, {applet})",
                    f"APPLET_NOFORK({applet}, {applet}, BB_DIR_BIN, BB_SUID_DROP, {applet})")
    # PATH decides which program a command name is (#1131). FEATURE_SH_STANDALONE makes ash take an
    # applet at once, before any look at PATH, and start it again through CONFIG_BUSYBOX_EXEC_PATH:
    # a program of the user's or of a package that stands earlier in PATH lost to the applet, and
    # the process was named busybox (net-otel-live names the program httpd). Here the search of PATH
    # comes first. A file that is no more than a link to busybox (`/bin/ls`) lets the applets that
    # run inside the shell (NOEXEC and NOFORK) run there as before, and every other name is
    # started as the file the search found, so that the process has the name of the file. The
    # applet is taken at once only when the search finds nothing (the smallest images have no link).
    # `shellexec` follows the answer of the search: it took an applet by its name again.
    ash_c = SOURCE / "shell/ash.c"
    replace(ash_c,
            "#if ENABLE_FEATURE_SH_STANDALONE\n\t{\n\t\tint applet_no = find_applet_by_name(name);\n"
            "\t\tif (applet_no >= 0) {\n\t\t\tentry->cmdtype = CMDNORMAL;\n"
            "\t\t\tentry->u.index = -2 - applet_no;\n\t\t\treturn;\n\t\t}\n\t}\n#endif\n",
            "#if ENABLE_FEATURE_SH_STANDALONE\n\tint applet_no = find_applet_by_name(name);\n#endif\n")
    replace(ash_c,
            "\t\tTRACE((\"searchexec \\\"%s\\\" returns \\\"%s\\\"\\n\", name, fullname));\n",
            "\t\tTRACE((\"searchexec \\\"%s\\\" returns \\\"%s\\\"\\n\", name, fullname));\n"
            "#if ENABLE_FEATURE_SH_STANDALONE\n"
            "\t\tif (applet_no >= 0\n"
            "\t\t && (APPLET_IS_NOFORK(applet_no) || APPLET_IS_NOEXEC(applet_no))\n"
            "\t\t && is_busybox_link(fullname)\n"
            "\t\t) {\n"
            "\t\t\tidx = -2 - applet_no;\n"
            "\t\t}\n"
            "#endif\n")
    replace(ash_c,
            "\t/* We failed.  If there was an entry for this command, delete it */\n",
            "#if ENABLE_FEATURE_SH_STANDALONE\n"
            "\tif (applet_no >= 0) {\n"
            "\t\tif (cmdp && updatetbl)\n"
            "\t\t\tdelete_cmd_entry();\n"
            "\t\tentry->cmdtype = CMDNORMAL;\n"
            "\t\tentry->u.index = -2 - applet_no;\n"
            "\t\treturn;\n"
            "\t}\n"
            "#endif\n"
            "\t/* We failed.  If there was an entry for this command, delete it */\n")
    replace(ash_c,
            "\t || (applet_no = find_applet_by_name(prog)) >= 0\n",
            "\t || (idx <= -2 && (applet_no = -2 - idx) >= 0)\n")
    replace(ash_c,
            "static void\nfind_command(char *name, struct cmdentry *entry, int act, const char *path)\n",
            "#if ENABLE_FEATURE_SH_STANDALONE\n"
            "/* Whether `path` is a symbolic link to busybox: the file of an applet. */\n"
            "static int is_busybox_link(const char *path)\n"
            "{\n"
            "\tstruct stat st;\n"
            "\tchar target[64];\n"
            "\tssize_t n;\n"
            "\tconst char *base;\n"
            "\tif (lstat(path, &st) < 0 || !S_ISLNK(st.st_mode))\n"
            "\t\treturn 0;\n"
            "\tn = readlink(path, target, sizeof(target) - 1);\n"
            "\tif (n <= 0)\n"
            "\t\treturn 0;\n"
            "\ttarget[n] = '\\0';\n"
            "\tbase = strrchr(target, '/');\n"
            "\tbase = base ? base + 1 : target;\n"
            "\treturn strcmp(base, \"busybox\") == 0;\n"
            "}\n"
            "#endif\n\n"
            "static void\nfind_command(char *name, struct cmdentry *entry, int act, const char *path)\n")
    # relibc next to the other C libraries of platform.h: the glibc
    # extensions it lacks, alloca from its own header, and the declaration
    replace(SOURCE / "include/platform.h",
            "#if defined(ANDROID) || defined(__ANDROID__)\n# if __ANDROID_API__ < 8",
            "#if defined(__RELIBC__)\n# define _PATH_TTY \"/dev/tty\"\n# include <alloca.h>\n# undef HAVE_CLEARENV\n"
            "# undef HAVE_MEMPCPY\n# undef HAVE_STRVERSCMP\n# undef HAVE_UNLOCKED_STDIO\n"
            "# undef HAVE_UNLOCKED_LINE_OPS\n#endif\n\n"
            "#if defined(ANDROID) || defined(__ANDROID__)\n# if __ANDROID_API__ < 8")
    # The layered root and /data keep one name per file: link() answers
    # EMLINK there (docs/posix-coverage.md). The backup of /etc/passwd and
    # the sibling files is then a copy, and cp -a copies the data of a
    # source that has several names, as GNU cp does on a file system
    # without hard links.
    replace(SOURCE / "libbb/update_passwd.c",
            "\tif (i || link(filename, fnamesfx))\n"
            "\t\tbb_perror_msg(\"warning: can't create backup copy '%s'\",\n"
            "\t\t\t\tfnamesfx);\n",
            "\tif (i || link(filename, fnamesfx)) {\n"
            "\t\tint copied = 0;\n"
            "\t\tif (!i && (errno == EMLINK || errno == EPERM || errno == EXDEV)) {\n"
            "\t\t\tint src = open(filename, O_RDONLY);\n"
            "\t\t\tint dst = src >= 0 ? open(fnamesfx, O_WRONLY | O_CREAT | O_TRUNC, 0600) : -1;\n"
            "\t\t\tif (dst >= 0) {\n"
            "\t\t\t\tcopied = bb_copyfd_eof(src, dst) >= 0;\n"
            "\t\t\t\tif (fstat(old_fd, &sb) == 0) {\n"
            "\t\t\t\t\tfchmod(dst, sb.st_mode & 0777);\n"
            "\t\t\t\t\tfchown(dst, sb.st_uid, sb.st_gid);\n"
            "\t\t\t\t}\n"
            "\t\t\t\tif (close(dst) != 0)\n"
            "\t\t\t\t\tcopied = 0;\n"
            "\t\t\t}\n"
            "\t\t\tif (src >= 0)\n"
            "\t\t\t\tclose(src);\n"
            "\t\t}\n"
            "\t\tif (!copied)\n"
            "\t\t\tbb_perror_msg(\"warning: can't create backup copy '%s'\",\n"
            "\t\t\t\t\tfnamesfx);\n"
            "\t}\n")
    replace(SOURCE / "libbb/copy_file.c",
            "\t\t\tif (link_target) {\n"
            "\t\t\t\tif (link(link_target, dest) < 0) {\n"
            "\t\t\t\t\tovr = ask_and_unlink(dest, flags);\n"
            "\t\t\t\t\tif (ovr <= 0)\n"
            "\t\t\t\t\t\treturn ovr;\n"
            "\t\t\t\t\tif (link(link_target, dest) < 0) {\n"
            "\t\t\t\t\t\tbb_perror_msg(\"can't create link '%s'\", dest);\n"
            "\t\t\t\t\t\treturn -1;\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t}\n"
            "\t\t\t\treturn 0;\n"
            "\t\t\t}\n"
            "\t\t\tadd_to_ino_dev_hashtable(&source_stat, dest);\n",
            "\t\t\tif (link_target) {\n"
            "\t\t\t\tif (link(link_target, dest) == 0)\n"
            "\t\t\t\t\treturn 0;\n"
            "\t\t\t\tif (errno != EMLINK) {\n"
            "\t\t\t\t\tovr = ask_and_unlink(dest, flags);\n"
            "\t\t\t\t\tif (ovr <= 0)\n"
            "\t\t\t\t\t\treturn ovr;\n"
            "\t\t\t\t\tif (link(link_target, dest) < 0) {\n"
            "\t\t\t\t\t\tbb_perror_msg(\"can't create link '%s'\", dest);\n"
            "\t\t\t\t\t\treturn -1;\n"
            "\t\t\t\t\t}\n"
            "\t\t\t\t\treturn 0;\n"
            "\t\t\t\t}\n"
            "\t\t\t\t/* No second name on this file system: copy the data. */\n"
            "\t\t\t} else\n"
            "\t\t\t\tadd_to_ino_dev_hashtable(&source_stat, dest);\n")
    # Interactive input returns to ash's trap evaluation after a signal.
    # The terminal service supplies canonical input with Editing disabled.
    replace(SOURCE / "shell/ash.c",
            "#else\n\tnr = nonblock_immune_read(g_parsefile->pf_fd, buf, IBUFSIZ - 1);\n#endif",
            "#else\n"
            "# if defined(__RELIBC__)\n"
            "\tif (iflag && g_parsefile->pf_fd == STDIN_FILENO) {\n"
            "\t\tstruct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };\n"
            "\t\tfor (;;) {\n"
            "\t\t\tif (pending_sig && trap[pending_sig]) {\n"
            "\t\t\t\tbuf[0] = '\\n';\n"
            "\t\t\t\tbuf[1] = '\\0';\n"
            "\t\t\t\treturn 1;\n"
            "\t\t\t}\n"
            "\t\t\tnr = read(STDIN_FILENO, buf, IBUFSIZ - 1);\n"
            "\t\t\tif (nr <= 0 && pending_sig && trap[pending_sig]) {\n"
            "\t\t\t\tbuf[0] = '\\n';\n"
            "\t\t\t\tbuf[1] = '\\0';\n"
            "\t\t\t\treturn 1;\n"
            "\t\t\t}\n"
            "\t\t\tif (nr < 0 && errno == EAGAIN) {\n"
            "\t\t\t\tif (poll(&pfd, 1, -1) < 0 && errno != EINTR)\n"
            "\t\t\t\t\treturn -1;\n"
            "\t\t\t\tcontinue;\n"
            "\t\t\t}\n"
            "\t\t\tif (nr >= 0 || errno != EINTR)\n"
            "\t\t\t\tbreak;\n"
            "\t\t}\n"
            "\t} else\n"
            "# endif\n"
            "\t\tnr = nonblock_immune_read(g_parsefile->pf_fd, buf, IBUFSIZ - 1);\n"
            "#endif")
    # Our own applets and library functions go into the directory of the
    # same name, where BusyBox's build finds their //applet: and //kbuild:
    # lines like any other source.
    for source in own:
        shutil.copy(source, SOURCE / source.relative_to(OWN))
    kbuild = SOURCE / "libbb/Kbuild.src"
    if full:
        dropped = {f"lib-y += {name}" for name in EXCLUDED_OBJECTS}
        kbuild.write_text("\n".join(
            line for line in kbuild.read_text().splitlines() if line.strip() not in dropped) + "\n")
    else:
        lines = [line for line in kbuild.read_text().splitlines()
                 if not line.startswith("lib-y +=")]
        lines.append("lib-y += " + " ".join(BASE_OBJECTS))
        kbuild.write_text("\n".join(lines) + "\n")
        for source in (SOURCE / "libbb").glob("*.c"):
            content = source.read_text()
            if "//kbuild:lib-y +=" in content:
                source.write_text(content.replace("//kbuild:lib-y +=", "//disabled-kbuild:lib-y +="))
    if full:
        # nslookup takes its own resolver (res_mkquery, ns_initparse and
        # dn_expand of musl 1.2.4 inside networking/nslookup.c): relibc has
        # no resolv.h for the small variant.
        replace(SOURCE / "networking/nslookup.c",
                "#define USE_LIBC_RESOLV 1", "#define USE_LIBC_RESOLV 0")
    if "VI" in names:
        patch_vi(SOURCE / "editors/vi.c")
    if "NTPD" in names:
        patch_ntpd(SOURCE / "networking/ntpd.c", broken)
    run("make", "allnoconfig", cwd=SOURCE)
    config = SOURCE / ".config"
    # The shell runs a file that execve refuses with ENOEXEC through itself (POSIX XCU 2.9.1.1), and
    # BusyBox starts itself again for an applet, both by this path. The images have no
    # /proc/self/exe (what /proc holds are the PIDs and the files of the system), and the file of
    # BusyBox lies at /bin/busybox in every image that has a shell (#1131).
    replace(config, 'CONFIG_BUSYBOX_EXEC_PATH="/proc/self/exe"',
            'CONFIG_BUSYBOX_EXEC_PATH="/bin/busybox"')
    if suid:
        # The names of SUID_NAMES are switched on below; the string of the default hash and the
        # ranges of the identifiers are set here.
        replace(config, 'CONFIG_FEATURE_DEFAULT_PASSWD_ALGO=""',
                'CONFIG_FEATURE_DEFAULT_PASSWD_ALGO="sha512"')
        for name in SUID_NAMES:
            text = config.read_text()
            if f"# CONFIG_{name} is not set" in text:
                config.write_text(text.replace(f"# CONFIG_{name} is not set", f"CONFIG_{name}=y"))
            elif f"CONFIG_{name}=y" not in text:
                raise SystemExit(f"BusyBox has no CONFIG_{name}")
        replace(config, "# CONFIG_STATIC is not set", "CONFIG_STATIC=y")
    else:
        replace(config, "# CONFIG_ECHO is not set", "CONFIG_ECHO=y")
        replace(config, "# CONFIG_CAT is not set", "CONFIG_CAT=y")
        replace(config, "# CONFIG_LS is not set", "CONFIG_LS=y")
        # The applets on names (5i-5): move, remove, make and remove a
        # directory, link, change the mode, touch, read a link.
        for name in ("MV", "RM", "MKDIR", "RMDIR", "LN", "CHMOD", "TOUCH", "READLINK"):
            replace(config, f"# CONFIG_{name} is not set", f"CONFIG_{name}=y")
        replace(config, "# CONFIG_WC is not set", "CONFIG_WC=y")
        replace(config, "# CONFIG_SLEEP is not set", "CONFIG_SLEEP=y")
        # timeout, and nc with its server and its -e.
        for name in ("TIMEOUT", "NC", "NC_SERVER", "NC_EXTRA"):
            replace(config, f"# CONFIG_{name} is not set", f"CONFIG_{name}=y")
        # The applets that take bytes or names from the random devices (5e').
        replace(config, "# CONFIG_HEAD is not set", "CONFIG_HEAD=y")
        replace(config, "# CONFIG_FEATURE_FANCY_HEAD is not set", "CONFIG_FEATURE_FANCY_HEAD=y")
        replace(config, "# CONFIG_MKTEMP is not set", "CONFIG_MKTEMP=y")
        replace(config, "# CONFIG_ASH_RANDOM_SUPPORT is not set", "CONFIG_ASH_RANDOM_SUPPORT=y")
        replace(config, "# CONFIG_SHOW_USAGE is not set", "CONFIG_SHOW_USAGE=y")
        replace(config, "# CONFIG_FEATURE_VERBOSE_USAGE is not set",
                "CONFIG_FEATURE_VERBOSE_USAGE=y")
        replace(config, "# CONFIG_FEATURE_CLEAN_UP is not set", "CONFIG_FEATURE_CLEAN_UP=y")
        replace(config, "# CONFIG_ASH is not set", "CONFIG_ASH=y")
        replace(config, "# CONFIG_ASH_ECHO is not set", "CONFIG_ASH_ECHO=y")
        replace(config, "# CONFIG_ASH_JOB_CONTROL is not set", "CONFIG_ASH_JOB_CONTROL=y")
        for name in ("FEATURE_SH_MATH", "ASH_TEST", "ASH_PRINTF", "ASH_GETOPTS",
                     "ASH_ALIAS", "ASH_CMDCMD"):
            replace(config, f"# CONFIG_{name} is not set", f"CONFIG_{name}=y")
        replace(config, "# CONFIG_KILL is not set", "CONFIG_KILL=y")
        # The line editor of the interactive shell, in the build of the shell
        # image only: the small build of the probes has no room for it (the
        # quota of a test of os-test holds the shell of popen with 10% to
        # spare). Cursor keys, Home, End, Delete, Ctrl-A/E/K/U/W, history with
        # Ctrl-R search, Tab completion of names and the escapes of PS1. The
        # terminal answers TIOCGWINSZ with a screen of 0 by 0 and BusyBox reads
        # that as unknown: the editor and ls take the 80 by 24 of its default
        # (or the sizes of LINES and COLUMNS).
        if utilities:
            replace(config, "# CONFIG_FEATURE_EDITING is not set", "CONFIG_FEATURE_EDITING=y")
            replace(config, "CONFIG_FEATURE_EDITING_MAX_LEN=0", "CONFIG_FEATURE_EDITING_MAX_LEN=1024")
            replace(config, "CONFIG_FEATURE_EDITING_HISTORY=0", "CONFIG_FEATURE_EDITING_HISTORY=255")
            for name in ("FEATURE_REVERSE_SEARCH", "FEATURE_TAB_COMPLETION",
                         "FEATURE_EDITING_FANCY_PROMPT", "FEATURE_EDITING_WINCH"):
                replace(config, f"# CONFIG_{name} is not set", f"CONFIG_{name}=y")
        # The utilities of XCU that BusyBox has, with the features their
        # pages ask for; ps is the BusyBox one, over the /proc of the layer.
        for name in names:
            text = config.read_text()
            if f"# CONFIG_{name} is not set" in text:
                config.write_text(text.replace(f"# CONFIG_{name} is not set", f"CONFIG_{name}=y"))
            elif f"CONFIG_{name}=y" not in text:
                raise SystemExit(f"BusyBox has no CONFIG_{name}")
        if "ADDUSER" in names:
            for name, was, now in ID_RANGES:
                replace(config, f"CONFIG_{name}={was}", f"CONFIG_{name}={now}")
            replace(config, 'CONFIG_FEATURE_DEFAULT_PASSWD_ALGO=""',
                    'CONFIG_FEATURE_DEFAULT_PASSWD_ALGO="sha512"')
        if "VI" in names:
            replace(config, "CONFIG_FEATURE_VI_MAX_LEN=0", "CONFIG_FEATURE_VI_MAX_LEN=4096")
            # vi draws for the size of its terminal and follows a change of it. A
            # terminal that tells none (the serial console) is asked for the
            # cursor's place; with no answer in 100 ms vi takes 24 by 80.
            for name in ("FEATURE_VI_WIN_RESIZE", "FEATURE_VI_ASK_TERMINAL"):
                replace(config, f"# CONFIG_{name} is not set", f"CONFIG_{name}=y")
        if "HTTPD" in names:
            # httpd serves plain files: the allnoconfig leaves every feature of it
            # off, and its default port 0 is out of the range the build asks
            # about, so it takes the 80 of the default.
            replace(config, "CONFIG_FEATURE_HTTPD_PORT_DEFAULT=0", "CONFIG_FEATURE_HTTPD_PORT_DEFAULT=80")
        replace(config, "# CONFIG_FEATURE_SH_STANDALONE is not set",
                "CONFIG_FEATURE_SH_STANDALONE=y")
        replace(config, "# CONFIG_FEATURE_SH_NOFORK is not set",
                "CONFIG_FEATURE_SH_NOFORK=y")
        replace(config, "# CONFIG_STATIC is not set", "CONFIG_STATIC=y")
        replace(config, "CONFIG_SH_IS_ASH=y", "# CONFIG_SH_IS_ASH is not set")
        replace(config, "# CONFIG_SH_IS_NONE is not set", "CONFIG_SH_IS_NONE=y")
    clang = tool("clang", "llvm")
    lld = tool("ld.lld", "lld")
    ar = tool("llvm-ar", "llvm")
    include = RELIBC / "include"
    if not (include / "stdio.h").exists():
        raise SystemExit("build relibc with cargo xtask relibc first")
    run("make", "-j4", *[d + "/" for d in DIRECTORIES], f"CC={clang}", f"LD={lld}",
        f"AR={ar}", "HOSTCC=cc",
        "EXTRA_CFLAGS=" + " ".join(("--target=aarch64-linux-gnu", "-nostdinc",
            f"-isystem {include}", f"-idirafter {COMPAT}", "-mno-outline-atomics", "-fstack-protector-strong",
            "-ffunction-sections", "-fdata-sections", "-Dmain=applets_main", PIC,
            A53_ERRATA, *UNWIND_CFLAGS, *build_paths.c_flags(),
            # clang reads a global that is const only once, before BusyBox sets
            # ptr_to_globals (awk, among others, then ran with a null pointer).
            *(("-DBB_GLOBAL_CONST=",) if full else ()))), cwd=SOURCE)
    if utilities and "WGET" in names and "CONFIG_TLS=y" not in config.read_text():
        # TLS is hidden: FEATURE_WGET_HTTPS selects it while the tree builds.
        raise SystemExit("BusyBox wget has no TLS: CONFIG_TLS is not set")
    for archive in [SOURCE / d / "lib.a" for d in DIRECTORIES]:
        if not archive.exists():
            raise SystemExit(f"BusyBox did not produce {archive}")
    STAMP.write_text(config_stamp)
    print(f"BusyBox objects ready: {SOURCE}")


if __name__ == "__main__":
    main()
