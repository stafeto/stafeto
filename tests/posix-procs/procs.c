/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The probe of POSIX processes (5b).
 *
 * Stage 1, posix_spawn from the program's file through the loader: the
 * parent spawns a child (/bin/procs-child, this program in the role its
 * second argument names), which says its PID and its parent's (xtask
 * compares them with the parent's line); a second child of the same
 * program lives beside the first.
 *
 * Stage 2, zombies and waits: the child is waited for, and the same
 * role spawned again at once; WNOHANG before a child's end gives 0; a
 * signal in waitpid with SA_RESTART waits on, without it EINTR; exit(7)
 * gives WIFEXITED 7, a load from address 0 WIFSIGNALED SIGSEGV; waitid
 * with WNOWAIT leaves the zombie for the next wait; a grandchild whose
 * parent ended sees getppid() 1; a PID that is no child is ECHILD.
 *
 * Stage 3, kill (the first goal of 5b): SIGTERM to a child without a
 * handler gives WIFSIGNALED SIGTERM, apart from exit(143); SIGKILL ends a
 * child that blocks every signal and spins; a child that catches SIGUSR1
 * exits with 42 from its handler; SIGCHLD comes to sigwaitinfo with the
 * child's PID, CLD_EXITED and its status; a signal to the probe's own
 * process runs its handler before kill returns, and one its main thread
 * blocks goes to the thread that lets it through.
 *
 * Stage 4, process groups and sessions: the probe leads a group and a
 * session; three children join a group by POSIX_SPAWN_SETPGROUP, killpg
 * ends them with SIGTERM, and waitpid(-pgid) takes them alone, leaving a
 * zombie of the probe's own group; setpgid of a child that started is
 * EACCES, and a spawn into a group no session has EPERM; kill(0) reaches
 * the probe's group, kill(-1) every process but the probe; children that
 * call setsid and setpgid themselves (role ids) see EPERM for a leader
 * and the new numbers on their page and through the service.
 *
 * Stage 5, credentials and the clock: clock_settime is the clock service's
 * to allow only to an effective UID of 0, which it asks the process
 * service once and remembers with the generation of the credentials. The
 * probe is root; seteuid(65534) takes the right at once (EPERM), seteuid(0)
 * gives it back, and setuid(65534) takes it for good: the call right after
 * a change of the credentials sees the new ones.
 *
 * Stage 6, churn: 16 sequential children in the ordinary probe. The
 * spawn-churn image runs 1100 to check retirement beyond 1024 sessions.
 *
 * Stage 7, posix_spawn from files (5c): the loader in the child opens the
 * program through the RAM file service. /bin/ls lists /etc (the first goal
 * of 5c) and is waited for; a child gets argv and envp; ENOENT, EACCES
 * (a file without execute), ENOEXEC (a file that is no program), E2BIG
 * (130 KiB of arguments) and ENOMEM (a program bigger than the child's
 * quota) come from posix_spawn with no PID; POSIX_SPAWN_SETSIGMASK and
 * POSIX_SPAWN_SETSIGDEF reach the child; the child holds no handle of its
 * loader; a process that is no loader gets EPERM from OpenExec. Once the
 * probe is nobody (stage 5): a set-user-ID file of root runs with euid 0
 * in the secure mode, with POSIX_SPAWN_RESETIDS too; after a set-ID file
 * that failed to load, the next child keeps euid 65534; a directory only
 * root may search gives EACCES. A process has 32 children at most, live
 * or zombies: the 33rd is EAGAIN (5b's CHILDREN_MAX, now reached with
 * children from files, each with the parent's quota from the service's
 * pool).
 *
 * The steps mode (the table `table-posix-steps`, under -icount): the
 * longest step of the process service with a crowd of live children
 * (BRANCHES branches with LEAVES leaves each, every one arming the
 * notification of its identity session every 400 ms), through kill(-1),
 * spawn, exec, the ends of all, and a Vouch (an OpenExec of a process that
 * is no loader) with the identity channel full: xtask process-steps reads
 * the lines the service prints for each new longest step.
 *
 * Stage 8, descriptors through posix_spawn (5c): fd 3 with FD_CLOEXEC is
 * closed in the child, fd 4 dup2'd onto itself and fd 5 a copy of it stay
 * open (os-test posix_spawn_file_actions_adddup2); a description the child
 * reads moves the parent's offset; addopen, addclose and addchdir shape
 * the child's descriptors and current directory, the relative path of the
 * program taken from the new one.
 *
 * Stage 9, exec (5c): a child execs /bin/ls of /etc and its parent's
 * waitpid of the same PID sees exit 0; across exec the PID and the PPID
 * stay, argv and envp are the new ones, FD_CLOEXEC closes, an open file
 * keeps its offset, a caught SIGUSR1 is SIG_DFL, an ignored SIGUSR2 stays
 * ignored, the mask stays and a pending SIGHUP of the calling thread is
 * still pending; an exec of a file that is no program returns ENOEXEC
 * with the process, its other thread and its files as they were; an old
 * image that ends before ExecCommit leaves its own status and the new one
 * never runs; ExecCommit with no exec is refused. The window (`windows`):
 * 40 old images that end before ExecCommit, by exit or SIGKILL, and 8
 * execs while another thread spawns give the service's pool back; an exec
 * while threads wait in waitpid and sleep goes on; SpawnCommit before the
 * loader's image is ready is refused. As nobody: an exec of a set-user-ID
 * file of root gives euid 0, the clock's rights at once, and after a
 * set-ID file that failed to load, the next exec keeps euid 65534; the old
 * image of such an exec is killed at ExecCommit and never sets the clock.
 *
 * Stage forks (5d): fork by a full copy, which the child's loader makes.
 * A program init started (this probe) has no segments in its map and gets
 * ENOSYS. The role forkbare makes bare children, which run on the copy
 * with nothing of the layer bound and say what they saw by their status:
 * the parent's .data, heap and stack as they were at the fork, their own
 * copies of them, none of the parent's writes after it, and a page that
 * ignores what the parent ignores from its start, so the SIGUSR2 the
 * parent sends its group while the copy goes on never waits there; the
 * loader leaves no mapping of the parent's objects. A record has 32
 * children of fork at most (the 33rd is EAGAIN), the pool of the service
 * gives no quota past its own (ENOMEM), and a ForkStart that never got
 * its copy takes neither SpawnCommit nor an early ForkCommit, and leaves
 * no zombie after ForkAbort. The role forkfull forks with the layer bound
 * in the child: it sees the parent's PID as its PPID, the parent's memory
 * and its own copies of it, its mask, a caught and an ignored action, and
 * no pending signal of the parent's; it shares the offset of an open file
 * with its parent, keeps a descriptor with FD_CLOEXEC and loses one with
 * FD_CLOFORK; it opens a file, reads both clocks, makes a thread, grows its
 * heap by 1 MiB, signals its parent, forks a grandchild and execs /bin/ls
 * of /etc, whose status its parent's waitpid gets. A SIGINT the parent
 * sends its group while the copy goes on reaches both; pthread_atfork's
 * handlers run in POSIX's order, and vfork is fork. The role forkthreads
 * forks 40 times from a parent whose five other threads churn the heap
 * and files, make threads and hold the layer's locks: the fork stops them
 * all for its copy, and each child has one thread, mallocs, opens a file
 * and takes a mutex. An exec while a thread makes threads parks the
 * newborn ones too. A fork from a second thread gives a child with that
 * one thread, which forks a grandchild; 20 children of fork killed give
 * the service's pool back, and so does a parent that dies in the window
 * of its fork, after Go or after its first Regions. The bare child checks
 * 512 KiB of the parent's heap, past the 64 KiB pieces of the probes'
 * loader (feature small-pieces). Twenty pairs of forks with no wait
 * between them park the other threads twice running; a thread in
 * nanosleep, one in sigsuspend and one in waitpid go on across forks with
 * no EINTR of theirs, and the forked child has no child; a fork waits for
 * relibc's allocator lock a thread holds while its mapping sleeps in the
 * layer; an exec that fails stops a process whose fork waits for the
 * allocator or for the list of the functions of exit, and one that makes a
 * thread while the allocator is held (#1421). BusyBox ash from its file runs `/bin/ls /etc && exit
 * 3`, which forks.
 *
 * Stage pipes (5e): the pipe service through pipe and pipe2. Within the
 * probe: bytes come back, fstat says S_IFIFO, lseek ESPIPE, isatty ENOTTY,
 * F_GETFL the access mode; a dup keeps the writer, and the end of the data
 * comes after the last one's close; a thread blocked in read takes what
 * another writes; SIGUSR1 in a read without SA_RESTART gives EINTR, with
 * it the read goes on; 4096 bytes with 511 free wait whole
 * and a signal leaves none of them in the pipe, while 8 KiB give the count
 * of the part that went; a write without a reader gives EPIPE after the
 * handler of SIGPIPE ran, SIG_IGN gives EPIPE alone and the default ends
 * the process (role sigpipe); O_NONBLOCK gives EAGAIN for an empty pipe, a
 * full one and 4096 bytes with less room, and a part of 4097. The role
 * pipefork: a child reads to the end what its parent writes; the end of
 * the data comes when a writer exits or SIGKILL ends it; three children
 * write records of 512 bytes, none of which mixes; a write after the last
 * reader ended is EPIPE. In the steps mode the role steppipes makes the
 * longest steps of the pipe service: eight waiters woken at once at either
 * end, a Clone of 28 ends and a session of 28 that goes.
 *
 * Stage pipes, spawn and exec (5e): the ends of pipes cross posix_spawn,
 * fork and exec. The parent writes to /bin/cat through a pipe on its
 * stdin and reads the answer from a second pipe on its stdout: with
 * adddup2 of FD_CLOEXEC ends, with adddup2 and addclose of plain ends, and
 * by fork, dup2 and exec; cat sees the end of the data only when the ends
 * with FD_CLOEXEC are gone from the new image. A plain end keeps its number
 * in a spawned child, an FD_CLOEXEC one is closed. Threads of an image
 * that wait in a pipe when it execs leave no waiter behind in the service
 * (role pipeghost, twelve execs in a row, then pipeghost2: eight readers
 * wait each time, the new image's reader would be the ninth, and the
 * tree's 96 waits come back each time). A spawn that names a pipe's end with no
 * session of the pipe service to give is refused by the loader. BusyBox ash
 * runs `/bin/ls /etc | /bin/cat`.
 *
 * Stage shell signals (5e): a SIGCHLD the thread raises while it blocks
 * it and SIG_DFL ignores it waits for sigtimedwait, SIG_IGN discards it;
 * signal() installs a handler with SA_RESTART; another child's end ends
 * waitpid with EINTR when SIGCHLD's handler has no SA_RESTART, as ash has
 * it; sigsuspend and pause wake for SIGCHLD; ash's `& wait` waits for its
 * job. The role setpgidfork: setpgid moves a child of fork and its zombie,
 * gives EACCES once the child execed or for a child of posix_spawn, and
 * EPERM for a child that leads its own session.
 *
 * Stage null device (5e): /dev/null takes 1 MiB in writes of 4 KiB (each
 * cut at the layer's message) and keeps nothing: every write returns a count, the size stays 0
 * (fstat, stat, lseek to the end), reads are at the end of the file, and an
 * ordinary file of the image next to it stays read-only; O_CREAT, O_TRUNC
 * and O_APPEND open the device (a shell's `> /dev/null`); writes to the image file return EROFS.
 *
 * Stage 10: the probe is a record of init's table, and its end is init's
 * line: the probe execs a child's role that exits with 42, and init
 * reports that status (REPLACED), never the old image's 0.
 *
 * The first argument picks the role: none for the parent, else that of
 * a child (`role`). */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <nl_types.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if PENDING_OPEN_PROBE
#include "pending-fork.c"
#endif

/* The spawn-flags the process service takes are those of Linux, which
 * relibc's header gives (proto_process::SPAWN_SETPGROUP, SPAWN_SETSID). */
_Static_assert(POSIX_SPAWN_SETPGROUP == 0x02 && POSIX_SPAWN_SETSID == 0x80,
               "the spawn-flags of the process service");

static int failures;

/* The layer's probes of 5c (posix-crt, posix-platform). */
void stafeto_start_handles(unsigned long *out);
int stafeto_probe_open_exec(const char *path);
int stafeto_probe_notify_identity(void);
int stafeto_probe_addopen_cloexec(const char *path);
int stafeto_probe_exec_commit(void);
int stafeto_probe_exec_then_exit(const char *path, char *const argv[], int code);
int stafeto_probe_exec_outlive(const char *path, char *const argv[]);
int stafeto_probe_commit_early(int *pid);
int stafeto_probe_loads(void);
int stafeto_probe_fork_bare(int (*child)(void *), void *arg, void (*window)(void));
unsigned long long stafeto_probe_page(int word);
unsigned long long stafeto_probe_fork_refusal(void);
unsigned long stafeto_probe_start_refusals(unsigned long long *out, unsigned long n);
void stafeto_probe_yield(void);
void stafeto_probe_park(void);
int stafeto_probe_fork_abort(int *pid);
int stafeto_probe_hold_loads(void);
unsigned long long stafeto_probe_map_mappings(void);
void stafeto_probe_fork_window(void (*window)(void));
int stafeto_probe_hold(int which, unsigned long long us);
void stafeto_probe_park_now(void);
int stafeto_probe_threads(void);
void stafeto_probe_fork_early(void (*window)(void));
void stafeto_probe_mmap_sleep(unsigned long long us);
int stafeto_probe_mmap_sleep_entered(void);
unsigned long long stafeto_probe_pool(void);
void stafeto_probe_decoy(int on);
void stafeto_probe_no_pipes_session(int on);
size_t stafeto_probe_memory_map(unsigned long long *out, size_t max);
unsigned long long stafeto_probe_memory_used(void);
unsigned long long stafeto_probe_memory_quota(void);

static int spawnp_with(const char *file, const char *search, const char *name,
                       const posix_spawn_file_actions_t *actions, int *status);
static void expect(const char *what, int got, int want) {
    if (got != want) {
        printf("posix-procs: %s gave %d (%s), expected %d\n", what, got, strerror(got), want);
        failures++;
    }
}

/* posix_spawn of /bin/procs-child, this program from its file, in the
 * role `role`. */
static int spawn(pid_t *pid, const char *role, const posix_spawn_file_actions_t *actions,
                 const posix_spawnattr_t *attr) {
    char *argv[] = {"posix-procs", (char *)role, NULL};
    char *envp[] = {NULL};
    return posix_spawn(pid, "/bin/procs-child", actions, attr, argv, envp);
}

/* Spawns `role` with the signals of `blocked` blocked from its first
 * instruction: a signal sent before the child sets up its handling waits in
 * the mask and comes when the child unblocks it, so no pause stands in for
 * its start-up. */
static int spawn_masked(pid_t *pid, const char *role, int flags, const sigset_t *blocked) {
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, flags | POSIX_SPAWN_SETSIGMASK);
    posix_spawnattr_setsigmask(&attr, blocked);
    int e = spawn(pid, role, NULL, &attr);
    posix_spawnattr_destroy(&attr);
    return e;
}

/* The catcher: SIGUSR1 blocked until its handler is in place. */
static int spawn_catcher(pid_t *pid, int flags) {
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    return spawn_masked(pid, "catch", flags, &blocked);
}

static void pause_ms(long ms);

/* The bytes of the service's pool once its ends settled: what a child gives
 * back goes in the portions of the service's own cleanup, which on several
 * CPUs may run after the wait of the parent returned. The pool is read again
 * every 5 ms, up to 2 s, until it is back within `slack` of `before`: the
 * wait is a bound for a service that keeps it, never a condition. */
static unsigned long long pool_back(unsigned long long before, unsigned long long slack) {
    unsigned long long after = stafeto_probe_pool();
    for (int n = 0; n < 400 && after + slack < before; n++) {
        pause_ms(5);
        after = stafeto_probe_pool();
    }
    return after;
}

static void pause_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) != 0) {
    }
}

/* Spawns the child in role `role`; its PID, or -1 after a failure. */
static pid_t start(const char *role) {
    pid_t pid = -1;
    int e = spawn(&pid, role, NULL, NULL);
    if (e != 0) {
        printf("posix-procs: spawn of %s gave %d (%s)\n", role, e, strerror(e));
        failures++;
        return -1;
    }
    return pid;
}

/* Waits for `pid` and checks its end: exited with `code`, or killed by
 * `signal` when it is not 0. */
static void fork_trace(const char *stage, int iteration, long long value);

static void reap(const char *what, pid_t pid, int code, int signal) {
    int status = -1;
    pid_t got = waitpid(pid, &status, 0);
    if (strcmp(what, "forkthreads") == 0 || strcmp(what, "the first of a pair of forks") == 0 ||
        strcmp(what, "the second of a pair of forks") == 0) {
        fork_trace("reap-return", -1, got);
        fork_trace("reap-status", -1, status);
    }
    if (got != pid) {
        printf("posix-procs: waitpid of %s gave %d (%s)\n", what, (int)got, strerror(errno));
        failures++;
        return;
    }
    if (signal == 0 && !(WIFEXITED(status) && WEXITSTATUS(status) == code)) {
        printf("posix-procs: %s ended with status %#x, expected exit %d\n", what, status, code);
        failures++;
    }
    if (signal != 0 && !(WIFSIGNALED(status) && WTERMSIG(status) == signal)) {
        printf("posix-procs: %s ended with status %#x, expected signal %d\n", what, status, signal);
        failures++;
    }
}

static volatile int handled;
static void on_usr1(int signal) {
    (void)signal;
    handled++;
}

static pthread_t main_thread;
/* Sends SIGUSR1 to the main thread 50 ms after its start. */
static void *poke(void *arg) {
    (void)arg;
    pause_ms(50);
    pthread_kill(main_thread, SIGUSR1);
    return NULL;
}

/* A waitpid of procs-nap, which ends 300 ms after its start, with SIGUSR1
 * in the wait: with SA_RESTART the wait goes on, without it EINTR. */
static void interrupted_wait(int restart) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_usr1;
    action.sa_flags = restart ? SA_RESTART : 0;
    sigaction(SIGUSR1, &action, NULL);
    handled = 0;
    pid_t nap = start("nap");
    pthread_t helper;
    main_thread = pthread_self();
    pthread_create(&helper, NULL, poke, NULL);
    int status = -1;
    pid_t got = waitpid(nap, &status, 0);
    int error = errno;
    pthread_join(helper, NULL);
    if (restart) {
        expect("waitpid with SA_RESTART", got == nap && WIFEXITED(status) && WEXITSTATUS(status) == 3, 1);
    } else {
        expect("waitpid without SA_RESTART", got == -1 && error == EINTR, 1);
        reap("procs-nap after EINTR", nap, 3, 0);
    }
    expect("the handler in the wait", handled, 1);
}

static void exit_42(int signal) {
    (void)signal;
    _exit(42);
}

static volatile pthread_t usr2_thread;
static volatile int usr2_ready, usr2_done;
static void on_usr2(int signal) {
    (void)signal;
    usr2_thread = pthread_self();
    usr2_done = 1;
}
/* Lets SIGUSR2 through and waits until a handler ran. */
static void *usr2_taker(void *arg) {
    (void)arg;
    sigset_t usr2;
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    pthread_sigmask(SIG_UNBLOCK, &usr2, NULL);
    usr2_ready = 1;
    for (int i = 0; i < 300 && !usr2_done; i++) pause_ms(10);
    return NULL;
}

/* Stage 3: kill and SIGCHLD, with the sleeper of stage 1 alive. */
static void kills(pid_t sleeper) {
    expect("kill of the sleeper", kill(sleeper, SIGTERM), 0);
    reap("the sleeper after SIGTERM", sleeper, 0, SIGTERM);
    expect("kill of a taken child", kill(sleeper, SIGTERM) == -1 && errno == ESRCH, 1);

    /* The blocker starts with every signal blocked, as it blocks them itself. */
    sigset_t everything;
    sigfillset(&everything);
    pid_t blocker = -1;
    expect("the blocker", spawn_masked(&blocker, "block", 0, &everything), 0);
    expect("SIGTERM to a child that blocks it", kill(blocker, SIGTERM), 0);
    expect("SIGKILL", kill(blocker, SIGKILL), 0);
    reap("the blocker after SIGKILL", blocker, 0, SIGKILL);

    /* A stop right after the spawn waits for the loader's Take, so children
     * stopped one after the other never hold the pool of loader places
     * (16): twenty spawns of one parent all succeed. */
    pid_t frozen[20];
    int made = 0;
    for (int i = 0; i < 20; i++) {
        frozen[i] = start("sleep");
        if (frozen[i] < 0) break;
        made++;
        if (kill(frozen[i], SIGSTOP) != 0) failures++;
    }
    expect("twenty spawns stopped at once", made, 20);
    for (int i = 0; i < made; i++) {
        kill(frozen[i], SIGKILL);
        reap("a child stopped at once", frozen[i], 0, SIGKILL);
    }

    pid_t catcher = -1;
    expect("the catcher", spawn_catcher(&catcher, 0), 0);
    expect("kill of the catcher", kill(catcher, SIGUSR1), 0);
    reap("the catcher", catcher, 42, 0);

    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, NULL);
    pid_t seven = start("exit7");
    siginfo_t info;
    memset(&info, 0, sizeof info);
    expect("sigwaitinfo for SIGCHLD", sigwaitinfo(&chld, &info), SIGCHLD);
    expect("SIGCHLD's si_pid", info.si_pid, (int)seven);
    expect("SIGCHLD's si_code", info.si_code, CLD_EXITED);
    expect("SIGCHLD's si_status", info.si_status, 7);
    reap("procs-exit7 after SIGCHLD", seven, 7, 0);
    sigprocmask(SIG_UNBLOCK, &chld, NULL);

    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_usr1;
    action.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &action, NULL);
    handled = 0;
    expect("kill of its own process", kill(getpid(), SIGUSR1), 0);
    expect("its handler before kill returned", handled, 1);

    action.sa_handler = on_usr2;
    sigaction(SIGUSR2, &action, NULL);
    sigset_t usr2;
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    sigprocmask(SIG_BLOCK, &usr2, NULL);
    pthread_t taker;
    pthread_create(&taker, NULL, usr2_taker, NULL);
    while (!usr2_ready) pause_ms(1);
    expect("kill of SIGUSR2 the main thread blocks", kill(getpid(), SIGUSR2), 0);
    pthread_join(taker, NULL);
    expect("SIGUSR2 on the thread that lets it through", usr2_done && pthread_equal(usr2_thread, taker), 1);
}

/* Spawns the child in role `role` with the spawn-flags `flags` and the
 * group `group`. */
static int spawn_in(pid_t *pid, const char *role, int flags, pid_t group) {
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, flags);
    posix_spawnattr_setpgroup(&attr, group);
    int e = spawn(pid, role, NULL, &attr);
    posix_spawnattr_destroy(&attr);
    return e;
}

/* The ids a child of `flags` sees (role ids) end with exit 0. */
static void ids_child(int flags, const char *what) {
    pid_t child = -1;
    int e = spawn_in(&child, "ids", flags, 0);
    expect(what, e, 0);
    if (e == 0) reap(what, child, 0, 0);
}

/* Stage 4: process groups, sessions, killpg, kill(0) and kill(-1). */
static void groups(void) {
    pid_t me = getpid();
    int status = 0;
    expect("the probe leads its group", getpgrp() == me && getpgid(0) == me, 1);
    expect("the probe leads its session", getsid(0) == me && getsid(me) == me, 1);
    expect("setsid of a leader", setsid() == -1 && errno == EPERM, 1);
    expect("setpgid of a session leader", setpgid(0, 0) == -1 && errno == EPERM, 1);
    expect("getpgid of no process", getpgid(99999) == -1 && errno == ESRCH, 1);
    expect("getsid of no process", getsid(99999) == -1 && errno == ESRCH, 1);
    expect("setpgid of no child", setpgid(99999, 0) == -1 && errno == ESRCH, 1);
    expect("setpgid of PID 1", setpgid(1, 0) == -1 && errno == ESRCH, 1);
    expect("setpgid of a negative group", setpgid(0, -1) == -1 && errno == EINVAL, 1);

    /* A group no session has, and both flags, are refused with no child. */
    pid_t none = -7;
    expect("a group that does not exist",
           spawn_in(&none, "child", POSIX_SPAWN_SETPGROUP, 12345), EPERM);
    expect("SETSID with SETPGROUP",
           spawn_in(&none, "child", POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 0),
           EPERM);
    expect("no PID for a refused group", none, -7);

    /* A child of the probe's own group; it ends at once and stays a zombie. */
    pid_t seven = start("exit7");
    expect("a child's group is its parent's", getpgid(seven) == me && getsid(seven) == me, 1);

    /* Three children in a group of their own. */
    pid_t g1 = -1, g2 = -1, g3 = -1;
    expect("a child in a new group",
           spawn_in(&g1, "sleep", POSIX_SPAWN_SETPGROUP, 0), 0);
    expect("its group is its PID, its session the probe's", getpgid(g1) == g1 && getsid(g1) == me, 1);
    expect("setpgid of a child that started", setpgid(g1, g1) == -1 && errno == EACCES, 1);
    expect("a child in that group",
           spawn_in(&g2, "sleep2", POSIX_SPAWN_SETPGROUP, g1), 0);
    expect("a second child in that group",
           spawn_in(&g3, "catch", POSIX_SPAWN_SETPGROUP, g1), 0);
    expect("the joined groups", getpgid(g2) == g1 && getpgid(g3) == g1, 1);
    pause_ms(100);
    expect("killpg", killpg(g1, SIGTERM), 0);
    int seen = 0;
    for (int i = 0; i < 3; i++) {
        pid_t got = waitpid(-g1, &status, 0);
        int member = got == g1 || got == g2 || got == g3;
        expect("waitpid(-pgid) takes a member", member, 1);
        expect("the member's end", WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM, 1);
        seen += got == g1;
        seen += got == g2;
        seen += got == g3;
    }
    expect("each member once", seen, 3);
    expect("waitpid(-pgid) of a group with no children left",
           waitpid(-g1, &status, WNOHANG) == -1 && errno == ECHILD, 1);
    reap("the zombie of the probe's group, which waitpid(-pgid) left", seven, 7, 0);
    expect("killpg of a group nobody is in", killpg(g1, SIGTERM) == -1 && errno == ESRCH, 1);
    expect("killpg of group 1", killpg(1, SIGTERM) == -1 && errno == EINVAL, 1);

    /* kill(0) reaches the probe's own group, itself and a child. */
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_usr1;
    action.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &action, NULL);
    handled = 0;
    pid_t c = -1;
    expect("a catcher in the probe's group", spawn_catcher(&c, 0), 0);
    expect("kill(0)", kill(0, SIGUSR1), 0);
    expect("the probe's handler before kill(0) returned", handled, 1);
    reap("a child of the probe's group after kill(0)", c, 42, 0);

    /* kill(-1) reaches a child of another group and skips the probe. */
    handled = 0;
    expect("a child in a group of its own", spawn_catcher(&c, POSIX_SPAWN_SETPGROUP), 0);
    expect("kill(-1)", kill(-1, SIGUSR1), 0);
    expect("kill(-1) left the sender out", handled, 0);
    reap("a child of another group after kill(-1)", c, 42, 0);
    expect("kill(-1) with no one else", kill(-1, SIGUSR1) == -1 && errno == ESRCH, 1);
    expect("kill of a group nobody is in", kill(-12345, SIGUSR1) == -1 && errno == ESRCH, 1);

    ids_child(0, "a child that makes its own session");
    ids_child(POSIX_SPAWN_SETPGROUP, "a child that moves between groups");
    ids_child(POSIX_SPAWN_SETSID, "a child that leads a session");
}

/* Stage 5: credentials and the clock service. */
static void clock_rights(void) {
    struct timespec now;
    expect("clock_gettime", clock_gettime(CLOCK_REALTIME, &now), 0);
    expect("clock_settime as root", clock_settime(CLOCK_REALTIME, &now), 0);
    expect("clock_settime again with the credentials unchanged", clock_settime(CLOCK_REALTIME, &now), 0);
    expect("seteuid(65534)", seteuid(65534), 0);
    expect("clock_settime after seteuid(65534)", clock_settime(CLOCK_REALTIME, &now) == -1 && errno == EPERM, 1);
    expect("clock_settime once more", clock_settime(CLOCK_REALTIME, &now) == -1 && errno == EPERM, 1);
    expect("seteuid(0)", seteuid(0), 0);
    expect("clock_settime after seteuid(0)", clock_settime(CLOCK_REALTIME, &now), 0);
    expect("setuid(65534)", setuid(65534), 0);
    expect("clock_settime right after setuid", clock_settime(CLOCK_REALTIME, &now) == -1 && errno == EPERM, 1);
    expect("seteuid(0) of a process that dropped root", seteuid(0) == -1 && errno == EPERM, 1);
}

static void said_atexit(void) { printf("posix-procs: the last thread ran atexit\n"); }

static void *leave_waiter(void *arg) {
    (void)arg;
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    int signal = 0;
    if (sigwait(&usr1, &signal) == 0 && signal == SIGUSR1)
        printf("posix-procs: a thread took SIGUSR1 after main left\n");
    return NULL;
}

/* A child that starts with SIGUSR1 blocked: its main thread leaves, the
 * thread that waits for SIGUSR1 is the router then, and its pthread_exit,
 * the last, ends the process as exit(0) does, atexit handlers included. */
static int leave(void) {
    atexit(said_atexit);
    pthread_t waiter;
    pthread_create(&waiter, NULL, leave_waiter, NULL);
    pthread_exit(NULL);
}

static volatile int info_code = -1, info_pid = -1;
static void on_usr1_info(int signal, siginfo_t *info, void *context) {
    (void)signal;
    (void)context;
    info_code = info->si_code;
    info_pid = info->si_pid;
}

/* Signals that arrive early or with a handler that exits, and a thread that takes a signal after main left. */
static void wave(void) {
    /* A signal right after posix_spawn, before the child bound its entry. */
    pid_t sleeper = start("sleep");
    expect("kill right after posix_spawn", kill(sleeper, SIGTERM), 0);
    reap("a sleeper killed at once", sleeper, 0, SIGTERM);

    /* A wait told of a child SA_NOCLDWAIT reaped waits for the next end. */
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = SIG_DFL;
    action.sa_flags = SA_NOCLDWAIT;
    sigaction(SIGCHLD, &action, NULL);
    start("exit7");
    start("nap");
    int status = -1;
    expect("waitpid(-1) with SA_NOCLDWAIT", (int)waitpid(-1, &status, 0) == -1 && errno == ECHILD, 1);
    action.sa_flags = 0;
    sigaction(SIGCHLD, &action, NULL);

    /* A handler with SA_SIGINFO sees the sender of a process signal. */
    memset(&action, 0, sizeof action);
    action.sa_sigaction = on_usr1_info;
    action.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &action, NULL);
    expect("kill with SA_SIGINFO", kill(getpid(), SIGUSR1), 0);
    expect("si_code of kill", info_code, SI_USER);
    expect("si_pid of kill", info_pid, (int)getpid());

    /* A child starts with the caller's mask (SIGUSR2 blocked since stage
     * 3) and the parent's SIG_IGN. */
    signal(SIGPIPE, SIG_IGN);
    reap("a child with the mask", start("child"), 0, 0);
    signal(SIGPIPE, SIG_DFL);

    /* The router after the main thread left, and exit(0) of the last. */
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr1, NULL);
    pid_t leaver = start("child");
    sigprocmask(SIG_UNBLOCK, &usr1, NULL);
    pause_ms(200);
    expect("kill of a child whose main thread left", kill(leaver, SIGUSR1), 0);
    reap("a child whose last thread left", leaver, 0, 0);
}

/* The arguments of a child, for the roles that look at them. */
static int argc_seen;
static char **argv_seen;

static volatile int caught_usr1;
static void on_usr1_exec(int signal) {
    (void)signal;
    caught_usr1 = 1;
}

/* Before exec: a file at offset 3, one with FD_CLOEXEC, SIGUSR1 caught,
 * SIGUSR2 ignored, SIGHUP blocked and pending for this thread. */
static int exec_self(void) {
    int keep = open("/etc/motd", O_RDONLY);
    char three[3];
    if (keep < 0 || read(keep, three, 3) != 3) return 1;
    int gone = open("/etc/motd", O_RDONLY | O_CLOEXEC);
    if (gone < 0) return 2;
    signal(SIGUSR1, on_usr1_exec);
    signal(SIGUSR2, SIG_IGN);
    sigset_t hup;
    sigemptyset(&hup);
    sigaddset(&hup, SIGHUP);
    sigprocmask(SIG_BLOCK, &hup, NULL);
    raise(SIGHUP);
    char k[8], g[8], p[16], pp[16];
    snprintf(k, sizeof k, "%d", keep);
    snprintf(g, sizeof g, "%d", gone);
    snprintf(p, sizeof p, "%d", (int)getpid());
    snprintf(pp, sizeof pp, "%d", (int)getppid());
    char *next[] = {"procs-child", "after", k, g, p, pp, NULL};
    char *env[] = {"X=2", NULL};
    execve("/bin/procs-child", next, env);
    return 100 + errno;
}

/* After exec: what POSIX says stays and what goes. */
static int after_exec(void) {
    int keep = atoi(argv_seen[2]), gone = atoi(argv_seen[3]);
    struct stat st;
    if (getpid() != atoi(argv_seen[4]) || getppid() != atoi(argv_seen[5])) {
        printf("posix-procs: after exec pid %d ppid %d, before %s %s\n", (int)getpid(),
               (int)getppid(), argv_seen[4], argv_seen[5]);
        return 1;
    }
    if (fstat(gone, &st) == 0 || errno != EBADF) return 2;
    if (lseek(keep, 0, SEEK_CUR) != 3) return 3;
    struct sigaction a;
    sigaction(SIGUSR1, NULL, &a);
    if (a.sa_handler != SIG_DFL) return 4;
    sigaction(SIGUSR2, NULL, &a);
    if (a.sa_handler != SIG_IGN) return 5;
    sigset_t mask, pending;
    sigprocmask(SIG_BLOCK, NULL, &mask);
    sigpending(&pending);
    if (!sigismember(&mask, SIGHUP)) return 6;
    if (!sigismember(&pending, SIGHUP)) return 7;
    const char *x = getenv("X");
    if (!x || strcmp(x, "2") != 0) return 8;
    printf("posix-procs: after exec pid %d\n", (int)getpid());
    /* The process ends with the new image's status: 42, never the old one's 0. */
    return 42;
}

static volatile int spins;
static void *spinner(void *arg) {
    (void)arg;
    for (;;) {
        spins++;
        pause_ms(1);
    }
    return NULL;
}

/* An exec that fails comes back with the other thread running and the
 * files as they were. */
static int exec_fail(void) {
    int fd = open("/etc/motd", O_RDONLY);
    pthread_t other;
    if (fd < 0 || pthread_create(&other, NULL, spinner, NULL) != 0) return 1;
    pause_ms(20);
    char *next[] = {"procs-child", "child", NULL};
    char *env[] = {NULL};
    int script = open("/bin/script", O_RDONLY);
    if (script < 0 || fexecve(script, next, env) != -1 || errno != ENOEXEC) return 5;
    if (close(script)) return 6;
    const char *path = "/tmp/exec-fail-script";
    const char *lines[] = {"#!/bin/missing-interpreter\n", "#!/bin\n", "#!/bin/data\n",
                           "#!/bin/script\n", "exit 42\n", "#", ""};
    const int errors[] = {ENOENT, EACCES, EACCES, ENOEXEC, ENOEXEC, ENOEXEC, ENOEXEC};
    for (unsigned i = 0; i < sizeof lines / sizeof lines[0]; i++) {
        int out = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0755);
        ssize_t n = (ssize_t)strlen(lines[i]);
        if (out < 0 || write(out, lines[i], n) != n || close(out) || chmod(path, 0755)) return 7;
        if (execve(path, next, env) != -1 || errno != errors[i]) return 10 + i;
    }
    if (unlink(path)) return 2;
    int before = spins;
    pause_ms(50);
    if (spins == before) return 3;
    char bytes[7];
    if (read(fd, bytes, 7) != 7 || memcmp(bytes, "stafeto", 7) != 0) return 4;
    return 0;
}

/* An exec while other threads wait in long calls: one in waitpid of a
 * child that never ends, one in sleep. The new image kills and reaps that
 * child, a child of the record since before the exec. */
static pid_t busy_child;
static void *busy_wait(void *arg) {
    (void)arg;
    int status;
    waitpid(busy_child, &status, 0);
    return NULL;
}
static void *busy_sleep(void *arg) {
    (void)arg;
    sleep(60);
    return NULL;
}
static int exec_busy(void) {
    busy_child = start("sleep");
    if (busy_child <= 0) return 1;
    pthread_t a, b;
    if (pthread_create(&a, NULL, busy_wait, NULL) != 0) return 2;
    if (pthread_create(&b, NULL, busy_sleep, NULL) != 0) return 3;
    pause_ms(30);
    char pid[16];
    snprintf(pid, sizeof pid, "%d", (int)busy_child);
    char *next[] = {"procs-child", "reapkill", pid, NULL};
    char *env[] = {NULL};
    execve("/bin/procs-child", next, env);
    return 100 + errno;
}

/* An exec while another thread spawns children without end: the loads
 * the old image started and did not commit go with it (the new image may
 * start two at once), and the new image reaps the children that lived
 * until none is left. */
static void *spawner(void *arg) {
    (void)arg;
    char *argv[] = {"procs-child", "exit7", NULL};
    char *envp[] = {NULL};
    for (;;) {
        pid_t pid;
        if (posix_spawn(&pid, "/bin/procs-child", NULL, NULL, argv, envp) == 0)
            waitpid(pid, NULL, 0);
    }
    return NULL;
}
static int exec_spawning(void) {
    pthread_t other;
    if (pthread_create(&other, NULL, spawner, NULL) != 0) return 1;
    /* Each yield lets the spawner run to its next request: the exec comes
     * at another step of a spawn each time. */
    for (int turns = atoi(argv_seen[2]); turns > 0; turns--) sched_yield();
    char *next[] = {"procs-child", "drain", NULL};
    char *env[] = {NULL};
    execve("/bin/procs-child", next, env);
    return 100 + errno;
}

/* The steps mode: BRANCHES children, each with LEAVES children of its
 * own, all armed. */
#ifndef STEPS_BRANCHES
#define STEPS_BRANCHES 7
#endif
#define STEPS_LEAVES 31

#ifndef STEPS_SESSIONS
#define STEPS_SESSIONS 0
#endif
#if CHANGE_STEPS
extern int files_change_stages(void);
extern int files_closed_sessions(int count);
extern int files_gone_child(int exec);
extern int files_gone_places(void);
extern int files_bounds_hold(int count);
extern int files_bounds_release(void);
extern int files_bounds_start(void);
extern int files_bounds_stale(void);
extern int files_bounds_publish(void);
extern int files_bounds_reclaim(void);
#endif
#if NAMES_PROBE
extern int files_names_pipe(void);
extern int files_names_fork_in_flight(void);

#include "names-signal.c"

/* The role: a child of the loader, which can fork. */
static int names_role(void) {
    int pipes = files_names_pipe();
    if (pipes) { printf("posix-procs: names on a pipe gave %d\n", pipes); return 2; }
    /* Genuine cancellation runs before the synthetic lost-reply hooks. */
    int signals = names_signals();
    if (signals) { printf("posix-procs: a signal in the middle of a rename gave %d\n", signals); return 4; }
    int forks = files_names_fork_in_flight();
    if (forks) { printf("posix-procs: fork in the middle of a rename gave %d\n", forks); return 3; }
    return 0;
}
#endif

static int steps_spawn(pid_t *pid, const char *role, const char *index) {
    char *argv[] = {"procs-child", (char *)role, (char *)index, NULL};
    char *envp[] = {NULL};
    /* The service loads a few children at once (EAGAIN beyond them). */
    int e;
    for (int tries = 0; tries < 5000; tries++) {
        e = posix_spawn(pid, "/bin/procs-child", NULL, NULL, argv, envp);
        if (e != EAGAIN) return e;
        if (tries == 100) printf("posix-procs: steps: 100 EAGAIN of %s\n", role);
        pause_ms(1);
    }
    return e;
}

/* SIGUSR1 arms the notification of this process's identity session, so
 * that the next Vouch takes one more entry. */
static void arm_identity(int signal) {
    (void)signal;
    stafeto_probe_notify_identity();
}

/* The child of the crowd: it arms on each SIGUSR1 and sleeps. */
static void steps_setup(void) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = arm_identity;
    sigaction(SIGUSR1, &action, NULL);
    /* The first request of the child's session of the RAM files takes the
     * place its Clone held (the service keeps 64 of them for children that
     * sent nothing yet). */
    close(open("/etc/motd", O_RDONLY));
}

/* The role stepfork: five forks, each child ends, after the heap grew by
 * 64 KiB (the child's quota is the steps probe's, 1 MiB, of which the
 * program takes about 800 KiB). */
static int steps_fork(void) {
    char *heap = malloc(64 * 1024);
    if (!heap) {
        printf("posix-procs: steps: malloc of 64 KiB gave %d with %llu bytes used\n", errno,
               stafeto_probe_memory_used());
        return 60;
    }
    memset(heap, 1, 64 * 1024);
    for (int i = 0; i < 5; i++) {
        pid_t pid = fork();
        if (pid == 0) _exit(7);
        if (pid < 0) {
            printf("posix-procs: steps: fork gave %s\n", strerror(errno));
            return 61;
        }
        int status = -1;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 7) return 62;
    }
    free(heap);
    return 0;
}

/* The role stepforkmany: the map of the layer filled with pages of one
 * each, read-only and writable by turns so that no two join, until the map
 * is full (the 128 places of abi::MAX_MAPPINGS, less the program's own
 * regions: some 110 pages), and then three forks, each child ends. The
 * loader meets as many regions as the map holds, and its step Regions
 * admits each against all it holds. The child binds one object for each
 * group of regions, and the table of objects holds 128 (posix_map). */
#define STEPS_FORK_PAGES 100
static int steps_fork_many(void) {
    int mapped;
    for (mapped = 0; mapped < 128; mapped++) {
        int prot = mapped % 2 ? PROT_READ | PROT_WRITE : PROT_READ;
        void *page = mmap(NULL, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) {
            if (errno == ENOMEM && mapped >= STEPS_FORK_PAGES) break;
            printf("posix-procs: steps: mmap gave %s after %d pages\n", strerror(errno), mapped);
            return 63;
        }
    }
    printf("posix-procs: steps: fork with %d one page mappings\n", mapped);
    for (int i = 0; i < 3; i++) {
        pid_t pid = fork();
        if (pid == 0) _exit(7);
        if (pid < 0) {
            printf("posix-procs: steps: fork of the full map gave %s\n", strerror(errno));
            return 61;
        }
        int status = -1;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 7) return 62;
    }
    return 0;
}

/* The role stepopen (stafeto-design#578): the RAM file service with sessions of
 * many numbers.
 *
 * Phase 1, the limits: seven children open 880 files each and hold them, 6 160
 * descriptions of the service for one root, past its share of 6 144. The one
 * that is told so gets ENFILE (the service's, and the root's share), and
 * this process, whose table has numbers to spare, gets ENFILE too.
 *
 * Phase 2, the steps: five children open 1 000 files each and hold them; with
 * those 5 000 descriptions held, this process opens 1 000 of its own, reads 12 KiB
 * at several of them, and forks with all of them (CLONE_EXACT of 32, then 31
 * CLONE_MORE); the children of the forks end holding 1 000 numbers (the
 * departure of the session, a portion at a time). Then the holders end and this
 * process closes its numbers. The service prints its longest steps itself; the run
 * checks them against B. */
#define STEPS_OPEN_FILES 1000
#define STEPS_OPEN_HOLDERS 5
#define STEPS_LIMIT_HOLDERS 7
#define STEPS_LIMIT_FILES 880
/* Opens up to `count` files into `fds`; how many, with errno of the refusal. */
static int steps_open_files(int fds[], int count) {
    int opened = 0;
    while (opened < count && (fds[opened] = open("/bin/procs-child", O_RDONLY)) >= 0) opened++;
    return opened;
}
/* Holders: each forks, opens `count` files, tells by `ready` how it ended ('x' all, 'f' ENFILE,
 * 'm' EMFILE, 'o' another error) and holds them until `release` closes. */
static int steps_holders(pid_t holders[], int n, int count, int ready[2], int release[2]) {
    for (int h = 0; h < n; h++) {
        pid_t pid = fork();
        if (pid < 0) {
            printf("posix-procs: steps: holder %d fork gave %s\n", h, strerror(errno));
            return 82;
        }
        if (pid == 0) {
            int *own = malloc(count * sizeof *own);
            if (!own) _exit(8);
            int opened = steps_open_files(own, count);
            char c = opened == count ? 'x' : errno == ENFILE ? 'f' : errno == EMFILE ? 'm' : 'o';
            if (write(ready[1], &c, 1) != 1) _exit(10);
            /* The end of the pipe lets this child go. */
            close(release[1]);
            if (read(release[0], &c, 1) != 0) _exit(11);
            _exit(7);
        }
        holders[h] = pid;
    }
    return 0;
}
static int steps_holders_end(pid_t holders[], int n) {
    for (int h = 0; h < n; h++) {
        int status = -1;
        if (waitpid(holders[h], &status, 0) != holders[h] || !WIFEXITED(status) || WEXITSTATUS(status) != 7)
            return 87;
    }
    return 0;
}
static int steps_open(void) {
    int *fds = malloc(STEPS_OPEN_FILES * sizeof *fds);
    char *block = malloc(12288);
    if (!fds || !block) return 80;
    pid_t holders[STEPS_LIMIT_HOLDERS];
    int ready[2], release[2];
    /* Phase 1. */
    if (pipe(ready) != 0 || pipe(release) != 0) return 81;
    int failed = steps_holders(holders, STEPS_LIMIT_HOLDERS, STEPS_LIMIT_FILES, ready, release);
    if (failed) return failed;
    int told_enfile = 0;
    for (int h = 0; h < STEPS_LIMIT_HOLDERS; h++) {
        char c;
        if (read(ready[0], &c, 1) != 1) return 83;
        if (c == 'f') told_enfile++;
        else if (c != 'x') {
            printf("posix-procs: steps: a holder was refused with '%c'\n", c);
            return 89;
        }
    }
    int more = open("/bin/procs-child", O_RDONLY);
    if (told_enfile == 0 || more >= 0 || errno != ENFILE) {
        printf("posix-procs: steps: %d holders told ENFILE, an open gave %d errno %d\n", told_enfile, more, errno);
        return 90;
    }
    close(release[1]);
    close(release[0]);
    close(ready[0]);
    close(ready[1]);
    failed = steps_holders_end(holders, STEPS_LIMIT_HOLDERS);
    if (failed) return failed;
    /* Phase 2. */
    if (pipe(ready) != 0 || pipe(release) != 0) return 81;
    failed = steps_holders(holders, STEPS_OPEN_HOLDERS, STEPS_OPEN_FILES, ready, release);
    if (failed) return failed;
    for (int h = 0; h < STEPS_OPEN_HOLDERS; h++) {
        char c;
        if (read(ready[0], &c, 1) != 1 || c != 'x') return 83;
    }
    if (steps_open_files(fds, STEPS_OPEN_FILES) != STEPS_OPEN_FILES) return 88;
    for (int i = 0; i < STEPS_OPEN_FILES; i += 100)
        if (pread(fds[i], block, 12288, 0) != 12288) return 84;
    /* The longest step of a read through an object (stafeto-design#628): 12,288 bytes from an
     * offset off a page boundary, of a file the process wrote (the path of private pages) and of
     * an image file. */
    if (pread(fds[0], block, 12288, 4095) != 12288) return 91;
    int written = open("/tmp/steps-readinto", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (written < 0) return 92;
    memset(block, 'w', 12288);
    for (int part = 0; part < 2; part++)
        if (write(written, block, 12288) != 12288) return 93;
    if (pread(written, block, 12288, 4095) != 12288 || pread(written, block, 12288, 0) != 12288) return 94;
    if (close(written) || unlink("/tmp/steps-readinto")) return 95;
    for (int i = 0; i < 3; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            printf("posix-procs: steps: fork with %d files gave %s, where %#llx\n", STEPS_OPEN_FILES, strerror(errno), stafeto_probe_fork_refusal());
            return 85;
        }
        if (pid == 0) {
            char c;
            _exit(pread(fds[STEPS_OPEN_FILES - 1], &c, 1, 0) == 1 ? 7 : 9);
        }
        int status = -1;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 7) return 86;
    }
    close(release[1]);
    close(release[0]);
    close(ready[0]);
    close(ready[1]);
    failed = steps_holders_end(holders, STEPS_OPEN_HOLDERS);
    if (failed) return failed;
    for (int i = 0; i < STEPS_OPEN_FILES; i++)
        if (close(fds[i]) != 0) return 88;
    free(fds);
    free(block);
    printf("posix-procs: steps: open files ok\n");
    return 0;
}

#if SHARE_STEPS
/* The role stepwaiters: the table of the asks that wait for a shared object
 * full. The pause of the maker (stafeto_probe_fill_pause) holds the entry
 * reserved while 16 children of 4 threads each ask for the same file:
 * 64 places wait in the process service, and the Put wakes them in batches.
 * Then the same with the entry reserved for good: the 16 children are killed
 * while their threads wait, and so is the maker, and the service lets go of
 * the places of the ends. */
extern void stafeto_probe_fill_pause(unsigned milliseconds);

#define WAITERS_CHILDREN 16
#define WAITERS_THREADS 4
static const char *waiters_file = "/tmp/steps-waiters";

static void *waiters_thread(void *arg) {
    (void)arg;
    int fd = open(waiters_file, O_RDWR);
    if (fd < 0) return (void *)1;
    char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return (void *)2;
    return p[100] == 'w' ? NULL : (void *)3;
}

/* A child: waits for the flag the parent shares with it, then four threads
 * ask at once. */
static void waiters_child(volatile int *start) {
    while (!*start) sched_yield();
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 32768);
    pthread_t threads[WAITERS_THREADS];
    int bad = 0;
    for (int i = 0; i < WAITERS_THREADS; i++)
        bad |= pthread_create(&threads[i], &attr, waiters_thread, NULL) != 0;
    for (int i = 0; i < WAITERS_THREADS; i++) {
        void *got = NULL;
        if (pthread_join(threads[i], &got) != 0 || got) bad |= 2;
    }
    _exit(bad);
}

static int waiters_round(unsigned pause, int kill_them) {
    int fd = open(waiters_file, O_RDWR | O_CREAT | O_TRUNC, 0600);
    static char block[4096];
    memset(block, 'w', sizeof block);
    if (fd < 0 || write(fd, block, sizeof block) != (ssize_t)sizeof block) return 1;
    close(fd);
    volatile int *start = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (start == MAP_FAILED) return 2;
    *start = 0;
    stafeto_probe_fill_pause(pause);
    pid_t maker = -1;
    if (kill_them) {
        /* The maker is a process of its own, asleep with the entry. */
        maker = fork();
        if (maker == 0) {
            int mfd = open(waiters_file, O_RDWR);
            mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
            _exit(0);
        }
        if (maker < 0) return 3;
        pause_ms(100);
    }
    pid_t children[WAITERS_CHILDREN];
    for (int i = 0; i < WAITERS_CHILDREN; i++) {
        children[i] = fork();
        if (children[i] == 0) waiters_child(start);
        if (children[i] < 0) { printf("posix-procs: steps: waiters fork %d gave %s\n", i, strerror(errno)); return 4; }
    }
    *start = 1;
    int bad = 0;
    if (!kill_them) {
        /* The first child to ask makes the object (pause), 63 asks wait. */
        for (int i = 0; i < WAITERS_CHILDREN; i++) {
            int status = 0;
            if (waitpid(children[i], &status, 0) != children[i] || !WIFEXITED(status) || WEXITSTATUS(status)) {
                printf("posix-procs: steps: waiter %d ended with %#x\n", i, status);
                bad = 6;
            }
        }
    } else {
        pause_ms(300);
        for (int i = 0; i < WAITERS_CHILDREN; i++) kill(children[i], SIGKILL);
        for (int i = 0; i < WAITERS_CHILDREN; i++) waitpid(children[i], NULL, 0);
        kill(maker, SIGKILL);
        waitpid(maker, NULL, 0);
    }
    stafeto_probe_fill_pause(0);
    munmap((void *)start, 4096);
    unlink(waiters_file);
    return bad;
}

static int steps_waiters(void) {
    int bad = waiters_round(400, 0);
    if (bad) return 70 + bad;
    bad = waiters_round(60000, 1);
    if (bad) return 80 + bad;
    return 0;
}
#endif

/* The role steppipes: the longest steps of the pipe service, from forked
 * children, each of which clones a session of 28 ends. Eight children
 * wait at one read end, and each write of a message wakes all of them;
 * eight wait at a full write end, and each read wakes them; a child that
 * ends with 28 ends lets go of them in steps; the last writer's close
 * wakes the readers with the end of the data. */
static int ends_of_steps[14][2];

/* A forked child keeps the end `keep` of pipe 0 or 1 alone. */
static void keep_one(int keep) {
    for (int i = 0; i < 14; i++) {
        for (int e = 0; e < 2; e++) {
            if (ends_of_steps[i][e] != keep) close(ends_of_steps[i][e]);
        }
    }
}

/* Waits at the read end `arg` until its end of the data. */
static void *step_waiter(void *arg) {
    char byte;
    while (read(*(int *)arg, &byte, 1) > 0) {
    }
    return NULL;
}

static int steps_pipes(void) {
    for (int i = 0; i < 14; i++) {
        if (pipe(ends_of_steps[i]) != 0) return 70;
    }
    pid_t readers[8], writers[8];
    for (int t = 0; t < 8; t++) {
        readers[t] = fork();
        if (readers[t] == 0) {
            keep_one(ends_of_steps[0][0]);
            char bytes[1024];
            while (read(ends_of_steps[0][0], bytes, sizeof bytes) > 0) {
            }
            _exit(0);
        }
        if (readers[t] < 0) return 71;
    }
    pause_ms(200);
    char block[1004];
    memset(block, 'm', sizeof block);
    for (int k = 0; k < 20; k++) {
        if (write(ends_of_steps[0][1], block, sizeof block) != (ssize_t)sizeof block) return 72;
        pause_ms(5);
    }
    /* A child that ends with all 28 ends. */
    pid_t holder = fork();
    if (holder == 0) _exit(0);
    int status;
    if (holder < 0 || waitpid(holder, &status, 0) != holder) return 73;
    close(ends_of_steps[0][1]);
    for (int t = 0; t < 8; t++) {
        if (waitpid(readers[t], &status, 0) != readers[t]) return 74;
    }
    char full[4096] = {0};
    if (write(ends_of_steps[1][1], full, sizeof full) != (ssize_t)sizeof full) return 75;
    for (int t = 0; t < 8; t++) {
        writers[t] = fork();
        if (writers[t] == 0) {
            keep_one(ends_of_steps[1][1]);
            char bytes[t < 4 ? 512 : 4096];
            memset(bytes, 's', sizeof bytes);
            _exit(write(ends_of_steps[1][1], bytes, sizeof bytes) == (ssize_t)sizeof bytes ? 0 : 1);
        }
        if (writers[t] < 0) return 76;
    }
    pause_ms(200);
    char bytes[1016];
    int left = 4096 + 4 * (512 + 4096);
    while (left > 0) {
        int n = (int)read(ends_of_steps[1][0], bytes, sizeof bytes);
        if (n <= 0) return 77;
        left -= n;
        pause_ms(2);
    }
    for (int t = 0; t < 8; t++) {
        if (waitpid(writers[t], &status, 0) != writers[t] || status != 0) return 78;
    }
    /* The flags and the node of an end. */
    struct stat st;
    if (fcntl(ends_of_steps[2][0], F_SETFL, O_NONBLOCK) != 0 || fcntl(ends_of_steps[2][0], F_GETFL) < 0 ||
        fcntl(ends_of_steps[2][0], F_SETFL, 0) != 0 || fstat(ends_of_steps[2][0], &st) != 0)
        return 79;
    /* A read and a write that SIGUSR1 ends: their cancels. A child sends
     * the signal 50 ms after its fork. */
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_usr1;
    sigaction(SIGUSR1, &action, NULL);
    char full_again[4096] = {0};
    if (write(ends_of_steps[3][1], full_again, sizeof full_again) != (ssize_t)sizeof full_again) return 80;
    /* To the PID taken before the fork: root's signal to PID 1 stops the machine. */
    pid_t me = getpid();
    for (int k = 0; k < 2; k++) {
        pid_t poker = fork();
        if (poker == 0) {
            pause_ms(50);
            kill(me, SIGUSR1);
            _exit(0);
        }
        char byte = 0;
        int n = k == 0 ? (int)read(ends_of_steps[2][0], &byte, 1)
                       : (int)write(ends_of_steps[3][1], full_again, 512);
        if (n != -1 || errno != EINTR) return 81;
        if (waitpid(poker, &status, 0) != poker) return 82;
    }
    /* An exec while a thread waits at an end: Abandon. */
    pid_t execer = fork();
    if (execer == 0) {
        pthread_t waiter;
        if (pthread_create(&waiter, NULL, step_waiter, &ends_of_steps[2][0]) != 0) _exit(90);
        pause_ms(50);
        char *next[] = {"procs-child", "exit7", NULL};
        char *env[] = {NULL};
        execve("/bin/procs-child", next, env);
        _exit(91);
    }
    if (execer < 0 || waitpid(execer, &status, 0) != execer || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 7)
        return 83;
    return failures;
}

static int steps_armed(void) {
    steps_setup();
    for (;;) pause_ms(1000);
}

/* A branch: its leaves, a stamp of /tmp/probe at its index, then armed. */
static int steps_branch(void) {
    int index = atoi(argv_seen[2]);
    steps_setup();
    for (int i = 0; i < STEPS_LEAVES; i++) {
        pid_t pid;
        int e = steps_spawn(&pid, "armed", "0");
        if (e != 0) {
            printf("posix-procs: steps: branch %d leaf %d gave %d (%s)\n", index, i, e, strerror(e));
            return 50;
        }
    }
    int fd = open("/tmp/probe", O_WRONLY);
    unsigned char one = 1;
    if (fd < 0 || pwrite(fd, &one, 1, index) != 1) return 90;
    close(fd);
    for (;;) pause_ms(1000);
}

#if CHANGE_STEPS
#include "names-volley.c"
#endif

#if CHANGE_STEPS
/* A process that goes in the middle of a prepaid rename of a directory over
 * an empty one, once with _exit and once with execve: the service gives back
 * the job, the names stay where they were, and the next volley gets all 24
 * places of the side table of the root. */
static int gone_pair(const char *a, const char *b) {
    char path[48];
    snprintf(path, sizeof path, "/tmp/gn/%s", a);
    if (mkdir(path, 0755) != 0) return 1;
    snprintf(path, sizeof path, "/tmp/gn/%s", b);
    return mkdir(path, 0755) != 0;
}

static int gone_exists(const char *name) {
    char path[48];
    struct stat st;
    snprintf(path, sizeof path, "/tmp/gn/%s", name);
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* The stage the probe of the departed process is in, for the watchdog: when
 * a stage lasts too long (a service that does not give a job back leaves the
 * probe waiting for a place or for the child), the watchdog says which one
 * and ends the probe, so that the failure shows at once and not after the
 * timeout of the whole run. 0 when the probe is over. */
static volatile int gone_stage;

static void *gone_watchdog(void *unused) {
    int last = -1, still = 0;
    while (gone_stage != 0) {
        struct timespec delay = {0, 100000000};
        nanosleep(&delay, NULL);
        if (gone_stage == last) {
            if (++still > 200) {
                printf("posix-procs: steps: the names gone probe waits for 20 s at stage %d "
                       "(1 names, 2 the child, 3 its end, 4 the places of the job)\n", gone_stage);
                _exit(6);
            }
        } else {
            last = gone_stage;
            still = 0;
        }
    }
    return unused;
}

static int names_gone(void) {
    static const char *const names[2][4] = {{"p1", "q1", "p2", "q2"}, {"r1", "s1", "r2", "s2"}};
    if (mkdir("/tmp/gn", 0755) != 0) return 1;
    pthread_t watch;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 65536);
    gone_stage = 1;
    if (pthread_create(&watch, &attr, gone_watchdog, NULL) != 0) return 9;
    for (int exec = 0; exec < 2; exec++) {
        const char *const *n = names[exec];
        gone_stage = 1;
        if (gone_pair(n[0], n[1]) || gone_pair(n[2], n[3])) return 2;
        pid_t pid = -1;
        gone_stage = 2;
        if (steps_spawn(&pid, "gonechild", exec ? "1" : "0") != 0) return 3;
        int status = -1;
        gone_stage = 3;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 7) {
            printf("posix-procs: steps: the %s child ended with status %#x\n",
                   exec ? "execve" : "_exit", status);
            return 4;
        }
        /* The first pair moved, the second did not: no effect of the job. */
        if (gone_exists(n[0]) || !gone_exists(n[1]) || !gone_exists(n[2]) || !gone_exists(n[3])) {
            printf("posix-procs: steps: names after the %s child are not as they were\n",
                   exec ? "execve" : "_exit");
            return 5;
        }
        gone_stage = 4;
        if (files_gone_places() != 0) {
            printf("posix-procs: steps: the places of the job of the %s child stayed taken\n",
                   exec ? "execve" : "_exit");
            return 6;
        }
        char path[48];
        for (int i = 1; i < 4; i++) {
            snprintf(path, sizeof path, "/tmp/gn/%s", n[i]);
            if (rmdir(path) != 0) return 7;
        }
    }
    if (rmdir("/tmp/gn") != 0) return 8;
    gone_stage = 0;
    pthread_join(watch, NULL);
    printf("posix-procs: names gone ok\n");
    return 0;
}
#endif

#if CHANGE_STEPS
/* The worst states of the steps of the service, built on purpose. A Start
 * with the root's share of the table of jobs taken (96 of its 128 places:
 * 95 held by sessions of this process, and the Start itself; the 32 places
 * beyond are for other roots, which the steps image has none to fill them),
 * two paths of 511 bytes and a descriptor for a base; then the restart that
 * follows a stale proof at the commit of a rename of a directory over an
 * empty one, after the prepayment. The service prints its longest steps
 * itself; the run checks them against B. */
static int names_bounds(void) {
    int held = files_bounds_hold(95);
    if (held != 95) {
        printf("posix-procs: steps: bounds: held %d of 95\n", held);
        return 5;
    }
    int start = files_bounds_start();
    int released = files_bounds_release();
    if (start != 0 || released != 0) {
        printf("posix-procs: steps: bounds: the Start gave %d, the release %d\n", start, released);
        return 6;
    }
    int stale = files_bounds_stale();
    if (stale != 0) {
        printf("posix-procs: steps: bounds: the restart after a stale proof gave %d\n", stale);
        return 7;
    }
    int reclaim = files_bounds_reclaim();
    if (reclaim) {
        printf("posix-procs: steps: bounds: reclaim gave %d\n", reclaim);
        return 9;
    }
    printf("posix-procs: names bounds ok\n");
    return 0;
}
#endif

/* Exercise the full inode list while the measured process crowd is live. */
static int steps_locks(void) {
    int fd = open("/tmp/steps-locks", O_CREAT | O_RDWR, 0666), result = 0;
    if (fd < 0) return 1;
    struct flock lock = {0};
    lock.l_type = F_WRLCK; lock.l_whence = SEEK_SET; lock.l_len = 1;
    for (int n = 0; n < 64; n++) {
        lock.l_start = 2 * n;
        if (fcntl(fd, F_SETLK, &lock)) { result = 2; goto done; }
    }
    for (int n = 0; n < 64; n++) {
        lock.l_type = F_WRLCK; lock.l_start = 2 * n; lock.l_pid = 0;
        if (fcntl(fd, 36, &lock) || lock.l_type != F_WRLCK ||
            lock.l_pid != getpid() || lock.l_start != 2 * n || lock.l_len != 1) {
            result = 3; goto done;
        }
    }
    lock.l_type = F_WRLCK; lock.l_start = 128;
    errno = 0;
    if (fcntl(fd, F_SETLK, &lock) != -1 || errno != ENOLCK) result = 4;
done:
    lock.l_type = F_UNLCK; lock.l_start = 0; lock.l_len = 0; lock.l_pid = 0;
    if (fcntl(fd, F_SETLK, &lock)) result = 5;
    if (close(fd)) result = 5;
    if (!result) puts("posix-procs: full inode lock steps ok");
    return result;
}

/* The rendezvous of shared memory among the crowd: the longest Get is the one
 * that scans all the entries (a table full of them), Put hands an object
 * over, Attach comes from a forked child, Detach from the last munmap. */
static int steps_share(void) {
    enum { OBJECTS = 17 };
    char name[40];
    int fds[OBJECTS];
    char *maps[OBJECTS];
    for (int i = 0; i < OBJECTS; i++) {
        snprintf(name, sizeof name, "/steps-share-%d", i);
        shm_unlink(name);
        fds[i] = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fds[i] < 0 || ftruncate(fds[i], 4096) != 0) return 1;
        maps[i] = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fds[i], 0);
        /* The table has 16 entries: the 17th writable mapping fails with
         * ENOMEM, since a private copy would hide its writes. */
        if (i == OBJECTS - 1 && maps[i] == MAP_FAILED && errno == ENOMEM) {
            close(fds[i]);
            continue;
        }
        if (maps[i] == MAP_FAILED) {
            printf("posix-procs: steps: shared mapping %d gave %d\n", i, errno);
            return 2;
        }
        maps[i][0] = (char)(i + 1);
        close(fds[i]);
    }
    /* A second mapping of an entry is a Get that finds it. */
    snprintf(name, sizeof name, "/steps-share-%d", OBJECTS - 2);
    int again_fd = shm_open(name, O_RDWR, 0);
    char *again = again_fd < 0 ? MAP_FAILED : mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, again_fd, 0);
    if (again == MAP_FAILED || again[0] != OBJECTS - 1) return 3;
    close(again_fd);
    pid_t child = fork();
    if (child == 0) _exit(maps[5][0] == 6 ? 0 : 1);
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)
        || WEXITSTATUS(status) != 0) return 4;
    munmap(again, 4096);
    for (int i = 0; i < OBJECTS; i++) {
        if (maps[i] != MAP_FAILED && munmap(maps[i], 4096) != 0) return 5;
        snprintf(name, sizeof name, "/steps-share-%d", i);
        shm_unlink(name);
    }
    return 0;
}

/* A loaded child exercises the new requests while every branch remains live. */
static int steps_resources(void) {
    struct rlimit nofile, saved;
    gid_t groups[16];
    if (getrlimit(RLIMIT_NOFILE, &nofile) || setrlimit(RLIMIT_NOFILE, &nofile)
        || getgroups(0, NULL) < 0 || getgroups(16, groups) < 0
        || getrlimit(RLIMIT_FSIZE, &saved)) return 1;
    /* /proc/<pid>/stat is made from the List requests of the process service. */
    char path[40], text[256];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)getpid());
    int stat_fd = open(path, O_RDONLY);
    if (stat_fd < 0 || read(stat_fd, text, sizeof text) <= 0 || close(stat_fd)) return 12;
    struct sigaction ignored = {.sa_handler = SIG_IGN}, previous;
    sigemptyset(&ignored.sa_mask);
    if (sigaction(SIGXFSZ, &ignored, &previous)) return 2;
    int file = open("/tmp/steps-resource-size", O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (file < 0) return 3;
    int result = 0;
    struct rlimit small = {16, saved.rlim_max};
    if (setrlimit(RLIMIT_FSIZE, &small)) result = 4;
    if (!result && (write(file, "abcdefghij", 10) != 10
        || write(file, "klmnopqrst", 10) != 6)) result = 5;
    errno = 0;
    if (!result && (write(file, "x", 1) != -1 || errno != EFBIG)) result = 6;
    errno = 0;
    if (!result && (ftruncate(file, 17) != -1 || errno != EFBIG)) result = 7;
    if (setrlimit(RLIMIT_FSIZE, &saved) || sigaction(SIGXFSZ, &previous, NULL)) result = 8;
    if (close(file) || unlink("/tmp/steps-resource-size")) result = 9;
    if (result) return result;

    int input = open("/bin/procs-child", O_RDONLY);
    if (input < 0) return 10;
    file = open("/tmp/steps-resource-image", O_CREAT | O_TRUNC | O_RDWR, 0755);
    if (file < 0) { close(input); return 11; }
    char bytes[2048];
    ssize_t amount;
    while ((amount = read(input, bytes, sizeof bytes)) > 0) {
        ssize_t copied = 0;
        while (copied < amount) {
            ssize_t written = write(file, bytes + copied, (size_t)(amount - copied));
            if (written <= 0) { result = 12; break; }
            copied += written;
        }
        if (result) break;
    }
    if (amount < 0) result = 13;
    if (close(input) || fchmod(file, 0755)) result = 14;
    if (result) { close(file); unlink("/tmp/steps-resource-image"); return result; }
    if (fcntl(file, F_SETFD, FD_CLOEXEC) || lseek(file, 17, SEEK_SET) != 17
        || unlink("/tmp/steps-resource-image")) { close(file); return 15; }
    char *argv[] = {"procs-child", "exit7", NULL};
    char *envp[] = {NULL};
    fexecve(file, argv, envp);
    close(file);
    return 16;
}

#if FIFO_STEPS
#include "stepfifo.inc"
#endif

static int steps_timers(void);

#if PRIORITY_STEPS
extern int stafeto_steps_level(int level);
extern unsigned long long stafeto_steps_ticks(void);

/* The client at level 30 asks the process service for a limit again and
 * again while two spawners at level 10 (a record may have two loads at once)
 * make loads. An ask is a request that stands in the service's queue behind
 * at most the step that runs and then goes first, because the portions of a
 * load queue at the level of the one who asked, below the client: it takes at
 * most two steps and a round trip (xtask CALL_WAIT_MAX). The service itself
 * runs above every client and keeps the CPU while it has work in its queue,
 * so a client sends only between its busy periods; what the ask measures is
 * the time in the queue. The loads end at once and are given time to be taken
 * apart before the next round. */
extern int stafeto_probe_load_start(int place, int *pid);
extern int stafeto_probe_load_abort(int place, int pid);
#include <semaphore.h>
#define PRIORITY_ROUNDS 12
static sem_t priority_go[2], priority_release[2], priority_ended[2];
static volatile int priority_started[2];
static volatile int priority_stop;
static volatile int priority_failed;

static void *priority_spawner(void *arg) {
    int place = (int)(long)arg;
    if (stafeto_steps_level(10)) {
        priority_failed = 1;
        return NULL;
    }
    for (;;) {
        sem_wait(&priority_go[place]);
        if (priority_stop) return NULL;
        int pid = -1;
        if (stafeto_probe_load_start(place, &pid)) priority_failed = 2;
        priority_started[place] = 1;
        sem_wait(&priority_release[place]);
        if (!priority_failed && stafeto_probe_load_abort(place, pid)) priority_failed = 3;
        sem_post(&priority_ended[place]);
    }
}

static int steps_priority(void) {
    pthread_t spawner[2];
    for (int k = 0; k < 2; k++) {
        if (sem_init(&priority_go[k], 0, 0) || sem_init(&priority_release[k], 0, 0)
            || sem_init(&priority_ended[k], 0, 0))
            return 1;
    }
    if (stafeto_steps_level(30)) return 2;
    /* Let the kernel finish taking apart the processes the earlier probes
     * ended: its portions run at the level of the one who ended them, above
     * the client, and would be counted in its first asks. */
    pause_ms(400);
    for (long k = 0; k < 2; k++) {
        if (pthread_create(&spawner[k], NULL, priority_spawner, (void *)k)) return 3;
    }
    unsigned long long worst = 0;
    unsigned long long asks = 0;
    struct rlimit limit;
    for (int round = 0; round < PRIORITY_ROUNDS && !priority_failed; round++) {
        priority_started[0] = priority_started[1] = 0;
        sem_post(&priority_go[0]);
        sem_post(&priority_go[1]);
        while (!(priority_started[0] && priority_started[1]) && !priority_failed) {
            unsigned long long began = stafeto_steps_ticks();
            if (getrlimit(RLIMIT_NOFILE, &limit)) return 4;
            unsigned long long took = stafeto_steps_ticks() - began;
            if (took > worst) worst = took;
            asks++;
            struct timespec gap = {0, 100000};
            nanosleep(&gap, NULL);
        }
        for (int k = 0; k < 2; k++) sem_post(&priority_release[k]);
        for (int k = 0; k < 2; k++) sem_wait(&priority_ended[k]);
        pause_ms(30);
    }
    priority_stop = 1;
    for (int k = 0; k < 2; k++) {
        sem_post(&priority_go[k]);
        pthread_join(spawner[k], NULL);
    }
    if (priority_failed) return 10 + priority_failed;
    if (stafeto_steps_level(30)) return 7;
    printf("posix-procs: getlimit wait max %llu ticks in %llu asks\n", worst, asks);
    return asks < 12 * 3 ? 8 : 0;
}
#endif

static int steps_run(void) {
    int failed = 0;
    int fd = open("/tmp/probe", O_RDWR);
    unsigned char zeros[STEPS_BRANCHES] = {0};
    if (fd < 0 || pwrite(fd, zeros, sizeof zeros, 0) != (ssize_t)sizeof zeros) return 2;
#if CHANGE_STEPS
    int publication = files_bounds_publish();
    if (publication) {
        printf("posix-procs: steps: bounds: publication gave %d\n", publication);
        return 8;
    }
    /* The operations on names alone, in a table full of names, against a
     * flood of changes and from 112 threads, before the crowd arrives. */
    int volley = names_volley();
    if (volley) {
        printf("posix-procs: steps: the names volley failed %d\n", volley);
        return 6;
    }
#endif
#if CHANGE_STEPS
    int gone = names_gone();
    if (gone) {
        printf("posix-procs: steps: the names gone probe failed %d\n", gone);
        return 6;
    }
#endif
#if CHANGE_STEPS
    int bounds = names_bounds();
    if (bounds) {
        printf("posix-procs: steps: the bounds probe failed %d\n", bounds);
        return 6;
    }
#endif
#if PRIORITY_STEPS
    /* Before the crowd: a record keeps 32 children at most, and the probe
     * needs room for two loads at once. */
    int priority = steps_priority();
    if (priority) {
        printf("posix-procs: steps: the priority probe failed %d errno %d\n", priority, errno);
        return 7;
    }
#endif
    /* The RAM file service with sessions of 1 000 numbers (stafeto-design#578),
     * before the crowd: five children hold 1 000 files each at once. */
    pid_t opener = -1;
    if (steps_spawn(&opener, "stepopen", "0") != 0) return 5;
    reap("a child with 1 000 open files", opener, 0, 0);
    pid_t branches[STEPS_BRANCHES];
    for (int b = 0; b < STEPS_BRANCHES; b++) {
        char index[8];
        snprintf(index, sizeof index, "%d", b);
        int e = steps_spawn(&branches[b], "branch", index);
        if (e != 0) {
            printf("posix-procs: steps: branch %d gave %d (%s)\n", b, e, strerror(e));
            return 3;
        }
    }
    int timer_steps = steps_timers();
    if (timer_steps) {
        printf("posix-procs: steps: timers failed %d errno %d\n", timer_steps, errno);
        return 9;
    } else {
        puts("posix-procs: timer steps ok");
    }
    /* The probe's own children, up to the 31 it may keep beside the one
     * that comes and goes (the service allows 32 to a process). */
    int own = STEPS_BRANCHES < 7 ? 0 : 31 - STEPS_BRANCHES;
    for (int i = 0; i < own; i++) {
        pid_t pid;
        if (steps_spawn(&pid, "armed", "0") != 0) return 3;
    }
    for (int turns = 0;; turns++) {
        unsigned char stamps[STEPS_BRANCHES] = {0};
        int ready = pread(fd, stamps, sizeof stamps, 0) == (ssize_t)sizeof stamps;
        for (int b = 0; ready && b < STEPS_BRANCHES; b++) ready = stamps[b] == 1;
        if (ready) break;
        if (turns > 6000) {
            printf("posix-procs: steps: the branches did not finish\n");
            return 4;
        }
        pause_ms(10);
    }
    printf("posix-procs: steps %d children live\n", STEPS_BRANCHES * (STEPS_LEAVES + 1) + own);
    int locks = steps_locks();
    if (locks) {
        printf("posix-procs: steps: locks failed %d errno %d\n", locks, errno);
        failed++;
    }
    pid_t resource_child = -1;
    int resource_status = 0;
    if (steps_spawn(&resource_child, "stepresources", "0") != 0
        || waitpid(resource_child, &resource_status, 0) != resource_child
        || !WIFEXITED(resource_status) || WEXITSTATUS(resource_status) != 7) {
        printf("posix-procs: steps: resources failed status %d errno %d\n", resource_status, errno);
        failed++;
    } else {
        puts("posix-procs: resource and descriptor exec steps ok");
    }
    pid_t share_child = -1;
    int share_status = 0;
    if (steps_spawn(&share_child, "stepshare", "0") != 0
        || waitpid(share_child, &share_status, 0) != share_child
        || !WIFEXITED(share_status) || WEXITSTATUS(share_status) != 64) {
        printf("posix-procs: steps: shared memory failed status %d errno %d\n", share_status, errno);
        failed++;
    } else {
        puts("posix-procs: shared memory steps ok");
    }
#if FIFO_STEPS
    pid_t fifo_child = -1;
    if (steps_spawn(&fifo_child, "stepfifo", "0") != 0) return 8;
    reap("a child of FIFO among the crowd", fifo_child, 0, 0);
#endif
#if CHANGE_STEPS
    /* The change jobs of the RAM file service among the crowd: every
     * method of the family, and the cancel of a rename in flight. */
    int change = files_change_stages();
    if (change) {
        printf("posix-procs: steps: Change stages failed %d\n", change);
        failed++;
    }
    /* Identity sessions cloned and closed before the exec steps: the ends
     * they leave in the channel are taken by the thread of the process
     * service's ends, so the exec steps stay as long as with one. */
    if (files_closed_sessions(STEPS_SESSIONS) != 0) {
        printf("posix-procs: steps: closing %d sessions failed\n", STEPS_SESSIONS);
        failed++;
    }
#endif
    /* kill(-1) in a loop: signal 0 and a signal that is ignored by default. */
    for (int i = 0; i < 20; i++) {
        if (kill(-1, 0) != 0 || kill(-1, SIGCHLD) != 0) {
            printf("posix-procs: steps: kill(-1) gave %s\n", strerror(errno));
            failed++;
            break;
        }
    }
    /* spawn, exec and the end of a child, among the crowd. */
    for (int i = 0; i < 5; i++) {
        pid_t pid = -1;
        if (steps_spawn(&pid, "exit7", "0") != 0) return 5;
        reap("a child among the crowd", pid, 7, 0);
        char *exec_argv[] = {"procs-child", "execto", "/bin/procs-child", "exit7", NULL};
        char *envp[] = {NULL};
        if (posix_spawn(&pid, "/bin/procs-child", NULL, NULL, exec_argv, envp) != 0) return 5;
        reap("a child that execs among the crowd", pid, 7, 0);
    }
    /* fork among the crowd, from a child (a program init started cannot
     * fork): ForkStart, the loader's copy and ForkCommit. */
    pid_t forker = -1;
    if (steps_spawn(&forker, "stepfork", "0") != 0) return 5;
    reap("a child that forks among the crowd", forker, 0, 0);
    /* The same with the map full: the loader meets every region it can. */
    pid_t filler = -1;
    if (steps_spawn(&filler, "stepforkmany", "0") != 0) return 5;
    reap("a child that forks with a full map", filler, 0, 0);
    /* Volleys: SIGUSR1 to the crowd arms every identity session. A change
     * of the credentials moves their generation, and the clock service
     * asks the process service who the caller is again (Vouch) when
     * clock_settime comes: nothing drains the channel before it. */
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) failed++;
    for (int volley = 0; volley < 5; volley++) {
        pause_ms(1000);
        if (kill(-1, SIGUSR1) != 0) failed++;
        pause_ms(1000);
        if (seteuid(65534) != 0 || seteuid(0) != 0 || clock_settime(CLOCK_REALTIME, &now) != 0)
            failed++;
    }
    /* The ends of all of them wait in the identity channel for the next
     * call that drains it. */
    kill(-1, SIGKILL);
    pid_t last = -1;
    if (steps_spawn(&last, "exit7", "0") != 0) return 7;
    reap("a spawn after the ends", last, 7, 0);
    for (int b = 0; b < STEPS_BRANCHES; b++) {
        int status;
        waitpid(branches[b], &status, 0);
    }
    /* The pipe service's steps (5e), once the crowd's quota is back in the
     * pool: the role forks seventeen children. */
    pid_t piper = -1;
    if (steps_spawn(&piper, "steppipes", "0") != 0) return 8;
    reap("a child of pipes", piper, 0, 0);
#if SHARE_STEPS
    /* 64 asks for one shared object wait in the process service, are
     * answered by the Put in batches, and are let go with their ends. */
    pid_t waiters = -1;
    if (steps_spawn(&waiters, "stepwaiters", "0") != 0) return 9;
    reap("a child of waiters", waiters, 0, 0);
    printf("posix-procs: shared waiters steps ok\n");
#endif
    pause_ms(300);
    failed += failures;
    printf("posix-procs: steps %s\n", failed ? "failed" : "done");
    return failed;
}

/* The layer's memory map (5d): the regions it keeps handles of, three
 * words each (address, pages, access: 1 R, 3 RW, 5 RX). */
#define MAP_MAX 128
#define PAGE 4096ull
static unsigned long long regions[3 * MAP_MAX];

static size_t map_read(void) {
    size_t n = stafeto_probe_memory_map(regions, MAP_MAX);
    return n > MAP_MAX ? MAP_MAX : n;
}

static unsigned long long map_pages(size_t n) {
    unsigned long long pages = 0;
    for (size_t i = 0; i < n; i++) pages += regions[3 * i + 1];
    return pages;
}

/* Three mappings of 320 KiB add three pieces, each an object of its own of
 * the pages asked for, RW, in the layer's room, and the bytes charged to
 * the process grow by at least those pages. */
static int map_growth(const char *who) {
    size_t before = map_read();
    unsigned long long pages = map_pages(before), used = stafeto_probe_memory_used();
    void *held[3];
    for (int i = 0; i < 3; i++) {
        held[i] = mmap(NULL, 320 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (held[i] == MAP_FAILED) {
            printf("posix-procs: %s: mmap of 192 KiB gave %d\n", who, errno);
            return 1;
        }
    }
    size_t after = map_read();
    unsigned long long grown = map_pages(after) - pages, charged = stafeto_probe_memory_used() - used;
    if (after != before + 3) {
        printf("posix-procs: %s: %d regions before, %d after three growths\n", who, (int)before,
               (int)after);
        return 2;
    }
    /* Each held mapping is a piece of its own, 80 pages, RW, in the room. */
    for (int k = 0; k < 3; k++) {
        int found = 0;
        for (size_t i = 0; i < after; i++) {
            unsigned long long at = regions[3 * i];
            if (at == (unsigned long long)(uintptr_t)held[k] && regions[3 * i + 1] == 80 &&
                regions[3 * i + 2] == 3 && at >= 0x10000000ull && at < 0x20000000ull)
                found = 1;
        }
        if (!found) {
            printf("posix-procs: %s: the mapping %d at %p is no piece of 80 pages RW\n", who, k, held[k]);
            return 3;
        }
    }
    if (charged < grown * PAGE || charged > (grown + 16) * PAGE) {
        printf("posix-procs: %s: the map grew %llu pages, the process is charged %llu bytes\n", who,
               grown, charged);
        return 4;
    }
    for (int i = 0; i < 3; i++) munmap(held[i], 320 * 1024);
    return 0;
}

/* What a program from a file starts with: its segments (code RX and data
 * RW below the layer's addresses), its stack and its start area, all of
 * them in the map, none past the loader's region or with no pages, and
 * no more pages than the process is charged for. The stack is 1 MiB, of
 * which the top 64 KiB have their frames at the start: the pages below take
 * theirs at the first touch and are no part of the charge. */
static int map_start(void) {
    size_t n = map_read();
    int code = 0, data = 0, stack = 0, area = 0;
    unsigned long long untouched = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned long long at = regions[3 * i], pages = regions[3 * i + 1], access = regions[3 * i + 2];
        if (pages == 0 || at % PAGE != 0 || (access != 1 && access != 3 && access != 5)) return 1;
        if (at + pages * PAGE > 0x0001000000000000ull - 0x1000000ull) return 2;
        if (at < 0x2000000ull && access == 5) code++;
        if (at < 0x2000000ull && access == 3) data++;
        if (at == 0x100000000ull - 1024 * 1024 && pages == 256 && access == 3) {
            stack++;
            untouched = pages - 16;
        }
        if (at == 0xF0000000ull && access == 3) area++;
    }
    if (code != 1 || data != 1 || stack != 1 || area != 1) {
        printf("posix-procs: the start map has %d code, %d data, %d stack, %d area of %d\n", code,
               data, stack, area, (int)n);
        return 3;
    }
    if ((map_pages(n) - untouched) * PAGE > stafeto_probe_memory_used()) return 4;
    printf("posix-procs: memory map %d regions %llu pages\n", (int)n, map_pages(n));
    return 0;
}


/* Stage forks (5d): a bare child of fork's copy runs on the copy with
 * nothing of the layer bound, and says what it saw by its exit status. */
static volatile int bare_data = 1234;
static volatile int bare_later;
static volatile int *bare_heap;
/* 512 KiB, past the 64 KiB pieces of the probes' loader: its copy maps the
 * parent's object at offsets into it. */
#define BARE_BIG (512 * 1024 / sizeof(unsigned))
static volatile unsigned *bare_big;

/* The child of `fork_bare`: the parent's .data, heap and stack as they
 * were at the fork, its own copies of them, a page that ignores what the
 * parent ignores from its start (the group's SIGUSR2 of the window never
 * waited there), and none of the parent's writes after the fork. */
static int bare_child(void *arg) {
    volatile int *stack = arg;
    int bad = 0;
    if (bare_data != 5678) bad |= 1;
    if (bare_heap[0] != 0x5a5a || bare_heap[1023] != 0x6b6b) bad |= 2;
    if (*stack != 77) bad |= 4;
    for (unsigned i = 0; i < BARE_BIG; i++)
        if (bare_big[i] != i * 2654435761u) {
            bad |= 128;
            break;
        }
    bare_data = 1;
    bare_heap[0] = 2;
    *stack = 3;
    if (bare_data != 1 || bare_heap[0] != 2 || *stack != 3) bad |= 8;
    unsigned long long usr2 = 1ull << (SIGUSR2 - 1);
    if (!(stafeto_probe_page(1) & usr2)) bad |= 16;
    if (stafeto_probe_page(0) & usr2) bad |= 32;
    for (int i = 0; i < 100; i++) {
        if (bare_later != 0) bad |= 64;
        stafeto_probe_yield();
    }
    return bad;
}

/* The window of `fork_bare`: SIGUSR2 to the group, the child's record
 * among it while it loads. */
static void bare_window(void) { kill(0, SIGUSR2); }

static int bare_park(void *arg) {
    (void)arg;
    stafeto_probe_park();
    return 1;
}

/* Role forkbare: a bare fork in a group of its own, which ignores
 * SIGUSR2. */
static int fork_bare(void) {
    expect("setpgid of forkbare", setpgid(0, 0), 0);
    signal(SIGUSR2, SIG_IGN);
    bare_heap = malloc(4096 * sizeof(int));
    bare_big = malloc(BARE_BIG * sizeof(unsigned));
    for (unsigned i = 0; i < BARE_BIG; i++) bare_big[i] = i * 2654435761u;
    volatile int stack = 77;
    bare_data = 5678;
    bare_heap[0] = 0x5a5a;
    bare_heap[1023] = 0x6b6b;
    int pid = stafeto_probe_fork_bare(bare_child, (void *)&stack, bare_window);
    if (pid <= 0) {
        printf("posix-procs: a bare fork gave %d\n", pid);
        return 1;
    }
    bare_later = 1;
    /* The loader unmapped every piece of the parent's objects. */
    expect("the mappings of the parent's objects", (int)stafeto_probe_map_mappings(), 1);
    int status = -1;
    expect("waitpid of the bare child", waitpid(pid, &status, 0), pid);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("posix-procs: the bare child ended with status %#x\n", status);
        failures++;
    }
    expect("the parent's .data", bare_data, 5678);
    expect("the parent's heap", bare_heap[0], 0x5a5a);
    expect("the parent's stack", stack, 77);
    /* 32 children of the record at once; the 33rd is EAGAIN. */
    int pids[32], live = 0;
    for (; live < 32; live++) {
        pids[live] = stafeto_probe_fork_bare(bare_park, NULL, NULL);
        if (pids[live] <= 0) {
            printf("posix-procs: bare child %d of 32 gave %d\n", live + 1, pids[live]);
            failures++;
            break;
        }
    }
    if (live == 32) expect("a 33rd bare child", stafeto_probe_fork_bare(bare_park, NULL, NULL), -EAGAIN);
    for (int i = 0; i < live; i++) kill(pids[i], SIGKILL);
    for (int i = 0; i < live; i++) reap("one of 32 bare children", pids[i], 0, SIGKILL);
    /* A load of ForkStart that never got its copy: SpawnCommit takes no
     * child of ForkStart, ForkCommit no child whose copy is not ready,
     * and ForkAbort leaves no zombie. */
    int aborted = -1;
    expect("ForkCommit before the copy", stafeto_probe_fork_abort(&aborted), 0);
    expect("a wait for the aborted fork", waitpid(aborted, NULL, WNOHANG), -1);
    expect("its errno", errno, ECHILD);
    if (failures == 0) printf("posix-procs: a bare fork copied the parent\n");
    return failures;
}

/* Role forkpool, while a sleeper of its parent's lives, run as user 65534: 29 bare children
 * take what the process service's pool has for a user (33 quotas of the probe's, tests/init's
 * table, less the 2 that stay for user 0, #719), and the 30th fork, which the service's limit
 * of children would take, is ENOMEM. */
static int fork_pool(void) {
    int pids[29], live = 0;
    for (; live < 29; live++) {
        pids[live] = stafeto_probe_fork_bare(bare_park, NULL, NULL);
        if (pids[live] <= 0) {
            printf("posix-procs: bare child %d of 29 gave %d\n", live + 1, pids[live]);
            failures++;
            break;
        }
    }
    if (live == 29) expect("a fork past the pool", stafeto_probe_fork_bare(bare_park, NULL, NULL), -ENOMEM);
    for (int i = 0; i < live; i++) kill(pids[i], SIGKILL);
    for (int i = 0; i < live; i++) reap("one of 29 bare children", pids[i], 0, SIGKILL);
    return failures;
}


/* Role forkfull: fork with the layer bound in the child (5d). */
static volatile int full_data = 1234;
static volatile int ints, usr1s, alrms;
static void count_int(int signal) { (void)signal; ints++; }
static void count_usr1(int signal) { (void)signal; usr1s++; }
static void count_alrm(int signal) { (void)signal; alrms++; }
static void full_window(void) { kill(0, SIGINT); }
static void *full_thread(void *arg) { return (char *)arg + 1; }

/* The order of pthread_atfork's handlers: prepare in the opposite order of
 * their establishment, parent and child in it. */
static char order[16];
static int order_len;
static void note(char c) {
    if (order_len < (int)sizeof order - 1) order[order_len++] = c;
}
static void prepare_a(void) { note('A'); }
static void prepare_b(void) { note('B'); }
static void parent_a(void) { note('a'); }
static void parent_b(void) { note('b'); }
static void child_a(void) { note('1'); }
static void child_b(void) { note('2'); }

/* What the child checks before it execs /bin/ls; the count of failures. */
static int full_child(pid_t parent, int fd, int cloexec, int clofork, volatile int *stack) {
    expect("getppid in the child", getppid(), parent);
    expect("the child's own PID", getpid() != parent, 1);
    expect("the handlers' order in the child", strcmp(order, "BA12"), 0);
    expect("the parent's .data", full_data, 5678);
    expect("the parent's stack", *stack, 77);
    full_data = 1;
    *stack = 3;
    sigset_t mask, pending;
    sigprocmask(SIG_BLOCK, NULL, &mask);
    expect("the mask holds SIGUSR1", sigismember(&mask, SIGUSR1), 1);
    expect("the mask holds SIGHUP", sigismember(&mask, SIGHUP), 1);
    sigpending(&pending);
    expect("no pending SIGUSR1 in the child", sigismember(&pending, SIGUSR1), 0);
    struct sigaction action;
    sigaction(SIGUSR1, NULL, &action);
    expect("a caught SIGUSR1 stays caught", action.sa_handler == count_usr1, 1);
    sigaction(SIGUSR2, NULL, &action);
    expect("an ignored SIGUSR2 stays ignored", action.sa_handler == SIG_IGN, 1);
    expect("the group's SIGINT of the window in the child", ints, 1);
    char bytes[16];
    expect("a read of the shared description", (int)read(fd, bytes, 10), 10);
    struct stat st;
    expect("FD_CLOEXEC stays open", fstat(cloexec, &st), 0);
    expect("FD_CLOFORK is closed", fstat(clofork, &st) == -1 ? errno : 0, EBADF);
    /* The child's table has the number of FD_CLOFORK free: the lowest. */
    int motd = open("/etc/motd", O_RDONLY);
    expect("an open in the child takes FD_CLOFORK's number", motd, clofork);
    expect("an open in the child", motd >= 0 && read(motd, bytes, 7) == 7 &&
                                         memcmp(bytes, "stafeto", 7) == 0, 1);
    close(motd);
    struct timespec now;
    expect("CLOCK_REALTIME in the child", clock_gettime(CLOCK_REALTIME, &now), 0);
    expect("CLOCK_MONOTONIC in the child", clock_gettime(CLOCK_MONOTONIC, &now), 0);
    pause_ms(5);
    pthread_t thread;
    void *back = NULL;
    expect("pthread_create in the child", pthread_create(&thread, NULL, full_thread, (void *)41), 0);
    expect("pthread_join in the child", pthread_join(thread, &back), 0);
    expect("the thread's value", back == (void *)42, 1);
    size_t grow = 1024 * 1024;
    char *more = malloc(grow);
    expect("1 MiB more heap in the child", more != NULL, 1);
    if (more) {
        printf("posix-procs: fork child malloc memory: %llu pages, quota %llu pages\n",
               stafeto_probe_memory_used() / 4096, stafeto_probe_memory_quota() / 4096);
        memset(more, 0x5a, grow);
        free(more);
    }
    expect("kill of the parent", kill(parent, SIGALRM), 0);
    /* A grandchild. */
    fflush(stdout);
    pid_t grandchild = fork();
    if (grandchild == 0) _exit(getppid() == getpid() ? 1 : 7);
    int status = -1;
    expect("waitpid of the grandchild", waitpid(grandchild, &status, 0), grandchild);
    expect("the grandchild's status", WIFEXITED(status) ? WEXITSTATUS(status) : -1, 7);
    return failures;
}

static int fork_full(void) {
    expect("setpgid of forkfull", setpgid(0, 0), 0);
    pid_t me = getpid();
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = count_int;
    sigaction(SIGINT, &action, NULL);
    action.sa_handler = count_usr1;
    sigaction(SIGUSR1, &action, NULL);
    /* The child's SIGALRM comes while the parent waits for it. */
    action.sa_handler = count_alrm;
    action.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &action, NULL);
    signal(SIGUSR2, SIG_IGN);
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    sigaddset(&block, SIGHUP);
    sigprocmask(SIG_BLOCK, &block, NULL);
    raise(SIGUSR1);
    pthread_atfork(prepare_a, parent_a, child_a);
    pthread_atfork(prepare_b, parent_b, child_b);
    int fd = open("/etc/motd", O_RDONLY);
    char bytes[4];
    expect("a read before the fork", (int)read(fd, bytes, 3), 3);
    int cloexec = open("/etc/motd", O_RDONLY | O_CLOEXEC);
    int clofork = open("/etc/motd", O_RDONLY | O_CLOFORK);
    int dupfork = fcntl(fd, F_DUPFD_CLOFORK, 0);
    expect("F_GETFD of O_CLOFORK", fcntl(clofork, F_GETFD), FD_CLOFORK);
    expect("F_SETFD of FD_CLOFORK", fcntl(dupfork, F_SETFD, FD_CLOFORK | FD_CLOEXEC), 0);
    expect("F_GETFD of F_SETFD", fcntl(dupfork, F_GETFD), FD_CLOFORK | FD_CLOEXEC);
    volatile int stack = 77;
    full_data = 5678;
    stafeto_probe_fork_window(full_window);
    fflush(stdout);
    pid_t pid = fork();
    stafeto_probe_fork_window(NULL);
    if (pid == 0) {
        if (full_child(me, fd, cloexec, clofork, &stack) != 0) _exit(1);
        printf("posix-procs: a forked child execs ls\n");
        fflush(stdout);
        char *ls[] = {"ls", "/etc", NULL};
        char *env[] = {"PATH=/bin", NULL};
        execve("/bin/ls", ls, env);
        _exit(100 + errno);
    }
    if (pid < 0) {
        printf("posix-procs: fork gave %d (%s)\n", errno, strerror(errno));
        return 1;
    }
    expect("the handlers' order in the parent", strcmp(order, "BAab"), 0);
    expect("the group's SIGINT of the window in the parent", ints, 1);
    int status = -1;
    expect("waitpid of the forked child", waitpid(pid, &status, 0), pid);
    expect("the forked child's ls", WIFEXITED(status) ? WEXITSTATUS(status) : -1, 0);
    expect("the shared offset", (int)lseek(fd, 0, SEEK_CUR), 13);
    expect("the child's SIGALRM", alrms, 1);
    expect("the parent's .data after the child", full_data, 5678);
    expect("the parent's stack after the child", stack, 77);
    sigset_t pending;
    sigpending(&pending);
    expect("the parent's pending SIGUSR1", sigismember(&pending, SIGUSR1), 1);
    /* vfork is fork. */
    fflush(stdout);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    pid_t v = vfork();
#pragma clang diagnostic pop
    if (v == 0) _exit(5);
    expect("waitpid of a vfork child", waitpid(v, &status, 0), v);
    expect("the vfork child's status", WIFEXITED(status) ? WEXITSTATUS(status) : -1, 5);
    if (failures == 0) printf("posix-procs: fork with the layer bound\n");
    return failures;
}


/* Role forkthreads: fork from a parent with six more threads, at its
 * level under FIFO, so each yields after a turn, which mallocs with no
 * lock of its own, execs a file without execute permission, and
 * churn the heap under a mutex, open and close files, make and join
 * threads, and hold the layer's locks of the heap, the files and a bucket
 * of the table of waits in turn. Each fork stops them all: in its window
 * (between Go and ForkCommit) none of them moves `ticks`. The child has
 * one thread, mallocs, opens a file and takes the mutex, whose
 * pthread_atfork handlers make it the forking thread's. */
static volatile int churn_stop;
static unsigned long ticks;
static pthread_mutex_t churn_mutex = PTHREAD_MUTEX_INITIALIZER;
static int moved_in_window;
static unsigned churn_exec_completed;
static int churn_exec_error;
static void tick(void) { __atomic_fetch_add(&ticks, 1, __ATOMIC_SEQ_CST); }
static void lock_churn(void) { pthread_mutex_lock(&churn_mutex); }
static void unlock_churn(void) { pthread_mutex_unlock(&churn_mutex); }

static void *churn_heap(void *arg) {
    (void)arg;
    for (unsigned n = 0; !churn_stop; n++) {
        pthread_mutex_lock(&churn_mutex);
        char *p = malloc(64 + n % 8192);
        if (p) memset(p, 1, 64);
        free(p);
        pthread_mutex_unlock(&churn_mutex);
        tick();
        sched_yield();
    }
    return NULL;
}

/* malloc and free with no lock of the probe's: relibc's allocator's own
 * lock is the forking thread's through its handlers. */
static void *churn_malloc(void *arg) {
    (void)arg;
    for (unsigned n = 0; !churn_stop; n++) {
        free(malloc(16 + n % 300000));
        if (n % 64 == 0) {
            tick();
            sched_yield();
        }
    }
    return NULL;
}

static void *churn_files(void *arg) {
    (void)arg;
    while (!churn_stop) {
        int fd = open("/etc/motd", O_RDONLY);
        char b[4];
        if (fd >= 0) {
            read(fd, b, sizeof b);
            close(fd);
        }
        tick();
        sched_yield();
    }
    return NULL;
}

/* exec of a file without execute permission: each stops the process, fails and
 * resumes it, between the stops of the forks. */
static void *churn_exec(void *arg) {
    (void)arg;
    char *argv[] = {"data", NULL};
    char *env[] = {NULL};
    while (!churn_stop) {
        int returned = execve("/bin/data", argv, env);
        int error = errno;
        if (returned != -1 || error != EACCES) {
            if (!churn_exec_error) churn_exec_error = error ? error : EINVAL;
        } else {
            churn_exec_completed++;
        }
        tick();
        sched_yield();
    }
    return NULL;
}

static void *short_thread(void *arg) {
    tick();
    return arg;
}

static void *churn_threads(void *arg) {
    (void)arg;
    while (!churn_stop) {
        pthread_t t;
        if (pthread_create(&t, NULL, short_thread, NULL) == 0) pthread_join(t, NULL);
        tick();
        sched_yield();
    }
    return NULL;
}

static void *hold_locks(void *arg) {
    (void)arg;
    for (int which = 0; !churn_stop; which = (which + 1) % 3) {
        stafeto_probe_hold(which, 2000);
        tick();
        pause_ms(1);
    }
    return NULL;
}

static void threads_window(void) {
    unsigned long before = __atomic_load_n(&ticks, __ATOMIC_SEQ_CST);
    pause_ms(3);
    if (__atomic_load_n(&ticks, __ATOMIC_SEQ_CST) != before) moved_in_window++;
}

/* Test-only breadcrumbs: fixed stack, no stdio/allocator calls, and no
 * errno change. The fork result is traced only after fork has returned. */
static char *fork_trace_literal(char *at, const char *text) {
    while (*text) *at++ = *text++;
    return at;
}

static char *fork_trace_number(char *at, long long value) {
    char digits[20];
    unsigned n = 0;
    unsigned long long number;
    if (value < 0) {
        *at++ = '-';
        number = 0ull - (unsigned long long)value;
    } else number = (unsigned long long)value;
    do {
        digits[n++] = (char)('0' + number % 10);
        number /= 10;
    } while (number);
    while (n) *at++ = digits[--n];
    return at;
}

static void fork_trace(const char *stage, int iteration, long long value) {
    int saved_errno = errno;
    char line[160];
    char *at = fork_trace_literal(line, "posix-procs: fork trace ");
    at = fork_trace_literal(at, stage);
    at = fork_trace_literal(at, " iteration ");
    at = fork_trace_number(at, iteration);
    at = fork_trace_literal(at, " value ");
    at = fork_trace_number(at, value);
    *at++ = '\n';
    (void)write(STDOUT_FILENO, line, (size_t)(at - line));
    errno = saved_errno;
}

static int threads_child(const char *kept) {
    fork_trace("child-entry", -1, 0);
    int bad = 0;
    if (stafeto_probe_threads() != 1) bad |= 1;
    char *p = malloc(256 * 1024);
    if (!p) bad |= 2;
    else {
        memset(p, 7, 256 * 1024);
        free(p);
    }
    fork_trace("child-heap-done", -1, bad);
    int fd = open("/etc/motd", O_RDONLY);
    char b[7];
    if (fd < 0 || read(fd, b, 7) != 7 || memcmp(b, "stafeto", 7) != 0) bad |= 4;
    close(fd);
    fork_trace("child-file-done", -1, bad);
    if (pthread_mutex_lock(&churn_mutex) != 0 || pthread_mutex_unlock(&churn_mutex) != 0) bad |= 8;
    fork_trace("child-mutex-done", -1, bad);
    if (strcmp(kept, "kept") != 0) bad |= 16;
    /* relibc's table of threads holds the child's one: a thread comes
     * and goes. */
    pthread_t t;
    void *back = NULL;
    fork_trace("child-create-before", -1, bad);
    int created = pthread_create(&t, NULL, full_thread, (void *)41);
    fork_trace("child-create-return", -1, created);
    if (created != 0) bad |= 32;
    else {
        fork_trace("child-join-before", -1, bad);
        int joined = pthread_join(t, &back);
        fork_trace("child-join-return", -1, joined);
        if (joined != 0 || back != (void *)42) bad |= 32;
    }
    fork_trace("child-thread-done", -1, bad);
    fork_trace("child-exit", -1, bad);
    return bad;
}

static int fork_threads(void) {
    fork_trace("role-entry", -1, 0);
    churn_exec_completed = 0;
    churn_exec_error = 0;
    pthread_atfork(lock_churn, unlock_churn, unlock_churn);
    char *kept = strdup("kept");
    pthread_t t[6];
    void *(*bodies[6])(void *) = {churn_heap,    churn_malloc, churn_files,
                                  churn_threads, hold_locks,   churn_exec};
    for (int i = 0; i < 6; i++) {
        expect("a churning thread", pthread_create(&t[i], NULL, bodies[i], NULL), 0);
    }
    fork_trace("six-workers-ready", -1, 6);
    pause_ms(20);
    stafeto_probe_fork_window(threads_window);
    int forks = 0;
    for (; forks < 40; forks++) {
        fflush(stdout);
        fork_trace("single-fork-before", forks, 0);
        pid_t pid = fork();
        if (pid == 0) _exit(threads_child(kept));
        fork_trace("single-fork-return", forks, pid);
        if (pid < 0) {
            printf("posix-procs: fork %d of a multithreaded parent gave %d\n", forks, errno);
            failures++;
            break;
        }
        int status = -1;
        fork_trace("single-wait-before", forks, pid);
        pid_t waited = waitpid(pid, &status, 0);
        fork_trace("single-wait-return", forks, waited);
        fork_trace("single-wait-status", forks, status);
        if (waited != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            printf("posix-procs: the child of fork %d ended with status %#x\n", forks, status);
            failures++;
            break;
        }
    }
    stafeto_probe_fork_window(NULL);
    /* Two forks one after the other with no wait between: a thread the
     * first stop parked parks again for the second. */
    for (int i = 0; i < 20 && failures == 0; i++) {
        fflush(stdout);
        fork_trace("pair-a-fork-before", i, 0);
        pid_t a = fork();
        if (a == 0) _exit(0);
        fork_trace("pair-a-fork-return", i, a);
        fork_trace("pair-b-fork-before", i, 0);
        pid_t b = fork();
        if (b == 0) _exit(0);
        {
            int err = errno;
            fork_trace("pair-b-fork-return", i, b);
            if (a < 0 || b < 0) {
                /* Where the refused fork stopped, and the process service's
                 * counts of refused starts by reason. */
                unsigned long long where = stafeto_probe_fork_refusal();
                unsigned long long refused[10] = {0};
                unsigned long counted = stafeto_probe_start_refusals(refused, 10);
                printf("posix-procs: pair %d forks gave %d and %d, errno %d; step %llu, clone step %llu, status %llu; refused starts (children, loaders, label, generations, pool, create, piece, user, user loaders, user pool) of %lu:",
                       i, (int)a, (int)b, err, where & 0xff, (where >> 8) & 0xff, where >> 16, counted);
                for (unsigned long k = 0; k < counted; k++) printf(" %llu", refused[k]);
                printf("\n");
            }
        }
        fork_trace("pair-a-wait-before", i, a);
        reap("the first of a pair of forks", a, 0, 0);
        fork_trace("pair-a-wait-done", i, failures);
        fork_trace("pair-b-wait-before", i, b);
        reap("the second of a pair of forks", b, 0, 0);
        fork_trace("pair-b-wait-done", i, failures);
    }
    churn_stop = 1;
    fork_trace("workers-stop", -1, 1);
    int exec_joined = 0;
    for (int i = 0; i < 6; i++) {
        fork_trace("worker-join-before", i, 0);
        int joined = pthread_join(t[i], NULL);
        fork_trace("worker-join-return", i, joined);
        expect("join a churning thread", joined, 0);
        if (i == 5 && joined == 0) exec_joined = 1;
    }
    if (exec_joined) {
        fork_trace("failed-exec-completed", -1, churn_exec_completed);
        fork_trace("failed-exec-error", -1, churn_exec_error);
        expect("failed exec error", churn_exec_error, 0);
        expect("failed exec completed during forks", churn_exec_completed > 0, 1);
    }
    expect("threads that moved in a fork's window", moved_in_window, 0);
    if (failures == 0) printf("posix-procs: %d forks of a parent with six threads\n", forks);
    return failures;
}

/* Role execmaking: an exec while another thread makes threads, which
 * start in the window of the exec and park there. */
static int exec_making(void) {
    pthread_t t;
    expect("the maker", pthread_create(&t, NULL, churn_threads, NULL), 0);
    pause_ms(10);
    char *next[] = {"procs-child", "exit7", NULL};
    char *env[] = {NULL};
    execve("/bin/procs-child", next, env);
    return 100 + errno;
}


/* Role forkthread: a fork from a thread other than the main one. The
 * child keeps the caller's place and number, has that one thread, opens
 * a file and forks a grandchild of its own. */
/* Threads with stacks of 512 KiB stay alive while another thread forks. Their stacks are lazy
 * objects, and the child has them whole at the same addresses (POSIX: a replica of the address
 * space): it reads what a sibling left on its stack, the pages in use cost the child a page each
 * and the parent nothing, and a child that goes deeper than the parent did takes frames of its
 * own (kernel decision lazy, stafeto#1083; docs/posix-coverage.md). */
static volatile int park_forever_go;
static char *volatile idle_stack_address;
static void *park_until_go(void *arg) {
    (void)arg;
    volatile char here[64];
    here[0] = 42;
    idle_stack_address = (char *)here;
    while (!park_forever_go) pause_ms(5);
    return (void *)(long)(here[0] != 42);
}
static volatile int deep_signal_seen;
/* A handler with a frame of 64 KiB, on the stack the child has gone deep on. */
static void deep_handler(int signal) {
    (void)signal;
    volatile char frame[64 * 1024];
    for (unsigned i = 0; i < sizeof frame; i += 4096) frame[i] = 7;
    deep_signal_seen = frame[0] == 7 && frame[60 * 1024] == 7;
}

static void *fork_from_thread(void *arg) {
    (void)arg;
    pid_t parent = getpid();
    /* The thread's stack is a lazy object (kernel decision lazy): 300 KiB of
     * it, past the top 64 KiB that has its frames from the start, takes them
     * at these writes, and the child has them as the parent left them. */
    volatile char stack_bytes[300 * 1024];
    for (unsigned i = 0; i < sizeof stack_bytes; i += 4096) stack_bytes[i + 100] = (char)(i / 4096 + 1);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int bad = 0;
        /* The stack of a sibling thread is memory of the child. */
        if (*idle_stack_address != 42) bad |= 16;
        /* The child goes deeper than the parent did: a frame of 400 KiB under
         * the 300 KiB the parent used, and a signal handler's frame under it. */
        struct sigaction deep;
        memset(&deep, 0, sizeof deep);
        deep.sa_handler = deep_handler;
        sigemptyset(&deep.sa_mask);
        if (sigaction(SIGUSR1, &deep, NULL) != 0) bad |= 32;
        volatile char below[400 * 1024];
        for (unsigned i = 0; i < sizeof below; i += 4096) below[i] = 1;
        raise(SIGUSR1);
        if (!deep_signal_seen || below[0] != 1 || below[sizeof below - 1 - 4095] != 1) bad |= 64;
        for (unsigned i = 0; i < sizeof stack_bytes; i += 4096)
            if (stack_bytes[i + 100] != (char)(i / 4096 + 1)) bad |= 8;
        if (stafeto_probe_threads() != 1 || getppid() != parent) bad |= 1;
        int fd = open("/etc/motd", O_RDONLY);
        char b[7];
        if (fd < 0 || read(fd, b, 7) != 7) bad |= 2;
        pid_t grandchild = fork();
        if (grandchild == 0) _exit(9);
        int status = -1;
        if (waitpid(grandchild, &status, 0) != grandchild || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 9)
            bad |= 4;
        _exit(bad ? bad : 9);
    }
    int status = -1;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) return (void *)1;
    return (void *)(long)(WIFEXITED(status) ? WEXITSTATUS(status) : 100);
}

static volatile int quota_spent;
static void *touch_stack_thread(void *arg) {
    (void)arg;
    /* Touch the pages of a stack of 3 MiB one by one until 8 pages of the quota are left. */
    volatile char frame[3u << 20];
    for (unsigned i = 0; i < sizeof frame; i += 4096) {
        if (stafeto_probe_memory_quota() - stafeto_probe_memory_used() <= 8 * 4096ULL) break;
        frame[i] = 1;
    }
    quota_spent = 1;
    while (!park_forever_go) pause_ms(5);
    return (void *)(long)(frame[0] != 1);
}

/* Role forkquota: a fork with the pages of a lazy stack in use and the quota nearly spent
 * ends cleanly, by a child that ran or by ENOMEM or EAGAIN in the parent, which lives on
 * (kernel decision lazy: the child's loader takes the frames of each run before it copies,
 * so that no write of the copy faults). */
static int fork_quota(void) {
    pthread_t t;
    pthread_attr_t wide;
    pthread_attr_init(&wide);
    pthread_attr_setstacksize(&wide, 4u << 20);
    park_forever_go = 0;
    quota_spent = 0;
    expect("a thread that uses the quota", pthread_create(&t, &wide, touch_stack_thread, NULL), 0);
    for (int i = 0; i < 2000 && !quota_spent; i++) pause_ms(5);
    errno = 0;
    pid_t pid = fork();
    int refused = pid < 0 && (errno == ENOMEM || errno == EAGAIN);
    int status0 = -1;
    if (pid == 0) _exit(0);
    int ended = pid > 0 && waitpid(pid, &status0, 0) == pid && WIFEXITED(status0) && WEXITSTATUS(status0) == 0;
    park_forever_go = 1;
    pthread_join(t, NULL);
    /* The child of a fork has the quota of its parent less the image it shares, so with 8 pages
     * left in the parent it fits and the fork succeeds; where it cannot pay, the fork is
     * refused with ENOMEM or EAGAIN: either way the child never dies by a fault in the copy. */
    expect("a fork with the quota nearly spent succeeds or fails with ENOMEM or EAGAIN", refused || ended, 1);
    pid = fork();
    if (pid == 0) _exit(0);
    int status = -1;
    expect("a fork once memory is back", pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, 1);
    return failures;
}

static volatile int commit_stack_up;
static void *commit_stack_thread(void *arg) {
    (void)arg;
    volatile char here[64];
    here[0] = 7;
    commit_stack_up = 1;
    while (!park_forever_go) pause_ms(5);
    return (void *)(long)(here[0] != 7);
}

/* Role forkcommit: the child's loader cannot take the frames of a run of a lazy stack (its
 * mem_commit answers NO_MEMORY, the answer of a child whose quota fell short), so the parent's fork
 * returns -1 with ENOMEM and no child. The loader of this image refuses the frames of a stack of
 * exactly 481 pages (feature fork-commit-fails of services/loader, test only: a quota of the
 * parent's cannot reach the point, since the child has the parent's less the image it shares).
 * A thread with a stack of 480 pages does not meet the refusal, so the fork with it succeeds.
 * After the refusal the parent lives on with its memory as before and nothing of the child is
 * left (waitpid: ECHILD); the roles after this one fork in processes of their own. */
static int fork_commit_with(unsigned pages, pid_t *pid, int *err) {
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, pages * 4096u);
    park_forever_go = 0;
    commit_stack_up = 0;
    int made = pthread_create(&t, &attr, commit_stack_thread, NULL);
    expect("a thread of the stack size", made, 0);
    for (int i = 0; i < 2000 && !commit_stack_up; i++) pause_ms(5);
    expect("the thread runs", commit_stack_up, 1);
    errno = 0;
    *pid = fork();
    *err = errno;
    if (*pid == 0) _exit(0);
    park_forever_go = 1;
    pthread_join(t, NULL);
    return made;
}

static int fork_commit(void) {
    pid_t pid;
    int err, status = -1;
    fork_commit_with(480, &pid, &err);
    expect("a fork with a stack of another size", pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, 1);
    unsigned long long before = stafeto_probe_memory_used();
    fork_commit_with(481, &pid, &err);
    expect("a fork whose child cannot take the frames of a stack is refused", pid, -1);
    expect("the errno of that fork", err, ENOMEM);
    errno = 0;
    expect("no child is left behind", waitpid(-1, &status, WNOHANG), -1);
    expect("the errno of that wait", errno, ECHILD);
    /* The stack of the joined thread may still be mapped, with its 16 pages in use and the
     * thread's own bookkeeping: 32 pages at most. A child's copy (a stack in use and more) would
     * show here. */
    expect("the parent's memory has not grown by the child's", stafeto_probe_memory_used() <= before + 32u * 4096, 1);
    return failures;
}

static int fork_thread(void) {
    pthread_t t;
    void *got = NULL;
    pthread_t idle[3];
    pthread_attr_t wide;
    pthread_attr_init(&wide);
    pthread_attr_setstacksize(&wide, 512u << 10);
    park_forever_go = 0;
    idle_stack_address = NULL;
    for (int i = 0; i < 3; i++)
        expect("an idle thread of 512 KiB", pthread_create(&idle[i], &wide, park_until_go, NULL), 0);
    for (int i = 0; i < 200 && !idle_stack_address; i++) pause_ms(5);
    pthread_attr_t big;
    pthread_attr_init(&big);
    pthread_attr_setstacksize(&big, 1u << 20);
    expect("the forking thread", pthread_create(&t, &big, fork_from_thread, NULL), 0);
    pthread_join(t, &got);
    expect("the status of the child of a second thread", (int)(long)got, 9);
    park_forever_go = 1;
    for (int i = 0; i < 3; i++) pthread_join(idle[i], NULL);
    return failures;
}

/* Role forkmany: 20 bare children killed give the service's pool back. */
static int fork_many(void) {
    unsigned long long before = stafeto_probe_pool();
    int pids[20], live = 0;
    for (; live < 20; live++) {
        pids[live] = stafeto_probe_fork_bare(bare_park, NULL, NULL);
        if (pids[live] <= 0) break;
    }
    expect("20 bare children", live, 20);
    for (int i = 0; i < live; i++) kill(pids[i], SIGKILL);
    for (int i = 0; i < live; i++) reap("one of 20 bare children", pids[i], 0, SIGKILL);
    expect("the pool after 20 children of fork", pool_back(before, 0) >= before, 1);
    return failures;
}

/* Roles forkdie and forkdieearly: the parent ends by its own SIGKILL in
 * the window of a fork, after Go or after the first Regions; its parent
 * sees the pool come back whole. */
static void die_now(void) { kill(getpid(), SIGKILL); }

static int fork_die(int early) {
    char *big = malloc(600 * 1024);
    if (big) memset(big, 3, 600 * 1024);
    if (early)
        stafeto_probe_fork_early(die_now);
    else
        stafeto_probe_fork_window(die_now);
    fork();
    return 1;
}


/* Role forkwaits: the waits of other threads go on across a fork. A
 * thread in nanosleep of 300 ms gets 0, one in sigsuspend returns only
 * after its handler ran, one in waitpid of a child that naps gets that
 * child's status, and the forked child has no child of its own. */
static volatile int suspend_handled;
static void on_suspend_usr1(int signal) {
    (void)signal;
    suspend_handled++;
}
static void *sleep_300(void *arg) {
    (void)arg;
    struct timespec t = {0, 300 * 1000000L};
    return (void *)(long)nanosleep(&t, NULL);
}
static void *suspend_usr1(void *arg) {
    (void)arg;
    sigset_t none;
    sigemptyset(&none);
    sigsuspend(&none);
    return (void *)(long)suspend_handled;
}
static void *wait_nap(void *arg) {
    pid_t nap = (pid_t)(long)arg;
    int status = -1;
    pid_t got = waitpid(nap, &status, 0);
    return (void *)(long)(got == nap && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static int fork_waits(void) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_suspend_usr1;
    sigaction(SIGUSR1, &action, NULL);
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &usr1, NULL);
    pid_t nap = start("nap");
    pthread_t sleeper, suspender, waiter;
    pthread_create(&sleeper, NULL, sleep_300, NULL);
    pthread_create(&suspender, NULL, suspend_usr1, NULL);
    pthread_create(&waiter, NULL, wait_nap, (void *)(long)nap);
    pause_ms(20);
    for (int i = 0; i < 5; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) _exit(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD ? 0 : 1);
        reap("a fork while threads wait", pid, 0, 0);
        pause_ms(10);
    }
    void *got = NULL;
    pthread_join(sleeper, &got);
    expect("nanosleep across forks", (int)(long)got, 0);
    pthread_join(waiter, &got);
    expect("waitpid across forks", (int)(long)got, 3);
    expect("sigsuspend before its signal", suspend_handled, 0);
    pthread_kill(suspender, SIGUSR1);
    pthread_join(suspender, &got);
    expect("sigsuspend returns after its handler", (int)(long)got, 1);
    return failures;
}

/* Role forkparkwait: a thread waits in waitpid for a child that ends while
 * the thread is parked for the stop of a fork. The window of the fork keeps
 * the stop on for 450 ms, so the child's end (300 ms) comes meanwhile; the
 * service tells the thread once, and the park receives from the same
 * channel. The wait still returns the child's status. */
static volatile int park_done;
static volatile int park_status;
static void *park_waiter(void *arg) {
    pid_t nap = (pid_t)(long)arg;
    int status = -1;
    pid_t got = waitpid(nap, &status, 0);
    park_status = got == nap && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    __atomic_store_n(&park_done, 1, __ATOMIC_RELEASE);
    return NULL;
}
static void park_window(void) { pause_ms(450); }

static int fork_park_wait(void) {
    pid_t nap = start("nap");
    pthread_t waiter;
    pthread_create(&waiter, NULL, park_waiter, (void *)(long)nap);
    pause_ms(20);
    fflush(stdout);
    stafeto_probe_fork_window(park_window);
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    stafeto_probe_fork_window(NULL);
    reap("a fork while a thread waits for a child", pid, 0, 0);
    for (int i = 0; i < 5000 && !__atomic_load_n(&park_done, __ATOMIC_ACQUIRE); i++) pause_ms(1);
    int done = __atomic_load_n(&park_done, __ATOMIC_ACQUIRE);
    expect("a wait for a child that ended in a park returned", done, 1);
    if (done) {
        expect("its status", park_status, 3);
        pthread_join(waiter, NULL);
        printf("posix-procs: a wait survives a park of a stop\n");
    }
    return failures;
}

/* Role forkparkdefer: threads park for the stop of a fork with entries
 * deferred and a request of an entry pending, as the stopper's request is
 * when it comes after the thread took a deferral (deliver_now). The park
 * must still block, or the fork never gets its stop. */
static volatile int defer_stop;
static void *defer_worker(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&defer_stop, __ATOMIC_ACQUIRE)) {
        stafeto_probe_park_now();
    }
    return NULL;
}

static int fork_park_defer(void) {
    pthread_t workers[3];
    for (int i = 0; i < 3; i++) pthread_create(&workers[i], NULL, defer_worker, NULL);
    pause_ms(20);
    for (int i = 0; i < 10; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        reap("a fork while threads call the layer", pid, 0, 0);
    }
    __atomic_store_n(&defer_stop, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < 3; i++) pthread_join(workers[i], NULL);
    if (!failures) printf("posix-procs: a park with a request pending blocks\n");
    return failures;
}

/* Role forktable (#979): a thread waits for relibc's table of threads while
 * a fork holds it. fork takes the table in its prepare handlers and keeps it
 * across the stop of the other threads, so the stop has to count the waiter
 * as stopped. The hook of the fork's progress holds the fork at its start,
 * with the table taken, until the lock word of the table reads WAITING: the
 * joiner is blocked on it. A watcher process ends the role when the fork
 * does not return in 10 s. */
int stafeto_probe_thread_table_word(void);
void stafeto_probe_fork_observe(void (*hook)(unsigned, unsigned));
static unsigned table_blocked;
static unsigned table_turn;
static pthread_t table_target;
static unsigned *table_seen;
static void *table_short(void *arg) { return arg; }
static unsigned table_ready;
static void *table_joiner(void *arg) {
    (void)arg;
    __atomic_store_n(&table_ready, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&table_turn, __ATOMIC_ACQUIRE) != 1) sched_yield();
    __atomic_store_n(&table_turn, 2, __ATOMIC_RELEASE);
    /* join looks the thread up in the table first. */
    return (void *)(long)pthread_join(table_target, NULL);
}
static void table_hold(unsigned slot, unsigned value) {
    if (slot == 1) __atomic_store_n(&table_seen[2], value, __ATOMIC_RELEASE);
    /* Slot 1 value 20: stafeto_fork starts, after relibc's prepare handler. */
    if (slot != 1 || value != 20) return;
    unsigned idle = 0;
    if (!__atomic_compare_exchange_n(&table_turn, &idle, 1, 0, __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE))
        return;
    /* The fork holds the table at the ceiling of the process: it sleeps, so
     * that the joiner gets the processor. The word is 2 (WAITING) once the
     * joiner has marked the held table and sleeps on it. */
    while (__atomic_load_n(&table_turn, __ATOMIC_ACQUIRE) != 2) pause_ms(1);
    for (int i = 0; i < 5000; i++) {
        if (stafeto_probe_thread_table_word() == 2) {
            __atomic_store_n(&table_blocked, 1, __ATOMIC_RELEASE);
            break;
        }
        pause_ms(1);
    }
    __atomic_store_n(&table_seen[3], (unsigned)stafeto_probe_thread_table_word(), __ATOMIC_RELEASE);
}

static int fork_table(void) {
    unsigned *done = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (done == MAP_FAILED) return 1;
    table_seen = done;
    pid_t self = getpid();
    pid_t watcher = fork();
    if (watcher < 0) return 1;
    if (watcher == 0) {
        for (int i = 0; i < 1000 && !__atomic_load_n(done, __ATOMIC_ACQUIRE); i++) pause_ms(10);
        if (__atomic_load_n(done, __ATOMIC_ACQUIRE)) _exit(0);
        printf("posix-procs: a fork waits for a thread that waits for the table of threads\n");
        printf("posix-procs: forktable fork stage %u, table word %u\n", done[2],
               (unsigned)__atomic_load_n(&done[3], __ATOMIC_ACQUIRE));
        fflush(stdout);
        kill(self, SIGKILL);
        _exit(1);
    }
    pthread_t joiner;
    expect("the thread to join", pthread_create(&table_target, NULL, table_short, NULL), 0);
    expect("the joiner", pthread_create(&joiner, NULL, table_joiner, NULL), 0);
    /* A thread that starts looks itself up in the table too. */
    while (!__atomic_load_n(&table_ready, __ATOMIC_ACQUIRE)) sched_yield();
    stafeto_probe_fork_observe(table_hold);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    __atomic_store_n(done, 1, __ATOMIC_RELEASE);
    reap("a fork while a thread waits for the table of threads", pid, 0, 0);
    void *joined = (void *)1;
    expect("the joiner ended", pthread_join(joiner, &joined), 0);
    expect("its join", (int)(long)joined, 0);
    expect("the joiner waited during the fork", __atomic_load_n(&table_turn, __ATOMIC_ACQUIRE), 2);
    expect("the table's lock word read WAITING before the fork went on",
           __atomic_load_n(&table_blocked, __ATOMIC_ACQUIRE), 1);
    reap("the watcher of the fork", watcher, 0, 0);
    if (!failures) printf("posix-procs: a fork stops a thread that waits for the table of threads\n");
    return failures;
}

/* Role forkmalloc: confirm that the mapping actually entered the existing
 * allocator sleep hook. Keep the worker after malloc returns and before its
 * C publication, so fork does not assume that publication follows lock release. */
static int slow_start, slow_publish, slow_returned, slow_done, slow_error;

static int slow_wait(const int *flag) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return errno;
    unsigned long long begin = (unsigned long long)now.tv_sec * 1000000000ull + now.tv_nsec;
    while (!(flag ? __atomic_load_n(flag, __ATOMIC_ACQUIRE) : stafeto_probe_mmap_sleep_entered())) {
        if (!flag && __atomic_load_n(&slow_returned, __ATOMIC_ACQUIRE)) return EINVAL;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return errno;
        unsigned long long current = (unsigned long long)now.tv_sec * 1000000000ull + now.tv_nsec;
        if (current - begin >= 10000000000ull) return ETIMEDOUT;
        pause_ms(1);
    }
    return 0;
}

static void *malloc_slowly(void *arg) {
    (void)arg;
    int e = slow_wait(&slow_start);
    if (e) {
        __atomic_store_n(&slow_error, e, __ATOMIC_RELEASE);
        return NULL;
    }
    stafeto_probe_mmap_sleep(300000);
    char *p = malloc(1024 * 1024);
    if (!p) __atomic_store_n(&slow_error, errno, __ATOMIC_RELEASE);
    __atomic_store_n(&slow_returned, 1, __ATOMIC_RELEASE);
    e = slow_wait(&slow_publish);
    if (e) __atomic_store_n(&slow_error, e, __ATOMIC_RELEASE);
    __atomic_store_n(&slow_done, 1, __ATOMIC_RELEASE);
    if (p) {
        printf("posix-procs: slow malloc memory: %llu pages, quota %llu pages\n",
               stafeto_probe_memory_used() / 4096, stafeto_probe_memory_quota() / 4096);
        memset(p, 1, 1024 * 1024);
    }
    return p;
}

static int fork_malloc(void) {
    pthread_t slow;
    __atomic_store_n(&slow_start, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&slow_publish, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&slow_returned, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&slow_done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&slow_error, 0, __ATOMIC_RELEASE);
    int created = pthread_create(&slow, NULL, malloc_slowly, NULL);
    fork_trace("malloc-create", -1, created);
    if (created) return 1;
    __atomic_store_n(&slow_start, 1, __ATOMIC_RELEASE);
    int hook_error = slow_wait(NULL);
    int entered = stafeto_probe_mmap_sleep_entered();
    fork_trace("malloc-hook-entered", -1, entered);
    pid_t pid = -1;
    if (hook_error || !entered) {
        fork_trace("malloc-hook-error", -1, hook_error ? hook_error : EINVAL);
        failures++;
    } else {
        fork_trace("malloc-fork-before", -1, 0);
        pid = fork();
        int fork_errno = errno;
        if (pid == 0) {
            char *p = malloc(64);
            int e = p ? 0 : (errno ? errno : ENOMEM);
            fork_trace("malloc-child-allocation", -1, e);
            free(p);
            _exit(e ? 1 : 0);
        }
        fork_trace("malloc-fork-return", -1, pid);
        if (pid < 0) {
            fork_trace("malloc-fork-errno", -1, fork_errno);
            failures++;
        } else {
            /* The controlled publication is still blocked even though fork
             * copied an allocator whose lock is available to the child. */
            expect("malloc C publication remains deferred", __atomic_load_n(&slow_done, __ATOMIC_ACQUIRE), 0);
        }
    }
    /* Every error path releases the worker before joining it. */
    __atomic_store_n(&slow_publish, 1, __ATOMIC_RELEASE);
    if (pid > 0) {
        int status = -1;
        pid_t waited = waitpid(pid, &status, 0);
        int wait_errno = errno;
        fork_trace("malloc-wait-return", -1, waited);
        fork_trace("malloc-wait-status", -1, status);
        if (waited != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fork_trace("malloc-wait-errno", -1, wait_errno);
            failures++;
        }
    }
    void *got = NULL;
    int joined = pthread_join(slow, &got);
    fork_trace("malloc-join-return", -1, joined);
    if (joined) failures++;
    else {
        int worker_error = __atomic_load_n(&slow_error, __ATOMIC_ACQUIRE);
        fork_trace("malloc-worker-error", -1, worker_error);
        expect("the slow malloc worker", worker_error, 0);
        expect("the slow malloc", got != NULL, 1);
        expect("malloc C publication after join", __atomic_load_n(&slow_done, __ATOMIC_ACQUIRE), 1);
        free(got);
    }
    return failures;
}


/* Roles forkexec, atexitexec and createexec, forced orders of a stop
 * against the locks of relibc (#1421). A thread holds a lock while its
 * mapping sleeps, a second one wants that lock under the lock of relibc's
 * table of threads (a fork, or the start of a thread), and then a third
 * one runs an exec that fails: its stop parks the holder and waits for
 * every thread to leave relibc's section. */
static void *hold_allocator(void *arg) {
    (void)arg;
    stafeto_probe_mmap_sleep(200000);
    /* Small enough that createexec's last thread fits beside it: the allocator keeps the segment
     * after the free, and which of the two comes first is open on several processors. */
    free(malloc(256 * 1024));
    __atomic_store_n(&slow_returned, 1, __ATOMIC_RELEASE);
    return NULL;
}
static void exit_nothing(void) {}
/* The list of the functions of exit grows under its lock, and one of its
 * growths is the mapping that sleeps. */
static void *hold_atexit_list(void *arg) {
    (void)arg;
    stafeto_probe_mmap_sleep(200000);
    for (int i = 0; i < 1000000 && !stafeto_probe_mmap_sleep_entered(); i++) atexit(exit_nothing);
    __atomic_store_n(&slow_returned, 1, __ATOMIC_RELEASE);
    return NULL;
}
static int stopping_exec_error;
static void *stopping_exec(void *arg) {
    (void)arg;
    if (slow_wait(NULL)) return NULL;
    pause_ms(50);
    fork_trace("stopping-exec-before", -1, 0);
    char *argv[] = {"data", NULL};
    char *env[] = {NULL};
    execve("/bin/data", argv, env);
    stopping_exec_error = errno;
    fork_trace("stopping-exec-return", -1, stopping_exec_error);
    return NULL;
}
static int fork_against_stop(void *(*holds)(void *), const char *what) {
    pthread_t holder, execer;
    expect("the holder", pthread_create(&holder, NULL, holds, NULL), 0);
    expect("the execer", pthread_create(&execer, NULL, stopping_exec, NULL), 0);
    expect("the mapping slept", slow_wait(NULL), 0);
    fork_trace("stopped-fork-before", -1, 0);
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    fork_trace("stopped-fork-return", -1, pid);
    expect("a fork against a stop", pid > 0, 1);
    if (pid > 0) reap(what, pid, 0, 0);
    expect("join the holder", pthread_join(holder, NULL), 0);
    expect("join the execer", pthread_join(execer, NULL), 0);
    expect("the exec while forking", stopping_exec_error, EACCES);
    if (!failures) printf("posix-procs: an exec stops a process whose fork waits for %s\n", what);
    return failures;
}

static volatile int idle_stop;
static void *idle_until_stop(void *arg) {
    while (!idle_stop) pause_ms(5);
    return arg;
}
static int create_against_stop(void) {
    /* Enough threads that a table that allocates would do so for the next
     * one. */
    pthread_t idle[9], holder, execer, made;
    for (int i = 0; i < 9; i++)
        expect("an idle thread", pthread_create(&idle[i], NULL, idle_until_stop, NULL), 0);
    expect("the holder", pthread_create(&holder, NULL, hold_allocator, NULL), 0);
    expect("the execer", pthread_create(&execer, NULL, stopping_exec, NULL), 0);
    expect("the mapping slept", slow_wait(NULL), 0);
    fork_trace("stopped-create-before", -1, 0);
    int created = pthread_create(&made, NULL, idle_until_stop, NULL);
    fork_trace("stopped-create-return", -1, created);
    if (created)
        printf("posix-procs: the thread was refused at %llu pages used of %llu\n",
               stafeto_probe_memory_used() / 4096, stafeto_probe_memory_quota() / 4096);
    expect("a thread made against a stop", created, 0);
    idle_stop = 1;
    if (!created) expect("join the made thread", pthread_join(made, NULL), 0);
    for (int i = 0; i < 9; i++) expect("join an idle thread", pthread_join(idle[i], NULL), 0);
    expect("join the holder", pthread_join(holder, NULL), 0);
    expect("join the execer", pthread_join(execer, NULL), 0);
    expect("the exec while a thread starts", stopping_exec_error, EACCES);
    if (!failures) printf("posix-procs: an exec stops a process that makes a thread while the allocator is held\n");
    return failures;
}

/* Role forkspin: a thread that spins with no call at all, at the forker's
 * level and with the default policy (SCHED_OTHER, round robin with its
 * quantum), lets a fork stop it: the quantum ends its turn, its entry
 * comes, and it parks. */
static volatile int spin_stop;
static void *spin_hard(void *arg) {
    (void)arg;
    while (!spin_stop) {
    }
    return NULL;
}

static int fork_spin(void) {
    pthread_t t;
    expect("the spinner", pthread_create(&t, NULL, spin_hard, NULL), 0);
    pause_ms(10);
    for (int i = 0; i < 3; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) _exit(stafeto_probe_threads() == 1 ? 0 : 1);
        reap("a fork beside a spinner", pid, 0, 0);
    }
    spin_stop = 1;
    pthread_join(t, NULL);
    return failures;
}

static int pipe_fork(void);
static int setpgid_fork(void);
static int sigpipe_default(void);
static int pipe_child(void);
static int cat_fork(void);
static int pipe_ghosts(void);
static int pipe_ghosts_after(void);

/* The roles of the children. */
static int loader_channels(void);
static int channel_child(const char *name);

#if JOB_CONTROL_PROBE
#include "jobs.c"
#endif

static void spawn_names(void);
static void dup3_across_fork(void);

/* A set-ID program of root (real UID 65534, effective 0) that spawns with
 * POSIX_SPAWN_RESETIDS: the actions of files and the search of PATH run in
 * this process under the effective IDs, so the layer checks them with the
 * real ones first (until issue #176 moves them into the child). The
 * directory /tmp/rs is root's, mode 0700. */
static int setid_spawn(void) {
    char *argv[] = {"procs-child", "child", NULL};
    char *envp[] = {NULL};
    struct stat st;
    posix_spawnattr_t reset;
    posix_spawnattr_init(&reset);
    posix_spawnattr_setflags(&reset, POSIX_SPAWN_RESETIDS);
    if (getuid() != 65534 || geteuid() != 0) return 1;
    if (mkdir("/tmp/rs", 0700) != 0) return 2;
    int bad = 0;
    posix_spawn_file_actions_t actions;
    pid_t pid;

    /* An Open action that creates a file in a directory the real IDs may
     * not write: EACCES and no file. Without RESETIDS the child runs under
     * the effective IDs, and the file appears. */
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 5, "/tmp/rs/made", O_WRONLY | O_CREAT, 0600);
    pid = -7;
    int e = posix_spawn(&pid, "/bin/procs-child", &actions, &reset, argv, envp);
    if (e != EACCES || stat("/tmp/rs/made", &st) == 0) {
        printf("posix-procs: setid spawn: RESETIDS and addopen gave %d (%s)\n", e, strerror(e));
        bad |= 4;
    }
    e = posix_spawn(&pid, "/bin/procs-child", &actions, NULL, argv, envp);
    if (e != 0 || waitpid(pid, NULL, 0) != pid || stat("/tmp/rs/made", &st) != 0) {
        printf("posix-procs: setid spawn: addopen without RESETIDS gave %d (%s)\n", e, strerror(e));
        bad |= 8;
    }
    posix_spawn_file_actions_destroy(&actions);

    /* A directory the real IDs may not search. */
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addchdir(&actions, "/tmp/rs");
    e = posix_spawn(&pid, "/bin/procs-child", &actions, &reset, argv, envp);
    if (e != EACCES) {
        printf("posix-procs: setid spawn: RESETIDS and addchdir gave %d (%s)\n", e, strerror(e));
        bad |= 16;
    }
    e = posix_spawn(&pid, "/bin/procs-child", &actions, NULL, argv, envp);
    if (e != 0 || waitpid(pid, NULL, 0) != pid) {
        printf("posix-procs: setid spawn: addchdir without RESETIDS gave %d (%s)\n", e, strerror(e));
        bad |= 32;
    }
    posix_spawn_file_actions_destroy(&actions);

    /* The search of PATH: /tmp/rs holds a file procs-child that only root may
     * execute. Under the real IDs the directory cannot be searched, and the
     * search goes on to /bin; under the effective IDs it stops at the empty
     * file, which is no program, and the spawn fails. */
    int fd = open("/tmp/rs/procs-child", O_WRONLY | O_CREAT, 0700);
    if (fd < 0) return 64;
    close(fd);
    setenv("PATH", "/tmp/rs:/bin", 1);
    e = posix_spawnp(&pid, "procs-child", NULL, &reset, argv, envp);
    if (e != 0 || waitpid(pid, NULL, 0) != pid) {
        printf("posix-procs: setid spawn: RESETIDS and a path search gave %d (%s)\n", e, strerror(e));
        bad |= 128;
    }
    e = posix_spawnp(&pid, "procs-child", NULL, NULL, argv, envp);
    if (e == 0) {
        printf("posix-procs: setid spawn: a path search under the effective IDs gave %d (%s)\n", e,
               strerror(e));
        bad |= 256;
    }
    unlink("/tmp/rs/procs-child");
    unlink("/tmp/rs/made");
    rmdir("/tmp/rs");
    posix_spawnattr_destroy(&reset);
    if (!bad) printf("posix-procs: setid spawn ok\n");
    return bad;
}

/* The share of thread numbers of the process service (kernel spec 7.5,
 * #354, role `shares`; the table gives the service 24 of them, and its own
 * threads and this program's main thread take some). The program makes
 * threads, each holding its number and a timer, until pthread_create says
 * EAGAIN, as {PTHREAD_THREADS_MAX} lets it; while it holds them fork and
 * posix_spawn, whose child needs a thread of its own, say EAGAIN too, and a
 * file of the RAM service, which the share of the process service does not
 * pay for, is read. Once the threads ended their numbers are back and fork
 * works again. */
static volatile int shares_stop;

/* The program started with the role `shares-main` (the table of the probe
 * of shares) runs the role `shares` as a child from its file, where fork is
 * the layer's. */
static int shares_main(void) {
    pid_t child = -1;
    expect("spawn of the role shares", spawn(&child, "shares", NULL, NULL), 0);
    if (child > 0) reap("the role shares", child, 0, 0);
    return failures != 0;
}

static void *shares_holder(void *arg) {
    (void)arg;
    while (!shares_stop) pause_ms(2);
    return NULL;
}

/* The CPU mask the layer shows for this process, as one word. */
static unsigned long cpu_word(void) {
    cpu_set_t set;
    unsigned long word = 0;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof set, &set) != 0) return ~0ul;
    memcpy(&word, &set, sizeof word);
    return word;
}

/* The child of fork with no exec (kernel spec 8, #419): it has the mask of
 * its parent, which is the record's in init's table (the CPUs 0 and 1 where
 * the machine has them), though the process service itself may use every
 * CPU, and a CPU outside the mask is refused to it with EINVAL. A child that
 * the service made with the mask of the service would show every CPU. */
static int mask_child(unsigned long parent, long online) {
    if (cpu_word() != parent) return 11;
    if (online < 3) return 0;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(online - 1, &set);
    errno = 0;
    if (sched_setaffinity(0, sizeof set, &set) == 0 || errno != EINVAL) return 12;
    return 0;
}

static int shares_role(void) {
    enum { MAX = 100 };
    pthread_t threads[MAX];
    int made = 0, e = 0;
    while (made < MAX) {
        e = pthread_create(&threads[made], NULL, shares_holder, NULL);
        if (e != 0) break;
        made++;
    }
    expect("pthread_create at the end of the share", e, EAGAIN);
    /* The share is 24 (the layer's own bound is 32 threads): the service's
     * own threads and the main thread of this program are in it, so there
     * are fewer, and more than a few. */
    expect("the threads made fit the share", made >= 8 && made < 24, 1);
    pid_t pid = -1;
    errno = 0;
    pid = fork();
    if (pid == 0) _exit(1);
    expect("fork past the share", pid < 0 ? errno : 0, EAGAIN);
    if (pid > 0) waitpid(pid, NULL, 0);
    pid = -1;
    expect("posix_spawn past the share", spawn(&pid, "exit7", NULL, NULL), EAGAIN);
    int file = open("/bin/procs-child", O_RDONLY);
    char byte = 0;
    expect("a file of the RAM service opens past the share", file >= 0, 1);
    expect("a file of the RAM service reads past the share", file >= 0 && read(file, &byte, 1) == 1, 1);
    if (file >= 0) close(file);
    shares_stop = 1;
    for (int i = 0; i < made; i++) pthread_join(threads[i], NULL);
    /* The numbers of the threads that ended come back with the threads. */
    long online = sysconf(_SC_NPROCESSORS_ONLN);
    unsigned long mine = cpu_word();
    expect("the mask of the record", mine, online >= 2 ? 3ul : 1ul);
    cpu_set_t reaper;
    CPU_ZERO(&reaper);
    expect("read the reaper mask", sched_getaffinity(1, sizeof reaper, &reaper), 0);
    for (long i = 0; i < online; i++)
        expect("reaper includes every online CPU", !!CPU_ISSET(i, &reaper), 1);
    errno = 0;
    expect("setting the reaper mask needs permission",
           sched_setaffinity(1, sizeof reaper, &reaper) == -1 ? errno : 0, EPERM);
    expect("the caller keeps its mask", cpu_word() == mine, 1);
    errno = 0;
    expect("a missing process still gives ESRCH",
           sched_getaffinity(2, sizeof reaper, &reaper) == -1 ? errno : 0, ESRCH);
    errno = 0;
    pid = fork();
    if (pid == 0) _exit(mask_child(mine, online));
    expect("fork after the threads ended", pid > 0, 1);
    if (pid > 0) {
        int status = 0;
        expect("the wait for the child of fork", waitpid(pid, &status, 0) == pid && status == 0, 1);
    }
    if (!failures)
        printf("posix-procs: shares: EAGAIN at the share, fork and spawn refused, a file read, fork again\n");
    return failures != 0;
}

#include "faults.c"
#include "timers.c"
#include "libc.c"
#if !CHANGE_STEPS
static int burn50_role(void);
static int nice_role(void);
static int sched_role(void);
#endif

#if PROCFS
/* The files and directories of /proc are descriptions of the layer: no pipe,
 * no table of remembered directories. */
static volatile sig_atomic_t proc_signals;
static volatile long proc_handler_ns;
static long proc_now_ns(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1000000000L + now.tv_nsec;
}
static void proc_handler(int signal) {
    (void)signal;
    long began = proc_now_ns();
    /* No snprintf here: it is not async-signal-safe, and a signal that
     * interrupts the formatting of the main code in the same library would
     * wait for a lock that the interrupted code holds (#491). The path is
     * made by hand. */
    char path[32] = "/proc/";
    char digits[12];
    int count = 0, at = 6;
    for (unsigned pid = (unsigned)getpid(); pid > 0; pid /= 10)
        digits[count++] = (char)('0' + pid % 10);
    while (count > 0) path[at++] = digits[--count];
    memcpy(path + at, "/stat", 6);
    int fd = open(path, O_RDONLY);
    if (fd >= 0) close(fd);
    long took = proc_now_ns() - began;
    if (took > proc_handler_ns) proc_handler_ns = took;
    proc_signals++;
}

/* The text of /proc/<pid>/<name> through the directory descriptor `dir`. */
static int proc_first_number(int dir, const char *name) {
    int fd = openat(dir, name, O_RDONLY);
    if (fd < 0) return -1;
    char text[64] = {0};
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    return n > 0 ? atoi(text) : -2;
}

static int proc_has_entry(int dir, const char *name) {
    int found = 0;
    lseek(dir, 0, SEEK_SET);
    DIR *stream = fdopendir(dup(dir));
    if (!stream) return 0;
    struct dirent *entry;
    while ((entry = readdir(stream)) != NULL) found |= strcmp(entry->d_name, name) == 0;
    closedir(stream);
    return found;
}

static volatile int proc_threads_stop;
static void *proc_idle(void *argument) {
    (void)argument;
    while (!proc_threads_stop) {
        struct timespec pause = {0, 1000000};
        nanosleep(&pause, NULL);
    }
    return NULL;
}

/* How many entries /proc/<pid>/task lists. */
static int proc_task_entries(void) {
    char path[48];
    snprintf(path, sizeof path, "/proc/%d/task", (int)getpid());
    DIR *stream = opendir(path);
    if (!stream) return -1;
    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(stream)) != NULL)
        if (entry->d_name[0] != '.') count++;
    closedir(stream);
    return count;
}

/* /proc/<pid>/task lists a thread each, and the status counts them. */
static void proc_threads(void) {
    pthread_t threads[4];
    expect("one thread lists one entry", proc_task_entries(), 1);
    proc_threads_stop = 0;
    int made = 0;
    for (int i = 0; i < 4; i++)
        if (pthread_create(&threads[i], NULL, proc_idle, NULL) == 0) made++;
    expect("four threads", made, 4);
    expect("five entries of task", proc_task_entries(), 5);
    char path[64], text[512] = {0};
    snprintf(path, sizeof path, "/proc/%d/status", (int)getpid());
    int fd = open(path, O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
    if (fd >= 0) close(fd);
    const char *threads_line = n > 0 ? strstr(text, "Threads:") : NULL;
    expect("status counts five", threads_line != NULL && atoi(threads_line + 8) == 5, 1);
    /* The file of a thread that is not the main one names it. */
    snprintf(path, sizeof path, "/proc/%d/task/%d/stat", (int)getpid(), (int)getpid() + 1);
    fd = open(path, O_RDONLY);
    memset(text, 0, sizeof text);
    n = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
    if (fd >= 0) close(fd);
    expect("the stat of the second thread", n > 0 && atoi(text) == (int)getpid() + 1, 1);
    proc_threads_stop = 1;
    for (int i = 0; i < made; i++) pthread_join(threads[i], NULL);
    expect("one entry again after the joins", proc_task_entries(), 1);
}

/* access, readlink and realpath answer for what open and stat know under /proc (stafeto#1822),
 * as Linux does on a /proc mounted read only. */
static void proc_names(void) {
    char dir[32], file[48], missing[48], out[PATH_MAX];
    snprintf(dir, sizeof dir, "/proc/%d", (int)getpid());
    snprintf(file, sizeof file, "/proc/%d/stat", (int)getpid());
    snprintf(missing, sizeof missing, "/proc/%d/stat", 999999999);
    expect("access of /proc/cpuinfo", access("/proc/cpuinfo", R_OK) ? errno : 0, 0);
    expect("access of the directory of a process", access(dir, R_OK | X_OK) ? errno : 0, 0);
    expect("access of a file of a process", access(file, F_OK) ? errno : 0, 0);
    expect("access to write below /proc", access("/proc/cpuinfo", W_OK) ? errno : 0, EROFS);
    expect("access to run a file of /proc", access("/proc/cpuinfo", X_OK) ? errno : 0, EACCES);
    expect("access past a file of /proc", access("/proc/cpuinfo/", F_OK) ? errno : 0, ENOTDIR);
    expect("access of a missing process", access(missing, F_OK) ? errno : 0, ENOENT);
    int held = open(dir, O_RDONLY | O_DIRECTORY);
    expect("faccessat against a directory of a process", faccessat(held, "stat", R_OK, 0) ? errno : 0, 0);
    expect("readlink of a file of /proc", readlink("/proc/cpuinfo", out, sizeof out) == -1 ? errno : 0, EINVAL);
    expect("readlinkat of a file of a process", readlinkat(held, "stat", out, sizeof out) == -1 ? errno : 0, EINVAL);
    expect("readlink of the directory of a process", readlink(dir, out, sizeof out) == -1 ? errno : 0, EINVAL);
    expect("readlink of a missing process", readlink(missing, out, sizeof out) == -1 ? errno : 0, ENOENT);
    expect("open of a file of /proc with a slash", open("/proc/cpuinfo/", O_RDONLY) == -1 ? errno : 0, ENOTDIR);
    expect("openat of a file of a process with a slash", openat(held, "stat/", O_RDONLY) == -1 ? errno : 0, ENOTDIR);
    struct stat st;
    expect("stat of a file of /proc with a slash", stat("/proc/cpuinfo/", &st) == -1 ? errno : 0, ENOTDIR);
    expect("chmod of a file of /proc", chmod("/proc/cpuinfo", 0644) == -1 ? errno : 0, EROFS);
    expect("chown of a file of /proc", chown("/proc/cpuinfo", 0, 0) == -1 ? errno : 0, EROFS);
    expect("utimensat of a file of /proc", utimensat(AT_FDCWD, "/proc/cpuinfo", NULL, 0) == -1 ? errno : 0, EROFS);
    expect("chmod of a missing process", chmod(missing, 0644) == -1 ? errno : 0, ENOENT);
    close(held);
    expect("realpath of a file of /proc", realpath("/proc//cpuinfo", out) && !strcmp(out, "/proc/cpuinfo"), 1);
    expect("realpath of the directory of a process", realpath(dir, out) && !strcmp(out, dir), 1);
    expect("realpath of a missing process", realpath(missing, out) == NULL ? errno : 0, ENOENT);
}

/* openat from a directory of a process goes up to /proc and out of it (stafeto#1824). The caller
 * made a directory at /proc. */
static void proc_parents(void) {
    char dir[32], name[64];
    struct stat proc, above, root;
    snprintf(dir, sizeof dir, "/proc/%d", (int)getpid());
    snprintf(name, sizeof name, "../../proc/%d/stat", (int)getpid());
    int held = open(dir, O_RDONLY | O_DIRECTORY);
    int up = openat(held, "..", O_RDONLY | O_DIRECTORY);
    expect("openat of .. of a directory of a process", up >= 0 ? 0 : errno, 0);
    expect("it is /proc",
           up >= 0 && fstat(up, &above) == 0 && stat("/proc", &proc) == 0 && above.st_ino == proc.st_ino &&
               above.st_dev == proc.st_dev, 1);
    int again = openat(up, "mounts", O_RDONLY);
    expect("a file of /proc from the parent", again >= 0, 1);
    close(again);
    close(up);
    int top = openat(held, "../..", O_RDONLY | O_DIRECTORY);
    expect("openat of ../.. of a directory of a process", top >= 0 && fstat(top, &above) == 0 && stat("/", &root) == 0 && above.st_ino == root.st_ino, 1);
    close(top);
    int passwd = openat(held, "../../etc/passwd", O_RDONLY);
    expect("openat out of /proc", passwd >= 0 ? 0 : errno, 0);
    close(passwd);
    expect("fstatat of .. of a directory of a process",
           fstatat(held, "..", &above, 0) == 0 && stat("/proc", &proc) == 0 && above.st_ino == proc.st_ino, 1);
    expect("faccessat out of /proc", faccessat(held, "../../etc/passwd", R_OK, 0) ? errno : 0, 0);
    int back = openat(held, name, O_RDONLY);
    expect("out of /proc and in again", back >= 0 ? 0 : errno, 0);
    close(back);
    /* What comes out of /proc is walked by the file service: a `..` after a link goes up from
     * where the link leads, and a name that is missing stops the walk. */
    expect("a directory for the walk", mkdir("/pl-dir", 0755) | mkdir("/pl-dir/sub", 0755), 0);
    expect("a link to it", symlink("/pl-dir/sub", "/pl-link"), 0);
    int made = open("/pl-dir/target", O_WRONLY | O_CREAT, 0644);
    expect("a file beside its target", made >= 0, 1);
    close(made);
    int through = openat(held, "../../pl-link/../target", O_RDONLY);
    expect("openat out of /proc through a link and ..", through >= 0 ? 0 : errno, 0);
    close(through);
    expect("fstatat out of /proc through a link and ..",
           fstatat(held, "../../pl-link/../target", &above, 0) ? errno : 0, 0);
    expect("openat out of /proc past a missing name",
           openat(held, "../../pl-missing/../etc/passwd", O_RDONLY) == -1 ? errno : 0, ENOENT);
    made = openat(held, "../../pl-link/../made", O_WRONLY | O_CREAT, 0644);
    expect("openat with O_CREAT out of /proc through a link and ..", made >= 0 ? 0 : errno, 0);
    close(made);
    expect("the file is made beside the target of the link", stat("/pl-dir/made", &above) ? errno : 0, 0);
    expect("no file is made at the root", stat("/made", &above) == -1 ? errno : 0, ENOENT);
    /* The same walk when a link leads into /proc and out again. */
    char walk[64];
    snprintf(walk, sizeof walk, "/proc/%d/../../pl-link/../linked", (int)getpid());
    expect("a link into /proc and out again", symlink(walk, "/pl-out"), 0);
    made = open("/pl-out", O_WRONLY | O_CREAT, 0644);
    expect("open with O_CREAT through a link out of /proc", made >= 0 ? 0 : errno, 0);
    close(made);
    expect("the walk of the link ends beside its target", stat("/pl-dir/linked", &above) ? errno : 0, 0);
    expect("the link makes no file at the root", stat("/linked", &above) == -1 ? errno : 0, ENOENT);
    unlink("/linked");
    unlink("/pl-dir/linked");
    unlink("/pl-out");
    unlink("/made");
    unlink("/pl-dir/made");
    unlink("/pl-dir/target");
    unlink("/pl-link");
    expect("the walk's directories go", rmdir("/pl-dir/sub") | rmdir("/pl-dir"), 0);
    close(held);
}

/* A symbolic link into /proc is followed (stafeto#1823). */
static void proc_links(void) {
    char dir[32], out[PATH_MAX], head[8] = {0};
    struct stat st;
    snprintf(dir, sizeof dir, "/proc/%d", (int)getpid());
    expect("a link to /proc/mounts", symlink("/proc/mounts", "/proc-link"), 0);
    expect("a link to a process", symlink(dir, "/proc-pid"), 0);
    expect("a directory for a relative link", mkdir("/proc-rel", 0755), 0);
    expect("a relative link into /proc", symlink("../proc/mounts", "/proc-rel/l"), 0);
    int fd = open("/proc-link", O_RDONLY);
    expect("open through a link into /proc", fd >= 0 ? 0 : errno, 0);
    expect("it reads the mounts", fd >= 0 && read(fd, head, 6) == 6 && !memcmp(head, "ramfs ", 6), 1);
    close(fd);
    expect("stat through a link into /proc", stat("/proc-link", &st) ? errno : S_ISREG(st.st_mode) ? 0 : -1, 0);
    expect("lstat of the link", lstat("/proc-link", &st) == 0 && S_ISLNK(st.st_mode), 1);
    expect("access through a link into /proc", access("/proc-link", R_OK) ? errno : 0, 0);
    expect("realpath through a link into /proc", realpath("/proc-link", out) && !strcmp(out, "/proc/mounts"), 1);
    expect("O_NOFOLLOW of a link into /proc", open("/proc-link", O_RDONLY | O_NOFOLLOW) == -1 ? errno : 0, ELOOP);
    expect("open to write through the link", open("/proc-link", O_WRONLY) == -1 ? errno : 0, EROFS);
    expect("chmod through a link into /proc", chmod("/proc-link", 0644) == -1 ? errno : 0, EROFS);
    expect("chown through a link into /proc", chown("/proc-link", 0, 0) == -1 ? errno : 0, EROFS);
    expect("utimensat through a link into /proc",
           utimensat(AT_FDCWD, "/proc-link", NULL, 0) == -1 ? errno : 0, EROFS);
    fd = open("/proc-rel/l", O_RDONLY);
    expect("a relative link into /proc is followed", fd >= 0 ? 0 : errno, 0);
    close(fd);
    expect("stat below a link to a process", stat("/proc-pid/stat", &st) ? errno : 0, 0);
    fd = open("/proc-pid/status", O_RDONLY);
    expect("open below a link to a process", fd >= 0 ? 0 : errno, 0);
    close(fd);
    int root = open("/", O_RDONLY | O_DIRECTORY);
    fd = openat(root, "proc-link", O_RDONLY);
    expect("openat through a link into /proc", fd >= 0 ? 0 : errno, 0);
    close(fd);
    close(root);
    expect("a loop of links through /proc",
           symlink("/proc/../proc-loop", "/proc-loop") == 0 && open("/proc-loop", O_RDONLY) == -1 ? errno : 0, ELOOP);
    expect("the loop goes", unlink("/proc-loop"), 0);
    pid_t child;
    char *argv[] = {"mtab", NULL};
    /* No file of /proc is a program. */
    expect("spawn through a link into /proc", posix_spawn(&child, "/proc-link", NULL, NULL, argv, NULL), EACCES);
    expect("the links go", unlink("/proc-link") | unlink("/proc-pid") | unlink("/proc-rel/l") | rmdir("/proc-rel"), 0);
}

static int proc_fd_role(void) {
    int fd = atoi(argv_seen[2]);
    char text[8] = {0};
    /* The text is the new image's, read from the offset the old one left. */
    return read(fd, text, 5) == 5 && !memcmp(text, "/ ram", 5) ? 0 : 41;
}

static int proc_descriptions(void) {
    pid_t other = getppid();
    int before = failures;
    /* One descriptor free (the table of the layer is full: the file service has
     * places to spare): the open of a file of /proc takes it, and no second
     * one for a pipe. */
    /* In the heap: a static array would raise the program's pages in every stage. */
    int *held = malloc(1100 * sizeof *held), count = 0;
    if (!held) return 1;
    for (; count < 1100; count++) {
        held[count] = open("/dev/null", O_RDONLY);
        if (held[count] < 0) break;
    }
    expect("the table fills", errno == EMFILE, 1);
    if (count > 0) close(held[--count]);
    char stat_path[32];
    snprintf(stat_path, sizeof stat_path, "/proc/%d/stat", (int)getpid());
    int fd = open(stat_path, O_RDONLY);
    expect("the open of /proc/<pid>/stat on the last free descriptor", fd >= 0, 1);
    char text[128] = {0};
    expect("it reads", fd >= 0 && read(fd, text, sizeof text - 1) > 0 && atoi(text) == (int)getpid(), 1);
    if (fd >= 0) close(fd);
    while (count > 0) close(held[--count]);
    free(held);

    printf("posix-procs: proc stage nine\n");
    /* Nine directories of processes open together, each lists and reads the
     * files of its own process. */
    pid_t pids[2] = {getpid(), other};
    int dirs[9], opened = 0;
    for (int i = 0; i < 9; i++) {
        char path[32];
        snprintf(path, sizeof path, "/proc/%d", (int)pids[i % 2]);
        dirs[i] = open(path, O_RDONLY | O_DIRECTORY);
        if (dirs[i] >= 0) opened++;
    }
    expect("nine directories of processes", opened, 9);
    int right = 0;
    for (int i = 0; i < 9; i++)
        if (dirs[i] >= 0 && proc_has_entry(dirs[i], "status")
            && proc_first_number(dirs[i], "stat") == (int)pids[i % 2]) right++;
    expect("each of the nine lists and reads its own process", right, 9);
    for (int i = 0; i < 9; i++) if (dirs[i] >= 0) close(dirs[i]);

    printf("posix-procs: proc stage handler\n");
    /* A handler that opens /proc/<pid> while the code it interrupted opens
     * directories of processes does not hang. */
    struct sigaction action = {.sa_handler = proc_handler}, old;
    sigemptyset(&action.sa_mask);
    expect("handler for the timer", sigaction(SIGALRM, &action, &old), 0);
    timer_t timer_id;
    struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM};
    /* A period well past the time the handler takes (it asks the process
     * service), so that the main code makes progress between signals. */
    struct itimerspec every = {{0, 100000000}, {0, 100000000}};
    expect("timer for the handler", timer_create(CLOCK_MONOTONIC, &event, &timer_id), 0);
    timer_settime(timer_id, 0, &every, NULL);
    /* Until three signals came or three seconds went, whatever the speed of
     * the machine. */
    long limit = proc_now_ns() + 3000000000L;
    while (proc_signals < 3 && proc_now_ns() < limit) {
        char path[32];
        snprintf(path, sizeof path, "/proc/%d", (int)getpid());
        int dir = open(path, O_RDONLY | O_DIRECTORY);
        if (dir >= 0) close(dir);
    }
    timer_delete(timer_id);
    sigaction(SIGALRM, &old, NULL);
    expect("the handler ran while directories opened", proc_signals > 0, 1);
    printf("posix-procs: proc handler ran %d times, the longest took %ld us\n",
           (int)proc_signals, proc_handler_ns / 1000);

    printf("posix-procs: proc stage current directory\n");
    {
        /* The directory of a process is a current directory (stafeto#1785): fchdir takes it, and a
         * relative path leaves /proc from it by "..". */
        char path[32];
        snprintf(path, sizeof path, "/proc/%d", (int)getpid());
        char where[64] = {0};
        struct stat proc, above, motd;
        /* This image has no directory at /proc: ".." of a process needs one. */
        int made = mkdir("/proc", 0555);
        expect("a directory at /proc", made, 0);
        int self = open(path, O_RDONLY | O_DIRECTORY);
        int mounts = open("/proc/mounts", O_RDONLY);
        expect("fchdir of a file of /proc", mounts >= 0 && fchdir(mounts) == -1 ? errno : 0, ENOTDIR);
        close(mounts);
        expect("fchdir of the directory of a process", self >= 0 && fchdir(self) == 0, 1);
        close(self);
        expect("getcwd after it", getcwd(where, sizeof where) != NULL && !strcmp(where, path), 1);
        expect("a file of the process by its name", stat("stat", &motd) == 0 && S_ISREG(motd.st_mode), 1);
        expect(".. of the process is /proc",
               stat("..", &above) == 0 && stat("/proc", &proc) == 0 && above.st_ino == proc.st_ino &&
                   above.st_dev == proc.st_dev, 1);
        expect("a file beside the processes", stat("../mounts", &motd) == 0 && S_ISREG(motd.st_mode), 1);
        expect("a path out of /proc", stat("../../etc/passwd", &motd) == 0 && S_ISREG(motd.st_mode), 1);
        int out = open("../../etc/passwd", O_RDONLY);
        expect("an open out of /proc", out >= 0, 1);
        close(out);
        expect("chdir out of /proc", chdir("../..") == 0 && getcwd(where, sizeof where) && !strcmp(where, "/"), 1);
        /* The same from a directory that chdir made current. */
        expect("chdir to the process", chdir(path), 0);
        expect("a path out of /proc after chdir", stat("../../etc/passwd", &motd) == 0 && S_ISREG(motd.st_mode), 1);
        /* A ".." past a directory of a process, anywhere in the path. */
        snprintf(path, sizeof path, "/proc/%d/../../etc/passwd", (int)getpid());
        expect("a path through a directory of /proc and out", stat(path, &motd) == 0 && S_ISREG(motd.st_mode), 1);
        snprintf(path, sizeof path, "/proc/%d", (int)getpid());
        expect("chdir to the process again", chdir(path), 0);
        char round[48];
        snprintf(round, sizeof round, "../%d/..", (int)getpid());
        expect("a path back into the process and out", stat(round, &above) == 0 && stat("/proc", &proc) == 0 && above.st_ino == proc.st_ino, 1);
        /* A dot leaf names no directory to remove. */
        expect("rmdir of ..", rmdir("..") == -1 ? errno : 0, ENOTEMPTY);
        expect("rmdir of .", rmdir(".") == -1 ? errno : 0, EINVAL);
        /* The file actions of a spawn take the same way out. */
        posix_spawn_file_actions_t actions;
        int status = -1;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_addchdir(&actions, "../../bin");
        expect("posix_spawnp from a directory beside /proc", spawnp_with("procs-child", ".", "cwd", &actions, &status), 0);
        expect("and that child stands in /bin", status, 0);
        posix_spawn_file_actions_destroy(&actions);
        expect("back to the root", chdir("/"), 0);
        proc_names();
        proc_parents();
        proc_links();
        expect("the directory at /proc gone", rmdir("/proc"), 0);
    }

    printf("posix-procs: proc stage fork\n");
    /* The description crosses fork (its own offset in the child) and exec
     * (the node and the offset, a text of the new image). */
    int up = open("/proc/mounts", O_RDONLY);
    char head[8] = {0}, again[8] = {0};
    expect("six bytes of mounts", up >= 0 && read(up, head, 6) == 6 && !memcmp(head, "ramfs ", 6), 1);
    pid_t forked = fork();
    if (forked == 0) {
        char more[8] = {0};
        _exit(read(up, more, 5) == 5 && !memcmp(more, "/ ram", 5) ? 0 : 1);
    }
    reap("a forked child reads the text from its own offset", forked, 0, 0);
    /* The child's read moved the child's offset: the parent's is where it was. */
    expect("the parent's offset stays", read(up, again, 5) == 5 && !memcmp(again, "/ ram", 5), 1);
    expect("back to six", lseek(up, 6, SEEK_SET), 6);
    pid_t execed = fork();
    if (execed == 0) {
        char number[16];
        snprintf(number, sizeof number, "%d", up);
        execl("/bin/procs-child", "procs-child", "proc-fd", number, (char *)NULL);
        _exit(42);
    }
    reap("an exec keeps the description", execed, 0, 0);
    if (up >= 0) close(up);
    proc_threads();
    if (failures == before) printf("posix-procs: proc descriptions ok\n");
    return failures != before;
}
#endif

#include "pshared-key.c"

/* A child that execs its own file again and again: a SIGKILL that lands in the middle of
 * one exec must end the process: the new image's ExecCommit finds no load to commit. */
static int execloop_role(void) {
    for (;;) {
        char *argv[] = {"procs-child", "execloop", NULL};
        execv("/bin/procs-child", argv);
    }
}

#include "fork-stop.c"

/* On four CPUs and more: a child made while every CPU sleeps does not take
 * CPU 0, which the network service shares, and three children that compute
 * stand on three CPUs. A child is reaped before the next is made, so that its
 * mark is gone, and the pause lets the load of the last one out of the
 * window. The status of the child is its CPU. */
/* A child that says its CPU on `out` and sleeps until it is killed. */
static pid_t sleeper(int out, int in, char *cpu) {
    pid_t pid = fork();
    if (pid == 0) {
        char own = (char)sched_getcpu();
        if (write(out, &own, 1) != 1) _exit(1);
        for (;;) pause();
    }
    if (pid > 0 && read(in, cpu, 1) != 1) *cpu = -1;
    return pid;
}

static int end_child(pid_t pid) {
    int status = -1;
    return kill(pid, SIGKILL) == 0 && waitpid(pid, &status, 0) == pid;
}

/* Two sleeping children made 100 ms and two short-lived processes apart, as
 * a server's workers are: different CPUs, neither on CPU 0. A sleeper adds
 * no load and its mark fades; without the count of the siblings the turn
 * comes round to the first one's CPU. */
static int placed_sleepers(void) {
    int ends[2];
    if (pipe(ends) != 0) return 10;
    char first_cpu = -1, second_cpu = -1;
    pid_t first = -1;
    /* A first child with no sibling may take CPU 0 by right on a loaded
     * machine: it is made again. */
    for (int tries = 0; tries < 4; tries++) {
        first = sleeper(ends[1], ends[0], &first_cpu);
        if (first < 0) return 11;
        if (first_cpu != 0 || tries == 3) break;
        if (!end_child(first)) return 12;
        pause_ms(100);
    }
    pause_ms(100);
    int failed = 0;
    for (int i = 0; i < 2; i++) {
        int status = -1;
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        if (pid < 0 || waitpid(pid, &status, 0) != pid) failed = 13;
    }
    pid_t second = sleeper(ends[1], ends[0], &second_cpu);
    if (second < 0) failed = 14;
    else if (!end_child(second)) failed = 15;
    if (!end_child(first)) failed = 16;
    close(ends[0]);
    close(ends[1]);
    if (failed) return failed;
    if (first_cpu <= 0 || second_cpu <= 0 || first_cpu == second_cpu) {
        printf("posix-procs: placement: two sleeping children on the CPUs %d and %d\n", first_cpu, second_cpu);
        return 17;
    }
    return 0;
}

static int placed_cpus(void) {
    enum { ROUNDS = 16, BUSY = 3 };
    int on_boot = 0;
    for (int i = 0; i < ROUNDS; i++) {
        pause_ms(100);
        pid_t pid = fork();
        if (pid == 0) _exit(sched_getcpu());
        int status = -1;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 1;
        if (WEXITSTATUS(status) == 0) on_boot++;
    }
    /* Without the rule that CPU 0 is the last among equals, a quarter of
     * the children stand there. On a slow machine every other CPU may be
     * awake a quarter of a window now and then, and CPU 0 is then the
     * lightest by right. */
    if (on_boot > 2) {
        printf("posix-procs: placement: %d of %d children of an idle parent on CPU 0\n", on_boot, ROUNDS);
        return 2;
    }
    int ends[2];
    if (pipe(ends) != 0) return 3;
    pid_t busy[BUSY];
    unsigned long taken = 0;
    int made = 0, failed = 0;
    while (made < BUSY && !failed) {
        busy[made] = fork();
        if (busy[made] == 0) {
            char cpu = (char)sched_getcpu();
            if (write(ends[1], &cpu, 1) != 1) _exit(1);
            for (;;) __asm__ volatile("");
        }
        if (busy[made] < 0) {
            failed = 4;
            break;
        }
        char cpu = -1;
        if (read(ends[0], &cpu, 1) != 1) failed = 4;
        else taken |= 1UL << cpu;
        made++;
    }
    /* Every child that was made is ended, whatever failed. */
    for (int i = 0; i < made; i++) {
        int status = -1;
        if (kill(busy[i], SIGKILL) != 0 || waitpid(busy[i], &status, 0) != busy[i]) failed = 5;
    }
    if (failed) return failed;
    close(ends[0]);
    close(ends[1]);
    if (__builtin_popcountl(taken) != BUSY) {
        printf("posix-procs: placement: three busy children on the CPUs %#lx\n", taken);
        return 6;
    }
    return placed_sleepers();
}

/* The CPUs of three threads of a child that stands on `home`: every one records its CPU and stays
 * until all have, and CPU 0 comes third, after the CPUs that are neither 0 nor home. */
static pthread_barrier_t turns_all_made;
static int turns_cpu[3];
static void *turns_thread(void *arg) {
    int n = (int)(long)arg;
    turns_cpu[n] = sched_getcpu();
    pthread_barrier_wait(&turns_all_made);
    return NULL;
}

static int turns_child(int home, const cpu_set_t *all) {
    if (sched_getcpu() != home) return 1;
    if (sched_setaffinity(0, sizeof *all, all) != 0) return 2;
    if (pthread_barrier_init(&turns_all_made, NULL, 3) != 0) return 3;
    pthread_t threads[3];
    for (long n = 0; n < 3; n++)
        if (pthread_create(&threads[n], NULL, turns_thread, (void *)n) != 0) return 4;
    for (int n = 0; n < 3; n++)
        if (pthread_join(threads[n], NULL) != 0) return 5;
    if (turns_cpu[0] == 0 || turns_cpu[1] == 0 || turns_cpu[2] != 0) {
        printf("posix-procs: turns: from CPU %d the threads ran on %d, %d, %d\n", home,
               turns_cpu[0], turns_cpu[1], turns_cpu[2]);
        return 6;
    }
    return 0;
}

static int turns_cpus(void) {
    cpu_set_t all;
    if (sched_getaffinity(0, sizeof all, &all) != 0) return 1;
    for (int home = 1; home <= 3; home++) {
        cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(home, &one);
        if (sched_setaffinity(0, sizeof one, &one) != 0) return 2;
        pid_t pid = fork();
        if (pid == 0) _exit(turns_child(home, &all));
        if (sched_setaffinity(0, sizeof all, &all) != 0) return 3;
        int status = -1;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 4;
        if (WEXITSTATUS(status) != 0) {
            printf("posix-procs: turns: the child at home on CPU %d ended with %d\n", home, WEXITSTATUS(status));
            return 5;
        }
    }
    return 0;
}

/* A program that started with equal IDs and changes them keeps its environment. */
static int drop_ids_role(void) {
    if (secure_getenv("TMPDIR") == NULL || seteuid(65534) != 0) return 1;
    return getuid() == 0 && geteuid() == 65534 && secure_getenv("TMPDIR") != NULL ? 0 : 2;
}

/* The variables of the caller that name files (#1807): a program with a set-ID bit takes none of
 * them, and the same program without the bit takes all four. */
#define CALLER_DIR "/tmp/caller-env"

/* tempnam and ctime are deprecated and read the environment all the same. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int caller_env_role(void) {
    int secure = getauxval(23) != 0, bad = 0;
    struct tm at;
    time_t zero = 0;
    /* The zone of the caller is an hour ahead; the zone of the system here is UTC. */
    tzset();
    int zone = localtime_r(&zero, &at) != NULL && at.tm_hour == 1;
    int catalog = catopen("caller", 0) != (nl_catd)-1;
    int mask = getdate("2020-02-03") != NULL;
    char *named = tempnam(NULL, "x");
    int directory = named != NULL && strncmp(named, CALLER_DIR "/", sizeof CALLER_DIR) == 0;
    free(named);
    int variable = secure_getenv("TMPDIR") != NULL;
    /* Universal time has no zone of the caller, and a time past the calendar is an error (#1811). */
    struct tm universal;
    time_t never = LLONG_MAX;
    int utc = gmtime_r(&zero, &universal) != NULL && universal.tm_hour == 0 && universal.tm_gmtoff == 0;
    errno = 0;
    int end = gmtime_r(&never, &universal) == NULL && errno == EOVERFLOW;
    errno = 0;
    end = end && localtime_r(&never, &universal) == NULL && errno == EOVERFLOW && ctime(&never) == NULL;
    if (!utc || !end) {
        printf("posix-procs: callerenv gmtime universal %d, a time past the calendar refused %d\n", utc, end);
        bad |= 32;
    }
    int all[] = {zone, catalog, mask, directory, variable};
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) bad |= (all[i] == secure) << i;
    printf("posix-procs: callerenv secure %d takes TZ %d NLSPATH %d DATEMSK %d TMPDIR %d secure_getenv %d\n",
           secure, zone, catalog, mask, directory, variable);
    return bad;
}
#pragma clang diagnostic pop

#if !CHANGE_STEPS
/* The share of one user of the places of the RAM file service (#718). The programs: */
extern int stafeto_probe_places_fill(void);
extern int stafeto_probe_places_drop(int count);
int stafeto_probe_loader_start(unsigned mode);
void stafeto_probe_loader_disable(void);

/* What a holder came to. `placeshog`: the clones of its chain, the programs it started with a
 * forged Files channel at its share, the error that ended them, the error of an exec at its share
 * and that of one forged start with room below the share. `placesfill`: its clones and the error
 * of its fork after them. */
struct taken {
    int clones, starts, refusal, exec, below;
};

/* The most of those programs the holder starts. */
enum { FORGED_MOST = 100 };

static void run_role(const char *path, const char *name, const posix_spawnattr_t *attr);

/* Waits for the writer of the release to close it. The pipe service refuses a wait with
 * EAGAIN while the waits of this tree of processes are all taken, and the holders' programs
 * are more than those: they ask again. */
static int places_wait_release(void) {
    char go = 0;
    ssize_t got;
    while ((got = read(11, &go, 1)) < 0 && errno == EAGAIN) pause_ms(50);
    return got == 0 ? 0 : 1;
}

/* A program that a holder started: it holds its places until the release closes. */
/* The levels the kernel gives a program that asks by itself (stafeto#1937), as the bits of
 * `level_by_syscall`: ALL_LEVELS for a program whose ceiling is 31, none for a program of another
 * user than root, whose ceiling is the level of the ordinary programs. */
#define ALL_LEVELS 15
#define LOW_LEVELS 12
int level_by_syscall(void);
int level_spin(void);

static void reap(const char *what, pid_t pid, int code, int signal);
static int spawn_file(pid_t *pid, const char *path, char *const argv[], char *const envp[],
                      const posix_spawnattr_t *attr);

static int level_locks_role(void);
static int level_cost_role(void);
static int level_waits_role(void);

static int levelask_role(void) { _exit(64 + level_by_syscall()); }

/* A user's program asks for a real-time policy: EPERM from the library, and from the kernel
 * no FIFO thread by either call. It leaves a thread that spins at its level for a second. */
static int levelspin_role(void) {
    struct sched_param param = {.sched_priority = 1};
    expect("SCHED_FIFO of a user", pthread_setschedparam(pthread_self(), SCHED_FIFO, &param), EPERM);
    expect("SCHED_RR of a user", pthread_setschedparam(pthread_self(), SCHED_RR, &param), EPERM);
    int made = level_spin();
    expect("FIFO by the system calls of a user", made, 0);
    nanosleep(&(struct timespec){.tv_sec = 1, .tv_nsec = 100000000}, NULL);
    return failures ? 1 : 0;
}

/* The longest time a thread of root waits for its CPU beside that thread of user 1000. Both
 * stand on CPU 0, at the level of the ordinary programs: round robin gives a wait of a few
 * quanta of 4 ms, and a FIFO thread the whole second of its spin. The bound leaves room for a
 * loaded host. */
static int levelfifo_role(void) {
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(0, &one);
    expect("the mask", sched_setaffinity(0, sizeof one, &one), 0);
    char *argv[] = {"procs-child", "levelspin", NULL};
    char *envp[] = {NULL};
    pid_t child = fork();
    if (child == 0) {
        if (setuid(1000) == 0) execve("/bin/procs-child", argv, envp);
        _exit(101);
    }
    expect("the spinning program", child > 0, 1);
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    long last = t.tv_sec * 1000000 + t.tv_nsec / 1000, longest = 0;
    int status = -1;
    pid_t done = 0;
    while (child > 0 && done == 0) {
        done = waitpid(child, &status, WNOHANG);
        clock_gettime(CLOCK_MONOTONIC, &t);
        long now = t.tv_sec * 1000000 + t.tv_nsec / 1000;
        if (now - last > longest) longest = now - last;
        last = now;
    }
    expect("the end of the spinning program", done == child && status == 0, 1);
    printf("posix-procs: levels: longest wait beside a spinning thread of a user %ld us\n",
           longest);
    expect("the wait is a few quanta", longest < 500000, 1);
    return failures ? 1 : 0;
}

/* Starts `path` in role `name` with `attr` and gives the status it ends with. */
static void level_child(const char *what, const char *path, const char *name,
                        const posix_spawnattr_t *attr, int bits) {
    char *argv[] = {"procs-child", (char *)name, NULL};
    char *envp[] = {NULL};
    pid_t pid = -1;
    expect(what, spawn_file(&pid, path, argv, envp, attr), 0);
    if (pid > 0) reap(what, pid, 64 + bits, 0);
}

/* The set-user-ID root program a user started: it has the ceiling of its caller, the children
 * its root user makes have 31, and a child it makes with its real user ID has 2. */
static int levelset_role(void) {
    pid_t pid = fork();
    if (pid == 0) _exit(64 + level_by_syscall());
    expect("a child of a set-user-ID root program", pid > 0, 1);
    if (pid > 0) reap("a child of a set-user-ID root program", pid, 64 + ALL_LEVELS, 0);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_RESETIDS);
    level_child("a spawn with RESETIDS of a set-user-ID program", "/bin/procs-child", "levelask",
                &attr, 0);
    posix_spawnattr_destroy(&attr);
    expect("a set-user-ID root program itself", level_by_syscall(), 0);
    struct sched_param param = {.sched_priority = 1};
    expect("SCHED_FIFO of a set-user-ID program",
           pthread_setschedparam(pthread_self(), SCHED_FIFO, &param), EPERM);
    expect("SCHED_RR of a set-user-ID program",
           pthread_setschedparam(pthread_self(), SCHED_RR, &param), EPERM);
    return failures ? 1 : 0;
}

/* The program a program like doas starts: its top is the one of every program of the line,
 * so SCHED_FIFO 32 puts it at level 30. */
static int leveltop_role(void) {
    struct sched_param param = {.sched_priority = 32};
    expect("SCHED_FIFO 32 after a set-user-ID program",
           pthread_setschedparam(pthread_self(), SCHED_FIFO, &param), 0);
    extern int stafeto_level(void);
    expect("its level", stafeto_level() >> 8 & 0xff, 30);
    return failures ? 1 : 0;
}

/* A set-user-ID root program a user started, which takes root's identity and execs, as doas
 * does. */
static int leveldoas_role(void) {
    char *argv[] = {"procs-child", "leveltop", NULL};
    char *envp[] = {NULL};
    expect("the identity of root", setuid(0), 0);
    execve("/bin/procs-child", argv, envp);
    return 100;
}

static void *level_idle(void *arg) { return arg; }

/* A program of root under SCHED_FIFO gives up root and forks: the child has no real-time
 * policy, and its threads and its exec work. */
static int levelfork_role(void) {
    struct sched_param param = {.sched_priority = 5};
    expect("SCHED_FIFO of root", pthread_setschedparam(pthread_self(), SCHED_FIFO, &param), 0);
    expect("the end of root", setuid(1000), 0);
    pid_t pid = fork();
    if (pid == 0) {
        int policy = -1;
        expect("the policy", pthread_getschedparam(pthread_self(), &policy, &param), 0);
        expect("it is SCHED_OTHER", policy, SCHED_OTHER);
        expect("its priority", param.sched_priority, 0);
        expect("SCHED_OTHER again", pthread_setschedparam(pthread_self(), SCHED_OTHER, &param), 0);
        pthread_t thread;
        int made = pthread_create(&thread, NULL, level_idle, NULL);
        expect("a thread", made, 0);
        if (made == 0) expect("its end", pthread_join(thread, NULL), 0);
        char *argv[] = {"procs-child", "levelask", NULL};
        char *envp[] = {NULL};
        if (!failures) execve("/bin/procs-child", argv, envp);
        _exit(101);
    }
    expect("the child of a program that gave up root", pid > 0, 1);
    if (pid > 0) reap("the child of a program that gave up root", pid, 64, 0);
    return failures ? 1 : 0;
}

/* The starts of a program, by root and by user 1000. */
static int levelcall_role(void) {
    char *ask[] = {"procs-child", "levelask", NULL};
    char *set[] = {"procs-child", "levelset", NULL};
    char *envp[] = {NULL};
    pid_t pid = fork();
    if (pid == 0) _exit(64 + level_by_syscall());
    expect("a fork of root", pid > 0, 1);
    if (pid > 0) reap("a child of root", pid, 64 + ALL_LEVELS, 0);
    level_child("a spawn of root", "/bin/procs-child", "levelask", NULL, ALL_LEVELS);

    for (int how = 0; how < 5; how++) {
        static const char *const names[] = {
            "user 1000 after exec", "a spawn of user 1000", "a fork of user 1000",
            "a set-user-ID program user 1000 execs", "a set-user-ID program user 1000 spawns"};
        pid = fork();
        if (pid == 0) {
            if (setuid(1000) != 0) _exit(100);
            if (how == 0) execve("/bin/procs-child", ask, envp);
            if (how == 3) execve("/bin/procs-setid", set, envp);
            if (how == 1) level_child(names[how], "/bin/procs-child", "levelask", NULL, 0);
            if (how == 4) {
                pid_t set_pid = -1;
                expect(names[how], spawn_file(&set_pid, "/bin/procs-setid", set, envp, NULL), 0);
                if (set_pid > 0) reap(names[how], set_pid, 0, 0);
            }
            if (how == 2) {
                pid_t grand = fork();
                if (grand == 0) _exit(64 + level_by_syscall());
                expect(names[how], grand > 0, 1);
                if (grand > 0) reap(names[how], grand, 64, 0);
            }
            _exit(how == 0 || how == 3 ? 101 : failures ? 1 : 0);
        }
        expect(names[how], pid > 0, 1);
        /* The exec cases end with the status of the new image. */
        if (pid > 0) reap(names[how], pid, how == 0 ? 64 : 0, 0);
    }

    /* A spawn below the parent's top: the child's limit is its level and one above. */
    struct sched_param param = {.sched_priority = 5};
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER);
    posix_spawnattr_setschedpolicy(&attr, SCHED_FIFO);
    posix_spawnattr_setschedparam(&attr, &param);
    level_child("a child of root below its top", "/bin/procs-child", "levelask", &attr, LOW_LEVELS);
    posix_spawnattr_destroy(&attr);

    char *doas[] = {"procs-child", "leveldoas", NULL};
    for (int spawned = 0; spawned < 2; spawned++) {
        const char *what = spawned ? "a program like doas that user 1000 spawns"
                                   : "a program like doas that user 1000 execs";
        pid = fork();
        if (pid == 0) {
            if (setuid(1000) != 0) _exit(100);
            if (spawned) {
                pid_t set_pid = -1;
                expect(what, spawn_file(&set_pid, "/bin/procs-setid", doas, envp, NULL), 0);
                if (set_pid > 0) reap(what, set_pid, 0, 0);
            } else {
                execve("/bin/procs-setid", doas, envp);
                _exit(101);
            }
            _exit(failures ? 1 : 0);
        }
        expect(what, pid > 0, 1);
        if (pid > 0) reap(what, pid, 0, 0);
    }
    run_role("/bin/procs-child", "levelfork", NULL);
    return failures ? 1 : 0;
}

static int places_wait_role(void) {
    close(10);
    return places_wait_release();
}

/* User 1000: a chain of clones up to its share, then programs started with a closed endpoint
 * for Files and no clone of the session, whose sessions the loader makes with no clone behind
 * them; then one more such start once the chain has given some places back. */
static int places_hog_role(void) {
    struct taken said = {-2, 0, 0, 0, -1};
    if (setuid(1000) == 0) {
        said.clones = stafeto_probe_places_fill();
        if (stafeto_probe_loader_start(10) != 0) return 2;
        pid_t pid = -1;
        while (said.starts < FORGED_MOST) {
            said.refusal = spawn(&pid, "placeswait", NULL, NULL);
            if (said.refusal != 0) break;
            said.starts++;
        }
        /* An exec takes a place for the session of its image. It comes after the starts: an exec
         * that goes through takes the holder and its report with it. */
        char *next[] = {"procs-child", "exit7", NULL};
        char *none[] = {NULL};
        execve("/bin/procs-child", next, none);
        said.exec = errno;
        stafeto_probe_places_drop(3);
        /* The places come back in the service's own work. */
        for (int try = 0; try < 50; try++) {
            said.below = spawn(&pid, "placeswait", NULL, NULL);
            if (said.below == 0) break;
            pause_ms(10);
        }
        stafeto_probe_loader_disable();
    }
    if (write(10, &said, sizeof said) != sizeof said) return 3;
    close(10);
    return places_wait_release() == 0 ? 0 : 4;
}

/* User 1001, when user 1000 holds its share: a chain of clones up to the places kept for user 0,
 * after which its fork is refused. */
static int places_fill_role(void) {
    struct taken said = {-2, 0, 0, 0, 0};
    if (setuid(1001) == 0) {
        said.clones = stafeto_probe_places_fill();
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        if (pid < 0) said.refusal = errno;
        else waitpid(pid, NULL, 0);
    }
    if (write(10, &said, sizeof said) != sizeof said) return 3;
    close(10);
    return places_wait_release() == 0 ? 0 : 4;
}

/* Another user still forks. */
static int places_other_role(void) {
    if (setuid(1001) != 0) return 2;
    pid_t pid = fork();
    if (pid == 0) _exit(7);
    if (pid < 0) {
        printf("posix-procs: a fork by user 1001 beside the holder gave %d (%s)\n", errno,
               strerror(errno));
        return 3;
    }
    reap("the fork of user 1001", pid, 7, 0);
    return failures ? 1 : 0;
}

/* A holder in the role `role`, started by the caller; it ends, with its programs, once
 * `*release` is closed. */
static pid_t places_hog(const char *role, struct taken *said, int *release) {
    int up[2], down[2];
    *said = (struct taken){-3, 0, 0, 0, -1};
    *release = -1;
    if (pipe(up) != 0 || pipe(down) != 0) return -1;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, up[1], 10);
    posix_spawn_file_actions_adddup2(&actions, down[0], 11);
    posix_spawn_file_actions_addclose(&actions, up[0]);
    posix_spawn_file_actions_addclose(&actions, up[1]);
    posix_spawn_file_actions_addclose(&actions, down[0]);
    posix_spawn_file_actions_addclose(&actions, down[1]);
    pid_t pid = -1;
    expect("spawn of a holder of places", spawn(&pid, role, &actions, NULL), 0);
    posix_spawn_file_actions_destroy(&actions);
    close(up[1]);
    close(down[0]);
    if (pid <= 0 || read(up[0], said, sizeof *said) != sizeof *said) said->clones = -3;
    close(up[0]);
    /* No later holder keeps the release of this one open. */
    fcntl(down[1], F_SETFD, FD_CLOEXEC);
    *release = down[1];
    return pid;
}

/* A superuser's child of init's client, as an SSH server is: a user below it that holds its share
 * stops neither its forks and set-ID starts nor another user's forks, the places kept for user 0
 * serve it when another user has taken the rest, and the places come back when the holder ends by
 * exit or by SIGKILL. */
static int places_root_role(void) {
    struct taken first;
    int release = -1;
    pid_t hog = places_hog("placeshog", &first, &release);
    printf("posix-procs: places: user 1000 holds %d clones and %d forged starts (then %d), "
           "exec %d, below the share %d\n",
           first.clones, first.starts, first.refusal, first.exec, first.below);
    expect("the chain of user 1000 stops below its share",
           first.clones > 32 && first.clones <= 192, 1);
    expect("the forged starts of user 1000 end at its share",
           first.starts < 2 && first.refusal != 0, 1);
    expect("the error of a forged start of user 1000 at its share", first.refusal, EAGAIN);
    expect("an exec by user 1000 at its share", first.exec, EAGAIN);
    expect("a forged start of user 1000 below its share", first.below, 0);

    run_role("/bin/procs-child", "placesother", NULL);

    struct taken rest;
    int rest_release = -1;
    pid_t filler = places_hog("placesfill", &rest, &rest_release);
    printf("posix-procs: places: user 1001 holds %d clones beside it, then its fork gave %d\n",
           rest.clones, rest.refusal);
    expect("user 1001 takes what users have left", rest.clones > 0 && rest.clones < 192, 1);
    expect("a fork by user 1001 with the places of users taken", rest.refusal, EAGAIN);

    /* What is left is kept for user 0. */
    pid_t child = fork();
    if (child == 0) _exit(7);
    expect("a fork by the superuser beside the holder", child < 0 ? errno : 0, 0);
    if (child > 0) reap("the fork beside the holder", child, 7, 0);
    char *argv[] = {"posix-procs", "exit7", NULL};
    char *envp[] = {NULL};
    pid_t setid = -1;
    int e = posix_spawn(&setid, "/bin/procs-setid", NULL, NULL, argv, envp);
    expect("a set-ID start beside the holder", e, 0);
    if (e == 0) reap("the set-ID program beside the holder", setid, 7, 0);
    close(rest_release);
    if (filler > 0) reap("the holder of the rest", filler, 0, 0);

    close(release);
    if (hog > 0) reap("the first holder of places", hog, 0, 0);
    /* The places of ended processes come back in the service's own work: a holder that got
     * fewer than the first is released and another one tries. */
    for (int round = 0; round < 2 && !failures; round++) {
        struct taken again;
        for (int try = 0;; try++) {
            hog = places_hog("placeshog", &again, &release);
            if (again.clones == first.clones || try == 50) break;
            close(release);
            reap("a short holder of places", hog, 0, 0);
            pause_ms(10);
        }
        expect("the places came back", again.clones, first.clones);
        if (round == 0) {
            /* The next round finds what a killed holder left. */
            expect("kill the holder", kill(hog, SIGKILL), 0);
            reap("the killed holder of places", hog, 0, SIGKILL);
            close(release);
        } else {
            close(release);
            reap("the last holder of places", hog, 0, 0);
        }
    }
    if (!failures) printf("posix-procs: places: starts beside a full share ok\n");
    return failures ? 1 : 0;
}
#endif

#if !CHANGE_STEPS
/* The share of one user of the process service (#719): its records, its pool of memory and its
 * places of the loaders. */

/* What one holder of user 1000 came to: what it made, the errno that refused the next (0 for
 * none), and the errno of an exec made after that refusal (0 for an exec that went through). */
struct claim {
    int made, refusal, code;
};

/* The holders one case starts at most, and the counters of refused starts. */
enum { HOLDERS_MOST = 16, REFUSAL_COUNTS = 16 };

/* The indices of the counters of refused starts (proto_process REFUSED_*). */
enum { REFUSED_OF_LOADERS = 1, REFUSED_OF_USER = 7, REFUSED_OF_USER_LOADERS = 8, REFUSED_OF_USER_POOL = 9 };

/* The image an exec of a holder gives when it goes through. */
static int users_execed_role(void) {
    int e = 0;
    if (write(10, &e, sizeof e) != sizeof e) return 2;
    for (;;) pause();
}

/* The forks a holder asks for once it can start no more: alone, and, for a holder of loads,
 * beside a thread that ticks every millisecond. `asks` counts the refusals the service counted
 * for each, one for every time the fork asked it,
 * `gap` is the longest time in ms between two ticks. */
struct forks {
    int error, ms, asks, beside, beside_asks, gap;
};

static int ms_between(const struct timespec *from, const struct timespec *to) {
    return (int)((to->tv_sec - from->tv_sec) * 1000 + (to->tv_nsec - from->tv_nsec) / 1000000);
}

static void refused_fork(int *error, int *ms, int *asks) {
    unsigned long long before[REFUSAL_COUNTS] = {0}, after[REFUSAL_COUNTS] = {0};
    struct timespec began, ended;
    stafeto_probe_start_refusals(before, REFUSAL_COUNTS);
    clock_gettime(CLOCK_MONOTONIC, &began);
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    *error = pid < 0 ? errno : 0;
    clock_gettime(CLOCK_MONOTONIC, &ended);
    stafeto_probe_start_refusals(after, REFUSAL_COUNTS);
    if (pid > 0) waitpid(pid, NULL, 0);
    *ms = ms_between(&began, &ended);
    *asks = 0;
    for (int k = 0; k < REFUSAL_COUNTS; k++) *asks += (int)(after[k] - before[k]);
}

static atomic_int beat_count, beat_gap, beat_stop;

static void *ticker(void *arg) {
    (void)arg;
    struct timespec last, now;
    clock_gettime(CLOCK_MONOTONIC, &last);
    while (!atomic_load(&beat_stop)) {
        pause_ms(1);
        clock_gettime(CLOCK_MONOTONIC, &now);
        int gap = ms_between(&last, &now);
        if (gap > atomic_load(&beat_gap)) atomic_store(&beat_gap, gap);
        atomic_fetch_add(&beat_count, 1);
        last = now;
    }
    return NULL;
}

static void ticks_past(int past) {
    while (atomic_load(&beat_count) < past) pause_ms(1);
}

static void refused_fork_beside_a_thread(struct forks *said) {
    pthread_t thread;
    said->beside = pthread_create(&thread, NULL, ticker, NULL);
    if (said->beside != 0) return;
    ticks_past(5);
    atomic_store(&beat_gap, 0);
    int ms;
    refused_fork(&said->beside, &ms, &said->beside_asks);
    ticks_past(atomic_load(&beat_count) + 2);
    said->gap = atomic_load(&beat_gap);
    atomic_store(&beat_stop, 1);
    pthread_join(thread, NULL);
}

/* User `uid` in a group of its own, which ends with SIGKILL: bare forks up to 32, or loads held
 * open. With `asks`, once it can start no more it forks, and after a refusal it tries an exec;
 * without, it says what it made and waits. */
static int users_hog_role(uid_t uid, int loads, int asks) {
    struct claim said = {0, 0, 0};
    if (setpgid(0, 0) != 0 || setuid(uid) != 0) return 2;
    if (loads) {
        int held = stafeto_probe_hold_loads();
        said.made = held & 0xff;
        said.refusal = held >> 8 & 0xff;
        said.code = held >> 16;
    } else {
        while (said.made < 32) {
            int pid = stafeto_probe_fork_bare(bare_park, NULL, NULL);
            if (pid <= 0) {
                said.refusal = -pid;
                break;
            }
            said.made++;
        }
    }
    if (write(10, &said, sizeof said) != sizeof said) return 3;
    if (asks && (said.refusal != 0 || said.made == 32)) {
        struct forks forks = {0};
        refused_fork(&forks.error, &forks.ms, &forks.asks);
        if (loads) refused_fork_beside_a_thread(&forks);
        if (write(10, &forks, sizeof forks) != sizeof forks) return 5;
    }
    if (asks && said.refusal != 0) {
        char *next[] = {"procs-child", "usersexeced", NULL};
        char *envp[] = {NULL};
        unsigned long long before[REFUSAL_COUNTS] = {0}, after[REFUSAL_COUNTS] = {0};
        stafeto_probe_start_refusals(before, REFUSAL_COUNTS);
        execve("/bin/procs-child", next, envp);
        int refused[2] = {errno, 0};
        stafeto_probe_start_refusals(after, REFUSAL_COUNTS);
        refused[1] = (int)(after[REFUSED_OF_USER_LOADERS] - before[REFUSED_OF_USER_LOADERS]);
        if (write(10, refused, sizeof refused) != sizeof refused) return 4;
    }
    for (;;) pause();
}

/* Another user forks and starts a program: its exit status is the errno of the first that
 * fails, 0 when both went through. */
static int users_other_role(void) {
    if (setuid(1001) != 0) return 200;
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    if (pid < 0) return errno;
    reap("the fork of user 1001", pid, 0, 0);
    int e = spawn(&pid, "exit7", NULL, NULL);
    if (e != 0) return e;
    reap("the program of user 1001", pid, 7, 0);
    return failures ? 201 : 0;
}

/* The holders of one case, started one after the other until one makes nothing or none starts. */
struct claims {
    pid_t holder[HOLDERS_MOST];
    int holders, made, refusal, exec, asked, start, code;
    /* Over the holders that could start no more: how many made 32 and how many were refused
     * below that; the errno of their forks (-1: they differ), the longest and the shortest of
     * those, the fewest and the most asks of a fork alone and the most beside a thread, the
     * longest gap of the thread's ticks. */
    int children, short_of, fork_error, longest, shortest, fewest, most, beside_error,
        beside_asks, gap;
};

/* The holders of each of the `count` roles in turn. With `asks` they are roles that ask for more
 * once they are full, and report what those forks and that exec met. */
static void users_claim(struct claims *all, const char *const *roles, int count, int asks) {
    *all = (struct claims){.exec = -1, .shortest = INT_MAX, .fewest = INT_MAX};
    for (int r = 0; r < count; r++) {
        while (all->holders < HOLDERS_MOST) {
            int up[2];
            if (pipe(up) != 0) return;
            posix_spawn_file_actions_t actions;
            posix_spawn_file_actions_init(&actions);
            posix_spawn_file_actions_adddup2(&actions, up[1], 10);
            posix_spawn_file_actions_addclose(&actions, up[0]);
            posix_spawn_file_actions_addclose(&actions, up[1]);
            pid_t pid = -1;
            all->start = spawn(&pid, roles[r], &actions, NULL);
            posix_spawn_file_actions_destroy(&actions);
            close(up[1]);
            if (all->start != 0) {
                close(up[0]);
                return;
            }
            all->holder[all->holders++] = pid;
            struct claim said = {0, -1, 0};
            if (read(up[0], &said, sizeof said) != sizeof said) said.refusal = -1;
            all->made += said.made;
            if (asks && (said.refusal > 0 || said.made == 32)) {
                struct forks f = {0};
                if (read(up[0], &f, sizeof f) != sizeof f) f.error = -1;
                int first = all->children + all->short_of == 0;
                all->fork_error = first || all->fork_error == f.error ? f.error : -1;
                all->beside_error = first || all->beside_error == f.beside ? f.beside : -1;
                if (said.made == 32) all->children++;
                else all->short_of++;
                if (f.ms > all->longest) all->longest = f.ms;
                if (f.ms < all->shortest) all->shortest = f.ms;
                if (f.asks < all->fewest) all->fewest = f.asks;
                if (f.asks > all->most) all->most = f.asks;
                if (f.beside_asks > all->beside_asks) all->beside_asks = f.beside_asks;
                if (f.gap > all->gap) all->gap = f.gap;
            }
            if (asks && said.refusal > 0) {
                all->refusal = said.refusal;
                all->code = said.code;
                int e[2] = {-1, -1};
                if (read(up[0], e, sizeof e) != sizeof e) e[0] = -1;
                all->exec = e[0];
                all->asked = e[1];
            }
            close(up[0]);
            if (said.made == 0) break;
        }
    }
}

static void users_release(struct claims *all) {
    for (int i = 0; i < all->holders; i++) kill(-all->holder[i], SIGKILL);
    for (int i = 0; i < all->holders; i++)
        reap("a holder of a share", all->holder[i], 0, SIGKILL);
}

static int spawn_file(pid_t *pid, const char *path, char *const argv[], char *const envp[],
                      const posix_spawnattr_t *attr);

/* The status user 1001's fork ends with, -1 when the role did not start. */
static int users_other(void) {
    char *argv[] = {"procs-child", "usersother", NULL};
    char *envp[] = {NULL};
    pid_t pid = -1;
    if (spawn_file(&pid, "/bin/procs-child", argv, envp, NULL) != 0) return -1;
    int status = -1;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

/* The holders of one case: whom they are, the counter of the refusal they meet, its errno,
 * what user 1001's fork and start come to, and what they make (0: the case says nothing). */
struct share {
    const char *what;
    const char *roles[3];
    /* The same holders that take their share and ask for nothing more. */
    const char *counted[3];
    int count, counter, refusal, other, made;
};

/* One case: the holders take all they can, then the superuser forks and makes a set-ID start
 * and user 1001 forks and starts a program. No limit refuses the superuser. */
static void users_case(const struct share *share) {
    const char *what = share->what;
    unsigned long long before[REFUSAL_COUNTS] = {0}, held[REFUSAL_COUNTS] = {0};
    unsigned long long rooted[REFUSAL_COUNTS] = {0}, after[REFUSAL_COUNTS] = {0};
    unsigned long counts = stafeto_probe_start_refusals(before, REFUSAL_COUNTS);
    struct claims all;
    users_claim(&all, share->roles, share->count, 1);
    stafeto_probe_start_refusals(held, REFUSAL_COUNTS);

    pid_t child = fork();
    if (child == 0) _exit(7);
    int forked = child < 0 ? errno : 0;
    if (child > 0) reap("the fork beside the holders", child, 7, 0);
    char *argv[] = {"posix-procs", "exit7", NULL};
    char *envp[] = {NULL};
    pid_t setid = -1;
    int started = posix_spawn(&setid, "/bin/procs-setid", NULL, NULL, argv, envp);
    if (started == 0) reap("the set-ID program beside the holders", setid, 7, 0);
    stafeto_probe_start_refusals(rooted, REFUSAL_COUNTS);
    int second = users_other();
    stafeto_probe_start_refusals(after, REFUSAL_COUNTS);

    printf("posix-procs: users: %s: forks of holders %d..%d ms, asks alone %d at least, beside a "
           "thread %d at most, ticks %d ms apart at most\n",
           what, all.shortest, all.longest, all.fewest, all.beside_asks, all.gap);
    printf("posix-procs: users: %s: %d holders made %d, refusal %d, exec %d, a holder start %d; "
           "root fork %d, set-ID %d; user 1001 %d; refused",
           what, all.holders, all.made, all.refusal, all.exec, all.start, forked, started,
           second);
    for (unsigned long k = 0; k < counts; k++) printf(" %llu", after[k] - before[k]);
    printf("\n");

    char name[96];
#define USERS_EXPECT(text, got, want) \
    (snprintf(name, sizeof name, "users: %s: %s", what, text), expect(name, got, want))
    USERS_EXPECT("a fork by the superuser", forked, 0);
    USERS_EXPECT("a set-ID start", started, 0);
    USERS_EXPECT("a start by user 1001", second, share->other);
    USERS_EXPECT("the refusal of the holders", all.refusal, share->refusal);
    USERS_EXPECT("their refusal is counted", held[share->counter] > before[share->counter], 1);
    int others = 0;
    for (unsigned long k = 0; k < counts; k++) {
        others += (int)(after[k] - rooted[k]);
        if (rooted[k] != held[k]) {
            snprintf(name, sizeof name, "users: %s: refused[%lu] of the superuser", what, k);
            expect(name, (int)(rooted[k] - held[k]), 0);
        }
    }
    USERS_EXPECT("refusals of user 1001", others > 0, share->other != 0);
    if (share->counter == REFUSED_OF_USER) {
        /* 160 records of user 1000: the holders and their forks; a holder that made nothing
         * changed its user with the share full. */
        /* {CHILD_MAX} is what the forks of the user reach. */
        USERS_EXPECT("the records of user 1000", all.made + all.holders - 1,
                     (int)sysconf(_SC_CHILD_MAX));
        USERS_EXPECT("holders at 32 children and at the share",
                     all.children > 0 && all.short_of > 0, 1);
        USERS_EXPECT("their forks", all.fork_error, EAGAIN);
        /* A limit that no load frees is told at once: a fork that waited would ask again. */
        USERS_EXPECT("the fewest asks of their forks", all.fewest, 1);
        USERS_EXPECT("the most asks of their forks", all.most, 1);
    } else if (share->counter == REFUSED_OF_USER_LOADERS) {
        USERS_EXPECT("the loads they hold", all.made, share->made);
        USERS_EXPECT("an exec of a holder", all.exec, EAGAIN);
        /* The service says that a place is missing (AGAIN_PLACE), which the layer's errno, as
         * an older layer's, reads as EAGAIN. */
        USERS_EXPECT("the code of the refusal", all.code, 512);
        /* The layer asks again after 1 to 8 ms and then every 16 ms, for a second in all: a
         * process with one thread in fork and in exec, one with more in neither fork. */
        USERS_EXPECT("the asks of a refused exec are many", all.asked > 10, 1);
        USERS_EXPECT("the fork of a holder", all.fork_error, EAGAIN);
        USERS_EXPECT("a fork alone asks for a second", all.fewest > 10 && all.shortest >= 900, 1);
        USERS_EXPECT("the fork beside a thread", all.beside_error, EAGAIN);
        USERS_EXPECT("a fork beside a thread asks once", all.beside_asks, 1);
        /* Well under the second of a fork that waits with its threads stopped. */
        USERS_EXPECT("the other thread keeps running", all.gap < 500, 1);
    } else {
        USERS_EXPECT("the holders made programs", all.made > 0, 1);
        USERS_EXPECT("an exec of a holder", all.exec, ENOMEM);
        USERS_EXPECT("the forks of the holders", all.fork_error, ENOMEM);
        USERS_EXPECT("the fewest asks of their forks", all.fewest, 1);
        USERS_EXPECT("the most asks of their forks", all.most, 1);
    }
    users_release(&all);

    /* What an ended holder took comes back in the service's own work. The count alone is
     * checked, and a refused fork or exec of a loader takes a second: these holders ask for
     * none. */
    int made = all.made;
    for (int try = 0;; try++) {
        users_claim(&all, share->counted, share->count, 0);
        users_release(&all);
        if (all.made == made || try == 50) break;
        pause_ms(20);
    }
    USERS_EXPECT("the share came back after SIGKILL", all.made, made);
#undef USERS_EXPECT
}

/* The bursts of an ordinary shell (#719): BusyBox's ash of user 1000 starts many programs at
 * once, each of which takes a place of the loaders while it loads. A round that loses a command
 * or a stage of a pipeline is counted. */
#define BURST_CAT " | /bin/cat"
#define BURST_CAT7 BURST_CAT BURST_CAT BURST_CAT BURST_CAT BURST_CAT BURST_CAT BURST_CAT
#define BURST_PIPELINE(cats, rounds) \
    "i=0; bad=0; while [ $i -lt " #rounds " ]; do r=$(/bin/cat /bin/data" cats "); " \
    "[ \"$r\" = data ] || bad=$((bad+1)); i=$((i+1)); done; echo bad=$bad"
#define BURST_AT_ONCE(rounds) \
    "i=0; bad=0; while [ $i -lt " #rounds " ]; do p=; j=0; while [ $j -lt 16 ]; do " \
    "/bin/cat /dev/null & p=\"$p $!\"; j=$((j+1)); done; " \
    "for c in $p; do wait $c || bad=$((bad+1)); done; i=$((i+1)); done; echo bad=$bad"

static void burst(const char *what, const char *script, int all_through) {
    unsigned long long before[16] = {0}, after[16] = {0};
    unsigned long counts = stafeto_probe_start_refusals(before, 16);
    int out[2];
    if (pipe(out) != 0) {
        expect("burst: pipe", errno, 0);
        return;
    }
    struct timespec began, ended;
    clock_gettime(CLOCK_MONOTONIC, &began);
    pid_t child = fork();
    if (child == 0) {
        char *argv[] = {"busybox", "ash", "-c", (char *)script, NULL};
        if (setuid(1000) != 0 || dup2(out[1], 1) < 0 || dup2(out[1], 2) < 0) _exit(120);
        close(out[0]);
        close(out[1]);
        execv("/bin/cat", argv);
        _exit(121);
    }
    close(out[1]);
    /* The last line holds the count; the earlier ones are the shell's complaints. */
    char said[512];
    size_t held = 0;
    ssize_t n;
    while ((n = read(out[0], said + held, sizeof said - 1 - held)) > 0) {
        held += (size_t)n;
        if (held > sizeof said / 2) {
            fwrite(said, 1, held - 64, stdout);
            memmove(said, said + held - 64, 64);
            held = 64;
        }
    }
    said[held] = 0;
    close(out[0]);
    int status = -1;
    if (child > 0) waitpid(child, &status, 0);
    clock_gettime(CLOCK_MONOTONIC, &ended);
    stafeto_probe_start_refusals(after, 16);
    long ms = (ended.tv_sec - began.tv_sec) * 1000 + (ended.tv_nsec - began.tv_nsec) / 1000000;
    printf("%s", said);
    printf("posix-procs: burst: %s: status %d, %ld ms, refused", what, status, ms);
    for (unsigned long k = 0; k < counts; k++) printf(" %llu", after[k] - before[k]);
    printf("\n");
    char name[96];
    snprintf(name, sizeof name, "burst: %s: every command came through", what);
    const char *bad = said;
    int clean = strstr(said, "bad=0\n") != NULL;
    while ((bad = strstr(bad, "bad=")) != NULL) {
        if (bad[4] != '0') clean = 0;
        bad += 4;
    }
    if (all_through) expect(name, status == 0 && clean, 1);
}

static void bursts(void) {
    burst("a pipeline of 8", BURST_PIPELINE(BURST_CAT7, 10), 1);
    burst("a pipeline of 16", BURST_PIPELINE(BURST_CAT7 BURST_CAT7 BURST_CAT, 5), 1);
    burst("16 at once", BURST_AT_ONCE(20), 1);
    /* Past what the wait holds on a slow machine, so its losses are printed and no more. */
    burst("two shells, each 16 at once", "(" BURST_AT_ONCE(10) ") & (" BURST_AT_ONCE(10) ") & wait",
          0);
}

/* A superuser's child of init's client, as an SSH server is. `big`: the image whose pool holds
 * more programs than one user may have. */
static int users_root_role(int big) {
    static const struct share records = {"records", {"usersforks"}, {"usersforks-count"}, 1,
                                        REFUSED_OF_USER, EAGAIN, 0, 0};
    static const struct share memory = {"memory", {"usersforks"}, {"usersforks-count"}, 1,
                                        REFUSED_OF_USER_POOL, ENOMEM, ENOMEM, 0};
    static const struct share one = {"loaders of one user", {"usersloads"}, {"usersloads-count"},
                                     1, REFUSED_OF_USER_LOADERS, EAGAIN, 0, 6};
    static const struct share three = {"loaders",
                                       {"usersloads", "usersloads2", "usersloads3"},
                                       {"usersloads-count", "usersloads2-count",
                                        "usersloads3-count"},
                                       3, REFUSED_OF_USER_LOADERS, EAGAIN, EAGAIN, 12};
    if (big) {
        users_case(&records);
        bursts();
    } else {
        users_case(&memory);
        users_case(&one);
        users_case(&three);
    }
    if (!failures) printf("posix-procs: users: the superuser starts beside a full share ok\n");
    return failures ? 1 : 0;
}
#endif

static int role(const char *name) {
    if (strcmp(name, "execloop") == 0) return execloop_role();
#if PROCFS
    if (strcmp(name, "proc-fd") == 0) return proc_fd_role();
    if (strcmp(name, "procdesc") == 0) return proc_descriptions();
#endif
#if PENDING_OPEN_PROBE
    if (strcmp(name, "pendingfork") == 0) return check_pending_fork();
#endif
#if JOB_CONTROL_PROBE
    if (strcmp(name, "jobcontrol") == 0) return job_control();
    if (strcmp(name, "jobexec-local") == 0) return job_after_exec(0);
    if (strcmp(name, "jobexec-process") == 0) return job_after_exec(1);
#endif
    if (strcmp(name, "pshkey") == 0) return pk_owner_role();
    if (strcmp(name, "pshthief") == 0) return pk_thief_role();
    if (strcmp(name, "shares") == 0) return shares_role();
    if (strcmp(name, "shares-main") == 0) return shares_main();
    if (strcmp(name, "faults") == 0) return faults_role();
#if !CHANGE_STEPS
    if (strcmp(name, "levelcall") == 0) return levelcall_role();
    if (strcmp(name, "levelask") == 0) return levelask_role();
    if (strcmp(name, "levelspin") == 0) return levelspin_role();
    if (strcmp(name, "levelfifo") == 0) return levelfifo_role();
    if (strcmp(name, "levelset") == 0) return levelset_role();
    if (strcmp(name, "leveltop") == 0) return leveltop_role();
    if (strcmp(name, "leveldoas") == 0) return leveldoas_role();
    if (strcmp(name, "levelfork") == 0) return levelfork_role();
    if (strcmp(name, "levellocks") == 0) return level_locks_role();
    if (strcmp(name, "levelcost") == 0) return level_cost_role();
    if (strcmp(name, "levelwaits") == 0) return level_waits_role();
#endif
#if !CHANGE_STEPS
    if (strcmp(name, "timers") == 0) return timers_role();
    if (strcmp(name, "timers-exec") == 0) return timers_exec_role();
    if (strcmp(name, "libc") == 0) return libc_role();
#endif
#if !CHANGE_STEPS
    if (strcmp(name, "burn50") == 0) return burn50_role();
    if (strcmp(name, "nicechild") == 0) return nice_role();
    if (strcmp(name, "schedchild") == 0) return sched_role();
#endif
    if (strcmp(name, "steptimer") == 0) return steptimer_role();
    if (strcmp(name, "loaderchannels") == 0) return loader_channels();
    if (strncmp(name, "channels_", 9) == 0) return channel_child(name);
    if (strcmp(name, "steps") == 0) return steps_run();
#if CHANGE_STEPS
    if (strcmp(name, "bounds-fill") == 0) return files_bounds_fill(-2);
    if (strcmp(name, "volley") == 0) return vz_child();
    if (strcmp(name, "gonechild") == 0) return files_gone_child(atoi(argv_seen[2]));
#endif
    if (strcmp(name, "branch") == 0) return steps_branch();
    if (strcmp(name, "armed") == 0) return steps_armed();
#if NAMES_PROBE
    if (strcmp(name, "forkstop") == 0) return fork_stop_role();
    if (strcmp(name, "deferredstop") == 0) return deferred_stop_role();
    if (strcmp(name, "forklock") == 0) return fork_lock_role();
    if (strcmp(name, "names") == 0) return names_role();
#endif
    if (strcmp(name, "stepfork") == 0) return steps_fork();
    if (strcmp(name, "stepforkmany") == 0) return steps_fork_many();
    if (strcmp(name, "stepopen") == 0) return steps_open();
    if (strcmp(name, "steppipes") == 0) return steps_pipes();
#if SHARE_STEPS
    if (strcmp(name, "stepwaiters") == 0) return steps_waiters();
#endif
#if FIFO_STEPS
    if (strcmp(name, "stepfifo") == 0) return steps_fifo();
#endif
    if (strcmp(name, "stepresources") == 0) return 64 + steps_resources();
    if (strcmp(name, "stepshare") == 0) return 64 + steps_share();
    if (strcmp(name, "child") == 0) {
        sigset_t mask;
        sigprocmask(SIG_BLOCK, NULL, &mask);
        if (sigismember(&mask, SIGUSR1)) return leave();
        struct sigaction pipe;
        sigaction(SIGPIPE, NULL, &pipe);
        if (sigismember(&mask, SIGUSR2) && pipe.sa_handler == SIG_IGN)
            printf("posix-procs: a child inherits the mask and SIG_IGN\n");
        printf("posix-procs: child %d of %d\n", (int)getpid(), (int)getppid());
        return 0;
    }
    if (strcmp(name, "args") == 0) {
        const char *x = getenv("X");
        printf("posix-procs: args %d [%s] [%s] X=%s\n", argc_seen, argv_seen[2], argv_seen[3],
               x ? x : "(none)");
        return 0;
    }
    if (strcmp(name, "mask") == 0) {
        sigset_t mask;
        sigprocmask(SIG_BLOCK, NULL, &mask);
        return sigismember(&mask, SIGHUP) && !sigismember(&mask, SIGUSR2) ? 0 : 1;
    }
    if (strcmp(name, "default") == 0) {
        struct sigaction pipe;
        sigaction(SIGPIPE, NULL, &pipe);
        return pipe.sa_handler == SIG_DFL ? 0 : 1;
    }
    if (strcmp(name, "handles") == 0) {
        unsigned long handles[2];
        stafeto_start_handles(handles);
        if (handles[0] != handles[1]) {
            printf("posix-procs: %lu handles at the start, %lu named\n", handles[0], handles[1]);
            return 1;
        }
        return 0;
    }
    if (strcmp(name, "placedcpus") == 0) return placed_cpus();
    if (strcmp(name, "turnscpus") == 0) return turns_cpus();
    if (strcmp(name, "forkbare") == 0) return fork_bare();
    if (strcmp(name, "forkpool") == 0) return fork_pool();
    if (strcmp(name, "forkfull") == 0) return fork_full();
    if (strcmp(name, "forkthreads") == 0) return fork_threads();
    if (strcmp(name, "forkthread") == 0) return fork_thread();
    if (strcmp(name, "forkquota") == 0) return fork_quota();
    if (strcmp(name, "forkcommit") == 0) return fork_commit();
    if (strcmp(name, "forkwaits") == 0) return fork_waits();
    if (strcmp(name, "forkparkwait") == 0) return fork_park_wait();
    if (strcmp(name, "forkparkdefer") == 0) return fork_park_defer();
    if (strcmp(name, "forktable") == 0) return fork_table();
    if (strcmp(name, "forkspin") == 0) return fork_spin();
    if (strcmp(name, "forkmalloc") == 0) return fork_malloc();
    if (strcmp(name, "forkexec") == 0) return fork_against_stop(hold_allocator, "the allocator");
    if (strcmp(name, "atexitexec") == 0) return fork_against_stop(hold_atexit_list, "the functions of exit");
    if (strcmp(name, "createexec") == 0) return create_against_stop();
    if (strcmp(name, "forkmany") == 0) return fork_many();
    if (strcmp(name, "pipefork") == 0) return pipe_fork();
    if (strcmp(name, "setpgidfork") == 0) return setpgid_fork();
    if (strcmp(name, "sigpipe") == 0) return sigpipe_default();
    if (strcmp(name, "pipechild") == 0) return pipe_child();
    if (strcmp(name, "catfork") == 0) return cat_fork();
    if (strcmp(name, "pipeghost") == 0) return pipe_ghosts();
    if (strcmp(name, "pipeghost2") == 0) return pipe_ghosts_after();
    if (strcmp(name, "forkdie") == 0) return fork_die(0);
    if (strcmp(name, "forkdieearly") == 0) return fork_die(1);
    if (strcmp(name, "execmaking") == 0) return exec_making();
    if (strcmp(name, "memmap") == 0) {
        int bad = map_start();
        return bad != 0 ? bad : 10 * map_growth("child");
    }
    if (strcmp(name, "setid") == 0) {
        /* A set-user-ID file of root: the real IDs stay, the secure mode
         * is on, a new file takes a number above 2, and the clock service
         * sees euid 0 with no asking (the page of generations). */
        int fd = open("/etc/motd", O_RDONLY);
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        int ok = getuid() == 65534 && geteuid() == 0 && getauxval(23) == 1 && fd > 2 &&
                 clock_settime(CLOCK_REALTIME, &now) == 0;
        printf("posix-procs: setid uid %d euid %d secure %lu fd %d\n", (int)getuid(),
               (int)geteuid(), getauxval(23), fd);
        return ok ? 0 : 1;
    }
    if (strcmp(name, "callerenv") == 0) return caller_env_role();
    if (strcmp(name, "dropids") == 0) return drop_ids_role();
    if (strcmp(name, "setidspawn") == 0) return setid_spawn();
#if !CHANGE_STEPS
    if (strcmp(name, "placesroot") == 0) return places_root_role();
    if (strcmp(name, "placeshog") == 0) return places_hog_role();
    if (strcmp(name, "placeswait") == 0) return places_wait_role();
    if (strcmp(name, "placesother") == 0) return places_other_role();
    if (strcmp(name, "usersroot") == 0) return users_root_role(0);
    if (strcmp(name, "usersbig") == 0) return users_root_role(1);
    if (strcmp(name, "usersforks") == 0) return users_hog_role(1000, 0, 1);
    if (strcmp(name, "usersforks-count") == 0) return users_hog_role(1000, 0, 0);
    if (strcmp(name, "usersloads") == 0) return users_hog_role(1000, 1, 1);
    if (strcmp(name, "usersloads-count") == 0) return users_hog_role(1000, 1, 0);
    if (strcmp(name, "usersloads2") == 0) return users_hog_role(1002, 1, 1);
    if (strcmp(name, "usersloads2-count") == 0) return users_hog_role(1002, 1, 0);
    if (strcmp(name, "usersloads3") == 0) return users_hog_role(1003, 1, 1);
    if (strcmp(name, "usersloads3-count") == 0) return users_hog_role(1003, 1, 0);
    if (strcmp(name, "usersexeced") == 0) return users_execed_role();
    if (strcmp(name, "usersother") == 0) return users_other_role();
    if (strcmp(name, "placesfill") == 0) return places_fill_role();
#endif
    if (strcmp(name, "nobody") == 0) {
        int ok = getuid() == 65534 && geteuid() == 65534 && getauxval(23) == 0;
        printf("posix-procs: nobody uid %d euid %d\n", (int)getuid(), (int)geteuid());
        return ok ? 0 : 1;
    }
    if (strcmp(name, "fds") == 0) {
        struct stat st;
        if (fstat(3, &st) == 0 || errno != EBADF) return 1;
        if (fstat(4, &st) != 0 || fstat(5, &st) != 0) return 2;
        return 0;
    }
    if (strcmp(name, "read10") == 0) {
        char bytes[10];
        return read(atoi(argv_seen[2]), bytes, sizeof bytes) == 10 ? 0 : 1;
    }
    if (strcmp(name, "opened") == 0) {
        /* fd 7 opened by the action reads the motd; fd 6 was closed. */
        char bytes[7];
        struct stat st;
        if (fstat(6, &st) == 0) return 1;
        if (read(7, bytes, sizeof bytes) != 7 || memcmp(bytes, "stafeto", 7) != 0) return 2;
        return 0;
    }
    if (strcmp(name, "cwd") == 0) {
        char cwd[64];
        if (!getcwd(cwd, sizeof cwd)) return 1;
        printf("posix-procs: the child's directory is %s\n", cwd);
        return strcmp(cwd, "/bin") == 0 ? 0 : 2;
    }
    if (strcmp(name, "spawnnames") == 0) {
        /* A child of its own: the environment this stage sets stays out of
         * the process whose heap other stages measure. */
        spawn_names();
        dup3_across_fork();
        if (failures != 0) printf("posix-procs: spawnnames: %d checks failed; exit 1\n", failures);
        return failures != 0;
    }
    if (strcmp(name, "writefd6") == 0) {
        /* The file the open action made at 6: two bytes. */
        return write(6, "hi", 2) == 2 ? 0 : 1;
    }
    if (strcmp(name, "execls") == 0) {
        char *ls[] = {"ls", "/etc", NULL};
        char *env[] = {"PATH=/bin", NULL};
        execve("/bin/ls", ls, env);
        return 100 + errno;
    }
    if (strcmp(name, "execself") == 0) return exec_self();
    if (strcmp(name, "after") == 0) return after_exec();
    if (strcmp(name, "execfail") == 0) return exec_fail();
    if (strcmp(name, "execto") == 0) {
        /* exec of the program argv_seen[2] in role argv_seen[3]. */
        char *next[] = {"procs-child", argv_seen[3], NULL};
        char *env[] = {NULL};
        execve(argv_seen[2], next, env);
        return 100 + errno;
    }
    if (strcmp(name, "execjunk") == 0) {
        char *next[] = {"procs-child", "nobody", NULL};
        char *env[] = {NULL};
        if (execve("/bin/setid-junk", next, env) != -1 || errno != ENOEXEC) return 1;
        execve("/bin/procs-child", next, env);
        return 100 + errno;
    }
    if (strcmp(name, "ghostexec") == 0) {
        char *next[] = {"procs-child", "ghost", NULL};
        stafeto_probe_exec_then_exit("/bin/procs-child", next, 7);
        return 1;
    }
    if (strcmp(name, "last") == 0) {
        printf("posix-procs: the last image ran\n");
        return 42;
    }
    if (strcmp(name, "ghostkill") == 0) {
        char *next[] = {"procs-child", "ghost", NULL};
        stafeto_probe_exec_then_exit("/bin/procs-child", next, 137);
        return 1;
    }
    if (strcmp(name, "execoutlive") == 0) {
        /* The old image of an exec of a set-user-ID file of root that
         * outlives its ExecCommit asks the clock to be set (it is killed
         * first); the new image runs the role setid. */
        char *next[] = {"procs-child", "setid", NULL};
        /* The clock service keeps this image's identity for the session,
         * which moves to the new image: it takes the new one's. */
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        if (clock_settime(CLOCK_REALTIME, &now) == 0 || errno != EPERM) return 99;
        stafeto_probe_exec_outlive("/bin/procs-setid", next);
        return 100 + errno;
    }
    if (strcmp(name, "execbusy") == 0) return exec_busy();
    if (strcmp(name, "execspawn") == 0) return exec_spawning();
    if (strcmp(name, "drain") == 0) {
        /* No load of the old image holds a place of the record. */
        int loads = stafeto_probe_loads();
        if (loads != 2) {
            printf("posix-procs: the record took %d loads after its exec\n", loads);
            return 2;
        }
        while (waitpid(-1, NULL, 0) > 0) {
        }
        return errno == ECHILD ? 7 : 1;
    }
    if (strcmp(name, "reapkill") == 0) {
        pid_t pid = atoi(argv_seen[2]);
        int status = -1;
        if (kill(pid, SIGKILL) != 0) return 1;
        if (waitpid(pid, &status, 0) != pid) return 2;
        return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL ? 7 : 3;
    }
    if (strcmp(name, "ghost") == 0) {
        printf("posix-procs: the image of a dead exec ran\n");
        return 9;
    }
    if (strcmp(name, "sleep") == 0 || strcmp(name, "sleep2") == 0) {
        for (;;) sleep(60);
    }
    if (strcmp(name, "sleepbyte") == 0) {
        /* Tells the parent, on the descriptor in argv[2], that the program
         * runs; then sleeps like "sleep". */
        if (argc_seen > 2) (void)write(atoi(argv_seen[2]), "e", 1);
        for (;;) sleep(60);
    }
    if (strcmp(name, "nap") == 0) {
        pause_ms(300);
        return 3;
    }
    if (strcmp(name, "exit7") == 0) return 7;
    if (strcmp(name, "gate3") == 0 || strcmp(name, "gate7") == 0) {
        /* Ends once the parent writes a byte to the pipe at 6. */
        char byte;
        while (read(6, &byte, 1) < 0 && errno == EINTR) {
        }
        return name[4] - '0';
    }
    if (strcmp(name, "segv") == 0) {
        volatile int *zero = NULL;
        return *zero;
    }
    if (strcmp(name, "middle") == 0) {
        pid_t orphan = start("orphan");
        return orphan > 0 ? 0 : 1;
    }
    if (strcmp(name, "block") == 0) {
        /* It spins at the probe's level, which runs FIFO: each turn yields
         * to the probe, as the processor goes to the first thread ready. */
        sigset_t all;
        sigfillset(&all);
        sigprocmask(SIG_BLOCK, &all, NULL);
        for (;;) sched_yield();
    }
    if (strcmp(name, "catch") == 0) {
        struct sigaction action;
        memset(&action, 0, sizeof action);
        action.sa_handler = exit_42;
        sigaction(SIGUSR1, &action, NULL);
        /* The parent spawned it with SIGUSR1 blocked; a signal that came
         * early is taken here, with the handler in place. */
        sigset_t usr1;
        sigemptyset(&usr1);
        sigaddset(&usr1, SIGUSR1);
        sigprocmask(SIG_UNBLOCK, &usr1, NULL);
        for (;;) sleep(60);
    }
    if (strcmp(name, "orphan") == 0) {
        for (int i = 0; i < 300 && getppid() != 1; i++) pause_ms(10);
        if (getppid() != 1) return 1;
        printf("posix-procs: orphan saw ppid 1\n");
        return 0;
    }
    if (strcmp(name, "ids") == 0) {
        pid_t me = getpid(), parent_group = getpgid(getppid());
        if (getsid(0) == me) { /* SETSID: a session and a group of its own */
            if (getpgrp() != me || getpgid(me) != me) return 1;
            if (setpgid(0, 0) != -1 || errno != EPERM) return 2;
            if (setsid() != -1 || errno != EPERM) return 3;
            return 0;
        }
        if (getpgrp() == me) { /* SETPGROUP: a group of its own, in the parent's session */
            if (getsid(0) != getsid(getppid())) return 4;
            if (setsid() != -1 || errno != EPERM) return 5;
            if (setpgid(0, parent_group) != 0 || getpgrp() != parent_group) return 6;
            if (setpgid(0, 0) != 0 || getpgrp() != me) return 7;
            return 0;
        }
        /* Plain: the parent's group and session, so setsid works. */
        if (getpgrp() != parent_group || getsid(0) != getsid(getppid())) return 8;
        if (setsid() != me || getsid(0) != me || getpgrp() != me) return 9;
        if (setpgid(0, 0) != -1 || errno != EPERM) return 10;
        if (setsid() != -1 || errno != EPERM) return 11;
        return 0;
    }
    return 125;
}

/* Stage 2: zombies, waitpid, waitid, orphans and the limit of children,
 * with `child` of stage 1 alive or a zombie and the sleeper alive. */
static void waits(pid_t child) {
    reap("procs-child", child, 0, 0);
    pid_t again = start("child");
    reap("procs-child spawned again", again, 0, 0);

    pid_t nap = start("nap");
    int status = -1;
    expect("WNOHANG before the end", (int)waitpid(nap, &status, WNOHANG), 0);
    reap("procs-nap", nap, 3, 0);
    interrupted_wait(1);
    interrupted_wait(0);

    reap("procs-exit7", start("exit7"), 7, 0);
    reap("procs-segv", start("segv"), 0, SIGSEGV);

    pid_t seven = start("exit7");
    siginfo_t info;
    memset(&info, 0, sizeof info);
    expect("waitid WNOWAIT", waitid(P_PID, (id_t)seven, &info, WEXITED | WNOWAIT), 0);
    expect("waitid's si_pid", info.si_pid, (int)seven);
    expect("waitid's si_code", info.si_code, CLD_EXITED);
    expect("waitid's si_status", info.si_status, 7);
    reap("procs-exit7 after WNOWAIT", seven, 7, 0);
    expect("waitpid of a child taken", (int)waitpid(seven, &status, 0) == -1 && errno == ECHILD, 1);

    reap("procs-middle", start("middle"), 0, 0);
    expect("waitpid of PID 1", (int)waitpid(1, &status, 0) == -1 && errno == ECHILD, 1);
    expect("waitpid of its own PID", (int)waitpid(getpid(), &status, WNOHANG) == -1 && errno == ECHILD, 1);
    expect("waitpid(-1, WNOHANG) with the sleeper alive", (int)waitpid(-1, &status, WNOHANG), 0);
}

/* The small ordinary sample preserves spawn/reap coverage. A dedicated
 * image runs 1100: ended identity sessions must retire beyond the service's
 * 1024 channel places, and reuse must give the next child a fresh full PID. */
static unsigned churn(unsigned count) {
    pid_t previous = -1;
    for (unsigned i = 0; i < count; i++) {
        pid_t pid = start("exit7");
        if (pid < 0) {
            printf("posix-procs: the %uth child did not start\n", i);
            return i;
        }
        expect("sequential spawn has a fresh full PID", pid != previous, 1);
        previous = pid;
        reap("a child of the churn", pid, 7, 0);
        if (failures) return i;
        if (SPAWN_CHURN_ONLY && ((i + 1) % 128 == 0)) {
            printf("posix-procs: spawn churn progress %u/%u PID %d\n", i + 1, count, (int)pid);
            fflush(stdout);
        }
    }
    return count;
}

/* posix_spawn of the file `path` with `argv` and `envp`: the error, the
 * PID in *pid. */
static int spawn_file(pid_t *pid, const char *path, char *const argv[], char *const envp[],
                      const posix_spawnattr_t *attr) {
    return posix_spawn(pid, path, NULL, attr, argv, envp);
}

/* Spawns the file `path` in role `name` and checks it exits with 0. */
static void run_role(const char *path, const char *name, const posix_spawnattr_t *attr) {
    char *argv[] = {"procs-child", (char *)name, NULL};
    char *envp[] = {NULL};
    pid_t pid = -1;
    int traced = strcmp(name, "forkthreads") == 0;
    if (traced) fork_trace("role-spawn-before", -1, 0);
    int e = spawn_file(&pid, path, argv, envp, attr);
    if (traced) {
        fork_trace("role-spawn-return", -1, e);
        fork_trace("role-spawn-pid", -1, pid);
    }
    if (e != 0) {
        printf("posix-procs: spawn of %s for %s gave %d (%s)\n", path, name, e, strerror(e));
        failures++;
        return;
    }
    if (traced) fork_trace("role-wait-before", -1, pid);
    reap(name, pid, 0, 0);
    if (traced) fork_trace("role-wait-done", -1, failures);
}

/* A spawn that fails with `want`, and leaves no PID. */
static void refused(const char *what, const char *path, char *const argv[], int want) {
    char *envp[] = {NULL};
    pid_t pid = -7;
    expect(what, spawn_file(&pid, path, argv, envp, NULL), want);
    expect(what, pid, -7);
}

/* 32 children from files live at once; the 33rd is EAGAIN. */
static void thirty_two(void) {
    char *argv[] = {"procs-child", "sleep", NULL};
    char *envp[] = {NULL};
    pid_t pids[32];
    int live = 0;
    for (; live < 32; live++) {
        int e = posix_spawn(&pids[live], "/bin/procs-child", NULL, NULL, argv, envp);
        if (e != 0) {
            printf("posix-procs: child %d of 32 gave %d (%s)\n", live + 1, e, strerror(e));
            failures++;
            break;
        }
    }
    pid_t none = -7;
    if (live == 32) {
        expect("a 33rd child", posix_spawn(&none, "/bin/procs-child", NULL, NULL, argv, envp), EAGAIN);
        printf("posix-procs: 32 children live\n");
    }
    for (int i = 0; i < live; i++) kill(pids[i], SIGKILL);
    for (int i = 0; i < live; i++) reap("one of 32 children", pids[i], 0, SIGKILL);
}

/* Stage 7, as root. */
static void files(void) {
    /* An open action makes its parent descriptor FD_CLOEXEC and FD_CLOFORK,
     * so another thread's spawn, exec or fork does not inherit it meanwhile. */
    expect("the parent's descriptor of addopen has FD_CLOEXEC and FD_CLOFORK",
           stafeto_probe_addopen_cloexec("/etc/motd"), 1);
    thirty_two();
    /* The first goal of 5c: ls of /etc from a file, waited for. */
    char *ls[] = {"ls", "/etc", NULL};
    char *path_env[] = {"PATH=/bin", NULL};
    pid_t pid = -1;
    expect("spawn of /bin/ls", spawn_file(&pid, "/bin/ls", ls, path_env, NULL), 0);
    int status = -1;
    expect("waitpid of ls", (int)waitpid(pid, &status, 0), (int)pid);
    expect("ls exited 0", WIFEXITED(status) && WEXITSTATUS(status) == 0, 1);
    printf("posix-procs: ls of /etc ended with %#x\n", status);

    char *args[] = {"procs-child", "args", "one two", "three", NULL};
    char *x[] = {"X=1", NULL};
    pid = -1;
    expect("spawn with argv and envp", spawn_file(&pid, "/bin/procs-child", args, x, NULL), 0);
    reap("a child with argv and envp", pid, 0, 0);

    char *child[] = {"procs-child", "child", NULL};
    refused("spawn of /bin/none", "/bin/none", child, ENOENT);
    refused("spawn of a file without execute", "/bin/data", child, EACCES);
    refused("spawn of a file that is no program", "/bin/script", child, ENOEXEC);
    refused("spawn of a program past the quota", "/bin/procs-big", child, ENOMEM);
    refused("spawn of a directory", "/bin", child, EACCES);
    /* 130 strings of 1 KiB, one text named 130 times: 130 KiB and more than {ARG_MAX} with the pointers. */
    static char piece[1024];
    memset(piece, 'a', sizeof piece - 1);
    char *huge[132] = {"procs-child"};
    for (int i = 1; i < 131; i++) huge[i] = piece;
    huge[131] = NULL;
    refused("spawn with 130 KiB of arguments", "/bin/procs-child", huge, E2BIG);

    /* The child's mask is that of the attribute, the caller's aside. */
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    sigset_t mask, own;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &mask, &own);
    sigemptyset(&mask);
    sigaddset(&mask, SIGHUP);
    posix_spawnattr_setsigmask(&attr, &mask);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
    run_role("/bin/procs-child", "mask", &attr);
    pthread_sigmask(SIG_SETMASK, &own, NULL);
    signal(SIGPIPE, SIG_IGN);
    sigemptyset(&mask);
    sigaddset(&mask, SIGPIPE);
    posix_spawnattr_setsigdefault(&attr, &mask);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF);
    run_role("/bin/procs-child", "default", &attr);
    posix_spawnattr_destroy(&attr);
    signal(SIGPIPE, SIG_DFL);

    run_role("/bin/procs-child", "handles", NULL);
    /* Condition O2: a channel of the parent's in Start carries no request
     * of the loader, whose own handles come from the service. */
    stafeto_probe_decoy(1);
    run_role("/bin/procs-child", "child", NULL);
    stafeto_probe_decoy(0);
    expect("OpenExec through the probe's own session", stafeto_probe_open_exec("/bin/ls"), EPERM);
}

/* Spawns /bin/procs-child in role `name` with `actions` and checks it
 * exits with 0. */
static void run_with(const char *path, const char *name, const char *arg,
                     const posix_spawn_file_actions_t *actions) {
    char *argv[] = {"procs-child", (char *)name, (char *)arg, NULL};
    char *envp[] = {NULL};
    pid_t pid = -1;
    int e = posix_spawn(&pid, path, actions, NULL, argv, envp);
    if (e != 0) {
        printf("posix-procs: spawn for %s gave %d (%s)\n", name, e, strerror(e));
        failures++;
        return;
    }
    reap(name, pid, 0, 0);
}

/* Stage 8: descriptors through posix_spawn. */
static void descriptors(void) {
    for (int fd = 3; fd < 8; fd++) close(fd);
    int fd3 = open("/etc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int fd4 = dup(fd3);
    expect("open of fd 3", fd3, 3);
    expect("dup to fd 4", fd4, 4);
    expect("FD_CLOEXEC on fd 4", fcntl(fd4, F_SETFD, FD_CLOEXEC), 0);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fd4, fd4);
    posix_spawn_file_actions_adddup2(&actions, fd4, 5);
    run_with("/bin/procs-child", "fds", NULL, &actions);
    posix_spawn_file_actions_destroy(&actions);
    close(fd3);
    close(fd4);

    /* The child reads 10 bytes of the description it shares. */
    int motd = open("/etc/motd", O_RDONLY);
    char number[8];
    snprintf(number, sizeof number, "%d", motd);
    run_with("/bin/procs-child", "read10", number, NULL);
    expect("the offset the child moved", (int)lseek(motd, 0, SEEK_CUR), 10);
    close(motd);

    /* addopen at 7, addclose of 6, addchdir with a relative program. */
    int six = open("/etc/motd", O_RDONLY);
    expect("open of fd 6", six >= 0, 1);
    if (six != 6) {
        dup2(six, 6);
        close(six);
    }
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 7, "/etc/motd", O_RDONLY, 0);
    posix_spawn_file_actions_addclose(&actions, 6);
    run_with("/bin/procs-child", "opened", NULL, &actions);
    posix_spawn_file_actions_destroy(&actions);
    struct stat st;
    expect("fd 7 of the action stays in the child", fstat(7, &st) == -1 && errno == EBADF, 1);
    expect("fd 6 stays open in the parent", fstat(6, &st), 0);
    close(6);
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addchdir(&actions, "/bin");
    run_with("procs-child", "cwd", NULL, &actions);
    posix_spawn_file_actions_destroy(&actions);
}

/* posix_spawnp of `file` in the role `name`, with PATH `search` in the
 * environment of the caller. The error of the call, or the status of the
 * child. */
static int spawnp_with(const char *file, const char *search, const char *name,
                       const posix_spawn_file_actions_t *actions, int *status) {
    char *argv[] = {"procs-child", (char *)name, NULL};
    char *envp[] = {NULL};
    char *saved = getenv("PATH");
    char keep[256];
    if (saved) snprintf(keep, sizeof keep, "%s", saved);
    setenv("PATH", search, 1);
    pid_t pid = -1;
    int e = posix_spawnp(&pid, file, actions, NULL, argv, envp);
    if (saved) setenv("PATH", keep, 1);
    else unsetenv("PATH");
    if (e != 0) return e;
    int wait_status = 0;
    if (waitpid(pid, &wait_status, 0) != pid) return -1;
    *status = WIFEXITED(wait_status) ? WEXITSTATUS(wait_status) : 1000;
    return 0;
}

/* Stage 8b (5i-5), the names of posix_spawn, run in a child of the probe: an open action that creates,
 * truncates and appends with its mode, the search of PATH after the actions
 * of the files, and fchdir. */
static void spawn_names(void) {
    posix_spawn_file_actions_t actions;
    int status = -1;
    mode_t old = umask(027);
    unlink("/tmp/spawned");
    /* The mode of the file the action creates, cut by the mask. */
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 6, "/tmp/spawned", O_WRONLY | O_CREAT | O_EXCL, 0666);
    run_with("/bin/procs-child", "writefd6", NULL, &actions);
    struct stat st;
    expect("the created file has the mode 0640", stat("/tmp/spawned", &st) == 0 && (st.st_mode & 0777) == 0640, 1);
    expect("and the two bytes of the child", stat("/tmp/spawned", &st) == 0 && st.st_size == 2, 1);
    /* O_EXCL refuses the existing file before the child lives. */
    pid_t pid = -1;
    char *argv[] = {"procs-child", "writefd6", NULL};
    char *envp[] = {NULL};
    expect("O_EXCL of an existing file", posix_spawn(&pid, "/bin/procs-child", &actions, NULL, argv, envp), EEXIST);
    posix_spawn_file_actions_destroy(&actions);
    /* O_APPEND adds, O_TRUNC empties. */
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 6, "/tmp/spawned", O_WRONLY | O_APPEND, 0);
    run_with("/bin/procs-child", "writefd6", NULL, &actions);
    posix_spawn_file_actions_destroy(&actions);
    expect("O_APPEND adds two bytes", stat("/tmp/spawned", &st) == 0 && st.st_size == 4, 1);
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 6, "/tmp/spawned", O_WRONLY | O_TRUNC, 0);
    run_with("/bin/procs-child", "writefd6", NULL, &actions);
    posix_spawn_file_actions_destroy(&actions);
    expect("O_TRUNC empties before the two bytes", stat("/tmp/spawned", &st) == 0 && st.st_size == 2, 1);
    expect("O_CREAT of the parent's table leaves no descriptor behind", fstat(6, &st) == -1 && errno == EBADF, 1);
    unlink("/tmp/spawned");
    umask(old);

    /* PATH is searched after the actions: from the directory they chose,
     * the empty element is that directory, and the first match wins. */
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addchdir(&actions, "/bin");
    expect("posix_spawnp from the directory of addchdir", spawnp_with("procs-child", ".", "cwd", &actions, &status), 0);
    expect("and the child stands in /bin", status, 0);
    status = -1;
    expect("an empty element of PATH is the directory", spawnp_with("procs-child", "/nonexistent::/etc", "cwd", &actions, &status), 0);
    expect("and the child stands in /bin again", status, 0);
    status = -1;
    expect("a name that is in the second directory", spawnp_with("procs-child", "/etc:/bin", "cwd", NULL, &status), 0);
    expect("and the child ran", status == 2 || status == 0, 1);
    expect("a name that is in no directory", spawnp_with("no-such-program", "/etc:/bin:.", "cwd", &actions, &status), ENOENT);
    expect("a name in a directory that is not there", spawnp_with("procs-child", "/nonexistent", "cwd", NULL, &status), ENOENT);
    expect("no directory in PATH", spawnp_with("procs-child", "", "cwd", NULL, &status), ENOENT);
    /* A directory of the name has the search permission for X_OK and is no
     * program: execvp passes it over, and reports EACCES when no later
     * directory has the program. */
    mkdir("/tmp/spdir", 0755);
    mkdir("/tmp/spdir/procs-child", 0755);
    status = -1;
    expect("a directory of the name is passed over", spawnp_with("procs-child", "/tmp/spdir:/bin", "cwd", NULL, &status), 0);
    expect("and the program of the later directory ran", status == 2 || status == 0, 1);
    expect("a directory of the name alone is EACCES", spawnp_with("procs-child", "/tmp/spdir", "cwd", NULL, &status), EACCES);
    rmdir("/tmp/spdir/procs-child");
    rmdir("/tmp/spdir");
    posix_spawn_file_actions_destroy(&actions);

    /* fchdir: the directory a descriptor names. */
    int dirfd = open("/bin", O_RDONLY | O_DIRECTORY);
    expect("open of /bin", dirfd >= 0, 1);
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addfchdir(&actions, dirfd);
    status = -1;
    expect("posix_spawnp from the directory of addfchdir", spawnp_with("procs-child", ".", "cwd", &actions, &status), 0);
    expect("and the child stands in /bin through the descriptor", status, 0);
    posix_spawn_file_actions_destroy(&actions);
    int filefd = open("/etc/motd", O_RDONLY);
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addfchdir(&actions, filefd);
    expect("addfchdir of a file", spawnp_with("procs-child", "/bin", "cwd", &actions, &status), ENOTDIR);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addfchdir(&actions, 99);
    expect("addfchdir of a closed number", spawnp_with("procs-child", "/bin", "cwd", &actions, &status), EBADF);
    posix_spawn_file_actions_destroy(&actions);
    /* A descriptor an earlier action closed is closed for fchdir too. */
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addclose(&actions, dirfd);
    posix_spawn_file_actions_addfchdir(&actions, dirfd);
    expect("addfchdir after addclose of the same number", spawnp_with("procs-child", "/bin", "cwd", &actions, &status), EBADF);
    posix_spawn_file_actions_destroy(&actions);
    close(dirfd);
    close(filefd);
    /* The caller is where it was. */
    char cwd[64];
    expect("the caller's directory stays", getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/") == 0, 1);
    if (!failures) printf("posix-procs: the names of posix_spawn ok\n");
}

/* dup3 with O_CLOFORK: the child of a fork sees the descriptor closed, the
 * parent keeps it. */
static void dup3_across_fork(void) {
    int fd = open("/etc/motd", O_RDONLY);
    expect("dup3 to 31 with O_CLOFORK", dup3(fd, 31, O_CLOFORK), 31);
    expect("dup3 to 30 with O_CLOEXEC", dup3(fd, 30, O_CLOEXEC), 30);
    /* The table has 64 places: the numbers above 31 go through fork too. */
    expect("dup3 to 40", dup3(fd, 40, 0), 40);
    expect("dup3 to 63 with O_CLOFORK", dup3(fd, 63, O_CLOFORK), 63);
    pid_t child = fork();
    if (child == 0) {
        errno = 0;
        int closed = fcntl(31, F_GETFD) == -1 && errno == EBADF;
        int kept = fcntl(30, F_GETFD) >= 0;
        int high = fcntl(40, F_GETFD) >= 0 && fcntl(63, F_GETFD) == -1 && errno == EBADF;
        _exit(closed && kept && high ? 0 : closed && kept ? 3 : closed ? 2 : 1);
    }
    expect("fork", child > 0, 1);
    reap("a child of a fork sees the O_CLOFORK descriptor closed", child, 0, 0);
    expect("the parent keeps the descriptor", fcntl(31, F_GETFD) >= 0, 1);
    close(63);
    close(40);
    close(31);
    close(30);
    close(fd);
    if (!failures) printf("posix-procs: dup3 with O_CLOFORK across fork ok\n");
}

/* Stage 9, the window of exec: old images that end before ExecCommit, 20
 * by exit and 20 by their own SIGKILL, and 8 execs while another thread
 * spawns, give the service's pool back; an exec while other threads wait
 * in waitpid and sleep goes on; a SpawnCommit before the loader's image
 * is ready is refused. */
static void windows(void) {
    char *envp[] = {NULL};
    unsigned long long before = stafeto_probe_pool();
    expect("the pool is known", before > 0, 1);
    for (int i = 0; i < 40; i++) {
        int killed = i % 2;
        char *ghost[] = {"procs-child", killed ? "ghostkill" : "ghostexec", NULL};
        pid_t pid = -1;
        int e = posix_spawn(&pid, "/bin/procs-child", NULL, NULL, ghost, envp);
        if (e != 0) {
            printf("posix-procs: spawn of ghost %d gave %d (%s)\n", i, e, strerror(e));
            failures++;
            break;
        }
        reap("an old image that ends before ExecCommit", pid, killed ? 0 : 7,
             killed ? SIGKILL : 0);
    }
    for (int i = 0; i < 8; i++) {
        char turns[8];
        snprintf(turns, sizeof turns, "%d", 3 + 5 * i);
        char *argv[] = {"procs-child", "execspawn", turns, NULL};
        pid_t pid = -1;
        expect("spawn of execspawn", posix_spawn(&pid, "/bin/procs-child", NULL, NULL, argv, envp),
               0);
        reap("an exec while another thread spawns", pid, 7, 0);
    }
    unsigned long long after = pool_back(before, 32 * 4096);
    printf("posix-procs: pool %llu before the window, %llu after\n", before, after);
    if (after + 32 * 4096 < before) {
        printf("posix-procs: the window kept %llu bytes of the pool\n", before - after);
        failures++;
    }
    char *busy[] = {"procs-child", "execbusy", NULL};
    pid_t pid = -1;
    expect("spawn of execbusy", posix_spawn(&pid, "/bin/procs-child", NULL, NULL, busy, envp), 0);
    reap("an exec while threads wait", pid, 7, 0);
    int early = -1;
    expect("SpawnCommit before the image is ready", stafeto_probe_commit_early(&early), EIO);
    /* SpawnAbort took the uncommitted child, which leaves no status. */
    expect("a wait for the aborted child", waitpid(early, NULL, WNOHANG), -1);
}

/* Stage 9: exec. */
static void execs(void) {
    run_role("/bin/procs-child", "execls", NULL);
    char *self[] = {"procs-child", "execself", NULL};
    char *none[] = {NULL};
    pid_t pid = -1;
    expect("spawn of execself", posix_spawn(&pid, "/bin/procs-child", NULL, NULL, self, none), 0);
    reap("a child that execs itself", pid, 42, 0);
    run_role("/bin/procs-child", "execfail", NULL);
    char *ghost[] = {"procs-child", "ghostexec", NULL};
    char *envp[] = {NULL};
    pid = -1;
    expect("spawn of ghostexec", posix_spawn(&pid, "/bin/procs-child", NULL, NULL, ghost, envp), 0);
    reap("an old image that ends before ExecCommit", pid, 7, 0);
    expect("ExecCommit with no exec", stafeto_probe_exec_commit(), EIO);
    char *drop[] = {"procs-child", "dropids", NULL};
    char *own[] = {"TMPDIR=/tmp", NULL};
    pid = -1;
    expect("spawn of dropids", posix_spawn(&pid, "/bin/procs-child", NULL, NULL, drop, own), 0);
    reap("a program that gives its rights up keeps its environment", pid, 0, 0);
    windows();
}

/* Stage 9 as nobody: set-ID through exec. */
static void execs_nobody(void) {
    char *argv[] = {"procs-child", "execto", "/bin/procs-setid", "setid", NULL};
    char *envp[] = {NULL};
    pid_t pid = -1;
    expect("spawn of execto", posix_spawn(&pid, "/bin/procs-child", NULL, NULL, argv, envp), 0);
    reap("an exec of a set-user-ID file", pid, 0, 0);
    run_role("/bin/procs-child", "execjunk", NULL);
    run_role("/bin/procs-child", "execoutlive", NULL);
}

static int caller_file(const char *path, const void *bytes, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int ok = fd >= 0 && write(fd, bytes, len) == (ssize_t)len;
    return fd >= 0 && close(fd) == 0 && ok;
}

static void caller_env(void) {
    /* A TZif file of one type: 3600 s ahead, "ONE". */
    static const char zone[] = "TZif\0" "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                               "\0\0\0\0" "\0\0\0\0" "\0\0\0\0" "\0\0\0\0" "\0\0\0\1" "\0\0\0\4"
                               "\0\0\x0e\x10\0\0" "ONE";
    /* A catalog of messages with no set: the magic number, no sets, no size, both tables at 0. */
    static const char catalog[20] = "\xff\x88\xff\x89";
    char *envp[] = {"TZ=" CALLER_DIR "/zone", "NLSPATH=" CALLER_DIR "/%N", "DATEMSK=" CALLER_DIR "/mask",
                    "TMPDIR=" CALLER_DIR, NULL};
    char *argv[] = {"procs-child", "callerenv", NULL};
    const char *files[] = {"/bin/procs-child", "/bin/procs-setid"};
    int made = mkdir(CALLER_DIR, 0755) == 0 && caller_file(CALLER_DIR "/zone", zone, sizeof zone) &&
               caller_file(CALLER_DIR "/mask", "%Y-%m-%d\n", 9) &&
               caller_file(CALLER_DIR "/caller", catalog, sizeof catalog);
    expect("the files a caller names", made, 1);
    for (int i = 0; i < 2; i++) {
        pid_t pid = -1;
        expect("spawn of callerenv", spawn_file(&pid, files[i], argv, envp, NULL), 0);
        reap(i == 0 ? "a program takes the files its caller names" : "a set-ID program takes no file its caller names",
             pid, 0, 0);
    }
    unlink(CALLER_DIR "/zone");
    unlink(CALLER_DIR "/mask");
    unlink(CALLER_DIR "/caller");
    expect("rmdir of the caller's directory", rmdir(CALLER_DIR), 0);
}

/* Stage 7 once the probe is nobody: set-ID files. */
static void files_nobody(void) {
    run_role("/bin/procs-setid", "setid", NULL);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_RESETIDS);
    run_role("/bin/procs-setid", "setid", &attr);
    posix_spawnattr_destroy(&attr);
    run_role("/bin/procs-setid", "setidspawn", NULL);
    caller_env();
    /* A set-ID file that the loader opens and cannot load: its SetId goes
     * with the attempt, and the next child of the same place is nobody. */
    char *child[] = {"procs-child", "child", NULL};
    refused("spawn of a set-ID file that is no program", "/bin/setid-junk", child, ENOEXEC);
    run_role("/bin/procs-child", "nobody", NULL);
    refused("spawn under a directory without search", "/sbin/procs-child", child, EACCES);
}

/* The layer's memory map and mmap (5d). */
static void memory(void) {
    /* A shared anonymous mapping is memory (the probe posix-map checks that
     * a forked child shares it). No kind at all is EINVAL. */
    void *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    expect("mmap MAP_SHARED", shared == MAP_FAILED ? errno : 0, 0);
    if (shared != MAP_FAILED) munmap(shared, 4096);
    void *none = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS, -1, 0);
    expect("mmap with no kind", none == MAP_FAILED ? errno : 0, EINVAL);
    void *own = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    expect("mmap MAP_PRIVATE", own == MAP_FAILED, 0);
    if (own != MAP_FAILED) munmap(own, 4096);
    /* This program started from init's table, so its map holds the heap's
     * chunks alone. */
    expect("the heap's regions grow with it", map_growth("probe"), 0);
    run_role("/bin/procs-child", "memmap", NULL);
}

/* Stage forks (5d). */
static void forks(void) {
    /* A program init started has no segments in its map. */
    expect("a fork of a program init started", stafeto_probe_fork_bare(bare_park, NULL, NULL), -ENOSYS);
    run_role("/bin/procs-child", "forkbare", NULL);
    run_role("/bin/procs-child", "forkfull", NULL);
#if PENDING_OPEN_PROBE
    run_role("/bin/procs-child", "pendingfork", NULL);
#endif
#if NAMES_PROBE
    run_role("/bin/procs-child", "forkstop", NULL);
    run_role("/bin/procs-child", "deferredstop", NULL);
    run_role("/bin/procs-child", "forklock", NULL);
#endif
    if (sysconf(_SC_NPROCESSORS_ONLN) >= 4) {
                run_role("/bin/procs-child", "placedcpus", NULL);
    }
    /* Three threads fill the turns of exactly four CPUs. */
    if (sysconf(_SC_NPROCESSORS_ONLN) == 4) {
        run_role("/bin/procs-child", "turnscpus", NULL);
    }
    run_role("/bin/procs-child", "forkthreads", NULL);
    run_role("/bin/procs-child", "forkthread", NULL);
    run_role("/bin/procs-child", "forkquota", NULL);
    run_role("/bin/procs-child", "forkcommit", NULL);
    run_role("/bin/procs-child", "forkwaits", NULL);
    run_role("/bin/procs-child", "forkparkwait", NULL);
    run_role("/bin/procs-child", "forkparkdefer", NULL);
    run_role("/bin/procs-child", "forktable", NULL);
    run_role("/bin/procs-child", "forkspin", NULL);
    run_role("/bin/procs-child", "forkmalloc", NULL);
    run_role("/bin/procs-child", "forkexec", NULL);
    run_role("/bin/procs-child", "atexitexec", NULL);
    run_role("/bin/procs-child", "createexec", NULL);
    run_role("/bin/procs-child", "forkmany", NULL);
    /* A parent that dies in the window of its fork leaves nothing: its
     * loading child and that child's loader go, and the pool is whole. */
    const char *dying[] = {"forkdie", "forkdieearly"};
    for (int i = 0; i < 2; i++) {
        unsigned long long before = stafeto_probe_pool();
        char *argv[] = {"procs-child", (char *)dying[i], NULL};
        char *env[] = {NULL};
        pid_t pid = -1;
        expect(dying[i], posix_spawn(&pid, "/bin/procs-child", NULL, NULL, argv, env), 0);
        reap(dying[i], pid, 0, SIGKILL);
        /* What the children before gave back may still be on its way when
         * `before` is read, so the pool may end above it; it may not end
         * below. */
        unsigned long long after = pool_back(before, 0);
        if (after < before) {
            printf("posix-procs: the pool after %s: %llu before, %llu after\n", dying[i], before, after);
            failures++;
        }
    }
    char *making[] = {"procs-child", "execmaking", NULL};
    char *none[] = {NULL};
    pid_t maker = -1;
    expect("spawn of execmaking", posix_spawn(&maker, "/bin/procs-child", NULL, NULL, making, none), 0);
    reap("an exec while a thread makes threads", maker, 7, 0);
    /* BusyBox ash from its file (/bin/ls, BusyBox, as `ash`) runs an
     * external program that is not its last command: it forks, and the
     * shell goes on to exit 3 once ls succeeded. */
    char *ash[] = {"ash", "-c", "/bin/ls /etc && exit 3", NULL};
    char *env[] = {"PATH=/bin", NULL};
    pid_t shell = -1;
    expect("spawn of ash -c", posix_spawn(&shell, "/bin/ls", NULL, NULL, ash, env), 0);
    int status = -1;
    if (shell > 0 && waitpid(shell, &status, 0) == shell && WIFEXITED(status) &&
        WEXITSTATUS(status) == 3) {
        printf("posix-procs: ash -c ran /bin/ls\n");
    } else {
        printf("posix-procs: ash -c ended with status %#x\n", status);
        failures++;
    }
    pid_t sleeper = start("sleep");
    run_role("/bin/procs-child", "forkpool", NULL);
    if (sleeper > 0) {
        kill(sleeper, SIGKILL);
        reap("the sleeper of forkpool", sleeper, 0, SIGKILL);
    }
}

/* Stage pipes (5e): the pipes of the pipe service, within one process. */
static volatile int pipe_signals;
static void on_pipe(int signal) {
    (void)signal;
    pipe_signals++;
}

/* A pipe's write end and a byte for the thread that writes it later. */
struct later {
    int fd;
    long ms;
    char byte;
};

/* Writes one byte into a pipe `ms` after its start. */
static void *write_later(void *arg) {
    struct later *l = arg;
    pause_ms(l->ms);
    if (write(l->fd, &l->byte, 1) != 1) failures++;
    return NULL;
}

/* A pipe's read end and a count for the thread that reads it later. */
struct drain_later {
    int fd;
    long ms;
    int count;
};

/* Reads `count` bytes of a pipe `ms` after its start. */
static void *read_later(void *arg) {
    struct drain_later *l = arg;
    char bytes[1024];
    pause_ms(l->ms);
    int got = 0;
    while (got < l->count) {
        int n = (int)read(l->fd, bytes, (size_t)(l->count - got) < sizeof bytes ? (size_t)(l->count - got) : sizeof bytes);
        if (n <= 0) {
            failures++;
            break;
        }
        got += n;
    }
    return NULL;
}

/* A process and a delay for the thread that kills it later. */
struct killer {
    pid_t pid;
    long ms;
};

/* Sends SIGKILL to a process `ms` after its start. */
static void *kill_later(void *arg) {
    struct killer *k = arg;
    pause_ms(k->ms);
    if (kill(k->pid, SIGKILL) != 0) failures++;
    return NULL;
}

/* Fills the empty pipe `fd` but `room` bytes; the bytes written. */
static int fill(int fd, int room) {
    char bytes[4096];
    memset(bytes, 'f', sizeof bytes);
    int want = 4096 - room;
    int n = (int)write(fd, bytes, (size_t)want);
    return n;
}

/* Reads `fd` until `want` bytes came or a read gave none; the count. */
static int drain(int fd, int want) {
    char bytes[1024];
    int got = 0;
    while (got < want) {
        int n = (int)read(fd, bytes, sizeof bytes);
        if (n <= 0) break;
        got += n;
    }
    return got;
}

/* A read or write in the main thread that SIGUSR1 interrupts 50 ms after
 * its start, the handler with `flags`. */
static void usr1_in(int flags) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_usr1;
    action.sa_flags = flags;
    sigaction(SIGUSR1, &action, NULL);
    handled = 0;
    main_thread = pthread_self();
}

static void pipes_inherited(void);
static void pipes(void) {
    _Static_assert(PIPE_BUF == 4096, "{PIPE_BUF} of the pipe service");
    int p[2];
    expect("pipe", pipe(p), 0);
    expect("fpathconf _PC_PIPE_BUF", (int)fpathconf(p[1], _PC_PIPE_BUF), 4096);
    /* Within one process: the bytes come back, then the end of the data
     * once the write end closed. */
    char got[16] = {0};
    expect("a write of 5 bytes", (int)write(p[1], "hello", 5), 5);
    expect("a read of them", (int)read(p[0], got, sizeof got), 5);
    expect("the bytes", memcmp(got, "hello", 5), 0);
    struct stat st;
    expect("fstat of a pipe", fstat(p[0], &st), 0);
    expect("S_ISFIFO", S_ISFIFO(st.st_mode), 1);
    expect("lseek of a pipe", lseek(p[0], 0, SEEK_CUR) == -1 ? errno : 0, ESPIPE);
    expect("isatty of a pipe", isatty(p[1]) == 0 ? errno : 0, ENOTTY);
    expect("F_GETFL of the read end", fcntl(p[0], F_GETFL) & (O_ACCMODE | O_NONBLOCK), O_RDONLY);
    expect("F_GETFL of the write end", fcntl(p[1], F_GETFL) & (O_ACCMODE | O_NONBLOCK), O_WRONLY);
    /* A dup keeps the writer: the end of the data waits for its close. */
    int copy = dup(p[1]);
    expect("a write through the dup", (int)write(copy, "ab", 2), 2);
    expect("close of the write end", close(p[1]), 0);
    expect("a read with a writer left", (int)read(p[0], got, sizeof got), 2);
    expect("close of the dup", close(copy), 0);
    expect("the end of the data", (int)read(p[0], got, sizeof got), 0);
    close(p[0]);

    /* readv gives what is there at once: 4 bytes for parts of 4 and 8,
     * with no wait for the byte a thread writes 300 ms later. */
    expect("pipe of readv", pipe(p), 0);
    expect("4 bytes for readv", (int)write(p[1], "abcd", 4), 4);
    struct later late = {p[1], 300, 'e'};
    pthread_t late_writer;
    pthread_create(&late_writer, NULL, write_later, &late);
    char first[4] = {0}, second[8] = {0};
    struct iovec parts[2] = {{first, sizeof first}, {second, sizeof second}};
    expect("readv of what is there", (int)readv(p[0], parts, 2), 4);
    expect("its bytes", memcmp(first, "abcd", 4), 0);
    pthread_join(late_writer, NULL);
    expect("the late byte", (int)read(p[0], got, sizeof got), 1);
    close(p[0]);
    close(p[1]);

    /* A thread blocked in read takes what another writes. */
    expect("pipe of the threads", pipe(p), 0);
    struct later later = {p[1], 50, 'z'};
    pthread_t writer;
    pthread_create(&writer, NULL, write_later, &later);
    got[0] = 0;
    expect("a read that waits for a writer", (int)read(p[0], got, 4), 1);
    expect("its byte", got[0], 'z');
    pthread_join(writer, NULL);

    /* A read that waits: SIGUSR1 without SA_RESTART gives EINTR; with it
     * the read goes on until the byte comes. */
    pthread_t helper;
    usr1_in(0);
    pthread_create(&helper, NULL, poke, NULL);
    int n = (int)read(p[0], got, 4);
    expect("a read in a signal without SA_RESTART", n == -1 ? errno : 0, EINTR);
    pthread_join(helper, NULL);
    expect("the handler in the read", handled, 1);
    usr1_in(SA_RESTART);
    later.ms = 150;
    later.byte = 'r';
    pthread_create(&helper, NULL, poke, NULL);
    pthread_create(&writer, NULL, write_later, &later);
    got[0] = 0;
    expect("a read in a signal with SA_RESTART", (int)read(p[0], got, 4), 1);
    expect("its byte after the signal", got[0], 'r');
    pthread_join(helper, NULL);
    pthread_join(writer, NULL);
    expect("the handler in the read with SA_RESTART", handled, 1);

    /* 4096 bytes with 511 free wait whole; SIGUSR1 ends the wait
     * with EINTR and no byte of them in the pipe. */
    expect("the pipe filled but 511", fill(p[1], 511), 4096 - 511);
    char block[8192];
    memset(block, 'w', sizeof block);
    usr1_in(0);
    pthread_create(&helper, NULL, poke, NULL);
    n = (int)write(p[1], block, 4096);
    expect("a write of 4096 in a signal", n == -1 ? errno : 0, EINTR);
    pthread_join(helper, NULL);
    expect("the bytes after EINTR", drain(p[0], 4096 - 511), 4096 - 511);
    /* 8 KiB: the first 4 KiB go, the signal ends the wait for the rest
     * and the write gives their count. */
    usr1_in(0);
    pthread_create(&helper, NULL, poke, NULL);
    n = (int)write(p[1], block, sizeof block);
    pthread_join(helper, NULL);
    expect("a write of 8 KiB in a signal gives a part", n > 0 && n < (int)sizeof block, 1);
    expect("the part is in the pipe", drain(p[0], n), n);
    /* With SA_RESTART the write of 512 into a full pipe goes on after the
     * handler, and ends whole once a reader made room. */
    expect("the pipe filled", fill(p[1], 0), 4096);
    usr1_in(SA_RESTART);
    struct drain_later room = {p[0], 150, 1024};
    pthread_t reader;
    pthread_create(&helper, NULL, poke, NULL);
    pthread_create(&reader, NULL, read_later, &room);
    n = (int)write(p[1], block, 512);
    pthread_join(helper, NULL);
    pthread_join(reader, NULL);
    expect("a write of 512 in a signal with SA_RESTART", n, 512);
    expect("the handler in the write with SA_RESTART", handled, 1);
    expect("the bytes after it", drain(p[0], 4096 - 1024 + 512), 4096 - 1024 + 512);

    /* No reader: SIGPIPE comes to the writing thread before its EPIPE. */
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_pipe;
    sigaction(SIGPIPE, &action, NULL);
    close(p[0]);
    pipe_signals = 0;
    n = (int)write(p[1], "x", 1);
    int seen = pipe_signals;
    expect("a write without a reader", n == -1 ? errno : 0, EPIPE);
    expect("SIGPIPE before EPIPE", seen, 1);
    signal(SIGPIPE, SIG_IGN);
    n = (int)write(p[1], "x", 1);
    expect("a write without a reader, SIGPIPE ignored", n == -1 ? errno : 0, EPIPE);
    expect("no handler with SIG_IGN", pipe_signals, 1);
    /* SIGPIPE blocked: EPIPE, and the signal waits on the thread. */
    sigaction(SIGPIPE, &action, NULL);
    sigset_t pipe_set, pending;
    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    sigprocmask(SIG_BLOCK, &pipe_set, NULL);
    n = (int)write(p[1], "x", 1);
    expect("a write without a reader, SIGPIPE blocked", n == -1 ? errno : 0, EPIPE);
    sigpending(&pending);
    expect("SIGPIPE pending while blocked", sigismember(&pending, SIGPIPE), 1);
    expect("no handler while blocked", pipe_signals, 1);
    sigprocmask(SIG_UNBLOCK, &pipe_set, NULL);
    expect("the handler once unblocked", pipe_signals, 2);
    signal(SIGPIPE, SIG_DFL);
    close(p[1]);

    /* O_NONBLOCK: an empty pipe EAGAIN; 4 KiB fill it and the next byte
     * is EAGAIN; up to {PIPE_BUF} whole or EAGAIN; more go in part. */
    expect("pipe2 with O_NONBLOCK", pipe2(p, O_NONBLOCK | O_CLOEXEC), 0);
    expect("FD_CLOEXEC of pipe2", fcntl(p[0], F_GETFD) & FD_CLOEXEC, FD_CLOEXEC);
    expect("F_GETFL O_NONBLOCK", fcntl(p[0], F_GETFL) & O_NONBLOCK, O_NONBLOCK);
    n = (int)read(p[0], got, 4);
    expect("a read of an empty pipe with O_NONBLOCK", n == -1 ? errno : 0, EAGAIN);
    expect("4 KiB with O_NONBLOCK", (int)write(p[1], block, 4096), 4096);
    n = (int)write(p[1], block, 1);
    expect("a byte into a full pipe with O_NONBLOCK", n == -1 ? errno : 0, EAGAIN);
    expect("100 bytes out", (int)read(p[0], block, 100), 100);
    n = (int)write(p[1], block, 512);
    expect("512 bytes with less room and O_NONBLOCK", n == -1 ? errno : 0, EAGAIN);
    n = (int)write(p[1], block, 600);
    expect("600 bytes with 100 free and O_NONBLOCK", n == -1 ? errno : 0, EAGAIN);
    n = (int)write(p[1], block, 4096);
    expect("4096 bytes with 100 free and O_NONBLOCK", n == -1 ? errno : 0, EAGAIN);
    expect("4097 bytes still find all 100 free", (int)write(p[1], block, 4097), 100);
    expect("F_SETFL without O_NONBLOCK", fcntl(p[1], F_SETFL, 0), 0);
    expect("F_GETFL after F_SETFL", fcntl(p[1], F_GETFL) & O_NONBLOCK, 0);
    expect("the read end shares nothing of it", fcntl(p[0], F_GETFL) & O_NONBLOCK, O_NONBLOCK);
    close(p[0]);
    close(p[1]);
    expect("pipe2 with a flag it does not take", pipe2(p, O_APPEND) == -1 ? errno : 0, EINVAL);

    run_role("/bin/procs-child", "pipefork", NULL);
    pid_t killed = start("sigpipe");
    reap("a write without a reader and SIGPIPE's default", killed, 0, SIGPIPE);
    if (failures == 0) printf("posix-procs: pipes within a process and across fork\n");
    pipes_inherited();
    if (failures == 0) printf("posix-procs: pipes across spawn and exec\n");
}

/* Reads the non-blocking `fd` to its end within `ms`, up to size - 1
 * bytes into `out`, which gets its NUL: the count, -1 when the end did
 * not come in time, -2 for a failure of read. */
static int read_by_deadline(int fd, char *out, int size, long ms) {
    int got = 0;
    for (long waited = 0; waited <= ms;) {
        int n = (int)read(fd, out + got, (size_t)(size - 1 - got));
        if (n > 0) {
            got += n;
            continue;
        }
        if (n == 0) {
            out[got] = 0;
            return got;
        }
        if (errno != EAGAIN) return -2;
        pause_ms(5);
        waited += 5;
    }
    out[got] = 0;
    return -1;
}

static const char CAT_TEXT[] = "hello through two pipes\n";

/* The parent's part of a cat on two pipes: `in` is the cat's stdin and
 * `out` its stdout. The parent's ends of the cat's go; the text goes in,
 * the write end closes, and the answer comes back whole before the end of
 * the data, which waits for every writer of `in` to be gone. */
static void cat_exchange(const char *what, pid_t pid, int in[2], int out[2]) {
    close(in[0]);
    close(out[1]);
    fcntl(out[0], F_SETFL, O_NONBLOCK);
    expect(what, (int)write(in[1], CAT_TEXT, sizeof CAT_TEXT - 1), (int)sizeof CAT_TEXT - 1);
    close(in[1]);
    char answer[64];
    int n = read_by_deadline(out[0], answer, sizeof answer, 5000);
    if (n != (int)sizeof CAT_TEXT - 1 || strcmp(answer, CAT_TEXT) != 0) {
        printf("posix-procs: %s: the answer is %d bytes [%s]\n", what, n, n > 0 ? answer : "");
        failures++;
        if (n == -1) kill(pid, SIGKILL);
    }
    close(out[0]);
    reap(what, pid, 0, 0);
}

/* A cat through two pipes, started `how`: 0, posix_spawn with adddup2 of
 * ends with FD_CLOEXEC; 1, posix_spawn with adddup2 and addclose of plain
 * ends; 2, fork, dup2 and exec of ends with FD_CLOEXEC (from a process
 * a loader started: role catfork). */
static void cat_through_pipes(int how) {
    static const char *const names[] = {
        "cat by posix_spawn, adddup2 of FD_CLOEXEC ends",
        "cat by posix_spawn, adddup2 and addclose",
        "cat by fork, dup2 and exec",
    };
    int in[2], out[2];
    int flags = how == 1 ? 0 : O_CLOEXEC;
    expect("pipe for the cat's stdin", pipe2(in, flags), 0);
    expect("pipe for the cat's stdout", pipe2(out, flags), 0);
    char *argv[] = {"cat", NULL};
    char *envp[] = {NULL};
    pid_t pid = -1;
    if (how == 2) {
        pid = fork();
        if (pid == 0) {
            if (dup2(in[0], 0) != 0 || dup2(out[1], 1) != 1) _exit(120);
            execve("/bin/cat", argv, envp);
            _exit(121);
        }
    } else {
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, in[0], 0);
        posix_spawn_file_actions_adddup2(&actions, out[1], 1);
        if (how == 1) {
            posix_spawn_file_actions_addclose(&actions, in[0]);
            posix_spawn_file_actions_addclose(&actions, in[1]);
            posix_spawn_file_actions_addclose(&actions, out[0]);
            posix_spawn_file_actions_addclose(&actions, out[1]);
        }
        expect(names[how], posix_spawn(&pid, "/bin/cat", &actions, NULL, argv, envp), 0);
        posix_spawn_file_actions_destroy(&actions);
    }
    if (pid <= 0) {
        printf("posix-procs: %s gave pid %d (%s)\n", names[how], (int)pid, strerror(errno));
        failures++;
        return;
    }
    cat_exchange(names[how], pid, in, out);
}

/* The dup2 of the ends of a pipe between descriptors of one process: the
 * copy is the same pipe, the end of the data waits for it. */
static void pipe_dup2(void) {
    int p[2];
    expect("pipe for dup2", pipe(p), 0);
    expect("dup2 of a write end", dup2(p[1], 9), 9);
    expect("FD_CLOEXEC of the copy", fcntl(9, F_GETFD) & FD_CLOEXEC, 0);
    close(p[1]);
    expect("a byte through the copy", (int)write(9, "k", 1), 1);
    char got[4];
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    expect("the byte comes out", (int)read(p[0], got, sizeof got), 1);
    int n = (int)read(p[0], got, sizeof got);
    expect("no end of the data while the copy lives", n == -1 ? errno : n, EAGAIN);
    close(9);
    expect("the end of the data once the copy closed", (int)read(p[0], got, sizeof got), 0);
    close(p[0]);
    /* dup2 onto a descriptor that holds the last write end of another
     * pipe closes that end. */
    int q[2];
    expect("a second pipe for dup2", pipe(q), 0);
    expect("a pipe to copy", pipe(p), 0);
    expect("dup2 over a write end", dup2(p[1], q[1]), q[1]);
    fcntl(q[0], F_SETFL, O_NONBLOCK);
    expect("the end of the data once dup2 closed the last writer", (int)read(q[0], got, sizeof got), 0);
    close(q[0]);
    close(q[1]);
    close(p[0]);
    close(p[1]);
}

/* A plain end keeps its number across posix_spawn and an end with
 * FD_CLOEXEC is gone: the child (role pipechild) reads the end the
 * argument names to its end. */
static void pipe_numbers(void) {
    int p[2];
    expect("pipe for the numbers", pipe(p), 0);
    fcntl(p[1], F_SETFD, FD_CLOEXEC);
    char number[16];
    snprintf(number, sizeof number, "%d", p[0]);
    char *argv[] = {"procs-child", "pipechild", number, NULL};
    char *envp[] = {NULL};
    pid_t pid = -1;
    expect("spawn of pipechild", posix_spawn(&pid, "/bin/procs-child", NULL, NULL, argv, envp), 0);
    if (pid <= 0) {
        failures++;
        return;
    }
    expect("the child's bytes", (int)write(p[1], "abc", 3), 3);
    close(p[1]);
    close(p[0]);
    reap("a child that reads an inherited end", pid, 0, 0);
}

/* Role pipechild: the end of the number in argv[2] gives "abc" and then
 * the end of the data, and the number after it is no descriptor. */
static int pipe_child(void) {
    int fd = atoi(argv_seen[2]);
    char got[8];
    int total = 0, n;
    while ((n = (int)read(fd, got + total, sizeof got - (size_t)total)) > 0) total += n;
    if (n != 0 || total != 3 || memcmp(got, "abc", 3) != 0) return 1;
    return fcntl(fd + 1, F_GETFD) == -1 && errno == EBADF ? 0 : 2;
}

/* A spawn that names the end of a pipe, with no session of the pipe
 * service to give the child: the loader refuses the block, and the pipe
 * is as it was. */
static void pipe_without_session(void) {
    int p[2];
    expect("pipe for the refused spawn", pipe(p), 0);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, p[0], 0);
    char *argv[] = {"cat", NULL};
    char *envp[] = {NULL};
    pid_t pid = -1;
    stafeto_probe_no_pipes_session(1);
    int e = posix_spawn(&pid, "/bin/cat", &actions, NULL, argv, envp);
    stafeto_probe_no_pipes_session(0);
    posix_spawn_file_actions_destroy(&actions);
    expect("a spawn that names a pipe's end with no session", e, EIO);
    if (e == 0) reap("the child of the spawn that should fail", pid, 0, 0);
    expect("a byte after the refused spawn", (int)write(p[1], "r", 1), 1);
    char got[2];
    expect("the byte comes back", (int)read(p[0], got, sizeof got), 1);
    close(p[1]);
    expect("the end of the data after the refused spawn", (int)read(p[0], got, sizeof got), 0);
    close(p[0]);
}

/* Role catfork: a cat started by fork, dup2 and exec. */
static int cat_fork(void) {
    cat_through_pipes(2);
    return failures;
}

/* The readers role pipeghost starts. */
static int ghost_fd;
static void *ghost_reader(void *arg) {
    (void)arg;
    char c;
    (void)read(ghost_fd, &c, 1);
    return NULL;
}

/* Role pipeghost: eight threads wait in a read of one pipe, which is the
 * most the service lets wait at an end, and the process execs; twelve
 * times over, its round in argv[2] and the pipe's ends after it, so that
 * Abandon gives the tree back 96 waits in all, its whole share: had one
 * exec kept them counted, the read of pipeghost2 would get EAGAIN. */
static int pipe_ghosts(void) {
    int round = argc_seen > 2 ? atoi(argv_seen[2]) : 0;
    int p[2];
    if (round == 0) {
        if (pipe(p) != 0) return 1;
    } else {
        p[0] = atoi(argv_seen[3]);
        p[1] = atoi(argv_seen[4]);
    }
    ghost_fd = p[0];
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 32768);
    pthread_t readers[8];
    for (int i = 0; i < 8; i++) {
        if (pthread_create(&readers[i], &attr, ghost_reader, NULL) != 0) return 2;
    }
    pause_ms(200);
    char rd[16], wr[16], next[16];
    snprintf(rd, sizeof rd, "%d", p[0]);
    snprintf(wr, sizeof wr, "%d", p[1]);
    snprintf(next, sizeof next, "%d", round + 1);
    char *envp[] = {NULL};
    if (round + 1 < 12) {
        char *argv[] = {"procs-child", "pipeghost", next, rd, wr, NULL};
        execve("/bin/procs-child", argv, envp);
    } else {
        char *argv[] = {"procs-child", "pipeghost2", rd, wr, NULL};
        execve("/bin/procs-child", argv, envp);
    }
    return 3;
}

/* Role pipeghost2: the new image reads the pipe and a thread writes it
 * 100 ms later. Had the old image's readers stayed in the service, this
 * would be the ninth waiter at the end and get EAGAIN. */
static int pipe_ghosts_after(void) {
    int rd = atoi(argv_seen[2]), wr = atoi(argv_seen[3]);
    struct later l = {wr, 100, 'g'};
    pthread_t t;
    if (pthread_create(&t, NULL, write_later, &l) != 0) return 1;
    char c = 0;
    int n = (int)read(rd, &c, 1);
    expect("a read after the exec of eight waiting readers", n == -1 ? errno : n, 1);
    pthread_join(t, NULL);
    return failures;
}

/* The pipes across spawn, fork and exec. */
static void pipes_inherited(void) {
    pipe_dup2();
    for (int how = 0; how < 2; how++) cat_through_pipes(how);
    run_role("/bin/procs-child", "catfork", NULL);
    pipe_numbers();
    pipe_without_session();
    run_role("/bin/procs-child", "pipeghost", NULL);
    /* BusyBox ash runs two programs of a pipeline: its stdout goes into a
     * pipe, and the listing of /etc comes out of cat. */
    int out[2];
    expect("pipe for ash's stdout", pipe2(out, O_CLOEXEC), 0);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, out[1], 1);
    char *ash[] = {"ash", "-c", "/bin/ls /etc | /bin/cat", NULL};
    char *env[] = {"PATH=/bin", NULL};
    pid_t shell = -1;
    expect("spawn of ash -c with a pipeline", posix_spawn(&shell, "/bin/ls", &actions, NULL, ash, env), 0);
    posix_spawn_file_actions_destroy(&actions);
    close(out[1]);
    fcntl(out[0], F_SETFL, O_NONBLOCK);
    char listing[256];
    int n = read_by_deadline(out[0], listing, sizeof listing, 20000);
    close(out[0]);
    if (n == -1 && shell > 0) kill(shell, SIGKILL);
    if (shell > 0) reap("ash -c with ls | cat", shell, 0, 0);
    if (n != 25 || !strstr(listing, "passwd\n") || !strstr(listing, "group\n") || !strstr(listing, "shadow\n")
        || !strstr(listing, "motd\n")) {
        printf("posix-procs: the pipeline of ash printed %d bytes [%s]\n", n, n > 0 ? listing : "");
        failures++;
    } else {
        printf("posix-procs: ash -c ran ls | cat\n");
    }
}

/* Role sigpipe: a write without a reader; SIGPIPE's default ends it. */
static int sigpipe_default(void) {
    int p[2];
    if (pipe(p) != 0) return 1;
    close(p[0]);
    (void)write(p[1], "x", 1);
    return 2;
}

/* Reads `fd` to its end, `chunk` bytes at most at a time: the count, and
 * each 512-byte record made of one byte counted by that byte in
 * `records` (in records[0] a record of two). Reads of less than a record
 * nap 1 ms after each, so that the writers run with that little room. */
static int read_to_end(int fd, int records[256], int chunk) {
    char bytes[512];
    int total = 0, at = 0;
    for (;;) {
        int want = (int)sizeof bytes - at < chunk ? (int)sizeof bytes - at : chunk;
        int n = (int)read(fd, bytes + at, (size_t)want);
        if (n < 0) return -1;
        if (n == 0) break;
        if (chunk < (int)sizeof bytes) pause_ms(1);
        at += n;
        total += n;
        if (at == (int)sizeof bytes) {
            int whole = 1;
            for (int i = 1; i < at; i++) whole &= bytes[i] == bytes[0];
            records[whole ? (unsigned char)bytes[0] : 0]++;
            at = 0;
        }
    }
    return total;
}

/* A reader checks records across read boundaries. The oversized case
 * checks byte totals only, since writers may interleave above 4096. */
static void pipe_records(int size) {
    int p[2];
    if (pipe(p)) { expect("record pipe", -1, 0); return; }
    pid_t writers[4];
    for (int w = 0; w < 4; w++) {
        writers[w] = fork();
        if (writers[w] == 0) {
            close(p[0]);
            char data[4097];
            memset(data, 'a' + w, size);
            for (int i = 0; i < 8; i++)
                if (write(p[1], data, size) != size) _exit(1);
            _exit(0);
        }
    }
    close(p[1]);
    char bytes[953], first = 0;
    int counts[4] = {0}, total = 0, mixed = 0, n;
    while ((n = (int)read(p[0], bytes, sizeof bytes)) > 0) {
        for (int i = 0; i < n; i++, total++) {
            if (total % size == 0) first = bytes[i];
            if (size <= 4096 && bytes[i] != first) mixed++;
            unsigned id = (unsigned)(bytes[i] - 'a');
            if (id < 4) counts[id]++;
        }
    }
    close(p[0]);
    expect("record EOF", n, 0);
    expect("record byte count", total, 32 * size);
    expect("torn pipe record", mixed, 0);
    for (int w = 0; w < 4; w++) {
        expect("record writer byte count", counts[w], 8 * size);
        if (writers[w] > 0) reap("record writer", writers[w], 0, 0);
    }
}

/* Role pipefork (5e): pipes across fork. */
static int pipe_fork(void) {
    const int sizes[] = {1, 511, 512, 513, 4095, 4096, 4097};
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; i++) pipe_records(sizes[i]);
    int p[2];
    /* The parent writes 10 KiB, the child reads them to the end. */
    expect("pipe before fork", pipe(p), 0);
    pid_t child = fork();
    if (child == 0) {
        close(p[1]);
        int records[256] = {0};
        int total = read_to_end(p[0], records, 512);
        _exit(total == 20 * 512 && records['a'] == 20 ? 0 : 1);
    }
    close(p[0]);
    char block[512];
    memset(block, 'a', sizeof block);
    for (int i = 0; i < 20; i++) {
        if (write(p[1], block, sizeof block) != (ssize_t)sizeof block) failures++;
    }
    close(p[1]);
    reap("a child that reads to the end", child, 0, 0);

    /* The writer ends without a close: its end goes with it. */
    expect("pipe of the dying writer", pipe(p), 0);
    /* The reader waits in its read when the writer ends: only the
     * service's wake on the end of the last writer ends that read. */
    child = fork();
    if (child == 0) {
        (void)write(p[1], "x", 1);
        pause_ms(150);
        _exit(0);
    }
    close(p[1]);
    char got[4];
    expect("the byte of the dead writer", (int)read(p[0], got, sizeof got), 1);
    expect("the end of the data after its exit", (int)read(p[0], got, sizeof got), 0);
    close(p[0]);
    reap("the writer that exits", child, 0, 0);
    /* And when SIGKILL ends it. */
    expect("pipe of the killed writer", pipe(p), 0);
    child = fork();
    if (child == 0) {
        for (;;) pause_ms(1000);
    }
    close(p[1]);
    struct killer k = {child, 150};
    pthread_t killing;
    pthread_create(&killing, NULL, kill_later, &k);
    expect("the end of the data after SIGKILL", (int)read(p[0], got, sizeof got), 0);
    pthread_join(killing, NULL);
    close(p[0]);
    reap("the killed writer", child, 0, SIGKILL);
    /* SIGKILL in the middle of a write of 8 KiB: the 4 KiB that went stay,
     * then the end of the data. */
    expect("pipe of the writer killed in a write", pipe(p), 0);
    child = fork();
    if (child == 0) {
        char big[8192];
        memset(big, 'k', sizeof big);
        (void)write(p[1], big, sizeof big);
        _exit(0);
    }
    close(p[1]);
    pause_ms(100);
    expect("SIGKILL of the writer in its write", kill(child, SIGKILL), 0);
    reap("the writer killed in its write", child, 0, SIGKILL);
    int records_k[256] = {0};
    expect("the bytes before SIGKILL", read_to_end(p[0], records_k, 512), 4096);
    expect("their records", records_k['k'], 8);
    close(p[0]);

    /* Three writers of 16 records of 512 bytes each into a pipe
     * that fills before the reader starts, which then frees 100 bytes at
     * a time: no record of one mixes with another's, whether write gives
     * it whole or writev in two parts of 256 bytes. */
    for (int vector = 0; vector < 2; vector++) {
        expect("pipe of three writers", pipe(p), 0);
        pid_t writers[3];
        for (int w = 0; w < 3; w++) {
            writers[w] = fork();
            if (writers[w] == 0) {
                close(p[0]);
                memset(block, 'x' + w, sizeof block);
                struct iovec halves[2] = {{block, 256}, {block + 256, 256}};
                for (int i = 0; i < 16; i++) {
                    ssize_t n = vector ? writev(p[1], halves, 2) : write(p[1], block, sizeof block);
                    if (n != (ssize_t)sizeof block) _exit(1);
                }
                _exit(0);
            }
        }
        close(p[1]);
        pause_ms(100);
        int records[256] = {0};
        int total = read_to_end(p[0], records, 100);
        expect(vector ? "the bytes of three writers of writev" : "the bytes of three writers", total,
               3 * 16 * 512);
        expect("records of x", records['x'], 16);
        expect("records of y", records['y'], 16);
        expect("records of z", records['z'], 16);
        expect(vector ? "mixed records of writev" : "mixed records", records[0], 0);
        close(p[0]);
        for (int w = 0; w < 3; w++) reap("a writer of records", writers[w], 0, 0);
    }

    /* A pipe's end with FD_CLOFORK is not the child's: once the parent
     * closed its write end, its reader sees the end of the data while the
     * child still lives. */
    int clofork[2];
    expect("pipe2 with O_CLOFORK", pipe2(clofork, O_CLOFORK), 0);
    child = fork();
    if (child == 0) {
        pause_ms(500);
        _exit(0);
    }
    close(clofork[1]);
    fcntl(clofork[0], F_SETFL, O_NONBLOCK);
    int eof = -1;
    for (int i = 0; i < 100 && eof != 0; i++) {
        eof = (int)read(clofork[0], got, sizeof got);
        if (eof != 0) pause_ms(2);
    }
    expect("the end of the data with the child's end closed by FD_CLOFORK", eof, 0);
    close(clofork[0]);
    reap("the child of O_CLOFORK", child, 0, 0);

    /* A session has 16 live pipes (EMFILE); a tree of processes, the root
     * of the pipe service's chain of clones, 48 in all, three quarters of
     * the pool (ENFILE). Three children take what is left of the tree's
     * share one after the other, the parent then gets ENFILE, and once
     * they are gone it gets a pipe again. */
    int sync[2];
    expect("pipe of the tree's count", pipe(sync), 0);
    pid_t takers[3];
    int counts[3] = {0}, errors[3] = {0};
    for (int i = 0; i < 3; i++) {
        takers[i] = fork();
        if (takers[i] == 0) {
            int made = 0, mine[2];
            while (pipe(mine) == 0) {
                close(mine[0]);
                made++;
            }
            unsigned char report[2] = {(unsigned char)made, (unsigned char)errno};
            if (write(sync[1], report, 2) != 2) _exit(1);
            for (;;) pause_ms(1000);
        }
        unsigned char report[2] = {0, 0};
        expect("the report of a taker", (int)read(sync[0], report, 2), 2);
        counts[i] = report[0];
        errors[i] = report[1];
    }
    expect("the pipes of the first session", counts[0], 16);
    expect("its error", errors[0], EMFILE);
    expect("the pipes of the second session", counts[1], 16);
    expect("the pipes of the third, the tree's last", counts[2], 15);
    expect("its error", errors[2], ENFILE);
    int more[2];
    expect("a pipe of the parent with the tree at 48", pipe(more) == -1 ? errno : 0, ENFILE);
    for (int i = 0; i < 3; i++) {
        kill(takers[i], SIGKILL);
        reap("a taker of pipes", takers[i], 0, SIGKILL);
    }
    int again = -1;
    for (int i = 0; i < 100 && again != 0; i++) {
        again = pipe(more);
        if (again != 0) pause_ms(2);
    }
    expect("a pipe once the takers are gone", again, 0);
    if (again == 0) {
        close(more[0]);
        close(more[1]);
    }
    close(sync[0]);
    close(sync[1]);

    /* Four processes with eight readers each: 32 waits of the tree, and a
     * 33rd blocking read still waits until its byte comes. */
    int groups[4][2];
    pid_t waiters[4];
    for (int i = 0; i < 4; i++) {
        expect("pipe of eight readers", pipe(groups[i]), 0);
        waiters[i] = fork();
        if (waiters[i] == 0) {
            ghost_fd = groups[i][0];
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setstacksize(&attr, 32768);
            pthread_t readers[8];
            for (int t = 0; t < 8; t++) {
                if (pthread_create(&readers[t], &attr, ghost_reader, NULL) != 0) _exit(1);
            }
            for (;;) pause_ms(1000);
        }
    }
    pause_ms(300);
    int q[2];
    expect("pipe of the 33rd read", pipe(q), 0);
    struct later byte = {q[1], 100, 'q'};
    pthread_t writer;
    pthread_create(&writer, NULL, write_later, &byte);
    char c = 0;
    int n33 = (int)read(q[0], &c, 1);
    expect("a 33rd blocking read of a tree", n33 == -1 ? errno : n33, 1);
    pthread_join(writer, NULL);
    close(q[0]);
    close(q[1]);
    for (int i = 0; i < 4; i++) {
        kill(waiters[i], SIGKILL);
        reap("a process of eight readers", waiters[i], 0, SIGKILL);
        close(groups[i][0]);
        close(groups[i][1]);
    }

    /* The reader ends: a write is EPIPE, SIGPIPE ignored. */
    expect("pipe of the leaving reader", pipe(p), 0);
    child = fork();
    if (child == 0) _exit(0);
    close(p[0]);
    reap("the reader that leaves", child, 0, 0);
    signal(SIGPIPE, SIG_IGN);
    int n = (int)write(p[1], "x", 1);
    expect("a write after the last reader ended", n == -1 ? errno : 0, EPIPE);
    close(p[1]);
    return failures;
}

/* Stage shell signals (5e): what BusyBox ash relies on. */
static volatile int chld_handled;
static void on_chld(int signal) {
    (void)signal;
    chld_handled++;
}

/* SIGCHLD's action `handler` with `flags`; SIGCHLD unblocked. */
static void chld_action(void (*handler)(int), int flags) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = handler;
    action.sa_flags = flags;
    sigaction(SIGCHLD, &action, NULL);
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_UNBLOCK, &chld, NULL);
    chld_handled = 0;
}

/* The pipes of the two children of the SIGCHLD wait test, and the flags
 * of its helper thread. */
struct gate_helper {
    int slow[2];
    int quick[2];
    volatile int entering;
    volatile int done;
};

/* Writes the byte that ends the quick child once the main thread is about
 * to enter waitpid (its flag) and had 150 ms to be inside; after 3 s
 * without the end of the wait, the byte of the slow one as well. */
static void *gate_writer(void *arg) {
    struct gate_helper *gate = arg;
    while (!gate->entering) pause_ms(1);
    pause_ms(150);
    write(gate->quick[1], "x", 1);
    for (int n = 0; n < 600 && !gate->done; n++) pause_ms(5);
    if (!gate->done) write(gate->slow[1], "x", 1);
    return NULL;
}

static void shell_signals(void) {
    sigset_t chld, pending;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    /* A thread's own SIGCHLD with SIG_DFL, blocked: it waits on the
     * thread and sigtimedwait takes it; with SIG_IGN it goes. */
    signal(SIGCHLD, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);
    sigprocmask(SIG_BLOCK, &chld, NULL);
    expect("raise of a blocked SIGCHLD", raise(SIGCHLD), 0);
    sigpending(&pending);
    expect("a blocked SIGCHLD ignored by default stays pending", sigismember(&pending, SIGCHLD), 1);
    struct timespec soon = {0, 100000000L};
    siginfo_t info;
    expect("sigtimedwait takes it", sigtimedwait(&chld, &info, &soon), SIGCHLD);
    expect("raise of a blocked SIGCHLD again", raise(SIGCHLD), 0);
    signal(SIGCHLD, SIG_IGN);
    sigpending(&pending);
    expect("SIG_IGN discards the pending SIGCHLD", sigismember(&pending, SIGCHLD), 0);
    expect("raise of a blocked SIGCHLD with SIG_IGN", raise(SIGCHLD), 0);
    sigpending(&pending);
    expect("SIG_IGN never keeps it", sigismember(&pending, SIGCHLD), 0);
    signal(SIGCHLD, SIG_DFL);
    sigprocmask(SIG_UNBLOCK, &chld, NULL);

    /* signal() installs a handler with SA_RESTART: a read of a pipe goes
     * on after it until its byte comes. */
    int p[2];
    expect("pipe of signal()", pipe(p), 0);
    signal(SIGUSR1, on_usr1);
    handled = 0;
    main_thread = pthread_self();
    struct later later = {p[1], 150, 's'};
    pthread_t helper, writer;
    pthread_create(&helper, NULL, poke, NULL);
    pthread_create(&writer, NULL, write_later, &later);
    char got = 0;
    expect("a read with signal()'s handler", (int)read(p[0], &got, 1), 1);
    expect("its byte", got, 's');
    pthread_join(helper, NULL);
    pthread_join(writer, NULL);
    expect("signal()'s handler ran", handled, 1);
    close(p[0]);
    close(p[1]);

    /* ash: SIGCHLD caught without SA_RESTART; another child's end ends a
     * waitpid with EINTR, and the waitpid repeated takes its child. */
    chld_action(on_chld, 0);
    /* Both children wait for a byte of a pipe. A helper thread writes the
     * byte of `quick` once the main thread has set its flag and had time
     * to enter waitpid; the byte of `nap` comes after the interrupted wait
     * (and from the helper after 3 s, so a SIGCHLD that never comes ends
     * the test with a failure). Nothing here depends on how long a child
     * takes to start. */
    struct gate_helper gate;
    expect("pipes of the gated children", pipe(gate.slow) | pipe(gate.quick), 0);
    posix_spawn_file_actions_t gate_actions;
    pid_t nap = -1, quick = -1;
    posix_spawn_file_actions_init(&gate_actions);
    posix_spawn_file_actions_adddup2(&gate_actions, gate.slow[0], 6);
    expect("spawn of the child waitpid waits for", spawn(&nap, "gate3", &gate_actions, NULL), 0);
    posix_spawn_file_actions_destroy(&gate_actions);
    posix_spawn_file_actions_init(&gate_actions);
    posix_spawn_file_actions_adddup2(&gate_actions, gate.quick[0], 6);
    expect("spawn of the other child", spawn(&quick, "gate7", &gate_actions, NULL), 0);
    posix_spawn_file_actions_destroy(&gate_actions);
    gate.entering = 0;
    gate.done = 0;
    pthread_t gate_thread;
    pthread_create(&gate_thread, NULL, gate_writer, &gate);
    int status = -1;
    gate.entering = 1;
    pid_t gotpid = waitpid(nap, &status, 0);
    int wait_errno = errno;
    gate.done = 1;
    write(gate.slow[1], "x", 1);
    pthread_join(gate_thread, NULL);
    expect("waitpid in another child's SIGCHLD", gotpid == -1 ? wait_errno : 0, EINTR);
    expect("the SIGCHLD handler ran", chld_handled >= 1, 1);
    reap("the child that waitpid waited for", nap, 3, 0);
    reap("the child whose end interrupted it", quick, 7, 0);
    close(gate.slow[0]);
    close(gate.slow[1]);
    close(gate.quick[0]);
    close(gate.quick[1]);

    /* sigsuspend: SIGCHLD blocked until the wait, a child's end wakes it. */
    sigprocmask(SIG_BLOCK, &chld, NULL);
    chld_handled = 0;
    sigprocmask(SIG_BLOCK, &chld, NULL);
    quick = start("exit7");
    sigset_t none;
    sigemptyset(&none);
    int r = sigsuspend(&none);
    expect("sigsuspend woken by SIGCHLD", r == -1 ? errno : 0, EINTR);
    expect("its handler", chld_handled, 1);
    sigprocmask(SIG_UNBLOCK, &chld, NULL);
    reap("the child of sigsuspend", quick, 7, 0);
    /* pause: a child that ends 300 ms later wakes it. */
    chld_handled = 0;
    nap = start("nap");
    r = pause();
    expect("pause woken by SIGCHLD", r == -1 ? errno : 0, EINTR);
    expect("its handler after pause", chld_handled, 1);
    reap("the child of pause", nap, 3, 0);
    signal(SIGCHLD, SIG_DFL);

    /* ash's builtin wait waits in sigsuspend for a job in the background. */
    char *ash[] = {"ash", "-c", "/bin/ls /etc & wait; exit 5", NULL};
    char *env[] = {"PATH=/bin", NULL};
    pid_t shell = -1;
    expect("spawn of ash with a job", posix_spawn(&shell, "/bin/ls", NULL, NULL, ash, env), 0);
    reap("ash with `& wait`", shell, 5, 0);

    run_role("/bin/procs-child", "setpgidfork", NULL);
    if (failures == 0) printf("posix-procs: shell signals and setpgid of a child\n");
}

/* Role setpgidfork: setpgid of a child of fork moves it until it execs
 * (EACCES then); a child that leads its own session is EPERM. */
static int setpgid_fork(void) {
    pid_t child = fork();
    if (child == 0) {
        for (;;) pause_ms(1000);
    }
    expect("setpgid of a child of fork", setpgid(child, child), 0);
    expect("its group", getpgid(child), child);
    expect("setpgid of it back", setpgid(child, getpgid(0)), 0);
    expect("its group back", getpgid(child), getpgid(0));
    kill(child, SIGKILL);
    reap("the child of fork that moved", child, 0, SIGKILL);
    /* The execed program writes its byte once it runs, so the parent reads
     * it only after the exec has been committed. */
    int ready[2];
    expect("pipe for the exec", pipe(ready), 0);
    child = fork();
    if (child == 0) {
        char fd_text[16];
        snprintf(fd_text, sizeof fd_text, "%d", ready[1]);
        char *next[] = {"procs-child", "sleepbyte", fd_text, NULL};
        char *env[] = {NULL};
        close(ready[0]);
        execve("/bin/procs-child", next, env);
        _exit(1);
    }
    close(ready[1]);
    char byte = 0;
    expect("the byte of the execed child", (int)read(ready[0], &byte, 1), 1);
    close(ready[0]);
    expect("setpgid of a child after exec", setpgid(child, child) == -1 ? errno : 0, EACCES);
    kill(child, SIGKILL);
    reap("the child that execed", child, 0, SIGKILL);
    pid_t spawned = -1;
    char *argv[] = {"procs-child", "sleep", NULL};
    char *envp[] = {NULL};
    expect("spawn for setpgid", posix_spawn(&spawned, "/bin/procs-child", NULL, NULL, argv, envp), 0);
    expect("setpgid of a child of posix_spawn", setpgid(spawned, spawned) == -1 ? errno : 0, EACCES);
    kill(spawned, SIGKILL);
    reap("the child of posix_spawn", spawned, 0, SIGKILL);
    int led[2];
    expect("pipe for the setsid", pipe(led), 0);
    child = fork();
    if (child == 0) {
        close(led[0]);
        if (setsid() < 0) _exit(1);
        (void)write(led[1], "s", 1);
        for (;;) pause_ms(1000);
    }
    close(led[1]);
    expect("the byte of the session leader", (int)read(led[0], &byte, 1), 1);
    close(led[0]);
    expect("setpgid of a child that leads its session", setpgid(child, child) == -1 ? errno : 0, EPERM);
    kill(child, SIGKILL);
    reap("the leader child", child, 0, SIGKILL);
    /* A zombie of fork moves too (os-test process/zombie-setpgid). */
    child = fork();
    if (child == 0) _exit(0);
    siginfo_t info;
    expect("waitid WNOWAIT of the zombie", waitid(P_PID, child, &info, WEXITED | WNOWAIT), 0);
    expect("setpgid of a zombie of fork", setpgid(child, child), 0);
    reap("the zombie", child, 0, 0);
    return failures;
}

static void zero_devices(void) {
    unsigned char got[64];
    unsigned char zero[64] = {0};
    for (int full = 0; full < 2; full++) {
        int fd = open(full ? "/dev/full" : "/dev/zero", O_RDWR | O_TRUNC);
        expect("open zero source", fd >= 0 ? 0 : errno, 0);
        if (fd < 0) continue;
        struct stat st;
        expect("zero source is a character device",
               fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) && st.st_size == 0, 1);
        memset(got, 0xaa, sizeof got);
        expect("read zeros", (int)read(fd, got, sizeof got), sizeof got);
        expect("zero contents", memcmp(got, zero, sizeof got), 0);
        expect("empty device write", (int)write(fd, got, 0), 0);
        ssize_t n = write(fd, "x", 1);
        expect("device write", n == -1 ? -errno : (int)n, full ? -ENOSPC : 1);
        n = pwrite(fd, "x", 1, 8);
        expect("positioned device write", n == -1 ? -errno : (int)n, full ? -ENOSPC : 1);
        memset(got, 0xaa, sizeof got);
        expect("positioned zero read", (int)pread(fd, got, 17, 8), 17);
        expect("positioned zero contents", memcmp(got, zero, 17), 0);
        expect("end of zero read", got[17], 0xaa);
        expect("close zero source", close(fd), 0);
    }
    if (failures == 0) printf("posix-procs: zero and full ok\n");
}

/* /dev/null (5e): writes are dropped, reads end at once. */
static void null_device(void) {
    char null_block[4096];
    memset(null_block, 'x', sizeof null_block);
    int fd = open("/dev/null", O_WRONLY);
    expect("open of /dev/null for writing", fd >= 0 ? 0 : errno, 0);
    /* A write of a file is cut at one message of the layer (a short count
     * POSIX allows); the device takes every byte the layer passes on. */
    long total = 0;
    for (int n = 0; n < 256; n++) {
        size_t left = sizeof null_block;
        while (left > 0) {
            ssize_t wrote = write(fd, null_block + (sizeof null_block - left), left);
            if (wrote <= 0 || (size_t)wrote > left) {
                printf("posix-procs: write %d to /dev/null gave %ld (%s)\n", n, (long)wrote, strerror(errno));
                failures++;
                break;
            }
            left -= (size_t)wrote;
            total += wrote;
        }
    }
    expect("the bytes written to /dev/null", total == 1048576L, 1);
    struct stat st;
    memset(&st, 0xff, sizeof st);
    expect("fstat of /dev/null", fstat(fd, &st), 0);
    expect("its size after 1 MiB", (int)st.st_size, 0);
    expect("lseek to its end", (int)lseek(fd, 0, SEEK_END), 0);
    expect("a write of one byte", (int)write(fd, "y", 1), 1);
    expect("close of the writer", close(fd), 0);
    memset(&st, 0xff, sizeof st);
    expect("stat of /dev/null", stat("/dev/null", &st), 0);
    expect("its size by path", (int)st.st_size, 0);
    fd = open("/dev/null", O_RDWR);
    expect("open of /dev/null for both", fd >= 0 ? 0 : errno, 0);
    char got[8] = "zzzzzzz";
    expect("a read of /dev/null", (int)read(fd, got, sizeof got), 0);
    expect("the buffer a read left", got[0], 'z');
    expect("a write through O_RDWR", (int)write(fd, null_block, 100), 100);
    expect("a read after it", (int)read(fd, got, sizeof got), 0);
    close(fd);
    fd = open("/dev/null", O_RDONLY);
    expect("open of /dev/null for reading", fd >= 0 ? 0 : errno, 0);
    expect("a write to the read end", write(fd, "y", 1) == -1 ? errno : 0, EBADF);
    close(fd);
    /* What a shell's `> /dev/null` and `>> /dev/null` open. */
    fd = open("/dev/null", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    expect("open of /dev/null with O_CREAT and O_TRUNC", fd >= 0 ? 0 : errno, 0);
    expect("a write after it", (int)write(fd, null_block, 100), 100);
    close(fd);
    fd = open("/dev/null", O_WRONLY | O_APPEND);
    expect("open of /dev/null with O_APPEND", fd >= 0 ? 0 : errno, 0);
    expect("a write in append mode", (int)write(fd, null_block, 100), 100);
    close(fd);
    /* A file of the image beside it is no device. */
    expect("open of /bin/data with O_TRUNC", open("/bin/data", O_WRONLY | O_TRUNC) == -1 ? errno : 0, EROFS);
    /* Boot regular files retain the staged read-only guard until writable image integration. */
    expect("open of /bin/data for writing", open("/bin/data", O_WRONLY) == -1 ? errno : 0, EROFS);
    if (failures == 0) printf("posix-procs: /dev/null drops 1 MiB\n");
}


/* Ordinary channel provenance and descriptor continuity, with no credentials
 * sent by the probe receiver. */
int stafeto_probe_loader_start(unsigned mode);
unsigned stafeto_probe_loader_listen(void);
unsigned stafeto_probe_loader_stop(void);
void stafeto_probe_loader_disable(void);
int stafeto_probe_loader_full(unsigned slot);
void stafeto_probe_loader_bundle(unsigned mode);

static void *channel_listener(void *unused) {
    (void)unused;
    return (void *)(unsigned long)stafeto_probe_loader_listen();
}

static int channel_io(int inherited, char expected) {
    struct timespec now;
    char byte = 0;
    int fd = inherited ? 3 : open("/etc/motd", O_RDONLY);
    if (fd < 0 || read(fd, &byte, 1) != 1 || byte != expected) return 1;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || clock_gettime(CLOCK_REALTIME, &now) != 0) return 2;
    if (!inherited && close(fd) != 0) return 3;
    return 0;
}

static int channel_child(const char *name) {
    if (strcmp(name, "channels_random") == 0) {
        unsigned char bytes[32];
        return read(3, bytes, sizeof bytes) == sizeof bytes ? 0 : 27;
    }
    if (strcmp(name, "channels_terminal") == 0) return isatty(3) == 1 ? 0 : 15;
    if (strcmp(name, "channels_missing_exec") == 0 || strcmp(name, "channels_no_done_exec") == 0) {
        stafeto_probe_loader_bundle(strcmp(name, "channels_missing_exec") == 0 ? 2 : 4);
        char *next[] = {"posix-procs", "channels_terminal", NULL};
        execv("/bin/procs-child", next);
        return 19;
    }
    if (strcmp(name, "channels_terminal_exec") == 0) {
        stafeto_probe_loader_bundle(3);
        char *next[] = {"posix-procs", "channels_terminal", NULL};
        execv("/bin/procs-child", next);
        return 16;
    }
    if (strcmp(name, "channels_missing_fork") == 0) {
        int file = open("/etc/motd", O_RDONLY);
        int random = open("/dev/urandom", O_RDONLY);
        int ends[2];
        if (file < 0 || random < 0 || pipe(ends) != 0 || write(ends[1], "p", 1) != 1) return 20;
        const unsigned modes[] = {2, 5, 6, 7, 8};
        const char *slots[] = {"Terminal", "Files", "Clock", "Pipes", "Entropy"};
        for (unsigned i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
            stafeto_probe_loader_bundle(modes[i]);
            errno = 0;
            pid_t child = fork();
            int error = errno;
            if (child == 0) _exit(21);
            if (child > 0) {
                int status = 0;
                waitpid(child, &status, 0);
                printf("loader-channels: missing fork %s accepted PID %d errno %d child %d\n",
                       slots[i], (int)child, error, status);
                return 22;
            }
            if (error != EAGAIN) {
                printf("loader-channels: missing fork %s failed PID %d errno %d, expected EAGAIN\n",
                       slots[i], (int)child, error);
                return 23;
            }
            printf("loader-channels: missing fork %s refused before Commit\n", slots[i]);
        }
        stafeto_probe_loader_bundle(0);
        pid_t child = fork();
        if (child == 0) {
            char byte = 0;
            struct timespec now;
            unsigned char bytes[32];
            if (read(random, bytes, sizeof bytes) != sizeof bytes || isatty(3) != 1 || read(file, &byte, 1) != 1 || byte != 's' ||
                read(ends[0], &byte, 1) != 1 || byte != 'p' ||
                clock_gettime(CLOCK_MONOTONIC, &now) != 0) _exit(24);
            _exit(0);
        }
        int status = 0;
        char byte = 0;
        if (child < 0 || waitpid(child, &status, 0) != child || status != 0 ||
            read(file, &byte, 1) != 1 || byte != 't') return 25;
        if (close(file) != 0 || close(random) != 0 || close(ends[0]) != 0 || close(ends[1]) != 0) return 26;
        return 0;
    }
    if (strcmp(name, "channels_terminal_fork") == 0) {
        stafeto_probe_loader_bundle(3);
        pid_t child = fork();
        if (child == 0) _exit(isatty(3) == 1 ? 0 : 17);
        int status = 0;
        if (child < 0 || waitpid(child, &status, 0) != child || status != 0) return 18;
        return 0;
    }
    if (strcmp(name, "channels_clean") == 0) {
        unsigned long handles[2];
        stafeto_start_handles(handles);
        if (handles[0] != handles[1]) return 4;
        return channel_io(0, 's');
    }
    if (strcmp(name, "channels_io") == 0) return channel_io(1, 's');
    if (strcmp(name, "channels_after") == 0) return channel_io(1, 't');
    if (strcmp(name, "channels_exec") == 0) {
        if (channel_io(1, 's') != 0) return 5;
        char *next[] = {"posix-procs", "channels_after", NULL};
        execv("/bin/procs-child", next);
        return 6;
    }
    if (strcmp(name, "channels_fork") == 0) {
        pid_t child = fork();
        if (child == 0) _exit(channel_io(1, 's'));
        int status = 0;
        if (child < 0 || waitpid(child, &status, 0) != child || status != 0) return 7;
        return channel_io(1, 't');
    }
    if (strcmp(name, "channels_fakefork") == 0 || strcmp(name, "channels_fakeexec") == 0) {
        if (stafeto_probe_loader_start(4) != 0) return 8;
        if (strcmp(name, "channels_fakeexec") == 0) {
            char *next[] = {"posix-procs", "channels_clean", NULL};
            execv("/bin/procs-child", next);
            return 10;
        }
        pid_t child = fork();
        if (child == 0) {
            stafeto_probe_loader_disable();
            _exit(channel_io(0, 's'));
        }
        int status = 0;
        if (child < 0 || waitpid(child, &status, 0) != child || status != 0) return 11;
        if (stafeto_probe_loader_stop() != 0) return 12;
        return 0;
    }
    return 14;
}

static int loader_channels(void) {
    printf("loader-channels: begin\n");
    int fd = open("/etc/motd", O_RDONLY);
    expect("loader channel fd", fd, 3);
    printf("loader-channels: RAM quota\n");
    expect("RAM true session at 48 clones", stafeto_probe_loader_full(4), 0);
    char byte = 0;
    expect("Verify keeps the shared offset", read(fd, &byte, 1) == 1 && byte == 't', 1);
    printf("loader-channels: Clock quota\n");
    expect("Clock true session at 48 clones", stafeto_probe_loader_full(5), 0);
    printf("loader-channels: inherited transfers\n");
    for (unsigned i = 0; i < 3; i++) {
        printf("loader-channels: transfer %u\n", i);
        const char *role = i == 0 ? "channels_io" : i == 1 ? "channels_exec" : "channels_fork";
        expect("rewind inherited file", lseek(fd, 0, SEEK_SET), 0);
        pid_t child = -1;
        expect("spawn with an inherited description", spawn(&child, role, NULL, NULL), 0);
        if (child > 0) reap("channel descriptor child", child, 0, 0);
    }
    unsigned long long pool_before = stafeto_probe_pool();
    printf("loader-channels: invalid descriptor endpoints\n");
    for (unsigned mode = 1; mode <= 4; mode += 2) {
        expect("create wrong Files endpoint", stafeto_probe_loader_start(mode), 0);
        pthread_t receiver;
        if (mode == 1) expect("start wrong Files receiver", pthread_create(&receiver, NULL, channel_listener, NULL), 0);
        pid_t child = -1;
        expect("wrong Files with descriptors is refused", spawn(&child, "channels_io", NULL, NULL), EIO);
        expect("stop wrong Files endpoint", stafeto_probe_loader_stop(), 0);
        if (mode == 1) {
            void *requests = NULL;
            expect("join wrong Files receiver", pthread_join(receiver, &requests), 0);
            expect("wrong Files gets no request", requests == NULL, 1);
        }
    }
    unsigned long long pool_after = stafeto_probe_pool();
    for (unsigned i = 0; i < 20 && pool_after != pool_before; i++) {
        pause_ms(1);
        pool_after = stafeto_probe_pool();
    }
    expect("failed normalization releases the process pool", pool_after == pool_before, 1);
    expect("close inherited descriptor", close(fd), 0);
    printf("loader-channels: empty replacements\n");
    for (unsigned mode = 1; mode <= 4; mode++) {
        printf("loader-channels: replacement %u\n", mode);
        expect("create replacement endpoint", stafeto_probe_loader_start(mode), 0);
        pthread_t receiver;
        if (mode <= 2) expect("start replacement receiver", pthread_create(&receiver, NULL, channel_listener, NULL), 0);
        pid_t child = -1;
        expect("spawn normalizes endpoint", spawn(&child, "channels_clean", NULL, NULL), 0);
        if (child > 0) reap("normalized channel child", child, 0, 0);
        expect("stop replacement endpoint", stafeto_probe_loader_stop(), 0);
        if (mode <= 2) {
            void *requests = NULL;
            expect("join replacement receiver", pthread_join(receiver, &requests), 0);
            expect("offered endpoint gets no request", requests == NULL, 1);
        }
    }
    for (unsigned i = 0; i < 2; i++) {
        pid_t child = -1;
        expect("spawn transfer normalization probe", spawn(&child, i ? "channels_fakeexec" : "channels_fakefork", NULL, NULL), 0);
        if (child > 0) reap("transfer normalization child", child, 0, 0);
    }
    pid_t child = -1;
    expect("spawn handle cleanup probe", spawn(&child, "handles", NULL, NULL), 0);
    if (child > 0) reap("loader roots close", child, 0, 0);
    int terminal = open("/dev/console", O_RDWR | O_NOCTTY);
    expect("terminal for the final Handles packet", terminal, 3);
    stafeto_probe_loader_bundle(3);
    for (unsigned i = 0; i < 3; i++) {
        stafeto_probe_loader_bundle(i == 2 ? 0 : 3);
        pid_t part = -1;
        expect("six channels in two Handles packets", spawn(&part,
               i == 0 ? "channels_terminal" : i == 1 ? "channels_terminal_exec" : "channels_terminal_fork", NULL, NULL), 0);
        if (part > 0) reap("Terminal in the last packet", part, 0, 0);
    }
    stafeto_probe_loader_bundle(2);
    pid_t missing = -1;
    expect("HandlesDone refuses the missing final Terminal", spawn(&missing, "channels_terminal", NULL, NULL), EIO);
    stafeto_probe_loader_bundle(4);
    expect("Go refuses early Handles without Done", spawn(&missing, "channels_terminal", NULL, NULL), EIO);
    stafeto_probe_loader_bundle(0);
    pid_t exec_missing = -1;
    expect("spawn missing exec bundle probe", spawn(&exec_missing, "channels_missing_exec", NULL, NULL), 0);
    if (exec_missing > 0) reap("missing exec slot stops before Commit", exec_missing, 127, 0);
    exec_missing = -1;
    expect("spawn incomplete exec bundle probe", spawn(&exec_missing, "channels_no_done_exec", NULL, NULL), 0);
    if (exec_missing > 0) reap("Commit before Done is refused", exec_missing, 126, 0);
    pid_t fork_missing = -1;
    expect("spawn missing fork bundle probe", spawn(&fork_missing, "channels_missing_fork", NULL, NULL), 0);
    if (fork_missing > 0) reap("fork slots checked before Commit, then descriptors preserved", fork_missing, 0, 0);
    expect("close the packet terminal", close(terminal), 0);
    int random = open("/dev/urandom", O_RDONLY);
    expect("random description for loader requirements", random, 3);
    for (unsigned mode = 5; mode <= 8; mode += 3) {
        stafeto_probe_loader_bundle(mode);
        pid_t random_child = -1;
        expect("random description requires Files and Entropy", spawn(&random_child, "channels_random", NULL, NULL), EIO);
    }
    stafeto_probe_loader_bundle(0);
    expect("replace Files with a closed endpoint for random", stafeto_probe_loader_start(3), 0);
    pid_t random_child = -1;
    expect("random description refuses the wrong Files endpoint", spawn(&random_child, "channels_random", NULL, NULL), EIO);
    expect("close random replacement endpoint", stafeto_probe_loader_stop(), 0);
    expect("spawn keeps a random description", spawn(&random_child, "channels_random", NULL, NULL), 0);
    if (random_child > 0) reap("inherited random description reads", random_child, 0, 0);
    expect("close loader random description", close(random), 0);
    if (failures) return 1;
    printf("loader-channels: packets 4+2, final slots and repeated completion checked\n");
    printf("loader-channels: ok (spawn exec fork, RAM/Clock 48, inherited offsets, closed endpoints)\n");
    return 0;
}

#if NATIVE_SCOPES_LAUNCHER
__attribute__((noinline)) static int native_scopes_supervisor(void) {
    pid_t parent = getpid();
    if (parent <= 0) return 101;
    char observation[64];
    int len = snprintf(observation, sizeof observation, "NATIVE_SCOPES_PARENT=%u", (unsigned)parent);
    if (len < 0 || (size_t)len >= sizeof observation) return 102;
    char *argv[] = {"posix-thread-probe", "native-scope-only", NULL};
    char *envp[] = {observation, NULL};
    pid_t child = -1;
    int error = posix_spawn(&child, "/bin/native-scopes", NULL, NULL, argv, envp);
    if (error != 0 || child <= 0) return 103;
    int status = 0;
    pid_t waited = waitpid(child, &status, 0);
    if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 104;
    printf("native-scopes-supervisor: ok parent=%u\n", (unsigned)parent);
    return 0;
}
#endif

#if NAMES_PROBE
/* The functions on names through the bridges of the layer, on a pipe, and a
 * fork in a handler in the middle of a long rename. */
static void names(void) {
    pid_t child = -1;
    expect("spawn of the names role", spawn(&child, "names", NULL, NULL), 0);
    if (child > 0) reap("the names role", child, 0, 0);
    if (!failures) printf("posix-procs: names ok\n");
}

#endif

#if !CHANGE_STEPS
#include "accounts.c"
#endif

#if !CHANGE_STEPS
/* The children of one crowd. */
#define CROWD 20

/* Two crowds of children that end by SIGKILL. The first one leaves the pages of the kernel's
 * objects that the service pays for by the page and keeps for the next child, so the check
 * compares the pool after the first crowd with the pool after the second. */
static void two_crowds(void) {
    pid_t pids[CROWD];
    unsigned long long first = 0, before = stafeto_probe_pool();
    for (int crowd = 0; crowd < 2; crowd++) {
        int live = 0;
        for (; live < CROWD; live++)
            if (spawn(&pids[live], "sleep", NULL, NULL) != 0) break;
        expect("the children of a crowd", live, CROWD);
        for (int i = 0; i < live; i++) kill(pids[i], SIGKILL);
        for (int i = 0; i < live; i++)
            reap("one of a crowd", pids[i], 0, SIGKILL);
        if (crowd == 0)
            /* The slack is far under the quota of one child: the children's quotas are
             * back, and the pages the service keeps fit in it. */
            first = pool_back(before, 64 * 4096);
        else
            expect("the pool after the second crowd", pool_back(first, 0) >= first, 1);
    }
}
#endif

#include "free.c"
#if !CHANGE_STEPS
#include "levellocks.c"
#endif

int main(int argc, char **argv) {
#if NATIVE_SCOPES_LAUNCHER
    return native_scopes_supervisor();
#endif
    argc_seen = argc;
    argv_seen = argv;
    if (SPAWN_CHURN_ONLY) {
        /* Keep the stress ELF small: no edge reaches the large generic role. */
        if (argc > 1) return strcmp(argv[1], "exit7") == 0 ? 7 : 2;
        printf("posix-procs: spawn churn start 1100\n");
        fflush(stdout);
        unsigned completed = churn(1100);
        expect("all sequential spawn children reaped", completed, 1100);
        if (!failures)
            printf("posix-procs: spawn churn: %u children reaped with fresh full PIDs\n", completed);
        return failures != 0;
    }
    if (argc > 1 && strcmp(argv[1], "free") == 0) return free_record();
#if !CHANGE_STEPS
    if (argc > 1 && strcmp(argv[1], "locks") == 0) return level_locks_record();
#endif
#if !CHANGE_STEPS
    if (argc > 1 && strcmp(argv[1], "levels") == 0) return levels_record();
    if (argc > 1 && strcmp(argv[1], "levels-child") == 0) return levels_child(argc > 2 ? argv[2] : NULL, argc > 3 ? argv[3] : NULL,
                                                                   argc > 4 ? argv[4] : NULL);
#endif
    if (argc > 2 && strcmp(argv[1], "free-image") == 0) return free_image(argv[2]);
#if !CHANGE_STEPS
    if (argc > 1 && strcmp(argv[1], "users") == 0) {
        run_role("/bin/procs-child", "usersbig", NULL);
        return failures != 0;
    }
#endif
    if (argc > 1) return role(argv[1]);
    /* The steps image starts this program by a role (`steps`, `bounds-fill`). The stages below
     * stay out of its binary: process 0 of the names volley pays for every page of the image,
     * and it runs near its quota (#1870). */
    if (CHANGE_STEPS) return 2;
    if (JOB_CONTROL_PROBE) {
        pid_t child = -1;
        expect("spawn job-control probe", spawn(&child, "jobcontrol", NULL, NULL), 0);
        if (child > 0) reap("job-control probe", child, 0, 0);
        if (!failures) printf("posix-jobs: ok\n");
        return failures != 0;
    }
#if !CHANGE_STEPS
    two_crowds();
#endif
    pid_t child = 0;
    int e = spawn(&child, "child", NULL, NULL);
    expect("spawn of procs-child", e, 0);
    printf("posix-procs: parent %d spawned %d\n", (int)getpid(), (int)child);

    pid_t sleeper = 0;
    expect("spawn of the sleeper", spawn(&sleeper, "sleep", NULL, NULL), 0);
    /* A second child of the program lives beside the first. */
    pid_t second = -1;
    expect("a second sleeper", spawn(&second, "sleep", NULL, NULL), 0);
    expect("two PIDs", second > 0 && second != sleeper, 1);
    expect("kill of the second sleeper", kill(second, SIGKILL), 0);
    reap("the second sleeper", second, 0, SIGKILL);

#if !CHANGE_STEPS
    printf("posix-procs: stage sched\n");
    spawned_scheduling();
    kill_during_exec();
    printf("posix-procs: sched ok\n");
#if PROCFS
    {
        /* A child that was spawned from a file has code in its map to fork. */
        pid_t describer = -1;
        expect("spawn of the /proc probe", spawn(&describer, "procdesc", NULL, NULL), 0);
        if (describer > 0) reap("the /proc probe", describer, 0, 0);
    }
#endif
#endif
    printf("posix-procs: stage waits\n");
    waits(child);
    printf("posix-procs: stage kills\n");
    kills(sleeper);
    printf("posix-procs: stage groups\n");
    groups();
    printf("posix-procs: stage churn\n");
    churn(16);
#if !CHANGE_STEPS
    printf("posix-procs: stage places\n");
    run_role("/bin/procs-child", "placesroot", NULL);
    printf("posix-procs: stage users\n");
    run_role("/bin/procs-child", "usersroot", NULL);
    printf("posix-procs: stage libc\n");
    run_role("/bin/procs-child", "libc", NULL);
#endif
    printf("posix-procs: stage files\n");
    files();
    printf("posix-procs: stage descriptors\n");
    descriptors();
    printf("posix-procs: stage execs\n");
    execs();
    printf("posix-procs: stage levels by the system call\n");
    run_role("/bin/procs-child", "levelcall", NULL);
    run_role("/bin/procs-child", "levelfifo", NULL);
    printf("posix-procs: stage clock_rights\n");
    clock_rights();
    printf("posix-procs: stage files_nobody\n");
    files_nobody();
    printf("posix-procs: stage execs_nobody\n");
    execs_nobody();
    printf("posix-procs: stage memory\n");
    memory();
    printf("posix-procs: stage forks\n");
    forks();
    printf("posix-procs: stage pipes\n");
    pipes();
    printf("posix-procs: stage shell signals\n");
    shell_signals();
    printf("posix-procs: stage pshared keys\n");
    run_role("/bin/procs-child", "pshkey", NULL);
    printf("posix-procs: stage null device\n");
    null_device();
    zero_devices();
    printf("posix-procs: stage wave\n");
    wave();
    printf("posix-procs: stage faults\n");
    run_role("/bin/procs-child", "faults", NULL);
#if !CHANGE_STEPS
    printf("posix-procs: stage timers\n");
    run_role("/bin/procs-child", "timers", NULL);
    printf("posix-procs: stage accounts\n");
    accounts();
#endif
#if NAMES_PROBE
    printf("posix-procs: stage names\n");
    names();
#endif
    printf("posix-procs: stage spawn_names\n");
    run_with("/bin/procs-child", "spawnnames", NULL, NULL);
    if (failures != 0) {
        printf("posix-procs: %d checks failed above; exit 1\n", failures);
        return 1;
    }
    printf("posix-procs: ok\n");
    /* Stage 10: this process is a record of init's table, whose end line
     * init reads from the new image: an exec of a child's role that exits
     * with 42 (xtask expects `exit code 42`, never the old image's 0). */
    char *last[] = {"procs-child", "last", NULL};
    char *env[] = {NULL};
    execve("/bin/procs-child", last, env);
    printf("posix-procs: the last exec gave %d (%s)\n", errno, strerror(errno));
    return 1;
}
