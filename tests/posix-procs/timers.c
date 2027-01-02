/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* Timers, the alarm, sigqueue and clock.
 *
 * The role "timers" forks one child per case and reaps it: an exit code
 * names the failed check (0 passes). The process service keeps the timers
 * (one table, one timer of the kernel) and sends their signals through the
 * page of the process as kill does.
 *
 * - sigqueue: the value, SI_QUEUE, the sender's PID and UID reach a handler
 *   and sigwaitinfo; a second occurrence of a waiting signal is EAGAIN and
 *   a taken one leaves room; ESRCH, EINVAL; from another process.
 * - timers: a signal with SI_TIMER and the value of the event; gettime and
 *   settime return the time left and the old setting; absolute times on both
 *   clocks, one in the past; SIGEV_NONE; delete stops the signal and the id
 *   goes; 32 timers a process; a null event; EINVAL for bad arguments.
 * - the overrun counts what came while the signal waited and starts again
 *   with the next signal; eight timers due at once all deliver; an interval
 *   below the least is raised.
 * - the alarm: the seconds left, cancel, SIGALRM ends a process that does not
 *   catch it, an interval timer repeats, ITIMER_VIRTUAL is EINVAL; a pending
 *   alarm and no timer survives exec, none is inherited by fork, and the
 *   table gives back the places of a process that ended.
 * - clock: grows with time, starts again in the child of fork.
 * - a signal of pthread_kill is SI_TKILL (raise: SI_USER), and a real-time
 *   signal raised twice is taken twice; a timer on processor time sends one
 *   SI_TIMER occurrence with the overrun.
 * - SIGQUEUE_MAX is counted at the sender: two senders put 32 each at one
 *   receiver; one sender is refused the 33rd occurrence wherever it goes,
 *   and a receiver that takes one gives the place back.
 */
#include <sys/time.h>

/* setitimer and getitimer left POSIX in Issue 8 and stay in the library. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#define T_MS 1000000LL

static long long t_now(clockid_t clock) {
    struct timespec t;
    clock_gettime(clock, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}
static struct timespec t_spec(long long ns) {
    struct timespec t = {.tv_sec = ns / 1000000000LL, .tv_nsec = ns % 1000000000LL};
    return t;
}
static int t_block(int sig) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, sig);
    return sigprocmask(SIG_BLOCK, &s, NULL);
}
/* Takes `sig` within `ms`: its number, or -1 with errno. */
static int t_take(int sig, siginfo_t *info, long ms) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, sig);
    struct timespec limit = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L};
    return sigtimedwait(&s, info, &limit);
}
static struct sigevent t_event(int sig, long value) {
    struct sigevent e;
    memset(&e, 0, sizeof(e));
    e.sigev_notify = SIGEV_SIGNAL;
    e.sigev_signo = sig;
    e.sigev_value.sival_int = (int)value;
    return e;
}
static struct itimerspec t_its(long long value, long long interval) {
    struct itimerspec its = {.it_value = t_spec(value), .it_interval = t_spec(interval)};
    return its;
}

/* The steps mode: a process that sets a timer for the instant in its second
 * argument (CLOCK_MONOTONIC, nanoseconds) and waits for the signal. */
static int steptimer_role(void) {
    char *end;
    long long at = strtoll(argv_seen[2], &end, 10);
    /* After a comma, the signal the timer sends: SIGSTOP or SIGKILL end
     * (or stop) the process itself, the dearest steps of the expiry. */
    int sig = *end == ',' ? atoi(end + 1) : SIGUSR1;
    /* After a second comma, the instant is one of CLOCK_REALTIME. */
    clockid_t clock = *end == ',' && strchr(end + 1, ',') ? CLOCK_REALTIME : CLOCK_MONOTONIC;
    t_block(SIGUSR1);
    struct sigevent e = t_event(sig, 1);
    timer_t t;
    if (timer_create(clock, &e, &t)) return 1;
    struct itimerspec its = t_its(at, 0);
    if (timer_settime(t, TIMER_ABSTIME, &its, NULL)) return 2;
    if (sig != SIGUSR1) {
        sleep(120);
        return 5;
    }
    siginfo_t info;
    if (t_take(SIGUSR1, &info, 120000) != SIGUSR1) return 3;
    return info.si_code == SI_TIMER ? 0 : 4;
}

/* A step of the expired timers beside a filled table: `kids` processes take
 * `sig` at one instant of `clock`, and the process service of the steps probe
 * fills the table for a timer whose value is 0x57E90000 and `fill`
 * (Timers::fill_table), set 100 s after that instant. The timer `cleaner`, of the
 * value 0x57E90000, takes the added places away. */
static int filled_round(int kids, int fill, int sig, clockid_t clock, timer_t cleaner) {
    pid_t four[4];
    char arg[64];
    long long at = t_now(clock) + 6000 * T_MS;
    snprintf(arg, sizeof arg, "%lld,%d%s", at, sig, clock == CLOCK_REALTIME ? ",r" : "");
    for (int i = 0; i < kids; i++)
        if (steps_spawn(&four[i], "steptimer", arg) != 0) return 1;
    /* Their timers first. */
    pause_ms(3000);
    struct sigevent e = t_event(SIGUSR1, 0x57E90000 | fill);
    timer_t filler;
    struct itimerspec its = t_its(at + 100000 * T_MS, 0);
    if (timer_create(clock, &e, &filler)) return 2;
    /* Each call adds a portion of the places: 96 portions hold them all. */
    for (int i = 0; i < 96; i++)
        if (timer_settime(filler, TIMER_ABSTIME, &its, NULL)) return 3;
    for (int i = 0; i < kids; i++) {
        int status = -1;
        if (waitpid(four[i], &status, sig == SIGSTOP ? WUNTRACED : 0) != four[i]) return 4;
        if (sig == SIGSTOP) {
            if (!WIFSTOPPED(status)) return 5;
            kill(four[i], SIGKILL);
            if (waitpid(four[i], &status, 0) != four[i]) return 6;
        } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            return 7;
        }
    }
    /* The added places expire a step at a time. */
    pause_ms(400);
    struct itimerspec far = t_its(100000 * T_MS, 0);
    for (int i = 0; i < 96; i++)
        if (timer_settime(cleaner, 0, &far, NULL)) return 8;
    if (timer_delete(filler)) return 9;
    return 0;
}

static int filled_rounds(void) {
    /* Bit 12: 208 ordinary records armed. Bits 8 to 11: due records of root.
     * Low byte: the places of each due record of another user. The bits from
     * 13 on only name the case. */
    static const struct {
        int kids, fill, sig, calendar;
    } cases[] = {
        {3, 0x1000 | 33, SIGUSR1, 0}, /* three due beside idle ones */
        {4, 0x3000 | 33, SIGUSR1, 0}, /* four due beside idle ones */
        {4, 0x1200 | 33, SIGUSR1, 0}, /* root and others together */
        {4, 0x9000 | 33, SIGUSR1, 1}, /* calendar timers */
        {4, 0x5000 | 33, SIGSTOP, 0}, /* job-control signals */
        {4, 0x1000 | 1, SIGUSR1, 0},  /* four due, none left */
    };
    struct sigevent e = t_event(SIGUSR1, 0x57E90000);
    timer_t cleaner;
    if (timer_create(CLOCK_MONOTONIC, &e, &cleaner)) return 70;
    for (int a = 0; a < 6; a++) {
        int failed = filled_round(cases[a].kids, cases[a].fill, cases[a].sig,
                                  cases[a].calendar ? CLOCK_REALTIME : CLOCK_MONOTONIC, cleaner);
        if (failed) return 10 * a + failed;
    }
    if (timer_delete(cleaner)) return 71;
    return 0;
}

/* The timer steps of the process service among the crowd (xtask
 * process-steps): three processes and the probe wait for one instant, so
 * that one notice of the kernel's timer sends four signals to four
 * processes; the probe holds a full share of timers and the alarm and
 * queues a signal. */
static int steps_timers(void) {
    pid_t kids[3];
    char at[32];
    long long due = t_now(CLOCK_MONOTONIC) + 6000 * T_MS;
    snprintf(at, sizeof at, "%lld", due);
    for (int i = 0; i < 3; i++)
        if (steps_spawn(&kids[i], "steptimer", at) != 0) return 1;
    /* The probe goes on with the signals it had (the FIFO steps send SIGUSR1). */
    sigset_t saved;
    sigprocmask(SIG_SETMASK, NULL, &saved);
    /* Four processes stop themselves at one instant, four more are killed:
     * the expiry with a call of the kernel and a report to the parent. */
    static const int dear[2] = {SIGSTOP, SIGKILL};
    for (int round = 0; round < 2; round++) {
        pid_t four[4];
        char arg[48];
        snprintf(arg, sizeof arg, "%lld,%d", t_now(CLOCK_MONOTONIC) + 6000 * T_MS, dear[round]);
        for (int i = 0; i < 4; i++)
            if (steps_spawn(&four[i], "steptimer", arg) != 0) return 20;
        for (int i = 0; i < 4; i++) {
            int status = -1;
            if (waitpid(four[i], &status, round == 0 ? WUNTRACED : 0) != four[i]) return 21;
            if (round == 0) {
                if (!WIFSTOPPED(status)) return 22;
                kill(four[i], SIGKILL);
                if (waitpid(four[i], &status, 0) != four[i]) return 23;
            }
            if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) return 24;
        }
    }
    t_block(SIGUSR1);
    t_block(SIGUSR2);
    int filled = filled_rounds();
    if (filled) return 100 + filled;
    struct sigevent e = t_event(SIGUSR1, 1);
    timer_t own[32];
    struct itimerspec far = t_its(100000 * T_MS, 50000 * T_MS);
    for (int i = 0; i < 32; i++) {
        if (timer_create(CLOCK_MONOTONIC, &e, &own[i])) return 2;
        if (timer_settime(own[i], 0, &far, NULL)) return 3;
    }
    struct itimerspec soon = t_its(due, 0);
    if (timer_settime(own[0], TIMER_ABSTIME, &soon, NULL)) return 4;
    alarm(1000);
    union sigval v;
    v.sival_int = 1;
    if (sigqueue(getpid(), SIGUSR2, v)) return 5;
    siginfo_t info;
    if (t_take(SIGUSR2, &info, 1000) != SIGUSR2) return 6;
    if (t_take(SIGUSR1, &info, 120000) != SIGUSR1 || info.si_code != SI_TIMER) return 7;
    for (int i = 0; i < 3; i++) {
        int status = -1;
        if (waitpid(kids[i], &status, 0) != kids[i] || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 8;
    }
    struct itimerspec none = t_its(0, 0);
    for (int i = 0; i < 32; i++) {
        struct itimerspec got;
        if (timer_gettime(own[i], &got) || timer_settime(own[i], 0, &none, NULL) || timer_delete(own[i])) return 9;
    }
    if (alarm(0) == 0) return 10;
    /* The dearest sigqueue: its sender has 31 occurrences waiting on pages
     * (the 30 real-time signals and SIGUSR2), which the service looks at
     * before it takes the 32nd. */
    int numbers[31];
    for (int i = 0; i < 30; i++) numbers[i] = SIGRTMIN + i;
    numbers[30] = SIGUSR2;
    for (int i = 0; i < 31; i++)
        if (t_block(numbers[i]) || sigqueue(getpid(), numbers[i], v)) return 11;
    if (sigqueue(getpid(), SIGRTMIN, v)) return 12;
    for (int i = 0; i < 31; i++)
        if (t_take(numbers[i], &info, 1000) != numbers[i]) return 13;
    if (t_take(SIGRTMIN, &info, 1000) != SIGRTMIN) return 14;
    /* A timer on processor time tells the service of its expiry (FIRE). */
    struct sigevent cpu = t_event(SIGRTMIN, 5);
    timer_t cpu_timer;
    struct itimerspec cpu_its = t_its(T_MS, T_MS);
    if (timer_create(CLOCK_PROCESS_CPUTIME_ID, &cpu, &cpu_timer)) return 15;
    if (timer_settime(cpu_timer, 0, &cpu_its, NULL)) return 16;
    long long began = t_now(CLOCK_PROCESS_CPUTIME_ID);
    while (t_now(CLOCK_PROCESS_CPUTIME_ID) - began < 5 * T_MS) {}
    if (t_take(SIGRTMIN, &info, 2000) != SIGRTMIN || info.si_code != SI_TIMER) return 17;
    if (timer_delete(cpu_timer)) return 18;
    /* The timer is periodic, so an expiry may have come after the take. A
     * pending signal of a deleted timer stays here, and the default action
     * of SIGRTMIN ends the process once the mask is restored. */
    while (t_take(SIGRTMIN, &info, 0) == SIGRTMIN) {}
    sigprocmask(SIG_SETMASK, &saved, NULL);
    return 0;
}

#if !CHANGE_STEPS
static volatile int t_got;
static siginfo_t t_info;

static void t_nap(long ms) {
    struct timespec d = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L};
    while (nanosleep(&d, &d) < 0 && errno == EINTR) {}
}
static void t_handler(int sig, siginfo_t *info, void *ctx) {
    (void)sig; (void)ctx;
    t_info = *info;
    t_got++;
}
static void t_plain(int sig) {
    (void)sig;
    t_got++;
}
static int t_catch(int sig) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = t_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    return sigaction(sig, &sa, NULL);
}
static int t_c_sigqueue(void) {
    if (t_catch(SIGUSR1)) return 1;
    union sigval v;
    v.sival_int = 1234;
    if (sigqueue(getpid(), SIGUSR1, v)) return 2;
    if (!t_got || t_info.si_signo != SIGUSR1 || t_info.si_code != SI_QUEUE) return 3;
    if (t_info.si_value.sival_int != 1234) return 4;
    if (t_info.si_pid != getpid() || t_info.si_uid != getuid()) return 5;
    t_got = 0;
    v.sival_ptr = (void *)0x123456789abcdef0UL;
    if (sigqueue(getpid(), SIGUSR1, v)) return 6;
    if (!t_got || t_info.si_value.sival_ptr != v.sival_ptr) return 7;
    t_got = 0;
    if (kill(getpid(), SIGUSR1)) return 8;
    if (!t_got || t_info.si_code != SI_USER || t_info.si_value.sival_ptr != NULL) return 9;
    return 0;
}

static int t_c_queue_places(void) {
    if (t_block(SIGUSR1)) return 1;
    union sigval v;
    v.sival_int = 111;
    if (sigqueue(getpid(), SIGUSR1, v)) return 2;
    /* The queue holds SIGQUEUE_MAX occurrences of the process, exactly, and
     * refuses (EAGAIN) the next. */
    long limit = sysconf(_SC_SIGQUEUE_MAX);
    if (limit < 32) return 14;
    int queued = 1;
    for (; queued < limit + 8; queued++) {
        v.sival_int = 222;
        if (sigqueue(getpid(), SIGUSR1, v)) break;
    }
    if (errno != EAGAIN || queued != limit) return 3;
    siginfo_t info;
    if (t_take(SIGUSR1, &info, 1000) != SIGUSR1) return 4;
    if (info.si_code != SI_QUEUE || info.si_value.sival_int != 111) return 5;
    for (int i = 1; i < queued; i++) {
        if (t_take(SIGUSR1, &info, 1000) != SIGUSR1 || info.si_value.sival_int != 222) return 6;
    }
    v.sival_int = 333;
    if (sigqueue(getpid(), SIGUSR1, v)) return 6;
    if (t_take(SIGUSR1, &info, 1000) != SIGUSR1 || info.si_value.sival_int != 333) return 7;
    /* Nothing is left. */
    if (t_take(SIGUSR1, &info, 20) != -1 || errno != EAGAIN) return 8;
    v.sival_int = 0;
    if (sigqueue(getpid(), 0, v)) return 9;
    if (t_take(SIGUSR1, &info, 20) != -1) return 10;
    if (sigqueue(getpid(), 99, v) != -1 || errno != EINVAL) return 11;
    if (sigqueue(getpid(), -1, v) != -1 || errno != EINVAL) return 12;
    if (sigqueue(0x7ffffff0, SIGUSR1, v) != -1 || errno != ESRCH) return 13;
    return 0;
}

static int t_c_queue_peer(void) {
    int fds[2];
    if (pipe(fds)) return 1;
    pid_t parent = getpid();
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
        siginfo_t info;
        t_block(SIGUSR2);
        if (write(fds[1], "r", 1) != 1) _exit(10);
        if (t_take(SIGUSR2, &info, 3000) != SIGUSR2) _exit(11);
        if (info.si_code != SI_QUEUE || info.si_pid != parent) _exit(12);
        if (info.si_value.sival_int != 4242) _exit(13);
        _exit(0);
    }
    char c;
    if (read(fds[0], &c, 1) != 1) return 3;
    union sigval v;
    v.sival_int = 4242;
    if (sigqueue(child, SIGUSR2, v)) return 4;
    int status = -1;
    if (waitpid(child, &status, 0) != child) return 5;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 20 + (WIFEXITED(status) ? WEXITSTATUS(status) : 99) % 70;
    if (sigqueue(child, SIGUSR2, v) != -1 || errno != ESRCH) return 6;
    return 0;
}

static int t_c_timer_signal(void) {
    if (t_catch(SIGUSR1)) return 1;
    t_block(SIGUSR1);
    struct sigevent e = t_event(SIGUSR1, 77);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 2;
    if (timer_getoverrun(t) != 0) return 3;
    struct itimerspec its = t_its(20 * T_MS, 0);
    if (timer_settime(t, 0, &its, NULL)) return 4;
    siginfo_t info;
    if (t_take(SIGUSR1, &info, 2000) != SIGUSR1) return 5;
    if (info.si_code != SI_TIMER) return 6;
    if (info.si_value.sival_int != 77) return 7;
    if (timer_getoverrun(t) != 0) return 8;
    if (timer_gettime(t, &its)) return 9;
    if (its.it_value.tv_sec || its.it_value.tv_nsec || its.it_interval.tv_sec || its.it_interval.tv_nsec) return 10;
    /* Once only. */
    if (t_take(SIGUSR1, &info, 60) != -1) return 11;
    /* The signal reaches a handler too, with the same information. */
    sigset_t none;
    sigemptyset(&none);
    its = t_its(10 * T_MS, 0);
    if (timer_settime(t, 0, &its, NULL)) return 12;
    t_nap(60);
    t_got = 0;
    sigsuspend(&none);
    if (t_got != 1 || t_info.si_code != SI_TIMER || t_info.si_value.sival_int != 77) return 13;
    return timer_delete(t) ? 14 : 0;
}

static int t_c_gettime_settime(void) {
    struct sigevent e = t_event(SIGUSR1, 1);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 1;
    struct itimerspec its = t_its(500 * T_MS, 300 * T_MS), old;
    if (timer_settime(t, 0, &its, &old)) return 2;
    if (old.it_value.tv_sec || old.it_value.tv_nsec || old.it_interval.tv_nsec) return 3;
    struct itimerspec now;
    if (timer_gettime(t, &now)) return 4;
    /* The interval comes back rounded up to a multiple of the clock's
     * resolution: 300 ms is one where the counter has a whole number of
     * nanoseconds to a tick (16 ns), and 300 000 036 ns at a resolution of 42 ns. */
    struct timespec res;
    if (clock_getres(CLOCK_MONOTONIC, &res) || res.tv_sec) return 4;
    long every = (long)((300 * T_MS + res.tv_nsec - 1) / res.tv_nsec * res.tv_nsec);
    long long left = now.it_value.tv_sec * 1000000000LL + now.it_value.tv_nsec;
    if (left <= 0 || left > 500 * T_MS) return 5;
    if (now.it_interval.tv_sec != 0 || now.it_interval.tv_nsec != every) return 6;
    t_nap(30);
    struct itimerspec later;
    if (timer_gettime(t, &later)) return 7;
    long long left2 = later.it_value.tv_sec * 1000000000LL + later.it_value.tv_nsec;
    if (left2 >= left || left2 <= 0) return 8;
    its = t_its(900 * T_MS, 0);
    if (timer_settime(t, 0, &its, &old)) return 9;
    if (old.it_interval.tv_nsec != every || old.it_value.tv_nsec + old.it_value.tv_sec * 1000000000LL > left2) return 10;
    its = t_its(0, 0);
    if (timer_settime(t, 0, &its, &old)) return 11;
    if (old.it_value.tv_sec * 1000000000LL + old.it_value.tv_nsec <= 0) return 12;
    if (timer_gettime(t, &now) || now.it_value.tv_sec || now.it_value.tv_nsec) return 13;
    /* Bad settings. */
    its = t_its(1, 0);
    its.it_value.tv_nsec = 1000000000L;
    if (timer_settime(t, 0, &its, NULL) != -1 || errno != EINVAL) return 14;
    its = t_its(1, 0);
    its.it_interval.tv_nsec = -1;
    if (timer_settime(t, 0, &its, NULL) != -1 || errno != EINVAL) return 15;
    its = t_its(1, 0);
    if (timer_settime(t, 4, &its, NULL) != -1 || errno != EINVAL) return 16;
    its = t_its(1, 0);
    its.it_value.tv_sec = -1;
    if (timer_settime(t, 0, &its, NULL) != -1 || errno != EINVAL) return 17;
    return timer_delete(t) ? 18 : 0;
}

static int t_one_absolute(clockid_t clock, long long ahead_ns) {
    struct sigevent e = t_event(SIGUSR1, 5);
    timer_t t;
    if (timer_create(clock, &e, &t)) return 1;
    /* A time that passed: half of the clock's value, which is positive. */
    long long at = ahead_ns < 0 ? t_now(clock) / 2 : t_now(clock) + ahead_ns;
    struct itimerspec its = t_its(at, 0);
    if (timer_settime(t, TIMER_ABSTIME, &its, NULL)) return 2;
    siginfo_t info;
    long long begun = t_now(CLOCK_MONOTONIC);
    if (t_take(SIGUSR1, &info, 2000) != SIGUSR1) return 3;
    long long took = t_now(CLOCK_MONOTONIC) - begun;
    if (ahead_ns > 0 && took < ahead_ns / 2) return 4;
    if (info.si_code != SI_TIMER) return 5;
    return timer_delete(t) ? 6 : 0;
}
static int t_c_absolute(void) {
    t_block(SIGUSR1);
    int r;
    if ((r = t_one_absolute(CLOCK_MONOTONIC, 40 * T_MS))) return r;
    if ((r = t_one_absolute(CLOCK_REALTIME, 40 * T_MS))) return 10 + r;
    /* A time that passed fires at once. */
    if ((r = t_one_absolute(CLOCK_MONOTONIC, -1000 * T_MS))) return 20 + r;
    if ((r = t_one_absolute(CLOCK_REALTIME, -1000 * T_MS))) return 30 + r;
    return 0;
}

static int t_c_none(void) {
    t_block(SIGUSR1);
    struct sigevent e;
    memset(&e, 0, sizeof(e));
    e.sigev_notify = SIGEV_NONE;
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 1;
    struct itimerspec its = t_its(20 * T_MS, 0), now;
    long long set = t_now(CLOCK_MONOTONIC);
    if (timer_settime(t, 0, &its, NULL)) return 2;
    if (timer_gettime(t, &now)) return 3;
    /* Still armed, unless the host held the probe past its 20 ms (#301). */
    if (!now.it_value.tv_sec && !now.it_value.tv_nsec && t_now(CLOCK_MONOTONIC) - set < 20 * T_MS) return 7;
    t_nap(60);
    sigset_t pending;
    sigpending(&pending);
    for (int s = 1; s < 32; s++)
        if (sigismember(&pending, s)) return 4;
    if (timer_gettime(t, &now) || now.it_value.tv_sec || now.it_value.tv_nsec) return 5;
    return timer_delete(t) ? 6 : 0;
}

static int t_c_delete(void) {
    t_block(SIGUSR1);
    struct sigevent e = t_event(SIGUSR1, 1);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 1;
    struct itimerspec its = t_its(30 * T_MS, 0);
    if (timer_settime(t, 0, &its, NULL)) return 2;
    if (timer_delete(t)) return 3;
    t_nap(90);
    siginfo_t info;
    if (t_take(SIGUSR1, &info, 10) != -1) return 4;
    if (timer_gettime(t, &its) != -1 || errno != EINVAL) return 5;
    if (timer_delete(t) != -1 || errno != EINVAL) return 6;
    if (timer_getoverrun(t) != -1 || errno != EINVAL) return 7;
    if (timer_settime(t, 0, &its, NULL) != -1 || errno != EINVAL) return 8;
    /* The place is used again and the old id still names nothing. */
    timer_t again;
    if (timer_create(CLOCK_MONOTONIC, &e, &again)) return 9;
    if (again == t) return 10;
    if (timer_gettime(t, &its) != -1 || errno != EINVAL) return 11;
    timer_delete(again);
    /* 32 timers a process. */
    timer_t all[32];
    for (int i = 0; i < 32; i++)
        if (timer_create(CLOCK_MONOTONIC, &e, &all[i])) return 20 + i % 10;
    if (timer_create(CLOCK_MONOTONIC, &e, &again) != -1 || errno != EAGAIN) return 12;
    if (timer_delete(all[5])) return 13;
    if (timer_create(CLOCK_MONOTONIC, &e, &again)) return 14;
    return 0;
}

static int t_c_create_errors(void) {
    struct sigevent e = t_event(SIGUSR1, 1);
    timer_t t;
    if (timer_create(7, &e, &t) != -1 || errno != EINVAL) return 1;
    if (timer_create(CLOCK_MONOTONIC, &e, NULL) != -1 || errno != EINVAL) return 2;
    e.sigev_signo = 0;
    if (timer_create(CLOCK_MONOTONIC, &e, &t) != -1 || errno != EINVAL) return 3;
    e.sigev_signo = 99;
    if (timer_create(CLOCK_MONOTONIC, &e, &t) != -1 || errno != EINVAL) return 4;
    e = t_event(SIGUSR1, 1);
    e.sigev_notify = 7;
    if (timer_create(CLOCK_MONOTONIC, &e, &t) != -1 || errno != EINVAL) return 5;
    if (timer_getoverrun((timer_t)0x1234567) != -1 || errno != EINVAL) return 6;
    struct itimerspec its;
    if (timer_gettime((timer_t)0x100000001, &its) != -1 || errno != EINVAL) return 7;
    /* A null event: SIGALRM, and the timer's number is the value. */
    t_block(SIGALRM);
    if (timer_create(CLOCK_MONOTONIC, NULL, &t)) return 8;
    its = t_its(10 * T_MS, 0);
    if (timer_settime(t, 0, &its, NULL)) return 9;
    siginfo_t info;
    if (t_take(SIGALRM, &info, 2000) != SIGALRM) return 10;
    if (info.si_code != SI_TIMER || info.si_value.sival_int != (int)(uintptr_t)t) return 11;
    return timer_delete(t) ? 12 : 0;
}

static int t_c_overrun(void) {
    t_block(SIGUSR1);
    struct sigevent e = t_event(SIGUSR1, 9);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 1;
    struct itimerspec its = t_its(5 * T_MS, 5 * T_MS);
    if (timer_settime(t, 0, &its, NULL)) return 2;
    t_nap(90);
    siginfo_t info;
    /* Before the call: the service takes the signal during it, and a host that holds the
     * probe on the way back lets the next expirations come before the probe reads a clock. */
    long long taken = t_now(CLOCK_MONOTONIC);
    if (t_take(SIGUSR1, &info, 1000) != SIGUSR1) return 3;
    /* About 17 expirations met one waiting signal. */
    int first = timer_getoverrun(t);
    if (first < 8) return 10 + first % 80;
    if (timer_getoverrun(t) < first) return 4;
    /* The next signal starts again: its overrun is what came meanwhile, at
     * most an expiration each 5 ms since the first was taken; a host that
     * held the probe longer gives it more (#301). */
    if (t_take(SIGUSR1, &info, 1000) != SIGUSR1) return 5;
    int second = timer_getoverrun(t);
    long long since = t_now(CLOCK_MONOTONIC) - taken;
    if (second > since / (5 * T_MS) + 1) return 100 + second % 100;
    /* Disarming and setting again forgets the old count. */
    t_nap(40);
    its = t_its(0, 0);
    timer_settime(t, 0, &its, NULL);
    if (timer_getoverrun(t) != 0) return 6;
    return timer_delete(t) ? 7 : 0;
}

static int t_c_burst(void) {
    static const int sigs[8] = {SIGUSR1, SIGUSR2, SIGURG, SIGWINCH, SIGIO, SIGPWR, SIGVTALRM, SIGPROF};
    timer_t timers[8];
    for (int i = 0; i < 8; i++) {
        t_block(sigs[i]);
        struct sigevent e = t_event(sigs[i], 100 + i);
        if (timer_create(CLOCK_MONOTONIC, &e, &timers[i])) return 1;
    }
    /* All eight due at the same instant: the service takes four a step. */
    struct itimerspec its = t_its(t_now(CLOCK_MONOTONIC) + 80 * T_MS, 0);
    for (int i = 0; i < 8; i++)
        if (timer_settime(timers[i], TIMER_ABSTIME, &its, NULL)) return 2;
    for (int i = 0; i < 8; i++) {
        siginfo_t info;
        if (t_take(sigs[i], &info, 3000) != sigs[i]) return 10 + i;
        if (info.si_code != SI_TIMER || info.si_value.sival_int != 100 + i) return 30 + i;
    }
    return 0;
}

static int t_c_least_interval(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = t_plain;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL)) return 1;
    struct sigevent e = t_event(SIGUSR1, 1);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 2;
    struct itimerspec its = t_its(T_MS, 1), got;
    if (timer_settime(t, 0, &its, NULL)) return 3;
    /* An interval of one nanosecond is rounded up to the resolution of the
     * clock (timer_settime). */
    struct timespec res;
    if (clock_getres(CLOCK_MONOTONIC, &res) || res.tv_sec) return 6;
    if (timer_gettime(t, &got) || got.it_interval.tv_sec || got.it_interval.tv_nsec != res.tv_nsec) return 4;
    t_got = 0;
    t_nap(200);
    its = t_its(0, 0);
    timer_settime(t, 0, &its, NULL);
    int count = t_got;
    /* One a millisecond at most; a storm of nanoseconds would be thousands. */
    /* A loaded host may run the process late: at least one, and no storm. */
    if (count < 1 || count > 260) return 100 + count % 100;
    return timer_delete(t) ? 5 : 0;
}

static int t_c_alarm(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = t_plain;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, NULL)) return 1;
    if (alarm(5) != 0) return 2;
    if (alarm(1) != 5) return 3;
    if (alarm(0) != 1) return 4;
    if (alarm(0) != 0) return 5;
    t_got = 0;
    alarm(1);
    while (!t_got) {
        unsigned left = sleep(5);
        if (!left) break;
    }
    if (t_got != 1) return 6;
    /* A fired alarm leaves nothing. */
    if (alarm(0) != 0) return 7;
    /* A signal that is ignored goes without a trace. */
    signal(SIGALRM, SIG_IGN);
    alarm(1);
    t_nap(1200);
    if (alarm(0) != 0) return 8;
    return 0;
}

/* The places of the timers of users other than root, 32 in each process. */
#define ORDINARY_HOLDERS 5

static int t_c_alarm_full_table(void) {
    int fds[2];
    if (pipe(fds)) return 1;
    pid_t kids[ORDINARY_HOLDERS];
    struct sigevent e = t_event(SIGUSR1, 1);
    for (int i = 0; i < ORDINARY_HOLDERS; i++) {
        kids[i] = fork();
        if (kids[i] < 0) return 2;
        if (kids[i] == 0) {
            timer_t t;
            for (int n = 0; n < 32; n++)
                if (timer_create(CLOCK_MONOTONIC, &e, &t)) {
                    /* The parent is told, so that it does not wait forever. */
                    (void)!write(fds[1], "e", 1);
                    _exit(10);
                }
            if (write(fds[1], "f", 1) != 1) _exit(11);
            sleep(60);
            _exit(0);
        }
    }
    char c;
    for (int i = 0; i < ORDINARY_HOLDERS; i++)
        if (read(fds[0], &c, 1) != 1 || c != 'f') return 3;
    int result = 0;
    timer_t extra;
    /* The 160 places of these users are full ... */
    if (timer_create(CLOCK_MONOTONIC, &e, &extra) != -1 || errno != EAGAIN) result = 4;
    /* ... and the alarm of this process has a place of its own. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = t_plain;
    sigemptyset(&sa.sa_mask);
    if (!result && sigaction(SIGALRM, &sa, NULL)) result = 5;
    t_got = 0;
    if (!result) alarm(1);
    for (int i = 0; !result && !t_got && i < 5; i++) sleep(1);
    if (!result && t_got != 1) result = 6;
    for (int i = 0; i < ORDINARY_HOLDERS; i++) {
        kill(kids[i], SIGKILL);
        waitpid(kids[i], NULL, 0);
    }
    return result;
}

static int t_c_alarm_kills(void) {
    signal(SIGALRM, SIG_DFL);
    alarm(1);
    pause();
    return 1;
}

static int t_c_itimer(void) {
    t_block(SIGALRM);
    struct itimerval v = {.it_value = {0, 20000}, .it_interval = {0, 20000}}, old, now;
    if (setitimer(ITIMER_REAL, &v, &old)) return 1;
    if (old.it_value.tv_sec || old.it_value.tv_usec) return 2;
    siginfo_t info;
    for (int i = 0; i < 3; i++) {
        if (t_take(SIGALRM, &info, 2000) != SIGALRM) return 3;
        if (info.si_code == SI_USER || info.si_code == SI_QUEUE) return 4;
    }
    if (getitimer(ITIMER_REAL, &now)) return 5;
    if (now.it_interval.tv_sec || now.it_interval.tv_usec != 20000) return 6;
    if (now.it_value.tv_sec || now.it_value.tv_usec <= 0 || now.it_value.tv_usec > 20000) return 7;
    memset(&v, 0, sizeof(v));
    if (setitimer(ITIMER_REAL, &v, &old)) return 8;
    if (old.it_interval.tv_usec != 20000) return 9;
    if (getitimer(ITIMER_REAL, &now) || now.it_value.tv_sec || now.it_value.tv_usec) return 10;
    t_take(SIGALRM, &info, 0);
    t_nap(70);
    if (t_take(SIGALRM, &info, 10) != -1) return 11;
    /* The processor time timers are the library's: a setting reads back, the
     * signal comes while the process runs, and a zero setting takes it off. */
    static const int which[2] = {ITIMER_VIRTUAL, ITIMER_PROF};
    static const int signals[2] = {SIGVTALRM, SIGPROF};
    for (int k = 0; k < 2; k++) {
        struct itimerval cpu = {.it_value = {0, 30000}, .it_interval = {0, 30000}}, back;
        if (t_block(signals[k])) return 20 + k;
        if (setitimer(which[k], &cpu, NULL)) return 22 + k;
        /* One code a field (40 + 6 * k + n), so a failure says which one was wrong. */
        if (getitimer(which[k], &back)) return 40 + 6 * k;
        if (back.it_interval.tv_sec) return 41 + 6 * k;
        if (back.it_interval.tv_usec != 30000) return 42 + 6 * k;
        if (back.it_value.tv_sec) return 43 + 6 * k;
        if (back.it_value.tv_usec <= 0) return 44 + 6 * k;
        if (back.it_value.tv_usec > 30000) return 45 + 6 * k;
        struct timespec begin, end;
        clock_gettime(CLOCK_MONOTONIC, &begin);
        volatile unsigned long spin = 0;
        int seen = 0;
        do {
            for (int i = 0; i < 20000; i++) spin++;
            seen = t_take(signals[k], &info, 0) == signals[k];
            clock_gettime(CLOCK_MONOTONIC, &end);
        } while (!seen && end.tv_sec - begin.tv_sec < 5);
        if (!seen) return 26 + k;
        memset(&cpu, 0, sizeof(cpu));
        if (setitimer(which[k], &cpu, &back) || back.it_interval.tv_usec != 30000) return 28 + k;
        if (getitimer(which[k], &back) || back.it_value.tv_sec || back.it_value.tv_usec
                || back.it_interval.tv_sec || back.it_interval.tv_usec) return 30 + k;
        t_take(signals[k], &info, 0);
        clock_gettime(CLOCK_MONOTONIC, &begin);
        do {
            for (int i = 0; i < 20000; i++) spin++;
            clock_gettime(CLOCK_MONOTONIC, &end);
        } while ((end.tv_sec - begin.tv_sec) * 1000 + (end.tv_nsec - begin.tv_nsec) / 1000000 < 150);
        if (t_take(signals[k], &info, 0) != -1) return 32 + k;
    }
    if (getitimer(9, &now) != -1 || errno != EINVAL) return 14;
    v.it_value.tv_usec = 1000000;
    if (setitimer(ITIMER_REAL, &v, NULL) != -1 || errno != EINVAL) return 15;
    return 0;
}

/* An armed timer never reads back 0 (0 means disarmed), also when its deadline
 * has passed and the helper of the library has not yet reloaded it: the caller
 * holds the processor at a priority above the helper's (32) on the CPU the
 * helper inherits, spins past several intervals of CPU time, and reads the
 * timer back. A periodic timer shows the rest of its current interval; a timer
 * of one shot shows a time above 0 or, once its signal was sent, 0 with the
 * signal waiting. Without the right to a real-time priority the spin still
 * passes the deadline and the checks hold. */
static int t_c_itimer_stall(void) {
    static const int which[3] = {ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF};
    static const int signals[3] = {SIGALRM, SIGVTALRM, SIGPROF};
    siginfo_t info;
    for (int k = 0; k < 3; k++) {
        for (int once = 0; once < 2; once++) {
            if (t_block(signals[k])) return 1;
            struct itimerval set = {.it_value = {0, 10000}, .it_interval = {0, once ? 0 : 10000}}, back;
            cpu_set_t only;
            CPU_ZERO(&only);
            int cpu = sched_getcpu();
            if (cpu >= 0) {
                CPU_SET(cpu, &only);
                sched_setaffinity(0, sizeof only, &only);
            }
            if (setitimer(which[k], &set, NULL)) return 2;
            struct sched_param high = {.sched_priority = 34}, low = {.sched_priority = 0};
            int raised = sched_setscheduler(0, SCHED_FIFO, &high) == 0;
            long long begin = t_now(k == 0 ? CLOCK_MONOTONIC : CLOCK_PROCESS_CPUTIME_ID);
            volatile unsigned long spin = 0;
            while (t_now(k == 0 ? CLOCK_MONOTONIC : CLOCK_PROCESS_CPUTIME_ID) - begin < 60 * T_MS)
                for (int i = 0; i < 2000; i++) spin++;
            int got = getitimer(which[k], &back);
            if (raised) sched_setscheduler(0, SCHED_OTHER, &low);
            if (got) return 3;
            if (back.it_interval.tv_sec || back.it_interval.tv_usec != (once ? 0 : 10000)) return 4;
            if (back.it_value.tv_sec || back.it_value.tv_usec > 10000) return 5;
            if (!once && back.it_value.tv_usec <= 0) return 6;
            if (once && back.it_value.tv_usec <= 0) {
                if (t_take(signals[k], &info, 1000) != signals[k]) return 7;
            }
            /* Disarm and drain, for the next round. */
            struct itimerval off;
            memset(&off, 0, sizeof off);
            if (setitimer(which[k], &off, NULL)) return 8;
            while (t_take(signals[k], &info, 20) == signals[k]) {}
        }
    }
    return 0;
}

static int t_c_sigwaitinfo_alarm(void) {
    t_block(SIGALRM);
    struct itimerval v = {.it_value = {0, 20000}};
    if (setitimer(ITIMER_REAL, &v, NULL)) return 1;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    siginfo_t info;
    if (sigwaitinfo(&s, &info) != SIGALRM) return 2;
    if (info.si_signo != SIGALRM || info.si_code == SI_USER) return 3;
    return 0;
}

static int t_c_fork(void) {
    struct sigevent e = t_event(SIGUSR1, 1);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 1;
    alarm(30);
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
        struct itimerspec its;
        if (timer_gettime(t, &its) != -1 || errno != EINVAL) _exit(10);
        if (timer_delete(t) != -1 || errno != EINVAL) _exit(11);
        if (alarm(0) != 0) _exit(12);
        timer_t own;
        if (timer_create(CLOCK_MONOTONIC, &e, &own)) _exit(13);
        _exit(0);
    }
    int status = -1;
    if (waitpid(child, &status, 0) != child) return 3;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 20 + (WIFEXITED(status) ? WEXITSTATUS(status) : 99) % 70;
    unsigned left = alarm(0);
    if (left < 25 || left > 30) return 4;
    struct itimerspec its;
    if (timer_gettime(t, &its)) return 5;
    return 0;
}

static int t_c_exec(void) {
    struct sigevent e = t_event(SIGUSR1, 1);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 1;
    struct itimerspec its = t_its(20000 * T_MS, 0);
    if (timer_settime(t, 0, &its, NULL)) return 2;
    alarm(30);
    char number[32];
    snprintf(number, sizeof(number), "%lu", (unsigned long)t);
    char *next[] = {"procs-child", "timers-exec", number, NULL};
    char *env[] = {NULL};
    execve("/bin/procs-child", next, env);
    return 3;
}
/* The image after the exec of t_c_exec: the timer went, the alarm did not. */
static int timers_exec_role(void) {
    timer_t t = (timer_t)strtoul(argv_seen[2], NULL, 10);
    struct itimerspec its;
    if (timer_gettime(t, &its) != -1 || errno != EINVAL) return 1;
    unsigned left = alarm(0);
    if (left < 25 || left > 30) return 2;
    return 0;
}

static int t_c_exit_gives_back(void) {
    struct sigevent e = t_event(SIGUSR1, 1);
    /* 12 processes with 33 places each are more than the table has. */
    for (int round = 0; round < 12; round++) {
        pid_t child = fork();
        if (child < 0) return 1;
        if (child == 0) {
            timer_t t;
            for (int i = 0; i < 32; i++)
                if (timer_create(CLOCK_MONOTONIC, &e, &t)) _exit(10 + i % 20);
            alarm(60);
            _exit(0);
        }
        int status = -1;
        if (waitpid(child, &status, 0) != child) return 2;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 100 + round;
    }
    timer_t t;
    for (int i = 0; i < 32; i++)
        if (timer_create(CLOCK_MONOTONIC, &e, &t)) return 3;
    return 0;
}

static int t_c_clock(void) {
    clock_t a = clock();
    if (a == (clock_t)-1) return 1;
    t_nap(50);
    clock_t b = clock();
    /* clock() is processor time (as times() and CLOCK_PROCESS_CPUTIME_ID):
     * a nap of 50 ms does not run it, 30 ms of work does. */
    if (b == (clock_t)-1 || b < a || b - a > 20000) return 2;
    struct timespec began, now;
    clock_gettime(CLOCK_MONOTONIC, &began);
    do {
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while ((now.tv_sec - began.tv_sec) * 1000000000LL + (now.tv_nsec - began.tv_nsec) < 30000000LL);
    clock_t d = clock();
    if (d == (clock_t)-1 || d < b + 20000) return 3;
    if (d - b > 5000000) return 7;
    pid_t child = fork();
    if (child < 0) return 4;
    if (child == 0) {
        /* The processor time of a child of fork starts at zero (XSH fork):
         * the work of its loader is not in it, however long that took.
         * The parent has d >= 30 ms by now. */
        clock_t c = clock();
        /* Its only thread, the loader's, starts at zero as well. */
        struct timespec th;
        if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &th) != 0 || th.tv_sec != 0 || th.tv_nsec >= 20 * T_MS) _exit(2);
        _exit(c != (clock_t)-1 && c < d && c < 20000 ? 0 : 1);
    }
    int status = -1;
    if (waitpid(child, &status, 0) != child) return 5;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 6;
}

static int t_c_wait_timer(void) {
    t_block(SIGUSR1);
    struct sigevent e = t_event(SIGUSR1, 31);
    timer_t t;
    if (timer_create(CLOCK_REALTIME, &e, &t)) return 1;
    struct itimerspec its = t_its(20 * T_MS, 0);
    if (timer_settime(t, 0, &its, NULL)) return 2;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    siginfo_t info;
    if (sigwaitinfo(&s, &info) != SIGUSR1) return 3;
    if (info.si_code != SI_TIMER || info.si_value.sival_int != 31) return 4;
    its = t_its(20 * T_MS, 0);
    timer_settime(t, 0, &its, NULL);
    if (sigtimedwait(&s, NULL, &(struct timespec){.tv_sec = 2}) != SIGUSR1) return 5;
    return timer_delete(t) ? 6 : 0;
}


/* #390: a signal that pthread_kill sends to a thread says SI_TKILL with the
 * PID and UID of the process; raise says SI_USER. */
static siginfo_t t_kill_info;
static volatile int t_kill_got;
static void *t_kill_waiter(void *arg) {
    (void)arg;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    t_kill_got = sigwaitinfo(&s, &t_kill_info);
    return NULL;
}
static int t_c_thread_kill_code(void) {
    /* The waiter inherits the blocked signal. */
    if (t_block(SIGUSR1)) return 1;
    pthread_t th;
    t_kill_got = 0;
    if (pthread_create(&th, NULL, t_kill_waiter, NULL)) return 2;
    t_nap(30);
    if (pthread_kill(th, SIGUSR1)) return 3;
    if (pthread_join(th, NULL)) return 4;
    if (t_kill_got != SIGUSR1) return 5;
    if (t_kill_info.si_code != SI_TKILL) return 6;
    if (t_kill_info.si_pid != getpid() || t_kill_info.si_uid != getuid()) return 7;
    /* raise says SI_USER, which XSH 2.4.3 lets it (Open POSIX sigwaitinfo/6-1). */
    siginfo_t info;
    if (raise(SIGUSR1) || t_take(SIGUSR1, &info, 100) != SIGUSR1) return 8;
    if (info.si_code != SI_USER || info.si_pid != getpid()) return 9;
    /* The same in a handler. */
    if (t_catch(SIGUSR2)) return 10;
    t_got = 0;
    if (pthread_kill(pthread_self(), SIGUSR2) || !t_got) return 11;
    if (t_info.si_code != SI_TKILL || t_info.si_pid != getpid() || t_info.si_uid != getuid()) return 12;
    t_got = 0;
    if (raise(SIGUSR2) || !t_got) return 13;
    return t_info.si_code == SI_USER ? 0 : 14;
}

/* A real-time signal that is raised twice while it is blocked is taken
 * twice (Open POSIX sigwait/2-1 and sigwaitinfo/6-1 rely on it): the repeat
 * waits in the queue of the process. */
static int t_c_thread_rt_twice(void) {
    if (t_block(SIGRTMIN)) return 1;
    if (raise(SIGRTMIN) || raise(SIGRTMIN)) return 2;
    siginfo_t info;
    if (t_take(SIGRTMIN, &info, 100) != SIGRTMIN) return 3;
    if (t_take(SIGRTMIN, &info, 100) != SIGRTMIN) return 5;
    if (t_take(SIGRTMIN, &info, 20) != -1 || errno != EAGAIN) return 6;
    return 0;
}

/* #467: a real-time signal that threads send to one thread stays in that
 * thread, however often. Thread A blocks SIGRTMIN, thread B leaves it open
 * with a handler. A sends it to itself twice with pthread_kill, B sends it to
 * A twice: A takes four occurrences, each with SI_TKILL, and B's handler never
 * runs (the repeats do not go to the queue of the process, where B could take
 * one, and the repeats to another thread do not merge). */
static pthread_t t_rt_a;
static volatile int t_rt_phase, t_rt_b_got;
static void t_rt_handler(int sig) {
    (void)sig;
    t_rt_b_got++;
}
static void *t_rt_b(void *arg) {
    (void)arg;
    sigset_t open;
    sigemptyset(&open);
    sigaddset(&open, SIGRTMIN);
    if (pthread_sigmask(SIG_UNBLOCK, &open, NULL)) return (void *)1;
    while (t_rt_phase < 1) t_nap(2);
    if (pthread_kill(t_rt_a, SIGRTMIN) || pthread_kill(t_rt_a, SIGRTMIN)) return (void *)2;
    t_rt_phase = 2;
    while (t_rt_phase < 3) t_nap(2);
    return NULL;
}
static int t_c_thread_rt_repeats(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = t_rt_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGRTMIN, &sa, NULL)) return 1;
    if (t_block(SIGRTMIN)) return 2;
    t_rt_a = pthread_self();
    pthread_t b;
    if (pthread_create(&b, NULL, t_rt_b, NULL)) return 3;
    siginfo_t info;
    if (pthread_kill(t_rt_a, SIGRTMIN) || pthread_kill(t_rt_a, SIGRTMIN)) return 4;
    t_rt_phase = 1;
    while (t_rt_phase < 2) t_nap(2);
    for (int n = 0; n < 4; n++) {
        if (t_take(SIGRTMIN, &info, 200) != SIGRTMIN) {
            printf("posix-procs: timers: the thread took %d of 4 occurrences\n", n);
            t_rt_phase = 3;
            return 5;
        }
        if (info.si_code != SI_TKILL) return 6;
    }
    if (t_take(SIGRTMIN, &info, 20) != -1 || errno != EAGAIN) return 7;
    t_rt_phase = 3;
    if (pthread_join(b, NULL)) return 8;
    if (t_rt_b_got != 0) {
        printf("posix-procs: timers: the other thread's handler ran %d times\n", t_rt_b_got);
        return 9;
    }
    return 0;
}

/* #467, fork: the repeats of a real-time signal that wait for the parent are
 * not the child's. The parent blocks SIGRTMIN and raises it three times (one
 * pending occurrence and two repeats), then forks; the child has nothing
 * pending, raises it once and takes the one occurrence it raised. */
static int t_c_fork_drops_repeats(void) {
    if (t_block(SIGRTMIN)) return 1;
    if (raise(SIGRTMIN) || raise(SIGRTMIN) || raise(SIGRTMIN)) return 2;
    pid_t child = fork();
    if (child < 0) return 3;
    if (child == 0) {
        sigset_t pending;
        sigemptyset(&pending);
        if (sigpending(&pending) || sigismember(&pending, SIGRTMIN)) _exit(1);
        if (raise(SIGRTMIN)) _exit(2);
        siginfo_t info;
        if (t_take(SIGRTMIN, &info, 100) != SIGRTMIN) _exit(3);
        if (t_take(SIGRTMIN, &info, 0) != -1 || errno != EAGAIN) _exit(4);
        _exit(0);
    }
    int status = -1;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 4;
    if (WEXITSTATUS(status) != 0) {
        printf("posix-procs: timers: the child of fork saw the repeats of its parent (%d)\n", WEXITSTATUS(status));
        return 5;
    }
    /* The parent still has its three. */
    siginfo_t info;
    for (int n = 0; n < 3; n++)
        if (t_take(SIGRTMIN, &info, 100) != SIGRTMIN) return 6;
    return t_take(SIGRTMIN, &info, 0) == -1 && errno == EAGAIN ? 0 : 7;
}

/* #392: a timer on processor time sends SI_TIMER with the value of the event,
 * its expiries while the signal waits are one occurrence and the overrun. */
static int t_c_cpu_timer(void) {
    if (t_block(SIGRTMIN)) return 1;
    struct sigevent e = t_event(SIGRTMIN, 77);
    timer_t t;
    if (timer_create(CLOCK_PROCESS_CPUTIME_ID, &e, &t)) return 2;
    struct itimerspec its = t_its(T_MS, T_MS);
    if (timer_settime(t, 0, &its, NULL)) return 3;
    long long start = t_now(CLOCK_PROCESS_CPUTIME_ID);
    while (t_now(CLOCK_PROCESS_CPUTIME_ID) - start < 20 * T_MS) {}
    /* The helper of the timer looks at the clock once the thread sleeps. */
    t_nap(10);
    siginfo_t info;
    if (t_take(SIGRTMIN, &info, 1000) != SIGRTMIN) return 4;
    if (info.si_code != SI_TIMER) return 5;
    if (info.si_value.sival_int != 77) return 6;
    /* The overrun of the signal just taken, before a later expiry can change
     * what the timer reports. */
    int overrun = timer_getoverrun(t);
    /* The expiries that came while the signal waited are one occurrence, not a
     * queue. The timer is periodic, and on a machine that stalls (a loaded
     * host) a further period of processor time can pass between the take and
     * the look, which POSIX counts as a new expiry: so the timer is taken off
     * and, once the helper has settled, at most one more signal may wait
     * (never the twenty of the spin). */
    struct itimerspec off = t_its(0, 0);
    if (timer_settime(t, 0, &off, NULL)) return 10;
    t_nap(10);
    int more = 0;
    while (t_take(SIGRTMIN, &info, 0) == SIGRTMIN) more++;
    if (more > 1 || errno != EAGAIN) return 8;
    if (overrun < 10) {
        printf("posix-procs: timers: a timer on processor time counted an overrun of %d\n", overrun);
        return 7;
    }
    return timer_delete(t) ? 9 : 0;
}

/* #391: SIGQUEUE_MAX is the sender's. */
/* (a) Two senders put 32 each at one receiver that blocks the signal: all 64
 * wait there (a limit at the receiver let the second sender fail). */
static int t_c_senders_share_a_receiver(void) {
    if (t_block(SIGRTMIN)) return 1;
    pid_t parent = getpid();
    pid_t kid[2];
    for (int i = 0; i < 2; i++) {
        kid[i] = fork();
        if (kid[i] < 0) return 2;
        if (kid[i] == 0) {
            union sigval v;
            v.sival_int = i + 1;
            int refused = 0;
            for (int n = 0; n < 32; n++) refused += sigqueue(parent, SIGRTMIN, v) != 0;
            _exit(refused ? 1 + (refused > 60 ? 60 : refused) : 0);
        }
    }
    for (int i = 0; i < 2; i++) {
        int status = -1;
        if (waitpid(kid[i], &status, 0) != kid[i]) return 3;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            printf("posix-procs: timers: sender %d ended with status %#x\n", i, status);
            return 4;
        }
    }
    int by[3] = {0, 0, 0};
    siginfo_t info;
    for (int n = 0; n < 64; n++) {
        if (t_take(SIGRTMIN, &info, 1000) != SIGRTMIN || info.si_code != SI_QUEUE) return 5;
        int who = info.si_value.sival_int;
        by[who >= 1 && who <= 2 ? who : 0]++;
    }
    if (by[1] != 32 || by[2] != 32) return 6;
    return t_take(SIGRTMIN, &info, 20) == -1 && errno == EAGAIN ? 0 : 7;
}

/* (b) One sender puts 16 at each of two receivers: the 33rd occurrence is
 * refused whoever it is for (a limit at the receiver passed it); (c) a
 * receiver that takes one gives the sender a place again. */
static int t_c_sender_limit(void) {
    int cmd[2][2], ack[2][2];
    pid_t kid[2];
    for (int i = 0; i < 2; i++) {
        if (pipe(cmd[i]) || pipe(ack[i])) return 1;
        kid[i] = fork();
        if (kid[i] < 0) return 2;
        if (kid[i] == 0) {
            t_block(SIGRTMIN);
            char c = 'r';
            if (write(ack[i][1], &c, 1) != 1) _exit(10);
            for (;;) {
                if (read(cmd[i][0], &c, 1) != 1 || c == 'q') _exit(0);
                siginfo_t info;
                c = t_take(SIGRTMIN, &info, 1000) == SIGRTMIN ? 'k' : 'x';
                if (write(ack[i][1], &c, 1) != 1) _exit(11);
            }
        }
    }
    char c;
    for (int i = 0; i < 2; i++)
        if (read(ack[i][0], &c, 1) != 1 || c != 'r') return 3;
    union sigval v;
    v.sival_int = 1;
    for (int i = 0; i < 2; i++)
        for (int n = 0; n < 16; n++)
            if (sigqueue(kid[i], SIGRTMIN, v)) return 4;
    if (sigqueue(kid[0], SIGRTMIN, v) != -1 || errno != EAGAIN) return 5;
    if (sigqueue(kid[1], SIGRTMIN, v) != -1 || errno != EAGAIN) return 6;
    /* One receiver takes one: the sender has one place. */
    if (write(cmd[0][1], "t", 1) != 1 || read(ack[0][0], &c, 1) != 1 || c != 'k') return 7;
    if (sigqueue(kid[1], SIGRTMIN, v)) return 8;
    if (sigqueue(kid[1], SIGRTMIN, v) != -1 || errno != EAGAIN) return 9;
    for (int i = 0; i < 2; i++) {
        if (write(cmd[i][1], "q", 1) != 1) return 10;
        int status = -1;
        if (waitpid(kid[i], &status, 0) != kid[i]) return 11;
    }
    return 0;
}

/* Two timers on one real-time signal each keep their own occurrence: the
 * expiries of one never fall into the occurrence of the other, and an
 * occurrence of sigqueue that waits first stays first. */
static int t_c_two_timers_one_signal(void) {
    if (t_block(SIGRTMIN)) return 1;
    struct sigevent ea = t_event(SIGRTMIN, 1), eb = t_event(SIGRTMIN, 2);
    timer_t a, b;
    if (timer_create(CLOCK_MONOTONIC, &ea, &a) || timer_create(CLOCK_MONOTONIC, &eb, &b)) return 2;
    struct itimerspec its = t_its(2 * T_MS, 2 * T_MS), none = t_its(0, 0);
    if (timer_settime(a, 0, &its, NULL) || timer_settime(b, 0, &its, NULL)) return 3;
    t_nap(40);
    if (timer_settime(a, 0, &none, NULL) || timer_settime(b, 0, &none, NULL)) return 4;
    siginfo_t info;
    int seen[3] = {0, 0, 0};
    for (int n = 0; n < 2; n++) {
        if (t_take(SIGRTMIN, &info, 1000) != SIGRTMIN || info.si_code != SI_TIMER) return 5;
        int v = info.si_value.sival_int;
        if (v < 1 || v > 2) return 6;
        seen[v]++;
    }
    if (seen[1] != 1 || seen[2] != 1) {
        printf("posix-procs: timers: occurrences of timer 1: %d, of timer 2: %d\n", seen[1], seen[2]);
        return 7;
    }
    if (t_take(SIGRTMIN, &info, 20) != -1 || errno != EAGAIN) return 8;
    /* sigqueue waits first, then an expiry: two occurrences, in this order. */
    union sigval v;
    v.sival_int = 9;
    if (sigqueue(getpid(), SIGRTMIN, v)) return 10;
    struct itimerspec once = t_its(2 * T_MS, 0);
    if (timer_settime(a, 0, &once, NULL)) return 11;
    t_nap(20);
    if (t_take(SIGRTMIN, &info, 1000) != SIGRTMIN || info.si_code != SI_QUEUE) return 12;
    if (t_take(SIGRTMIN, &info, 1000) != SIGRTMIN || info.si_code != SI_TIMER || info.si_value.sival_int != 1)
        return 13;
    if (t_take(SIGRTMIN, &info, 20) != -1 || errno != EAGAIN) return 14;
    return timer_delete(a) || timer_delete(b) ? 15 : 0;
}

static void t_child(const char *what, int (*fn)(void), int code, int sig) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        /* The role may run with signals blocked: a case starts with none. */
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        _exit(fn());
    }
    if (pid < 0) {
        printf("posix-procs: timers: fork for %s gave %d (%s)\n", what, errno, strerror(errno));
        failures++;
        return;
    }
    reap(what, pid, code, sig);
}

static int timers_role(void) {
    t_child("sigqueue reaches a handler with the value", t_c_sigqueue, 0, 0);
    t_child("sigqueue keeps one place a signal", t_c_queue_places, 0, 0);
    t_child("sigqueue to another process", t_c_queue_peer, 0, 0);
    t_child("a timer sends its signal with SI_TIMER and the value", t_c_timer_signal, 0, 0);
    t_child("timer_gettime and timer_settime", t_c_gettime_settime, 0, 0);
    t_child("absolute times, on both clocks and in the past", t_c_absolute, 0, 0);
    t_child("SIGEV_NONE", t_c_none, 0, 0);
    t_child("timer_delete and the limit of timers", t_c_delete, 0, 0);
    t_child("timer_create refuses bad arguments, a null event", t_c_create_errors, 0, 0);
    t_child("timer_getoverrun counts and starts again", t_c_overrun, 0, 0);
    t_child("eight timers due at once", t_c_burst, 0, 0);
    t_child("an interval below the least is looked at no more than every millisecond", t_c_least_interval, 0, 0);
    t_child("alarm", t_c_alarm, 0, 0);
    t_child("the alarm has a place when the table of timers is full", t_c_alarm_full_table, 0, 0);
    t_child("SIGALRM ends a process that does not catch it", t_c_alarm_kills, 0, SIGALRM);
    t_child("setitimer and getitimer", t_c_itimer, 0, 0);
    t_child("an armed interval timer never reads back 0 after a stall", t_c_itimer_stall, 0, 0);
    t_child("sigwaitinfo takes the alarm", t_c_sigwaitinfo_alarm, 0, 0);
    t_child("fork gives no timer and no alarm", t_c_fork, 0, 0);
    t_child("exec keeps the alarm and drops the timers", t_c_exec, 0, 0);
    t_child("the end of a process gives its places back", t_c_exit_gives_back, 0, 0);
    t_child("clock", t_c_clock, 0, 0);
    t_child("sigwaitinfo and sigtimedwait take a timer", t_c_wait_timer, 0, 0);
    t_child("pthread_kill says SI_TKILL, raise SI_USER", t_c_thread_kill_code, 0, 0);
    t_child("a real-time signal raised twice is taken twice", t_c_thread_rt_twice, 0, 0);
    t_child("a real-time signal sent to a thread repeatedly stays in the thread", t_c_thread_rt_repeats, 0, 0);
    t_child("a child of fork has none of the repeats of its parent", t_c_fork_drops_repeats, 0, 0);
    t_child("a timer on processor time sends SI_TIMER and counts the overrun", t_c_cpu_timer, 0, 0);
    t_child("two timers on one real-time signal keep their own occurrences", t_c_two_timers_one_signal, 0, 0);
    t_child("two senders fill one receiver 32 each", t_c_senders_share_a_receiver, 0, 0);
    t_child("SIGQUEUE_MAX is the sender's, a taken occurrence gives a place back", t_c_sender_limit, 0, 0);
    if (!failures) printf("posix-procs: timers: sigqueue, timers, alarm, itimer, clock ok\n");
    return failures != 0;
}
#endif
#pragma clang diagnostic pop
