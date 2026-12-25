// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/*
 * The layouts and constants a program sees (docs/packages.md, the ABI
 * fingerprint). `cargo xtask abi` compiles this file with the headers of
 * libc.so for aarch64 and reads the table of the section .stafeto_abi: no
 * code of it runs. A name the headers lack stops the build, so the list
 * cannot go stale in silence. Add a line here for every new structure or
 * constant that programs can depend on.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <poll.h>
#include <unistd.h>
#include <time.h>
#include <limits.h>
#include <netinet/in.h>
#include <netdb.h>
#include <termios.h>
#include <dirent.h>
#include <setjmp.h>
#include <pthread.h>
#include <sched.h>
#include <spawn.h>
#include <stdio.h>
#include <semaphore.h>
#include <glob.h>
#include <regex.h>
#include <stafeto/display.h>
#include <stafeto/fast.h>

#include "abi-layouts.h"

const struct row stafeto_abi[] __attribute__((section(".stafeto_abi"), used)) = {
    S(struct stat)
    S(struct dirent)
    S(struct timespec)
    S(struct timeval)
    S(struct timex) O(struct timex, offset) O(struct timex, status) O(struct timex, time)
    O(struct timex, tick) O(struct timex, shift) O(struct timex, stabil) O(struct timex, tai)
    S(struct sigaction)
    S(siginfo_t)
    S(sigset_t)
    S(struct termios)
    S(struct winsize)
    S(struct pollfd)
    S(struct epoll_event)
    S(eventfd_t)
    S(struct signalfd_siginfo)
    S(struct sockaddr)
    S(struct sockaddr_in)
    S(struct sockaddr_in6)
    S(struct sockaddr_un)
    S(struct addrinfo)
    S(struct msghdr)
    S(struct iovec)
    S(struct rlimit)
    S(struct rusage)
    S(struct utsname)
    S(struct tm)
    S(jmp_buf)
    S(sigjmp_buf)
    S(pthread_attr_t) S(posix_spawnattr_t) S(struct sched_param)
    S(pthread_mutex_t)
    S(pthread_cond_t)
    S(pthread_rwlock_t)
    S(pthread_once_t)
    S(pthread_key_t)
    S(pthread_mutexattr_t) S(pthread_condattr_t) S(pthread_rwlockattr_t)
    S(pthread_barrier_t) S(pthread_barrierattr_t) S(pthread_spinlock_t)
    S(sem_t) S(posix_spawn_file_actions_t) S(fpos_t) S(glob_t) S(regex_t)
    O(struct addrinfo, ai_addr) O(struct addrinfo, ai_canonname) O(struct addrinfo, ai_next)
    O(glob_t, gl_pathc) O(glob_t, gl_pathv) O(glob_t, gl_offs) O(regex_t, re_nsub)
    S(struct stafeto_display) S(struct stafeto_key)
    S(struct stafeto_fast_object) S(struct stafeto_fast_config) S(struct stafeto_fast_claim)
    O(struct stat, st_dev) O(struct stat, st_ino) O(struct stat, st_nlink)
    O(struct stat, st_mode) O(struct stat, st_uid) O(struct stat, st_gid)
    O(struct stat, st_rdev) O(struct stat, st_size) O(struct stat, st_blksize)
    O(struct stat, st_blocks) O(struct stat, st_atim) O(struct stat, st_mtim)
    O(struct stat, st_ctim)
#define SFD(f) O(struct signalfd_siginfo, f)
    SFD(ssi_signo) SFD(ssi_errno) SFD(ssi_code) SFD(ssi_pid) SFD(ssi_uid) SFD(ssi_tid)
    SFD(ssi_overrun) SFD(ssi_status) SFD(ssi_int) SFD(ssi_ptr) SFD(ssi_utime) SFD(ssi_stime)
    SFD(ssi_addr)
    /* Short names: a row's name holds 47 characters. */
#define SP(f) V("offsetof sched_param." #f, __builtin_offsetof(struct sched_param, f))
    SP(sched_priority) SP(sched_ss_low_priority) SP(sched_ss_repl_period)
    SP(sched_ss_init_budget) SP(sched_ss_max_repl)
    C(SCHED_OTHER) C(SCHED_FIFO) C(SCHED_RR) C(SCHED_SPORADIC) C(PTHREAD_EXPLICIT_SCHED)
    C(PTHREAD_INHERIT_SCHED) C(SS_REPL_MAX)
    C(POSIX_SPAWN_RESETIDS) C(POSIX_SPAWN_SETPGROUP) C(POSIX_SPAWN_SETSIGDEF)
    C(POSIX_SPAWN_SETSIGMASK) C(POSIX_SPAWN_SETSCHEDPARAM) C(POSIX_SPAWN_SETSCHEDULER)
    C(POSIX_SPAWN_SETSID)
    O(struct sigaction, sa_handler) O(struct sigaction, sa_mask) O(struct sigaction, sa_flags)
    C(AF_INET) C(AF_INET6) C(AF_LOCAL) C(AF_UNIX) C(AF_UNSPEC) C(AT_EACCESS) C(AT_EMPTY_PATH)
    C(AT_FDCWD) C(AT_REMOVEDIR) C(AT_SYMLINK_FOLLOW) C(AT_SYMLINK_NOFOLLOW) C(CLOCK_BOOTTIME)
    C(CLOCK_BOOTTIME_ALARM) C(CLOCK_MONOTONIC) C(CLOCK_MONOTONIC_COARSE) C(CLOCK_MONOTONIC_RAW)
    C(CLOCK_PROCESS_CPUTIME_ID) C(CLOCK_REALTIME) C(CLOCK_REALTIME_ALARM) C(CLOCK_REALTIME_COARSE)
    C(CLOCK_TAI) C(CLOCK_THREAD_CPUTIME_ID) C(E2BIG) C(EACCES) C(EADDRINUSE) C(EADDRNOTAVAIL)
    C(EADV) C(EAFNOSUPPORT) C(EAGAIN) C(EALREADY) C(EBADE) C(EBADF) C(EBADFD) C(EBADMSG) C(EBADR)
    C(EBADRQC) C(EBADSLT) C(EBFONT) C(EBUSY) C(ECANCELED) C(ECHILD) C(ECHO) C(ECHOCTL) C(ECHOE)
    C(ECHOK) C(ECHOKE) C(ECHONL) C(ECHOPRT) C(ECHRNG) C(ECOMM) C(ECONNABORTED) C(ECONNREFUSED)
    C(ECONNRESET) C(EDEADLK) C(EDEADLOCK) C(EDESTADDRREQ) C(EDOM) C(EDOTDOT) C(EDQUOT) C(EEXIST)
    C(EFAULT) C(EFBIG) C(EHOSTDOWN) C(EHOSTUNREACH) C(EIDRM) C(EILSEQ) C(EINPROGRESS) C(EINTR)
    C(EINVAL) C(EIO) C(EISCONN) C(EISDIR) C(EISNAM) C(EKEYEXPIRED) C(EKEYREJECTED) C(EKEYREVOKED)
    C(EL2HLT) C(EL2NSYNC) C(EL3HLT) C(EL3RST) C(ELIBACC) C(ELIBBAD) C(ELIBEXEC) C(ELIBMAX)
    C(ELIBSCN) C(ELNRNG) C(ELOOP) C(EMEDIUMTYPE) C(EMFILE) C(EMLINK) C(EMSGSIZE) C(EMULTIHOP)
    C(ENAMETOOLONG) C(ENAVAIL) C(ENETDOWN) C(ENETRESET) C(ENETUNREACH) C(ENFILE) C(ENOANO)
    C(ENOBUFS) C(ENOCSI) C(ENODATA) C(ENODEV) C(ENOENT) C(ENOEXEC) C(ENOKEY) C(ENOLCK) C(ENOLINK)
    C(ENOMEDIUM) C(ENOMEM) C(ENOMSG) C(ENONET) C(ENOPKG) C(ENOPROTOOPT) C(ENOSPC) C(ENOSR)
    C(ENOSTR) C(ENOSYS) C(ENOTBLK) C(ENOTCONN) C(ENOTDIR) C(ENOTEMPTY) C(ENOTNAM)
    C(ENOTRECOVERABLE) C(ENOTSOCK) C(ENOTSUP) C(ENOTTY) C(ENOTUNIQ) C(ENXIO) C(EOF) C(EOPNOTSUPP)
    C(EOVERFLOW) C(EOWNERDEAD) C(EPERM) C(EPFNOSUPPORT) C(EPIPE) C(EPOLLERR) C(EPOLLET)
    C(EFD_CLOEXEC) C(EFD_NONBLOCK) C(EFD_SEMAPHORE) C(EPOLLEXCLUSIVE) C(EPOLLHUP) C(EPOLLIN) C(EPOLLMSG) C(EPOLLNVAL) C(EPOLLONESHOT) C(EPOLLOUT)
    C(EPOLLPRI) C(EPOLLRDBAND) C(EPOLLRDHUP) C(EPOLLRDNORM) C(EPOLLWAKEUP) C(EPOLLWRBAND)
    C(EPOLLWRNORM) C(EPOLL_CLOEXEC) C(EPOLL_CTL_ADD) C(EPOLL_CTL_DEL) C(EPOLL_CTL_MOD) C(EPROTO)
    C(EPROTONOSUPPORT) C(EPROTOTYPE) C(ERANGE) C(EREMCHG) C(EREMOTE) C(EREMOTEIO) C(ERESTART)
    C(EROFS) C(ESHUTDOWN) C(ESOCKTNOSUPPORT) C(ESPIPE) C(ESRCH) C(ESRMNT) C(ESTALE) C(ESTRPIPE)
    C(ETIME) C(ETIMEDOUT) C(ETOOMANYREFS) C(ETXTBSY) C(EUCLEAN) C(EUNATCH) C(EUSERS) C(EWOULDBLOCK)
    C(EXDEV) C(EXFULL) C(FD_CLOEXEC) C(F_ADD_SEALS) C(F_APP) C(F_BADJ) C(F_DUPFD) C(F_DUPFD_CLOEXEC)
    C(F_DUPFD_CLOFORK) C(F_EOF) C(F_ERR) C(F_GETFD) C(F_GETFL) C(F_GETLK) C(F_GET_SEALS) C(F_LOCK) C(F_NORD)
    C(F_NOWR) C(F_OFD_GETLK) C(F_OFD_SETLK) C(F_OFD_SETLKW) C(F_OK) C(F_PERM) C(F_RDLCK) C(F_SEAL_EXEC) C(F_SEAL_FUTURE_WRITE) C(F_SEAL_GROW) C(F_SEAL_SEAL)
    C(F_SEAL_SHRINK) C(F_SEAL_WRITE) C(F_SETFD)
    C(F_SETFL) C(F_SETLK) C(F_SETLKW) C(F_SVB) C(F_TEST) C(F_TLOCK) C(F_ULOCK) C(F_UNLCK)
    C(F_WRLCK) C(MAP_ANON) C(MAP_ANONYMOUS) C(MAP_FAILED) C(MAP_FIXED) C(MAP_FIXED_NOREPLACE)
    C(MAP_HUGETLB) C(MAP_NORESERVE) C(MAP_POPULATE) C(MAP_PRIVATE) C(MAP_SHARED) C(MAP_STACK)
    C(MAP_TYPE) C(MFD_ALLOW_SEALING) C(MFD_CLOEXEC) C(MFD_EXEC) C(MFD_HUGETLB)
    C(MFD_NOEXEC_SEAL) C(NAME_MAX) C(O_ACCMODE) C(O_APPEND) C(O_CLOEXEC) C(O_CLOFORK) C(O_CREAT)
    C(O_DIRECTORY) C(O_DSYNC) C(O_EXCL) C(O_NDELAY) C(O_NOCTTY) C(O_NOFOLLOW) C(O_NONBLOCK)
    C(O_PATH) C(O_RDONLY) C(O_RDWR) C(O_RSYNC) C(O_SYNC) C(O_TRUNC) C(O_WRONLY) C(PATH_MAX)
    C(PIPE_BUF) C(POLLERR) C(POLLHUP) C(POLLIN) C(POLLNVAL) C(POLLOUT) C(POLLPRI) C(POLLRDBAND)
    C(POLLRDNORM) C(POLLWRBAND) C(POLLWRNORM) C(POLL_ERR) C(POLL_HUP) C(POLL_IN) C(POLL_MSG)
    C(POLL_OUT) C(POLL_PRI) C(PROT_EXEC) C(PROT_NONE) C(PROT_READ) C(PROT_WRITE) C(SA_NOCLDSTOP)
    C(SA_NOCLDWAIT) C(SA_NODEFER) C(SA_ONSTACK) C(SA_RESETHAND) C(SA_RESTART) C(SA_RESTORER)
    C(SA_SIGINFO) C(SIG2STR_MAX) C(SIGABRT) C(SIGALRM) C(SIGBUS) C(SIGCHLD) C(SIGCONT)
    C(SIGEV_NONE) C(SIGEV_SIGNAL) C(SIGEV_THREAD) C(SIGFPE) C(SIGHUP) C(SIGILL) C(SIGINT) C(SIGIO)
    C(SIGKILL) C(SIGPIPE) C(SIGPOLL) C(SIGPROF) C(SIGPWR) C(SIGQUIT) C(SIGRTMAX) C(SIGRTMIN)
    C(SIGSEGV) C(SIGSTKFLT) C(SIGSTKSZ) C(SIGSTOP) C(SIGSYS) C(SIGTERM) C(SIGTRAP) C(SIGTSTP)
    C(SIGTTIN) C(SIGTTOU) C(SIGURG) C(SIGUSR1) C(SIGUSR2) C(SIGVTALRM) C(SIGWINCH) C(SIGXCPU)
    C(SIGXFSZ) C(SIG_ATOMIC_MAX) C(SIG_BLOCK) C(SIG_DFL) C(SIG_ERR) C(SIG_HOLD) C(SIG_IGN)
    C(SFD_CLOEXEC) C(SFD_NONBLOCK) C(SIG_SETMASK) C(SIG_UNBLOCK) C(SOCK_CLOEXEC) C(SOCK_CLOFORK)
    C(SOCK_DGRAM) C(SOCK_NONBLOCK)
    C(SOCK_RAW) C(SOCK_RDM) C(SOCK_SEQPACKET) C(SOCK_STREAM) C(SOL_SOCKET) C(SO_ACCEPTCONN)
    C(SO_BROADCAST) C(SO_BSDCOMPAT) C(SO_DEBUG) C(SO_DOMAIN) C(SO_DONTROUTE) C(SO_ERROR)
    C(SO_KEEPALIVE) C(SO_LINGER) C(SO_NO_CHECK) C(SO_OOBINLINE) C(SO_PASSCRED) C(SO_PEERCRED)
    C(SO_PEERSEC) C(SO_PRIORITY) C(SO_PROTOCOL) C(SO_RCVBUF) C(SO_RCVBUFFORCE) C(SO_RCVLOWAT)
    C(SO_RCVTIMEO) C(SO_REUSEADDR) C(SO_REUSEPORT) C(SO_SNDBUF) C(SO_SNDBUFFORCE) C(SO_SNDLOWAT)
    C(SO_SNDTIMEO) C(SO_TYPE) C(STAFETO_FAST_ADDRESS) C(STAFETO_FAST_CONFIG)
    C(STAFETO_FAST_EXIT_ON_LOSS) C(STAFETO_FAST_GONE) C(STAFETO_FAST_INTERRUPT)
    C(STAFETO_FAST_MMIO) C(STAFETO_FAST_ONCE) C(STAFETO_FAST_PCI) C(STAFETO_FAST_RING)
    C(STAFETO_FAST_TABLE_VERSION) C(STAFETO_FORMAT_XRGB8888) C(S_IFBLK) C(S_IFCHR) C(S_IFDIR)
    C(S_IFIFO) C(S_IFLNK) C(S_IFMT) C(S_IFREG) C(S_IFSOCK) C(TFD_CLOEXEC) C(TFD_NONBLOCK)
    C(TFD_TIMER_ABSTIME) C(TFD_TIMER_CANCEL_ON_SET) C(WNOHANG) C(_SC_2_CHAR_TERM)
    C(_SC_2_C_BIND) C(_SC_2_C_DEV) C(_SC_2_FORT_DEV) C(_SC_2_FORT_RUN) C(_SC_2_LOCALEDEF)
    C(_SC_2_PBS) C(_SC_2_PBS_ACCOUNTING) C(_SC_2_PBS_CHECKPOINT) C(_SC_2_PBS_LOCATE)
    C(_SC_2_PBS_MESSAGE) C(_SC_2_PBS_TRACK) C(_SC_2_SW_DEV) C(_SC_2_UPE) C(_SC_2_VERSION)
    C(_SC_ADVISORY_INFO) C(_SC_AIO_LISTIO_MAX) C(_SC_AIO_MAX) C(_SC_AIO_PRIO_DELTA_MAX)
    C(_SC_ARG_MAX) C(_SC_ASYNCHRONOUS_IO) C(_SC_ATEXIT_MAX) C(_SC_AVPHYS_PAGES) C(_SC_BARRIERS)
    C(_SC_BC_BASE_MAX) C(_SC_BC_DIM_MAX) C(_SC_BC_SCALE_MAX) C(_SC_BC_STRING_MAX) C(_SC_CHILD_MAX)
    C(_SC_CLK_TCK) C(_SC_CLOCK_SELECTION) C(_SC_COLL_WEIGHTS_MAX) C(_SC_CPUTIME)
    C(_SC_DELAYTIMER_MAX) C(_SC_EXPR_NEST_MAX) C(_SC_FSYNC) C(_SC_GETGR_R_SIZE_MAX)
    C(_SC_GETPW_R_SIZE_MAX) C(_SC_HOST_NAME_MAX) C(_SC_IOV_MAX) C(_SC_IPV6) C(_SC_JOB_CONTROL)
    C(_SC_LINE_MAX) C(_SC_LOGIN_NAME_MAX) C(_SC_MAPPED_FILES) C(_SC_MEMLOCK) C(_SC_MEMLOCK_RANGE)
    C(_SC_MEMORY_PROTECTION) C(_SC_MESSAGE_PASSING) C(_SC_MINSIGSTKSZ) C(_SC_MONOTONIC_CLOCK)
    C(_SC_MQ_OPEN_MAX) C(_SC_MQ_PRIO_MAX) C(_SC_NGROUPS_MAX) C(_SC_NPROCESSORS_CONF)
    C(_SC_NPROCESSORS_ONLN) C(_SC_NZERO) C(_SC_OPEN_MAX) C(_SC_PAGESIZE) C(_SC_PAGE_SIZE)
    C(_SC_PASS_MAX) C(_SC_PHYS_PAGES) C(_SC_PRIORITIZED_IO) C(_SC_PRIORITY_SCHEDULING)
    C(_SC_RAW_SOCKETS) C(_SC_READER_WRITER_LOCKS) C(_SC_REALTIME_SIGNALS) C(_SC_REGEXP)
    C(_SC_RE_DUP_MAX) C(_SC_RTSIG_MAX) C(_SC_SAVED_IDS) C(_SC_SEMAPHORES) C(_SC_SEM_NSEMS_MAX)
    C(_SC_SEM_VALUE_MAX) C(_SC_SHARED_MEMORY_OBJECTS) C(_SC_SHELL) C(_SC_SIGQUEUE_MAX)
    C(_SC_SIGSTKSZ) C(_SC_SPAWN) C(_SC_SPIN_LOCKS) C(_SC_SPORADIC_SERVER) C(_SC_SS_REPL_MAX)
    C(_SC_STREAMS) C(_SC_STREAM_MAX) C(_SC_SYMLOOP_MAX) C(_SC_SYNCHRONIZED_IO) C(_SC_THREADS)
    C(_SC_THREAD_ATTR_STACKADDR) C(_SC_THREAD_ATTR_STACKSIZE) C(_SC_THREAD_CPUTIME)
    C(_SC_THREAD_DESTRUCTOR_ITERATIONS) C(_SC_THREAD_KEYS_MAX) C(_SC_THREAD_PRIORITY_SCHEDULING)
    C(_SC_THREAD_PRIO_INHERIT) C(_SC_THREAD_PRIO_PROTECT) C(_SC_THREAD_PROCESS_SHARED)
    C(_SC_THREAD_ROBUST_PRIO_INHERIT) C(_SC_THREAD_ROBUST_PRIO_PROTECT)
    C(_SC_THREAD_SAFE_FUNCTIONS) C(_SC_THREAD_SPORADIC_SERVER) C(_SC_THREAD_STACK_MIN)
    C(_SC_THREAD_THREADS_MAX) C(_SC_TIMEOUTS) C(_SC_TIMERS) C(_SC_TIMER_MAX) C(_SC_TRACE)
    C(_SC_TRACE_EVENT_FILTER) C(_SC_TRACE_EVENT_NAME_MAX) C(_SC_TRACE_INHERIT) C(_SC_TRACE_LOG)
    C(_SC_TRACE_NAME_MAX) C(_SC_TRACE_SYS_MAX) C(_SC_TRACE_USER_EVENT_MAX) C(_SC_TTY_NAME_MAX)
    C(_SC_TYPED_MEMORY_OBJECTS) C(_SC_TZNAME_MAX) C(_SC_UIO_MAXIOV) C(_SC_V6_ILP32_OFF32)
    C(_SC_V6_ILP32_OFFBIG) C(_SC_V6_LP64_OFF64) C(_SC_V6_LPBIG_OFFBIG) C(_SC_V7_ILP32_OFF32)
    C(_SC_V7_ILP32_OFFBIG) C(_SC_V7_LP64_OFF64) C(_SC_V7_LPBIG_OFFBIG) C(_SC_VERSION)
    C(_SC_XBS5_ILP32_OFF32) C(_SC_XBS5_ILP32_OFFBIG) C(_SC_XBS5_LP64_OFF64)
    C(_SC_XBS5_LPBIG_OFFBIG) C(_SC_XOPEN_CRYPT) C(_SC_XOPEN_ENH_I18N) C(_SC_XOPEN_LEGACY)
    C(_SC_XOPEN_REALTIME) C(_SC_XOPEN_REALTIME_THREADS) C(_SC_XOPEN_SHM) C(_SC_XOPEN_STREAMS)
    C(_SC_XOPEN_UNIX) C(_SC_XOPEN_VERSION) C(_SC_XOPEN_XCU_VERSION) C(_SC_XOPEN_XPG2)
    C(_SC_XOPEN_XPG3) C(_SC_XOPEN_XPG4)
};
