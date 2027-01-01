// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The utilities of POSIX that the system is measured by, and the dialog of a shell that runs them.

/// The 112 utilities POSIX.1-2024 XCU requires (the pages whose SYNOPSIS
/// carries no option code, and `df ls ps xargs pr tabs sh`, whose option
/// codes mark a part of the forms): each answers `command -v` in the shell.
pub const XCU_UTILITIES: [&str; 112] = [
    "alias",
    "at",
    "awk",
    "basename",
    "batch",
    "bc",
    "cat",
    "cd",
    "chgrp",
    "chmod",
    "chown",
    "cksum",
    "cmp",
    "comm",
    "command",
    "compress",
    "cp",
    "crontab",
    "csplit",
    "cut",
    "date",
    "dd",
    "df",
    "diff",
    "dirname",
    "du",
    "echo",
    "ed",
    "env",
    "expand",
    "expr",
    "false",
    "file",
    "find",
    "fold",
    "gencat",
    "getconf",
    "getopts",
    "gettext",
    "grep",
    "hash",
    "head",
    "iconv",
    "id",
    "join",
    "kill",
    "ln",
    "locale",
    "localedef",
    "logger",
    "logname",
    "lp",
    "ls",
    "m4",
    "mailx",
    "mesg",
    "mkdir",
    "mkfifo",
    "msgfmt",
    "mv",
    "newgrp",
    "ngettext",
    "nice",
    "nohup",
    "od",
    "paste",
    "patch",
    "pathchk",
    "pax",
    "pr",
    "printf",
    "ps",
    "pwd",
    "read",
    "readlink",
    "realpath",
    "renice",
    "rm",
    "rmdir",
    "sed",
    "sh",
    "sleep",
    "sort",
    "split",
    "strings",
    "stty",
    "tabs",
    "tail",
    "tee",
    "test",
    "time",
    "timeout",
    "touch",
    "tput",
    "tr",
    "true",
    "tsort",
    "tty",
    "ulimit",
    "umask",
    "unalias",
    "uname",
    "uncompress",
    "unexpand",
    "uniq",
    "uudecode",
    "uuencode",
    "wait",
    "wc",
    "write",
    "xargs",
    "zcat",
];

/// The commands of the utilities' dialog and the lines each must print
/// (a whole line; "=" before a text: the line trimmed is it; "~": the line
/// contains it). A command is shorter than the 255 characters of a line of
/// the terminal.
pub const UTILITY_DIALOG: &[(&str, &[&str])] = &[
    (
        r#"printf 'b\na\nb\n' | sort | uniq -c | sed 's/^ *//'"#,
        &[r#"1 a"#, r#"2 b"#],
    ),
    (
        r#"echo a:b:c | cut -d: -f2; echo abc | tr a-c A-C"#,
        &[r#"b"#, r#"ABC"#],
    ),
    (
        r#"awk 'BEGIN{print 6*7}'; echo 'x 5' | awk '{print $2+1}'"#,
        &[r#"42"#, r#"6"#],
    ),
    (
        r#"expr 2 + 3; basename /a/b.c .c; dirname /a/b/c"#,
        &[r#"5"#, r#"b"#, r#"/a/b"#],
    ),
    (
        r#"echo hi | tee /tmp/t1 >/dev/null; cp /tmp/t1 /tmp/t2; cmp /tmp/t1 /tmp/t2; echo cmp:$?"#,
        &[r#"cmp:0"#],
    ),
    (
        r#"echo other > /tmp/t3; diff /tmp/t1 /tmp/t3 >/dev/null; echo diff:$?"#,
        &[r#"diff:1"#],
    ),
    (
        r#"echo a b c | xargs -n1 echo | wc -l; find /etc -name motd"#,
        &[r#"=3"#, r#"/etc/motd"#],
    ),
    (
        r#"echo abcdef | fold -w 3; printf '1 2\n2 3\n' | tsort"#,
        &[r#"abc"#, r#"def"#, r#"1"#, r#"2"#, r#"3"#],
    ),
    (r#"echo hello | cksum"#, &[r#"3015617425 6"#]),
    (
        r#"dd if=/dev/urandom bs=1 count=5 2>/dev/null | wc -c; printf 'ab' | od -An -tx1"#,
        &[r#"=5"#, r#"=61 62"#],
    ),
    // `od -N` takes the buffer of its input away (#1704).
    (
        r#"printf ABCDEFGHIJKLMNOP > /tmp/od; od -An -tu4 -j8 -N8 /tmp/od; od -tx1 -N3 /tmp/od; head -c 5 /tmp/od | od -An -to2 -N4"#,
        &[
            r#"=1280002633 1347374669"#,
            r#"=0000000 41 42 43"#,
            r#"=0000003"#,
            r#"=041101 042103"#,
        ],
    ),
    (
        r#"uname -s; id -u; id -un"#,
        &[r#"stafeto"#, r#"0"#, r#"root"#],
    ),
    // The version of the workspace manifest is the release field.
    (
        r#"uname -a; uname -m"#,
        &[
            concat!("~stafeto stafeto ", env!("CARGO_PKG_VERSION"), " "),
            r#"aarch64"#,
        ],
    ),
    // The shell starts with TERM in its environment: the variable the
    // command sets and the one it had are both there.
    (
        r#"env A=1 env | grep -c -e '^A=1$' -e '^TERM=xterm-256color$'"#,
        &[r#"=2"#],
    ),
    (
        r#"echo 3+4 | bc; printf 'a\nb\n' > /tmp/ed1; printf '1d\nw\nq\n' | ed -s /tmp/ed1; cat /tmp/ed1"#,
        &[r#"7"#, r#"b"#],
    ),
    (
        r#"echo hello | uuencode x | uudecode -o /tmp/uu; cat /tmp/uu"#,
        &[r#"hello"#],
    ),
    (
        r#"printf 'abc\000defgh\000' | strings; printf 'a 1\nb 2\nc 3\n' > /tmp/j1"#,
        &[r#"defgh"#],
    ),
    (
        r#"split -l 1 /tmp/j1 /tmp/sp_; ls /tmp | grep -c '^sp_'"#,
        &[r#"=3"#],
    ),
    (
        r#"realpath /tmp/../etc; printf '1\n2\n3\n' | tail -n 1; printf '1\n2\n3\n' | head -n 1"#,
        &[r#"/etc"#, r#"3"#, r#"1"#],
    ),
    (
        r#"printf 'a\nb\n' > /tmp/c1; printf 'b\nc\n' > /tmp/c2; comm -12 /tmp/c1 /tmp/c2; paste -d, /tmp/c1 /tmp/c2"#,
        &[r#"b"#, r#"a,b"#, r#"b,c"#],
    ),
    (
        r#"printf 'a\tb\n' | expand | wc -c; printf 'a       b\n' | unexpand -a | wc -c"#,
        &[r#"=10"#, r#"=4"#],
    ),
    (
        r#"chown user /tmp/t1; chgrp user /tmp/t1; ls -l /tmp/t1 | awk '{print $3,$4}'"#,
        &[r#"user user"#],
    ),
    (
        r#"mkfifo /tmp/ff; test -p /tmp/ff && echo fifo-ok; nohup echo nohup-ok > /tmp/nh 2>/dev/null; cat /tmp/nh"#,
        &[r#"fifo-ok"#, r#"nohup-ok"#],
    ),
    (
        r#"time true 2>&1 | grep -c real; kill -0 $$; echo kill:$?"#,
        &[r#"=1"#, r#"kill:0"#],
    ),
    (
        r#"tty; stty -a >/dev/null; echo stty:$?"#,
        &[r#"/dev/console"#, r#"stty:0"#],
    ),
    // The ready-made utilities BusyBox lacks: sbase's getconf, join
    // and pathchk, toybox's file and iconv, ncompress's compress.
    (
        r#"getconf PATH; getconf PAGESIZE"#,
        &[r#"/bin:/usr/bin"#, r#"4096"#],
    ),
    (
        r#"getconf ARG_MAX; getconf NGROUPS_MAX"#,
        &[r#"=131072"#, r#"=32"#],
    ),
    (r#"getconf PATH_MAX /"#, &[r#"=4096"#]),
    (
        r#"printf 'a 1\nb 2\n' > /tmp/jn1; printf 'a x\nb y\n' > /tmp/jn2; join /tmp/jn1 /tmp/jn2"#,
        &[r#"a 1 x"#, r#"b 2 y"#],
    ),
    (
        r#"pathchk -p /tmp/ok; echo pathchk-ok:$?; pathchk -p '/tmp/a b' 2>/dev/null; echo pathchk-bad:$?"#,
        &[r#"pathchk-ok:0"#, r#"pathchk-bad:1"#],
    ),
    (
        r#"file /etc /etc/motd"#,
        &[r#"~/etc: "#, r#"~/etc/motd: ASCII text"#],
    ),
    (
        r#"printf 'caf\303\251\n' | iconv -f UTF-8 -t ISO-8859-1 | od -An -tx1"#,
        &[r#"=63 61 66 e9 0a"#],
    ),
    (
        r#"echo hello > /tmp/cz; compress -f /tmp/cz; ls /tmp/cz.Z; head -c3 /tmp/cz.Z | od -An -tx1; compress -dc /tmp/cz.Z; zcat /tmp/cz.Z"#,
        &[r#"/tmp/cz.Z"#, r#"=1f 9d 8e"#, r#"hello"#, r#"hello"#],
    ),
    // The second wave: chimerautils' csplit, gencat, m4 and write,
    // nbase's pr, paxmirabilis' pax, util-linux's newgrp and ncurses' tput
    // and tabs.
    (
        r#"echo 'hello X, eval(6*7)' | m4 -DX=world"#,
        &[r#"hello world, 42"#],
    ),
    (
        r#"mkdir -p /tmp/px /tmp/px2; echo packed > /tmp/px/a; (cd /tmp/px; pax -w a > /tmp/px.tar); (cd /tmp/px2; pax -r -f /tmp/px.tar; cat a); pax -f /tmp/px.tar"#,
        &[r#"packed"#, r#"a"#],
    ),
    (
        r#"printf 'a\nb\nc\nd\n' > /tmp/cs; csplit -f /tmp/cs. /tmp/cs 3; cat /tmp/cs.01"#,
        &[r#"4"#, r#"4"#, r#"c"#, r#"d"#],
    ),
    (
        r#"printf 'one\ntwo\n' > /tmp/pr1; pr -t -n /tmp/pr1"#,
        &["=1\tone", "=2\ttwo"],
    ),
    (
        r#"printf '$set 1\n1 Hello catalog\n' > /tmp/m.msg; gencat /tmp/m.cat /tmp/m.msg; echo gencat:$?; od -An -tx1 /tmp/m.cat | head -1"#,
        &[
            r#"gencat:0"#,
            r#"=ff 88 ff 89 00 00 00 01 00 00 00 26 00 00 00 0c"#,
        ],
    ),
    (r#"id -g; newgrp -c 'id -g' user"#, &[r#"0"#, r#"100"#]),
    (
        r#"echo hello-write | write user; echo write:$?"#,
        &[r#"~Message from user@"#, r#"~hello-write"#, r#"write:0"#],
    ),
    (
        r#"tput colors; COLUMNS=100 tput cols; TERM=vt100 tput cols"#,
        &[r#"256"#, r#"100"#, r#"80"#],
    ),
    (r#"COLUMNS=40 tabs -8 | wc -c"#, &[r#"=55"#]),
    (
        r#"logname; /libexec/login-probe login"#,
        &[
            r#"user"#,
            r#"~login-probe: getlogin user"#,
            r#"~login-probe: getlogin_r 0 user"#,
            r#"login-probe: getlogin and getlogin_r agree: ok"#,
            r#"login-probe: getlogin_r with a buffer of 2 bytes gives ERANGE: ok"#,
            r#"login-probe: 0 failures"#,
        ],
    ),
    (
        r#"logger -t tagx hello-journal; /libexec/login-probe syslog"#,
        &[
            r#"~login-probe: setlogmask returned 255"#,
            r#"login-probe: syslog written"#,
        ],
    ),
    (
        r#"grep -c tagx /var/log/messages; grep -c hidden /var/log/messages; grep -c shown /var/log/messages"#,
        &[r#"=1"#, r#"=0"#, r#"=2"#],
    ),
    (
        r#"grep -c 'probe\[[0-9]*\]: shown 2' /var/log/messages; grep -c 'after-close 4' /var/log/messages"#,
        &[r#"=1"#, r#"=1"#],
    ),
    // The habits of ls, du and df (BusyBox's defconfig features, and the
    // /proc they read): names in order, the date of `ls -l`, no error of du
    // on /proc by an absolute or a relative path, df's file systems from
    // /proc/mounts.
    (
        r#"mkdir /tmp/lsd; touch /tmp/lsd/b /tmp/lsd/a /tmp/lsd/c; ls /tmp/lsd | tr '\n' ' '; echo; ls -r /tmp/lsd | tr '\n' ' '; echo"#,
        &[r#"=a b c"#, r#"=c b a"#],
    ),
    (
        r#"ls -l /tmp/lsd | awk 'NR>1 {print $NF}' | tr '\n' ' '; echo; ls -l /tmp/lsd/a | awk '{print NF}'; ls -lt /tmp/lsd | wc -l"#,
        &[r#"=a b c"#, r#"=9"#, r#"=4"#],
    ),
    (
        r#"cd /; du 2>&1 | grep -c '^du:'; du /proc 2>&1 | grep -c '^du:'; du -s /bin | awk '$2=="/bin" && $1>0 {print "du-s-ok"}'; du -sh /bin | awk '$1~/[MK]$/ {print "du-h-ok"}'"#,
        &[r#"=0"#, r#"=0"#, r#"du-s-ok"#, r#"du-h-ok"#],
    ),
    (
        r#"cd /proc; du -a . 2>&1 | grep -c '^du:'; cd /; du /etc/../proc 2>&1 | grep -c '^du:'; du -s /tmp /bin | wc -l"#,
        &[r#"=0"#, r#"=0"#, r#"=2"#],
    ),
    (
        r#"df >/dev/null 2>&1; echo df:$?; df | awk 'NR==2 {print $1, $NF}'; df -h | awk 'NR==2 {print $NF}'; df -k /tmp | awk 'NR==2 {print $6}'; head -1 /proc/mounts"#,
        &[
            r#"df:0"#,
            r#"ramfs /"#,
            r#"/"#,
            r#"/"#,
            r#"ramfs / ramfs rw 0 0"#,
        ],
    ),
    // /etc/mtab is a link into /proc, and reads through it give the mounts.
    (
        r#"readlink /etc/mtab; head -1 /etc/mtab"#,
        &[r#"/proc/mounts"#, r#"ramfs / ramfs rw 0 0"#],
    ),
    // An applet the shell runs itself leaves its state in the shared buffer
    // of BusyBox, and ps, forked by the shell, reads it: the shell image
    // forks ls and cat.
    (
        r#"ls / >/dev/null; cat -v /etc/passwd >/dev/null; ls /missing 2>/dev/null; ps -o comm | head -1; ps | head -1"#,
        &[r#"COMMAND"#, r#"~PID"#],
    ),
    (
        r#"/libexec/login-probe utmpx"#,
        &[
            r#"login-probe: entries at the start 0"#,
            r#"login-probe: 0 failures"#,
        ],
    ),
    // stafeto-design#631: crypt gives NULL, never a string that equals a
    // short password field; every account is locked in /etc/shadow; newgrp
    // refuses a user with a password of 1024 bytes.
    (
        r#"/libexec/crypt-probe crypt"#,
        &[
            r#"crypt-probe: a key of 257 to 1024 bytes against *, !, x, an empty field and a borrowed $6$ salt is refused: ok"#,
            r#"crypt-probe: $8$ with 10,000,000 iterations gives EINVAL: ok"#,
            r#"crypt-probe: $argon2 with 4 GiB of memory gives EINVAL: ok"#,
            r#"crypt-probe: $argon2 with 64 MiB of memory gives EINVAL: ok"#,
            r#"crypt-probe: $2a$, $2b$, $2x$ and $2y$ give EINVAL: ok"#,
            r#"crypt-probe: $7$ with the default cost of scrypt hashes or gives ENOMEM: ok"#,
            r#"crypt-probe: $argon2id of a password verifies: ok"#,
            r#"crypt-probe: 0 failures"#,
        ],
    ),
    (
        r#"/libexec/crypt-probe accounts"#,
        &[
            r#"crypt-probe: every entry of /etc/shadow is locked with !: ok"#,
            r#"crypt-probe: a prefix of an account name finds nothing with getpwnam, getgrnam and getspnam: ok"#,
            r#"crypt-probe: a prefix of a group name finds nothing with getpwnam, getgrnam and getspnam: ok"#,
            r#"crypt-probe: the empty name finds nothing: ok"#,
            r#"crypt-probe: 0 failures"#,
        ],
    ),
    (
        r#"/libexec/crypt-probe newgrp"#,
        &[
            r#"crypt-probe: newgrp as user refuses a password of 1024 bytes: ok"#,
            r#"crypt-probe: 0 failures"#,
        ],
    ),
];
