#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Compare the headers of relibc with those of musl 1.2.5 for aarch64.

`cargo xtask abi` runs this and judges the answer against tools/musl-abi-allow.txt
and tools/musl-abi-missing.txt. Every row comes from musl's headers: each header that
both trees have is included in one translation unit per tree, and from musl's
declarations the script derives

  - every object-like macro and enumerator, with its value, size and signedness,
  - every structure and union (size, alignment) and each named member (offset, size,
    signedness),
  - every typedef (size, alignment, signedness),
  - every function (its prototype with the typedefs kept, spaces and `restrict` removed).

The same expression is compiled against relibc's headers, and a row that does not compile
there is `absent`. Nothing runs: the values are read from a data section.

usage: musl-abi-check.py RELIBC_INCLUDE[:MORE...] MUSL_INCLUDE WORKDIR
prints tab-separated lines: `rows N`, `alone HEADER` (a header that musl includes alone and relibc does not), `conflict TREE HEADER` (a header that one tree cannot
include after the others), `diff LABEL RELIBC MUSL` and `missing LABEL` (a name of musl that
relibc lacks, a header too).
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
if not os.path.exists(CLANG):
    CLANG = "clang"
OBJCOPY = CLANG.replace("clang", "llvm-objcopy")
RESOURCE = subprocess.check_output([CLANG, "-print-resource-dir"], text=True).strip() + "/include"
ABSENT = 0x5A5A5A5A5A5A5A5A

# Headers of musl that are no part of the interface a program of stafeto includes, or that
# only a kernel build needs.
SKIP = {"tgmath.h", "sys/soundcard.h", "sys/kd.h", "sys/vt.h", "sys/io.h", "sys/reg.h",
        "scsi/scsi.h", "scsi/scsi_ioctl.h", "scsi/sg.h"}


def headers(root):
    found = []
    for directory, _, files in os.walk(root):
        for name in files:
            if name.endswith(".h"):
                found.append(os.path.relpath(os.path.join(directory, name), root))
    return found


def run(dirs, source, extra):
    command = [CLANG, "--target=aarch64-linux-gnu", "-nostdinc", "-fno-builtin", "-std=gnu11",
               "-w", "-ferror-limit=0", "-fno-pic"]
    for directory in dirs:
        command += ["-isystem", directory]
    command += ["-isystem", RESOURCE, *extra, "-"]
    return subprocess.run(command, input=source, capture_output=True, text=True)


# The members of siginfo_t that musl names with a macro.
SIGINFO = ["si_signo", "si_errno", "si_code", "si_pid", "si_uid", "si_value", "si_int", "si_ptr",
           "si_addr", "si_status", "si_band", "si_timerid", "si_overrun", "si_lower", "si_upper",
           "si_pkey", "si_call_addr", "si_syscall", "si_arch", "si_addr_lsb"]
# The statuses wait reports: exits, signals, a core dump, a stop, a continue.
STATUSES = ["0", "0x100", "0xff00", "0x1", "0x0b", "0x8b", "0x40", "0x137f", "0xffff"]
MODES = ["0", "0100000", "040000", "020000", "060000", "010000", "0120000", "0140000"]
# Function-like macros that fold to a constant: (macro, arguments).
CALLS = ([(m, STATUSES) for m in ("WEXITSTATUS", "WIFEXITED", "WIFSIGNALED", "WTERMSIG", "WIFSTOPPED",
                                   "WSTOPSIG", "WCOREDUMP", "WIFCONTINUED")]
         + [(m, MODES) for m in ("S_ISREG", "S_ISDIR", "S_ISCHR", "S_ISBLK", "S_ISFIFO", "S_ISLNK",
                                  "S_ISSOCK")]
         + [("major", ["0x1234567890abcdefULL", "0x0102"]), ("minor", ["0x1234567890abcdefULL", "0x0102"]),
            ("makedev", ["0x12345, 0x6789a", "1, 2"]), ("CMSG_ALIGN", ["1", "9"]),
            ("CMSG_SPACE", ["0", "5", "16"]), ("CMSG_LEN", ["0", "5", "16"])])
# Function-like macros whose expansion is compared as text (they use objects).
EXPANDED = ["FD_ZERO(s)", "FD_SET(d,s)", "FD_CLR(d,s)", "FD_ISSET(d,s)", "CMSG_DATA(c)",
            "CMSG_FIRSTHDR(m)", "CMSG_NXTHDR(m,c)", "va_arg(ap,int)", "offsetof(T,m)",
            "assert(x)", "errno", "stdin", "stdout", "stderr", "getc(f)"]
# Initialisers of static objects: (macro, type), compared by their bytes.
INITIALISERS = [("PTHREAD_MUTEX_INITIALIZER", "pthread_mutex_t"),
                ("PTHREAD_COND_INITIALIZER", "pthread_cond_t"),
                ("PTHREAD_RWLOCK_INITIALIZER", "pthread_rwlock_t"),
                ("PTHREAD_ONCE_INIT", "pthread_once_t"),
                ("IN6ADDR_ANY_INIT", "struct in6_addr"),
                ("IN6ADDR_LOOPBACK_INIT", "struct in6_addr")]

PRELUDE = "#define _GNU_SOURCE 1\n#define _ALL_SOURCE 1\n"


def source_of(good):
    return PRELUDE + "".join(f"#include <{h}>\n" for h in good)


def usable(dirs, wanted):
    """The headers of `wanted` that one translation unit can include one after the other."""
    good, conflicts = [], []
    for header in wanted:
        if not any(os.path.exists(os.path.join(d, header)) for d in dirs):
            continue
        attempt = run(dirs, source_of(good + [header]), ["-x", "c", "-fsyntax-only"])
        if attempt.returncode == 0:
            good.append(header)
        else:
            conflicts.append(header)
    return good, conflicts


def macros(dirs, good):
    text = run(dirs, source_of(good), ["-x", "c", "-dM", "-E"]).stdout
    found = {}
    for line in text.split("\n"):
        m = re.match(r"#define (\w+) (.+)$", line)
        if m:
            found[m[1]] = m[2]
    return found


def declarations(dirs, good):
    attempt = run(dirs, source_of(good), ["-x", "c", "-Xclang", "-ast-dump=json", "-fsyntax-only"])
    tree = json.loads(attempt.stdout)
    enums, records, typedefs, functions = set(), {}, {}, {}
    variables = {}
    anonymous = {}
    for node in tree["inner"]:
        kind = node["kind"]
        if kind == "VarDecl" and node.get("storageClass") == "extern" and not node["name"].startswith("__"):
            variables[node["name"]] = node["type"]["qualType"]
        if kind == "TypedefDecl":
            # A structure with no tag has the name of its typedef.
            for inner in node.get("inner", []):
                owned = inner.get("ownedTagDecl", {}).get("id") or inner.get("decl", {}).get("id")
                if owned in anonymous:
                    records[node["name"]] = anonymous[owned]
        if kind == "RecordDecl" and node.get("completeDefinition") and not node.get("name"):
            anonymous[node["id"]] = [
                c.get("name") for c in node.get("inner", []) if c["kind"] == "FieldDecl"]
        if kind == "EnumDecl":
            for constant in node.get("inner", []):
                if constant["kind"] == "EnumConstantDecl":
                    enums.add(constant["name"])
        elif kind == "TypedefDecl":
            typedefs[node["name"]] = node["type"]
        elif kind == "FunctionDecl":
            functions[node["name"]] = node["type"]["qualType"]
        elif kind == "RecordDecl" and node.get("completeDefinition") and node.get("name"):
            records[node["tagUsed"] + " " + node["name"]] = [
                c.get("name") for c in node.get("inner", []) if c["kind"] == "FieldDecl"]
    return enums, records, typedefs, functions, variables


def evaluate(dirs, good, expressions, work, tag):
    """The value of every expression (None where it does not compile)."""
    absent = set()
    obj = Path(work) / f"{tag}.o"
    binary = Path(work) / f"{tag}.bin"
    for _ in range(16):
        text = source_of(good) + '__attribute__((section("abi_rows"),used)) const long long t[]={\n'
        first = text.count("\n") + 1
        for i, expression in enumerate(expressions):
            text += (f"{ABSENT}LL" if i in absent else f"(long long)({expression})") + ",\n"
        text += "};\n"
        attempt = run(dirs, text, ["-x", "c", "-c", "-o", str(obj)])
        if attempt.returncode == 0:
            break
        new = {int(m) - first for m in re.findall(r"<stdin>:(\d+):\d+: error", attempt.stderr)}
        if new <= absent:
            sys.exit(attempt.stderr[:3000])
        absent |= new
    else:
        sys.exit("musl-abi-check: the rows do not settle")
    subprocess.check_call([OBJCOPY, "--dump-section", f"abi_rows={binary}", str(obj)])
    data = binary.read_bytes()
    out = []
    for i in range(len(expressions)):
        value = int.from_bytes(data[8 * i:8 * i + 8], "little", signed=True)
        out.append(None if i in absent or value == ABSENT else value)
    return out


def expansions(dirs, good, names):
    """The text each name expands to, adjacent string literals joined, spaces removed."""
    text = source_of(good) + "".join(f"@@{i}@@ {n}\n" for i, n in enumerate(names))
    out = run(dirs, text, ["-x", "c", "-E", "-P"]).stdout
    found = {}
    for line in out.split("\n"):
        m = re.match(r"@@(\d+)@@ (.*)$", line)
        if m:
            body = re.sub(r'"\s*"', "", m[2])
            body = re.sub(r"\s+", "", body)
            if re.fullmatch(r'"[^"]*"', body):
                # The bytes of a literal: \177 and \x7f are one byte.
                body = '"' + body[1:-1].encode().decode("unicode_escape").encode("latin-1").decode("latin-1").encode("unicode_escape").decode() + '"'
            # The file and the line of the call are no part of the macro.
            body = re.sub(r'"<stdin>",\d+', "FILE,LINE", body)
            found[names[int(m[1])]] = body
    return found


def initialiser_bytes(dirs, good, work, tag):
    """The bytes of each static object the macros of INITIALISERS make (None: it does not compile)."""
    found = {}
    for macro, ctype in INITIALISERS:
        obj = Path(work) / f"{tag}-init.o"
        binary = Path(work) / f"{tag}-init.bin"
        text = source_of(good) + (f'__attribute__((section("abi_init"),used)) const {ctype} v = {macro};\n')
        if run(dirs, text, ["-x", "c", "-c", "-o", str(obj)]).returncode != 0:
            found[macro] = None
            continue
        subprocess.check_call([OBJCOPY, "--dump-section", f"abi_init={binary}", str(obj)])
        found[macro] = binary.read_bytes().hex()
    return found


def coarse(labels):
    """The names that are absent, one for a constant, a type, a structure or a member: the
    rows of a structure that is absent are one entry, and so are the three rows of a name."""
    names = set()
    for label in labels:
        m = re.fullmatch(r"(sizeof|alignof|signed) (.+)", label)
        if m:
            names.add(("type " + m[2]) if not m[2].startswith(("struct ", "union ")) else m[2])
            continue
        label = re.sub(r" (size|signed|off)$", "", label)
        names.add(label)
    records = {n for n in names if re.fullmatch(r"(struct|union) \w+", n)}
    return {n for n in names if not ((("." in n) and n.split(".")[0] in records))}


def normal(prototype):
    return re.sub(r"\brestrict\b|\b_Noreturn\b|__attribute__\(\(.*?\)\)|\s+", "", prototype)


def main():
    relibc_dirs = sys.argv[1].split(":")
    musl_dirs = [sys.argv[2]]
    work = sys.argv[3]
    os.makedirs(work, exist_ok=True)
    wanted = sorted(h for h in headers(musl_dirs[0])
                    if not h.startswith("bits/") and h not in SKIP)
    good_m, conflict_m = usable(musl_dirs, wanted)
    good_r, conflict_r = usable(relibc_dirs, wanted)
    # A header must stand alone as it does in musl: one include and nothing before it.
    alone = []
    for h in good_m:
        if h in good_r and run(musl_dirs, PRELUDE + f"#include <{h}>\n", ["-x", "c", "-fsyntax-only"]).returncode == 0:
            if run(relibc_dirs, PRELUDE + f"#include <{h}>\n", ["-x", "c", "-fsyntax-only"]).returncode != 0:
                alone.append(h)
    musl_only = [h for h in wanted if h not in good_r and h not in conflict_r]

    mm = macros(musl_dirs, good_m)
    enums_m, records_m, typedefs_m, functions_m, variables_m = declarations(musl_dirs, good_m)
    _, _, _, functions_r, variables_r = declarations(relibc_dirs, good_r)

    rows = []  # (label, expression)
    names = sorted(set(mm) | enums_m)
    names = [n for n in names if not n.startswith("__") and not re.match(r"_[A-Z]+_H$", n)]
    for name in names:
        rows += [(name, name), (name + " size", f"sizeof(({name}))"),
                 (name + " signed", f"((__typeof__({name}))-1 < 0)")]
    # Floating-point constants: the class of the type (float, double, long double) and the bits
    # of the value, which an integer conversion would hide (DBL_EPSILON as 0.25).
    for name in names:
        body = mm.get(name, "")
        if re.fullmatch(r"\(?-?(\d+\.\d*|\.\d+|\d+[eE][-+]?\d+|0x[0-9a-fA-F.]+p[-+]?\d+)([eE][-+]?\d+)?[fFlL]?\)?", body.strip()):
            rows += [(name + " kind", f"_Generic(({name}), float: 1, double: 2, long double: 3, default: 0)"),
                     (name + " bits", f"(long long)__builtin_bit_cast(unsigned __int128, (long double)({name}))"),
                     (name + " bits high",
                      f"(long long)(__builtin_bit_cast(unsigned __int128, (long double)({name})) >> 64)")]
    for record, fields in sorted(records_m.items()):
        rows += [(f"sizeof {record}", f"sizeof({record})"), (f"alignof {record}", f"_Alignof({record})")]
        if record == "siginfo_t":
            continue
        for field in fields:
            if field and (not field.startswith("__") or field == "__reserved"):
                rows += [(f"{record}.{field} off", f"__builtin_offsetof({record},{field})"),
                         (f"{record}.{field} size", f"sizeof((({record}*)0)->{field})"),
                         (f"{record}.{field} signed", f"((__typeof__((({record}*)0)->{field}))-1 < 0)")]
    for typedef in sorted(typedefs_m):
        if typedef.startswith("__"):
            continue
        rows += [(f"sizeof {typedef}", f"sizeof({typedef})"), (f"alignof {typedef}", f"_Alignof({typedef})"),
                 (f"signed {typedef}", f"(({typedef})-1 < 0)")]
    # siginfo_t: its members sit behind macros and unions, so a written list of the expressions.
    for field in SIGINFO:
        rows += [(f"siginfo_t.{field} off", f"__builtin_offsetof(siginfo_t,{field})"),
                 (f"siginfo_t.{field} size", f"sizeof((({'siginfo_t'}*)0)->{field})")]
    # Function-like macros that fold to a number, called with the arguments of CALLS.
    for macro, arguments in CALLS:
        for argument in arguments:
            rows.append((f"{macro}({argument})", f"{macro}({argument})"))
    # Values that only a use shows: the initialisers of the IPv6 addresses.
    rows += [("IN6ADDR_LOOPBACK_INIT s6_addr[15]",
              "((struct in6_addr)IN6ADDR_LOOPBACK_INIT).s6_addr[15]"),
             ("IN6ADDR_LOOPBACK_INIT s6_addr[0]",
              "((struct in6_addr)IN6ADDR_LOOPBACK_INIT).s6_addr[0]")]
    # The context of a signal: musl's struct sigcontext is reached through its typedef.
    for field in ("fault_address", "regs", "sp", "pc", "pstate", "__reserved"):
        rows += [(f"mcontext_t.{field} off", f"__builtin_offsetof(mcontext_t,{field})")]
    labels = [label for label, _ in rows]
    expressions = [expression for _, expression in rows]
    a = evaluate(musl_dirs, good_m, expressions, work, "musl")
    b = evaluate(relibc_dirs, good_r, expressions, work, "relibc")

    diffs, missing = [], []
    for label, x, y in zip(labels, a, b):
        if x is None:
            continue
        if y is None:
            missing.append(label)
        elif x != y:
            diffs.append([label, str(y), str(x)])
    for name, prototype in sorted(functions_m.items()):
        if name not in functions_r:
            missing.append(f"fn {name}")
        elif normal(prototype) != normal(functions_r[name]):
            diffs.append([f"fn {name}", functions_r[name], prototype])
    for name, ctype in sorted(variables_m.items()):
        if name not in variables_r:
            missing.append(f"var {name}")
        elif normal(ctype) != normal(variables_r[name]):
            diffs.append([f"var {name}", variables_r[name], ctype])
    # String macros are compared by their bytes: the object-like macros of musl that expand to
    # a literal, and the function-like macros of EXPANDED by the text of their expansion.
    literal = sorted(n for n in names if '"' in mm.get(n, ""))
    calls = [c.split("(")[0] if "(" not in c or c.startswith(("errno", "std")) else c for c in EXPANDED]
    wanted_names = literal + calls
    xm = expansions(musl_dirs, good_m, wanted_names)
    xr = expansions(relibc_dirs, good_r, wanted_names)
    for name in wanted_names:
        if name in xm and xm[name] != xr.get(name) and xr.get(name) != name:
            diffs.append([f"{name} expansion", xr.get(name, ""), xm[name]])
    im = initialiser_bytes(musl_dirs, good_m, work, "musl")
    ir = initialiser_bytes(relibc_dirs, good_r, work, "relibc")
    for macro, _ in INITIALISERS:
        if im[macro] is not None and im[macro] != ir[macro]:
            diffs.append([f"{macro} bytes", str(ir[macro]), str(im[macro])])
    for h in musl_only:
        missing.append(f"header {h}")
    print(f"rows\t{len(rows) + len(functions_m)}")
    for name in sorted(functions_r):
        print(f"declared\t{name}")
    for h in alone:
        print(f"alone\t{h}")
    for h in conflict_m:
        print(f"conflict\tmusl\t{h}")
    for h in conflict_r:
        print(f"conflict\trelibc\t{h}")
    for label, x, y in diffs:
        print(f"diff\t{label}\t{x}\t{y}")
    for label in sorted(coarse(missing)):
        print(f"missing\t{label}")


main()
