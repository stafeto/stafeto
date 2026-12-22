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
    for node in tree["inner"]:
        kind = node["kind"]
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
    return enums, records, typedefs, functions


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
    enums_m, records_m, typedefs_m, functions_m = declarations(musl_dirs, good_m)
    _, _, _, functions_r = declarations(relibc_dirs, good_r)

    rows = []  # (label, expression)
    names = sorted(set(mm) | enums_m)
    names = [n for n in names if not n.startswith("__") and not re.match(r"_[A-Z]+_H$", n)]
    for name in names:
        rows += [(name, name), (name + " size", f"sizeof(({name}))"),
                 (name + " signed", f"((__typeof__({name}))-1 < 0)")]
    for record, fields in sorted(records_m.items()):
        rows += [(f"sizeof {record}", f"sizeof({record})"), (f"alignof {record}", f"_Alignof({record})")]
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
        if name.startswith("__"):
            continue
        if name not in functions_r:
            missing.append(f"fn {name}")
        elif normal(prototype) != normal(functions_r[name]):
            diffs.append([f"fn {name}", functions_r[name], prototype])
    for h in musl_only:
        missing.append(f"header {h}")
    print(f"rows\t{len(rows) + len(functions_m)}")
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
