#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# The check of a pair of runs at an equal fixed rate of the load: the rounds a second on each CPU
# that the stafeto record of the hostile phase and the Linux load report, the missed deadlines,
# and the verdict. A run is invalid when the achieved rates of the two sides differ by more than
# 2 percent (for the hog or for the churn), or when a side achieved less than 98 percent of its
# target.
#
# usage: paced_check.py STAFETO_RECORD LINUX_LOAD_TXT
import sys

LIMIT = 2.0


def keys(path):
    out = {}
    for line in open(path):
        k, _, v = line.strip().partition("=")
        if v and not line.startswith("hist"):
            out.setdefault(k, v)
    return out


s = keys(sys.argv[1])
l = keys(sys.argv[2])
cpus = int(s.get("cpus", "4"))
secs = int(s["elapsed_ns"]) / 1e9
st = {
    "hog": int(s["hog_rounds"]) / cpus / secs,
    "churn": int(s["churn_rounds"]) / cpus / secs,
}
li = {"hog": float(l["hog_rate_per_cpu"]), "churn": float(l["churn_rate_per_cpu"])}
target = {"hog": float(s.get("hog_hz_target", 0)), "churn": float(s.get("churn_hz_target", 0))}
miss = {
    "stafeto": (int(s.get("hog_missed", 0)), int(s.get("churn_missed", 0))),
    "linux": (int(l.get("hog_missed", 0)), int(l.get("churn_missed", 0))),
}
ok = True
for k in ("hog", "churn"):
    diff = abs(st[k] - li[k]) / li[k] * 100
    short = [
        name
        for name, v in (("stafeto", st[k]), ("linux", li[k]))
        if target[k] and v < 0.98 * target[k]
    ]
    bad = diff > LIMIT or bool(short)
    ok &= not bad
    print(
        f"{k}: target {target[k]:g}/s per CPU, stafeto {st[k]:.2f}, linux {li[k]:.2f}, "
        f"difference {diff:.2f} %" + (f", below 98 % of the target: {short}" if short else "")
    )
print(f"missed deadlines: stafeto hog {miss['stafeto'][0]} churn {miss['stafeto'][1]}; "
      f"linux hog {miss['linux'][0]} churn {miss['linux'][1]}")
print("failed churn rounds: stafeto", s.get("churn_failed"), "linux", l.get("churn_failed"))
print("VALID" if ok else "INVALID")
sys.exit(0 if ok else 1)
