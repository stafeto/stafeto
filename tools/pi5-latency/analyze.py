#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#
# The tables of the comparison of stafeto with Linux on a board: reads run1..runN of a raw directory
# (stafeto/wake-*.txt, linux/rec-*.txt, linux/load.txt) and prints, for each side and phase, the median
# and the range over the runs of p50, p99, p99.9, p99.99 and the maximum, the rounds a second of the load,
# and the phase of the wake-ups later than 200 us in the 250 ms period.
# usage: analyze.py RAWDIR
import os,re,sys,statistics,collections
R=sys.argv[1]
def parse(path):
    kv={};hist=[];inh=False;big=[];late=[]
    for l in open(path):
        l=l.strip()
        if not l: continue
        if inh:
            a,b=l.split(); hist.append((int(a),int(b)))
        else:
            k,_,v=l.partition('=')
            if k=='big_at': t,us=v.split(); big.append((float(t),int(us)))
            elif k=='hist': inh=True
            else: kv[k]=v
    return kv,hist,big
def pct(kv,hist,p):
    over=int(kv.get('over_10ms',0)); n=sum(c for _,c in hist)+over
    rank=max(1,min(n,int(-(-n*p//100))))
    seen=0
    for us,c in hist:
        seen+=c
        if seen>=rank: return us
    return 10000
def stats(path):
    kv,hist,big=parse(path)
    n=sum(c for _,c in hist)+int(kv.get('over_10ms',0))
    return dict(n=n,max=int(kv['max_ns'])/1000,p99=pct(kv,hist,99),p999=pct(kv,hist,99.9),p9999=pct(kv,hist,99.99),p50=pct(kv,hist,50),
                mean=int(kv['sum_ns'])/max(1,int(kv['n']))/1000,missed=int(kv.get('missed',0)),big=big,kv=kv)
runs=sorted(d for d in os.listdir(R) if d.startswith('run'))
cells={}
for r in runs:
    for side,phases in (('stafeto',['idle','hostile','high-idle','high-hostile']),('linux',['idle','hostile'])):
        for ph in phases:
            f=os.path.join(R,r,side,('wake-%s.txt'%ph) if side=='stafeto' else ('rec-%s.txt'%ph))
            if os.path.exists(f):
                cells.setdefault((side,ph),{})[r]=stats(f)
def med(v): return statistics.median(v)
print('| side | phase | runs | metric | median | min | max | per run |')
for (side,ph),d in sorted(cells.items()):
    for m in ('p50','p99','p999','p9999','max'):
        v=[d[r][m] for r in sorted(d)]
        print(f'| {side} | {ph} | {len(v)} | {m} | {med(v):g} | {min(v):g} | {max(v):g} | {" ".join(f"{x:g}" for x in v)} |')
print()
# rounds per second
for r in runs:
    for ph in ('hostile','high-hostile'):
        f=os.path.join(R,r,'stafeto','wake-%s.txt'%ph)
        if os.path.exists(f):
            kv=stats(f)['kv']; print(r,'stafeto',ph,'hog/s',int(kv['hog_rounds'])/300,'churn/s',int(kv['churn_rounds'])/300,'failed',kv.get('churn_failed'),'mhz',kv.get('cpu_mhz_under_load'))
    f=os.path.join(R,r,'linux','load.txt')
    if os.path.exists(f):
        kv=dict(l.strip().split('=') for l in open(f) if '=' in l)
        t0=float(open(os.path.join(R,r,'linux','load-start.txt')).read()); t1=float(open(os.path.join(R,r,'linux','load-stop.txt')).read())
        print(r,'linux hostile hog/s',int(kv['hog_rounds'])/(t1-t0),'churn/s',int(kv['churn_rounds'])/(t1-t0),'failed',kv['churn_failed'],'secs',round(t1-t0,1),
              'mhz',stats(os.path.join(R,r,'linux','rec-hostile.txt'))['kv'].get('cpu_mhz_under_load'))
print()
for (side,ph),d in sorted(cells.items()):
    for r in sorted(d):
        big=d[r]['big']
        if big:
            mod250=collections.Counter(round(t%250) for t,_ in big)
            print(side,ph,r,'big',len(big),'of',d[r]['kv'].get('big_n'),'max',max(u for _,u in big),'phase mod 250ms',dict(mod250.most_common(3)))
