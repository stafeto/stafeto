// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Server-side intervals on one CPU. Time shared by concurrent requests
//! counts once for each affected request in the latency totals.

use super::*;
use std::cmp::Reverse;
use trace::timeline::HALF_RATE;

#[derive(Clone, Copy, Debug)]
struct Span {
    start: u64,
    end: u64,
    key: u32,
    open: bool,
    sampled: bool,
}

fn requests(events: &[Ev], cut: u64) -> Vec<Span> {
    let mut pending = HashMap::new();
    let mut spans = Vec::new();
    for e in events {
        match e.id {
            N_RX => {
                // Discard repeated RX keys (ambiguous retransmission).
                pending
                    .entry(e.key)
                    .and_modify(|v| *v = None)
                    .or_insert(Some(e.t));
            }
            N_TX_SUBMIT => {
                if let Some(Some(start)) = pending.remove(&e.key)
                    && start <= e.t
                {
                    spans.push(Span {
                        start,
                        end: e.t,
                        key: e.key,
                        open: false,
                        sampled: false,
                    });
                }
            }
            _ => {}
        }
    }
    if !cfg!(feature = "break-tail-open") {
        for (key, start) in pending {
            if let Some(start) = start {
                spans.push(Span {
                    start,
                    end: cut,
                    key,
                    open: true,
                    sampled: false,
                });
            }
        }
    }
    spans.sort_by_key(|r| (Reverse(r.end - r.start), r.start, r.key));
    spans
}

fn passes(events: &[Ev]) -> Vec<Span> {
    let mut open = None;
    let mut spans = Vec::new();
    for e in events {
        match e.id {
            BEGIN => open = Some(e.t),
            END => {
                if let Some(start) = open.take() {
                    spans.push(Span {
                        start,
                        end: e.t,
                        key: 0,
                        open: false,
                        sampled: false,
                    });
                }
            }
            BUDGET if !cfg!(feature = "break-tail-budget") => {
                if let Some(pass) = spans.last_mut() {
                    pass.key = e.key;
                    pass.sampled = true;
                }
            }
            _ => {}
        }
    }
    spans
}

fn shares(
    r: Span,
    passes: &[Span],
    kernel: &[Kev],
    names: &[(u32, String)],
) -> BTreeMap<String, u64> {
    let mut edges = vec![r.start, r.end];
    for t in passes
        .iter()
        .flat_map(|p| [p.start, p.end])
        .chain(kernel.iter().map(|k| k.t))
    {
        if r.start < t && t < r.end {
            edges.push(t);
        }
    }
    edges.sort_unstable();
    edges.dedup();
    let mut sums = BTreeMap::new();
    let state = |at| {
        kernel
            .iter()
            .rev()
            .find(|k| k.t <= at && matches!(k.point, K_RUN | K_WFI | K_IRQ | K_SGI_GOT))
    };
    for pair in edges.windows(2) {
        let t = pair[0];
        let pass = passes.iter().find(|p| p.start <= t && t < p.end);
        let current = state(t);
        let label = match current {
            Some(k) if k.point == K_WFI && k.key == 0 => {
                if !cfg!(feature = "break-tail-timer")
                    && kernel
                        .iter()
                        .find(|x| x.t > k.t && matches!(x.point, K_IRQ | K_RUN | K_SGI_GOT))
                        .is_some_and(|x| x.point == K_IRQ && x.key == TIMER_LINE)
                {
                    "timer wait (WFI)".into()
                } else {
                    "idle (WFI)".into()
                }
            }
            Some(k) if k.point != K_RUN => "kernel/dispatch gap".into(),
            Some(k)
                if let Some(p) = pass
                    && !cfg!(feature = "break-tail-switch")
                    && state(p.start).is_some_and(|s| s.point == K_RUN && s.key == k.key) =>
            {
                if p.key & 1 != 0 {
                    "switch pass with budget overrun".into()
                } else if p.key != 0 {
                    "switch pass with depleted budget".into()
                } else {
                    "switch pass".into()
                }
            }
            Some(k) => names
                .iter()
                .find(|(id, _)| *id == k.key)
                .map_or_else(|| format!("thread {}", k.key), |(_, s)| s.clone()),
            None => "unknown (left boundary)".into(),
        };
        *sums.entry(label).or_default() += pair[1] - t;
    }
    sums
}

fn rate_check(rx: usize, ticks: u64, hz: u64, rate: u32) -> Result<f64, String> {
    let observed = rx as f64 * hz as f64 / ticks as f64;
    let expected = f64::from(rate) * ticks as f64 / hz as f64;
    // Allow a cohort of 64 connections at either boundary and 5% drift.
    let allowance = (128.0 + 0.05 * expected).min(0.30 * expected);
    if rx < 32 || !observed.is_finite() || (rx as f64 - expected).abs() > allowance {
        return Err(format!(
            "tail: {rx} HTTP RX at {observed:.1}/s, expected {expected:.1} +/-{allowance:.1} arrivals at {rate}/s, minimum 32"
        ));
    }
    Ok(observed)
}

pub(crate) fn analyse(
    data: &[u8],
    rate: u32,
    names: &[(u32, String)],
) -> Result<(String, Vec<u8>), String> {
    let mut trace = Trace::default();
    let log = trace.read_timeline("", data, None)?;
    let hz = frequency(&log)?;
    if kernel_given(&log).len() != 1 {
        return Err("tail requires one CPU".into());
    }
    let cut = u64::from_le_bytes(data[24..32].try_into().unwrap());
    let (mut user, _) = parse(&log);
    user.retain(|e| e.id != 0);
    let kernel = parse_kernel(&log);
    let first = user
        .iter()
        .map(|e| e.t)
        .chain(kernel.iter().map(|k| k.t))
        .min()
        .ok_or("empty timeline")?;
    user.retain(|e| e.label == "netd-switch");
    let start = user.first().ok_or("missing switch stream")?.t;
    let rx = user.iter().filter(|e| e.id == N_RX).count();
    let spans = requests(&user, cut);
    let complete = spans.iter().filter(|r| !r.open).count();
    let count = |id| user.iter().filter(|e| e.id == id).count();
    let seconds = (cut - start) as f64 / hz as f64;
    let coverage = format!(
        "switch {:.3} ms: RX {rx}, TX {}, BEGIN {}, END {}, BUDGET {}, complete {complete}, open {}, kernel {}",
        seconds * 1000.0,
        count(N_TX_SUBMIT),
        count(BEGIN),
        count(END),
        count(BUDGET),
        spans.len() - complete,
        kernel.len()
    );
    let observed = rate_check(rx, cut - start, hz, rate).map_err(|e| format!("{coverage}; {e}"))?;
    let minimum = match rate {
        HALF_RATE | trace::timeline::PROBE_RATE => 800,
        _ => 20,
    };
    if complete < minimum || seconds * f64::from(rate) < minimum as f64 {
        return Err(format!(
            "{coverage}; need {minimum} complete requests and at least {minimum} scheduled intervals"
        ));
    }
    let passes = passes(&user);
    let n = spans.len().div_ceil(100);
    if rate == trace::timeline::PROBE_RATE {
        let injected = spans[..n]
            .iter()
            .find(|r| r.key == u32::MAX)
            .ok_or("forced request outside slowest 1%")?;
        let ticks = shares(*injected, &passes, &kernel, names)
            .get("switch pass")
            .copied()
            .unwrap_or(0);
        if ticks < hz / 1000 {
            return Err("forced request lacks a millisecond of switch time".into());
        }
    }
    let mut report = format!(
        "{coverage}\nServer RX to first TX submission; HTTP RX {observed:.1}/s; {complete} complete, {} open (lower bounds at cut), {} unmatched or ambiguous; slowest {n} (ceil 1%)\n",
        spans.len() - complete,
        rx - spans.len()
    );
    trace.log("", &log)?;
    let us = |ticks: u64| ticks as f64 * 1e6 / hz as f64;
    let ns = |t: u64| (u128::from(t - first) * 1_000_000_000 / u128::from(hz)) as u64;
    let mut sums = BTreeMap::<String, u128>::new();
    for (i, &r) in spans.iter().take(n).enumerate() {
        let lane = trace.track(format!("Tail request {}", i + 1), false);
        let bound = if r.open { "open >= " } else { "" };
        let label = format!("key {:08x} {bound}{:.2} us", r.key, us(r.end - r.start));
        trace.begin(ns(r.start), lane, label.clone());
        trace.end(ns(r.end), lane);
        write!(report, "{label} at +{:.2} us:", us(r.start - start)).unwrap();
        for (name, ticks) in shares(r, &passes, &kernel, names) {
            write!(report, " {name}={:.2}us;", us(ticks)).unwrap();
            *sums.entry(name).or_default() += u128::from(ticks);
        }
        report.push('\n');
    }
    let total = sums.values().sum::<u128>();
    if total == 0 {
        return Err("tail is below clock resolution".into());
    }
    let mut ranked: Vec<_> = sums.into_iter().collect();
    ranked.sort_by_key(|(_, ticks)| Reverse(*ticks));
    report.push_str(
        "share    summed_us  observed interval (overlap across requests counts per request)\n",
    );
    for (name, ticks) in ranked {
        writeln!(
            report,
            "{:5.1}% {:11.2}  {name}",
            100.0 * ticks as f64 / total as f64,
            ticks as f64 * 1e6 / hz as f64
        )
        .unwrap();
    }
    let relevant: Vec<_> = passes
        .iter()
        .filter(|p| {
            spans[..n]
                .iter()
                .any(|r| p.start < r.end && r.start < p.end)
        })
        .collect();
    let unmarked = relevant.iter().filter(|p| !p.sampled).count();
    writeln!(report, "Budget: {unmarked}/{} distinct completed passes overlapping slow requests lack a sample marker (older records omit clean samples).", relevant.len()).unwrap();
    report.push_str("RUN residency includes unmarked kernel work; budget flags sample one pass in 17. No client clock join.\n");
    trace.events.sort_by_key(|e| e.ns);
    Ok((report, trace.encode()))
}

pub(crate) fn command(args: &[String]) -> Result<(), String> {
    let usage = "net-trace tail FILE.tl [-o OUT.pftrace] [--worker ID] [--datafs ID] [--probe]";
    let (path, mut rest) = args.split_first().ok_or(usage)?;
    let mut output = None;
    let mut names = Vec::new();
    let mut rate = HALF_RATE;
    while let Some((flag, after)) = rest.split_first() {
        if flag == "--probe" {
            rate = trace::timeline::PROBE_RATE;
            rest = after;
            continue;
        }
        let (value, after) = after.split_first().ok_or(usage)?;
        match flag.as_str() {
            "-o" => output = Some(value),
            "--worker" | "--datafs" => {
                names.push((value.parse().map_err(|_| usage)?, flag[2..].to_owned()))
            }
            _ => return Err(usage.into()),
        }
        rest = after;
    }
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let (report, file) = analyse(&data, rate, &names)?;
    if let Some(out) = output {
        if out == path {
            return Err("choose a separate Perfetto output".into());
        }
        std::fs::write(out, file).map_err(|e| e.to_string())?;
    }
    print!("{report}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(t: u64, id: u8, key: u32) -> Ev {
        Ev {
            t,
            id,
            key,
            label: "netd-switch".into(),
        }
    }

    fn stamp(t: u64, point: u8, key: u32) -> Kev {
        Kev {
            t,
            point,
            key,
            cpu: 0,
        }
    }

    #[test]
    fn long_switch_pass_excludes_preemption() {
        let events = [
            event(1, BEGIN, 0),
            event(2, N_RX, 17),
            event(92, N_TX_SUBMIT, 17),
            event(93, END, 1),
        ];
        let cpu = [
            stamp(0, K_RUN, 4),
            stamp(30, K_IRQ, 1),
            stamp(32, K_RUN, 5),
            stamp(42, K_RUN, 4),
        ];
        let s = shares(
            requests(&events, 100)[0],
            &passes(&events),
            &cpu,
            &[(5, "worker".into())],
        );
        assert_eq!(s.get("switch pass"), Some(&78));
        assert_eq!(s["kernel/dispatch gap"], 2);
        assert_eq!(s["worker"], 10);
    }

    #[test]
    fn sampled_overrun_stays_with_its_pass() {
        let events = [
            event(1, BEGIN, 0),
            event(2, N_RX, 7),
            event(91, END, 1),
            event(92, BUDGET, 1),
            event(94, BEGIN, 0),
            event(99, N_TX_SUBMIT, 7),
            event(100, END, 0),
        ];
        let s = shares(
            requests(&events, 101)[0],
            &passes(&events),
            &[stamp(0, K_RUN, 4)],
            &[],
        );
        assert_eq!(s.get("switch pass with budget overrun"), Some(&89));
        assert_eq!(s["switch pass"], 5);
    }

    #[test]
    fn timer_wake_needs_timer_irq() {
        let events = [event(2, N_RX, 1), event(99, N_TX_SUBMIT, 1)];
        let mut cpu = [
            stamp(0, K_RUN, 5),
            stamp(3, K_WFI, 0),
            stamp(93, K_WFI, 1),
            stamp(94, K_IRQ, TIMER_LINE),
        ];
        let r = requests(&events, 100)[0];
        assert_eq!(shares(r, &[], &cpu, &[]).get("timer wait (WFI)"), Some(&90));
        cpu[3].key += 1;
        assert_eq!(shares(r, &[], &cpu, &[])["idle (WFI)"], 90);
    }

    #[test]
    fn reject_wrong_phase_and_ambiguous_pairs() {
        assert!(rate_check(110, 3000, 1_000_000, HALF_RATE).is_ok());
        for ticks in [1300, 8000] {
            assert!(rate_check(110, ticks, 1_000_000, HALF_RATE).is_err());
        }
        let e = [
            event(0, N_TX_SUBMIT, 1),
            event(1, N_RX, 3),
            event(2, N_RX, 3),
            event(3, N_RX, 4),
            event(4, N_TX_SUBMIT, 3),
            event(5, N_TX_SUBMIT, 4),
            event(6, N_TX_SUBMIT, 4),
        ];
        let v = requests(&e, 7);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].key, 4);
    }

    #[test]
    fn cut_request_leads_the_report_and_perfetto() {
        let mut data = b"STAFETL1".to_vec();
        for word in [1000u64, 10, 42, 1, 1, 1, 0, 1] {
            data.extend(word.to_le_bytes());
        }
        let point = |tick, id: u8, key: u32| {
            trace::timeline::pack([tick, u64::from(id) << 32 | u64::from(key)], 10).unwrap()
        };
        data.extend(point(10, K_RUN, 4));
        let mut events = vec![
            point(10, BEGIN, 0),
            point(10, N_RX, 7),
            point(11, END, 0),
            point(11, BUDGET, 0),
        ];
        for i in 1..32 {
            events.push(point(10 + i, N_RX, i as u32 + 10));
            events.push(point(10 + i, N_TX_SUBMIT, i as u32 + 10));
        }
        events.extend([point(41, BEGIN, 0), point(41, END, 0)]);
        let n = events.len() as u64;
        for word in [n + 1, 1, n] {
            data.extend(word.to_le_bytes());
        }
        data.extend(events.into_iter().flatten());
        data.extend([0; 48]);
        data.extend(Sha256::digest(&data));
        let (report, file) = analyse(&data, 1000, &[]).unwrap();
        let label = "key 00000007 open >= 32000.00 us";
        assert!(report.contains(label));
        assert!(file.windows(label.len()).any(|w| w == label.as_bytes()));
        assert!(report.contains("Budget: 1/2"));
    }

    #[test]
    fn oldest_open_request_ranks_first_at_the_cut() {
        let events = [
            event(1, N_RX, 7),
            event(2, BEGIN, 0),
            event(3, N_RX, 8),
            event(5, N_TX_SUBMIT, 8),
            event(6, END, 0),
            event(7, BUDGET, 0),
            event(8, BEGIN, 0),
            event(9, END, 0),
            event(10, N_RX, 9),
            event(11, N_RX, 9),
        ];
        let ranked = requests(&events, 101);
        assert_eq!(
            (
                ranked[0].key,
                ranked[0].open,
                ranked[0].end - ranked[0].start
            ),
            (7, true, 100)
        );
        assert_eq!(ranked.len(), 2);
        assert!(!ranked[1].open);
        let p = passes(&events);
        assert!(p[0].sampled && !p[1].sampled);
    }
}
