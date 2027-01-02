// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What a program gets from the CPUs (stafeto#1289): tests/smp-speedup times
//! one compute work on one POSIX thread and on one thread per CPU, and the
//! calls to the file service beside it. It runs as the program of the image
//! of `relibc-threads`, whose record of init's table has every CPU, so that
//! the figures show where the POSIX layer puts a program's threads.
//!
//! `cargo xtask smp-speedup-efi CPUS` runs one count under TCG from the disk of the
//! EFI loader, the image that `aws image --smp-speedup` puts on EC2
//! (stafeto#1284); `smp-speedup-efi read FILE CPUS` judges the saved console.
//!
//! `cargo xtask smp-speedup` runs under TCG on 1 and 2 CPUs (the job of ci),
//! `cargo xtask smp-speedup-hvf` on the host's processor on 1, 2 and 4 CPUs
//! (a step on a Mac with a quiet host: GitHub has no Hypervisor framework).

use super::*;
use crate::ci::{HOST_MARK, TIMING_MARK};

/// Whether the threads of a program take the CPUs by turns, the layout of
/// #1289 (#1337): the gates on 2 and 4 CPUs hold once it is so. Without it
/// the ratios are printed and stay near 1; `--gate` holds them anyway.
const LAYOUT_BY_TURNS: bool = true;

const PROGRAMS: [ImageProgram; 7] = {
    let mut programs = RELIBC_THREADS_PROGRAMS;
    programs[4] = ("relibc-threads", "smp-speedup", POSIX_STACK_SIZE, &[]);
    programs
};

const TIMEOUT: Duration = Duration::from_secs(120);
const ENDED: &str = "init: relibc-threads ended: exit code 0, not restarted";

/// The programs of the break `break-threads-stay`: every thread on the CPU of its creator.
const STAY_PROGRAMS: [ImageProgram; 7] = {
    let mut programs = PROGRAMS;
    programs[4].3 = &["break-threads-stay"];
    programs
};

/// What a failure for the speed-up below its gate says.
const BELOW: &str = "hundredths of one thread's speed, below";

/// The least ratio of the time of one thread to the time of the threads, in
/// hundredths. On one CPU the threads may cost nothing; TCG shares the host's
/// cores among its vCPU threads, so its gates are weaker.
fn gate(cpus: usize, hvf: bool) -> u64 {
    match (cpus, hvf) {
        (1, true) => 95,
        (1, false) => 80,
        (2, true) => 180,
        (2, false) => 140,
        (_, true) => 350,
        (_, false) => 250,
    }
}

/// The least ratio on a real machine of `cpus` CPUs, in hundredths: three
/// quarters of one for each CPU the program's threads can take.
fn real_gate(cpus: usize) -> u64 {
    cpus as u64 * 75
}

/// The kernel and the boot image of the program, as `smp_check::artifacts`
/// gives those of the checks: for the disk of the EFI loader.
pub(crate) fn artifacts() -> Result<Artifacts, String> {
    relibc()?;
    let kernel = probe_kernel(&PROGRAMS)?;
    let boot_image = build_boot_image("boot-smp-speedup.img", &PROGRAMS, BOOT_PROFILE)?;
    Ok(Artifacts {
        boot_image,
        ..kernel
    })
}

/// The line of the program in `text`, a console of a real machine.
fn result_line(text: &str) -> Result<&str, String> {
    text.lines()
        .map(str::trim_end)
        .find(|l| l.contains("smp-speedup: result "))
        .ok_or_else(|| "smp-speedup: the program printed no figures".to_owned())
}

/// `smp-speedup-efi read FILE CPUS`: the verdict on the console of a real machine.
fn judge(text: &str, cpus: usize) -> Result<String, String> {
    let line = result_line(text)?;
    let got = ratio(line, cpus)?;
    let least = real_gate(cpus);
    let said = format!(
        "smp-speedup: {cpus} CPUs: speed-up {}.{:02} (gate {}.{:02})",
        got / 100,
        got % 100,
        least / 100,
        least % 100
    );
    if got < least {
        return Err(format!("{said}: below the gate"));
    }
    Ok(said)
}

/// One count of CPUs under TCG from the disk of the EFI loader.
fn rehearse(cpus: usize) -> Result<(), String> {
    let a = artifacts()?;
    let disk = crate::row_lock::own("efi-disk-smp-speedup.raw")?;
    efi::make_disk(&efi::build_loader(&[])?, &a, &disk)?;
    let mut cmd = efi::command(
        &qemu::VIRT_V3,
        &efi::firmware()?,
        &disk,
        true,
        "smp-speedup",
    )?;
    cmd.args(["-smp", &cpus.to_string()]);
    let output = run_until(
        cmd,
        Duration::from_secs(900),
        Some("init: relibc-threads ended"),
        Path::new(&a.elf),
    )?;
    qemu::expect_marker(&output, ENDED)?;
    let line = output
        .lines
        .iter()
        .find(|l| l.contains("smp-speedup: result "))
        .ok_or("smp-speedup: the program printed no figures")?;
    ratio(line, cpus)?;
    println!("{}", line.trim_end());
    Ok(())
}

/// `smp-speedup-efi CPUS` and `smp-speedup-efi read FILE CPUS`.
pub(crate) fn on_efi(args: &[String]) -> Result<(), String> {
    const USAGE: &str = "usage: xtask smp-speedup-efi (CPUS | read FILE CPUS)";
    let count = |n: &String| {
        n.parse()
            .ok()
            .filter(|n| (1..=kboot::bootinfo::MAX_CPUS).contains(n))
            .ok_or_else(|| USAGE.to_owned())
    };
    match args {
        [read, file, cpus] if read == "read" => {
            let text = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            println!("{}", judge(&String::from_utf8_lossy(&text), count(cpus)?)?);
            Ok(())
        }
        [cpus] => rehearse(count(cpus)?),
        _ => Err(USAGE.to_owned()),
    }
}

/// The figure `name` of the line the program printed.
fn figure(line: &str, name: &str) -> Result<u64, String> {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| format!("smp-speedup: no {name} in {line:?}"))
}

/// The ratio of the line, in hundredths, after the checks of the line itself:
/// the program saw `cpus` CPUs and measured its calls at the raised level.
fn ratio(line: &str, cpus: usize) -> Result<u64, String> {
    if figure(line, "cpus")? != cpus as u64 {
        return Err(format!("smp-speedup: the program saw other CPUs: {line:?}"));
    }
    if figure(line, "raised")? != 1 {
        return Err("smp-speedup: the caller was not raised above its threads".to_owned());
    }
    Ok(figure(line, "one_ns")? * 100 / figure(line, "many_ns")?.max(1))
}

/// The verdict on a run under the gate: `got` hundredths against `least`, with what the host gave
/// the emulator. A host that kept it waiting gives no verdict: the run is invalid for its
/// reasons, and the job runs it again once (`crate::ci`).
fn verdict(cpus: usize, got: u64, least: u64, host: Option<qemu::HostUse>) -> Result<(), String> {
    if got >= least {
        return Ok(());
    }
    let said = format!("{cpus} CPUs give {got} {BELOW} {least}");
    match host {
        Some(host) if host.starved() => Err(format!(
            "smp-speedup: {TIMING_MARK}{HOST_MARK}invalid run: {said}: not judged; the host kept \
             the emulator waiting {} ms and took {} ms while it ran {} ms",
            host.waited_ms, host.steal_ms, host.ran_ms
        )),
        _ => Err(format!("smp-speedup: {said}")),
    }
}

fn run(
    machine: &qemu::Machine,
    programs: &'static [ImageProgram],
    image: &'static str,
    cpus: usize,
    gated: bool,
) -> Result<(), String> {
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(image, programs, BOOT_PROFILE)?;
    let (output, host) = qemu::on_cpus(cpus, || {
        let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
        let ended = run.expect("init: relibc-threads ended", TIMEOUT).map(drop);
        let host = run.host_use();
        let output = run.stop();
        symbolize::backtrace(&output.lines, &kernel.elf);
        ended.map(|()| (output, host))
    })?;
    qemu::expect_marker(&output, ENDED)?;
    let line = output
        .lines
        .iter()
        .find(|l| l.contains("smp-speedup: result "))
        .ok_or("smp-speedup: the program printed no figures")?;
    let got = ratio(line, cpus)?;
    let least = gate(cpus, machine.is_hvf());
    println!(
        "smp-speedup: {} on {cpus} CPUs: speed-up {}.{:02} (gate {}.{:02}{}); {}",
        machine.name,
        got / 100,
        got % 100,
        least / 100,
        least % 100,
        if cpus == 1 || gated {
            ""
        } else {
            ", reported only"
        },
        line.split_once("result ")
            .map_or("", |(_, figures)| figures)
    );
    if let Some(host) = host {
        println!(
            "smp-speedup: the host: ran {} ms, waited {} ms, steal {} ms",
            host.ran_ms, host.waited_ms, host.steal_ms
        );
    }
    if cpus == 1 || gated {
        verdict(cpus, got, least, host)?;
    }
    Ok(())
}

/// The job of ci: TCG on 1 and 2 CPUs.
pub fn command(force: bool) -> Result<(), String> {
    relibc()?;
    for cpus in [1, 2] {
        run(
            &qemu::VIRT,
            &PROGRAMS,
            "boot-smp-speedup.img",
            cpus,
            force || LAYOUT_BY_TURNS,
        )?;
    }
    Ok(())
}

/// `smp-speedup break`: on two CPUs the program built with `break-threads-stay` must fall below
/// the gate, on a host that gave the emulator its CPUs.
pub fn caught() -> Result<(), String> {
    relibc()?;
    let failed = run(
        &qemu::VIRT,
        &STAY_PROGRAMS,
        "boot-smp-speedup-break.img",
        2,
        true,
    );
    match failed {
        Err(e) if e.contains(HOST_MARK) => Err(e),
        Err(e) if e.contains(BELOW) => {
            println!("smp-speedup break: break-threads-stay is caught: {e}");
            Ok(())
        }
        Err(e) => Err(e),
        Ok(()) => Err("smp-speedup break: break-threads-stay was not caught".to_owned()),
    }
}

/// The step on a Mac: HVF on 1, 2 and 4 CPUs; every CPU count runs before a
/// gate fails, so that one run gives all the figures.
pub fn on_hvf(force: bool) -> Result<(), String> {
    if let Err(why) = hvf_host() {
        println!("smp-speedup-hvf: skipped: {why}");
        return Ok(());
    }
    relibc()?;
    let failed: Vec<String> = [1, 2, 4]
        .into_iter()
        .filter_map(|cpus| {
            run(
                &qemu::HVF_V3,
                &PROGRAMS,
                "boot-smp-speedup.img",
                cpus,
                force || LAYOUT_BY_TURNS,
            )
            .err()
        })
        .collect();
    match failed.is_empty() {
        true => Ok(()),
        false => Err(failed.join("; ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "smp-speedup: result cpus=2 threads=2 one_ns=400 many_ns=210 raised=1";

    #[test]
    fn the_ratio_is_one_thread_over_the_threads() {
        assert_eq!(ratio(LINE, 2), Ok(190));
    }

    #[test]
    fn a_line_of_another_machine_or_of_a_low_caller_is_refused() {
        assert!(ratio(LINE, 4).is_err());
        assert!(ratio(&LINE.replace("raised=1", "raised=0"), 2).is_err());
        assert!(ratio(&LINE.replace("many_ns", "other"), 2).is_err());
    }

    #[test]
    fn a_low_speed_up_on_a_starved_host_is_not_judged() {
        let host = |waited_ms| {
            Some(qemu::HostUse {
                ran_ms: 2_700,
                waited_ms,
                steal_ms: 0,
            })
        };
        assert_eq!(verdict(2, 188, 140, host(2_000)), Ok(()));
        let low = verdict(2, 112, 140, host(2_000)).unwrap_err();
        assert!(
            low.contains(TIMING_MARK) && low.contains(HOST_MARK),
            "{low}"
        );
        for quiet in [host(50), None] {
            let low = verdict(2, 112, 140, quiet).unwrap_err();
            assert!(low.contains(BELOW) && !low.contains(TIMING_MARK), "{low}");
        }
    }

    /// The gates of #1289 on the host's processor: 1.8 on two CPUs, 3.5 on four.
    #[test]
    fn the_gates_of_the_processor_are_those_of_the_decision() {
        assert_eq!((gate(2, true), gate(4, true)), (180, 350));
    }

    #[test]
    fn a_real_machine_passes_at_three_quarters_of_a_cpu_each() {
        let console = |many: u64| {
            format!(
                "boot\r\nsmp-speedup: result cpus=20 threads=20 one_ns=15000 many_ns={many} raised=1\r\n"
            )
        };
        assert!(judge(&console(1000), 20).is_ok());
        assert!(judge(&console(1001), 20).is_err());
        assert!(judge(&console(1000), 16).is_err());
        assert!(judge("no figures", 20).is_err());
    }
}
