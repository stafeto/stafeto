// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The files of `cargo xtask net-ssh` (#1639): the host's own `sftp` and `scp` against the
//! sftp-server of the image. A file of 1 MiB, many times what a pipe holds, goes up and comes
//! back with each of the two (`scp` to the home of the account, as the guides show it); then an upload is cut, client and connection at once, and the
//! guest must be left with no sftp-server and the listening server alone.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::net_ssh::{Client, LOGIN_WITHIN, guest, run_for, sessions_ended};
use crate::qemu;

/// The bytes of the file of the transfers.
const WHOLE: usize = 1 << 20;
/// The upload that is cut, and the limit that keeps it going for some 40 s (Kbit/s).
const CUT: usize = 4 << 20;
const CUT_LIMIT: &str = "800";
/// How long the processes of a session may take to end once its client is gone.
const END_WITHIN: Duration = Duration::from_secs(20);
/// The lines of the processes named sftp-server that the guest's `/proc` shows.
const SERVERS: &str = "for p in /proc/[0-9]*; do c=$(tr '\\0' ' ' < $p/cmdline 2>/dev/null); case \"$c\" in *sftp-server*) echo \"cmd ${p#/proc/}: $c\";; esac; done";

/// Bytes that repeat nowhere near a pipe's or a packet's length.
fn pattern(len: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn same(path: &Path, wanted: &[u8], what: &str) -> Result<(), String> {
    let got = std::fs::read(path).map_err(|e| format!("{what}: {}: {e}", path.display()))?;
    if got == wanted {
        return Ok(());
    }
    Err(format!(
        "{what}: {} bytes came back, {} went, and they differ",
        got.len(),
        wanted.len()
    ))
}

/// Runs `command` and asks for the status 0.
fn done(command: Command, input: &[u8], what: &str) -> Result<(), String> {
    let said = run_for(command, input, LOGIN_WITHIN)?;
    if said.code == Some(0) {
        return Ok(());
    }
    Err(format!(
        "{what}: status {:?}, {:?} {:?}",
        said.code,
        said.text(),
        said.stderr
    ))
}

pub(crate) fn files(
    run: &mut qemu::Run,
    client: &Client,
    key: &Path,
    dir: &Path,
) -> Result<(), String> {
    let data = pattern(WHOLE);
    let up = dir.join("up");
    std::fs::write(&up, &data).map_err(|e| format!("{}: {e}", up.display()))?;
    let here = |name: &str| dir.join(name);

    let back = here("sftp-back");
    let batch = here("batch");
    std::fs::write(
        &batch,
        format!(
            "put {} /tmp/by-sftp\nget /tmp/by-sftp {}\nrm /tmp/by-sftp\n",
            up.display(),
            back.display()
        ),
    )
    .map_err(|e| format!("{}: {e}", batch.display()))?;
    let mut sftp = client.copy_command("sftp", key);
    sftp.arg("-b").arg(&batch).arg("user@127.0.0.1");
    done(sftp, b"", "sftp")?;
    same(&back, &data, "sftp")?;

    let mut scp = client.copy_command("scp", key);
    scp.arg(&up).arg("user@127.0.0.1:by-scp");
    done(scp, b"", "scp to the machine")?;
    let back = here("scp-back");
    let mut scp = client.copy_command("scp", key);
    scp.arg("user@127.0.0.1:by-scp").arg(&back);
    done(scp, b"", "scp from the machine")?;
    same(&back, &data, "scp")?;
    guest(run, "rm ~user/by-scp", "rmscp")?;
    println!("net-sftp: a file of {WHOLE} bytes is whole after sftp and after scp, both ways");

    cut(run, client, key, dir)
}

/// The upload whose client and connection go while it runs.
fn cut(run: &mut qemu::Run, client: &Client, key: &Path, dir: &Path) -> Result<(), String> {
    let big = dir.join("big");
    std::fs::write(&big, pattern(CUT)).map_err(|e| format!("{}: {e}", big.display()))?;
    let mut scp = client.copy_command("scp", key);
    scp.args(["-l", CUT_LIMIT])
        .arg(&big)
        .arg("user@127.0.0.1:/tmp/cut")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // A group of its own: the `ssh` that scp starts is killed with it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        scp.process_group(0);
    }
    let mut child = scp.spawn().map_err(|e| format!("scp: {e}"))?;
    let began = Instant::now();
    // The cut comes once the server has written a part of the file.
    let under_way = loop {
        let size = guest(
            run,
            "set -- $(wc -c /tmp/cut 2>/dev/null); echo \"got ${1:-0}\"",
            "part",
        )?
        .iter()
        .find_map(|l| l.strip_prefix("got ")?.trim().parse::<usize>().ok())
        .unwrap_or(0);
        let servers = guest(run, SERVERS, "servers")?
            .iter()
            .filter(|l| l.starts_with("cmd "))
            .count();
        if size > 0 && size < CUT && servers == 1 {
            break Ok(size);
        }
        if began.elapsed() > LOGIN_WITHIN || size >= CUT {
            break Err(format!(
                "the upload to cut was never under way: {size} of {CUT} bytes, {servers} sftp-server"
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{}", child.id())])
        .status();
    let _ = child.kill();
    let _ = child.wait();
    let size = under_way?;
    let gone = Instant::now();
    loop {
        let left: Vec<String> = guest(run, SERVERS, "left")?
            .into_iter()
            .filter(|l| l.starts_with("cmd "))
            .collect();
        if left.is_empty() {
            break;
        }
        if gone.elapsed() > END_WITHIN {
            return Err(format!(
                "{} s after the cut these processes were left: {left:?}",
                END_WITHIN.as_secs()
            ));
        }
    }
    sessions_ended(run)?;
    guest(run, "rm /tmp/cut", "rmcut")?;
    println!(
        "net-sftp: an upload cut at {size} of {CUT} bytes left no sftp-server and the server alone"
    );
    Ok(())
}
