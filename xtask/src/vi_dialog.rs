// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask vi-dialog`: BusyBox `vi` of the shell image (`/bin/vi`, started from ash) edits a
//! new file on the data volume. The image is the shell image with the disk service of the volume
//! and the data file service (`boot-vi-dialog.img`, init's table `table-busybox-dialog-data`); a
//! blank disk of the run is formatted by the first boot. The dialog types a few lines, saves with
//! `:wq`, reads the file back with `cat`, edits it again and reads it back, and a second boot of
//! the same disk reads it a third time and finds the volume mounted (a format would be logged).
//!
//! `vi` writes a file in place (`open` with `O_WRONLY | O_CREAT`, `write`, `ftruncate`, `close`),
//! so it needs of the volume what the write checks of `data-posix` already cover.
//!
//! `vi` takes the size of its terminal (stafeto#1707): the serial console tells none, so `vi`
//! asks it for the cursor's place, waits a tenth of a second for an answer that does not come
//! and draws 24 rows; after `stty` it draws the rows set, and follows a change made while it
//! runs.

use super::*;
use std::time::Duration;

/// The image of the dialog.
pub const IMAGE: &str = "boot-vi-dialog.img";

/// The size of the disk of the run.
const DISK_BYTES: u64 = 64 << 20;

/// The file the dialog edits.
const FILE: &str = "/data/v.txt";

/// The programs of the image: those of the shell image with init's table that has the data
/// volume, the disk service and the data file service.
pub fn programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| {
        let mut programs = shell_programs().to_vec();
        programs[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            &["table-busybox-dialog-data"],
        );
        programs.push(("virtio-blk", "virtio-blk", blk_probe::BLK_STACK_SIZE, &[]));
        programs.push(("datafsd", "datafsd", 32 * 1024, &[]));
        programs
    })
}

/// `programs` (the image keeps its name, which chooses its files and packages) with a data file service that fails the flush of a CLOSE on request
/// (`probe-restart`), with the break that answers success for it when `broken`.
fn close_programs(broken: bool) -> Vec<ImageProgram> {
    let mut list = programs().to_vec();
    let at = list.len() - 1;
    list[at].3 = if broken {
        &["probe-restart", "break-datafs-close-answer"]
    } else {
        &["probe-restart"]
    };
    list
}

/// `cp` onto a volume whose disk refuses the sync at the last close of the copy ends with an error
/// (stafeto#1861). With the break it ends with success, which shows that the row sees the answer.
fn cp_close(broken: bool) -> Result<(), String> {
    let list: &'static [ImageProgram] = Box::leak(close_programs(broken).into_boxed_slice());
    let kernel = probe_kernel(list)?;
    let image = build_boot_image(IMAGE, list, BOOT_PROFILE)?;
    let disk = std::env::temp_dir().join(format!("stafeto-cp-close-{}.img", crate::unique_id()));
    let result: Result<(), String> = (|| {
        qemu::store_file(&disk, DISK_BYTES, true)?;
        boot(&kernel, &image, &disk, |run| {
            run.send("echo source >/data/from; cat /data/.refuse-close")?;
            run.expect("# ", DIALOG_STEP)?;
            run.send("cp /data/from /data/to; echo \"cp=$?\"")?;
            let want = if broken { "cp=0" } else { "cp=1" };
            if !broken {
                run.expect("cp: error writing to '/data/to': I/O error", DIALOG_STEP)?;
            }
            run.expect_line("the status of cp", |l| l.trim() == want, DIALOG_STEP)?;
            run.expect("# ", DIALOG_STEP)
        })
        .map(drop)
    })();
    let _ = std::fs::remove_file(&disk);
    result
}

const ESC: &[u8] = b"\x1b";

/// "privet mir" in Cyrillic (the repository holds no Cyrillic letter, so the escapes).
const CYRILLIC: &str = "\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{43c}\u{438}\u{440}";
const LINES: [&str; 5] = [
    "first line",
    "second line",
    "third line",
    "fourth line",
    CYRILLIC,
];

/// Starts `vi file` and waits for its status line, `reads` being the position in it (`1/3`:
/// the first of three lines).
fn open(run: &mut qemu::Run, reads: &str) -> Result<(), String> {
    run.send(&format!("vi {FILE}"))?;
    run.expect(reads, DIALOG_STEP)
}

/// The status line of a `vi` of `rows` rows starts where the cursor goes to the last of them.
fn status_row(rows: u32) -> String {
    format!("\x1b[{rows};1H")
}

/// The size of the terminal of `vi`: none told, then 30 rows, then 40 while it runs.
fn size(run: &mut qemu::Run) -> Result<(), String> {
    run.send(&format!("vi {FILE}"))?;
    // The question, and with no answer the 24 rows of the default.
    run.expect("\x1b[999;999H\x1b[6n", DIALOG_STEP)?;
    run.expect(&status_row(24), DIALOG_STEP)?;
    save_and_quit(run)?;
    run.send("stty rows 30 cols 100")?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("(trap '' TTOU; sleep 4; stty rows 40 cols 120 </dev/tty) &")?;
    run.expect("# ", DIALOG_STEP)?;
    run.send(&format!("vi {FILE}"))?;
    run.expect(&status_row(30), DIALOG_STEP)?;
    run.expect(&status_row(40), DIALOG_STEP)?;
    save_and_quit(run)
}

/// A terminal whose size changes 600 times without a pause while `vi` edits: each `yyp` takes memory for the line
/// it keeps and for the text, and the change must not wait for the allocator the edit holds
/// (stafeto#1787). `vi` keeps every line.
fn storm(run: &mut qemu::Run) -> Result<(), String> {
    const EDITS: usize = 300;
    const STORM_STEP: Duration = Duration::from_secs(300);
    // A small terminal, so that the drawings do not fill the console.
    run.send("echo line >/data/s.txt; stty cols 60")?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("(trap '' TTOU; i=0; while [ $i -lt 300 ]; do stty rows 5 </dev/tty; stty rows 6 </dev/tty; i=$((i+1)); done) &")?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("vi /data/s.txt")?;
    run.expect(&status_row(6), DIALOG_STEP)?;
    for _ in 0..EDITS / 20 {
        run.type_raw(&b"yyp".repeat(20))?;
        std::thread::sleep(Duration::from_millis(100));
    }
    // No escape goes before `:wq`: `yyp` leaves `vi` in the command mode, and while it draws it would read an
    // escape together with the keys after it, an unknown sequence that BusyBox drops whole.
    // The changes of the size take as long as the host makes them, and every key waits behind drawings: on a slow
    // machine of the ci 300 drawings took more than a minute.
    let quit = |run: &mut qemu::Run| {
        run.expect(&format!(" {}/", EDITS + 1), STORM_STEP)?;
        run.type_raw(b":wq\r")?;
        run.expect(&format!("' {}L, ", EDITS + 1), STORM_STEP)?;
        run.expect("# ", STORM_STEP)
    };
    quit(run).map_err(|e| format!("vi beside changes of the size: {e}"))?;
    run.send("wait; stty rows 24 cols 80; wc -l /data/s.txt")?;
    let want = format!("{} /data/s.txt", EDITS + 1);
    run.expect_line("the lines of the storm", |l| l.trim() == want, STORM_STEP)?;
    run.expect("# ", DIALOG_STEP)
}

/// Control-C ends an insertion and keeps the text; Control-Z stops `vi`, and after a new size of the
/// terminal it goes on with it.
fn signals(run: &mut qemu::Run) -> Result<(), String> {
    run.send("rm -f /data/k.txt; vi /data/k.txt")?;
    run.expect(&status_row(24), DIALOG_STEP)?;
    // An interrupt throws away what the program has not read yet.
    run.type_raw(b"ikept")?;
    run.expect("kept", DIALOG_STEP)?;
    std::thread::sleep(Duration::from_millis(300));
    run.type_raw(b"\x03")?;
    std::thread::sleep(Duration::from_millis(500));
    // In the command mode: a line below, typed after a stop and a new size.
    run.type_raw(b"\x1a")?;
    run.expect("Stopped", DIALOG_STEP)?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("stty rows 20; fg")?;
    run.expect(&status_row(20), DIALOG_STEP)?;
    run.type_raw(b"oand more")?;
    save_and_quit(run)?;
    run.send("stty rows 24; cat /data/k.txt; wc -l /data/k.txt")?;
    for line in ["kept", "and more", "2 /data/k.txt"] {
        run.expect_line(line, |l| l.trim() == line, DIALOG_STEP)?;
    }
    run.expect("# ", DIALOG_STEP)
}

/// Escape, `:wq` and Enter; the prompt of ash comes back.
fn save_and_quit(run: &mut qemu::Run) -> Result<(), String> {
    run.type_raw(ESC)?;
    // vi waits a moment after an escape for the rest of a key sequence.
    std::thread::sleep(Duration::from_millis(300));
    run.type_raw(b":wq\r")?;
    run.expect("# ", DIALOG_STEP)
}

/// `cat file` shows exactly `lines`.
fn cat(run: &mut qemu::Run, lines: &[&str]) -> Result<(), String> {
    run.send(&format!("cat {FILE}"))?;
    for expected in lines {
        run.expect_line(expected, |line| line == *expected, DIALOG_STEP)?;
    }
    run.expect("# ", DIALOG_STEP)
}

/// One boot: the services started, the prompt, then `dialog`; the lines of the boot come back.
fn boot(
    kernel: &Artifacts,
    image: &Path,
    disk: &Path,
    dialog: impl FnOnce(&mut qemu::Run) -> Result<(), String>,
) -> Result<Vec<String>, String> {
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(image));
    cmd.args(qemu::HEADLESS).args(qemu::store(disk, None));
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT * 4)?;
        run.expect("# ", BOOT_TIMEOUT * 4)?;
        dialog(&mut run)
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    talked?;
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
            // The error of `cp` that its row asks for.
            || (line.contains("I/O error") && !line.starts_with("cp: error writing to"))
    }) {
        return Err("vi dialog faulted".into());
    }
    Ok(output.lines)
}

pub fn vi_dialog() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    let kernel = probe_kernel(programs())?;
    let image = build_boot_image(IMAGE, programs(), BOOT_PROFILE)?;
    let disk = std::env::temp_dir().join(format!("stafeto-vi-dialog-{}.img", crate::unique_id()));
    let result: Result<(), String> = (|| {
        qemu::store_file(&disk, DISK_BYTES, true)?;
        // The first boot: the blank volume is formatted, vi makes the file and edits it.
        boot(&kernel, &image, &disk, |run| {
            run.send("ls -d /data")?;
            run.expect_line("the mount point", |l| l == "/data", DIALOG_STEP)?;
            run.expect("# ", DIALOG_STEP)?;
            open(run, " 1/1 ")?;
            run.type_raw(b"i")?;
            run.type_raw(b"first line\rsecond line\rthird line")?;
            save_and_quit(run)?;
            cat(run, &["first line", "second line", "third line"])?;
            // The file that exists is read, a line is added at its end and it is written back.
            open(run, " 1/3 ")?;
            run.type_raw(b"G")?;
            run.type_raw(b"o")?;
            run.type_raw(b"fourth line")?;
            // A line of Cyrillic text typed as UTF-8 bytes, with no LANG in the environment:
            // vi keeps the bytes.
            run.type_raw(b"\r")?;
            run.type_raw(CYRILLIC.as_bytes())?;
            save_and_quit(run)?;
            cat(run, &LINES)?;
            size(run)?;
            storm(run)?;
            signals(run)
        })?;
        // The second boot of the same disk: the volume is mounted and the file is there.
        let lines = boot(&kernel, &image, &disk, |run| cat(run, &LINES))?;
        if lines.iter().any(|l| l.contains("data volume formatted")) {
            return Err("the second boot formatted the volume again".into());
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&disk);
    result?;
    println!("vi-dialog: saved and read back ok");
    cp_close(false)?;
    println!("vi-dialog: cp of a copy the disk refuses at close ends with an error ok");
    cp_close(true)?;
    println!("vi-dialog: break-datafs-close-answer is caught by the status of cp");
    Ok(())
}
