// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A disk that stalls one read (stafeto#1849, stafeto#1874): the ESP is served over NBD, and the
//! read of one 64 KiB page of boot.img stays unanswered past the time-out of the firmware's NVMe
//! driver and then ends in an error. The FAT driver of edk2 keeps the page as read, so a repeat
//! that does not connect the drivers again gets the bytes of another page with SUCCESS. A stall
//! that ends in a good reply would leave the page right and show nothing.

use super::{EFI, Layout, command_from, firmware, make_disk_with};
use crate::{Artifacts, efi_disk, qemu};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// boot.img of the stalled disk.
pub(super) const IMAGE_BYTES: usize = 4 << 20;
/// From the start of Image to the start of boot.img on the stalled disk: the page the read stalls
/// on then takes the place of the first page of Image in the cache of the FAT driver, which holds
/// 64 pages of 64 KiB.
pub(super) const DISTANCE: usize = 2 << 20;
const PAGE: u64 = 64 << 10;
/// Past the time-out of the firmware's command.
const STALL: Duration = Duration::from_secs(8);

/// The row and its break.
pub(super) fn rows(a: &Artifacts) -> Result<(), String> {
    const REPEAT: &str = r"efi-loader: cannot read stafeto\boot.img: UEFI Error TIMEOUT";
    const DIFFERS: &str = r"efi-loader: refused: stafeto\boot.img: its SHA-256 differs";
    let lines = run(a, &[])?;
    let has = |words: &str| lines.iter().any(|l| l.contains(words));
    if !has(REPEAT) || has(super::AGAIN) || !lines.iter().any(|l| l == crate::SHELL_CONNECTED) {
        return Err(format!(
            "a stalled read of the disk: the loader did not read again and start the system: {:?}",
            loader_lines(&lines)
        ));
    }
    println!("a stalled read of the disk: the loader reads again and the system comes up");
    // The second look is off too: its reads of the whole files push the stale page out of the
    // cache by themselves.
    let lines = run(a, &["break-no-reconnect", "break-no-second-look"])?;
    if lines.iter().any(|l| l == crate::SHELL_CONNECTED)
        || !lines.iter().any(|l| l.contains(DIFFERS))
    {
        return Err(format!(
            "break-no-reconnect: the repeat without a reconnect was not refused for the bytes of boot.img: {:?}",
            loader_lines(&lines)
        ));
    }
    println!("break-no-reconnect: the repeat reads wrong bytes of boot.img and the loader refuses");
    Ok(())
}

fn loader_lines(lines: &[String]) -> Vec<&String> {
    lines.iter().filter(|l| l.contains("efi-loader:")).collect()
}

/// One start of the system through the loader built with `features` from a disk whose read of one
/// page of boot.img stalls once.
fn run(a: &Artifacts, features: &[&str]) -> Result<Vec<String>, String> {
    let fw = firmware()?;
    let loader = super::build_loader(features)?;
    let disk = crate::row_lock::own("efi-disk-breaks-nbd.raw")?;
    make_disk_with(&loader, a, &disk, Layout::Stalled)?;
    let stalled = stalled_page(&disk, a)?;
    let server = Server::start(&disk, stalled)?;
    super::wait_for_quiet_mac()?;
    let source = format!("nbd://127.0.0.1:{}", server.port);
    let cmd = command_from(&EFI, &fw, &disk, &source, false, EFI.name, true)?;
    let outcome = qemu::run_until(cmd, Duration::from_secs(120), Some(crate::SHELL_CONNECTED))?;
    if !server.stalled.load(Ordering::SeqCst) {
        return Err(format!(
            "the disk never stalled: the loader asked for no read of 64 KiB at {stalled:#x}: {:?}",
            loader_lines(&outcome.lines)
        ));
    }
    Ok(outcome.lines)
}

/// The byte of `disk` at which the read stalls: the page of boot.img that shares the place in the
/// cache with the first page of Image. The pages are counted from the data area of the FAT volume.
fn stalled_page(disk: &Path, a: &Artifacts) -> Result<u64, String> {
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let (kernel, image) = (read(&a.image)?, read(&a.boot_image)?);
    let start = efi_disk::esp_range().0 * efi_disk::SECTOR;
    let mut esp = vec![0; 64 << 20];
    File::open(disk)
        .and_then(|f| f.read_exact_at(&mut esp, start))
        .map_err(|e| format!("{}: {e}", disk.display()))?;
    let half = |at: usize| u64::from(u16::from_le_bytes([esp[at], esp[at + 1]]));
    let sectors_per_fat = half(36) + (half(38) << 16);
    let data = (half(14) + u64::from(esp[16]) * sectors_per_fat) * half(11);
    let find = |bytes: &[u8]| {
        let head = &bytes[..bytes.len().min(4096)];
        (data as usize..esp.len() - head.len())
            .step_by(512)
            .find(|&at| esp[at..].starts_with(head))
            .map(|at| at as u64 - data)
            .ok_or("a file of the disk was not found on it")
    };
    let (kernel_at, image_at) = (find(&kernel)?, find(&image)?);
    if image_at - kernel_at != DISTANCE as u64 {
        return Err(format!(
            "boot.img starts {} bytes after Image on the stalled disk",
            image_at - kernel_at
        ));
    }
    Ok(start + data + (image_at / PAGE + DISTANCE as u64 / PAGE) * PAGE)
}

/// An NBD server of one disk file that drops the guest's writes.
struct Server {
    port: u16,
    stalled: Arc<AtomicBool>,
}

impl Server {
    fn start(disk: &Path, at: u64) -> Result<Self, String> {
        let err = |e: io::Error| format!("the NBD server of {}: {e}", disk.display());
        let file = Arc::new(File::open(disk).map_err(err)?);
        let listener = TcpListener::bind("127.0.0.1:0").map_err(err)?;
        let port = listener.local_addr().map_err(err)?.port();
        let stalled = Arc::new(AtomicBool::new(false));
        let done = stalled.clone();
        // The thread waits for connections until xtask ends: QEMU is its only client.
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (file, done) = (file.clone(), done.clone());
                // The end of QEMU ends the connection with an error.
                std::thread::spawn(move || {
                    let _ = serve(stream, &file, at, &done);
                });
            }
        });
        Ok(Self { port, stalled })
    }
}

fn number<const N: usize>(stream: &mut TcpStream) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The fixed newstyle handshake and the simple replies of NBD, with one export and no options but
/// EXPORT_NAME.
fn serve(mut stream: TcpStream, file: &File, at: u64, stalled: &AtomicBool) -> io::Result<()> {
    stream.write_all(b"NBDMAGICIHAVEOPT\0\x03")?;
    let flags = u32::from_be_bytes(number(&mut stream)?);
    loop {
        let _magic: [u8; 8] = number(&mut stream)?;
        let option = u32::from_be_bytes(number(&mut stream)?);
        let length = u32::from_be_bytes(number(&mut stream)?);
        io::copy(&mut (&mut stream).take(length.into()), &mut io::sink())?;
        if option == 1 {
            stream.write_all(&file.metadata()?.len().to_be_bytes())?;
            stream.write_all(&1u16.to_be_bytes())?;
            if flags & 2 == 0 {
                stream.write_all(&[0; 124])?;
            }
            break;
        }
        stream.write_all(&0x0003_e889_0455_65a9u64.to_be_bytes())?;
        stream.write_all(&option.to_be_bytes())?;
        stream.write_all(&0x8000_0001u32.to_be_bytes())?;
        stream.write_all(&0u32.to_be_bytes())?;
    }
    loop {
        let _magic_and_flags: [u8; 6] = number(&mut stream)?;
        let kind = u16::from_be_bytes(number(&mut stream)?);
        let handle: [u8; 8] = number(&mut stream)?;
        let offset = u64::from_be_bytes(number(&mut stream)?);
        let length = u32::from_be_bytes(number(&mut stream)?);
        let mut error = 0u32;
        match kind {
            // DISC.
            2 => return Ok(()),
            // WRITE.
            1 => {
                io::copy(&mut (&mut stream).take(length.into()), &mut io::sink())?;
            }
            0 if offset == at
                && u64::from(length) == PAGE
                && !stalled.swap(true, Ordering::SeqCst) =>
            {
                std::thread::sleep(STALL);
                // EIO.
                error = 5;
            }
            _ => {}
        }
        stream.write_all(&0x6744_6698u32.to_be_bytes())?;
        stream.write_all(&error.to_be_bytes())?;
        stream.write_all(&handle)?;
        if kind == 0 && error == 0 {
            let mut data = vec![0; length as usize];
            file.read_exact_at(&mut data, offset)?;
            stream.write_all(&data)?;
        }
    }
}
