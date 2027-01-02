// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The UEFI application that boots stafeto (stafeto-design tasks/2026-11-12-aws-efi-loader.md). The firmware runs
//! it as `\EFI\BOOT\BOOTAA64.EFI` from the ESP. It reads `\stafeto\Image` and
//! `\stafeto\boot.img` from the same volume, checks both against the digests of
//! `\stafeto\sha256` (`digest`), builds the device tree from the
//! ACPI tables and the EFI memory map (`firmware-tree`), checks the tree with
//! the kernel's own code, leaves the boot services and enters `head.S` the
//! way U-Boot's `booti` does: x0 = the tree, the MMU and the data cache off.
//! Every refusal is printed to the firmware's console, or to the port of the
//! SPCR after the exit: the kernel's panic before it reads the tree is not
//! visible on EC2 (spec 3.2).

#![no_std]
#![no_main]

extern crate alloc;

mod arena;
mod cpu;
mod digest;
#[cfg(feature = "vpn-identity")]
mod identity;
mod ladder;
mod port;
mod rng;
#[cfg(any(feature = "tpm-probe", feature = "vpn-identity"))]
mod tcg;
#[cfg(feature = "tpm-probe")]
mod tpm;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use firmware_tree::acpi::{self, Tables};
use firmware_tree::check::{self, Placement};
use firmware_tree::efimap::{self, Classified, Desc};
use firmware_tree::platform::Platform;
use firmware_tree::tree;
use kboot::bootinfo::{MPIDR_AFFINITY, Region};
use uefi::boot::{self, AllocateType, MemoryType, ScopedProtocol};
use uefi::prelude::*;
use uefi::proto::media::file::{
    Directory, File, FileAttribute, FileInfo, FileMode, FileType, RegularFile,
};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::{CStr16, Status, cstr16};

#[global_allocator]
static HEAP: arena::Bump = arena::Bump::new();

const PAGE: u64 = 4096;
const KERNEL_PATH: &CStr16 = cstr16!("stafeto\\Image");
const BOOT_IMAGE_PATH: &CStr16 = cstr16!("stafeto\\boot.img");
const DIGESTS_PATH: &CStr16 = cstr16!("stafeto\\sha256");
/// The boot page tables map the GiBs 1..511 (the note, 2.1 item 6).
const BELOW_512_GIB: u64 = 512 << 30;

static EXITED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The line a refusal ends with, fixed so that `get-console-output` and the
/// instance's state can be searched for it.
const FAILED_MARKER: &str = "STAFETO-EFI-LOADER-FAILED";

/// 0 no PSCI, 1 over HVC, 2 over SMC (the FADT's).
static CONDUIT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Ends a failed run: PSCI `SYSTEM_OFF` when the FADT names a conduit, so
/// that the instance stops and says so, otherwise a wait for events.
fn halt() -> ! {
    use core::sync::atomic::Ordering::Relaxed;
    const SYSTEM_OFF: u64 = 0x8400_0008;
    // SAFETY: PSCI SYSTEM_OFF does not return; x0 is the function id.
    unsafe {
        match CONDUIT.load(Relaxed) {
            1 => core::arch::asm!("hvc #0", in("x0") SYSTEM_OFF, options(nostack)),
            2 => core::arch::asm!("smc #0", in("x0") SYSTEM_OFF, options(nostack)),
            _ => {}
        }
    }
    loop {
        // SAFETY: waits for an event.
        unsafe { core::arch::asm!("wfe") };
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut text = String::new();
    let _ = writeln!(text, "efi-loader: panic: {info}");
    say(&text);
    say(&format!("{FAILED_MARKER}\n"));
    halt()
}

/// A line to the firmware's console, or to the port after the exit.
fn say(text: &str) {
    if EXITED.load(core::sync::atomic::Ordering::Relaxed) {
        port::puts(text);
    } else {
        uefi::print!("{}", text.replace('\n', "\r\n"));
    }
}

/// One stamp of the boot timeline (`cargo xtask boot-timeline`, docs/boot-timeline.md): the
/// line `efi-loader: stamp NAME TICKS`.
fn stamp(name: &str) {
    let ticks = cpu::cntvct();
    say(&format!("efi-loader: stamp {name} {ticks}\n"));
}

/// A refusal: said with the fixed marker, then the machine is powered off
/// (the console keeps the text) or, with no PSCI, waits.
fn refuse(why: &dyn core::fmt::Display) -> ! {
    say(&format!("efi-loader: refused: {why}\n"));
    say(&format!("{FAILED_MARKER}\n"));
    if !EXITED.load(core::sync::atomic::Ordering::Relaxed) {
        boot::stall(core::time::Duration::from_secs(5));
    }
    halt()
}

macro_rules! ensure {
    ($cond:expr, $($why:tt)*) => {
        if !$cond {
            refuse(&format!($($why)*));
        }
    };
}

fn up(x: u64) -> u64 {
    x.div_ceil(PAGE) * PAGE
}

// ---- the files of the ESP ------------------------------------------------

/// The file system of the volume the loader came from. The protocols are opened
/// without the exclusive attribute: an exclusive open of the file system
/// stops the partition driver under it, and the first read then fails with
/// MEDIA_CHANGED. The file system stays open until the exit, or until a time-out
/// of the disk makes `reconnect` open it again.
struct Volume {
    /// The handle of the volume: the drivers of the disk and of FAT are bound to it.
    device: Handle,
    /// `None` only inside `reconnect`.
    files: Option<ScopedProtocol<SimpleFileSystem>>,
}

/// A protocol of `handle`, opened for the loader beside whoever else has it open.
///
/// # Safety
/// The caller asks for no protocol that another user changes under the loader.
unsafe fn open_beside<P: uefi::proto::ProtocolPointer + ?Sized>(
    handle: Handle,
) -> uefi::Result<ScopedProtocol<P>> {
    use uefi::boot::{OpenProtocolAttributes, OpenProtocolParams};
    let params = OpenProtocolParams {
        handle,
        agent: boot::image_handle(),
        controller: None,
    };
    // SAFETY: the caller's.
    unsafe { boot::open_protocol::<P>(params, OpenProtocolAttributes::GetProtocol) }
}

impl Volume {
    fn of_the_loader() -> Self {
        use uefi::proto::loaded_image::LoadedImage;
        // SAFETY: the loader's own image handle.
        let image = unsafe { open_beside::<LoadedImage>(boot::image_handle()) }
            .unwrap_or_else(|e| refuse(&format!("no loaded-image protocol: {e}")));
        let device = image
            .device()
            .unwrap_or_else(|| refuse(&"the loader's image has no device"));
        // SAFETY: the file system of the device the loader was loaded from.
        let files = unsafe { open_beside::<SimpleFileSystem>(device) }
            .unwrap_or_else(|e| refuse(&format!("no file system on the loader's volume: {e}")));
        core::mem::forget(image);
        Self {
            device,
            files: Some(files),
        }
    }

    fn files(&mut self) -> &mut SimpleFileSystem {
        match self.files.as_mut() {
            Some(files) => files,
            None => refuse(&"the file system of the loader's volume is closed"),
        }
    }

    fn root(&mut self) -> Directory {
        self.files()
            .open_volume()
            .unwrap_or_else(|e| refuse(&format!("cannot open the volume: {e}")))
    }

    /// Takes the drivers off the volume's handle, binds them again and opens the new file
    /// system: the cache of the firmware's FAT driver belongs to its volume, and a read that
    /// timed out leaves a page of it marked as filled with the bytes of another one. The caller
    /// has closed every file of the old volume. The partition, its block protocol and the
    /// loader's own image stay: they belong to drivers of other handles.
    fn reconnect(&mut self) -> uefi::Result {
        self.files = None;
        boot::disconnect_controller(self.device, None, None)?;
        boot::connect_controller(self.device, &[], None, true)?;
        injected_reconnect_failure()?;
        // SAFETY: as in `of_the_loader`.
        self.files = Some(unsafe { open_beside::<SimpleFileSystem>(self.device) }?);
        RECONNECTED.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// `reconnect` with a line and a repeat for a volume that does not come back, up to
    /// `TIME_OUT_REPEATS` repeats.
    fn reconnect_or_refuse(&mut self) {
        for repeats in 0.. {
            match self.reconnect() {
                Ok(()) => return,
                Err(back) => {
                    ensure!(
                        repeats < TIME_OUT_REPEATS,
                        "the volume did not come back: {back}"
                    );
                    say(&format!(
                        "efi-loader: the volume did not come back: {back}\n"
                    ));
                }
            }
        }
    }

    /// Opens `path` from a root of its own and runs `use_it` on the file. Both handles are
    /// closed before this returns: the firmware's FAT driver keeps the error of a time-out with
    /// the open handles and answers every later request on them with it (stafeto#1849).
    fn with_file<T>(
        &mut self,
        path: &CStr16,
        use_it: &mut dyn FnMut(&mut RegularFile) -> uefi::Result<T>,
    ) -> Look<T> {
        let done = self.again_on_time_out(path, |files| {
            let mut root = files.open_volume().map_err(|e| ("open the volume of", e))?;
            injected_open_time_out().map_err(|e| ("open", e))?;
            injected_missing(path).map_err(|e| ("open", e))?;
            let handle = root
                .open(path, FileMode::Read, FileAttribute::empty())
                .map_err(|e| ("open", e))?;
            match handle.into_type().map_err(|e| ("open", e))? {
                FileType::Regular(mut file) => use_it(&mut file).map(Some).map_err(|e| ("read", e)),
                FileType::Dir(_) => Ok(None),
            }
        })?;
        done.ok_or_else(|| format!("{path} is not a file"))
    }

    /// Runs `ask`, and runs it again on a reconnected volume while it ends in TIMEOUT, up to
    /// `TIME_OUT_REPEATS` times, with a line for each repeat. A volume that does not come back
    /// uses up one repeat too: a stall longer than one command also times out the reads of the
    /// connect. Every other status of `ask` is the caller's, for a second look at the files. An
    /// error names what could not be done to `path`, and a refusal after the last repeat names
    /// the time-out that began them.
    fn again_on_time_out<T>(
        &mut self,
        path: &CStr16,
        mut ask: impl FnMut(&mut SimpleFileSystem) -> Result<T, (&'static str, uefi::Error)>,
    ) -> Look<T> {
        let mut repeats = 0;
        loop {
            let (what, e) = match ask(self.files()) {
                Ok(value) => return Ok(value),
                Err(failed) => failed,
            };
            if e.status() != Status::TIMEOUT {
                return Err(format!("cannot {what} {path}: {e}"));
            }
            if cfg!(feature = "break-no-read-repeat") {
                refuse(&format!("cannot {what} {path}: {e}"));
            }
            loop {
                if repeats == TIME_OUT_REPEATS {
                    refuse(&format!("cannot {what} {path}: {e}"));
                }
                repeats += 1;
                say(&format!(
                    "efi-loader: cannot {what} {path}: {e}: repeat {repeats} of {TIME_OUT_REPEATS}\n"
                ));
                if cfg!(feature = "break-no-reconnect") {
                    break;
                }
                match self.reconnect() {
                    Ok(()) => break,
                    Err(back) => say(&format!(
                        "efi-loader: the volume did not come back after the time-out: {back}\n"
                    )),
                }
            }
        }
    }

    fn size(&mut self, path: &CStr16) -> Look<u64> {
        let mut buf = [0u8; 512];
        let size = self.with_file(path, &mut |file| {
            file.get_info::<FileInfo>(&mut buf)
                .map(|info| info.file_size())
                .map_err(|e| e.to_err_without_payload())
        })?;
        Ok(injected_stale_size(path, size))
    }

    /// Reads the whole file into `dest`, which is at least its size. Every attempt reads a
    /// freshly opened file, from its first byte into the first byte of `dest`, so the bytes of an
    /// attempt that timed out are all written again before anything looks at them.
    fn read(&mut self, path: &CStr16, dest: &mut [u8]) -> Look<()> {
        let done = self.with_file(path, &mut |file| {
            injected_read_time_out(file, dest)?;
            let mut done = 0;
            while done < dest.len() {
                match file.read(&mut dest[done..])? {
                    0 => break,
                    n => done += n,
                }
            }
            Ok(done)
        })?;
        if done != dest.len() {
            return Err(format!("{path} is shorter than its size"));
        }
        injected_stale_page(path, dest);
        Ok(())
    }
}

/// How many times the loader asks the firmware again after a time-out of its disk command: one
/// short stall of a disk would otherwise end the start (stafeto#1849).
const TIME_OUT_REPEATS: u32 = 2;

/// The time-outs of the rows of `cargo xtask efi-breaks`, made by the loader itself:
/// `probe-time-out-once` times out the first open and the first read, `probe-time-out-stays`
/// every read. A product image has neither feature, and every answer is the firmware's.
fn injected_open_time_out() -> uefi::Result {
    static ASKED: AtomicBool = AtomicBool::new(false);
    if cfg!(feature = "probe-time-out-once") && !ASKED.swap(true, Ordering::Relaxed) {
        return Status::TIMEOUT.to_result();
    }
    Ok(())
}

/// A volume that does not come back, as its file system fails to open after a connect that the
/// firmware answers with success: `probe-reconnect-fails-once` fails the first reconnect,
/// `probe-reconnect-fails-stays` every one.
fn injected_reconnect_failure() -> uefi::Result {
    static ASKED: AtomicBool = AtomicBool::new(false);
    if cfg!(feature = "probe-reconnect-fails-stays")
        || (cfg!(feature = "probe-reconnect-fails-once") && !ASKED.swap(true, Ordering::Relaxed))
    {
        return Err(Status::UNSUPPORTED.into());
    }
    Ok(())
}

/// Whether the drivers of the volume were connected again since the start.
static RECONNECTED: AtomicBool = AtomicBool::new(false);

/// A page of boot.img that the firmware's FAT driver holds with the bytes of another one, with no
/// error of the read: `probe-stale-page` gives the first byte changed until the drivers are
/// connected again.
fn injected_stale_page(path: &CStr16, dest: &mut [u8]) {
    if cfg!(feature = "probe-stale-page")
        && path == BOOT_IMAGE_PATH
        && !RECONNECTED.load(Ordering::Relaxed)
    {
        dest[0] ^= 1;
    }
}

/// A size of boot.img that a stale page of the directory gives, with no error, until the drivers
/// are connected again: `probe-stale-size` gives one page less, `probe-large-size` one page more.
fn injected_stale_size(path: &CStr16, size: u64) -> u64 {
    if path != BOOT_IMAGE_PATH || RECONNECTED.load(Ordering::Relaxed) {
        return size;
    }
    if cfg!(feature = "probe-stale-size") {
        size.saturating_sub(PAGE)
    } else if cfg!(feature = "probe-large-size") {
        size + PAGE
    } else {
        size
    }
}

/// boot.img not found until the drivers are connected again (`probe-missing-once`).
fn injected_missing(path: &CStr16) -> uefi::Result {
    if cfg!(feature = "probe-missing-once")
        && path == BOOT_IMAGE_PATH
        && !RECONNECTED.load(Ordering::Relaxed)
    {
        return Status::NOT_FOUND.to_result();
    }
    Ok(())
}

/// The read's side of `injected_open_time_out`: half of the file is read into `dest` and then
/// overwritten with other bytes, so a system that starts shows that the repeat wrote them all.
fn injected_read_time_out(file: &mut RegularFile, dest: &mut [u8]) -> uefi::Result {
    static ASKED: AtomicBool = AtomicBool::new(false);
    if cfg!(feature = "probe-time-out-stays")
        || (cfg!(feature = "probe-time-out-once") && !ASKED.swap(true, Ordering::Relaxed))
    {
        let half = dest.len() / 2;
        file.read(&mut dest[..half])?;
        dest[..half].fill(0xa5);
        return Status::TIMEOUT.to_result();
    }
    Ok(())
}

/// A look at the files that failed: the words of the refusal.
type Look<T> = Result<T, String>;

/// Pages of the firmware for one of the two files, kept from one look to the next.
struct Buffer {
    at: Option<core::ptr::NonNull<u8>>,
    pages: usize,
}

impl Buffer {
    const EMPTY: Buffer = Buffer { at: None, pages: 0 };

    /// The first `len` bytes of the buffer. Pages of another count than the buffer has go back to
    /// the firmware first, so a file whose size changed takes no memory twice.
    fn fit(&mut self, len: u64, place: AllocateType, name: &str) -> Look<&'static mut [u8]> {
        let pages = len.div_ceil(PAGE) as usize;
        if pages != self.pages {
            if let Some(old) = self.at.take() {
                let held = core::mem::take(&mut self.pages);
                // SAFETY: the buffer's own pages; the slice of the look that used them is gone.
                unsafe { boot::free_pages(old, held) }
                    .map_err(|e| format!("cannot free the memory of {name}: {e}"))?;
            }
            let at = boot::allocate_pages(place, MemoryType::LOADER_DATA, pages)
                .map_err(|e| format!("cannot take memory for {name}: {e}"))?;
            (self.at, self.pages) = (Some(at), pages);
        }
        let at = self.at.ok_or_else(|| format!("no memory for {name}"))?;
        // SAFETY: the pages of the buffer, which hold `len` bytes.
        Ok(unsafe { core::slice::from_raw_parts_mut(at.as_ptr(), len as usize) })
    }
}

/// The kernel, the boot image and the list of their digests, as one look read them.
struct Read {
    kernel: &'static mut [u8],
    image: &'static mut [u8],
    list: Vec<u8>,
}

/// One look at the three files: the sizes, the bytes of the two files and their digests in
/// `DIGESTS_PATH`. Both files are checked before anything of theirs is parsed.
fn look(
    volume: &mut Volume,
    kernel: &mut Buffer,
    image: &mut Buffer,
    first_sizes: &mut Option<(u64, u64)>,
) -> Look<Read> {
    let sizes = match *first_sizes {
        Some(sizes) if cfg!(feature = "break-size-kept") => sizes,
        _ => (volume.size(KERNEL_PATH)?, volume.size(BOOT_IMAGE_PATH)?),
    };
    *first_sizes = Some(sizes);
    let (kernel_len, image_len) = sizes;
    if kernel_len < 64 {
        return Err(format!("Image is {kernel_len} bytes"));
    }
    if image_len == 0 || !image_len.is_multiple_of(PAGE) {
        return Err(format!("boot.img is {image_len} bytes: not whole pages"));
    }
    let kernel = kernel.fit(kernel_len, AllocateType::AnyPages, "Image")?;
    volume.read(KERNEL_PATH, kernel)?;
    let below = AllocateType::MaxAddress(BELOW_512_GIB - PAGE);
    let image = image.fit(image_len, below, "boot.img")?;
    volume.read(BOOT_IMAGE_PATH, image)?;
    let length = volume.size(DIGESTS_PATH)?;
    if length > PAGE {
        return Err(format!("{DIGESTS_PATH} is {length} bytes"));
    }
    let mut list = alloc::vec![0; length as usize];
    volume.read(DIGESTS_PATH, &mut list)?;
    if let Some(why) = difference(&list, KERNEL_PATH, "Image", kernel)
        .or_else(|| difference(&list, BOOT_IMAGE_PATH, "boot.img", image))
    {
        return Err(why);
    }
    Ok(Read {
        kernel,
        image,
        list,
    })
}

/// How many times the loader looks at the files before a refusal.
const LOOKS: u32 = if cfg!(feature = "break-no-second-look") {
    1
} else if cfg!(feature = "break-third-look") {
    3
} else {
    2
};

/// Reads the files. A look that fails (a size, a file that is not found or ends early, an error of
/// a read, a digest) is made again from the sizes after the drivers of the volume are connected
/// again: a stall of the disk before the loader or during its reads leaves a stale page of the
/// firmware's cache with no error. The second failure refuses the start.
fn read_files(volume: &mut Volume) -> Read {
    let (mut kernel, mut image) = (Buffer::EMPTY, Buffer::EMPTY);
    let mut sizes = None;
    let mut looks = 1;
    loop {
        let why = match look(volume, &mut kernel, &mut image, &mut sizes) {
            Ok(read) => {
                if looks > 1 {
                    say("efi-loader: the files are right at the second look\n");
                }
                return read;
            }
            Err(why) => why,
        };
        if looks == LOOKS {
            refuse(&why);
        }
        looks += 1;
        say(&format!("efi-loader: {why}: reading the files again\n"));
        if !cfg!(feature = "break-no-reconnect") {
            volume.reconnect_or_refuse();
        }
    }
}

/// What is wrong with the file `path` as read, by its line `name` of `list`.
fn difference(list: &[u8], path: &CStr16, name: &str, bytes: &[u8]) -> Option<String> {
    match digest::matches(list, name, bytes) {
        Some(same) if same || cfg!(feature = "break-no-digest") => None,
        Some(_) => Some(format!(
            "{path}: its SHA-256 differs from the line in {DIGESTS_PATH}"
        )),
        None => Some(format!("{DIGESTS_PATH} has no line for {path}")),
    }
}

// ---- the memory map ---------------------------------------------------------

/// One snapshot of the map: the descriptors, and the key.
struct Map {
    descs: Vec<Desc>,
}

fn boot_services() -> *mut uefi_raw::table::boot::BootServices {
    let st = uefi::table::system_table_raw().expect("system table");
    // SAFETY: the system table is valid for the loader's whole run.
    unsafe { (*st.as_ptr()).boot_services }.cast()
}

/// A raw `GetMemoryMap` into `buf`: the key, the descriptor stride and the
/// bytes used; Err carries the status and, for BUFFER_TOO_SMALL, the size.
fn raw_map(buf: &mut [u8]) -> Result<(usize, usize, usize), (Status, usize)> {
    let mut size = buf.len();
    let (mut key, mut stride, mut version) = (0usize, 0usize, 0u32);
    let bs = boot_services();
    // SAFETY: the buffer is valid for `size` bytes; the service is the firmware's.
    let status = unsafe {
        ((*bs).get_memory_map)(
            &mut size,
            buf.as_mut_ptr().cast(),
            &mut key,
            &mut stride,
            &mut version,
        )
    };
    if status == Status::SUCCESS {
        Ok((key, stride, size))
    } else {
        Err((status, size))
    }
}

fn parse_map(buf: &[u8], stride: usize, used: usize) -> Vec<Desc> {
    let u64_at = |o: usize| u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
    (0..used / stride)
        .map(|i| {
            let o = i * stride;
            Desc {
                ty: u32::from_le_bytes(buf[o..o + 4].try_into().unwrap()),
                phys: u64_at(o + 8),
                pages: u64_at(o + 24),
                attr: u64_at(o + 32),
            }
        })
        .collect()
}

/// Pages that outlive the loader's heap: the buffer of the memory map (the
/// first call's size and room for 16 more descriptors, the note, 4.4).
fn pages(count: usize) -> &'static mut [u8] {
    let p = boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, count)
        .unwrap_or_else(|e| refuse(&format!("out of memory: {e}")));
    // SAFETY: freshly allocated pages, ours for good.
    unsafe { core::slice::from_raw_parts_mut(p.as_ptr(), count * PAGE as usize) }
}

fn snapshot(buf: &mut [u8]) -> Map {
    let (_, stride, used) =
        raw_map(buf).unwrap_or_else(|(s, _)| refuse(&format!("GetMemoryMap: {s:?}")));
    Map {
        descs: parse_map(buf, stride, used),
    }
}

// ---- the tables -----------------------------------------------------------

struct Acpi {
    platform: Platform,
    /// The tables that passed their checks, by signature.
    tables: Vec<([u8; 4], &'static [u8])>,
    rejected: Vec<([u8; 4], firmware_tree::Error)>,
}

fn read_acpi() -> Acpi {
    let rsdp_at = uefi::system::with_config_table(|tables| {
        tables
            .iter()
            .find(|t| t.guid == uefi::table::cfg::ConfigTableEntry::ACPI2_GUID)
            .map(|t| t.address as u64)
    })
    .unwrap_or_else(|| refuse(&"no ACPI 2.0 table in the EFI configuration table"));
    // SAFETY: the firmware's tables, in memory that stays mapped until the exit.
    let at = |addr: u64, len: usize| -> Option<&'static [u8]> {
        (addr != 0).then(|| unsafe { core::slice::from_raw_parts(addr as *const u8, len) })
    };
    let rsdp = at(rsdp_at, 36).unwrap_or_else(|| refuse(&"no RSDP"));
    let xsdt_at = acpi::xsdt_address(rsdp).unwrap_or_else(|e| refuse(&e));
    let header = at(xsdt_at, acpi::HEADER_SIZE).unwrap_or_else(|| refuse(&"no XSDT"));
    let xsdt_len = acpi::u32_at(header, 4).unwrap_or(0) as usize;
    ensure!(
        (acpi::HEADER_SIZE..=acpi::MAX_TABLE).contains(&xsdt_len),
        "the XSDT's length is {xsdt_len}"
    );
    let xsdt = at(xsdt_at, xsdt_len).unwrap_or_else(|| refuse(&"no XSDT"));
    let tables = Tables::read(xsdt, at).unwrap_or_else(|e| refuse(&e));
    let platform = Platform::from_tables(&tables).unwrap_or_else(|e| refuse(&e));
    ensure!(
        !platform.dma_translated,
        "an SMMU stands in front of the root complex: the devices of this system address physical memory"
    );
    let kept = tables
        .tables
        .iter()
        .map(|t| (t.signature, t.data))
        .collect();
    Acpi {
        platform,
        tables: kept,
        rejected: tables.rejected.clone(),
    }
}

// ---- the summary --------------------------------------------------------------

fn summary_cpu() {
    let el = cpu::current_el();
    say(&format!(
        "efi-loader: CurrentEL={el} MPIDR_EL1={:#x} SCTLR={:#x} CNTFRQ_EL0={} ID_AA64MMFR0_EL1={:#x}\n",
        cpu::mpidr(),
        cpu::sctlr(),
        cpu::cntfrq(),
        cpu::id_aa64mmfr0()
    ));
    ensure!(
        cpu::mpidr() & 0xff == 0,
        "the boot CPU's Aff0 is not 0: head.S parks every CPU with Aff0 other than 0"
    );
    if el == 2 {
        let hcr = cpu::hcr_el2();
        say(&format!("efi-loader: HCR_EL2={hcr:#x}\n"));
        ensure!(
            hcr & (1 << 34) == 0,
            "HCR_EL2.E2H is set: the kernel's EL2 drop assumes a firmware without VHE"
        );
    }
}

// ---- the dump of the tables (feature `dump`) ----------------------------------

fn dump(root: &mut Directory, tables: &[([u8; 4], &[u8])], map: &[Desc]) -> ! {
    use uefi::proto::media::file::FileAttribute as A;
    let mut dir = match root
        .open(
            cstr16!("stafeto\\dump"),
            FileMode::CreateReadWrite,
            A::DIRECTORY,
        )
        .ok()
        .and_then(|h| h.into_directory())
    {
        Some(d) => d,
        None => refuse(&"cannot create \\stafeto\\dump (is the disk read-only?)"),
    };
    let mut write = |name: &str, bytes: &[u8]| {
        let mut buf16 = [0u16; 32];
        let name16 = CStr16::from_str_with_buf(name, &mut buf16).expect("name");
        // A file of an earlier dump goes first: a write does not shorten it.
        if let Ok(old) = dir.open(name16, FileMode::ReadWrite, A::empty()) {
            let _ = old.delete();
        }
        let handle = dir
            .open(name16, FileMode::CreateReadWrite, A::empty())
            .unwrap_or_else(|e| refuse(&format!("cannot create {name}: {e}")));
        let Some(mut f) = handle.into_regular_file() else {
            refuse(&"not a file")
        };
        f.write(bytes)
            .unwrap_or_else(|_| refuse(&format!("cannot write {name}")));
        f.flush().ok();
    };
    for (i, (sig, data)) in tables.iter().enumerate() {
        let sig = core::str::from_utf8(sig).unwrap_or("____");
        write(&format!("{i:02}-{sig}.bin"), data);
    }
    // The map as 32-byte records: type, phys, pages, attr (little endian).
    let mut raw = Vec::new();
    for d in map {
        raw.extend(u64::from(d.ty).to_le_bytes());
        raw.extend(d.phys.to_le_bytes());
        raw.extend(d.pages.to_le_bytes());
        raw.extend(d.attr.to_le_bytes());
    }
    write("memmap.bin", &raw);
    let mut guids = String::new();
    uefi::system::with_config_table(|t| {
        for e in t {
            let _ = writeln!(guids, "{}", e.guid);
        }
    });
    write("cfgtab.txt", guids.as_bytes());
    say("efi-loader: dump written, stopping\n");
    loop {
        // SAFETY: waits for an event.
        unsafe { core::arch::asm!("wfe") };
    }
}

// ---- the main path ----------------------------------------------------------------

struct Loaded {
    kernel: Region,
    tree: Region,
    image: Region,
}

fn write_tree(blob: &[u8], at: Region) {
    ensure!(
        blob.len() as u64 <= efimap::TREE_ROOM,
        "the tree is {} bytes, over its room",
        blob.len()
    );
    // SAFETY: the tree's room, allocated for it and ours.
    let dest =
        unsafe { core::slice::from_raw_parts_mut(at.base as *mut u8, efimap::TREE_ROOM as usize) };
    dest[..blob.len()].copy_from_slice(blob);
    dest[blob.len()..].fill(0);
}

/// What the tree gets of the identity seed of the VPN image, kept in statics so that the
/// functions of every other image keep their shape: whether the seed's placeholder (32 zeros)
/// goes into the tree, and the failure code (0 for none).
#[cfg(feature = "vpn-identity")]
static IDENTITY_PLACEHOLDER: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "vpn-identity")]
static IDENTITY_FAILED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Where the identity seed lies in the blob of the last `make_tree` (0 for none): the offset
/// the kernel's own parser found it at.
#[cfg(feature = "vpn-identity")]
static IDENTITY_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The tree for `map`, checked as the kernel will read it.
fn make_tree(
    platform: &Platform,
    map: &[Desc],
    loaded: &Loaded,
    boot_mpidr: u64,
    seed: &[u8],
) -> (Vec<u8>, Classified, check::Summary, Option<Region>) {
    let protect = [
        Region {
            base: loaded.kernel.base,
            size: loaded.kernel.size + efimap::TREE_ROOM,
        },
        loaded.tree,
        loaded.image,
    ];
    let classified = efimap::classify(map, &protect).unwrap_or_else(|e| refuse(&e));
    let blob = tree::build(&tree::Input {
        platform,
        memory: &classified,
        initrd: loaded.image,
        boot_mpidr,
        seed,
        #[cfg(feature = "vpn-identity")]
        identity: if IDENTITY_PLACEHOLDER.load(core::sync::atomic::Ordering::Relaxed) {
            &[0; firmware_tree::identity::IDENTITY_BYTES]
        } else {
            &[]
        },
        #[cfg(feature = "vpn-identity")]
        identity_failed: match IDENTITY_FAILED.load(core::sync::atomic::Ordering::Relaxed) {
            0 => None,
            code => Some(code),
        },
    })
    .unwrap_or_else(|e| refuse(&e));
    let at = Placement {
        kernel: loaded.kernel,
        tree: Region {
            base: loaded.tree.base,
            size: blob.len() as u64,
        },
        boot_image: loaded.image,
    };
    let (summary, info) = check::check(&blob, &at).unwrap_or_else(|e| refuse(&e));
    #[cfg(feature = "vpn-identity")]
    IDENTITY_AT.store(
        info.identity_copies
            .as_slice()
            .first()
            .map_or(0, |r| r.base),
        core::sync::atomic::Ordering::Relaxed,
    );
    (blob, classified, summary, info.seed)
}

fn report(platform: &Platform, classified: &Classified, s: &check::Summary, tree_bytes: usize) {
    let st = &classified.stats;
    say(&format!(
        "efi-loader: map {} descriptors; memory {} -> {}, reserved {} -> {}, lost {} bytes\n",
        st.descriptors, st.memory_before, st.memory, st.reserved_before, st.reserved, st.lost_bytes
    ));
    say(&format!(
        "efi-loader: tree {tree_bytes} bytes; cpus {}, no-map {}, usable pieces {}, msi-map {}\n",
        s.cpus, s.no_map, s.usable, s.msi_entries
    ));
    for w in &platform.warnings {
        say(&format!("efi-loader: warning: {w}\n"));
    }
}

/// What the tables said, for the first boot on a machine nobody can look at:
/// the console, the interrupt controller, PSCI.
fn describe(p: &Platform) {
    match &p.uart {
        Some(u) => say(&format!(
            "efi-loader: SPCR type {:#x} space 0 bit width {} access size {} address {:#x}, {}\n",
            u.interface_type,
            u.bit_width,
            u.access_size,
            u.base,
            match u.kind {
                firmware_tree::platform::UartKind::Pl011 => String::from("PL011"),
                firmware_tree::platform::UartKind::Ns16550 => {
                    let (shift, width) = u.regs().unwrap_or((0, 0));
                    format!("16550 shift {shift} width {width}")
                }
            }
        )),
        None => say("efi-loader: no SPCR console\n"),
    }
    if let Some(g) = &p.gic {
        say(&format!(
            "efi-loader: GICD {:#x} version {}; GICR ranges {:x?}\n",
            g.distributor, g.version, g.redistributors
        ));
    }
    for its in &p.its {
        say(&format!(
            "efi-loader: ITS id {} at {:#x}\n",
            its.id, its.base
        ));
    }
    say(&format!(
        "efi-loader: PSCI {}\n",
        match p.psci_hvc {
            Some(true) => "HVC",
            Some(false) => "SMC",
            None => "absent",
        }
    ));
}

/// The planted fault `break-writes-sector`: one sector of the loader's own volume is read and
/// written back with the same bytes.
#[cfg(feature = "break-writes-sector")]
fn write_one_sector() {
    use uefi::boot::{OpenProtocolAttributes, OpenProtocolParams};
    use uefi::proto::loaded_image::LoadedImage;
    use uefi::proto::media::block::BlockIO;
    let me = boot::image_handle();
    let params = |handle| OpenProtocolParams {
        handle,
        agent: me,
        controller: None,
    };
    // SAFETY: the loader's own image handle and the device it was loaded from, opened without
    // exclusivity; the protocols stay open until the exit.
    let image = unsafe {
        boot::open_protocol::<LoadedImage>(params(me), OpenProtocolAttributes::GetProtocol)
    }
    .unwrap_or_else(|e| refuse(&format!("no loaded-image protocol: {e}")));
    let device = image
        .device()
        .unwrap_or_else(|| refuse(&"the loader's image has no device"));
    // SAFETY: as above.
    let mut block = unsafe {
        boot::open_protocol::<BlockIO>(params(device), OpenProtocolAttributes::GetProtocol)
    }
    .unwrap_or_else(|e| refuse(&format!("no block protocol on the loader's volume: {e}")));
    let (id, size) = (
        block.media().media_id(),
        block.media().block_size() as usize,
    );
    let mut sector = alloc::vec![0u8; size];
    block
        .read_blocks(id, 0, &mut sector)
        .unwrap_or_else(|e| refuse(&format!("cannot read sector 0: {e}")));
    block
        .write_blocks(id, 0, &sector)
        .unwrap_or_else(|e| refuse(&format!("cannot write sector 0: {e}")));
    say("efi-loader: break: one sector written\n");
    core::mem::forget(block);
    core::mem::forget(image);
}

#[entry]
fn main() -> Status {
    // The counter is read before the first line, so that the console's time is in the phase.
    let entry = cpu::cntvct();
    say("efi-loader: stafeto EFI loader\n");
    say(&format!(
        "efi-loader: stamp entry {entry} hz {}\n",
        cpu::cntfrq()
    ));
    summary_cpu();
    // The probe build asks the TPM first, while the boot services are alive and before any
    // file is read, so that a disk with the loader alone shows the probe.
    #[cfg(feature = "tpm-probe")]
    tpm::probe();
    let boot_mpidr = cpu::mpidr() & MPIDR_AFFINITY;

    let mut volume = Volume::of_the_loader();
    #[cfg(feature = "break-writes-sector")]
    write_one_sector();
    let Acpi {
        mut platform,
        tables,
        rejected,
    } = read_acpi();
    CONDUIT.store(
        match platform.psci_hvc {
            Some(true) => 1,
            Some(false) => 2,
            None => 0,
        },
        core::sync::atomic::Ordering::Relaxed,
    );
    // A GICD of version 0 takes its version from GICD_PIDR2 (ACPI 6.5).
    platform
        .resolve_gic_version(|address| {
            // SAFETY: the distributor's register block, which the firmware maps.
            unsafe { port::read32(address) }
        })
        .unwrap_or_else(|e| refuse(&e));
    describe(&platform);
    for (sig, e) in &rejected {
        say(&format!(
            "efi-loader: warning: table {}: {e}\n",
            core::str::from_utf8(sig).unwrap_or("????")
        ));
    }
    if let Some(u) = &platform.uart {
        port::remember(u);
    }

    // The buffers first, then the map that finds the slot: an allocation
    // after the map could take the slot's pages.
    let buf = pages(16);
    let Read {
        kernel,
        image: image_buf,
        list,
    } = read_files(&mut volume);
    let image_size = check::image_size(kernel).unwrap_or_else(|e| refuse(&e));
    let first = snapshot(buf);
    if cfg!(feature = "dump") {
        dump(&mut volume.root(), &tables, &first.descs);
    }
    let slot_len = up(image_size) + efimap::TREE_ROOM;
    let slot = efimap::find_slot(&first.descs, slot_len).unwrap_or_else(|| {
        refuse(&"no 2 MiB aligned free memory for the kernel inside one GiB of 1..511")
    });
    boot::allocate_pages(
        AllocateType::Address(slot),
        MemoryType::LOADER_DATA,
        (slot_len / PAGE) as usize,
    )
    .unwrap_or_else(|e| refuse(&format!("cannot take {slot:#x} for the kernel: {e}")));
    // SAFETY: the slot was just allocated for the kernel and the tree.
    let place = unsafe { core::slice::from_raw_parts_mut(slot as *mut u8, slot_len as usize) };
    place[..kernel.len()].copy_from_slice(kernel);
    place[kernel.len()..].fill(0);
    // The kernel once more, where it will run: this covers the copy.
    if let Some(why) = difference(&list, KERNEL_PATH, "Image", &place[..kernel.len()]) {
        refuse(&why);
    }

    // The tree's address: after the image in the slot (the break puts it across a GiB boundary).
    let tree_base = efimap::tree_base(slot, image_size);
    if tree_base < slot || tree_base >= slot + slot_len {
        boot::allocate_pages(
            AllocateType::Address(tree_base & !(PAGE - 1)),
            MemoryType::LOADER_DATA,
            (efimap::TREE_ROOM / PAGE) as usize,
        )
        .unwrap_or_else(|e| refuse(&format!("cannot take {tree_base:#x} for the tree: {e}")));
    }

    // The ladder first: it may pause, and the time of the start is read after it.
    ladder::start(image_buf);
    stamp_time(image_buf);
    if !cfg!(feature = "break-no-stamp") {
        stamp("files");
    }

    let loaded = Loaded {
        kernel: Region {
            base: slot,
            size: image_size,
        },
        tree: Region {
            base: tree_base,
            size: efimap::TREE_ROOM,
        },
        image: Region {
            base: image_buf.as_ptr() as u64,
            size: image_buf.len() as u64,
        },
    };
    say(&format!(
        "efi-loader: kernel {:#x}+{:#x}, tree {:#x}, boot image {:#x}+{:#x}\n",
        loaded.kernel.base,
        loaded.kernel.size,
        loaded.tree.base,
        loaded.image.base,
        loaded.image.size
    ));

    // The sources of random bytes, while the boot services are alive: the
    // seed goes to `/chosen/rng-seed` and the kernel clears it there. The
    // line names the sources and no byte.
    // The VPN image asks the TPM first: its random bytes are a source of the seed, and its
    // identity goes to `/chosen/stafeto,identity-seed`.
    #[cfg(feature = "vpn-identity")]
    let mut id = identity::collect();
    let mut found = rng::collect(
        CONDUIT.load(core::sync::atomic::Ordering::Relaxed),
        #[cfg(feature = "vpn-identity")]
        id.random.take(),
    );
    match &found.seed {
        Some(seed) => say(&format!(
            "efi-loader: boot seed {} bytes ({})\n",
            seed.len(),
            found.sources.join(", ")
        )),
        None => say(
            "efi-loader: no source of random bytes (efi-rng, smccc-trng, rndr): the kernel gets no boot seed\n",
        ),
    }
    // No source of random bytes at all: no identity either, and the code says why. The VPN
    // service then starts no tunnel and answers nothing (stafeto-design
    // tasks/2026-12-22-vpn-keys-decision.md, section 4).
    #[cfg(feature = "vpn-identity")]
    if found.seed.is_none()
        && let Some(withheld) = id.seed.as_mut()
    {
        // Erased where it lies: `take` would leave the bytes behind in `id`.
        posix_random::erase(withheld);
        id.seed = None;
        id.failed = Some(identity::NO_ENTROPY);
        say("efi-loader: identity: no source of random bytes at all: the identity is withheld\n");
    }
    #[cfg(feature = "vpn-identity")]
    if let Some(seed) = &id.seed {
        identity::announce(seed);
    }
    // The heap never frees: the tree is built with a placeholder of zeros, and
    // the seed is written into the tree's room as the last step.
    // The seed stays in `found` and is erased there (a `take` would leave the bytes in `found`).
    let placeholder: Vec<u8> = found
        .seed
        .as_ref()
        .map_or_else(Vec::new, |s| firmware_tree::seed::for_tree(s).to_vec());

    // The tree is built with 32 zeros for the identity seed (the heap never frees), and the
    // real bytes are written into the room as the last step.
    #[cfg(feature = "vpn-identity")]
    {
        IDENTITY_PLACEHOLDER.store(id.seed.is_some(), core::sync::atomic::Ordering::Relaxed);
        IDENTITY_FAILED.store(
            id.failed.unwrap_or(0),
            core::sync::atomic::Ordering::Relaxed,
        );
    }

    // The trial tree from the map as it is now, with the boot services alive.
    let trial = snapshot(buf);
    let (mut blob, classified, summary, _) =
        make_tree(&platform, &trial.descs, &loaded, boot_mpidr, &placeholder);
    report(&platform, &classified, &summary, blob.len());
    write_tree(&blob, loaded.tree);
    posix_random::erase(&mut blob);

    // The exit, with the 64 KiB buffer allocated for the map (a few hundred
    // descriptors fit; the call reports BUFFER_TOO_SMALL otherwise).
    say("efi-loader: leaving the boot services\n");
    let (final_map, tries) = exit_boot_services(buf);
    EXITED.store(true, core::sync::atomic::Ordering::Relaxed);
    // The first line through the port: if the console is silent from here on,
    // this is the one that shows the exit worked.
    say(&format!(
        "efi-loader: boot services left after {tries} attempt(s)\n"
    ));
    let (mut blob, _, _, at) = make_tree(&platform, &final_map, &loaded, boot_mpidr, &placeholder);
    write_tree(&blob, loaded.tree);
    posix_random::erase(&mut blob);
    if let Some(bytes) = found.seed.as_mut() {
        // No property to patch only under `break-no-seed`, which leaves it out.
        if let Some(at) = at {
            // SAFETY: the tree's room, allocated for it and ours.
            let room = unsafe {
                core::slice::from_raw_parts_mut(
                    loaded.tree.base as *mut u8,
                    efimap::TREE_ROOM as usize,
                )
            };
            ensure!(
                firmware_tree::seed::patch(room, at.base as usize, bytes),
                "the seed does not fit the tree"
            );
        }
        posix_random::erase(bytes);
    }
    // The identity seed goes into the tree's room the same way, and its stack copy is erased.
    #[cfg(feature = "vpn-identity")]
    if let Some(bytes) = id.seed.as_mut() {
        let at = IDENTITY_AT.load(core::sync::atomic::Ordering::Relaxed);
        // SAFETY: the tree's room, allocated for it and ours.
        let room = unsafe {
            core::slice::from_raw_parts_mut(loaded.tree.base as *mut u8, efimap::TREE_ROOM as usize)
        };
        ensure!(
            at != 0 && firmware_tree::identity::patch(room, at as usize, bytes),
            "the identity seed does not fit the tree"
        );
        posix_random::erase(bytes);
    }
    // The part of the kernel's own check that the tree's size decides was
    // done with this blob: the tree region is now the final one.

    stamp("exit");

    // The hand-over (the note, 2.2 items 3 to 5).
    // SAFETY: the ranges are the loader's own allocations, and boot services are gone.
    unsafe {
        say(&format!(
            "efi-loader: entering kernel at {:#x}, tree {:#x}\n",
            loaded.kernel.base, loaded.tree.base
        ));
        if !cfg!(feature = "break-clean") {
            cpu::clean_range(loaded.kernel.base, loaded.kernel.size + efimap::TREE_ROOM);
            cpu::clean_range(loaded.tree.base, efimap::TREE_ROOM);
            cpu::clean_range(loaded.image.base, loaded.image.size);
            let (t, len) = cpu::trampoline();
            cpu::clean_range(t, len);
        }
        say("efi-loader: jumping\n");
        stamp("jump");
        #[cfg(feature = "early-marks")]
        let mark_port = port::mark_base();
        #[cfg(feature = "early-marks")]
        say(&format!("efi-loader: stage marks to {mark_port:#x}\n"));
        #[cfg(not(feature = "early-marks"))]
        let mark_port = 0;
        cpu::enter_kernel(loaded.kernel.base, loaded.tree.base, mark_port)
    }
}

/// The seconds since the epoch of the firmware's time (UEFI GetTime, read while the boot
/// services run), or why there are none.
fn firmware_time() -> Result<u64, String> {
    let time = uefi::runtime::get_time().map_err(|e| format!("{:?}", e.status()))?;
    rtc::from_efi(
        time.year(),
        time.month(),
        time.day(),
        time.hour(),
        time.minute(),
        time.second(),
        time.time_zone().unwrap_or(0x7FF),
    )
    .ok_or_else(|| {
        format!(
            "the firmware says {}-{:02}-{:02} {:02}:{:02}:{:02}, before 2026 or out of range",
            time.year(),
            time.month(),
            time.day(),
            time.hour(),
            time.minute(),
            time.second()
        )
    })
}

/// Writes the firmware's time into the file `boot-time` of the boot image in memory, where the
/// clock service starts CLOCK_REALTIME on machines without a PL031 (EC2). Any failure leaves
/// the image as it was and the boot goes on.
fn stamp_time(image: &mut [u8]) {
    let seconds = match firmware_time() {
        Ok(seconds) => seconds,
        Err(why) => {
            say(&format!("efi-loader: no time from GetTime ({why})\n"));
            return;
        }
    };
    if rtc::stamp(image, seconds) {
        say(&format!("efi-loader: time {seconds} from GetTime\n"));
    } else {
        say("efi-loader: boot.img has no boot-time file\n");
    }
}

/// `GetMemoryMap` and `ExitBootServices` into `buf`, again on a stale key
/// (UEFI 2.10, "EFI_BOOT_SERVICES.ExitBootServices()"), at most 4 times: the
/// wrapper of the `uefi` crate retries once and resets the machine on a
/// second failure, which hides the cause. Returns the final map and the
/// attempts. After the first call only memory services are allowed, so a
/// failure is said through the port of the SPCR.
fn exit_boot_services(buf: &mut [u8]) -> (Vec<Desc>, u32) {
    let handle = boot::image_handle();
    let max_tries = if cfg!(feature = "break-ebs-retry") {
        1
    } else {
        4
    };
    for attempt in 1..=max_tries {
        let (key, stride, used) = match raw_map(buf) {
            Ok(m) => m,
            Err((s, need)) => {
                EXITED.store(true, core::sync::atomic::Ordering::Relaxed);
                refuse(&format!(
                    "GetMemoryMap before the exit: {s:?}, needs {need} bytes, has {}",
                    buf.len()
                ))
            }
        };
        // A page taken between the map and the exit makes the key stale.
        if cfg!(feature = "stale-key") && attempt == 1 {
            let _ = boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 1);
        }
        let bs = boot_services();
        // SAFETY: the loader holds no reference to boot-services data that it uses afterwards.
        let status = unsafe { ((*bs).exit_boot_services)(handle.as_ptr(), key) };
        if status == Status::SUCCESS {
            return (parse_map(buf, stride, used), attempt);
        }
        EXITED.store(true, core::sync::atomic::Ordering::Relaxed);
        if status != Status::INVALID_PARAMETER {
            refuse(&format!("ExitBootServices: {status:?}"));
        }
        if attempt == max_tries {
            refuse(&format!(
                "ExitBootServices: stale memory map key after {attempt} attempts"
            ));
        }
    }
    unreachable!()
}
