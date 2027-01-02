// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! init, the first program (spec 13.4), which from milestone 1.4c lives as
//! long as the system. It checks its table of services
//! (init::table::TABLE) before anything else, and refuses a table it could
//! not keep its promises with, or one whose program the boot image lacks,
//! with the line `init: table refused: <reason>` and the code 2, which the
//! kernel ends with a panic (spec 7.9). Then it maps the boot image, makes
//! its channel, starts its worker thread (worker.rs), which loads the
//! records of the table in the order of their dependencies, and serves the
//! channel from its main thread at 63 (serve.rs), where it restarts the
//! services that fail. Once the first start of each record is done, or
//! waits for quota, it prints `init: services started`.

#![no_std]
#![no_main]

#[cfg(any(
    feature = "wdog-load",
    feature = "break-wdog-feed-thread",
    feature = "wdog-worker-job"
))]
mod feed_probe;
mod relay;
mod serve;
mod worker;

use abi::{Access, Rights};
use bootimg::{BootImage, Program};
use core::cell::UnsafeCell;
use init::ethernet;
use init::framebuffer;
use init::labels::Labels;
use init::resolve::{self, Store};
use init::ssh_key;
use init::table::{self, At, MAX_RECORDS, Record, TABLE};
use proto_init::{OWN_ARGS_MAX, SERVICE_ARGS_FIXED};
use rt::handle::{Memory, Process};
use rt::service::Config;
use rt::{Handle, mmio, println, sys};

rt::entry!(main);

// The arguments init gives a record fit the start data of rt (spec 13.3).
const _: () = assert!(SERVICE_ARGS_FIXED + OWN_ARGS_MAX <= rt::startup::ARGS_MAX);
// Init lives on the stack of the main thread (80 KiB, INIT_STACK_SIZE of
// xtask), and `Init::new` holds the structure twice (the one it builds and
// the one it returns): the limit keeps 2 x size well below the stack, so that
// the frames of the handlers, the start of the services and the stop of the
// system have room. `Init` measured 24 500 bytes with 16 records (the handles of the eight
// DMA objects of each record's instance, table::MAX_DMA, for the network
// service with two devices, and the ten names of each giver, since the
// network service on EC2 holds `llq` and `msi` as well, are most of it, and
// the state of the stop of the system, shutdown::Stop in an Option, about 40
// bytes): 2 x 24 500 was 48 KiB of the 64. The table of the
// layered image on EC2 has 17 records with `cwrelay` (the 17th record adds about 1.5 KiB), so the
// stack is 80 KiB. What grows with the records and is used by the main thread alone lies in
// statics (serve::Room: the counts of the overruns, the stamps of the boot timeline, the
// programs of the records, the note of a first miss). The largest build, `aws-otel` with 18
// records, is 26 928 bytes, most of it the entries of the records (1 456 bytes each).
//
// The bound stands for the stack: two copies are 58 KiB of the 80 KiB at the bound and leave
// 22 KiB for the frames. `cargo xtask image-variants` prints the size in each variant.
const INIT_BOUND: usize = 29 * 1024;
const _: () = assert!(core::mem::size_of::<serve::Init>() <= INIT_BOUND);

// The size and the bound as absolute symbols of the program, which take no room in it:
// `cargo xtask image-variants` reads them.
core::arch::global_asm!(
    ".globl stafeto_init_struct_size, stafeto_init_struct_bound",
    ".set stafeto_init_struct_size, {size}",
    ".set stafeto_init_struct_bound, {bound}",
    size = const core::mem::size_of::<serve::Init>(),
    bound = const INIT_BOUND,
);

/// Where init maps the boot image, read-only, for as long as it lives: the
/// programs it loads are read from there.
const IMAGE: usize = 0x50_0000_0000;
/// The priority of the slot of label 0 of init's channel: no handle
/// without a label with SEND or NOTIFY ever leaves init.
const CHANNEL_PRIORITY: u8 = 1;
/// The sessions of init's channel: those of the instance of each record,
/// and of the one before it until its CLIENT_GONE.
const SESSIONS: usize = 2 * MAX_RECORDS;
/// Init's code for a table it refuses.
const REFUSED: u64 = 2;

/// The marker of `xtask`'s check of the built programs (`disasm::program_marker`).
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn stafeto_align_marker(bytes: &[u8; 8]) -> u64 {
    u64::from_le_bytes(*bytes)
}

#[used]
static KEEP_ALIGN_MARKER: extern "C" fn(&[u8; 8]) -> u64 = stafeto_align_marker;

fn main(_: u64) -> u64 {
    let entry = rt::time::now();
    let init = rt::init_handles().expect("init's first handles come once");
    // The console gets a copy with DEBUG alone; init keeps the resource
    // for the windows, the bindings and the consoles it gives.
    if let Ok(console) = sys::handle_duplicate(&init.resource, Rights::DEBUG) {
        rt::console::set(console);
    }
    // The probes of the kernel's end of the system (xtask init-end).
    if cfg!(feature = "end-off") {
        return abi::INIT_END_OFF;
    }
    if cfg!(feature = "end-reset") {
        return abi::INIT_END_RESET;
    }
    if cfg!(feature = "end-panic") {
        return 1;
    }
    // The planted fault: the watchdog armed before the table is checked, so
    // that a refused table boots for ever.
    if cfg!(feature = "break-wdog-arm-first") {
        sys::watchdog(&init.resource, init::feed::PERIOD_NS).expect("init arms the watchdog");
    }
    let armed_probe = cfg!(any(
        feature = "wdog-arm-hang",
        feature = "wdog-arm-panic",
        feature = "wdog-arm-off",
        feature = "wdog-arm-block"
    ));
    if armed_probe {
        let armed =
            sys::watchdog(&init.resource, abi::WATCHDOG_MIN_NS).expect("init arms the watchdog");
        println!("init: the watchdog call answers armed={}", u8::from(armed));
        if cfg!(feature = "wdog-arm-hang") {
            loop {
                core::hint::spin_loop();
            }
        }
        if cfg!(feature = "wdog-arm-block") {
            // Nothing sends to this channel: init waits for ever and every
            // CPU is idle.
            let channel = sys::channel_create(1).expect("a channel of the probe");
            println!("init: the probe waits for ever");
            let _ = sys::receive(&channel);
        }
        if cfg!(feature = "wdog-arm-panic") {
            // The probe of a report that sticks waits for this line: the report prints nothing.
            println!("init: the watchdog probe exits into a panic");
        }
        return if cfg!(feature = "wdog-arm-off") {
            abi::INIT_END_OFF
        } else {
            1
        };
    }
    if let Err(e) = table::check(TABLE) {
        println!("init: table refused: {e}");
        return REFUSED;
    }
    if (table::PLATFORM.is_some() || resolve::needs(TABLE)) && !resolved(&init) {
        return REFUSED;
    }
    apply_mode(&init.process, &init.boot_image);
    let table = table::table();
    let order = match table::check(table) {
        Ok(order) => order,
        Err(e) => {
            println!("init: table refused after the places were found: {e}");
            return REFUSED;
        }
    };
    // The identity of the server is read first and once: the key leaves the page before any
    // service runs (`worker::identity_start`).
    worker::identity_start(&init.process, init.identity);
    // An image with no entropy service has no use for the boot seed: the page
    // is wiped and its handle closed.
    let seed = if table.iter().any(|r| r.name == table::ENTROPY_SERVICE) {
        Some(init.seed)
    } else {
        wipe_seed(&init.process, init.seed);
        None
    };
    // The copy of the device tree is read once, and its memory goes back to init's quota before
    // any service starts.
    from_tree(&init.process, init.device_tree, table);
    let programs = match programs(&init.process, &init.boot_image) {
        Ok(programs) => programs,
        Err(r) => {
            println!(
                "init: table refused: {} has no program {} in the boot image",
                r.name, r.program
            );
            return REFUSED;
        }
    };
    let channel = sys::channel_create(CHANNEL_PRIORITY).expect("init makes its channel");
    let mut labels = Labels::new();
    let label = labels.next().expect("the first label");
    let worker = worker::Worker::start(
        &init.process,
        &channel,
        &init.resource,
        label,
        init.boot_image,
        seed,
    )
    .expect("init starts its worker thread");
    let mut service = serve::Init::new(
        init.process,
        init.thread,
        &channel,
        init.resource,
        worker,
        labels,
        programs,
    );
    service.stamp(init::stamps::Kind::Entry, 0, entry);
    // The table is checked, and nothing runs yet: from here on a machine
    // whose init stops answering starts again.
    service.start_feed();
    #[cfg(any(
        feature = "wdog-load",
        feature = "break-wdog-feed-thread",
        feature = "wdog-starve-worker"
    ))]
    service.start_feed_probe();
    service.start(&channel, &order);
    #[cfg(feature = "steps")]
    {
        rt::service::report_steps(6);
        rt::service::table_steps_from(16);
    }
    let config = Config {
        issued: 0,
        heartbeat: None,
    };
    let error = rt::service::run::<_, SESSIONS, 1>(&channel, &mut service, config);
    panic!("init stopped serving its channel: {error:?}")
}

/// Where init maps the boot image to read the mode of the start.
const MODE_WINDOW: usize = 0x62_0000_0000;

/// The room of the table of a mode below the normal one, which lives as long as init.
struct ModeRoom(UnsafeCell<init::safe::Store>);

// SAFETY: `apply_mode` hands it out once, on init's main thread, before any other thread of
// init exists.
unsafe impl Sync for ModeRoom {}

static MODE_ROOM: ModeRoom = ModeRoom(UnsafeCell::new(init::safe::Store::EMPTY));

/// Makes the table of the mode that the boot loader wrote into the boot image the table of
/// init (`init::safe`), when that mode is below the normal one and the table has one.
fn apply_mode(own: &Handle<Process>, image: &Handle<Memory>) {
    let size = sys::memory_info(image).map_or(0, |info| info.size);
    if sys::mem_map(own, image, 0, size, MODE_WINDOW, Access::Read).is_err() {
        return;
    }
    // SAFETY: the image is mapped read-only at MODE_WINDOW until the unmap below, and nothing
    // reads it after that.
    let bytes = unsafe { core::slice::from_raw_parts(MODE_WINDOW as *const u8, size as usize) };
    let start = init::safe::start_of(bytes);
    // SAFETY: the window is init's own, mapped above, and `bytes` is not used again.
    let _ = unsafe { sys::mem_unmap(own, MODE_WINDOW, size) };
    let table = table::table();
    let Some(start) = start.filter(|s| s.mode != init::safe::Mode::Normal) else {
        return;
    };
    if !init::safe::has_modes(table) {
        return;
    }
    // SAFETY: the room is used here only, once, before init has a second thread.
    let room = unsafe { &mut *MODE_ROOM.0.get() };
    let chosen = init::safe::filter(table, start.mode, room);
    println!(
        "init: start {} in a row: {} mode, {} of {} records",
        start.count,
        start.mode.name(),
        chosen.len(),
        table.len()
    );
    resolve::install(chosen);
}

/// Where init maps the page of the boot seed to wipe it.
const SEED_WINDOW: usize = 0x64_0000_0000;

/// Zeros the page of the boot seed and closes its handle (the image has no
/// entropy service to give it to). A page that cannot be mapped is closed
/// all the same; the kernel kept no other copy.
fn wipe_seed(process: &Handle<Process>, seed: Handle<Memory>) {
    if sys::mem_map(process, &seed, 0, 4096, SEED_WINDOW, Access::ReadWrite).is_ok() {
        // SAFETY: the page is mapped read and write at SEED_WINDOW, 4096 bytes.
        unsafe { core::ptr::write_bytes(SEED_WINDOW as *mut u8, 0, 4096) };
        // The fence and the unmap call that follows keep the stores: the call
        // is an `asm!` that may read memory, so the zeros reach the page first.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: the window is init's own and nothing else uses it.
        let _ = unsafe { sys::mem_unmap(process, SEED_WINDOW, 4096) };
    }
    drop(seed);
}

/// Where init maps the copy of the device tree.
const TREE_WINDOW: usize = 0x65_0000_0000;

/// What the records of `table` take from the copy of the device tree, kept for the arguments of
/// their instances: the Ethernet address of a record that names an alias (`Record::mac_alias`,
/// `init::ethernet`; zeros when the alias gives none) and the public key of the user from the
/// command line for a record with `Record::ssh_key` (`init::ssh_key`), and the frame buffer for a
/// record with an `At::Framebuffer` window (`init::framebuffer`). Then the copy goes:
/// unmapped and its handle closed. A line for each says what came of it, with no byte of the
/// address, the key or the command line.
fn from_tree(process: &Handle<Process>, tree: Handle<Memory>, table: &[Record]) {
    let windows = || table.iter().flat_map(|r| r.windows);
    let buffer = windows().any(|w| w.at == At::Framebuffer);
    let radio = table.iter().any(|r| r.name == table::RADIO_SERVICE);
    if !buffer && !radio && !table.iter().any(|r| r.mac_alias.is_some() || r.ssh_key) {
        return drop(tree);
    }
    let size = sys::memory_info(&tree).map_or(0, |info| info.size);
    let mapped = sys::mem_map(process, &tree, 0, size, TREE_WINDOW, Access::Read).is_ok();
    let bytes: &[u8] = if mapped {
        // SAFETY: the copy is mapped read-only at TREE_WINDOW until the unmap below, and
        // nothing reads `bytes` after it.
        unsafe { core::slice::from_raw_parts(TREE_WINDOW as *const u8, size as usize) }
    } else {
        &[]
    };
    if buffer {
        // The buffer may lie in no memory and in no range a record of the table holds.
        let devices = windows().filter(|w| w.len != 0).map(|w| (w.base, w.len));
        #[cfg(feature = "pi5-fb-probe")]
        framebuffer::report(bytes, &mut |line| println!("{line}"));
        worker::set_framebuffer(framebuffer::find(bytes, devices));
    }
    if radio {
        let d0 = init::die::d0(bytes);
        worker::set_d0(d0);
        println!("init: the pin block of a D0 in the device tree: {d0}");
    }
    for (place, r) in table.iter().enumerate() {
        if let Some(alias) = r.mac_alias {
            match ethernet::address(bytes, alias) {
                Some(address) => {
                    worker::set_address(place, address);
                    println!("init: {}: Ethernet address from the device tree", r.name);
                }
                None => println!("init: {}: no Ethernet address in the device tree", r.name),
            }
        }
        if r.ssh_key {
            match ssh_key::read(bytes) {
                ssh_key::Key::Accepted(line) => {
                    worker::set_key(&line);
                    println!("init: {}: SSH key accepted", r.name);
                }
                ssh_key::Key::Absent => {
                    println!("init: {}: no SSH key in the command line", r.name)
                }
                ssh_key::Key::Invalid => println!(
                    "init: {}: the SSH key in the command line is not valid",
                    r.name
                ),
            }
        }
    }
    if mapped {
        // SAFETY: the window is init's own, mapped above, and `bytes` is not used again.
        let _ = unsafe { sys::mem_unmap(process, TREE_WINDOW, size) };
    }
    drop(tree);
}

/// Where init maps the ECAM it walks to find the functions the table names
/// (`resolve`), until the walk is done.
const ECAM_WINDOW: usize = 0x63_0000_0000;

/// The room of the resolved table, which lives as long as init.
struct Room(UnsafeCell<Store>);

// SAFETY: `resolved` hands it out once, on init's main thread, before any
// other thread of init exists.
unsafe impl Sync for Room {}

static ROOM: Room = Room(UnsafeCell::new(Store::EMPTY));

/// The room of the further places of the moving record (resolve::places).
struct SpareRoom(UnsafeCell<[resolve::Spare; resolve::MAX_CANDIDATES - 1]>);

// SAFETY: only `resolved` reaches it, once, before init has a second thread.
unsafe impl Sync for SpareRoom {}

static SPARE: SpareRoom = SpareRoom(UnsafeCell::new(
    [resolve::Spare::EMPTY; resolve::MAX_CANDIDATES - 1],
));

/// The words of the functions through the window over ECAM at `ECAM_WINDOW`.
struct Walk {
    ecam: pci::Ecam,
}

impl pci::Config for Walk {
    fn read(&mut self, at: pci::Address, offset: usize) -> u32 {
        // A bus outside the range reads as an empty function.
        let Some(page) = self.ecam.offset(at) else {
            return 0xFFFF_FFFF;
        };
        // SAFETY: `resolved` maps the bus range of the platform read and write
        // at ECAM_WINDOW as device memory; `at` lies in it (checked above) and
        // `offset` is a word within the function's page.
        unsafe { mmio::read32(ECAM_WINDOW + page as usize + offset) }
    }

    fn write(&mut self, at: pci::Address, offset: usize, value: u32) {
        // A write to a bus outside the range goes nowhere (and not to 00:00.0).
        let Some(page) = self.ecam.offset(at) else {
            return;
        };
        // SAFETY: as for `read`.
        unsafe { mmio::write32(ECAM_WINDOW + page as usize + offset, value) }
    }
}

/// Walks the buses of the platform once: prints a line for each function
/// with its BARs (init::resolve::list), then finds the places the table
/// names by function (init::resolve) and installs the resolved table; false,
/// with the line of the cause, when a record that is not optional has no
/// place.
fn resolved(init: &rt::InitHandles) -> bool {
    let Some(platform) = table::PLATFORM else {
        println!("init: table refused: the table names functions and the platform has no ECAM");
        return false;
    };
    let len = platform.window_len();
    let Ok(window) = sys::device_window_create(&init.resource, platform.ecam.base, len, 0) else {
        println!("init: table refused: no window over the ECAM");
        return false;
    };
    if sys::mem_map(
        &init.process,
        &window,
        0,
        len,
        ECAM_WINDOW,
        Access::ReadWrite,
    )
    .is_err()
    {
        println!("init: table refused: the ECAM does not map");
        return false;
    }
    let mut walk = Walk {
        ecam: platform.ecam,
    };
    // SAFETY: the room is used here only, once, before init has a second thread.
    let room = unsafe { &mut *ROOM.0.get() };
    // The places first (they measure the BARs the table names, once), then the
    // list, which writes nothing.
    let outcome = if resolve::needs(TABLE) {
        resolve::resolve(TABLE, &platform, &mut walk, room).map(Some)
    } else {
        Ok(None)
    };
    let mut measured = match &outcome {
        Ok(Some(found)) => found.measured,
        _ => resolve::Measured::default(),
    };
    // The places the data volume's disk service may take, while the walk can read.
    let places = match &outcome {
        Ok(Some(found)) => {
            // SAFETY: the room is used here only, once, before init has a second thread.
            let spare = unsafe { &mut *SPARE.0.get() };
            resolve::places(
                TABLE,
                found.table,
                &platform,
                &mut walk,
                spare,
                &mut measured,
                found.moved,
            )
        }
        _ => None,
    };
    resolve::list(&mut walk, &platform, &measured, |line| println!("{line}"));
    // SAFETY: the window is init's own, mapped above, and nothing reads it now.
    let _ = unsafe { sys::mem_unmap(&init.process, ECAM_WINDOW, len) };
    match outcome {
        Ok(None) => true,
        Ok(Some(found)) => {
            for left_out in found.skipped.iter().flatten() {
                println!("init: left out: {left_out}");
            }
            print_places(TABLE, found.table);
            resolve::install(found.table);
            if let Some(places) = places {
                resolve::keep(&places);
            }
            true
        }
        Err(refusal) => {
            println!("init: table refused: {refusal}");
            false
        }
    }
}

/// One line for each window the walk placed: the record, the window and
/// the physical range the firmware's BAR gave it.
fn print_places(named: &[Record], found: &[Record]) {
    for r in named {
        let Some(placed) = found.iter().find(|f| f.name == r.name) else {
            continue;
        };
        for (was, now) in r.windows.iter().zip(placed.windows) {
            if !matches!(was.at, At::Fixed | At::Kept | At::Framebuffer) {
                println!(
                    "init: {} {} at {:#x} len {:#x}",
                    r.name, now.name, now.base, now.len
                );
            }
        }
    }
}

/// The program of each record of the table, by its place, from the boot
/// image `image`, which init maps at IMAGE through its process `own`; the
/// first record whose program is not in the image.
fn programs(
    own: &Handle<Process>,
    image: &Handle<Memory>,
) -> Result<[Option<Program<'static>>; MAX_RECORDS], &'static Record> {
    let size = sys::memory_info(image).map_or(0, |info| info.size);
    let mapped = sys::mem_map(own, image, 0, size, IMAGE, Access::Read).is_ok();
    let bytes: &'static [u8] = if mapped {
        // SAFETY: the boot image is mapped at IMAGE, read-only, for as long
        // as init lives, and nothing maps anything else there.
        unsafe { core::slice::from_raw_parts(IMAGE as *const u8, size as usize) }
    } else {
        &[]
    };
    let boot = BootImage::parse(bytes).ok();
    let mut programs = [None; MAX_RECORDS];
    for (place, r) in table::table().iter().enumerate() {
        let file = boot.and_then(|b| b.files().find(|f| f.name == r.program));
        let program = file.and_then(|f| Program::parse(f.data).ok());
        programs[place] = Some(program.ok_or(r)?);
    }
    Ok(programs)
}
