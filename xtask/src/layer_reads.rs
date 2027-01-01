// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The reads of the build of the layer index (`cargo xtask layer-reads`): the build of the index
//! of the volume of the scale probe (`data_image::layer_steps_entries`, 8,192 names) by the real
//! `Scan` of the layer service against the real data service (`datafs::server::Server`) on a
//! disk in memory, with the count of the reads the device was asked for. On the t4g.small a read
//! of the disk costs about 0.63 ms and a build of 297 s was 310,000 to 460,000 reads, so the count
//! is the cost of the build (reports/2026-11-28-layered-fs-c4-aws.md).

use crate::data_image;
use datafs::mem::MemDevice;
use datafs::server::Server;
use datafs::volume;
use layerd::feed::{Chunk, Feeder, Opaque, Out};
use layerd::index::Index;
use layerd::scan::{Failure, Progress, Scan};
use layerd::volume::{BATCH_BYTES, Bulk, CELL, LoadPoll, R, Visit, Volume};
use proto_data as p;
use proto_data::Method;
use proto_wire::{Status, Writer};
use std::boxed::Box;

/// The calls of the scan over the server and a volume in memory; the calls the scan never makes
/// answer with an error.
struct Direct<'a, 'b> {
    server: &'a mut Server,
    fs: &'a mut datafs::Fs<'b, datafs::Window<MemDevice>>,
    /// The requests the scan made, by method.
    calls: [u32; 64],
    /// The load of a sealed layer from its MANIFEST (`Volume::load_begin`): the chunks the feeder
    /// made over the same server, and how it ended.
    chunks: std::collections::VecDeque<Chunk>,
    current: Option<Box<Chunk>>,
    load_end: Option<Out>,
    opaque: Option<Box<Opaque>>,
}

impl Direct<'_, '_> {
    fn call(&mut self, build: impl FnOnce(&mut Writer) -> Result<(), Status>) -> R<Vec<u8>> {
        let mut w = Writer::new();
        build(&mut w)?;
        // The method number is the first u16 of the header of the request.
        if let Some(n) = w.as_bytes().get(..2) {
            let method = u16::from_le_bytes(n.try_into().unwrap());
            if let Some(slot) = self.calls.get_mut(method as usize) {
                *slot += 1;
            }
        }
        let reply = self.server.handle(self.fs, p::SERVICE, 0, w.as_bytes());
        p::reply(reply.as_bytes()).map(|mut r| r.bytes(r.left()).unwrap().to_vec())
    }
}

fn unused<T>() -> R<T> {
    Err(Status::Unknown(0))
}

impl Volume for Direct<'_, '_> {
    type Pass = ();

    fn open(&mut self, path: &[u8], flags: u32, mode: u32) -> R<u32> {
        let bytes = self.call(|w| p::open(path, flags, mode, w))?;
        Ok(u32::from_le_bytes(bytes[..4].try_into().unwrap()))
    }
    fn open_into(&mut self, _: u32, _: u32, _: u32, _: &[u8]) -> R<()> {
        unused()
    }
    fn open_numbered(&mut self, _: &[u8], _: u32, _: u32, _: u64) -> R<u32> {
        unused()
    }
    fn truncate(&mut self, _: u32, _: u64) -> R<()> {
        unused()
    }
    fn chmod(&mut self, _: &[u8], _: u32) -> R<()> {
        unused()
    }
    fn chown(&mut self, _: &[u8], _: u32, _: u32) -> R<()> {
        unused()
    }
    fn utimens(&mut self, _: &[u8], _: i64, _: i64) -> R<()> {
        unused()
    }
    fn close(&mut self, handle: u32) -> R<()> {
        self.call(|w| p::handle_call(Method::Close, handle, w))
            .map(drop)
    }
    fn read(&mut self, _: u32, _: &mut [u8]) -> R<usize> {
        unused()
    }
    fn write(&mut self, _: u32, _: &[u8]) -> R<usize> {
        unused()
    }
    fn fsync(&mut self, _: u32) -> R<()> {
        unused()
    }
    fn stat(&mut self, path: &[u8]) -> R<p::Stat> {
        let bytes = self.call(|w| p::path_call(Method::Stat, path, w))?;
        p::Stat::from_bytes(&bytes[..p::STAT_LEN])
    }
    fn mkdir(&mut self, _: &[u8], _: u32) -> R<()> {
        unused()
    }
    fn mkdir_numbered(&mut self, _: &[u8], _: u32, _: u64) -> R<()> {
        unused()
    }
    fn rename(&mut self, _: &[u8], _: &[u8]) -> R<()> {
        unused()
    }
    fn unlink(&mut self, _: &[u8]) -> R<()> {
        unused()
    }
    fn rmdir(&mut self, _: &[u8]) -> R<()> {
        unused()
    }
    fn writers(&mut self, _: &[u8]) -> R<u32> {
        unused()
    }
    fn read_only(&mut self, _: &[u8]) -> R<()> {
        unused()
    }
    fn read_write(&mut self, _: &[u8]) -> R<()> {
        unused()
    }
    fn read_dir(&mut self, _: u32, _: Visit<'_>) -> R<bool> {
        unused()
    }
    fn export(&mut self, _: u32) -> R<()> {
        unused()
    }
    fn read_dir_raw(&mut self, _: u32, _: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        unused()
    }
    fn load_begin(&mut self, layer: u8, root: &[u8; 32]) -> R<bool> {
        let mut feeder = Box::new(Feeder::new());
        let mut chunk = Box::new(Chunk::new());
        let mut opaque = Box::new(Opaque::new());
        feeder.start(layer, *root, &mut opaque);
        let mut made = std::collections::VecDeque::new();
        let end = {
            let mut bulk = Frozen {
                direct: self,
                second: vec![0; CELL],
            };
            loop {
                match feeder.step(&mut bulk, &mut chunk, &mut opaque) {
                    Ok(Out::More) => {}
                    Ok(Out::Chunk) => {
                        let mut copy = Box::new(Chunk::new());
                        copy.copy_from(&chunk);
                        made.push_back(*copy);
                    }
                    Ok(end) => break end,
                    Err(_) => break Out::Mismatch,
                }
            }
        };
        self.chunks = made;
        self.load_end = Some(end);
        self.opaque = Some(opaque);
        Ok(true)
    }
    fn load_poll(&mut self) -> R<LoadPoll> {
        if self.current.is_some() {
            return Ok(LoadPoll::Chunk);
        }
        if let Some(c) = self.chunks.pop_front() {
            self.current = Some(Box::new(c));
            return Ok(LoadPoll::Chunk);
        }
        Ok(match self.load_end {
            Some(Out::Loaded) => LoadPoll::Done,
            _ => LoadPoll::Mismatch,
        })
    }
    fn load_chunk(&self) -> Option<&Chunk> {
        self.current.as_deref()
    }
    fn load_release(&mut self) {
        self.current = None;
    }
    fn load_opaque(&self, line: u64) -> bool {
        self.opaque.as_ref().is_some_and(|o| o.get(line))
    }
    fn load_root_opaque(&self) -> bool {
        self.opaque.as_ref().is_some_and(|o| o.root)
    }
    fn read_dir_attr_raw(&mut self, handle: u32, out: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        let bytes = self.call(|w| p::handle_call(Method::ReaddirAttr, handle, w))?;
        let more = match u32::from_le_bytes(bytes[..4].try_into().unwrap()) {
            0 => false,
            1 => true,
            _ => return Err(Status::BadSize),
        };
        let rest = &bytes[4..];
        out[..rest.len()].copy_from_slice(rest);
        Ok((rest.len(), more))
    }
}

/// The calls of the worker's feeder over the server: the files of a frozen layer are read through
/// the server's own reads, a piece after the other, into a cell of memory.
struct Frozen<'a, 'b, 'c> {
    direct: &'a mut Direct<'b, 'c>,
    second: Vec<u8>,
}

impl Bulk for Frozen<'_, '_, '_> {
    fn pause(&mut self, _ms: u64) {
        // The hash jobs that read through this make no commit.
    }

    fn open_lower(&mut self, _: &[u8]) -> R<u32> {
        unused()
    }
    fn read_lower(&mut self, _: u32, _: u64, _: usize, _: usize) -> R<usize> {
        unused()
    }
    fn cell(&self) -> &[u8] {
        &self.second
    }
    fn second_cell(&self) -> &[u8] {
        &self.second
    }
    fn close_lower(&mut self, _: u32) {}
    fn open_frozen(&mut self, path: &[u8]) -> R<u32> {
        self.direct.open(path, p::READ, 0)
    }
    fn read_frozen(&mut self, handle: u32, offset: u64, _at: usize, len: usize) -> R<usize> {
        let mut got = 0;
        while got < len {
            let want = (len - got).min(p::MAX_READ) as u32;
            let bytes = self
                .direct
                .call(|w| p::pread(handle, want, offset + got as u64, w))?;
            let n = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
            if n == 0 {
                break;
            }
            self.second[got..got + n].copy_from_slice(&bytes[4..4 + n]);
            got += n;
        }
        Ok(got)
    }
    fn close_frozen(&mut self, handle: u32) {
        let _ = self.direct.close(handle);
    }
    fn open_work(&mut self, _: &[u8], _: u32, _: u64) -> R<u32> {
        unused()
    }
    fn write_cell(&mut self, _: u32, _: u64, _: usize) -> R<usize> {
        unused()
    }
    fn fsync(&mut self, _: u32) -> R<()> {
        unused()
    }
    fn chown(&mut self, _: &[u8], _: u32, _: u32) -> R<()> {
        unused()
    }
    fn chmod(&mut self, _: &[u8], _: u32) -> R<()> {
        unused()
    }
    fn utimens(&mut self, _: &[u8], _: i64, _: i64) -> R<()> {
        unused()
    }
    fn close(&mut self, handle: u32) -> R<()> {
        self.direct.close(handle)
    }
    fn mkdir(&mut self, _: &[u8], _: u32) -> R<()> {
        unused()
    }
    fn stat(&mut self, path: &[u8]) -> R<p::Stat> {
        self.direct.stat(path)
    }
    fn open(&mut self, _: &[u8], _: u32, _: u32) -> R<u32> {
        unused()
    }
    fn write(&mut self, _: u32, _: &[u8]) -> R<usize> {
        unused()
    }
    fn writers(&mut self, _: &[u8]) -> R<u32> {
        unused()
    }
    fn read_only(&mut self, _: &[u8]) -> R<()> {
        unused()
    }
    fn read_write(&mut self, _: &[u8]) -> R<()> {
        unused()
    }
    fn rename(&mut self, _: &[u8], _: &[u8]) -> R<()> {
        unused()
    }
    fn unlink(&mut self, _: &[u8]) -> R<()> {
        unused()
    }
    fn rmdir(&mut self, _: &[u8]) -> R<()> {
        unused()
    }
    fn read_dir_attr(&mut self, _: u32, _: &mut [u8; BATCH_BYTES]) -> R<(usize, bool)> {
        unused()
    }
    fn read(&mut self, _: u32, _: &mut [u8]) -> R<usize> {
        unused()
    }
}

/// What a build of the scale volume cost.
#[derive(Clone, Copy, Debug)]
pub struct Reads {
    /// The calls of the device's read, and the reads of the mount alone.
    pub total: u64,
    pub mount: u64,
    /// The steps of the scan.
    pub steps: u32,
    /// The requests the scan made, by method number.
    pub requests: [u32; 64],
}

impl Reads {
    /// The reads of the build alone.
    pub fn build(&self) -> u64 {
        self.total - self.mount
    }
}

/// Builds the volume of the scale probe in a file, loads it into memory, mounts it and runs the
/// scan to its end.
pub fn measure() -> Result<Reads, String> {
    measure_stack(&[0, 1, 2])
}

/// The same for the layers of `stack`, from the bottom up.
pub fn measure_stack(stack: &[u8]) -> Result<Reads, String> {
    measure_with(stack, false)
}

/// The same with the frozen layers 00 and 01 read from their MANIFEST (the start of a sealed stack).
#[cfg(test)]
pub fn measure_sealed(stack: &[u8]) -> Result<Reads, String> {
    measure_with(stack, true)
}

fn measure_with(stack: &[u8], sealed: bool) -> Result<Reads, String> {
    let dir = std::env::temp_dir().join(format!("stafeto-layer-reads-{}", crate::unique_id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join("volume.img");
    let made = data_image::make_layer_steps_volume(&file, crate::layer_steps::DISK_BYTES);
    let medium = made.and_then(|()| std::fs::read(&file).map_err(|e| e.to_string()));
    let _ = std::fs::remove_dir_all(&dir);
    let medium = medium?;
    let mut state = datafs::Storage::boxed();
    let (mut fs, _, _) = volume::open(MemDevice::from_medium(medium), &mut state, 1)
        .map_err(|r| format!("the volume does not open: {}", r.text()))?;
    let mut server = Server::with_epoch(1);
    let mount = fs.device().device.reads;
    let mut index = Box::new(Index::new());
    index.set_seed(0x5eed);
    let mut scan = Box::new(Scan::new());
    let mut direct = Direct {
        server: &mut server,
        fs: &mut fs,
        calls: [0; 64],
        chunks: Default::default(),
        current: None,
        load_end: None,
        opaque: None,
    };
    // The roots of the sealed layers, as the host makes them (`layer_seal`).
    let entries = data_image::layer_steps_entries();
    // The stack of the scale volume from the bottom up: the frozen layers 00 and 01, then the live
    // layer 02, as the layer service builds it (or the layers of `stack` alone).
    let mut at = 0;
    let loads = |layer: u8| sealed && layer < 2;
    let mut began = false;
    loop {
        let layer = stack[at];
        let root = format!("/.layers/{layer:02}");
        let stepped = if loads(layer) {
            if !began {
                began = true;
                let sum = crate::layer_seal::seal(&entries, layer).root;
                direct
                    .load_begin(layer, &sum)
                    .map_err(|e| format!("the load did not begin: {e:?}"))?;
            }
            scan.load_step(&mut index, &mut direct, layer)
        } else {
            scan.step(&mut index, &mut direct, root.as_bytes(), layer)
        };
        match stepped {
            Ok(Progress::More) => {}
            Ok(Progress::Done) if at + 1 < stack.len() => {
                at += 1;
                began = false;
                scan.next_layer();
            }
            Ok(Progress::Done) => break,
            Err(Failure::Volume(s)) => return Err(format!("the volume answered {s:?}")),
            Err(f) => return Err(format!("the build failed: {f:?}")),
        }
    }
    let requests = direct.calls;
    let steps = scan.steps;
    let total = fs.device().device.reads;
    Ok(Reads {
        total,
        mount,
        steps,
        requests,
    })
}

/// The reads of the build and the calls it made, on the console.
pub fn command(_args: &[String]) -> Result<(), String> {
    let reads = std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(measure)
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|_| "the measurement panicked".to_string())??;
    println!(
        "layer-reads: the build took {} reads of the device ({} more at the mount), {} steps",
        reads.build(),
        reads.mount,
        reads.steps
    );
    for (method, n) in reads.requests.iter().enumerate() {
        if *n != 0 {
            println!("layer-reads: method {method}: {n} calls");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    fn reads_of(stack: &'static [u8]) -> u64 {
        let reads = std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(move || super::measure_stack(stack))
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
        reads.build()
    }

    /// The reads of the build on the one image of the scale probe (the stack read by its
    /// directories; the volume has the frozen layers sealed since part B, and their files are in
    /// the stack's count). Measured: 2,652 for the live
    /// layer 02 alone without the stat of the marker of the opaque directory (M3), 3,302 with it,
    /// and 5,677 for the whole stack 00, 01, 02; the stat costs about 1,225 reads in the stack, and
    /// one step for each directory opened (4,568 steps with it, 4,055 without, QEMU's 4,056).
    #[test]
    fn the_build_of_the_scale_volume_reads_the_disk_few_times() {
        // The bound of the fast build (stafeto#657, #661): the plan said 2,000 to 3,000 reads, the
        // gate is 5,000 for the live layer. Before the change the build took over 300,000.
        let live = reads_of(&[2]);
        assert!(live < 5_000, "{live} reads of the live layer");
        // The stack of three layers, about 1.95 times the 5,677 measured.
        let stack = reads_of(&[0, 1, 2]);
        assert!(stack < 11_000, "{stack} reads of the stack");
    }

    /// The reads of the build of the stack of the scale volume with the frozen layers 00 and 01
    /// sealed and read from their MANIFEST (the start of C5 part B): 3,995 reads and 3,099 steps for
    /// the layers 00, 01 and 02 (the same stack read by its directories: 5,677 reads and 4,568
    /// steps). The gate is the measured reads and a quarter more.
    #[test]
    fn the_build_of_a_sealed_stack_reads_the_disk_fewer_times_than_the_directories_do() {
        let sealed = std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(|| super::measure_sealed(&[0, 1, 2]))
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
        assert!(
            sealed.build() < 4_994,
            "{} reads of the sealed stack",
            sealed.build()
        );
        // And it reads the disk fewer times than the build of the same stack by its directories.
        let by_directories = std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(|| super::measure_stack(&[0, 1, 2]))
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
        assert!(
            sealed.build() < by_directories.build(),
            "{} reads of the sealed stack, {} by its directories",
            sealed.build(),
            by_directories.build()
        );
        // A build from the manifests lists no directory of the frozen layers: its steps are the
        // lines of the manifests and the live layer's own.
        assert!(sealed.steps < 4_000, "{} steps", sealed.steps);
    }
}
