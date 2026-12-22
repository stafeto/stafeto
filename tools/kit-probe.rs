// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

static SEEN: AtomicBool = AtomicBool::new(false);

extern "C" fn handler(_: i32) {
    SEEN.store(true, Ordering::SeqCst);
}

unsafe extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn raise(sig: i32) -> i32;
}

fn main() {
    // SAFETY: SIGUSR1 on the target; the handler only stores an atomic flag.
    unsafe {
        assert_ne!(signal(10, handler), usize::MAX);
        assert_eq!(raise(10), 0);
    }
    assert!(SEEN.load(Ordering::SeqCst));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let result = Arc::new(Mutex::new([0; 3]));
    let received = Arc::clone(&result);
    let worker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.read_exact(&mut *received.lock().unwrap()).unwrap();
    });
    TcpStream::connect(("localhost", port))
        .unwrap()
        .write_all(b"kit")
        .unwrap();
    worker.join().unwrap();
    assert_eq!(*result.lock().unwrap(), *b"kit");
    println!("kit std ok");
}
