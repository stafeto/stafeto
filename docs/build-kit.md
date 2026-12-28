# C and Rust programs for stafeto

Install [rustup](https://rustup.rs/) and the host tools:

```sh
# macOS with Homebrew
brew install python llvm lld
export PATH="$(brew --prefix llvm)/bin:$(brew --prefix lld)/bin:$PATH"
# Debian or Ubuntu
sudo apt install python3 clang llvm lld
```

From a stafeto checkout with the build prerequisites, run
`cargo xtask build-kit kit`. With a release, unpack the matching
`stafeto-<version>-build-kit.tar.xz` and rename its directory to `kit`.
Start in the directory containing `kit`:

```sh
rustup toolchain install stable --target aarch64-unknown-linux-musl
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export PATH="$PWD/kit/bin:$PATH"
export CC_aarch64_unknown_linux_musl=stafeto-cc
export AR_aarch64_unknown_linux_musl=llvm-ar
export STAFETO_SERIES=0.11
printf '%s\n' '#include <stdio.h>' 'int main(void) { puts("hello C"); return 0; }' > hello.c
stafeto-cc hello.c -o hello-c
stafeto-cc -static hello.c -o hello-static
cargo new --bin --vcs none hello-rust
cp -R kit/.cargo hello-rust/
echo 'fn main() { println!("hello Rust"); }' > hello-rust/src/main.rs
(cd hello-rust && cargo build --release)
cp hello-rust/target/aarch64-unknown-linux-musl/release/hello-rust hello-std
```

Set `STAFETO_SERIES` to the major.minor of the destination system. The driver
checks it against `kit/series` and the series in the Cargo config. The ABI of
series 0.11 is frozen; for a kit made from a checkout, match the `commit` and
`relibc` files with the guest build before using it. The first records the stafeto revision and the second the libc
pin. The kit links Rust programs statically. Dynamic C needs the guest's `/lib/ld.so` and
`/lib/libc.so`. Keep the kit on PATH when moving a project.

For an Autoconf project, run `CC=stafeto-cc AR=llvm-ar RANLIB=llvm-ranlib ./configure --host=aarch64-linux-musl --disable-shared`.
The loader accepts fixed-address executables. PIE, static PIE and building
shared libraries are unsupported. A dynamic program may have thread-local
variables, aligned up to a page and 16 MiB at most; it needs a guest of
series 0.11 or later. Every thread holds a copy of them: a template near 16 MiB
takes about 4096 pages per thread, which the quota of a command does not
cover. Leave `RUSTFLAGS` unset: Cargo would drop the kit's flags and select
Linux startup objects.

Rust programs for a Cortex-A53 need care. The prebuilt Rust `std` holds
instruction pairs of the erratum 835769, which can give a wrong 64-bit
multiply-accumulate on that core, and the kit asks no fix of them for your own
crates either: stable Rust has no supported flag for it
(rust-lang/rust#162235). The C programs above hold none. The link of every
program, Rust included, applies the fix of the erratum 843419. The machines
stafeto runs on (Graviton, Raspberry Pi 5, Apple silicon) have other cores.

For a guest with SSH enabled, set `GUEST` to its login and address. The files go
to `/tmp`: on the AWS image a program does not run from the home directory or
from `/data` (`EACCES`). `/tmp` is in memory and empty after a reboot. Run on
the host:

```sh
GUEST=user@192.0.2.10
for f in hello-c hello-static hello-std; do
    ssh "$GUEST" "cat > /tmp/$f && chmod 755 /tmp/$f && /tmp/$f" < "$f" || break
done
```

The two C programs print `hello C`, followed by `hello Rust` from the third.

To test the kit from the checkout, run `cargo xtask kit-probe` with
`sandbox-exec` on macOS or `bubblewrap` on Linux. It hides the checkout
from the compilers, builds offline and boots the results in QEMU.
