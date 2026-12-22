# C and Rust programs for stafeto

On the build host install Python 3, LLVM (clang and ld.lld on PATH) and stable
Rust with rustup. From a stafeto checkout with the build prerequisites, run
`cargo xtask build-kit kit`. With a release, unpack the matching
`stafeto-<version>-build-kit.tar.xz` and rename its directory to `kit`.
Start in the directory containing `kit`:

```sh
rustup target add aarch64-unknown-linux-musl
export PATH="$PWD/kit/bin:$PATH"
export STAFETO_SERIES=0.10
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
checks it against `kit/series` and the series in the Cargo config. The ABI is
still open: use a kit from the same build as the guest. Rust std links statically
because it needs executable TLS. Dynamic C needs the guest's `/lib/ld.so` and
`/lib/libc.so`. Keep the kit on PATH when moving a project.

For a guest with SSH enabled and a writable executable home directory, set
`GUEST` to its login and address. Run on the host:

```sh
GUEST=user@192.0.2.10
for f in hello-c hello-static hello-std; do
    ssh "$GUEST" "cat > $f && chmod 755 $f && ./$f" < "$f" || break
done
```

The two C programs print `hello C`, followed by `hello Rust` from the third.

To test the kit from the checkout, run `cargo xtask kit-probe` with
`sandbox-exec` on macOS or `bubblewrap` on Linux. It hides the checkout
from the compilers, builds offline and boots the results in QEMU.
