# musl headers

The public headers of musl 1.2.5 for aarch64 (`make ARCH=aarch64 install-headers`), which
`cargo xtask abi` compares with the headers of relibc (`tools/musl-abi.txt`, `docs/packages.md`).
They are no part of any program of the system and no code of musl is built.

- `include/`: the tree that `make ARCH=aarch64 prefix=<directory> install-headers` writes in the
  unpacked source of `musl-1.2.5.tar.gz` (SHA-256 `a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`).
- `COPYRIGHT`: the licence of musl (MIT) and the notices of the files it carries.
- `PIN`: the version, the source and the digest of `include/`, which the check recomputes.
