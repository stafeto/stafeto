# Spleen

The bitmap font of the screen console (`lib/textscreen`): Spleen 2.3.0 by Frederic Cambus, under the BSD 2-Clause licence (`LICENSE`, SPDX `BSD-2-Clause`), which a GPL-3.0-or-later program may link. Its notice has to go with every binary that holds the glyphs. The images of the probes and of `cargo xtask pi5 --hdmi` hold the glyphs without that file, and no released image has them: whoever passes such an image on adds `LICENSE` to it.

- `spleen-8x16.bdf`, `spleen-12x24.bdf`: the two files of the release tarball, unchanged. The build script of `lib/textscreen` turns them into the glyph tables.
- `LICENSE`: the licence of the release tarball, unchanged.
- `PIN`: the version, the source and the digests.

The crate `lib/textscreen` says `GPL-3.0-or-later` in its manifest and source headers, which is the licence of its code; a binary that holds the glyphs holds BSD-2-Clause data too.
