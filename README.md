# librepo-rs

[librepo](https://github.com/rpm-software-management/librepo) rewritten in
Rust. librepo is the library DNF uses to download repository metadata and
packages. This one builds a `librepo.so.0` you can swap in for the
original.

It has been tried with DNF 4.14 on
Rocky Linux 9.

## Building

You need Rust 1.88, meson, a C compiler, pkg-config, binutils, the GLib
development files, libcurl and `gpg`.

```sh
meson setup build
meson compile -C build
cargo test
```

`meson install -C build` installs the library, headers and `librepo.pc`.

## License

MPL 2.0, see `COPYING`.

Parts of this were ported from librepo, by Tomas Mlcoch, Jonathan Dieter
and others. `librepo-zchunk` follows libzck, by Jonathan Dieter; its
license is in `crates/librepo-zchunk/LICENSE.libzck`.
