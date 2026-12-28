# librepo-rs

[librepo](https://github.com/rpm-software-management/librepo) rewritten in
Rust. librepo is the library DNF uses to download repository metadata and
packages. This one builds a `librepo.so.0` you can swap in for the
original.

It has been tried with dnf5 on
Fedora 45 and DNF 4.14 on Rocky Linux 9. It's still young, so try it in a
container first.

## Building

You need Rust 1.88, meson, a C compiler, pkg-config, binutils, the GLib
development files, libcurl and `gpg`.

```sh
meson setup build
meson compile -C build
meson test -C build     # tests of the C API of that library
cargo test              # all the tests
```

`meson install -C build` installs the library, headers and `librepo.pc`.

## Performance

The biggest gains are with zchunk metadata, which Fedora uses:

| | librepo 1.22.1 | librepo-rs |
|---|---|---|
| Load it from the cache | 92 ms | 0.3 ms |
| Download it, 45 MB | 1.31 s | 0.26 s |
| Update it from the day before* | 1.94 s | 0.76 s |

\* Over an emulated 100 Mbit/s link; the rest is over local HTTP.

Package downloads take about the same time or slightly less. So do whole
dnf5 commands, which spend most of their time on other work.

## Differences

- zchunk is built in, so libzck isn't needed. The `lr_zck_*` functions
  are missing, since they use libzck types.
- Repositories that haven't changed in 30 days are fetched as plain files
  instead of zchunk, because those are smaller.
- Signatures are checked by running `gpg`.
- `version.h` and `librepo.pc` say 1.22.1, the librepo version this
  matches. Our own releases are numbered separately.

## License

MPL 2.0, see `COPYING`. That includes the C headers, which are generated
from the Rust code.

Parts of this were ported from librepo, by Tomas Mlcoch, Jonathan Dieter
and others. `librepo-zchunk` follows libzck, by Jonathan Dieter; its
license is in `crates/librepo-zchunk/LICENSE.libzck`.
