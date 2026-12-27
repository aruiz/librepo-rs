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

Compared with librepo 1.22.1 on Fedora 45, on one laptop:

| | librepo | librepo-rs |
|---|---|---|
| Download 256 MB over local HTTP, with checksum | 0.70 s | 0.53 s |
| Parse a repomd.xml with 500 records | 2.0 ms | 1.6 ms |
| Refresh day-old Fedora updates metadata* | 0.52 s | 0.34 s |

\* Over an emulated 100 Mbit/s link. On a real network, most of the time
goes to the network and you won't notice much.

The library is bigger, though: about 980 KB against 230 KB.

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
