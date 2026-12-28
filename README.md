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
| Load Fedora's zchunk metadata from the cache | 92 ms | **0.3 ms** |
| Download it, 45 MB | 1.31 s | **0.26 s** |
| Update it from the day before* | 1.94 s | **0.76 s** |
| Download 30 small files, one call each* | 1.86 s | **0.72 s** |
| Download a 256 MB package, with checksum | 1.46 s | 1.29 s |
| Download 400 small packages in one batch* | 3.92 s | 3.90 s |

\* Over an emulated 100 Mbit/s link with 20 ms round trips. The rest is
over local HTTP.

Most of the gain is in zchunk files, which take much less CPU here and
aren't read in full again on every load. Connections also stay open
between calls. A batch of packages takes the same time with both.

With a desktop's 11 repositories (Fedora, three from Copr and five from
vendors), zchunk on and `max_parallel_downloads=20`:

| | librepo | librepo-rs |
|---|---|---|
| Download all the metadata, 48 MB | 1.36 s | 0.42 s |
| Load it from the cache | 95 ms | 2.3 ms |
| The same download without zchunk, 24 MB | 0.29 s | 0.27 s |
| `dnf5 makecache --refresh`, empty cache | 9.4 s | 9.8 s |
| `dnf5 makecache --refresh`, nothing new | 1.9 s | 1.8 s |

A local web server had the metadata, so the network doesn't count, and
both libraries downloaded the same files. For that, Fedora's metadata was
dated as new; see the differences below. dnf5 spends most of its time on
other work, so there you won't see a difference.

All of these are medians, with a build running in the background.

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
