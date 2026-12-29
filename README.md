# librepo-rs

[librepo](https://github.com/rpm-software-management/librepo) rewritten in
Rust. librepo is the library DNF uses to download repository metadata and
packages. This one builds a `librepo.so.0` you can swap in for the
original.

It has been tried with dnf5 on
Fedora 45 and DNF 4.14 on Rocky Linux 9. It's still young, so try it in a
container first.

## Building

You need Rust 1.88, meson, a C compiler, pkg-config, binutils, and the
GLib and libcurl development files.

```sh
meson setup build
meson compile -C build
meson test -C build     # tests of the C API of that library
cargo test              # all the tests
```

`meson install -C build` installs the library, headers and `librepo.pc`.

By default the library runs `gpg` to check signatures and import keys, so
packages of it have to depend on `gpg`. With `-Dgpg_backend=rpm` it uses
rpm's library instead, like Fedora's librepo: that needs the rpm
development files to build but no `gpg`, and it's faster. For cargo, that
is `--features librepo-ffi/rpm`. The tests need `gpg` either way.

## Performance

The biggest gains are with zchunk metadata, which Fedora uses, and big
packages:

| | librepo 1.22.1 | librepo-rs |
|---|---|---|
| Load zchunk metadata from the cache | 92 ms | 0.3 ms |
| Download it, 45 MB | 1.31 s | 0.26 s |
| Update it from the day before* | 1.94 s | 0.76 s |
| Download a 256 MB package, with checksum | 1.46 s | 1.29 s |

\* Over an emulated 100 Mbit/s link; the rest is over local HTTP.

Files are checksummed as they download instead of in a second pass, and
cached zchunk files aren't read in full again on every load. Small
packages take about the same time.

The first zchunk download is faster because there is nothing to reuse
yet, so librepo-rs treats it like any other file and checks it once, as it
arrives. librepo writes and checks its thousands of chunks one by one,
then reads the whole file back to check it again.

## Differences

- zchunk is built in, so libzck isn't needed. The `lr_zck_*` functions
  are missing, since they use libzck types.
- Repositories that haven't changed in 30 days are fetched as plain files
  instead of zchunk, because those are smaller.
- Signatures are checked by running `gpg`, or with rpm's library. Both
  reject expired and revoked keys. rpm also rejects SHA-1 signatures.
- `version.h` and `librepo.pc` say 1.22.1, the librepo version this
  matches. Our own releases are numbered separately.

## License

MPL 2.0 or LGPL 2.1 or later, whichever suits you. See `LICENSE.mpl2`
and `LICENSE.lgpl2.1`. That includes the C headers, which are generated
from the Rust code.

Parts of this were ported from librepo, by Tomas Mlcoch, Jonathan Dieter
and others. `librepo-zchunk` was inspired by libzck, by Jonathan Dieter,
see `crates/librepo-zchunk/ATTRIBUTIONS`.
