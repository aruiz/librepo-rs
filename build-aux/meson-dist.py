#!/usr/bin/env python3
# Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
# Copyright (C) 2026 Red Hat, LLC
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Alternatively, this file may be used under the terms of the GNU Lesser
# General Public License, version 2.1 or (at your option) any later
# version, see LICENSE.lgpl2.1.

"""Build the distributable librepo shared library.

Single-step pipeline driven by meson's custom_target:

  1. build librepo-ffi's staticlib (release, fat LTO) into a private
     target dir; it already contains the C shim (build.rs compiles it)
  2. link librepo.so.0 with `gcc -shared --whole-archive` so the six
     variadic C entry points (lr_handle_setopt, ...) are exported --
     rustc's cdylib keeps them local, which is why cargo alone cannot
     produce this artifact
  3. split the debug info into a companion .debug file (.gnu.debuglink
     flow, same as distro -debuginfo packages) and strip the library
"""

import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys


def run(cmd, **kwargs):
    print("+ " + " ".join(map(shlex.quote, cmd)), file=sys.stderr)
    return subprocess.run(cmd, check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src-root", required=True,
                        help="project source root (cargo runs here)")
    parser.add_argument("--target-dir", required=True,
                        help="CARGO_TARGET_DIR for the build")
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--cc", default="cc",
                        help="C compiler/linker driver for the shared library")
    parser.add_argument("--pkg-config", default="pkg-config")
    parser.add_argument("--objcopy", default="objcopy")
    parser.add_argument("--strip", default="strip")
    parser.add_argument("--so", required=True,
                        help="output path for librepo.so.0")
    parser.add_argument("--debug", required=True,
                        help="output path for the librepo.so.0.debug companion")
    parser.add_argument("--header", required=True,
                        help="output path for librepo.h; a copy for building "
                             "against goes to include/librepo next to it")
    parser.add_argument('--gpg-backend', choices=['gpg', 'rpm'], default='gpg',
                        help='what checks OpenPGP signatures')
    parser.add_argument('--pgo-stage', choices=['off', 'control', 'throughput', 'generate', 'use'],
                        default='off', help='internal to run-pgo.py')
    parser.add_argument('--pgo-profile', type=Path, help='absolute merged profile for use stage')
    args = parser.parse_args()
    if args.pgo_stage == 'use':
        if not (args.pgo_profile and args.pgo_profile.is_absolute()
                and args.pgo_profile.is_file() and args.pgo_profile.stat().st_size):
            parser.error('use requires an absolute, nonempty --pgo-profile file')
    elif args.pgo_profile:
        parser.error('--pgo-profile requires --pgo-stage use')

    so = os.path.abspath(args.so)
    debug = os.path.abspath(args.debug)
    out_dir = os.path.dirname(so)
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(args.target_dir, exist_ok=True)

    # 1. Rust static library (includes the C shim).  Cargo silently skips
    # LTO for a library that is also an rlib, as librepo-ffi is (for the
    # tests), and then bundles every crate's separately compiled objects;
    # cross-crate calls -- including generics shared across crates at
    # opt-level "s" -- all go through the GOT.  Building the staticlib
    # crate type alone gets the profile's fat LTO.
    cargo = [args.cargo, 'rustc', '--release', '-p', 'librepo-ffi', '--crate-type', 'staticlib']
    if args.gpg_backend == 'rpm':
        cargo += ['--features', 'rpm']
    target_dir = args.target_dir
    include_dir = Path(args.header).resolve().parent / 'include'
    env = os.environ | {'LIBREPO_HEADER_DIR': str(include_dir)}
    target = []
    profiler_link = []
    if args.pgo_stage != 'off':
        # An explicit target keeps codegen flags off host build scripts. Keep
        # mode-specific intermediates even if a Meson build is reconfigured.
        report = run([env.get('RUSTC', 'rustc'), '-vV'], cwd=args.src_root,
                     capture_output=True, text=True).stdout
        host = next(line.removeprefix('host: ') for line in report.splitlines()
                    if line.startswith('host: '))
        target = [host]
        target_dir = os.path.abspath(os.path.join(target_dir, args.pgo_stage))
        cargo += ['--offline', '--locked', '--target', host]
        if args.pgo_stage != 'control':
            cargo += ['--config', 'profile.release.opt-level=3']
        flags = []
        if args.pgo_stage == 'generate':
            flags += ['-Cprofile-generate']
            libdir = run([env.get('RUSTC', 'rustc'), '--print', 'target-libdir',
                          '--target', host], cwd=args.src_root,
                         capture_output=True, text=True).stdout.strip()
            runtimes = sorted(Path(libdir).glob('libprofiler_builtins-*.rlib'))
            if len(runtimes) != 1:
                parser.error(f'expected one Rust profiler runtime in {libdir}; found {runtimes}')
            runtime, = runtimes
            # The manual DSO link does not get rustc's runtime link flags.
            # Pull in the runtime initializer (even without a reference), but
            # keep its symbols private to this DSO.
            profiler_link = ['-Wl,-z,defs', '-Wl,-u,__llvm_profile_runtime',
                             f'-Wl,--exclude-libs,{runtime.name}', str(runtime)]
        elif args.pgo_stage == 'use':
            sys.dont_write_bytecode = True
            from pgo_support import validate_profile

            try:
                validate_profile(args.pgo_profile, args.src_root, report)
            except (OSError, ValueError) as exc:
                parser.error(str(exc))
            flags += [f'-Cprofile-use={args.pgo_profile}', '-Cllvm-args=-pgo-warn-missing-function']
        env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(flags)
        print(f'{args.pgo_stage}: target={host}, target rustflags={flags}', file=sys.stderr)
    run([*cargo, '--target-dir', target_dir], cwd=args.src_root, env=env)
    staticlib = os.path.join(target_dir, *target, 'release', 'librepo.a')

    shutil.copyfile(include_dir / 'librepo' / 'librepo.h', args.header)

    # 2. System library link flags for glib.
    glib_libs = run([args.pkg_config, "--libs", "glib-2.0", "gio-2.0"],
                    capture_output=True, text=True).stdout.split()

    # rpm.pc also has librpm, which --as-needed drops.
    rpm_libs = []
    if args.gpg_backend == 'rpm':
        rpm_libs = run([args.pkg_config, "--libs", "rpm"],
                       capture_output=True, text=True).stdout.split()

    # Export the C API only.  The staticlib's Rust symbols have default
    # visibility; exported, they would fill the dynamic symbol table with
    # thousands of mangled names and keep --gc-sections from dropping
    # unreferenced code.  An anonymous version node leaves the exported
    # symbols unversioned.
    version_script = so + ".map"
    with open(version_script, "w") as f:
        f.write("{\n  global: lr_*;\n  local: *;\n};\n")

    unstripped = so + ".unstripped"
    run([
        args.cc, "-shared", "-fPIC", "-o", unstripped,
        "-Wl,-soname,librepo.so.0",
        f"-Wl,--version-script={version_script}",

        # size: drop unreferenced sections, DT_NEEDED only what is used,
        # single code segment (less page padding)
        "-Wl,--gc-sections", "-Wl,--as-needed", "-Wl,-z,noseparate-code",
        # whole-archive forces the variadic C shim entry points into
        # the export table
        "-Wl,--whole-archive", staticlib, "-Wl,--no-whole-archive",
        *profiler_link,
        "-L/usr/lib64",
        *glib_libs,
        *rpm_libs,
        "-Wl,-l:libcurl.so.4",
        "-lpthread", "-ldl", "-lm",
    ])

    # 3. Ship symbols separately: extract debug info, strip the library,
    #    then point it at the companion via .gnu.debuglink.  gdb and
    #    elfutils resolve symbols automatically when the companion sits
    #    next to the library or in a .debug/ subdirectory.
    unstripped_name = os.path.basename(unstripped)
    debug_name = os.path.basename(debug)
    run([args.objcopy, "--only-keep-debug", unstripped, debug])
    run([args.strip, "--strip-unneeded", unstripped])
    # objcopy resolves the debuglink argument relative to its cwd, and
    # stores the basename in the section; run from the output directory.
    run([args.objcopy, f"--add-gnu-debuglink={debug_name}", unstripped_name],
        cwd=out_dir)

    os.replace(unstripped, so)

    print("built {} ({} bytes) + symbols in {} ({} bytes)".format(
        so, os.path.getsize(so), debug, os.path.getsize(debug)))


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        print("command failed with exit {}: {}".format(e.returncode, e.cmd),
              file=sys.stderr)
        sys.exit(e.returncode)
