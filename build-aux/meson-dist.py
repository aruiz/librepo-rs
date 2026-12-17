#!/usr/bin/env python3
# Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
# Copyright (C) 2026 Red Hat, LLC
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Build the distributable librepo shared library.

Single-step pipeline driven by meson's custom_target:

  1. cargo build -p librepo-ffi (release) into a private target dir;
     the staticlib already contains the C shim (build.rs compiles it)
  2. link librepo.so.0 with `gcc -shared --whole-archive` so the six
     variadic C entry points (lr_handle_setopt, ...) are exported --
     rustc's cdylib keeps them local, which is why cargo alone cannot
     produce this artifact
  3. split the debug info into a companion .debug file (.gnu.debuglink
     flow, same as distro -debuginfo packages) and strip the library
"""

import argparse
import os
import subprocess
import sys


def run(cmd, **kwargs):
    print("+ " + " ".join(cmd), file=sys.stderr)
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
    args = parser.parse_args()

    so = os.path.abspath(args.so)
    debug = os.path.abspath(args.debug)
    out_dir = os.path.dirname(so)
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(args.target_dir, exist_ok=True)

    # 1. Rust static library (includes the C shim).
    run([args.cargo, "build", "--release", "-p", "librepo-ffi",
         "--target-dir", args.target_dir],
        cwd=args.src_root)
    staticlib = os.path.join(args.target_dir, "release", "librepo.a")

    # 2. System library link flags for glib.
    glib_libs = run([args.pkg_config, "--libs", "glib-2.0", "gio-2.0"],
                    capture_output=True, text=True).stdout.split()

    unstripped = so + ".unstripped"
    run([
        args.cc, "-shared", "-fPIC", "-o", unstripped,
        "-Wl,-soname,librepo.so.0",
        # size: drop unreferenced sections, DT_NEEDED only what is used,
        # single code segment (less page padding)
        "-Wl,--gc-sections", "-Wl,--as-needed", "-Wl,-z,noseparate-code",
        # whole-archive forces the variadic C shim entry points into
        # the export table
        "-Wl,--whole-archive", staticlib, "-Wl,--no-whole-archive",
        "-L/usr/lib64",
        *glib_libs,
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
