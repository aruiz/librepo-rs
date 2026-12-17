#!/usr/bin/env python3
# Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
# Copyright (C) 2026 Red Hat, LLC
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Run Doxygen and touch a stamp file for ninja.

meson's custom_target cannot declare outputs inside subdirectories, so
the HTML tree (build/doc-html/) is not directly trackable; the stamp
file stands in as the tracked output.
"""

import pathlib
import subprocess
import sys


def main():
    doxygen, doxyfile, stamp = sys.argv[1:4]
    subprocess.run([doxygen, doxyfile], check=True)
    pathlib.Path(stamp).touch()


if __name__ == "__main__":
    main()
