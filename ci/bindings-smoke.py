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

"""End-to-end smoke test for the python3-librepo bindings.

Runs against whatever librepo.so.0 is installed in /usr/lib64 (in CI,
the one this project just built). Uses a repository in test-data/,
so it needs no network.

Usage: bindings-smoke.py /path/to/test-data/basic
"""
import os
import sys
import tempfile

import librepo

REPO = os.path.abspath(sys.argv[1])


def local_load():
    """LRO_LOCAL load with checksum verification (dnf5's warm-cache path)."""
    h = librepo.Handle()
    r = librepo.Result()
    h.urls = [REPO]
    h.repotype = librepo.LR_YUMREPO
    h.local = True
    h.checksum = True
    h.destdir = tempfile.mkdtemp(prefix="librepo-e2e-local-")
    h.perform(r)
    yum_repo = r.getinfo(librepo.LRR_YUM_REPO)
    for key in ("repomd", "primary", "filelists", "other"):
        assert os.path.isfile(yum_repo[key]), key
    assert librepo.yum_repomd_get_age(r) >= 0


def file_download():
    """Plain file:// perform: downloads every repomd record, checksummed."""
    h = librepo.Handle()
    r = librepo.Result()
    h.urls = ["file://" + REPO]
    h.repotype = librepo.LR_YUMREPO
    h.checksum = True
    h.destdir = tempfile.mkdtemp(prefix="librepo-e2e-dl-")
    h.perform(r)
    yum_repo = r.getinfo(librepo.LRR_YUM_REPO)
    assert os.path.isfile(yum_repo["repomd"])
    assert os.path.isfile(yum_repo["primary"])
    repomd = r.getinfo(librepo.LRR_YUM_REPOMD)
    assert repomd["revision"] == "1721310600"


local_load()
file_download()
print("python3-librepo bindings smoke: OK")
