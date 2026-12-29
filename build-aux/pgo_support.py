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

"""Profile provenance shared by the experiment runner and optional DSO build."""

import hashlib
import json
from pathlib import Path



def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def source_files(root):
    paths = [root / name for name in ('Cargo.toml', 'Cargo.lock', 'meson.build', 'meson.options', 'librepo.pc')]
    for directory in ('crates', 'include', 'test-data', 'build-aux', '.cargo'):
        for path in (root / directory).rglob('*'):
            if path.is_file() and not {'target', 'build', '__pycache__', '.git'}.intersection(
                    path.relative_to(root).parts):
                paths.append(path)
    return {str(path.relative_to(root)): digest(path) for path in sorted(paths)}


def receipt_path(profile):
    return profile.with_suffix(profile.suffix + '.json')


def validate_profile(profile, root, rustc_report):
    try:
        receipt = json.loads(receipt_path(profile).read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f'no valid profile receipt for {profile}; run build-aux/run-pgo.py') from exc
    if receipt != {'inputs': source_files(Path(root)), 'rustc': rustc_report, 'sha256': digest(profile)}:
        raise ValueError('stale or modified PGO profile (inputs, rustc, or profile changed); retrain')
