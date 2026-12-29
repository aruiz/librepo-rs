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

"""Offline guard tests: python3 build-aux/test-pgo.py."""

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
from pgo_support import digest, receipt_path, source_files, validate_profile

spec = importlib.util.spec_from_file_location('run_pgo', Path(__file__).with_name('run-pgo.py'))
pgo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pgo)


class ToolTests(unittest.TestCase):
    report = 'rustc 1.100.1\nhost: x86_64-unknown-linux-gnu\nLLVM version: 23.1.5\n'

    def check_tool(self, version):
        with patch.object(pgo, 'run', side_effect=[self.report, '/missing-sysroot', version]), \
             patch.object(pgo.shutil, 'which', return_value='/test/llvm-profdata'), \
             patch('builtins.print'):
            return pgo.tool_info('/test/llvm-profdata', 'rustc')

    def test_patch_difference_is_eligible_for_runtime_check(self):
        self.assertEqual(self.check_tool('LLVM version 23.1.6')[0], '/test/llvm-profdata')

    def test_wrong_series_and_unparseable_version_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'incompatible LLVM series'):
            self.check_tool('LLVM version 23.0.6')
        with self.assertRaisesRegex(ValueError, 'could not parse LLVM version'):
            self.check_tool('not a profiler')

    def test_coverage_requires_nonzero_counts(self):
        counts = ('  lr_handle_perform:\n    Hash: 0x11\n    Counters: 1\n    Block counts: [0]\n'
                  '  lr_download_packages:\n    Hash: 0x12\n    Counters: 2\n    Block counts: [1, 0]\n')
        self.assertFalse(pgo.covered(counts, '^lr_handle_perform$'))
        self.assertTrue(pgo.covered(counts, '^lr_download_packages$'))


class ReceiptTests(unittest.TestCase):
    def test_stale_source_toolchain_or_profile_is_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ('Cargo.toml', 'Cargo.lock', 'meson.build', 'meson.options', 'librepo.pc'):
                (root / name).touch()
            output = root / 'build'
            output.mkdir()
            profile = output / 'sample.profdata'
            profile.write_bytes(b'profile')
            with self.assertRaisesRegex(ValueError, 'no valid profile receipt'):
                validate_profile(profile, root, 'rustc-x')
            receipt_path(profile).write_text(json.dumps({
                'inputs': source_files(root), 'rustc': 'rustc-x', 'sha256': digest(profile)}))
            validate_profile(profile, root, 'rustc-x')
            with self.assertRaisesRegex(ValueError, 'stale or modified'):
                validate_profile(profile, root, 'rustc-y')
            profile.write_bytes(b'different profile')
            with self.assertRaisesRegex(ValueError, 'stale or modified'):
                validate_profile(profile, root, 'rustc-x')
            profile.write_bytes(b'profile')
            (root / 'Cargo.toml').write_text('changed')
            with self.assertRaisesRegex(ValueError, 'stale or modified'):
                validate_profile(profile, root, 'rustc-x')


if __name__ == '__main__':
    unittest.main()
