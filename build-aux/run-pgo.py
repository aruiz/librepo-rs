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

"""Run the native Linux DSO PGO experiment offline (Python 3.11+).

Use a new absolute output directory, preferably under the ignored build/:
  python3 build-aux/run-pgo.py --out /absolute/path/build/pgo-run
Requires cached Cargo dependencies and Cargo.lock, Meson, Check, binutils,
Git, a Rust profiler runtime, and compatible llvm-profdata. Prefers the
selected Rust toolchain's llvm-tools, then PATH; use --llvm-profdata to pin
it. A same-series patch difference is accepted only if real instrumented
DSO profiles merge and the profile-use build succeeds. No downloads.

The run retains commands/logs, raw and merged profiles, staged installs,
fixture hashes and exact weights (training.json), and alternating held-out
samples (samples.jsonl, seconds). Never reuse an output directory or train
as part of ordinary packaging. Run on a quiet machine with user xattrs.
"""

import argparse
from contextlib import contextmanager
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import resource
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import zlib

sys.dont_write_bytecode = True
from pgo_support import digest, receipt_path, source_files

ROOT = Path(__file__).resolve().parents[1]
MODES = ('control', 'throughput', 'use')
SONAME = 'librepo.so.0'


def run(cmd, *, cwd=ROOT, env=None, log=None):
    cmd = [str(x) for x in cmd]
    print('+', shlex.join(cmd), f'(cwd={cwd})', flush=True)
    result = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=600)
    if log is not None:
        Path(log).write_text(result.stdout)
    if result.returncode:
        raise ValueError(f'{shlex.join(cmd)} exited {result.returncode}\n{result.stdout[-6000:]}')
    return result.stdout


def llvm_version(report):
    match = re.search(r'LLVM version:? (\d+)\.(\d+)\.(\d+)', report, re.I)
    if not match:
        raise ValueError(f'could not parse LLVM version: {report!r}')
    return tuple(map(int, match.groups()))


def tool_info(explicit, rustc):
    report = run([rustc, '-vV'])
    host = re.search(r'^host: (\S+)$', report, re.M)[1]
    sysroot = Path(run([rustc, '--print', 'sysroot']).strip())
    bundled = sysroot / 'lib' / 'rustlib' / host / 'bin' / 'llvm-profdata'
    tool = explicit or (str(bundled) if bundled.is_file() else shutil.which('llvm-profdata'))
    if not tool or not (resolved := shutil.which(tool)):
        raise ValueError('llvm-profdata not found; supply a tool from the selected Rust toolchain')
    tool = str(Path(resolved).absolute())
    version = run([tool, '--version'])
    print(report + version, end='', flush=True)
    rust_llvm, prof_llvm = llvm_version(report), llvm_version(version)
    if rust_llvm[:2] != prof_llvm[:2]:
        raise ValueError(f'incompatible LLVM series: rustc {rust_llvm}, llvm-profdata {prof_llvm}')
    if rust_llvm != prof_llvm:
        print('LLVM patch differs; checking compatibility by merging and using real DSO profiles', flush=True)
    return tool, {'rustc': report, 'host': host, 'llvm-profdata': tool, 'profdata_version': version}


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def build(out, mode, profile=None):
    directory = out / mode
    extra = [f'-Dpgo_profile={profile}'] if profile else []
    start = time.monotonic()
    run(['meson', 'setup', directory, '--buildtype=release', '-Dtests=enabled',
         '-Ddocs=disabled', f'-Dpgo_stage={mode}', *extra], log=out / f'{mode}-setup.log')
    run(['meson', 'compile', '-C', directory], log=out / f'{mode}-build.log')
    return time.monotonic() - start


def verify_loaded(binary, libdir, env):
    output = run(['ldd', binary], env=env)
    match = re.search(r'^\s*librepo\.so\.0 => (.*?) \(0x', output, re.M)
    if not match or Path(match[1]).resolve() != (libdir / SONAME).resolve():
        raise ValueError(f'{binary} did not load {libdir / SONAME}:\n{output}')


def exports(dso):
    # Compare public defined symbols, ignoring addresses, indices and sizes of
    # functions. Include size of exported data, if any.
    result = set()
    for line in run(['readelf', '--dyn-syms', '--wide', dso]).splitlines():
        f = line.split()
        if (len(f) >= 8 and f[0][:-1].isdigit() and f[6] != 'UND'
                and f[4] in ('GLOBAL', 'WEAK', 'UNIQUE') and f[5] in ('DEFAULT', 'PROTECTED')):
            result.add((f[7], f[3], f[4], f[5], f[2] if f[3] in ('OBJECT', 'TLS') else ''))
    if not any(row[0] == 'lr_handle_perform' for row in result):
        raise ValueError(f'expected public librepo symbols in {dso}')
    return result


def install(out, mode):
    directory = out / mode
    dest = out / f'install-{mode}'
    run(['meson', 'install', '-C', directory, '--no-rebuild', '--destdir', dest],
        log=out / f'{mode}-install.log')
    dso, = dest.rglob(SONAME)
    debug = dso.with_suffix(dso.suffix + '.debug')
    rel = dso.parent / 'librepo.so'
    if not rel.is_symlink() or rel.resolve() != dso or not debug.is_file():
        raise ValueError(f'missing development symlink or debug companion in {dest}')
    for built in (dso, debug):
        if digest(built) != digest(directory / built.name):
            raise ValueError(f'{built} differs from its build artifact')
    sections = run(['readelf', '-SW', dso])
    if re.search(r'__llvm_prf|\.debug_info', sections) or '.debug_info' not in run(['readelf', '-SW', debug]):
        raise ValueError(f'unexpected instrumentation or debug sections in staged {mode}')
    if re.search(r'__llvm_profile|__llvm_prf', run(['nm', '-a', debug])):
        raise ValueError(f'profiling runtime still present in staged {mode}')
    link = out / f'{mode}.debuglink'
    # An explicit output avoids objcopy rewriting the input ELF in place.
    run(['objcopy', '--dump-section', f'.gnu_debuglink={link}', dso, out / f'{mode}.objcopy.so'])
    data = link.read_bytes()
    endian = 'little' if dso.read_bytes()[5] == 1 else 'big'
    if (data.split(b'\0', 1)[0].decode() != debug.name or
            int.from_bytes(data[-4:], endian) != zlib.crc32(debug.read_bytes())):
        raise ValueError(f'{dso} has an incorrect debuglink or CRC')
    if not list(dest.rglob('librepo.pc')) or not list(dest.rglob('librepo.h')):
        raise ValueError(f'missing development headers or pkg-config file in {dest}')
    return dso, debug, {str(path.relative_to(dest)) for path in dest.rglob('*')}


def fixture(base, name, size):
    content = hashlib.shake_256(name.encode()).digest(size)
    (base / name).write_bytes(content)
    return [name, hashlib.sha256(content).hexdigest(), str(size)]


def fixtures(out, split, repo, small_count, small_size, large_size, failure):
    base = out / 'fixtures' / split
    base.mkdir(parents=True)
    repo_base = ROOT / 'test-data' / repo
    shutil.copytree(repo_base / 'repodata', base / 'repo' / 'repodata')
    chunks = [fixture(base, f'{split}-{i}.rpm', small_size + i * 31) for i in range(small_count)]
    large = fixture(base, f'{split}-large.rpm', large_size)
    return {'base': base, 'repo': repo, 'packages': [*chunks, large], 'large': large, 'failure': failure}


def workload(server, data, name, dest):
    base = data['base']
    url = f'http://127.0.0.1:{server.server_port}/{base.name}'
    if name.startswith('meta-'):
        local = name == 'meta-local'
        return ['metadata', 'local' if local else 'remote',
                str(base / 'repo') if local else url + '/repo', dest,
                'repo' if local else 'repomd']
    if name == 'packages':
        bad = f'http://127.0.0.1:{server.server_port}/{data["failure"]}'
        return ['packages', bad, url, dest, *(value for row in data['packages'] for value in row)]
    file, sha, _ = data['large']
    if name == 'checksum-cache':
        # Separate inode per process: first check misses, later checks may hit.
        shutil.copyfile(base / file, dest / file)
        os.setxattr(dest / file, 'user.librepo.pgo-probe', b'1')
        return ['checksum', dest / file, sha, '25', 'cache']
    return ['checksum', base / file, sha, '10', 'no-cache']


@contextmanager
def loopback(out):

    class Handler(SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            first = self.path.split('/')[1]
            if first in ('404', '503'):
                self.server.failures[first] += 1
                self.send_error(int(first))
            else:
                super().do_GET()

    server = ThreadingHTTPServer(('127.0.0.1', 0), partial(Handler, directory=out / 'fixtures'))
    server.failures = {'404': 0, '503': 0}
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def evaluate(out, installed, env, pairs, server):
    data = fixtures(out, 'held-out', 'extended', 53, 7133, 59 * 1024**2 + 19, '503')
    dump(out / 'held-out.json', {'repository': data['repo'], 'packages': data['packages'], 'failure': 503,
                                'repodata': {p.name: digest(p) for p in (data['base'] / 'repo' / 'repodata').iterdir()}})
    cases = ('meta-local', 'meta-http', 'packages', 'checksum', 'checksum-cache')
    rows = []
    with (out / 'samples.jsonl').open('w', buffering=1) as samples:
        for case in cases:
            for i in range(-1, pairs):  # one unmeasured warm-up per mode
                for mode in MODES if i % 2 == 0 else MODES[::-1]:
                    consumer, library = installed[mode]
                    with tempfile.TemporaryDirectory(dir=out) as directory:
                        case_env = {**env, 'LD_LIBRARY_PATH': str(library.parent),
                                    'LLVM_PROFILE_FILE': str(out / 'no-profile' / '%p.profraw')}
                        before = server.failures[data['failure']]
                        args = workload(server, data, case, Path(directory))
                        t0 = time.monotonic()
                        cpu0 = resource.getrusage(resource.RUSAGE_CHILDREN)
                        run([consumer, *args], env=case_env)
                        cpu1 = resource.getrusage(resource.RUSAGE_CHILDREN)
                        row = {'case': case, 'pair': i, 'mode': mode, 'wall_s': time.monotonic() - t0,
                               'user_s': cpu1.ru_utime - cpu0.ru_utime, 'system_s': cpu1.ru_stime - cpu0.ru_stime}
                        if case == 'checksum-cache':
                            verify_cache(args)
                        if case == 'packages' and before == server.failures[data['failure']]:
                            raise ValueError('held-out batch did not exercise mirror fallback')
                        if i >= 0:
                            samples.write(json.dumps(row) + '\n')
                            rows.append(row)
    summary = {case: {mode: {key: statistics.median(r[key] if key != 'cpu_s' else r['user_s'] + r['system_s']
                        for r in rows if r['case'] == case and r['mode'] == mode)
                       for key in ('wall_s', 'cpu_s')} for mode in MODES} for case in cases}
    dump(out / 'medians.json', summary)


def verify_cache(args):
    _, path, checksum, *_ = args
    if os.getxattr(path, 'user.librepo.checksum.sha256').decode() != checksum:
        raise ValueError(f'checksum cache was not written correctly for {path}')


def train(out, consumer, env, server):
    data = fixtures(out, 'train', 'basic', 32, 4096, 24 * 1024**2, '404')
    schedule = ['meta-local', 'meta-http', 'meta-http', 'packages', 'packages', 'checksum-cache']
    dump(out / 'training.json', {'schedule': schedule, 'repository': data['repo'],
                                 'packages': data['packages'], 'failure': 404,
                                 'repodata': {p.name: digest(p) for p in (data['base'] / 'repo' / 'repodata').iterdir()}})
    raw = out / 'raw'
    raw.mkdir()
    for i, case in enumerate(schedule):
        with tempfile.TemporaryDirectory(dir=out) as directory:
            args = workload(server, data, case, Path(directory))
            before = server.failures['404']
            run([consumer, *args], env={**env, 'LLVM_PROFILE_FILE': str(raw / f'{i}-%p.profraw')})
            if case == 'packages' and before == server.failures['404']:
                raise ValueError('training batch did not exercise mirror fallback')
            if case == 'checksum-cache':
                verify_cache(args)
    profiles = sorted(raw.glob('*.profraw'))
    if (len(profiles) != len(schedule) or any(not p.stat().st_size for p in profiles)
            or len({p.stem.split('-')[1] for p in profiles}) != len(profiles)):
        raise ValueError('expected one nonempty raw profile per distinct C consumer process')
    return profiles


def covered(counts, pattern):
    return any(re.search(pattern, name) and any(int(n) for n in re.findall(r'\d+', blocks))
               for name, blocks in re.findall(r'^  (\S+):\n(?:    .*\n)*?    Block counts: \[(.*)\]$', counts, re.M))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out', required=True, type=Path, help='new absolute output directory')
    parser.add_argument('--llvm-profdata', help='override selected llvm-profdata executable')
    parser.add_argument('--pairs', type=int, default=10, help='held-out pairs per case (default: 10)')
    args = parser.parse_args()
    out = args.out
    if not out.is_absolute() or out.resolve().exists() or args.pairs < 1:
        parser.error('specify a nonexistent absolute output directory and positive --pairs')
    out = out.resolve()
    if any(out.is_relative_to(ROOT / path) for path in ('crates', 'include', 'test-data', 'build-aux', '.cargo')):
        parser.error('keep experiment artifacts outside source input directories')
    env = dict(os.environ)
    # Don't allow a wrapper or ambient codegen override to invalidate the controls.
    overrides = sorted(k for k, v in env.items() if v and (k.startswith('CARGO_PROFILE_') or k in (
        'CARGO_BUILD_RUSTC', 'CARGO_BUILD_RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER',
        'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS')))
    if overrides:
        parser.error(f'unset build overrides before the experiment: {", ".join(overrides)}')
    for key in list(env):
        if key.lower().endswith('_proxy') or key in ('LLVM_PROFILE_FILE', 'LD_PRELOAD', 'LD_LIBRARY_PATH'):
            del env[key]
    env['NO_PROXY'] = '127.0.0.1,localhost'
    tool, info = tool_info(args.llvm_profdata, env.get('RUSTC', 'rustc'))
    inputs = source_files(ROOT)
    out.mkdir(parents=True)
    dump(out / 'environment.json', {**info, 'inputs': inputs, 'uname': list(os.uname()),
         'revision': run(['git', 'rev-parse', 'HEAD']).strip(),
         'status': run(['git', '--no-optional-locks', 'status', '--short']),
         'cargo': run(['cargo', '-V']), 'cc': run(['cc', '--version']),
         'glib': run(['pkg-config', '--modversion', 'glib-2.0']).strip(),
         'cpu': next((line for line in Path('/proc/cpuinfo').read_text().splitlines() if 'model name' in line), ''),
         'mount': run(['findmnt', '-T', out, '-no', 'FSTYPE,OPTIONS']).strip()})
    times = {}
    consumers = {}

    def compile_consumer(mode, profile=None):
        times[mode] = build(out, mode, profile)
        if source_files(ROOT) != inputs:
            raise ValueError('source inputs changed during the experiment; rerun in a new directory')
        directory = out / mode
        binary = directory / 'pgo-consumer'
        flags = shlex.split(run(['pkg-config', '--cflags', '--libs', 'glib-2.0']))
        run(['cc', '-std=c99', '-Wall', '-Wextra', '-Werror', '-O2', '-I', ROOT / 'include',
             '-I', directory / 'include',
             ROOT / 'build-aux/pgo-consumer.c', directory / SONAME, *flags, '-o', binary,
             f'-Wl,-rpath,{directory}'])
        verify_loaded(binary, directory, env)
        consumers[mode] = binary

    compile_consumer('generate')
    start = time.monotonic()
    with loopback(out) as server:
        raw = train(out, consumers['generate'], env, server)
    dump(out / 'train-http-failures.json', server.failures)
    times['train'] = time.monotonic() - start
    merged = out / 'merged' / 'librepo.profdata'
    merged.parent.mkdir()
    start = time.monotonic()
    run([tool, 'merge', '--failure-mode=any', '-o', merged, *raw], log=out / 'merge.log')
    counts = run([tool, 'show', '--all-functions', '--counts', merged], log=out / 'counts.txt')
    for pattern in ('librepo_core', '^lr_handle_perform$', '^lr_download_packages$'):
        if not covered(counts, pattern):
            raise ValueError(f'profile did not exercise expected core/FFI functions: {pattern}')
    times['merge_inspect'] = time.monotonic() - start
    dump(receipt_path(merged), {'inputs': inputs, 'rustc': info['rustc'], 'sha256': digest(merged)})
    compile_consumer('use', merged)
    pgo_lines = [line for line in (out / 'use-build.log').read_text().splitlines()
                 if re.search(r'warning|mismatch|out.of.date', line, re.I)]
    (out / 'use-diagnostics.txt').write_text('\n'.join(pgo_lines) + '\n' if pgo_lines else '')
    for mode in ('control', 'throughput'):
        compile_consumer(mode)
    dump(out / 'build-seconds.json', times)
    installed = {}
    sizes = {}
    abi_results = {}
    for mode in MODES:
        directory = out / mode
        run(['meson', 'test', '-C', directory, '--no-rebuild', '--print-errorlogs'], env=env,
            log=out / f'{mode}-tests.log')
        dso, debug, layout = install(out, mode)
        abi = exports(dso)
        dump(out / f'{mode}-exports.json', sorted(abi))
        if mode == 'control':
            control_abi, control_layout = abi, layout
        c_symbols = {row for row in abi if row[0].startswith('lr_')}
        control_c = {row for row in control_abi if row[0].startswith('lr_')}
        abi_results[mode] = {'same_c_exports': c_symbols == control_c,
                             'same_install_layout': layout == control_layout,
                             'added': sorted(abi - control_abi), 'removed': sorted(control_abi - abi)}
        if c_symbols != control_c or layout != control_layout:
            raise ValueError(f'{mode} differs from control C ABI or install layout (see saved export lists)')
        verify_loaded(consumers[mode], dso.parent, {**env, 'LD_LIBRARY_PATH': str(dso.parent)})
        installed[mode] = (consumers[mode], dso)
        sizes[mode] = {'stripped': dso.stat().st_size, 'debug': debug.stat().st_size}
    dump(out / 'sizes.json', sizes)
    dump(out / 'abi-differences.json', abi_results)
    if any(v['added'] or v['removed'] for v in abi_results.values()):
        print('Non-C dynamic exports differ from control; see abi-differences.json', flush=True)
    with loopback(out) as server:
        evaluate(out, installed, env, args.pairs, server)
    dump(out / 'held-out-http-failures.json', server.failures)
    if list((out / 'no-profile').glob('*.profraw')):
        raise ValueError('a production build emitted a profile')
    if source_files(ROOT) != inputs:
        raise ValueError('source inputs changed during the experiment; rerun in a new directory')
    print(f'Experiment complete (not a release recommendation): {out}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(f'PGO: {exc}')
