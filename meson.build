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

project('librepo', 'c',
  version: '0.1.1',
  license: 'MPL-2.0 OR LGPL-2.1-or-later',
  meson_version: '>= 1.0.0')

# The API version, as in version.h.  Consumers check this one through
# pkg-config, not the project's own.
api_version = '1.22.1'

cc = meson.get_compiler('c')
glib_dep = dependency('glib-2.0')
gio_dep = dependency('gio-2.0')
dependency('libcurl')

gpg_backend = get_option('gpg_backend')
backend_args = []
if gpg_backend == 'rpm'
  rpm_dep = dependency('rpm')
  # The newest one we call
  if not cc.has_function('pgpPubkeyMerge', dependencies: rpm_dep)
    error('gpg_backend=rpm needs a newer rpm, with pgpPubkeyMerge()')
  endif
  backend_args = ['--features', 'rpm']
endif

# ---------------------------------------------------------------------------
# The distributable shared library
#
# The Rust side is built by cargo (librepo-core + librepo-ffi); meson wraps
# it because the variadic C entry points in the shim cannot be exported from
# a rustc cdylib.  build-aux/meson-dist.py runs cargo, links librepo.so.0
# with `cc -shared --whole-archive`, splits the debug info into a companion
# .debug file, and strips the library.
# ---------------------------------------------------------------------------

python = find_program('python3')
cargo = find_program('cargo')
pkgcfg = find_program('pkg-config')
objcopy = find_program('objcopy')
strip = find_program('strip')

# The library runs gpg, unless it uses rpm; only the tests need it here.
gpg = find_program('gpg', required: get_option('tests').enabled())
run_tests = get_option('tests').allowed() and gpg.found()
if gpg_backend == 'gpg' and not gpg.found()
  warning('gpg not found: the library needs it at runtime to check signatures and import keys')
endif

pgo_stage = get_option('pgo_stage')
pgo_args = []
if pgo_stage != 'off'
  if meson.is_cross_build()
    error('The PGO experiment requires a native build')
  endif
  pgo_args = ['--pgo-stage', pgo_stage]
endif
pgo_profile = get_option('pgo_profile')
if pgo_profile != ''
  if pgo_stage != 'use'
    error('pgo_profile requires pgo_stage=use')
  endif
  pgo_args += ['--pgo-profile', pgo_profile]
elif pgo_stage == 'use'
  error('pgo_stage=use requires pgo_profile; see build-aux/run-pgo.py --help')
endif

librepo = custom_target(
  'librepo',
  output: ['librepo.so.0', 'librepo.so.0.debug', 'librepo.h'],
  command: [
    python, files('build-aux/meson-dist.py'),
    '--src-root', meson.project_source_root(),
    '--target-dir', meson.current_build_dir() / 'cargo-target',
    '--cargo', cargo.full_path(),
    '--cc', cc.cmd_array()[0],
    '--pkg-config', pkgcfg.full_path(),
    '--objcopy', objcopy.full_path(),
    '--strip', strip.full_path(),
    '--so', '@OUTPUT0@',
    '--debug', '@OUTPUT1@',
    '--header', '@OUTPUT2@',
    '--gpg-backend', gpg_backend,
    pgo_args,
  ],
  console: true,
  build_by_default: true,
  # ninja cannot see the Rust sources; always invoke the step and let
  # cargo's own incremental build decide what to rebuild.
  build_always_stale: true,
  install: true,
  install_dir: [
    get_option('libdir'),
    get_option('libdir'),
    get_option('includedir') / 'librepo',
  ],
)

# Development symlink so `-lrepo` (librepo.pc) resolves; dnf and friends
# link against the soname librepo.so.0.
install_symlink('librepo.so', pointing_to: 'librepo.so.0',
  install_dir: get_option('libdir'))

# librepo.h is generated from the Rust sources with the library.  These
# only include it.
librepo_headers = files(
    'include/librepo/checksum.h',
    'include/librepo/downloader.h',
    'include/librepo/downloadtarget.h',
    'include/librepo/fastestmirror.h',
    'include/librepo/gpg.h',
    'include/librepo/handle.h',
    'include/librepo/metadata_downloader.h',
    'include/librepo/metalink.h',
    'include/librepo/mirrorlist.h',
    'include/librepo/package_downloader.h',
    'include/librepo/rcodes.h',
    'include/librepo/repoconf.h',
    'include/librepo/repomd.h',
    'include/librepo/repoutil_yum.h',
    'include/librepo/result.h',
    'include/librepo/types.h',
    'include/librepo/url_substitution.h',
    'include/librepo/util.h',
    'include/librepo/version.h',
    'include/librepo/xmlparser.h',
    'include/librepo/yum.h',
  )

install_headers(librepo_headers, subdir: 'librepo')

# pkg-config file
pc_data = configuration_data()
pc_data.set('prefix', get_option('prefix'))
pc_data.set('libdir', get_option('prefix') / get_option('libdir'))
pc_data.set('includedir', get_option('prefix') / get_option('includedir'))
pc_data.set('version', api_version)
configure_file(
  input: 'librepo.pc',
  output: 'librepo.pc',
  configuration: pc_data,
  install: true,
  install_dir: get_option('libdir') / 'pkgconfig',
)

# ---------------------------------------------------------------------------
# ABI tests
#
# Rust programs that load the very librepo.so.0 that gets installed and
# call it as C would.
# ---------------------------------------------------------------------------

if run_tests
  test('abi', cargo,
    args: [
      'test', '-p', 'librepo-ffi', '--test', 'abi',
      '--manifest-path', meson.project_source_root() / 'Cargo.toml',
      '--target-dir', meson.current_build_dir() / 'cargo-target',
      backend_args,
    ],
    env: {'LIBREPO_SO': librepo[0].full_path()},
    depends: librepo,
    # cargo builds the tests first
    timeout: 600,
  )
endif

# ---------------------------------------------------------------------------
# API documentation (Doxygen HTML)
# ---------------------------------------------------------------------------

doxygen = find_program('doxygen', required: get_option('docs'))

if doxygen.found()
  doxy_data = configuration_data()
  doxy_data.set('version', api_version)
  doxy_data.set('srcdir', meson.project_source_root())
  doxy_data.set('builddir', meson.current_build_dir())
  doxyfile = configure_file(
    input: 'doc/Doxyfile.in',
    output: 'Doxyfile',
    configuration: doxy_data,
  )

  custom_target('librepo-doc',
    input: [doxyfile, librepo[2]],
    output: 'librepo-doc.stamp',
    command: [
      python, files('build-aux/run-doxygen.py'),
      doxygen, doxyfile, '@OUTPUT@',
    ],
    # opt-in: only built when asked for
    build_by_default: false,
  )
endif

summary({
  'OpenPGP backend': gpg_backend,
  'ABI tests': run_tests,
  'API docs (doxygen)': doxygen.found(),
  'install prefix': get_option('prefix'),
}, section: 'librepo')
