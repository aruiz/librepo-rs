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

"""Generate the repositories in test-data/ (Python 3.11+ and gpg, offline).

  rm -r test-data && python3 build-aux/make-test-data.py

The packages are invented; only their metadata exists. The output is:

  basic/     six records, SHA-256, with repomd.xml.asc
  extended/  ten records and tags, SHA-1
  keys/      signer.asc made basic's signature; signer.fpr has the
             fingerprints of its primary key and subkey. stranger.asc is a
             second key, repomd.xml.stranger.asc its signature of the same
             repomd.xml.

The metadata depends only on this script and on the versions of Python,
zlib, bzip2, xz and SQLite. Keys and signatures are new on every run, and
the private keys are thrown away.
"""

import argparse
import bz2
from dataclasses import dataclass, field
import gzip
import hashlib
import lzma
from pathlib import Path
import posixpath
import random
import sqlite3
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
DAY = 24 * 60 * 60
DB_VERSION = 10

NOUNS = ('acorn anvil beacon bramble cobalt cricket dune ember fjord gantry gravel heron '
         'inkwell juniper kettle lantern lichen marble meadow nettle orbit otter pebble '
         'quarry quill raft saddle sextant spindle tundra velvet walnut').split()
TRADES = 'cast deck forge graph loom mill press scope sort track vault weave'.split()
PARTS = ('align batch border cache cursor decode digest event filter frame glyph index '
         'layout marker merge packet palette parser queue region report sample scale '
         'schema signal socket stream symbol table token trace vector widget window').split()
LANGUAGES = 'ca cs da de el es eu fi fr gl hu it ja ko nl pl pt ro sv tr uk zh_CN'.split()
LICENSES = ('MPL-2.0', 'MIT', 'BSD-3-Clause', 'Apache-2.0', 'GPL-3.0-or-later')
CHANGES = ('Fix the {} test on slow builders', 'Rebuild for the new {} format',
           'Split the {} code out of the main package', 'Stop shipping the old {} helper',
           'Handle an empty {} & a missing one alike', 'New upstream release, with a faster {}')


@dataclass
class Repo:
    name: str
    checksum: str       # hashlib's name, also used in the XML
    revision: int
    sources: int        # source packages; each builds two to four binary ones
    files: int          # average number of files per documentation package
    db_suffix: str      # compression of the SQLite databases
    extended: bool = False


REPOS = (
    Repo('basic', 'sha256', 1721310600, sources=20, files=88, db_suffix='.bz2'),
    Repo('extended', 'sha1', 1583917200, sources=26, files=68, db_suffix='.xz', extended=True),
)


@dataclass
class Package:
    name: str
    source: str
    arch: str
    version: str
    release: str
    summary: str
    description: str
    license: str
    built: int
    epoch: str = '0'
    files: list = field(default_factory=list)       # (path, 'file' | 'dir' | 'ghost')
    provides: list = field(default_factory=list)    # (name, flags, evr)
    requires: list = field(default_factory=list)
    changelog: list = field(default_factory=list)   # (author, date, text)
    pkgid: str = ''
    size: int = 0
    installed: int = 0

    @property
    def evr(self):
        return self.epoch, self.version, self.release

    @property
    def filename(self):
        return f'{self.name}-{self.version}-{self.release}.{self.arch}.rpm'

    @property
    def location(self):
        return f'packages/{self.name[0]}/{self.filename}'

    def primary_files(self):
        """The files that primary lists too: configuration and programs."""
        return [(path, kind) for path, kind in self.files
                if path.startswith('/etc/') or 'bin/' in path]


def make_packages(repo):
    rng = random.Random(f'librepo-rs {repo.name}')
    names = rng.sample([noun + trade for noun in NOUNS for trade in TRADES], repo.sources)
    packages = []
    for source in sorted(names):
        packages += build_source(repo, rng, source)
    for package in packages:
        package.files.sort()
        package.pkgid = hashlib.new(repo.checksum, f'{repo.name} {package.filename}'.encode()).hexdigest()
        package.installed = 900 + sum(rng.randrange(200, 30000) for _ in package.files)
        package.size = 2000 + package.installed * 2 // 5
        package.provides.insert(0, (package.name, 'EQ', package.evr))
    return packages


def build_source(repo, rng, source):
    """The binary packages of one source: program, libs, and maybe devel and doc."""
    topic, other = rng.sample(PARTS, 2)
    version = f'{rng.randrange(0, 9)}.{rng.randrange(0, 30)}.{rng.randrange(0, 12)}'
    release = f'{rng.randrange(1, 9)}.t1'
    major = rng.randrange(0, 7)
    soname = f'lib{source}.so.{major}'
    built = repo.revision - rng.randrange(2 * DAY, 90 * DAY)
    changelog = [
        (f'Test Builder <builder@{source}.example> - {version}-{number}',
         # rpm dates changelog entries at noon UTC
         (built // DAY - 40 * age) * DAY + DAY // 2,
         '- ' + rng.choice(CHANGES).format(rng.choice(PARTS)))
        for age, number in enumerate(range(int(release[0]), 0, -1))][:4]
    common = {'source': f'{source}-{version}-{release}.src.rpm', 'version': version, 'release': release,
              'license': rng.choice(LICENSES), 'built': built, 'changelog': changelog,
              'epoch': rng.choice('00001')}
    about = (f'{source.capitalize()} reads {topic} files and turns them into {other} data. '
             f'It only exists as test metadata.')

    program = Package(source, arch='x86_64', summary=f'Convert {topic} files <-> {other} data',
                      description=about, **common)
    libs = Package(f'{source}-libs', arch='x86_64', summary=f'Shared library of {source}',
                   description=f'{about}\n\nThis package has the library.', **common)
    program.files = [
        (f'/usr/bin/{source}', 'file'), (f'/usr/bin/{source}-{topic}', 'file'),
        (f'/etc/{source}', 'dir'), (f'/etc/{source}/{topic}.conf', 'file'),
        (f'/var/log/{source}.log', 'ghost'),
        *((f'/usr/share/man/man1/{name}.1.gz', 'file') for name in (source, f'{source}-{topic}')),
        *((f'/usr/share/locale/{language}/LC_MESSAGES/{source}.mo', 'file')
          for language in rng.sample(LANGUAGES, rng.randrange(4, 16)))]
    libs.files = [
        (f'/usr/lib64/{soname}', 'file'), (f'/usr/lib64/{soname}.{rng.randrange(0, 20)}', 'file'),
        (f'/usr/lib64/{source}', 'dir'),
        *((f'/usr/lib64/{source}/{part}.so', 'file') for part in rng.sample(PARTS, rng.randrange(3, 12))),
        (f'/usr/share/licenses/{source}-libs', 'dir'), (f'/usr/share/licenses/{source}-libs/COPYING', 'file')]
    libs.provides.append((f'{soname}()(64bit)', None, None))
    program.requires = [(f'{source}-libs(x86-64)', 'EQ', libs.evr), (f'{soname}()(64bit)', None, None)]
    libs.provides.append((f'{source}-libs(x86-64)', 'EQ', libs.evr))
    result = [program, libs]

    if rng.random() < 0.7:
        devel = Package(f'{source}-devel', arch='x86_64', summary=f'Headers for {source}',
                        description=f'What you need to build programs against {source}.', **common)
        devel.files = [
            (f'/usr/include/{source}', 'dir'), (f'/usr/lib64/lib{source}.so', 'file'),
            (f'/usr/lib64/pkgconfig/{source}.pc', 'file'),
            *((f'/usr/include/{source}/{first}_{second}.h', 'file')
              for first, second in pairs(rng, rng.randrange(8, 40)))]
        devel.provides.append((f'pkgconfig({source})', 'EQ', ('0', version, None)))
        devel.requires.append((f'{source}-libs(x86-64)', 'EQ', libs.evr))
        result.append(devel)
    if rng.random() < 0.8:
        doc = Package(f'{source}-doc', arch='noarch', summary=f'Manual of {source}',
                      description=f'The {source} manual as HTML, with examples.', **common)
        base = f'/usr/share/doc/{source}'
        folders = [f'{base}/{folder}' for folder in ('api', 'examples', 'guide')]
        doc.files = [(folder, 'dir') for folder in (base, *folders)]
        doc.files += [(f'{rng.choice(folders)}/{first}-{second}-{rng.randrange(1000)}.html', 'file')
                      for first, second in pairs(rng, rng.randrange(repo.files // 2, repo.files * 3 // 2))]
        doc.requires.append((source, 'GE', ('0', version, None)))
        result.append(doc)
    return result


def pairs(rng, count):
    return rng.sample([(first, second) for first in PARTS for second in PARTS if first != second], count)


# XML ----------------------------------------------------------------------

def sub(parent, tag, text=None, attrs=()):
    element = ET.SubElement(parent, tag, dict(attrs))
    element.text = text
    return element


def to_xml(root):
    ET.indent(root)
    return ET.tostring(root, encoding='UTF-8', xml_declaration=True) + b'\n'


def version_attrs(package):
    return {'epoch': package.epoch, 'ver': package.version, 'rel': package.release}


def add_files(parent, files):
    for path, kind in files:
        sub(parent, 'file', path, {} if kind == 'file' else {'type': kind})


def primary_xml(repo, packages):
    root = ET.Element('metadata', {'xmlns': 'http://linux.duke.edu/metadata/common',
                                   'xmlns:rpm': 'http://linux.duke.edu/metadata/rpm',
                                   'packages': str(len(packages))})
    for p in packages:
        node = sub(root, 'package', attrs={'type': 'rpm'})
        sub(node, 'name', p.name)
        sub(node, 'arch', p.arch)
        sub(node, 'version', attrs=version_attrs(p))
        sub(node, 'checksum', p.pkgid, {'type': repo.checksum, 'pkgid': 'YES'})
        sub(node, 'summary', p.summary)
        sub(node, 'description', p.description)
        sub(node, 'packager')
        sub(node, 'url', f'https://{p.source.split("-")[0]}.example/')
        sub(node, 'time', attrs={'file': str(p.built + 600), 'build': str(p.built)})
        sub(node, 'size', attrs={'package': str(p.size), 'installed': str(p.installed),
                                 'archive': str(p.installed + 132 * len(p.files))})
        sub(node, 'location', attrs={'href': p.location})
        fmt = sub(node, 'format')
        sub(fmt, 'rpm:license', p.license)
        sub(fmt, 'rpm:vendor', 'Example Test Packages')
        sub(fmt, 'rpm:group', 'Unspecified')
        sub(fmt, 'rpm:buildhost', 'builder.example')
        sub(fmt, 'rpm:sourcerpm', p.source)
        sub(fmt, 'rpm:header-range', attrs={'start': '1384', 'end': str(1384 + 90 * len(p.files) + 700)})
        for tag, dependencies in (('rpm:provides', p.provides), ('rpm:requires', p.requires)):
            if dependencies:
                node = sub(fmt, tag)
                for name, flags, evr in dependencies:
                    versioned = zip(('flags', 'epoch', 'ver', 'rel'), (flags, *(evr or ())))
                    sub(node, 'rpm:entry', attrs={'name': name, **{k: v for k, v in versioned if v}})
        add_files(fmt, p.primary_files())
    return to_xml(root)


def package_list_xml(tag, packages, fill):
    """filelists or other, which only differ in what each package holds."""
    root = ET.Element(tag, {'xmlns': f'http://linux.duke.edu/metadata/{tag.removesuffix("data")}',
                            'packages': str(len(packages))})
    for p in packages:
        node = sub(root, 'package', attrs={'pkgid': p.pkgid, 'name': p.name, 'arch': p.arch})
        sub(node, 'version', attrs=version_attrs(p))
        fill(node, p)
    return to_xml(root)


def add_changelog(node, package):
    for author, date, text in reversed(package.changelog):
        sub(node, 'changelog', text, {'author': author, 'date': str(date)})


def comps_xml(packages):
    root = ET.Element('comps')
    groups = {'programs': ('Test Programs', [p for p in packages if '-' not in p.name]),
              'development': ('Test Development', [p for p in packages if p.name.endswith('-devel')])}
    for ident, (name, members) in groups.items():
        group = sub(root, 'group')
        for tag, text in (('id', ident), ('name', name), ('description', f'{name}, for testing.'),
                          ('default', 'false'), ('uservisible', 'true')):
            sub(group, tag, text)
        listing = sub(group, 'packagelist')
        for i, package in enumerate(members):
            sub(listing, 'packagereq', package.name, {'type': ('mandatory', 'default', 'optional')[i % 3]})
    category = sub(root, 'category')
    for tag, text in (('id', 'everything'), ('name', 'Everything'), ('description', 'Both groups.'),
                      ('display_order', '10')):
        sub(category, tag, text)
    listing = sub(category, 'grouplist')
    for ident in groups:
        sub(listing, 'groupid', ident)
    return to_xml(root)


def updateinfo_xml(repo, packages):
    root = ET.Element('updates')
    kinds = (('security', 'Important'), ('bugfix', 'None'), ('enhancement', 'None'))
    programs = [p for p in packages if '-' not in p.name]
    for i, program in enumerate(programs[::3]):
        kind, severity = kinds[i % 3]
        update = sub(root, 'update', attrs={'from': 'updates@example.org', 'status': 'final',
                                            'type': kind, 'version': '1'})
        ident = f'TEST-2020-{i + 1:04}'
        sub(update, 'id', ident)
        sub(update, 'title', f'{program.name} {kind} update')
        sub(update, 'issued', attrs={'date': timestamp(program.built + DAY)})
        sub(update, 'updated', attrs={'date': timestamp(program.built + 2 * DAY)})
        sub(update, 'severity', severity)
        sub(update, 'description', f'{program.name} {program.version} replaces the previous release.')
        references = sub(update, 'references')
        sub(references, 'reference', attrs={'href': f'https://{program.name}.example/issues/{40 + i}',
                                            'id': str(40 + i), 'type': 'bugzilla',
                                            'title': f'{program.name} stops halfway'})
        collection = sub(sub(update, 'pkglist'), 'collection', attrs={'short': 'TEST'})
        sub(collection, 'name', 'Test updates')
        for p in packages:
            if p.source == program.source:
                node = sub(collection, 'package', attrs={
                    'name': p.name, 'version': p.version, 'release': p.release, 'epoch': p.epoch,
                    'arch': p.arch, 'src': p.source})
                sub(node, 'filename', p.filename)
                sub(node, 'sum', p.pkgid, {'type': repo.checksum})
    return to_xml(root)


def prestodelta_xml(repo, packages):
    root = ET.Element('prestodelta')
    for p in packages[::7]:
        node = sub(root, 'newpackage', attrs={'name': p.name, 'epoch': p.epoch, 'version': p.version,
                                              'release': p.release, 'arch': p.arch})
        delta = sub(node, 'delta', attrs={'oldepoch': p.epoch, 'oldversion': p.version, 'oldrelease': '0.t1'})
        name = f'deltas/{p.name}-{p.version}-0.t1_{p.release}.{p.arch}.drpm'
        sub(delta, 'filename', name)
        sub(delta, 'sequence', f'{p.name}-{p.version}-0.t1-{hashlib.md5(name.encode()).hexdigest()}')
        sub(delta, 'size', str(p.size // 6))
        sub(delta, 'checksum', hashlib.new(repo.checksum, name.encode()).hexdigest(), {'type': repo.checksum})
    return to_xml(root)


def timestamp(seconds):
    return time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(seconds))


# SQLite -------------------------------------------------------------------

def database(schema, checksum, rows):
    """A database for the XML file with this checksum, as bytes."""
    db = sqlite3.connect(':memory:')
    db.executescript('PRAGMA page_size = 1024;'
                     'CREATE TABLE db_info (dbversion INTEGER, checksum TEXT);' + schema)
    db.execute('INSERT INTO db_info VALUES (?, ?)', (DB_VERSION, checksum))
    for table, values in rows:
        db.execute(f'INSERT INTO {table} VALUES ({", ".join("?" * len(values))})', values)
    db.commit()
    db.execute('VACUUM')
    data = db.serialize()
    db.close()
    return data


def primary_db(repo, packages, checksum):
    dependency = '(name TEXT, flags TEXT, epoch TEXT, version TEXT, release TEXT, pkgKey INTEGER)'
    schema = f'''
        CREATE TABLE packages (pkgKey INTEGER PRIMARY KEY, pkgId TEXT, name TEXT, arch TEXT,
            version TEXT, epoch TEXT, release TEXT, summary TEXT, description TEXT, url TEXT,
            time_file INTEGER, time_build INTEGER, rpm_license TEXT, rpm_sourcerpm TEXT,
            size_package INTEGER, size_installed INTEGER, location_href TEXT, checksum_type TEXT);
        CREATE TABLE files (name TEXT, type TEXT, pkgKey INTEGER);
        CREATE TABLE provides {dependency};
        CREATE TABLE requires {dependency};
        CREATE INDEX packagename ON packages (name);'''

    def rows():
        for key, p in enumerate(packages, 1):
            yield 'packages', (key, p.pkgid, p.name, p.arch, p.version, p.epoch, p.release, p.summary,
                               p.description, f'https://{p.source.split("-")[0]}.example/',
                               p.built + 600, p.built, p.license, p.source, p.size, p.installed,
                               p.location, repo.checksum)
            for path, kind in p.primary_files():
                yield 'files', (path, kind, key)
            for table, dependencies in (('provides', p.provides), ('requires', p.requires)):
                for name, flags, evr in dependencies:
                    yield table, (name, flags, *(evr or (None,) * 3), key)

    return database(schema, checksum, rows())


PACKAGE_KEYS = 'CREATE TABLE packages (pkgKey INTEGER PRIMARY KEY, pkgId TEXT);'


def filelists_db(packages, checksum):
    def rows():
        for key, p in enumerate(packages, 1):
            yield 'packages', (key, p.pkgid)
            folders = {}
            for path, kind in p.files:
                folder, name = posixpath.split(path)
                folders.setdefault(folder, []).append((name, kind[0]))
            for folder, entries in folders.items():
                yield 'filelist', (key, folder, '/'.join(name for name, _ in entries),
                                   ''.join(kind for _, kind in entries))

    return database(PACKAGE_KEYS + 'CREATE TABLE filelist (pkgKey INTEGER, dirname TEXT, '
                                   'filenames TEXT, filetypes TEXT);', checksum, rows())


def other_db(packages, checksum):
    def rows():
        for key, p in enumerate(packages, 1):
            yield 'packages', (key, p.pkgid)
            for author, date, text in reversed(p.changelog):
                yield 'changelog', (key, author, date, text)

    return database(PACKAGE_KEYS + 'CREATE TABLE changelog (pkgKey INTEGER, author TEXT, '
                                   'date INTEGER, changelog TEXT);', checksum, rows())


# Repositories ---------------------------------------------------------------

COMPRESS = {
    '': lambda data: data,
    '.gz': lambda data: gzip.compress(data, 9, mtime=0),
    '.bz2': bz2.compress,
    '.xz': lambda data: lzma.compress(data, preset=9),
}


def make_repository(repo, out):
    repodata = out / repo.name / 'repodata'
    repodata.mkdir(parents=True)
    packages = make_packages(repo)
    root = ET.Element('repomd', {'xmlns': 'http://linux.duke.edu/metadata/repo',
                                 'xmlns:rpm': 'http://linux.duke.edu/metadata/rpm'})
    sub(root, 'revision', str(repo.revision))
    if repo.extended:
        tags = sub(root, 'tags')
        sub(tags, 'content', 'binary-x86_64')
        sub(tags, 'repo', 'test-extended')
        sub(tags, 'distro', 'Test Distribution 1', {'cpeid': 'cpe:/o:example:test:1'})

    def add(kind, name, data, suffix, age):
        """Write a metadata file and its record; return the checksum."""
        packed = COMPRESS[suffix](data)
        checksum = hashlib.new(repo.checksum, packed).hexdigest()
        path = f'repodata/{checksum}-{name}{suffix}'
        (out / repo.name / path).write_bytes(packed)
        record = sub(root, 'data', attrs={'type': kind})
        sub(record, 'checksum', checksum, {'type': repo.checksum})
        if suffix:
            sub(record, 'open-checksum', hashlib.new(repo.checksum, data).hexdigest(), {'type': repo.checksum})
        sub(record, 'location', attrs={'href': path})
        sub(record, 'timestamp', str(repo.revision + age))
        sub(record, 'size', str(len(packed)))
        if suffix:
            sub(record, 'open-size', str(len(data)))
        if kind.endswith('_db'):
            sub(record, 'database_version', str(DB_VERSION))
        return checksum

    # The newest record is neither the first nor the last one.
    primary = add('primary', 'primary.xml', primary_xml(repo, packages), '.gz', 1)
    filelists = add('filelists', 'filelists.xml', package_list_xml(
        'filelists', packages, lambda node, p: add_files(node, p.files)), '.gz', 2)
    other = add('other', 'other.xml', package_list_xml('otherdata', packages, add_changelog), '.gz', 1)
    add('primary_db', 'primary.sqlite', primary_db(repo, packages, primary), repo.db_suffix, 4)
    add('filelists_db', 'filelists.sqlite', filelists_db(packages, filelists), repo.db_suffix, 7)
    add('other_db', 'other.sqlite', other_db(packages, other), repo.db_suffix, 5)
    if repo.extended:
        comps = comps_xml(packages)
        add('group', 'comps.xml', comps, '', 3)
        add('group_gz', 'comps.xml', comps, '.gz', 3)
        add('updateinfo', 'updateinfo.xml', updateinfo_xml(repo, packages), '.bz2', 6)
        add('prestodelta', 'prestodelta.xml', prestodelta_xml(repo, packages), '.gz', 6)
    (repodata / 'repomd.xml').write_bytes(to_xml(root))


def sign(repo, out):
    """Sign the repository's repomd.xml with two new keys; keep the public halves."""
    keys = out / 'keys'
    keys.mkdir()
    repomd = out / repo.name / 'repodata' / 'repomd.xml'
    with tempfile.TemporaryDirectory(prefix='test-keys-') as home:
        def gpg(*args):
            # Fixed dates, so that readers can check them. gpg warns about it each time.
            result = subprocess.run(
                ['gpg', '--homedir', home, '--batch', '--quiet', '--no-tty', '--pinentry-mode', 'loopback',
                 '--passphrase', '', '--faked-system-time', f'{repo.revision}!', *args],
                capture_output=True)
            if result.returncode:
                sys.exit(result.stderr.decode())
            return result.stdout

        try:
            for name, signature in (('signer', repomd.with_name('repomd.xml.asc')),
                                    ('stranger', keys / 'repomd.xml.stranger.asc')):
                user = f'librepo-rs test key, {name} <{name}@example.org>'
                gpg('--quick-generate-key', user, 'ed25519', 'sign,cert', 'never')
                listing = gpg('--with-colons', '--list-keys', f'={user}').decode()
                primary = next(line.split(':')[9] for line in listing.splitlines() if line.startswith('fpr:'))
                gpg('--quick-add-key', primary, 'cv25519', 'encr', 'never')
                (keys / f'{name}.asc').write_bytes(gpg('--armor', '--export', primary))
                signature.write_bytes(gpg('--armor', '--local-user', primary, '--output', '-',
                                          '--detach-sign', repomd))
                if name == 'signer':
                    listing = gpg('--with-colons', '--list-keys', primary).decode()
                    (keys / 'signer.fpr').write_text(''.join(
                        line.split(':')[9] + '\n' for line in listing.splitlines() if line.startswith('fpr:')))
        finally:
            subprocess.run(['gpgconf', '--homedir', home, '--kill', 'all'], check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out', type=Path, default=ROOT / 'test-data',
                        help='directory to create (default: test-data in the source tree)')
    out = parser.parse_args().out
    if out.exists():
        parser.error(f'{out} exists; remove it first')
    for repo in REPOS:
        make_repository(repo, out)
    sign(REPOS[0], out)


if __name__ == '__main__':
    main()
