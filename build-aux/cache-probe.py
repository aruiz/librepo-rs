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

"""Run isolated C package/cache probes against an ordinary Meson DSO."""

import argparse
import contextlib
import errno
import functools
import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "user.librepo.checksum."
MTIME = PREFIX + "mtime"
TRACE = "CACHE_PROBE "


def run(command, *, env=None, check=True):
    return subprocess.run(command, env=env, check=check, timeout=90,
                          text=True, capture_output=True)


def digest(path, kind="sha256"):
    with path.open("rb") as f:
        return hashlib.file_digest(f, kind).hexdigest()


def write_row(f, row):
    f.write(json.dumps(row, sort_keys=True) + "\n")
    f.flush()


class Probe:
    def __init__(self, out, library_dirs):
        self.out = out
        self.probe = out / "probe"
        self.trace = out / "trace.so"
        self.env = {k: v for k, v in os.environ.items() if k not in ("LD_PRELOAD", "LD_LIBRARY_PATH")}
        self.env.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1", LC_ALL="C")
        self.libraries = library_dirs
        self.ids = {}
        self.revision = run(["git", "-C", ROOT, "rev-parse", "HEAD"]).stdout.strip()
        self.mount = run(["findmnt", "-T", out, "-no", "FSTYPE,OPTIONS"]).stdout.strip()
        self.hashes = {variant: digest(path / "librepo.so.0") for variant, path in library_dirs.items()}
        flags = run(["pkg-config", "--cflags", "--libs", "glib-2.0"]).stdout.split()
        cc = os.environ.get("CC", "cc")
        common = [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-I", ROOT / "include",
                  "-I", library_dirs["rust"] / "include"]
        run([*common, ROOT / "build-aux/cache-probe.c", *flags,
             library_dirs["rust"] / "librepo.so.0", "-o", self.probe])
        run([*common, "-shared", "-fPIC", ROOT / "build-aux/cache-trace.c", *flags,
             "-ldl", "-o", self.trace])
        for variant in library_dirs:
            self.verify_dso(self.probe, variant)

    def verify_dso(self, bin_path, variant):
        result = run(["ldd", bin_path], env=self.environment(variant)).stdout
        selected = next(line.split()[2] for line in result.splitlines() if "librepo.so.0 =>" in line)
        assert Path(selected).samefile(self.libraries[variant] / "librepo.so.0"), selected
        (self.out / f"ldd-{Path(bin_path).name}-{variant}.txt").write_text(result)

    def environment(self, variant, fixture=None, fault=None):
        env = {**self.env, "LD_LIBRARY_PATH": str(self.libraries[variant])}
        if fixture is not None:
            env.update(LD_PRELOAD=str(self.trace), CACHE_PROBE_FIXTURE=fixture, CACHE_PROBE_FAULT=fault or "")
        return env

    def metadata(self, variant):
        return dict(variant=variant, revision=self.revision, dso_sha256=self.hashes[variant], mount=self.mount)

    def attrs(self, path):
        if not path.exists():
            return None
        st = path.stat()
        identity = (st.st_dev, st.st_ino)
        identity = self.ids.setdefault(identity, len(self.ids) + 1)
        attrs = {key.removeprefix(PREFIX) for key in os.listxattr(path) if key.startswith(PREFIX)}
        mtime = "missing"
        if "mtime" in attrs:
            raw = os.getxattr(path, MTIME)
            if raw == str(st.st_mtime_ns).encode():
                mtime = "current"
            elif raw.lstrip(b"-").isdigit():
                mtime = "stale"
            else:
                mtime = "malformed"
        return dict(id=identity, size=st.st_size, mtime_ns=st.st_mtime_ns,
                    mtime_attr=mtime, checksum_attrs=sorted(attrs - {"mtime"}),
                    partial="user.librepo.downloadinprogress" in os.listxattr(path))

    def call(self, variant, base, dest, kind, expected, size, *, flags=1,
             resume=True, count=1, preserve=False, trace=False, fault=None):
        env = self.environment(variant, "cache-probe-" if trace else None, fault)
        cmd = [self.probe, base, dest, kind, expected, str(size), str(flags), str(int(resume)),
               str(count), str(int(preserve))]
        result = run(cmd, env=env)
        return json.loads(result.stdout), events(result)


def events(result):
    return [json.loads(line[len(TRACE):]) for line in result.stderr.splitlines() if line.startswith(TRACE)]


@contextlib.contextmanager
def server(root):
    requests = []
    rules = {"interrupt": False}

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            kind = "metadata" if self.path.startswith("/repodata/") else "package"
            requests.append(dict(kind=kind, range=self.headers.get("Range") is not None))
            if rules["interrupt"] and kind == "package":
                data = self.send_head()
                if data:
                    with data:
                        self.wfile.write(data.read(128 * 1024))
                    self.close_connection = True
            else:
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    super().do_GET()

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=root)) as listener:
        t = threading.Thread(target=listener.serve_forever)
        t.start()
        try:
            yield f"http://127.0.0.1:{listener.server_port}/", requests, rules
        finally:
            listener.shutdown()
            t.join()


def fixture(root, size):
    payload = random.Random(420).randbytes(size)
    files = [root / f"cache-probe-{i}.rpm" for i in range(4)]
    files[0].write_bytes(payload)
    for path in files[1:]:
        os.link(files[0], path)
    return payload, {kind: hashlib.new(kind, payload).hexdigest() for kind in ("sha256", "sha512")}


def outcome(row):
    """Classify one logical check, not each read/xattr syscall."""
    before = row["before"]
    if before is None:
        return "no_existing_file"
    preflight = []
    for event in row["events"]:
        if event.get("key") == "in-progress":
            break
        preflight.append(event)
    eligible = row["resume"] and before["size"] == row["expected_size"]
    gets = [e for e in preflight if e["event"] == "get" and e["key"] != "other"]
    if not gets:
        if row["algorithm"] == "unknown" and eligible and row["c_api"]["targets"][0]["status"] == 1:
            return "size_only_policy"
        if row["flags"] & 2 and any(e["event"] == "read" for e in preflight):
            return "transient_bypass"
        return "unknown" if eligible else "not_eligible_for_preflight"
    mtime = gets[0]
    if mtime["key"] != "mtime":
        return "unknown"
    result = gets[1] if mtime["value"] == "current" and len(gets) > 1 else mtime
    if result["errno"] == errno.ENOTSUP:
        return "unsupported"
    if result["errno"] == errno.ENODATA:
        if mtime["value"] == "current" and before["checksum_attrs"] and row["algorithm"] not in before["checksum_attrs"]:
            return "different_algorithm_present"
        return "missing_attribute"
    if result["errno"]:
        return "permission_or_io_error"
    if mtime["value"] in ("stale", "malformed"):
        return mtime["value"] + "_mtime"
    if result["value"] == "malformed":
        return "malformed_digest_entry"
    return "hit" if result["value"] == "digest-shaped" else "unknown"


def direct(probe, out, size):
    with (out / "direct.jsonl").open("w") as log, tempfile.TemporaryDirectory(dir=out) as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        data, hashes = fixture(repo, size)
        with server(repo) as (base, requests, rules):
            for variant in probe.libraries:
                dest = root / variant
                dest.mkdir()
                path = dest / "cache-probe-0.rpm"

                def record(case, *, kind="sha256", flags=1, resume=True, preserve=False, fault=None):
                    before = probe.attrs(path)
                    requests.clear()
                    c_api, ev = probe.call(variant, base, dest, kind, hashes.get(kind, ""), size,
                                          flags=flags, resume=resume, preserve=preserve, trace=True, fault=fault)
                    after = probe.attrs(path)
                    row = dict(**probe.metadata(variant), case=case, algorithm=kind, flags=flags, resume=resume,
                               fault=fault, expected_size=size, before=before, after=after, requests=requests[:],
                               c_api=c_api, events=ev, correct_bytes=path.exists() and digest(path) == hashes["sha256"])
                    row["preflight"] = outcome(row)
                    row["file_read_bytes"] = sum(e["bytes"] for e in ev if e["event"] in ("read", "pread"))
                    row["read_to_eof_attempts"] = sum(e["event"] == "read" and e["eof"] for e in ev)
                    row["read_loop_cpu_ns"] = sum(e.get("between_cpu_ns", 0) for e in ev)
                    row["publication_sync_attempts"] = sum(e["event"] == "sync" for e in ev)
                    row["publication_write_failures"] = sum(e["event"] == "set" and e["key"] not in
                                                            ("in-progress", "other") and e["ret"] < 0 for e in ev)
                    write_row(log, row)
                    target = c_api["targets"][0]
                    assert not target["wrong_thread"], row
                    if case == "interrupted_download":
                        assert not c_api["ok"] and c_api["error"] and after is None, row
                    elif case != "publish_sync_failure":
                        assert c_api["ok"] and target["end"] == 1 and row["correct_bytes"], row
                    return row

                def reset(contents=data):
                    path.unlink(missing_ok=True)
                    if contents is not None:
                        path.write_bytes(contents)

                def prime():
                    reset()
                    result, _ = probe.call(variant, base, dest, "sha256", hashes["sha256"], size)
                    assert result["ok"] and result["targets"][0]["status"] == 1, result

                reset(None)
                record("fresh_transfer")
                warm = record("warm_after_download")
                assert warm["preflight"] == "hit" and warm["file_read_bytes"] == 0 and not warm["requests"], warm
                reset(None)
                record("preserve_time_transfer", preserve=True)
                record("warm_after_preserve_time", preserve=True)
                reset()
                record("existing_cold")
                record("warm_after_preflight")
                record("transient_warm", flags=3)
                reset(None)
                record("transient_transfer", flags=3)
                record("warm_after_transient_transfer", flags=3)
                record("persistent_after_transient_transfer")
                for case, fault in [("unsupported", "unsupported"), ("get_denied", "denied"),
                                    ("get_io_error", "get-io"), ("publish_set_denied", "write-denied")]:
                    reset()
                    record(case, fault=fault)
                    record(case + "_next", fault=fault if case == "unsupported" else None)
                reset()
                record("publish_sync_failure", fault="sync-io")
                record("publish_sync_failure_next")
                prime()
                st = path.stat()
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1))
                assert path.stat().st_mtime_ns != st.st_mtime_ns
                record("mtime_plus_one_ns")
                prime()
                replacement = dest / "replacement"
                replacement.write_bytes(data)
                st = path.stat()
                os.utime(replacement, ns=(st.st_atime_ns, st.st_mtime_ns))
                replacement.replace(path)
                record("replacement_same_size_same_mtime")
                prime()
                with path.open("r+b") as f:
                    f.write(bytes([data[0] ^ 1]))
                changed = record("changed_bytes_same_size")
                assert changed["preflight"] == "stale_mtime" and changed["requests"] and changed["correct_bytes"], changed
                prime()
                with path.open("r+b") as f:
                    f.write(bytes([data[0] ^ 1]))
                changed = record("transient_changed_bytes_same_size", flags=3)
                assert changed["file_read_bytes"] >= size and changed["requests"] and changed["correct_bytes"], changed
                assert changed["after"]["mtime_attr"] == "missing" and not changed["publication_sync_attempts"], changed
                prime()
                record("algorithm_change", kind="sha512")
                record("warm_new_algorithm", kind="sha512")
                record("warm_old_algorithm")
                prime()
                os.setxattr(path, MTIME, b"not-a-timestamp")
                record("malformed_mtime")
                prime()
                os.setxattr(path, PREFIX + "sha256", b"not-a-digest")
                record("malformed_digest")
                prime()
                run([probe.probe, "clear", path], env=probe.environment(variant))
                assert probe.attrs(path)["mtime_attr"] == "missing"
                record("after_explicit_clear")
                prime()
                record("resume_off", resume=False)
                record("unknown_algorithm", kind="unknown")
                reset(None)
                rules["interrupt"] = True
                record("interrupted_download")
                rules["interrupt"] = False
                record("after_interrupted_download")


def benchmark(probe, out, pairs):
    assert pairs >= 30
    size = 8 * 1024 * 1024
    with (out / "samples.jsonl").open("w") as log, tempfile.TemporaryDirectory(dir=out) as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        data, hashes = fixture(repo, size)
        with server(repo) as (base, requests, _):
            for variant in probe.libraries:
                dest = root / variant
                dest.mkdir()
                paths = [dest / f"cache-probe-{i}.rpm" for i in range(4)]
                for path in paths:
                    path.write_bytes(data)

                def sample(case):
                    if case == "cold":
                        for path in paths:
                            for key in os.listxattr(path):
                                if key.startswith(PREFIX):
                                    os.removexattr(path, key)
                    # Keep file data warm without timing the verification itself.
                    for path in paths:
                        with path.open("rb") as f:
                            while f.read(1024 * 1024):
                                pass
                    requests.clear()
                    result, _ = probe.call(variant, base, dest, "sha256", hashes["sha256"], size,
                                           count=4, flags=3 if case == "transient" else 1)
                    return dict(**probe.metadata(variant), state=case, targets=4, bytes=4 * size,
                                fixture="generated-seed420-8MiB", max_mirrors=1,
                                algorithm="sha256", requests=len(requests), result=result)

                sample("cold")  # prime all four xattrs
                for control in ("cold", "transient"):
                    sample(control)
                    sample("warm")
                    for pair in range(pairs):
                        order = ["warm", control] if pair % 2 == 0 else [control, "warm"]
                        for position, state in enumerate(order):
                            # Check that every timed warm sample starts populated.
                            if state == "warm":
                                assert all(probe.attrs(path)["mtime_attr"] == "current" and
                                           "sha256" in probe.attrs(path)["checksum_attrs"] for path in paths)
                            row = sample(state)
                            write_row(log, dict(**row, control=control, pair=pair, position=position))
                            res = row["result"]
                            assert res["ok"] and res["error"] == row["requests"] == 0, row
                            assert all(t == dict(status=1, progress=0, mirror=0, end=1, wrong_thread=0,
                                                 target_error=0, local_path_set=1) for t in res["targets"]), row
                    assert all(digest(path) == hashes["sha256"] for path in paths)
    summarize(out)


def timing_metrics(pairs, candidate, control, rng, metrics=("wall_ns", "cpu_ns", "peak_rss_kib")):
    result = {}
    for metric in metrics:
        warm = [p[candidate][metric] for p in pairs.values()]
        other = [p[control][metric] for p in pairs.values()]
        deltas = [100 * (a / b - 1) for a, b in zip(warm, other)]
        bootstrap = sorted(statistics.median(rng.choices(deltas, k=len(deltas))) for _ in range(10000))
        result[metric] = {candidate: statistics.median(warm), control: statistics.median(other),
                          "paired_pct": statistics.median(deltas), "ci95_pct": [bootstrap[250], bootstrap[9749]]}
    return result


def summarize(out, stem="", metrics=("wall_ns", "cpu_ns", "peak_rss_kib")):
    data = [json.loads(line) for line in (out / f"{stem}samples.jsonl").read_text().splitlines()]
    rng = random.Random(420)
    summary = []
    for variant, control in sorted({(x["variant"], x["control"]) for x in data}):
        pairs = {}
        for row in data:
            if (row["variant"], row["control"]) == (variant, control):
                pairs.setdefault(row["pair"], {})[row["state"]] = row["result"]
        row = timing_metrics(pairs, "warm", control, rng, metrics)
        for values in row.values():
            values["control"] = values.pop(control)
        summary.append(dict(variant=variant, control=control, pairs=len(pairs), **row))
    (out / f"{stem}summary.json").write_text(json.dumps(summary, indent=2) + "\n")


def transient_candidate(probe, out, pairs):
    """Qualify the same transient C API workload against the archived baseline."""
    summary = []
    rng = random.Random(420)
    with contextlib.ExitStack() as stack:
        samples = stack.enter_context((out / "transient-samples.jsonl").open("w"))
        traces = stack.enter_context((out / "transient-traces.jsonl").open("w"))
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=out)))
        repo = tmp / "repo"
        repo.mkdir()
        base, requests, _ = stack.enter_context(server(repo))
        for size in (64 * 1024, 1024 * 1024, 8 * 1024 * 1024):
            eligible = size >= 1024 * 1024
            files = [repo / f"cache-probe-{i}.rpm" for i in range(4)]
            for path in files:
                path.unlink(missing_ok=True)
            data, hashes = fixture(repo, size)
            dest = tmp / f"dest-{size}"
            dest.mkdir()
            paths = [dest / path.name for path in files]
            for path in paths:
                path.write_bytes(data)

            def cache_snapshot():
                return [(p.stat().st_mtime_ns, {k: os.getxattr(p, k) for k in os.listxattr(p)
                                                if k.startswith(PREFIX)}) for p in paths]

            def call(variant, *, flags=3, trace=False):
                if not trace:
                    for p in paths:
                        with p.open("rb") as f:
                            while f.read(1024 * 1024):
                                pass
                requests.clear()
                return probe.call(variant, base, dest, "sha256", hashes["sha256"], size,
                                  flags=flags, count=len(paths), trace=trace)

            def reused(result):
                assert not requests and result["ok"] and result["error"] == 0, (requests, result)
                assert all(t == dict(status=1, progress=0, mirror=0, end=1, wrong_thread=0,
                                     target_error=0, local_path_set=1) for t in result["targets"]), result

            for state in ("hit", "cold", "stale", "malformed"):
                for path, (_, attrs) in zip(paths, cache_snapshot()):
                    for key in attrs:
                        os.removexattr(path, key)
                if state != "cold":
                    seeded, _ = call("baseline", flags=1)
                    reused(seeded)
                    assert all(probe.attrs(p)["mtime_attr"] == "current" for p in paths)
                if state == "stale":
                    for p in paths:
                        st = p.stat()
                        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 1))
                        assert probe.attrs(p)["mtime_attr"] == "stale"
                if state == "malformed":
                    for p in paths:
                        os.setxattr(p, PREFIX + "sha256", b"not-a-digest")
                initial = cache_snapshot()
                for variant in ("baseline", "rust"):
                    result, ev = call(variant, trace=True)
                    reused(result)
                    read_bytes = sum(e["bytes"] for e in ev if e["event"] in ("read", "pread"))
                    row = dict(**probe.metadata(variant), state=state, bytes=size * len(paths),
                               file_read_bytes=read_bytes, result=result, events=ev)
                    write_row(traces, row)
                    assert read_bytes == (0 if eligible and state == "hit" and variant == "rust"
                                          else size * len(paths)), row
                    assert not any(e["event"] in ("set", "remove", "sync") for e in ev), row
                    assert cache_snapshot() == initial, row

                paired = {}
                for pair in range(-2, pairs):  # warm up both orders
                    order = ("baseline", "rust") if pair % 2 == 0 else ("rust", "baseline")
                    for position, variant in enumerate(order):
                        result, _ = call(variant)
                        row = dict(**probe.metadata(variant), state=state, fixture_size=size, targets=len(paths),
                                   max_mirrors=1, flags=3, pair=pair, position=position, result=result)
                        if pair >= 0:
                            write_row(samples, row)
                            paired.setdefault(pair, {})[variant] = result
                        reused(result)
                        assert cache_snapshot() == initial, row
                assert all(digest(p) == hashes["sha256"] for p in paths)
                stats = timing_metrics(paired, "rust", "baseline", rng)
                wall = stats["wall_ns"]
                hit_gate = eligible and state == "hit"
                gate = (wall["paired_pct"] <= -5 and wall["ci95_pct"][1] < 0 if hit_gate
                        else wall["ci95_pct"][1] < 5)
                summary.append(dict(state=state, fixture_size=size, targets=len(paths),
                                    pairs=len(paired), hit_gate=hit_gate, gate=gate, **stats))
    (out / "transient-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    if not all(row["gate"] for row in summary):
        raise SystemExit("transient timing gate not met; see transient-summary.json")


def rpm_repo(root, rpm, sha):
    name, epoch, version, release, arch = map(escape, run(
        ["rpm", "-qp", "--qf", "%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH}", rpm]).stdout.split())
    filename = f"{name}-{version}-{release}.{arch}.rpm"
    size = rpm.stat().st_size
    (root / filename).symlink_to(rpm)
    data = root / "repodata"
    data.mkdir()
    xml = f'''<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="1">
 <package type="rpm"><name>{name}</name><arch>{arch}</arch><version epoch="{epoch}" ver="{version}" rel="{release}"/>
 <checksum type="sha256" pkgid="YES">{sha}</checksum><summary>Offline fixture</summary><description>Offline fixture</description><packager/><url/><time file="1" build="1"/><size package="{size}" installed="{size}" archive="{size}"/><location href="{filename}"/><format><rpm:license>Unknown</rpm:license><rpm:vendor/><rpm:group/><rpm:buildhost/><rpm:sourcerpm>{name}-{version}-{release}.src.rpm</rpm:sourcerpm><rpm:provides><rpm:entry name="{name}" flags="EQ" epoch="{epoch}" ver="{version}" rel="{release}"/></rpm:provides></format></package>
</metadata>'''.encode()
    primary = gzip.compress(xml, mtime=0)
    (data / "primary.xml.gz").write_bytes(primary)
    (data / "repomd.xml").write_text(f'''<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision><data type="primary"><checksum type="sha256">{hashlib.sha256(primary).hexdigest()}</checksum><open-checksum type="sha256">{hashlib.sha256(xml).hexdigest()}</open-checksum><location href="repodata/primary.xml.gz"/><timestamp>1</timestamp><size>{len(primary)}</size><open-size>{len(xml)}</open-size></data></repomd>''')
    return name, filename


def dnf(probe, out, rpm, expected_sha, timing_pairs):
    assert digest(rpm) == expected_sha, "RPM fixture SHA-256 mismatch"
    dnf_path = shutil.which("dnf5")
    assert dnf_path, "dnf5 is not installed"
    with contextlib.ExitStack() as stack:
        log = stack.enter_context((out / "dnf.jsonl").open("w"))
        samples = stack.enter_context((out / "dnf-samples.jsonl").open("w")) if timing_pairs else None
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=out)))
        repo = root / "repo"
        repo.mkdir()
        name, filename = rpm_repo(repo, rpm, expected_sha)
        with server(repo) as (base, requests, _):
            for variant in probe.libraries:
                probe.verify_dso(dnf_path, variant)
                work = root / variant
                work.mkdir()
                repos = work / "repos.d"
                repos.mkdir()
                dest = work / "downloads"
                dest.mkdir()
                path = dest / filename
                conf = work / "dnf.conf"
                conf.write_text(f"[main]\nreposdir={repos}\ncachedir={work/'cache'}\nlogdir={work/'logs'}\nplugins=0\n")
                (repos / "cache-probe.repo").write_text(f"[cache-probe]\nname=Offline cache probe\nbaseurl={base}\n"
                                                      "enabled=1\ngpgcheck=0\nrepo_gpgcheck=0\nmetadata_expire=never\n")
                cmd = [dnf_path, f"--config={conf}", f"--setopt=reposdir={repos}",
                       f"--setopt=cachedir={work/'cache'}", "--releasever=45"]
                env = probe.environment(variant, filename)

                def record(case, args, package=False):
                    requests.clear()
                    before = probe.attrs(path)
                    start = time.monotonic_ns()
                    result = run([*cmd, *args], env=env, check=False)
                    wall = time.monotonic_ns() - start
                    ev = events(result)
                    after = probe.attrs(path)
                    correct = package and path.exists() and digest(path) == expected_sha
                    row = dict(**probe.metadata(variant), case=case, wall_ns=wall, rc=result.returncode,
                               before=before, after=after, events=ev, requests=requests[:], correct_bytes=correct,
                               fixture_size=rpm.stat().st_size,
                               already_downloaded="Already downloaded" in result.stdout + result.stderr)
                    write_row(log, row)
                    assert result.returncode == 0, (case, variant, result.stderr[-4000:])
                    if package:
                        assert correct, (case, variant)
                    return result, row

                _, refresh = record("metadata_refresh", ["makecache", "--refresh"])
                assert sum(r["kind"] == "metadata" for r in refresh["requests"]) >= 2
                result, _ = record("repoquery", ["repoquery", "--available"])
                assert name in result.stdout
                download = ["download", f"--destdir={dest}", name]
                _, fresh = record("fresh_download", download, True)
                assert any(r["kind"] == "package" for r in fresh["requests"])
                _, warm = record("warm_same_destination", download, True)
                assert not any(r["kind"] == "package" for r in warm["requests"])
                record("warm_same_destination_cacheonly", ["--cacheonly", *download], True)
                if samples is not None:
                    dnf_timings(probe, variant, samples, cmd, download, path, requests, timing_pairs)
                    assert digest(path) == expected_sha
                st = path.stat()
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1))
                record("same_destination_changed_mtime", download, True)
                run([probe.probe, "clear", path], env=probe.environment(variant))
                record("same_destination_after_clear", download, True)
    if timing_pairs:
        summarize(out, "dnf-", ("wall_ns", "cpu_ns", "peak_rss_kib"))


def dnf_timings(probe, variant, samples, cmd, download, path, requests, pairs):
    # Both modes start with the same warm destination; no preload or injected faults.
    env = probe.environment(variant)
    usage = path.parent / "usage"
    before = probe.attrs(path)
    assert before["mtime_attr"] == "current" and "sha256" in before["checksum_attrs"]
    for pair in range(-1, pairs):  # warm up both modes once
        order = ["warm", "cacheonly"] if pair % 2 == 0 else ["cacheonly", "warm"]
        for position, state in enumerate(order):
            args = ["--cacheonly", *download] if state == "cacheonly" else download
            requests.clear()
            start = time.monotonic_ns()
            result = run(["/usr/bin/time", "-o", usage, "-f", "%U %S %M", *cmd, *args], env=env, check=False)
            wall_ns = time.monotonic_ns() - start
            user, sys, rss = usage.read_text().splitlines()[-1].split()
            already = "Already downloaded" in result.stdout + result.stderr
            raw = dict(**probe.metadata(variant), state=state, control="cacheonly", pair=pair, position=position,
                       fixture_size=before["size"], requests=requests[:], already_downloaded=already,
                       result=dict(wall_ns=wall_ns, cpu_ns=round((float(user) + float(sys)) * 1e9),
                                   peak_rss_kib=int(rss), rc=result.returncode))
            if pair >= 0:
                write_row(samples, raw)
            assert result.returncode == 0 and already and not requests and probe.attrs(path) == before, raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rust", type=Path, required=True, help="meson build directory with librepo.so.0")
    parser.add_argument("--system", type=Path, help="optional directory containing another librepo.so.0 to compare with")
    parser.add_argument("--baseline", type=Path, help="directory containing archived baseline librepo.so.0")
    parser.add_argument("--mode", choices=("direct", "timing", "transient", "dnf", "all"), default="direct")
    parser.add_argument("--size", type=int, default=2 * 1024 * 1024, help="synthetic direct diagnostic fixture size")
    parser.add_argument("--pairs", type=int, default=30)
    parser.add_argument("--rpm", type=Path, help="offline real RPM fixture, required in dnf/all mode")
    parser.add_argument("--rpm-sha256", help="expected SHA-256 of that RPM")
    parser.add_argument("--dnf-pairs", type=int, default=0, help="optional warm vs --cacheonly timing (at least 30 pairs)")
    args = parser.parse_args()
    if args.mode in ("dnf", "all") and (args.rpm is None or not args.rpm_sha256):
        parser.error("dnf/all needs --rpm and --rpm-sha256")
    if args.dnf_pairs and (args.dnf_pairs < 30 or args.mode not in ("dnf", "all")):
        parser.error("--dnf-pairs needs dnf/all mode and at least 30 pairs")
    if args.mode == "transient" and (args.baseline is None or args.pairs < 30):
        parser.error("transient mode needs --baseline and at least 30 pairs")
    if args.size <= 128 * 1024:
        parser.error("--size must exceed the interrupted transfer prefix (128 KiB)")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    libraries = {"rust": args.rust.resolve()}
    if args.system:
        libraries["system"] = args.system.resolve()
    if args.mode == "transient":
        libraries["baseline"] = args.baseline.resolve()
    probe = Probe(out, libraries)
    if args.mode in ("direct", "all"):
        direct(probe, out, args.size)
    if args.mode in ("timing", "all"):
        benchmark(probe, out, args.pairs)
    if args.mode == "transient":
        transient_candidate(probe, out, args.pairs)
    if args.mode in ("dnf", "all"):
        dnf(probe, out, args.rpm.resolve(), args.rpm_sha256, args.dnf_pairs)


if __name__ == "__main__":
    main()
