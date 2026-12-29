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

"""Run the public metadata ABI probe against two DSOs; fixture traffic is loopback only.

Example (from the checkout):
  python3 build-aux/metadata-probe.py --distro /lib64/librepo.so.0 \
      --archive build/base/librepo.so.0

The default output is ignored. Use --case repeatedly to narrow the matrix.
Comparison is observational: differences (including library signals) are recorded,
not treated as harness failures. Exact progress ticks and cross-target order are
retained in the traces but are not used as equality requirements.
"""

import argparse
from collections import Counter
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import resource
import shlex
import shutil
import signal
import subprocess
import threading
import time
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
CASE_NAMES = (
    "empty", "fresh", "legacy", "filter", "zero-peer", "cached", "local",
    "mixed-local-remote", "offline-file", "offline-remote", "offline-mirrorlist",
    "mirrorlist", "metalink", "fetch", "mirrorlist-missing", "overlap", "redirect", "unknown-length",
    "retry", "record-missing", "record-missing-only", "record-corrupt", "index-missing",
    "index-malformed", "signature-missing",
    "index-progress-abort", "index-progress-error", "progress-abort", "progress-error",
    "mirror-abort", "mirror-error", "end-abort", "end-error", "zero-end-error",
    "update", "update-missing", "update-same", "no-handle", "no-url", "shared-handle", "shared-dest",
)
TYPES = {"primary": 8192, "filelists": 4096}
PROBE_TIMEOUT = 10


def digest(data):
    return hashlib.sha256(data).hexdigest()


def body(repo, kind):
    return (f"{repo}:{kind}:").encode().ljust(TYPES[kind], b".")


def repomd(repo, revision):
    records = []
    for kind in TYPES:
        data = body(repo, kind)
        records.append(
            f'<data type="{kind}"><checksum type="sha256">{digest(data)}</checksum>'
            f'<location href="repodata/{kind}"/><timestamp>1700000000</timestamp>'
            f'<size>{len(data)}</size></data>'
        )
    return (f'<repomd xmlns="http://linux.duke.edu/metadata/repo">'
            f'<revision>{repo}-{revision}</revision>{"".join(records)}</repomd>').encode()


def seed(root, case):
    for repo in ("a", "b"):
        source = root / "source" / repo / "repodata"
        source.mkdir(parents=True)
        (source / "repomd.xml").write_bytes(repomd(repo, 1))
        for kind in TYPES:
            (source / kind).write_bytes(body(repo, kind))
        (root / "dest" / repo).mkdir(parents=True)
    if case == "cached":
        existing = root / "dest/a/repodata"
        existing.mkdir()
        (existing / "primary").write_bytes(body("a", "primary"))


def files(root, origins):
    raw, comparable = {}, {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        name, data = str(path.relative_to(root)), path.read_bytes()
        raw[name] = {"bytes": len(data), "sha256": digest(data)}
        # The discovery documents embed per-process ephemeral ports.
        if path.name in ("mirrorlist", "metalink", "metalink.xml"):
            for label, url in origins.items():
                data = data.replace(url.encode(), label.upper().encode())
        comparable[name] = {"bytes": len(data), "sha256": digest(data)}
    return raw, comparable


class Fixture:
    def __init__(self, root, case):
        self.root, self.case = root, case
        self.events = []
        self.attempts = Counter()
        self.by_host = Counter()
        self.by_repo = Counter()
        self.by_stage = Counter()
        self.record_repos = Counter()
        self.condition = threading.Condition()
        self.primary_arrivals = set()
        self.barrier_timed_out = False
        self.origins = {}

    def log(self, event, **info):
        self.events.append(dict(seq=len(self.events) + 1, mono_us=time.monotonic_ns() // 1000,
                                event=event, **info))

    def start(self, host, path):
        bits = path.split("/")
        repo = bits[1] if len(bits) > 1 else ""
        name = bits[-1]
        stage = "record" if name in TYPES else "other"
        try:
            phase = (self.root / "phase").read_text()
        except FileNotFoundError:
            phase = "batch"
        with self.condition:
            self.attempts[phase, host, path] += 1
            self.by_host[host] += 1
            self.by_repo[repo] += 1
            self.by_stage[stage] += 1
            if stage == "record":
                self.record_repos[repo] += 1
            req = dict(request=len(self.events) + 1, phase=phase, host=host, path=path,
                       repo=repo, stage=stage, attempt=self.attempts[phase, host, path])
            self.active("start", req)
        return req

    def active(self, event, req, **extra):
        self.log(event, **req, **extra, active=sum(self.by_host.values()),
                 active_host=self.by_host[req["host"]], active_repo=self.by_repo[req["repo"]],
                 active_stage=self.by_stage[req["stage"]],
                 active_record_repos=sum(n > 0 for n in self.record_repos.values()))

    def finish(self, req, status, sent, disconnected):
        with self.condition:
            self.by_host[req["host"]] -= 1
            self.by_repo[req["repo"]] -= 1
            self.by_stage[req["stage"]] -= 1
            if req["stage"] == "record":
                self.record_repos[req["repo"]] -= 1
            self.active("finish", req, http_status=status, sent=sent, disconnected=disconnected)

    def barrier(self, req):
        with self.condition:
            self.primary_arrivals.add(req["repo"])
            self.condition.notify_all()
            arrived = self.condition.wait_for(lambda: len(self.primary_arrivals) == 2, timeout=0.5)
            if not arrived:
                self.barrier_timed_out = True
            self.active("barrier", req, met=arrived and not self.barrier_timed_out)

    def reply(self, req):
        path, repo, host, phase = (req[k] for k in ("path", "repo", "host", "phase"))
        name = path.rsplit("/", 1)[-1]
        case = self.case
        if repo not in ("a", "b"):
            return 404, b"unknown repository", None
        if path == f"/{repo}/mirrorlist":
            if case == "mirrorlist-missing" and repo == "a":
                return 404, b"no mirrorlist", None
            return 200, f"{self.origins['primary']}/{repo}\n".encode(), None
        if path == f"/{repo}/metalink":
            index = repomd(repo, 1)
            url = f"{self.origins['primary']}/{repo}/repodata/repomd.xml"
            xml = ('<metalink xmlns="http://www.metalinker.org/" version="3.0" type="dynamic" '
                   'xmlns:mm0="http://fedorahosted.org/mirrormanager">'
                   '<files><file name="repomd.xml"><mm0:timestamp>1700000000</mm0:timestamp>'
                   f'<size>{len(index)}</size><verification><hash type="sha256">{digest(index)}</hash>'
                   f'</verification><resources><url protocol="http" type="http" preference="100">{url}'
                   '</url></resources></file></files></metalink>')
            return 200, xml.encode(), None
        if path == "/a/repodata/repomd.xml" and case == "redirect":
            return 302, b"", "/a/redirected/repomd.xml"
        if path not in (f"/{repo}/repodata/{name}", "/a/redirected/repomd.xml"):
            return 404, b"unknown path", None
        if name == "repomd.xml" and not (repo == "a" and case == "index-missing"):
            if repo == "a" and case == "index-malformed":
                return 200, b'<repomd><data type="primary">', None
            return 200, repomd(repo, 2 if phase == "update" else 1), None
        if name in TYPES:
            if repo == "a" and name == "primary":
                if phase == "reuse" or case in ("record-missing", "record-missing-only", "mirror-abort", "mirror-error"):
                    return 404, b"no primary", None
                if case == "record-corrupt":
                    return 200, b"!" * TYPES[name], None
                if case == "retry" and host == "primary" and req["attempt"] == 1:
                    return 503, b"temporary failure", None
            return 200, body(repo, name), None
        return 404, b"missing fixture file", None


class Server(ThreadingHTTPServer):
    # Wait for the bounded fixture handlers before serializing their events.
    daemon_threads = False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        fixture = self.server.fixture
        req = fixture.start(self.server.label, urlsplit(self.path).path)
        status, data, location = fixture.reply(req)
        sent, disconnected = 0, False
        try:
            self.connection.settimeout(2)
            if fixture.case == "overlap" and req["path"].endswith("/repodata/primary"):
                fixture.barrier(req)
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            if not (fixture.case == "unknown-length" and req["stage"] == "record"):
                self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            if status == 200 and req["stage"] == "record":
                for offset in range(0, len(data), 2048):
                    # Small, controlled increments expose byte reporting and cancellation.
                    time.sleep(0.008 if req["repo"] == "a" else 0.015)
                    sent += self.wfile.write(data[offset:offset + 2048])
            else:
                sent = self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            disconnected = True
        finally:
            fixture.finish(req, status, sent, disconnected)


@contextmanager
def serve(fixture):
    servers = []
    try:
        for label in ("primary", "fallback"):
            server = Server(("127.0.0.1", 0), Handler)
            server.fixture, server.label = fixture, label
            fixture.origins[label] = f"http://127.0.0.1:{server.server_port}"
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            servers.append((server, thread))
        yield fixture.origins
    finally:
        for server, thread in servers:
            server.shutdown()
            thread.join()
            server.server_close()


def write_json(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


def write_jsonl(path, events):
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events))


def normalize(text, replacements):
    if not isinstance(text, str):
        return text
    for old, new in replacements:
        text = text.replace(old, new)
    return text


def compact_state(event, replacements):
    return {**{k: event[k] for k in ("repo", "md", "revision", "done", "planned", "errors",
                                    "same_repo", "same_md", "index_sha256") if k in event},
            **{k: normalize(event[k], replacements)
               for k in ("index", "destdir", "url", "signature", "mirrorlist", "metalink")},
            "paths": sorted(((p["type"], normalize(p["path"], replacements), p["file"], p["sha256"])
                             for p in event["paths"]), key=repr),
            "records": sorted(((r["type"], r["href"], r["checksum"], r["size"])
                               for r in event["records"]), key=repr)}


def project(api, http, replacements, exit_status):
    phases = {}
    diagnostics = {}
    for e in api:
        if e["event"] in ("library", "done"):
            continue
        phase = phases.setdefault(e["phase"], {})
        kind = e["event"]
        if kind in ("return", "handle_return"):
            phase[kind] = [e["ok"], e["domain"], e["code"]]
        elif kind in ("before", "after", "progress", "mirror", "end"):
            target = phase.setdefault(f'{e.get("slot", "target")}:{e["id"]}', {})
            if kind in ("before", "after"):
                target[kind] = compact_state(e, replacements)
            else:
                counts = diagnostics.setdefault(f'{e["phase"]}/{e["slot"]}:{e["id"]}', Counter())
                counts[kind] += 1
                events = target.setdefault("callbacks", [])
                mark = [kind, e["caller_thread"], e["userdata_ok"], e["callback_rc"],
                        e.get("done"), e.get("planned")]
                if kind == "mirror":
                    mark += [normalize(e["url"], replacements), e["metadata"]]
                if kind == "end":
                    target.setdefault("terminal", []).append({"status": e["status"],
                        "message_present": e["message"] is not None, **compact_state(e, replacements)})
                # Collapse adjacent identical progress milestones within each slot, never end/mirror.
                if kind != "progress" or not events or events[-1] != mark:
                    events.append(mark)
    requests = Counter((e["phase"], e["host"], e["path"], e["http_status"])
                       for e in http if e["event"] == "finish")
    return {"exit": exit_status, "phases": phases,
            "http": [[*k, n] for k, n in sorted(requests.items())]}, diagnostics


def exit_name(code):
    if code is None:
        return "timeout"
    return signal.Signals(-code).name if code < 0 else str(code)


def run(case, variant, library, exe, loader, out, env):
    folder = out / variant / case
    folder.mkdir(parents=True, exist_ok=True)
    # Reset only the harness-owned fixture, including cached records and the phase marker.
    root = folder / "fixture"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir()
    seed(root, case)
    fixture = Fixture(root, case)
    command_env = {**env, "LD_LIBRARY_PATH": str(loader), "HOME": str(root), "TMPDIR": str(root)}
    with serve(fixture) as origins:
        command = [str(exe), case, str(root), origins["primary"], origins["fallback"]]
        with (folder / "api.jsonl").open("w") as stdout, (folder / "stderr.txt").open("w") as stderr:
            # Bound and isolate every probe call; nonzero exit is captured, not retried.
            try:
                proc = subprocess.run(command, env=command_env, cwd=root, stdout=stdout,
                                      stderr=stderr, timeout=PROBE_TIMEOUT, check=False)
                code = proc.returncode
            except subprocess.TimeoutExpired:
                code = None
    raw = (folder / "api.jsonl").read_text(errors="replace")
    if code != 0 and not raw.endswith("\n"):
        raw = raw[:raw.rfind("\n") + 1]  # The process may have died while writing the last event.
    api = [json.loads(line) for line in raw.splitlines()]
    if not api or api[0]["event"] != "library" or not Path(api[0]["path"]).samefile(library):
        raise RuntimeError(f"{variant}/{case}: selected DSO not verified; see {folder}")
    if code == 2 or (code == 0 and api[-1]["event"] != "done"):
        raise RuntimeError(f"{variant}/{case}: probe setup/trace failed; see {folder}")
    write_jsonl(folder / "http.jsonl", fixture.events)
    raw_files, comparable_files = files(root / "dest", origins)
    projection, callback_counts = project(api, fixture.events,
                                          [(str(root), "FIXTURE"), *[(v, k.upper()) for k, v in origins.items()]],
                                          exit_name(code))
    projection["files"] = comparable_files
    peaks = {"total": max((e["active"] for e in fixture.events), default=0),
             "records": max((e["active_stage"] for e in fixture.events if e["stage"] == "record"), default=0),
             "record_repos": max((e["active_record_repos"] for e in fixture.events), default=0),
             "hosts": {host: max((e["active_host"] for e in fixture.events if e["host"] == host), default=0)
                       for host in origins},
             "repos": {repo: max((e["active_repo"] for e in fixture.events if e["repo"] == repo), default=0)
                       for repo in ("a", "b")},
             "barrier": {e["repo"]: e["met"] for e in fixture.events if e["event"] == "barrier"}}
    write_json(folder / "result.json", {"summary": projection, "callback_counts": callback_counts,
                                        "http_activity": peaks, "raw_files": raw_files})
    return projection, peaks


def compare(distro, archive):
    diff = []
    # Compare request multisets, not order or elapsed time. Activity is reported separately.
    for key in ("exit", "http", "files"):
        if distro[key] != archive[key]:
            diff.append(key)
    a, b = distro["phases"], archive["phases"]
    for phase in sorted(a.keys() | b.keys()):
        first, second = a.get(phase, {}), b.get(phase, {})
        for slot in sorted(first.keys() | second.keys()):
            left, right = first.get(slot), second.get(slot)
            if left == right:
                continue
            if isinstance(left, dict) and isinstance(right, dict):
                diff.extend(f"{phase}/{slot}/{key}" for key in sorted(left.keys() | right.keys())
                            if left.get(key) != right.get(key))
            else:
                diff.append(f"{phase}/{slot}")
    return diff


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--distro", type=Path, required=True, help="the installed library to compare with")
    parser.add_argument("--archive", type=Path, required=True, help="librepo.so.0 in its meson build directory")
    parser.add_argument("--out", type=Path, default=ROOT / "build/metadata-probe")
    parser.add_argument("--case", action="append", choices=CASE_NAMES, help="run only this case (repeatable)")
    parser.add_argument("--cc", default="cc", help="C compiler executable")
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.out.resolve()
    libraries = {"distro": args.distro.resolve(strict=True), "archive": args.archive.resolve(strict=True)}
    variants = {}
    out.mkdir(parents=True, exist_ok=True)
    # Do not forward ambient proxies, credentials, preload hooks or package-manager configuration.
    env = {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"}
    for variant, library in libraries.items():
        loader = out / "loader" / variant
        loader.mkdir(parents=True, exist_ok=True)
        alias = loader / "librepo.so.0"
        alias.unlink(missing_ok=True)
        alias.symlink_to(library)
        variants[variant] = {"dso": str(library), "sha256": digest(library.read_bytes()), "loader": str(loader)}
    exe = out / "probe"
    cflags = shlex.split(subprocess.check_output(["pkg-config", "--cflags", "--libs", "glib-2.0"],
                                                env=env, text=True, timeout=10))
    build = [args.cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(ROOT / "include"),
             "-I", str(libraries["archive"].parent / "include"),
             str(Path(__file__).with_suffix(".c").resolve()), str(libraries["distro"]),
             *cflags, "-ldl", "-o", str(exe)]
    subprocess.run(build, env=env, check=True, timeout=30)
    cases = list(dict.fromkeys(args.case or CASE_NAMES))
    write_json(out / "provenance.json", {"variants": variants, "build": build, "cases": cases,
                                        "probe_timeout_seconds": PROBE_TIMEOUT,
                                        "probe_sha256": {src.name: digest(src.read_bytes()) for src in
                                                         (Path(__file__), Path(__file__).with_suffix(".c"))},
                                        "compiler": subprocess.check_output([args.cc, "--version"], env=env,
                                                                            text=True, timeout=10).splitlines()[0],
                                        "fixture_sha256": {f"{r}/{kind}": digest(data) for r in ("a", "b")
                                            for kind, data in [("repomd.xml-v1", repomd(r, 1)),
                                                               ("repomd.xml-v2", repomd(r, 2)),
                                                               *((k, body(r, k)) for k in TYPES)]}})
    comparison = {}
    for case in cases:
        observed, activity = {}, {}
        for variant, library in libraries.items():
            observed[variant], activity[variant] = run(case, variant, library, exe,
                                                       Path(variants[variant]["loader"]), out, env)
        differences = compare(observed["distro"], observed["archive"])
        comparison[case] = {**observed, "http_activity": activity, "differences": differences}
        returns = [obs["phases"].get("batch", {}).get("return", obs["exit"]) for obs in observed.values()]
        print(f"{case:23} {returns[0]!s:35} {returns[1]!s:35} differences={len(differences)}", flush=True)
    write_json(out / "comparison.json", comparison)
    print(f"Per-case traces and comparison: {out}")


if __name__ == "__main__":
    main()
