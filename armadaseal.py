#!/usr/bin/env python3
"""armadaseal - prove a fleet of servers still agrees.

Servers that are supposed to be identical drift apart one at a time:
one host misses a package upgrade, one carries a hand-edited config,
one listens on a port the others closed months ago. Nothing alarms,
because every host is "working" - the fleet has simply stopped being
a fleet.

armadaseal makes the disagreement explicit. `collect` records one
host's state - packages, config file hashes, users, listening ports,
enabled services, sysctl values - as a snapshot carrying a SHA-256
seal over its contents. `compare` takes snapshots from many hosts,
rejects any whose seal no longer verifies, computes the fleet
consensus item by item (the value held by a strict majority of
hosts), and names every server that deviates from it.

The seal covers the state, not the moment: the collection timestamp
is deliberately left unsealed, so re-collecting an unchanged host
reproduces the identical seal. Nothing is read from /etc/shadow;
password hashes are never collected. Collection always reads under
a --root prefix (default /), so the same code path serves a live
server and a fixture root in tests.

Exit codes: collect 0 = snapshot written, 2 = every category
unavailable or usage error; compare 0 = FLEET CONSISTENT,
1 = FLEET DIVERGED, 2 = fewer than two valid snapshots or usage
error.
"""

import argparse
import fnmatch
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone

VERSION = "1.0.0"
FORMAT = "armadaseal-snapshot"
MAX_HASH_BYTES = 50 * 1024 * 1024

DEFAULT_CONFIG_PATHS = [
    "etc/ssh/sshd_config",
    "etc/fstab",
    "etc/hosts",
    "etc/resolv.conf",
    "etc/crontab",
]

SYSCTL_KEYS = [
    "net.ipv4.ip_forward",
    "net.ipv4.conf.all.rp_filter",
    "kernel.randomize_va_space",
    "vm.swappiness",
    "fs.file-max",
    "net.core.somaxconn",
]

CATEGORIES = ["packages", "configs", "users", "ports", "services", "sysctl"]
MISSING = "MISSING"
PRESENT = "present"
ABSENT = "absent"


class UsageError(Exception):
    """A usage or refusal error (exit 2)."""


def _join(root, rel):
    return os.path.join(root, *rel.split("/"))


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _cat(status, items, notes=()):
    return {"status": status, "items": items, "notes": sorted(notes)}


# --------------------------------------------------------------- hostname

def collect_hostname(root):
    host_file = _join(root, "etc/hostname")
    if os.path.isfile(host_file):
        try:
            lines = open(host_file).read().strip().splitlines()
            if lines and lines[0].strip():
                return lines[0].strip()
        except OSError:
            pass
    try:
        return socket.gethostname() or "unknown"
    except OSError:
        return "unknown"


# --------------------------------------------------------------- packages

def _parse_dpkg_status(path):
    pkgs = {}
    stanza = {}

    def flush():
        name = stanza.get("Package")
        ver = stanza.get("Version")
        status = stanza.get("Status", "")
        if name and ver and (not status or "installed" in status):
            pkgs[name] = ver

    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                if line.strip() == "":
                    flush()
                    stanza = {}
                elif line[0] not in " \t" and ":" in line:
                    key, val = line.split(":", 1)
                    stanza[key.strip()] = val.strip()
        flush()
    except OSError:
        return None
    return pkgs


def _run_lines(argv):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return [ln for ln in proc.stdout.splitlines() if ln.strip()]


def collect_packages(root):
    status = _join(root, "var/lib/dpkg/status")
    if os.path.isfile(status):
        pkgs = _parse_dpkg_status(status)
        if pkgs is not None:
            return _cat("ok", dict(sorted(pkgs.items())))
        return _cat("unavailable", {}, ["dpkg status unreadable"])
    if root == "/":
        if shutil.which("rpm"):
            lines = _run_lines(["rpm", "-qa", "--qf",
                                "%{NAME} %{VERSION}-%{RELEASE}\n"])
            if lines is not None:
                pkgs = {}
                for ln in lines:
                    parts = ln.rsplit(" ", 1)
                    if len(parts) == 2:
                        pkgs[parts[0]] = parts[1]
                return _cat("ok", dict(sorted(pkgs.items())))
        if shutil.which("apk"):
            lines = _run_lines(["apk", "list", "--installed"])
            if lines is not None:
                pkgs = {}
                for ln in lines:
                    token = ln.split()[0] if ln.split() else ""
                    if "-" in token:
                        name, ver = token.rsplit("-", 1)
                        pkgs[name] = ver
                return _cat("ok", dict(sorted(pkgs.items())))
        if shutil.which("pacman"):
            lines = _run_lines(["pacman", "-Q"])
            if lines is not None:
                pkgs = {}
                for ln in lines:
                    parts = ln.split()
                    if len(parts) >= 2:
                        pkgs[parts[0]] = parts[1]
                return _cat("ok", dict(sorted(pkgs.items())))
    return _cat("unavailable", {}, ["no package database found"])


# ---------------------------------------------------------------- configs

def _hash_into(items, notes, root, rel):
    path = _join(root, rel)
    try:
        size = os.path.getsize(path)
    except OSError:
        items[rel] = "unreadable"
        return
    if size > MAX_HASH_BYTES:
        notes.append("skipped (>50 MB): %s" % rel)
        return
    try:
        items[rel] = _sha256_file(path)
    except OSError:
        items[rel] = "unreadable"


def collect_configs(root, watch):
    items = {}
    notes = []
    found = False
    for rel in DEFAULT_CONFIG_PATHS:
        if os.path.isfile(_join(root, rel)):
            found = True
            _hash_into(items, notes, root, rel)
    for entry in watch:
        rel = entry.strip("/")
        path = _join(root, rel)
        if os.path.isfile(path):
            found = True
            _hash_into(items, notes, root, rel)
        elif os.path.isdir(path):
            found = True
            for dirpath, dirnames, filenames in os.walk(path):
                dirnames.sort()
                for name in sorted(filenames):
                    full = os.path.join(dirpath, name)
                    frel = os.path.relpath(full, root).replace(os.sep, "/")
                    _hash_into(items, notes, root, frel)
        else:
            notes.append("watch path missing: %s" % rel)
    if not found and not items:
        return _cat("unavailable", {}, notes + ["no config files found"])
    return _cat("ok", dict(sorted(items.items())), notes)


# ------------------------------------------------------------------ users

def collect_users(root):
    passwd = _join(root, "etc/passwd")
    if not os.path.isfile(passwd):
        return _cat("unavailable", {}, ["no passwd file"])
    items = {}
    try:
        for line in open(passwd, errors="replace"):
            parts = line.rstrip("\n").split(":")
            if len(parts) >= 7 and parts[0]:
                items[parts[0]] = {"uid": parts[2], "shell": parts[6]}
    except OSError:
        return _cat("unavailable", {}, ["/etc/passwd unreadable"])
    return _cat("ok", dict(sorted(items.items())))


# ------------------------------------------------------------------ ports

def _decode_ipv4(hexip):
    raw = bytes.fromhex(hexip)
    return ".".join(str(b) for b in reversed(raw))


def _parse_proc_net(path, proto, v6):
    entries = []
    try:
        lines = open(path, errors="replace").read().splitlines()[1:]
    except OSError:
        return entries
    for line in lines:
        fields = line.split()
        if len(fields) < 4:
            continue
        local, state = fields[1], fields[3]
        if ":" not in local:
            continue
        hexip, hexport = local.rsplit(":", 1)
        try:
            port = int(hexport, 16)
        except ValueError:
            continue
        if proto.startswith("tcp"):
            if state != "0A":  # LISTEN only
                continue
        else:  # udp: unconnected sockets have remote port 0
            remote = fields[2]
            if ":" in remote and remote.rsplit(":", 1)[1] != "0000":
                continue
        ip = hexip.lower() if v6 else _decode_ipv4(hexip)
        entries.append("%s:%s:%d" % (proto, ip, port))
    return entries


def collect_ports(root):
    items = []
    found = False
    for name, proto, v6 in (("tcp", "tcp", False), ("tcp6", "tcp6", True),
                            ("udp", "udp", False), ("udp6", "udp6", True)):
        path = _join(root, "proc/net/" + name)
        if os.path.isfile(path):
            found = True
            items.extend(_parse_proc_net(path, proto, v6))
    if not found:
        return _cat("unavailable", [], ["no proc/net socket tables"])
    return _cat("ok", sorted(set(items)))


# --------------------------------------------------------------- services

def collect_services(root):
    wants = _join(root, "etc/systemd/system/multi-user.target.wants")
    if os.path.isdir(wants):
        try:
            names = sorted(os.listdir(wants))
        except OSError:
            return _cat("unavailable", [], ["wants dir unreadable"])
        return _cat("ok", names)
    if root == "/" and shutil.which("systemctl"):
        lines = _run_lines(["systemctl", "list-unit-files",
                            "--state=enabled", "--no-legend"])
        if lines is not None:
            names = sorted(ln.split()[0] for ln in lines if ln.split())
            return _cat("ok", names)
    return _cat("unavailable", [], ["no systemd wants dir or systemctl"])


# ----------------------------------------------------------------- sysctl

def collect_sysctl(root):
    items = {}
    for key in SYSCTL_KEYS:
        path = _join(root, "proc/sys/" + key.replace(".", "/"))
        if os.path.isfile(path):
            try:
                items[key] = open(path).read().strip()
            except OSError:
                pass
    if not items:
        return _cat("unavailable", {}, ["no sysctl values found"])
    return _cat("ok", dict(sorted(items.items())))


# --------------------------------------------------------------- snapshot

def collect_all(root, watch):
    return {
        "packages": collect_packages(root),
        "configs": collect_configs(root, watch),
        "users": collect_users(root),
        "ports": collect_ports(root),
        "services": collect_services(root),
        "sysctl": collect_sysctl(root),
    }


def compute_seal(fmt, version, hostname, watch, categories):
    payload = {
        "format": fmt,
        "version": version,
        "hostname": hostname,
        "watch": list(watch),
        "categories": categories,
    }
    blob = json.dumps(payload, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def build_snapshot(root, watch):
    hostname = collect_hostname(root)
    categories = collect_all(root, watch)
    snap = {
        "format": FORMAT,
        "version": VERSION,
        "hostname": hostname,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "watch": list(watch),
        "categories": categories,
    }
    snap["seal"] = compute_seal(FORMAT, VERSION, hostname, watch, categories)
    return snap


def verify_snapshot(snap):
    if not isinstance(snap, dict) or snap.get("format") != FORMAT:
        return False
    try:
        expect = compute_seal(snap["format"], snap["version"],
                              snap["hostname"], snap["watch"],
                              snap["categories"])
    except (KeyError, TypeError):
        return False
    return expect == snap.get("seal")


def run_collect(args):
    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        raise UsageError("root is not a directory: %s" % args.root)
    snap = build_snapshot(root, args.watch or [])
    available = [c for c in CATEGORIES
                 if snap["categories"][c]["status"] == "ok"]
    if not available:
        raise UsageError("every category unavailable under root %s; "
                         "nothing to collect" % args.root)
    out = args.out or ("armadaseal-%s.json" % snap["hostname"])
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(snap, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print("host: %s" % snap["hostname"])
    for cat in CATEGORIES:
        entry = snap["categories"][cat]
        if entry["status"] == "ok":
            print("  %-9s %d items" % (cat, len(entry["items"])))
        else:
            print("  %-9s unavailable (%s)"
                  % (cat, "; ".join(entry["notes"]) or "no source"))
    print("seal: %s" % snap["seal"])
    print("wrote: %s" % out)
    return 0


# ---------------------------------------------------------------- compare

def load_ignore(path):
    patterns = []
    if not path:
        return patterns
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except OSError as exc:
        raise UsageError("cannot read ignore file: %s" % exc)
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise UsageError("ignore line lacks 'category:glob': %r" % line)
        cat, glob = line.split(":", 1)
        patterns.append((cat.strip(), glob.strip()))
    return patterns


def is_ignored(patterns, category, key):
    return any(cat == category and fnmatch.fnmatchcase(key, glob)
               for cat, glob in patterns)


def item_values(category, hosts):
    """Yield (key, {hostname: value}) for every comparable item.

    hosts: list of (hostname, category-entry) with status ok.
    """
    if category in ("ports", "services"):
        keys = set()
        for _host, entry in hosts:
            keys.update(entry["items"])
        for key in sorted(keys):
            yield key, {host: (PRESENT if key in entry["items"] else ABSENT)
                        for host, entry in hosts}
    elif category == "users":
        keys = set()
        for _host, entry in hosts:
            keys.update(entry["items"])
        for key in sorted(keys):
            vals = {}
            for host, entry in hosts:
                rec = entry["items"].get(key)
                vals[host] = MISSING if rec is None else (
                    "%s:%s" % (rec.get("uid", "?"), rec.get("shell", "?")))
            yield key, vals
    else:  # packages, configs, sysctl: plain string maps
        keys = set()
        for _host, entry in hosts:
            keys.update(entry["items"])
        for key in sorted(keys):
            yield key, {host: entry["items"].get(key, MISSING)
                        for host, entry in hosts}


def display_value(category, value):
    if category == "configs" and len(value) == 64:
        return "sha256:%s..." % value[:16]
    return value


def run_compare(args):
    paths = list(args.snapshots or [])
    if args.dir:
        if not os.path.isdir(args.dir):
            raise UsageError("not a directory: %s" % args.dir)
        paths.extend(os.path.join(args.dir, name)
                     for name in sorted(os.listdir(args.dir))
                     if name.endswith(".json"))
    if len(paths) < 2:
        raise UsageError("compare needs at least two snapshot files")
    patterns = load_ignore(args.ignore_file)

    valid = []    # (hostname, snapshot)
    rejected = []  # (path, reason)
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                snap = json.load(fh)
        except (OSError, ValueError) as exc:
            rejected.append((path, "unreadable: %s" % exc))
            continue
        if not verify_snapshot(snap):
            rejected.append((path, "seal mismatch - snapshot was edited "
                                   "after collection"))
            continue
        valid.append((snap.get("hostname", "unknown"), snap))
    if len(valid) < 2:
        for path, reason in rejected:
            print("REJECTED %s (%s)" % (path, reason))
        raise UsageError("fewer than two valid snapshots remain "
                         "(%d valid, %d rejected)"
                         % (len(valid), len(rejected)))
    valid.sort(key=lambda pair: pair[0])

    print("hosts compared: %d (%s)"
          % (len(valid), ", ".join(h for h, _s in valid)))
    for path, reason in rejected:
        print("REJECTED %s (%s)" % (path, reason))

    deviations = []    # (category, key, consensus, [(host, value)...])
    no_consensus = []  # (category, key, {host: value})
    items_compared = 0
    items_ignored = 0
    for category in CATEGORIES:
        hosts = [(host, snap["categories"][category])
                 for host, snap in valid
                 if snap["categories"].get(category, {}).get("status")
                 == "ok"]
        if len(hosts) < 2:
            continue
        for key, vals in item_values(category, hosts):
            if is_ignored(patterns, category, key):
                items_ignored += 1
                continue
            items_compared += 1
            counts = {}
            for value in vals.values():
                counts[value] = counts.get(value, 0) + 1
            consensus = None
            for value, n in counts.items():
                if n * 2 > len(hosts):
                    consensus = value
                    break
            if consensus is None:
                no_consensus.append((category, key, vals))
            else:
                devs = [(host, vals[host]) for host, _e in hosts
                        if vals[host] != consensus]
                if devs:
                    deviations.append(
                        (category, key, consensus,
                         counts[consensus], len(hosts), devs))

    print("\n== deviations ==")
    if not deviations:
        print("(none)")
    for category, key, consensus, n_agree, n_hosts, devs in deviations:
        print("[%s] %s" % (category, key))
        print("  consensus: %s (%d of %d hosts)"
              % (display_value(category, consensus), n_agree, n_hosts))
        for host, value in devs:
            print("  deviating: %s = %s"
                  % (host, display_value(category, value)))

    print("\n== no-consensus ==")
    if not no_consensus:
        print("(none)")
    for category, key, vals in no_consensus:
        print("[%s] %s" % (category, key))
        for host in sorted(vals):
            print("  %s = %s" % (host, display_value(category, vals[host])))

    print("\n== summary ==")
    print("hosts compared: %d" % len(valid))
    print("snapshots rejected: %d" % len(rejected))
    print("items compared: %d" % items_compared)
    print("items ignored: %d" % items_ignored)
    print("deviating items: %d" % len(deviations))
    print("no-consensus items: %d" % len(no_consensus))
    if deviations or no_consensus:
        print("verdict: FLEET DIVERGED")
        return 1
    print("verdict: FLEET CONSISTENT")
    return 0


# -------------------------------------------------------------------- cli

def build_parser():
    parser = argparse.ArgumentParser(
        prog="armadaseal",
        description="Prove a fleet of servers still agrees - collect "
                    "sealed state snapshots per host, compute the "
                    "consensus, and name every server that drifted. "
                    "Deterministic - no LLM, no network.")
    sub = parser.add_subparsers(dest="command")

    co = sub.add_parser("collect", help="collect a sealed snapshot "
                                        "of one host")
    co.add_argument("--root", default="/",
                    help="read state under this root (default /)")
    co.add_argument("--watch", action="append", default=[],
                    help="extra config path to hash, relative to root; "
                         "may be repeated (files hashed, directories "
                         "walked recursively)")
    co.add_argument("--out", default=None,
                    help="output file (default armadaseal-<hostname>.json)")

    cm = sub.add_parser("compare", help="compare snapshots and name "
                                        "every deviating host")
    cm.add_argument("snapshots", nargs="*",
                    help="snapshot JSON files written by collect")
    cm.add_argument("--dir", default=None,
                    help="also compare every *.json snapshot in "
                         "this directory")
    cm.add_argument("--ignore-file", default=None,
                    help="file of 'category:key-glob' lines for "
                         "intentional per-host differences to suppress")

    sub.add_parser("selftest", help="run the built-in test suite")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "collect":
            return run_collect(args)
        if args.command == "compare":
            return run_compare(args)
    except UsageError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    if args.command == "selftest":
        here = os.path.dirname(os.path.abspath(__file__))
        return subprocess.run(
            [sys.executable, os.path.join(here, "selftest.py")]).returncode
    build_parser().print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
