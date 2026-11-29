#!/usr/bin/env python3
"""selftest - built-in test suite for armadaseal.

Builds fixture server roots in temporary directories (three
identical hosts A/B/C, one drifter D, one split host A2), runs
armadaseal.py against them as a subprocess, and checks collection,
sealing, consensus, deviation naming, rejection of tampered
snapshots, no-consensus splits, the ignore file, determinism, and
exit codes. Pure standard library. Exits non-zero on any failure.
"""

import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "armadaseal.py")

RESULTS = []


def check(name, condition, extra=""):
    RESULTS.append((name, bool(condition)))
    print("%s %s %s" % ("ok  " if condition else "FAIL", name, extra))


def run(*argv):
    return subprocess.run([sys.executable, TOOL, *argv],
                          capture_output=True, text=True)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)

SSHD = "Port 22\nPermitRootLogin no\nPasswordAuthentication no\n"

TCP_HEAD = ("  sl  local_address rem_address   st tx_queue rx_queue "
            "tr tm->when retrnsmt   uid  timeout inode\n")


def tcp_line(port_hex):
    return ("   0: 00000000:%s 00000000:0000 0A 00000000:00000000 "
            "00:00000000 00000000     0        0 10001 1 "
            "0000000000000000 100 0 0 10 0\n" % port_hex)


def build_root(base, hostname, pkg_versions=None, remove_pkgs=(),
               sshd=SSHD, extra_ports=(), sysctl_over=None):
    """Create a fixture server root. Defaults = the fleet standard."""
    versions = {"nginx": "1.24.0", "openssl": "3.0.13", "curl": "8.5.0"}
    if pkg_versions:
        versions.update(pkg_versions)
    stanzas = []
    for name in sorted(versions):
        if name in remove_pkgs:
            continue
        stanzas.append("Package: %s\nStatus: install ok installed\n"
                       "Version: %s\nArchitecture: amd64\n"
                       % (name, versions[name]))
    write(os.path.join(base, "var/lib/dpkg/status"), "\n".join(stanzas))
    write(os.path.join(base, "etc/hostname"), hostname + "\n")
    write(os.path.join(base, "etc/passwd"), PASSWD)
    write(os.path.join(base, "etc/ssh/sshd_config"), sshd)
    write(os.path.join(base, "etc/fstab"),
          "/dev/sda1 / ext4 defaults 0 1\n")
    write(os.path.join(base, "etc/hosts"),
          "127.0.0.1 localhost\n")
    write(os.path.join(base, "etc/resolv.conf"), "nameserver 1.1.1.1\n")
    write(os.path.join(base, "etc/crontab"),
          "0 3 * * * root /usr/bin/true\n")
    tcp = TCP_HEAD + tcp_line("0016") + tcp_line("0050")
    for port_hex in extra_ports:
        tcp += tcp_line(port_hex)
    write(os.path.join(base, "proc/net/tcp"), tcp)
    write(os.path.join(base, "proc/net/udp"), TCP_HEAD)
    sysctls = {
        "net/ipv4/ip_forward": "0",
        "net/ipv4/conf/all/rp_filter": "1",
        "kernel/randomize_va_space": "2",
        "vm/swappiness": "60",
        "fs/file-max": "9223372036854775807",
        "net/core/somaxconn": "4096",
    }
    if sysctl_over:
        sysctls.update(sysctl_over)
    for rel, val in sysctls.items():
        write(os.path.join(base, "proc/sys", rel), val + "\n")
    wants = os.path.join(base,
                         "etc/systemd/system/multi-user.target.wants")
    os.makedirs(wants, exist_ok=True)
    for unit in ("nginx.service", "ssh.service", "cron.service"):
        os.symlink("../" + unit, os.path.join(wants, unit))
    return base


def collect(root, out):
    return run("collect", "--root", root, "--out", out)


def sections(text):
    dev = text.split("== deviations ==")[1].split("== no-consensus ==")[0]
    noc = text.split("== no-consensus ==")[1].split("== summary ==")[0]
    blocks = [b for b in dev.strip().split("\n[") if b.strip()
              and b.strip() != "(none)"]
    return dev, noc, blocks


def block_key(block):
    m = re.match(r"\[?(\w+)\] (.+)", block.strip())
    return "%s:%s" % (m.group(1), m.group(2).strip()) if m else block[:40]


def main():
    tmp = tempfile.mkdtemp(prefix="armadaseal-selftest-")
    roots = {}
    for host in ("host-a", "host-b", "host-c"):
        roots[host] = build_root(os.path.join(tmp, "root-" + host), host)
    roots["host-d"] = build_root(
        os.path.join(tmp, "root-host-d"), "host-d",
        pkg_versions={"nginx": "1.25.1"}, remove_pkgs=("curl",),
        sshd=SSHD + "PermitRootLogin yes\n",
        extra_ports=("1F90",), sysctl_over={"vm/swappiness": "10"})
    roots["host-a2"] = build_root(
        os.path.join(tmp, "root-host-a2"), "host-a2",
        pkg_versions={"openssl": "3.0.14"})

    snaps = {}
    for host, root in roots.items():
        out = os.path.join(tmp, host + ".json")
        proc = collect(root, out)
        check("collect %s exits 0" % host, proc.returncode == 0,
              proc.stderr.strip()[:80])
        snaps[host] = out

    # seal determinism: re-collect host-a, same seal, different file
    out2 = os.path.join(tmp, "host-a-again.json")
    proc = collect(roots["host-a"], out2)
    with open(snaps["host-a"]) as fh:
        seal1 = json.load(fh)["seal"]
    with open(out2) as fh:
        seal2 = json.load(fh)["seal"]
    check("seal is deterministic for an unchanged host",
          proc.returncode == 0 and seal1 == seal2)

    # ---- the fleet with one drifter ---------------------------------
    proc = run("compare", snaps["host-a"], snaps["host-b"],
               snaps["host-c"], snaps["host-d"])
    check("fleet of 4 with drifter exits 1", proc.returncode == 1)
    check("verdict is FLEET DIVERGED", "FLEET DIVERGED" in proc.stdout)
    _dev, _noc, blocks = sections(proc.stdout)
    keys = sorted(block_key(b) for b in blocks)
    expect = sorted(["packages:nginx", "packages:curl",
                     "configs:etc/ssh/sshd_config",
                     "ports:tcp:0.0.0.0:8080", "sysctl:vm.swappiness"])
    check("exactly the 5 planted deviations are found",
          keys == expect, "got %s" % keys)
    check("host-d deviates on every planted item",
          all("deviating: host-d" in b for b in blocks))
    check("no honest host is ever named deviating",
          not any(("deviating: %s" % h) in proc.stdout
                  for h in ("host-a", "host-b", "host-c")))

    # ---- the honest fleet alone --------------------------------------
    proc = run("compare", snaps["host-a"], snaps["host-b"],
               snaps["host-c"])
    check("identical fleet exits 0", proc.returncode == 0)
    check("verdict is FLEET CONSISTENT",
          "FLEET CONSISTENT" in proc.stdout)

    # ---- determinism --------------------------------------------------
    p1 = run("compare", snaps["host-a"], snaps["host-b"],
             snaps["host-c"], snaps["host-d"])
    p2 = run("compare", snaps["host-a"], snaps["host-b"],
             snaps["host-c"], snaps["host-d"])
    check("compare output is byte-identical across runs",
          p1.stdout == p2.stdout and p1.returncode == p2.returncode)

    # ---- tampered snapshot is rejected --------------------------------
    with open(snaps["host-c"]) as fh:
        tampered = json.load(fh)
    items = tampered["categories"]["configs"]["items"]
    key0 = sorted(items)[0]
    items[key0] = ("0" if items[key0][0] != "0" else "1") + items[key0][1:]
    bad = os.path.join(tmp, "host-c-tampered.json")
    with open(bad, "w") as fh:
        json.dump(tampered, fh)
    proc = run("compare", snaps["host-a"], snaps["host-b"], bad,
               snaps["host-d"])
    check("tampered snapshot is REJECTED",
          "REJECTED" in proc.stdout and "host-c-tampered" in proc.stdout)
    _d, _n, blocks = sections(proc.stdout)
    check("verdict still reached on the remaining hosts",
          proc.returncode == 1 and len(blocks) == 5
          and all("deviating: host-d" in b for b in blocks))

    # ---- collected_at is not sealed ------------------------------------
    with open(snaps["host-b"]) as fh:
        retimed = json.load(fh)
    retimed["collected_at"] = "1999-01-01T00:00:00+00:00"
    ok_file = os.path.join(tmp, "host-b-retimed.json")
    with open(ok_file, "w") as fh:
        json.dump(retimed, fh)
    proc = run("compare", snaps["host-a"], ok_file, snaps["host-c"])
    check("editing collected_at alone does not reject a snapshot",
          proc.returncode == 0 and "REJECTED" not in proc.stdout)

    # ---- two-host split: no consensus ----------------------------------
    proc = run("compare", snaps["host-a"], snaps["host-a2"])
    _d, noc, _b = sections(proc.stdout)
    check("1-1 split exits 1 with FLEET DIVERGED",
          proc.returncode == 1 and "FLEET DIVERGED" in proc.stdout)
    check("split item lands in no-consensus naming both values",
          "openssl" in noc and "3.0.13" in noc and "3.0.14" in noc)

    # ---- ignore file ----------------------------------------------------
    ign1 = os.path.join(tmp, "ignore1.txt")
    write(ign1, "configs:etc/ssh/sshd_config\n")
    proc = run("compare", "--ignore-file", ign1, snaps["host-a"],
               snaps["host-b"], snaps["host-c"], snaps["host-d"])
    _d, _n, blocks = sections(proc.stdout)
    check("one ignore line suppresses exactly one deviation",
          proc.returncode == 1 and len(blocks) == 4
          and "items ignored: 1" in proc.stdout)
    ign5 = os.path.join(tmp, "ignore5.txt")
    write(ign5, "packages:nginx\npackages:curl\n"
                "configs:etc/ssh/sshd_config\n"
                "ports:tcp:0.0.0.0:8080\nsysctl:vm.swappiness\n")
    proc = run("compare", "--ignore-file", ign5, snaps["host-a"],
               snaps["host-b"], snaps["host-c"], snaps["host-d"])
    check("ignoring all 5 deviations makes the fleet CONSISTENT",
          proc.returncode == 0 and "items ignored: 5" in proc.stdout
          and "FLEET CONSISTENT" in proc.stdout)

    # ---- --dir mode ------------------------------------------------------
    snapdir = os.path.join(tmp, "snapdir")
    os.makedirs(snapdir)
    for host in ("host-a", "host-b", "host-c"):
        with open(snaps[host], "rb") as fh:
            data = fh.read()
        with open(os.path.join(snapdir, host + ".json"), "wb") as fh:
            fh.write(data)
    proc = run("compare", "--dir", snapdir)
    check("compare --dir works and finds the fleet consistent",
          proc.returncode == 0 and "FLEET CONSISTENT" in proc.stdout)

    # ---- usage errors ----------------------------------------------------
    empty = os.path.join(tmp, "empty-root")
    os.makedirs(empty)
    proc = collect(empty, os.path.join(tmp, "empty.json"))
    check("collect on an empty root exits 2", proc.returncode == 2)
    proc = run("compare", snaps["host-a"])
    check("compare with a single snapshot exits 2",
          proc.returncode == 2)
    proc = run("compare", snaps["host-a"], bad.replace(
        "host-c-tampered", "host-c-tampered"))
    check("compare with one valid + one rejected exits 2",
          proc.returncode == 2)

    failed = [n for n, ok in RESULTS if not ok]
    print("selftest: %d/%d passed" % (len(RESULTS) - len(failed),
                                      len(RESULTS)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
