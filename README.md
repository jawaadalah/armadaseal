<p align="center">
  <img src="assets/logo.png" alt="armadaseal logo" width="160">
</p>

<h1 align="center">armadaseal</h1>

<p align="center">
  <strong>Prove a fleet of servers still agrees.</strong><br>
  Sealed state snapshots from every host, a strict-majority consensus,<br>
  and every drifting server named — deterministically, without an LLM.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-stdlib%20only-blue" alt="stdlib only">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="zero dependencies">
  <img src="https://img.shields.io/badge/LLM-not%20required-brightgreen" alt="no LLM">
  <img src="https://img.shields.io/badge/API%20key-none-brightgreen" alt="no API key">
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0">
  <img src="https://img.shields.io/badge/version-1.0.0-blue" alt="v1.0.0">
  <img src="https://img.shields.io/badge/selftest-25%2F25%20passing-brightgreen" alt="selftest">
</p>

---

## What is armadaseal?

Servers that are supposed to be identical drift apart one at a time.
One host misses a package upgrade. One carries a config someone
edited by hand at 2 a.m. One still listens on a port the rest of the
fleet closed months ago. Nothing alarms, because every host is
"working" — the fleet has simply stopped being a fleet, and nobody
can say which servers moved, or where.

armadaseal is a single-file, pure-stdlib Python tool that makes the
disagreement explicit:

- `collect` records one host's state — packages, config file hashes,
  users, listening ports, enabled services, sysctl values — as a
  snapshot carrying a SHA-256 **seal** over its contents.
- `compare` gathers snapshots from many hosts, **rejects** any whose
  seal no longer verifies, computes the fleet **consensus** item by
  item, and names every server that deviates from it.

Verdicts: **FLEET CONSISTENT** (exit 0) or **FLEET DIVERGED**
(exit 1), with each deviating item, its consensus value, and the
hosts that disagree printed in full.

## How consensus works

For every item in every category, armadaseal looks at the value each
host reports:

- **Consensus** is the value held by a **strict majority** — more
  than half — of the hosts that have that category. Hosts holding
  any other value are listed as **deviating**, with their value.
- If no value has a strict majority (a 1–1 split, a 2–2 tie, three
  hosts with three different versions), the item is reported as
  **NO-CONSENSUS** with every value shown. armadaseal never picks a
  winner it cannot justify.
- Absence is a value: a package missing on one host is compared as
  `MISSING`, a port nobody else has is `present` against a consensus
  of `absent`.

Before any comparison, each snapshot's seal is verified. A snapshot
that was edited after collection is listed as **REJECTED** and
excluded; if fewer than two valid snapshots remain, `compare`
refuses (exit 2) instead of inventing a verdict.

The seal covers the state, not the moment: the collection timestamp
is deliberately **not** sealed, so re-collecting an unchanged host
reproduces the identical seal — and editing `collected_at` alone
does not reject a snapshot, while editing any recorded value does.

## What is collected

Everything is read under a `--root` prefix (default `/`), so the
same code path serves a live server and a fixture root in tests.
Nothing is read from `/etc/shadow`: password hashes are never
collected.

| Category | Source (under root) | Recorded |
|---|---|---|
| `packages` | `var/lib/dpkg/status`; on a live root without it, `rpm -qa` / `apk list --installed` / `pacman -Q` fallback | name → version |
| `configs` | `etc/ssh/sshd_config`, `etc/fstab`, `etc/hosts`, `etc/resolv.conf`, `etc/crontab` (those that exist) plus every `--watch` path (file → hash; directory → recursive per-file hashes) | path → SHA-256 |
| `users` | `etc/passwd` | user → uid, shell |
| `ports` | `proc/net/tcp`, `tcp6`, `udp`, `udp6` | listening sockets as `proto:ip:port` (TCP state `0A`; unconnected UDP) |
| `services` | `etc/systemd/system/multi-user.target.wants/` symlink names; on a live root without it, `systemctl list-unit-files --state=enabled` | enabled unit names |
| `sysctl` | `proc/sys/…` for a fixed key list (`net.ipv4.ip_forward`, `net.ipv4.conf.all.rp_filter`, `kernel.randomize_va_space`, `vm.swappiness`, `fs.file-max`, `net.core.somaxconn`) | key → value |

A category whose source does not exist is recorded as
`unavailable` and simply takes no part in comparisons (it is only
compared when at least two hosts report it). `collect` fails
(exit 2) only when *every* category is unavailable.

## Quickstart

On each server, collect a snapshot (copy `armadaseal.py` there, or
`pip install` this repo):

```console
$ armadaseal collect --out web-1.json
$ armadaseal collect --root /mnt/mounted-image --out web-2.json
```

Then compare them anywhere:

```console
$ armadaseal compare web-1.json web-2.json web-3.json web-4.json
$ armadaseal compare --dir snapshots/
```

Intentional per-host differences (a canary host on a newer package,
say) are suppressed with an ignore file of `category:key-glob`
lines:

```text
# fleet-ignore.txt
packages:nginx-canary
configs:etc/motd
ports:tcp:*:9090
```

```console
$ armadaseal compare --ignore-file fleet-ignore.txt --dir snapshots/
```

Ignored items are counted in the summary, never silently dropped.

## Demo

Four fixture hosts — `web-1` … `web-3` identical, `web-4` drifted
in five planted ways (nginx bumped, curl removed, sshd_config
edited, port 8080 opened, swappiness changed). Real output:

```console
$ armadaseal collect --root root-web-4 --out web-4.json
host: web-4
  packages  2 items
  configs   5 items
  users     3 items
  ports     3 items
  services  3 items
  sysctl    6 items
seal: 264e3ce2b76e24d82ec3805e8005f4485af0dc988e085feaf8922a958699d0b5
wrote: web-4.json

$ armadaseal compare web-1.json web-2.json web-3.json web-4.json
hosts compared: 4 (web-1, web-2, web-3, web-4)

== deviations ==
[packages] curl
  consensus: 8.5.0 (3 of 4 hosts)
  deviating: web-4 = MISSING
[packages] nginx
  consensus: 1.24.0 (3 of 4 hosts)
  deviating: web-4 = 1.25.1
[configs] etc/ssh/sshd_config
  consensus: sha256:87e95e7564445110... (3 of 4 hosts)
  deviating: web-4 = sha256:395f8ddb087fac24...
[ports] tcp:0.0.0.0:8080
  consensus: absent (3 of 4 hosts)
  deviating: web-4 = present
[sysctl] vm.swappiness
  consensus: 60 (3 of 4 hosts)
  deviating: web-4 = 10

== no-consensus ==
(none)

== summary ==
hosts compared: 4
snapshots rejected: 0
items compared: 23
items ignored: 0
deviating items: 5
no-consensus items: 0
verdict: FLEET DIVERGED
(exit 1)
```

The same three honest hosts alone agree completely:

```console
$ armadaseal compare web-1.json web-2.json web-3.json
hosts compared: 3 (web-1, web-2, web-3)
...
deviating items: 0
no-consensus items: 0
verdict: FLEET CONSISTENT
(exit 0)
```

## Honest limits

- **Consensus is a majority vote, not the truth.** If most of the
  fleet drifted together — a bad upgrade rolled out to three of
  four hosts — the consensus *is* the drift, and the one correct
  host is named as the deviant. armadaseal finds **disagreement**,
  not correctness. Somebody still has to look at the report and
  decide which side is right.
- **Snapshots are self-reported.** The seal proves a snapshot file
  was not edited after collection; it cannot prove the collecting
  host was honest, uncompromised, or even really the host named in
  the file. Collect over channels you trust, from hosts you trust.
- **Point-in-time only.** A host that drifted and was fixed between
  two collections never shows up. armadaseal compares moments; it
  is not monitoring.
- **The ignore file is a trust decision.** Every suppressed item is
  a difference you have agreed not to see. Ignored items are
  counted in the summary, but a careless ignore file can hide real
  drift as efficiently as no tool at all.
- **Collection sees what the filesystem shows.** Packages come from
  the dpkg database (or a best-effort rpm/apk/pacman fallback on a
  live root); ports come from `/proc/net` without process names;
  IPv6 addresses are kept in the raw hex form `/proc` reports, so
  they compare correctly but read poorly.

## Selftest

```console
$ python3 selftest.py
selftest: 25/25 passed
```

The suite builds fixture roots for five hosts — three identical,
one drifter with five planted deviations, one split host — and
checks deviation naming, consensus, no-consensus splits, tampered
snapshot rejection, the ignore file, determinism, and exit codes.

## License

Apache-2.0. See `LICENSE`.
