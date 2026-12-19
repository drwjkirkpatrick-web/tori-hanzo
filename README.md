# ⛩ Tori-Hanzo

**A local security agent that stands guard over your Hermes host.**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-84%20passed-brightgreen.svg)](#testing)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org)
[![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)](https://www.kernel.org)
[![Portal](https://img.shields.io/badge/portal-127.0.0.1%20only-blue.svg)](#privacy-contract)
[![Privacy](https://img.shields.io/badge/off--box%20reports-salted%20hashes%20only-brightgreen.svg)](#privacy-contract)
[![Runtime deps](https://img.shields.io/badge/runtime%20deps-Flask%20only-brightgreen.svg)](requirements.txt)

*Hardened by Kimi K3.*

Named for the *torii* — the gate that marks the boundary between ordinary
ground and sacred space — and *Hattori Hanzō*, the legendary guard who kept
the gate. Tori-Hanzo watches the threshold of your machine: who knocks,
who enters, who lingers, and what quietly changes in the night.

It was built for a single purpose: **let one person administer a small,
busy Linux box with the calm confidence of a whole security team.**

---

## What it does for you

| You asked for… | Tori-Hanzo answers with… |
|---|---|
| **Monitoring** | A daemon cycle (`ss`, `ps`, `who`, `journalctl`, file hashes) that never raises and never touches the system |
| **Web portal for admin** | A dark, dependency-light Flask UI on `127.0.0.1:9193` — token-locked, CSRF-guarded, with persistent login lockout and idle-session timeout |
| **Update definitions from CSV** | Five plain-text CSVs in `data/` — edit by hand, paste in the portal, or sync from anywhere; hot-reload |
| **Fixes from CSV** | `fixes.csv` maps every finding type to `alert` / `kill_process` / `block_ip`, auto or manual |
| **Stop rogue activities** | A responder with thick safety rails: dry-run by default, protected-process list, PID floor, IP validation, full audit trail |
| **See intruders** | SSH failures (salt-hashed sources), accepted logins, logged-in users, established connections with dispositions |
| **Understand a suspicious binary** | Optional **Ghidra** triage: headless reverse-engineering of the executable behind a finding — functions, imports, strings, sections, decompiled risky callers — cached by SHA-256 and recorded as a `binary_triage` finding |
| **Ignore normal UDP churn** | `udp_baseline.csv` + `ignore` dispositions — mDNS/DHCP/SSDP noise never alerts; drift between cycles is tracked |
| **Daily cron report** | A Telegram-safe plain-text summary (no raw IPs, ever) with an HMAC integrity stamp, wired to a Hermes cron job |

## Quickstart

```bash
cd tori-hanzo

# Dependencies live in a project venv — not the system python. A bare
# `python3` on this host may be a Hermes-managed interpreter with no Flask,
# so the venv interpreter is used explicitly everywhere below.
/usr/bin/python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt   # Flask + pytest

./.venv/bin/python tori-hanzo.py run-once    # first cycle: learns the baseline
./.venv/bin/python tori-hanzo.py run-once    # second cycle: quiet — baseline known
./.venv/bin/python tori-hanzo.py report      # print the daily summary
./.venv/bin/python tori-hanzo.py portal      # admin UI on http://127.0.0.1:9193/
./.venv/bin/python tori-hanzo.py token       # print the portal login token
./.venv/bin/python tori-hanzo.py serve       # daemon + portal together
./.venv/bin/python tori-hanzo.py triage --pid 1234   # Ghidra: binary behind a PID
./.venv/bin/python tori-hanzo.py triage /abs/path   # Ghidra: any binary
```

The daily Telegram report is driven by the Hermes cron job script
`~/.hermes/scripts/tori_hanzo_daily.sh`, which calls the project venv's
python directly. If the venv is ever missing, that script says so and exits
non-zero instead of failing silently.

The first cycle deliberately flags everything as *new* — that's the agent
learning what normal looks like on your host. From the second cycle on, it
only speaks when something changes.

## The five CSVs (the agent's brain)

Everything Tori-Hanzo knows lives in `data/` as plain text — diffable,
commit-able, editable from the portal's **Definitions** page:

- **`port_definitions.csv`** — `proto,port,process,disposition,notes`
- **`process_definitions.csv`** — `name,pattern,match_type,disposition,notes`
  (ships with miner/malware/scanner signatures: xmrig, kinsing, hydra, nmap…)
- **`ip_definitions.csv`** — `cidr,disposition,notes` (longest prefix wins)
- **`udp_baseline.csv`** — `port,process,notes` — the "normal churn" list
- **`fixes.csv`** — `finding_type,action,auto,notes`

**Dispositions:** `allow` · `allow-local` (loopback fine, `0.0.0.0` = high
alert) · `ignore` (never alerts) · `alert` · `deny`.

Malformed rows are skipped and counted, never fatal — a stray comma in a
hand-edited CSV cannot take the agent down.

## Safety posture (read this before flipping the switch)

Active response is **OFF by default**. Every fix — even the automatic
ones — runs as a *dry-run* rehearsal, logging the exact command it would
have executed to `state/actions.jsonl`. When you're ready:

```json
// config.local.json  (gitignored — never committed)
{ "active_response": true }
```

Even then, the responder refuses to:
- kill PIDs below 200, anything on the protected list
  (`sshd`, `systemd`, shells, `hermes`, `tori-hanzo` itself), or anything
  whose command line mentions hermes/tori-hanzo;
- block loopback, multicast, or LAN addresses without an explicit force flag.

Every attempt — applied, dry-run, or refused — is audit-logged.

## Privacy contract

- **Off-box reports never contain raw IPs.** Sources are salted SHA-256
  tokens (`state/salt`, mode `0600`).
- **Raw IPs appear only in the localhost portal** — that's what an admin
  view is for — and they never leave the machine.
- Every report carries an HMAC integrity stamp, so a quietly edited report
  can't pass as the one the agent actually wrote.
- `state/` is gitignored entirely: tokens, baselines, events, findings.

## Architecture

```
tori-hanzo.py          CLI entry (run-once / daemon / portal / serve / report / defs / token)
src/
  config.py            JSON-overridable config, zero third-party deps
  state.py             atomic writes, event log, secrets, login lockout
  definitions.py       the five CSVs: load, query, hot-reload, update
  monitor.py           read-only collectors (parse and execution separated)
  detector.py          pure rules engine: observation + defs -> findings
  responder.py         kill / block with safety rails + audit trail
  reporter.py          daily summary (hashed IPs) + HMAC stamp + archive
  portal.py            Flask admin UI, token auth + CSRF, no external assets
  ghidra.py            optional headless Ghidra binary triage (reverse engineering)
  agent.py             the boring, trustworthy daemon loop
ghidra_scripts/        ToriHanzoExport.java — Ghidra headless post-script
data/                  the CSV knowledge base (committed)
state/                 runtime only (gitignored)
tests/                 84 tests, fully offline — no root, no network
```

Design vows: collectors never modify the system; the detector is a pure
function; the agent loop owns every side effect; every write is atomic
(tempfile → fsync → rename); a hung `journalctl` can't stall the agent
(25 s command timeouts); malformed CSV rows are skipped, never fatal.

## Ghidra reverse-engineering plugin (optional)

When a finding points at a running process, `ps` cannot tell you what the
binary actually does. The optional Ghidra integration answers that with static
reverse engineering: it resolves `/proc/<pid>/exe`, runs Ghidra's
`analyzeHeadless` with the bundled exporter, and records the result.

Ghidra is **not bundled** (Apache-2.0, NSA) and requires a JDK 17+:

```bash
sudo apt install openjdk-17-jdk-headless
# unpack an official Ghidra release, then point config at it:
#   config.local.json: { "ghidra_home": "/opt/ghidra_11.4_PUBLIC" }
# (or export GHIDRA_INSTALL_DIR=/opt/ghidra_11.4_PUBLIC)
./.venv/bin/python tori-hanzo.py triage --pid 1234
./.venv/bin/python tori-hanzo.py triage /abs/path/to/binary --force
```

What the triage records (cached under `state/ghidra/<sha256>.json`, shown on
the portal's **Triage** page and available at `/api/triage`):

- program format, language, compiler, image base, memory sections;
- every recovered function (name, entry, size, signature);
- imported symbols (grouped into `execution`, `network`, `dynamic_loading`,
  `process_injection`, `crypto`, `persistence`, `identity`, `anti_analysis`);
- defined strings, flagged for persistence/dropper patterns;
- Shannon entropy of the file (packing/encryption indicator);
- **decompiled pseudo-C of the functions that call risky imports** — the
  part you read to understand and mitigate the behaviour.

The result becomes a `binary_triage` finding (severity `low`/`medium`/`high`
from a risk score over import categories, entropy, writable+executable
sections and persistence strings). Nothing is uploaded; the daily report sees
only the hash prefix, never file contents.

Safety rails:

- off by default for automation — `ghidra_auto_triage: false`. When enabled,
  the agent triages **at most one** binary per cycle, because Ghidra analysis
  costs minutes and RAM on an 8 GB machine.
- file-size cap (`ghidra_max_size_mb`, default 64), analysis timeout (240 s)
  and process timeout (600 s); a lock file prevents two JVMs at once.
- every failure is a `ghidra_*` event, never a crash.

This is the right tool when the offending code is **compiled** — ELF/PE
binaries, firmware, kernel modules, stripped droppers. For a suspicious
Python or shell script, read the script directly; Ghidra adds nothing there.

## Testing

```bash
./.venv/bin/python -m pytest tests/ -q        # 84 passed
```

The suite fakes the command runner, so detection logic is tested end-to-end
with canned `ss`/`journalctl` output — no root, no network, no side effects.

## Roadmap

- nftables backend alongside iptables
- Definition sync from a signed upstream URL (https-only, hashed)
- Per-finding snooze/mute from the portal
- systemd unit + install script
- Optional Telegram alert on critical findings between daily reports

---

*The gate is quiet. Hanzō is awake.* ⛩
