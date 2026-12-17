# portpeek

<p align="center">
  <strong>See what's listening. Find who owns it. Free the port — safely.</strong>
</p>

<p align="center">
  <a href="https://github.com/Mahoro-Kano/portpeek/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Mahoro-Kano/portpeek/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python versions" src="https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-0-brightgreen">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

<p align="center"><a href="README_ZH.md">简体中文</a></p>

**"Error: listen EADDRINUSE: address already in use :::3000"** — every developer has seen it.
Figuring out *which* process is holding the port usually means remembering different
incantations on every OS (`lsof -i :3000`, `ss -tulpn | grep 3000`, `netstat -ano | findstr 3000`),
then cross-referencing PIDs, then killing carefully.

**portpeek** replaces all of that with one command that works the same on Linux, macOS and Windows:

```console
$ portpeek 3000
PROTO  PORT  ADDRESS    STATE   PID   PROCESS  USER   COMMAND
tcp    3000  127.0.0.1  LISTEN  48213  node     alice  node server.js
tcp6   3000  ::1        LISTEN  48213  node     alice  node server.js

$ portpeek kill 3000
Processes occupying port(s) 3000:
  PID 48213 (node) [node server.js] on port 3000  user=alice
Are you sure you want to terminate 1 process(es)? [y/N] y
[ok] PID 48213 (node) [node server.js] on port 3000: terminated gracefully
```

## Features

- 🌍 **Cross-platform** — Linux (`ss`, falling back to `/proc/net` and `lsof`), macOS (`lsof` + `ps`),
  Windows (`netstat -ano` + `tasklist` / CIM). Same commands, same output everywhere.
- 🪶 **Zero dependencies** — pure Python 3.9+ standard library. `pip install` or just run it.
- 🔎 **Full process context** — PID, process name, full command line, user, protocol
  (`tcp`/`tcp6`/`udp`/`udp6`), bind address, state, PPID and the parent-process chain (`--tree`).
- 🎯 **Flexible queries** — single ports, several ports, port ranges (`8000-8099`), and filters by
  name/command (`--name`), protocol (`--proto`) and user (`--user`).
- 🛡️ **Safe port freeing** — `portpeek kill 3000` sends SIGTERM first, waits, and only escalates to
  SIGKILL with `--force`. Asks for confirmation unless `--yes`, previews with `--dry-run`, and refuses
  to kill PID 1, itself, or your shell.
- 🤖 **Script friendly** — `--json` output and meaningful exit codes (`0` in use / success,
  `1` free / failure, `2` usage error).
- 📡 **Live view** — `--watch 2` refreshes every 2 seconds.
- 🎨 **Clean tables** — aligned, colored output that respects `NO_COLOR`, `--no-color` and pipes.

## Installation

```bash
pip install git+https://github.com/Mahoro-Kano/portpeek.git
```

Or from a clone:

```bash
git clone https://github.com/Mahoro-Kano/portpeek.git
cd portpeek
pip install .
```

Or run without installing:

```bash
PYTHONPATH=src python -m portpeek 3000
```

Requires Python 3.9 or newer. On Linux, `ss` (iproute2) is used when available; otherwise
`/proc/net` is read directly. macOS ships with `lsof`; Windows ships with `netstat` and `tasklist`.

## Quick start

```bash
portpeek                      # list all listening TCP and bound UDP sockets
portpeek 3000                 # who is using port 3000?
portpeek 3000 8080            # check several ports at once
portpeek 8000-8099            # scan a range of ports
portpeek --name node          # sockets owned by processes matching "node"
portpeek --proto udp          # only UDP sockets
portpeek --user alice         # only sockets owned by alice
portpeek 3000 --tree          # show the parent-process chain
portpeek --json               # JSON output for scripts
portpeek --watch 2            # refresh every 2 seconds

portpeek kill 3000            # ask, then gracefully stop the owner of port 3000
portpeek kill 3000 --dry-run  # preview what would be terminated
portpeek kill 3000 -y --force # no prompt; SIGKILL if it ignores SIGTERM
portpeek 3000 --kill -y       # --kill flag form
```

## Example output

List everything:

```console
$ portpeek
PROTO  PORT  ADDRESS      STATE   PID    PROCESS       USER   COMMAND
tcp    22    0.0.0.0      LISTEN  812    sshd          root   /usr/sbin/sshd -D
tcp6   22    ::           LISTEN  812    sshd          root   /usr/sbin/sshd -D
udp    5353  0.0.0.0      UNCONN  640    avahi-daemon  avahi  avahi-daemon: running
tcp    3000  127.0.0.1    LISTEN  48213  node          alice  node server.js
tcp    5432  127.0.0.1    LISTEN  1102  postgres      postgres /usr/lib/postgresql/16/bin/postgres -D …
tcp    8080  0.0.0.0      LISTEN  49001  python3       alice  python3 -m http.server 8080
6 socket(s)
```

Trace where a process came from:

```console
$ portpeek 3000 --tree
PROTO  PORT  ADDRESS    STATE   PID    PROCESS  USER   COMMAND
tcp    3000  127.0.0.1  LISTEN  48213  node     alice  node server.js
    └─ owner: 48213 node  (node server.js)
       └─ 48190 bash  (-bash)
          └─ 1200 sshd  (sshd: alice@pts/0)
             └─ 812 sshd  (/usr/sbin/sshd -D)
                └─ 1 systemd  (/sbin/init)
```

Use it in scripts:

```bash
# Exit code 1 means the port is free
if portpeek 3000 --json > ports.json; then
  echo "port 3000 is busy"
fi

# Print the PID holding a port
portpeek 3000 --json | python -c "import json,sys; print(json.load(sys.stdin)[0]['pid'])"
```

JSON output (one object per socket):

```json
[
  {
    "proto": "tcp",
    "address": "127.0.0.1",
    "port": 3000,
    "state": "LISTEN",
    "pid": 48213,
    "process": "node",
    "cmdline": "node server.js",
    "user": "alice",
    "ppid": 48190,
    "ancestry": [
      {"pid": 48190, "name": "bash", "cmdline": "-bash"},
      {"pid": 1200, "name": "sshd", "cmdline": "sshd: alice@pts/0"}
    ]
  }
]
```

## Command reference

| Command / option | Description |
| --- | --- |
| `portpeek` | List all listening TCP and bound UDP sockets |
| `portpeek PORT [PORT ...]` | Show sockets on specific ports |
| `portpeek START-END` | Show sockets in a port range (inclusive) |
| `-n, --name SUBSTR` | Filter by process name or command line (case-insensitive) |
| `-p, --proto {tcp,udp,tcp6,udp6}` | Filter by protocol (`tcp`/`udp` include IPv6) |
| `-u, --user USER` | Filter by owning user |
| `-t, --tree` | Show the parent-process chain for each owner |
| `-w, --watch SEC` | Refresh every SEC seconds (Ctrl-C to quit) |
| `-j, --json` | Output JSON |
| `--no-color` | Disable colors (also disabled by `NO_COLOR` or when not a TTY) |
| `portpeek kill PORT` / `--kill` | Terminate the process(es) listening on the port(s) |
| `-y, --yes` | Skip the confirmation prompt |
| `--dry-run` | Show what would be terminated without doing it |
| `-f, --force` | Escalate to SIGKILL (Windows: `taskkill /F`) if SIGTERM is ignored |
| `--timeout SEC` | Seconds to wait after SIGTERM (default: 3) |
| `-V, --version` | Show version |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Matching sockets found, termination succeeded, or dry run completed |
| `1` | A queried port is free, nothing matched, or termination failed/was aborted |
| `2` | Invalid usage (e.g. bad port number) |

## Permissions

Unprivileged users can only see process details for their **own** sockets on most systems.
Sockets owned by other users are still listed, but with `-` for PID and process. Run with
`sudo portpeek` (Linux/macOS) or from an Administrator terminal (Windows) to see every owner —
and to terminate processes you don't own.

## How it works

| Platform | Socket listing | Process details |
| --- | --- | --- |
| Linux | `ss -tulpnH` → `/proc/net/{tcp,tcp6,udp,udp6}` (inode → PID via `/proc/*/fd`) → `lsof` | `/proc/<pid>/{status,cmdline}` |
| macOS | `lsof -nP -iTCP -sTCP:LISTEN -F pcLnPt` and `lsof -nP -iUDP -F pcLnPt` | `ps -axo pid=,ppid=,user=,command=` |
| Windows | `netstat -ano` | `Get-CimInstance Win32_Process` (fallback `tasklist`), `tasklist /V` for users |

All parsers are pure functions, unit-tested against fixtures from each platform.

## Safety notes

- `kill` only targets processes that are *listening* on the given ports at that moment.
- Confirmation is required by default; in non-interactive sessions you must pass `--yes`.
- PID 1, system processes, portpeek itself and its parent shell are never terminated.
- Terminating a process also closes any other ports it holds.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) © 2026 portpeek contributors
