# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-17

### Added
- Cross-platform discovery of listening TCP and bound UDP sockets on Linux
  (`ss -tulpn`, with `/proc/net` and `lsof` fallbacks), macOS (`lsof` + `ps`)
  and Windows (`netstat -ano` + `tasklist` / CIM).
- Process enrichment: PID, process name, full command line, user, PPID and parent chain.
- Queries by port, multiple ports and port ranges (`portpeek 8000-8099`).
- Filters: `--name`, `--proto`, `--user`; `--tree` for process ancestry; `--watch` live refresh.
- `--json` machine-readable output.
- Safe port freeing: `portpeek kill PORT` / `--kill` with confirmation, `--yes`,
  `--dry-run`, `--force` escalation and `--timeout`.
- Protection against terminating PID 1, portpeek itself or its parent shell.
- Colored tables that respect `NO_COLOR`, `--no-color` and non-TTY output.
- Documented exit codes (0 found/succeeded, 1 free/failed, 2 usage error).
