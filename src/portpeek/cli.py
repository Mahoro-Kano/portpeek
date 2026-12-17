"""Command-line interface for portpeek."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
import unicodedata
from typing import Dict, List, Optional, Sequence, TextIO, Tuple

from . import __version__
from . import killer as killer_mod
from .inspector import (
    DiscoveryError,
    PortEntry,
    collect_ports,
    filter_entries,
    parse_port_spec,
)

EXIT_OK = 0
EXIT_NOT_FOUND = 1  # also used for errors / failed termination
EXIT_USAGE = 2

PROG = "portpeek"

EPILOG = """examples:
  portpeek                      list all listening TCP and bound UDP ports
  portpeek 3000                 who is using port 3000?
  portpeek 3000 8080            check several ports
  portpeek 8000-8099            scan a port range
  portpeek --name node          only sockets owned by processes matching "node"
  portpeek --proto udp          only UDP sockets
  portpeek 3000 --tree          show the parent-process chain
  portpeek --json               machine-readable output
  portpeek --watch 2            refresh every 2 seconds
  portpeek kill 3000            gracefully stop whatever listens on port 3000
  portpeek kill 3000 -y --force stop it without asking, force-kill if needed
  portpeek 3000 --kill --dry-run
                                preview what would be terminated

exit codes:
  0  matching sockets found / termination succeeded / dry run completed
  1  queried port is free, nothing matched the filters, or termination failed
  2  invalid usage
"""


# --------------------------------------------------------------------------
# Colors & width
# --------------------------------------------------------------------------


class Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled or not text:
            return text
        return "\033[%sm%s\033[0m" % (code, text)

    def bold(self, t: str) -> str:
        return self._wrap("1", t)

    def dim(self, t: str) -> str:
        return self._wrap("2", t)

    def red(self, t: str) -> str:
        return self._wrap("31", t)

    def green(self, t: str) -> str:
        return self._wrap("32", t)

    def yellow(self, t: str) -> str:
        return self._wrap("33", t)

    def blue(self, t: str) -> str:
        return self._wrap("34", t)

    def magenta(self, t: str) -> str:
        return self._wrap("35", t)

    def cyan(self, t: str) -> str:
        return self._wrap("36", t)


def color_enabled(stream: TextIO, no_color_flag: bool, environ: Optional[Dict[str, str]] = None) -> bool:
    env = os.environ if environ is None else environ
    if no_color_flag:
        return False
    if env.get("NO_COLOR") is not None and env.get("NO_COLOR") != "":
        return False
    if env.get("TERM") == "dumb":
        return False
    if env.get("FORCE_COLOR"):
        return True
    try:
        if not stream.isatty():
            return False
    except (AttributeError, ValueError):
        return False
    if sys.platform == "win32":  # pragma: no cover - Windows only
        return _enable_windows_vt()
    return True


def _enable_windows_vt() -> bool:  # pragma: no cover - Windows only
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def display_width(text: str) -> int:
    width = 0
    for ch in text:
        if unicodedata.combining(ch):
            continue
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def truncate(text: str, max_width: int) -> str:
    if max_width <= 0 or display_width(text) <= max_width:
        return text
    out = ""
    used = 0
    for ch in text:
        w = display_width(ch)
        if used + w > max_width - 1:
            break
        out += ch
        used += w
    return out + "…" if max_width > 1 else out


def _pad(text: str, width: int, right: bool = False) -> str:
    fill = " " * max(0, width - display_width(text))
    return fill + text if right else text + fill


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

COLUMNS = [
    ("PROTO", "proto", False),
    ("PORT", "port", True),
    ("ADDRESS", "address", False),
    ("STATE", "state", False),
    ("PID", "pid", True),
    ("PROCESS", "process", False),
    ("USER", "user", False),
    ("COMMAND", "cmdline", False),
]


def _cell(e: PortEntry, attr: str) -> str:
    value = getattr(e, attr)
    if value is None or value == "":
        return "-"
    return str(value)


def render_table(
    entries: Sequence[PortEntry],
    palette: Palette,
    tree: bool = False,
    width: Optional[int] = None,
) -> str:
    if not entries:
        return ""
    rows = [[_cell(e, attr) for _, attr, _ in COLUMNS] for e in entries]
    widths = [display_width(h) for h, _, _ in COLUMNS]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], display_width(cell))

    term_width = width or shutil.get_terminal_size((120, 24)).columns
    fixed = sum(widths[:-1]) + 2 * (len(COLUMNS) - 1)
    cmd_space = term_width - fixed
    if cmd_space >= 10:
        widths[-1] = min(widths[-1], cmd_space)

    def colorize(idx: int, raw: str, text: str) -> str:
        attr = COLUMNS[idx][1]
        if raw == "-":
            return palette.dim(text)
        if attr == "proto":
            return palette.magenta(text) if raw.startswith("udp") else palette.cyan(text)
        if attr == "port":
            return palette.bold(palette.green(text))
        if attr == "pid":
            return palette.yellow(text)
        if attr == "process":
            return palette.bold(text)
        return text

    lines = []
    header = "  ".join(
        _pad(h, widths[i], right=COLUMNS[i][2]) for i, (h, _, _) in enumerate(COLUMNS)
    )
    lines.append(palette.bold(header).rstrip() if not palette.enabled else palette.dim(palette.bold(header.rstrip())))
    for e, row in zip(entries, rows):
        cells = []
        for i, raw in enumerate(row):
            shown = truncate(raw, widths[i]) if i == len(row) - 1 else raw
            padded = _pad(shown, widths[i], right=COLUMNS[i][2])
            cells.append(colorize(i, raw, padded))
        lines.append("  ".join(cells).rstrip())
        if tree and e.pid is not None:
            lines.extend(_tree_lines(e, palette))
    return "\n".join(lines)


def _proc_label(pid: int, name: str, cmdline: str) -> str:
    label = "%d %s" % (pid, name or "?")
    if cmdline and cmdline != name and not cmdline.startswith(name + " ") and cmdline != "":
        short = cmdline if len(cmdline) <= 70 else cmdline[:67] + "..."
        label += "  (%s)" % short if name else ""
    return label


def _tree_lines(e: PortEntry, palette: Palette) -> List[str]:
    out = [palette.dim("    └─ ") + "owner: " + _proc_label(e.pid or 0, e.process, e.cmdline)]
    for depth, anc in enumerate(e.ancestry, start=1):
        indent = "    " + "   " * depth
        out.append(palette.dim(indent + "└─ ") + _proc_label(anc.pid, anc.name, anc.cmdline))
    return out


def render_json(entries: Sequence[PortEntry], tree: bool = True) -> str:
    return json.dumps([e.to_dict(include_ancestry=tree) for e in entries], indent=2, ensure_ascii=False)


def _describe_specs(specs: Sequence[Tuple[int, int]]) -> str:
    return ", ".join(str(a) if a == b else "%d-%d" % (a, b) for a, b in specs)


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Inspect listening ports, trace owning processes, and safely free occupied ports.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "args",
        nargs="*",
        metavar="[kill] [PORT|START-END ...]",
        help="ports or port ranges to inspect; prefix with 'kill' to free them",
    )
    parser.add_argument("-n", "--name", metavar="SUBSTR", help="filter by process name or command line (case-insensitive)")
    parser.add_argument("-p", "--proto", choices=["tcp", "udp", "tcp6", "udp6"], help="filter by protocol")
    parser.add_argument("-u", "--user", metavar="USER", help="filter by owning user")
    parser.add_argument("-t", "--tree", action="store_true", help="show the parent-process chain of each owner")
    parser.add_argument("-w", "--watch", type=float, metavar="SEC", help="refresh the output every SEC seconds")
    parser.add_argument("-j", "--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument("--no-color", action="store_true", help="disable colored output (NO_COLOR is also respected)")
    kill = parser.add_argument_group("freeing ports")
    kill.add_argument("-k", "--kill", action="store_true", help="terminate the process(es) listening on the given port(s)")
    kill.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation before terminating")
    kill.add_argument("-f", "--force", action="store_true", help="escalate to SIGKILL (taskkill /F) if the process ignores SIGTERM")
    kill.add_argument("--dry-run", action="store_true", help="show what would be terminated without doing it")
    kill.add_argument("--timeout", type=float, default=3.0, metavar="SEC", help="seconds to wait after SIGTERM before giving up or escalating (default: 3)")
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    return parser


def _parse_targets(tokens: Sequence[str]) -> Tuple[bool, List[Tuple[int, int]]]:
    kill_cmd = False
    rest = list(tokens)
    if rest and rest[0].lower() == "kill":
        kill_cmd = True
        rest = rest[1:]
    specs = [parse_port_spec(tok) for tok in rest]
    return kill_cmd, specs


# --------------------------------------------------------------------------
# Listing
# --------------------------------------------------------------------------


def _gather(
    specs: Sequence[Tuple[int, int]],
    name: Optional[str],
    proto: Optional[str],
    user: Optional[str],
) -> List[PortEntry]:
    entries = collect_ports()
    return filter_entries(entries, ports=specs or None, name=name, proto=proto, user=user)


def _print_listing(
    entries: List[PortEntry],
    specs: Sequence[Tuple[int, int]],
    ns: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    pal: Palette,
) -> int:
    if ns.json:
        print(render_json(entries, tree=True), file=out)
    elif entries:
        print(render_table(entries, pal, tree=ns.tree), file=out)
        if not specs:
            print(pal.dim("%d socket(s)" % len(entries)), file=out)

    missing: List[int] = []
    if specs:
        for low, high in specs:
            if low == high and not any(e.port == low for e in entries):
                missing.append(low)
    if not entries:
        if specs:
            print("Port(s) %s: free - no process is listening%s." % (_describe_specs(specs), " (with the given filters)" if (ns.name or ns.proto or ns.user) else ""), file=err)
        else:
            print("No listening sockets found%s." % (" matching the given filters" if (ns.name or ns.proto or ns.user) else ""), file=err)
        return EXIT_NOT_FOUND
    if missing:
        for port in missing:
            print("Port %d is free." % port, file=err)
        # If some queried ports matched and others are free, still report success
        # only when every explicitly queried single port is occupied.
        return EXIT_NOT_FOUND
    if specs:
        unmatched_ranges = [
            (lo, hi) for lo, hi in specs if lo != hi and not any(lo <= e.port <= hi for e in entries)
        ]
        if unmatched_ranges and len(unmatched_ranges) == len(specs):
            return EXIT_NOT_FOUND
    return EXIT_OK


def _watch(
    specs: Sequence[Tuple[int, int]],
    ns: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    pal: Palette,
) -> int:
    interval = max(ns.watch, 0.2)
    is_tty = False
    try:
        is_tty = out.isatty()
    except (AttributeError, ValueError):
        pass
    code = EXIT_OK
    try:
        while True:
            entries = _gather(specs, ns.name, ns.proto, ns.user)
            if is_tty:
                out.write("\033[2J\033[H")
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            if not ns.json:
                print(pal.dim("portpeek · %s · every %gs · Ctrl-C to quit" % (stamp, interval)), file=out)
            code = _print_listing(entries, specs if not is_tty else [], ns, out, err, pal)
            out.flush()
            time.sleep(interval)
    except KeyboardInterrupt:
        if is_tty:
            out.write("\n")
        return EXIT_OK if code == EXIT_OK else code


# --------------------------------------------------------------------------
# Killing
# --------------------------------------------------------------------------


def _confirm(prompt: str, inp: TextIO, err: TextIO) -> bool:
    try:
        interactive = inp.isatty()
    except (AttributeError, ValueError):
        interactive = False
    if not interactive:
        print("Refusing to terminate without confirmation in a non-interactive session; pass --yes.", file=err)
        return False
    try:
        err.write(prompt)
        err.flush()
        answer = inp.readline()
    except (EOFError, KeyboardInterrupt):
        print(file=err)
        return False
    return answer.strip().lower() in ("y", "yes")


def _do_kill(
    specs: Sequence[Tuple[int, int]],
    ns: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    inp: TextIO,
    pal: Palette,
) -> int:
    if not specs:
        print("error: 'kill' needs at least one port or port range, e.g. 'portpeek kill 3000'", file=err)
        return EXIT_USAGE
    entries = _gather(specs, ns.name, ns.proto, ns.user)
    if not entries:
        msg = "Port(s) %s: free - no process is listening, nothing to terminate." % _describe_specs(specs)
        if ns.json:
            print(json.dumps({"ok": False, "error": msg, "results": []}, indent=2), file=out)
        else:
            print(msg, file=err)
        return EXIT_NOT_FOUND

    targets = killer_mod.select_targets(entries)
    unknown = [e for e in entries if e.pid is None]
    if not targets:
        msg = (
            "Port(s) %s are in use, but the owning process could not be identified "
            "(it may belong to another user; try sudo / Administrator)." % _describe_specs(specs)
        )
        if ns.json:
            print(json.dumps({"ok": False, "error": msg, "results": []}, indent=2), file=out)
        else:
            print(msg, file=err)
        return EXIT_NOT_FOUND

    if not ns.json:
        print("Processes occupying port(s) %s:" % _describe_specs(specs), file=out)
        for t in targets:
            print("  " + t.describe() + (("  user=" + t.user) if t.user else ""), file=out)
        for e in unknown:
            print(pal.yellow("  warning: %s port %d is also held by an unidentified process (skipped)" % (e.proto, e.port)), file=out)

    if ns.dry_run:
        results = [killer_mod.terminate_target(t, force=ns.force, dry_run=True) for t in targets]
        return _report_kill(results, ns, out, err, pal, dry_run=True)

    if not ns.yes:
        if ns.json and not _stdin_is_tty(inp):
            print(json.dumps({"ok": False, "error": "confirmation required; pass --yes", "results": []}, indent=2), file=out)
            return EXIT_NOT_FOUND
        verb = "force-kill if needed" if ns.force else "terminate"
        if not _confirm("Are you sure you want to %s %d process(es)? [y/N] " % (verb, len(targets)), inp, err):
            print("Aborted.", file=err)
            return EXIT_NOT_FOUND

    results = [
        killer_mod.terminate_target(t, force=ns.force, timeout=ns.timeout) for t in targets
    ]
    return _report_kill(results, ns, out, err, pal, dry_run=False)


def _stdin_is_tty(inp: TextIO) -> bool:
    try:
        return inp.isatty()
    except (AttributeError, ValueError):
        return False


def _report_kill(
    results: List[killer_mod.KillResult],
    ns: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    pal: Palette,
    dry_run: bool,
) -> int:
    ok = all(r.ok for r in results)
    if ns.json:
        print(
            json.dumps(
                {
                    "ok": ok,
                    "dry_run": dry_run,
                    "results": [
                        {
                            "pid": r.target.pid,
                            "process": r.target.name or None,
                            "cmdline": r.target.cmdline or None,
                            "ports": sorted(set(r.target.ports)),
                            "status": r.status,
                            "message": r.message,
                        }
                        for r in results
                    ],
                },
                indent=2,
                ensure_ascii=False,
            ),
            file=out,
        )
        return EXIT_OK if ok else EXIT_NOT_FOUND
    for r in results:
        prefix = {
            killer_mod.DRY_RUN: pal.cyan("[dry-run]"),
            killer_mod.TERMINATED: pal.green("[ok]"),
            killer_mod.KILLED: pal.green("[ok]"),
            killer_mod.NOT_FOUND: pal.green("[ok]"),
        }.get(r.status, pal.red("[%s]" % r.status))
        print("%s %s: %s" % (prefix, r.target.describe(), r.message), file=out)
    return EXIT_OK if ok else EXIT_NOT_FOUND


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def main(
    argv: Optional[Sequence[str]] = None,
    out: Optional[TextIO] = None,
    err: Optional[TextIO] = None,
    inp: Optional[TextIO] = None,
) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    inp = inp or sys.stdin
    for stream in (out, err):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass

    parser = build_parser()
    ns = parser.parse_args(argv)
    try:
        kill_cmd, specs = _parse_targets(ns.args)
    except ValueError as exc:
        parser.error(str(exc))
        return EXIT_USAGE  # pragma: no cover

    pal = Palette(color_enabled(out, ns.no_color))
    do_kill = kill_cmd or ns.kill

    if ns.watch is not None and ns.watch <= 0:
        parser.error("--watch interval must be greater than 0")
    if ns.timeout < 0:
        parser.error("--timeout must be >= 0")

    try:
        if do_kill:
            return _do_kill(specs, ns, out, err, inp, pal)
        if (ns.yes or ns.force or ns.dry_run) and not do_kill:
            print("error: --yes/--force/--dry-run only apply when killing (use 'portpeek kill PORT' or --kill)", file=err)
            return EXIT_USAGE
        if ns.watch is not None:
            return _watch(specs, ns, out, err, pal)
        entries = _gather(specs, ns.name, ns.proto, ns.user)
        return _print_listing(entries, specs, ns, out, err, pal)
    except DiscoveryError as exc:
        print("error: %s" % exc, file=err)
        return EXIT_NOT_FOUND
    except BrokenPipeError:  # pragma: no cover
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return EXIT_OK
    except KeyboardInterrupt:  # pragma: no cover
        return 130
