"""Safe termination of processes that occupy ports."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set

from .inspector import PortEntry, collect_ports

IS_WINDOWS = sys.platform == "win32"

# Status values for a KillResult
DRY_RUN = "dry-run"
TERMINATED = "terminated"  # exited after SIGTERM / graceful terminate
KILLED = "killed"  # exited after SIGKILL / forced terminate
STILL_RUNNING = "still-running"
PERMISSION_DENIED = "permission-denied"
PROTECTED = "protected"
NOT_FOUND = "not-found"
FAILED = "failed"


@dataclass
class Target:
    """A process selected for termination, with the ports it holds."""

    pid: int
    name: str = ""
    cmdline: str = ""
    user: str = ""
    ports: List[int] = field(default_factory=list)

    def describe(self) -> str:
        label = self.name or "?"
        cmd = self.cmdline if self.cmdline and self.cmdline != self.name else ""
        ports = ",".join(str(p) for p in sorted(set(self.ports)))
        text = "PID %d (%s)" % (self.pid, label)
        if cmd:
            text += " [%s]" % (cmd if len(cmd) <= 80 else cmd[:77] + "...")
        if ports:
            text += " on port " + ports
        return text


@dataclass
class KillResult:
    target: Target
    status: str
    message: str = ""

    @property
    def ok(self) -> bool:
        return self.status in (DRY_RUN, TERMINATED, KILLED, NOT_FOUND)


def select_targets(entries: Iterable[PortEntry]) -> List[Target]:
    """Group matching socket entries by owning PID."""
    by_pid: Dict[int, Target] = {}
    for e in entries:
        if e.pid is None:
            continue
        t = by_pid.get(e.pid)
        if t is None:
            t = Target(pid=e.pid, name=e.process, cmdline=e.cmdline, user=e.user)
            by_pid[e.pid] = t
        if e.port not in t.ports:
            t.ports.append(e.port)
    return [by_pid[p] for p in sorted(by_pid)]


def protected_reason(pid: int) -> Optional[str]:
    """Return why a PID must never be terminated by portpeek, or None."""
    if pid <= 0:
        return "invalid PID"
    if not IS_WINDOWS and pid == 1:
        return "PID 1 is the init/system process"
    if IS_WINDOWS and pid in (0, 4):
        return "system process"
    if pid == os.getpid():
        return "this is portpeek itself"
    try:
        if pid == os.getppid():
            return "this is the parent of portpeek (your shell)"
    except OSError:
        pass
    return None


# --------------------------------------------------------------------------
# Low level process operations (injectable for tests)
# --------------------------------------------------------------------------


def process_alive(pid: int) -> bool:
    """Return True if a process with this PID exists (best effort)."""
    if IS_WINDOWS:  # pragma: no cover - Windows only
        try:
            out = subprocess.run(
                ["tasklist", "/FI", "PID eq %d" % pid, "/FO", "CSV", "/NH"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=15,
            ).stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            return True
        return ('"%d"' % pid) in out
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    # A zombie has already exited (and released its sockets).
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/%d/stat" % pid, "r") as fh:
                stat = fh.read()
            rparen = stat.rfind(")")
            if rparen != -1 and stat[rparen + 2 : rparen + 3] == "Z":
                return False
        except OSError:
            pass
    elif sys.platform == "darwin":
        try:
            out = subprocess.run(
                ["ps", "-o", "stat=", "-p", str(pid)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
            ).stdout.decode("utf-8", "replace").strip()
            if out.startswith("Z"):
                return False
        except (OSError, subprocess.SubprocessError):
            pass
    return True


def send_terminate(pid: int, force: bool = False) -> None:
    """Ask a process to exit (gracefully unless force). Raises OSError."""
    if IS_WINDOWS:  # pragma: no cover - Windows only
        cmd = ["taskkill", "/PID", str(pid), "/T"]
        if force:
            cmd.append("/F")
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
            if not process_alive(pid):
                return
            if "denied" in err.lower() or "access" in err.lower():
                raise PermissionError(err or "access denied")
            raise OSError(err or "taskkill failed")
        return
    os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)


def wait_for_exit(
    pid: int, timeout: float, alive: Callable[[int], bool] = process_alive, interval: float = 0.1
) -> bool:
    """Poll until pid exits or timeout elapses. Returns True if it exited."""
    deadline = time.monotonic() + max(timeout, 0.0)
    while True:
        if not alive(pid):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


def terminate_target(
    target: Target,
    force: bool = False,
    timeout: float = 3.0,
    dry_run: bool = False,
    alive: Callable[[int], bool] = process_alive,
    send: Callable[..., None] = send_terminate,
) -> KillResult:
    """Terminate one target: SIGTERM, wait, then SIGKILL if force is set."""
    reason = protected_reason(target.pid)
    if reason:
        return KillResult(target, PROTECTED, "refusing to terminate: " + reason)
    if dry_run:
        action = "SIGTERM" + (" then SIGKILL if still running" if force else "")
        if IS_WINDOWS:
            action = "taskkill" + (" /F" if force else "")
        return KillResult(target, DRY_RUN, "would send " + action)
    if not alive(target.pid):
        return KillResult(target, NOT_FOUND, "process already exited")
    try:
        send(target.pid, force=False)
    except ProcessLookupError:
        return KillResult(target, NOT_FOUND, "process already exited")
    except PermissionError:
        return KillResult(target, PERMISSION_DENIED, "permission denied (try running with sudo / as Administrator)")
    except OSError as exc:
        return KillResult(target, FAILED, str(exc))
    if wait_for_exit(target.pid, timeout, alive):
        return KillResult(target, TERMINATED, "terminated gracefully")
    if not force:
        return KillResult(
            target, STILL_RUNNING, "still running after %.1fs; re-run with --force to SIGKILL" % timeout
        )
    try:
        send(target.pid, force=True)
    except ProcessLookupError:
        return KillResult(target, TERMINATED, "terminated")
    except PermissionError:
        return KillResult(target, PERMISSION_DENIED, "permission denied")
    except OSError as exc:
        return KillResult(target, FAILED, str(exc))
    if wait_for_exit(target.pid, max(timeout, 1.0), alive):
        return KillResult(target, KILLED, "killed forcefully")
    return KillResult(target, STILL_RUNNING, "still running after forced kill")


def ports_still_in_use(ports: Sequence[int], proto: Optional[str] = None) -> Set[int]:
    """Return the subset of ports that still have a listening socket."""
    wanted = set(ports)
    try:
        entries = collect_ports()
    except Exception:
        return set()
    result = set()
    for e in entries:
        if e.port in wanted and (proto is None or e.transport == proto or e.proto == proto):
            result.add(e.port)
    return result
