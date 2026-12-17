"""Cross-platform discovery of listening sockets and their owning processes.

All parsing functions are pure (text in, records out) so they can be unit
tested against fixtures captured from Linux, macOS and Windows. Only
collect_ports() touches subprocesses or the filesystem.
"""

from __future__ import annotations

import csv
import io
import locale
import os
import platform
import re
import socket
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

TCP_LISTEN = "LISTEN"
UDP_BOUND = "UNCONN"


class DiscoveryError(RuntimeError):
    """Raised when no supported way of listing sockets is available."""


@dataclass
class ProcessInfo:
    """Details about a process."""

    pid: int
    name: str = ""
    cmdline: str = ""
    user: str = ""
    ppid: Optional[int] = None


@dataclass
class PortEntry:
    """A listening TCP socket or a bound UDP socket."""

    proto: str  # tcp | tcp6 | udp | udp6
    address: str
    port: int
    state: str = ""
    pid: Optional[int] = None
    process: str = ""
    cmdline: str = ""
    user: str = ""
    ppid: Optional[int] = None
    ancestry: List[ProcessInfo] = field(default_factory=list)
    inode: Optional[str] = None

    @property
    def family(self) -> str:
        return "ipv6" if self.proto.endswith("6") else "ipv4"

    @property
    def transport(self) -> str:
        return "udp" if self.proto.startswith("udp") else "tcp"

    def to_dict(self, include_ancestry: bool = True) -> Dict[str, object]:
        data: Dict[str, object] = {
            "proto": self.proto,
            "address": self.address,
            "port": self.port,
            "state": self.state,
            "pid": self.pid,
            "process": self.process or None,
            "cmdline": self.cmdline or None,
            "user": self.user or None,
            "ppid": self.ppid,
        }
        if include_ancestry:
            data["ancestry"] = [
                {"pid": p.pid, "name": p.name or None, "cmdline": p.cmdline or None}
                for p in self.ancestry
            ]
        return data


# --------------------------------------------------------------------------
# Address helpers
# --------------------------------------------------------------------------


def normalize_address(addr: str) -> str:
    """Strip brackets and zone identifiers from an address."""
    addr = addr.strip()
    if addr.startswith("[") and addr.endswith("]"):
        addr = addr[1:-1]
    if "%" in addr:
        addr = addr.split("%", 1)[0]
    return addr


def split_host_port(endpoint: str) -> Tuple[str, Optional[int]]:
    """Split 'host:port' (IPv4, bracketed IPv6, '*' or scoped address).

    Returns (host, port); port is None when it is a wildcard ('*').
    """
    endpoint = endpoint.strip()
    if endpoint.startswith("["):
        end = endpoint.find("]")
        if end == -1:
            return normalize_address(endpoint), None
        host = endpoint[1:end]
        rest = endpoint[end + 1 :]
        port_s = rest[1:] if rest.startswith(":") else ""
    else:
        idx = endpoint.rfind(":")
        if idx == -1:
            return normalize_address(endpoint), None
        host = endpoint[:idx]
        port_s = endpoint[idx + 1 :]
    if port_s in ("*", ""):
        port = None
    else:
        try:
            port = int(port_s)
        except ValueError:
            port = None
    return normalize_address(host), port


def _hex_to_ipv4(h: str) -> str:
    return socket.inet_ntoa(struct.pack("<I", int(h, 16)))


def _hex_to_ipv6(h: str) -> str:
    words = [struct.pack("<I", int(h[i : i + 8], 16)) for i in range(0, 32, 8)]
    return socket.inet_ntop(socket.AF_INET6, b"".join(words))


# --------------------------------------------------------------------------
# Linux: ss
# --------------------------------------------------------------------------

_SS_USERS_RE = re.compile(r'\("((?:[^"\\]|\\.)*)",pid=(\d+),fd=\d+\)')


def _ss_is_ipv6(local: str, peer: str, host: str) -> bool:
    if local.startswith("[") or ":" in host:
        return True
    if host == "*":
        # ss prints the IPv6 wildcard as '*' with peer '*:*' (or '[::]:*').
        return peer.startswith("*") or peer.startswith("[")
    return False


def parse_ss(output: str) -> List[PortEntry]:
    """Parse 'ss -tulpn' / 'ss -tulpnH' output.

    Handles IPv4, IPv6 ('[::]', '[::1]', '*' for the v6 wildcard),
    interface-scoped addresses ('127.0.0.53%lo'), sockets shared by several
    processes and rows without visible process info.
    """
    entries: List[PortEntry] = []
    for line in output.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        netid = parts[0].lower()
        if netid not in ("tcp", "udp"):
            continue  # header or unrelated line
        state = parts[1].upper()
        local, peer = parts[4], parts[5]
        proc_field = parts[6] if len(parts) > 6 else ""
        if netid == "tcp" and state != "LISTEN":
            continue
        host, port = split_host_port(local)
        if port is None:
            continue
        v6 = _ss_is_ipv6(local, peer, host)
        if host == "*":
            host = "::" if v6 else "0.0.0.0"
        proto = netid + ("6" if v6 else "")
        state_out = UDP_BOUND if netid == "udp" else state
        procs = _SS_USERS_RE.findall(proc_field)
        if not procs:
            entries.append(PortEntry(proto=proto, address=host, port=port, state=state_out))
            continue
        seen: Set[int] = set()
        for name, pid_s in procs:
            pid = int(pid_s)
            if pid in seen:
                continue
            seen.add(pid)
            entries.append(
                PortEntry(
                    proto=proto, address=host, port=port, state=state_out, pid=pid, process=name
                )
            )
    return entries


# --------------------------------------------------------------------------
# Linux: /proc/net/*
# --------------------------------------------------------------------------

_TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def parse_proc_net(content: str, proto: str, listening_only: bool = True) -> List[PortEntry]:
    """Parse /proc/net/{tcp,tcp6,udp,udp6}.

    'proto' is one of tcp, tcp6, udp, udp6. For TCP only LISTEN sockets are
    returned; for UDP only sockets whose remote port is 0 (bound but not
    connected). The socket inode is kept on each entry so it can be mapped to
    a PID, and the owning uid is stored in 'user'.
    """
    proto = proto.lower()
    v6 = proto.endswith("6")
    is_udp = proto.startswith("udp")
    entries: List[PortEntry] = []
    for line in content.splitlines():
        parts = line.split()
        if len(parts) < 10 or not parts[0].endswith(":"):
            continue
        local, remote, st = parts[1], parts[2], parts[3].upper()
        uid, inode = parts[7], parts[9]
        try:
            laddr_hex, lport_hex = local.split(":")
            rport = int(remote.split(":")[1], 16)
            port = int(lport_hex, 16)
            address = _hex_to_ipv6(laddr_hex) if v6 else _hex_to_ipv4(laddr_hex)
        except (ValueError, IndexError, struct.error, OSError):
            continue
        if is_udp:
            if listening_only and rport != 0:
                continue
            state = UDP_BOUND
        else:
            if listening_only and st != "0A":
                continue
            state = _TCP_STATES.get(st, st)
        entries.append(
            PortEntry(proto=proto, address=address, port=port, state=state, user=uid, inode=inode)
        )
    return entries


def parse_proc_status(content: str) -> Dict[str, str]:
    """Parse /proc/<pid>/status into a dict of its 'Key: value' lines."""
    result: Dict[str, str] = {}
    for line in content.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            result[k.strip()] = v.strip()
    return result


# --------------------------------------------------------------------------
# lsof (macOS, and Linux fallback)
# --------------------------------------------------------------------------

_LSOF_STATE_RE = re.compile(r"\s*\((\w+)\)\s*$")


def parse_lsof(output: str, udp: bool = False) -> List[PortEntry]:
    """Parse 'lsof -nP -F pcLnPt' field output.

    Field output is unambiguous across lsof versions, unlike column output
    which differs between macOS and Linux. A process/file set looks like:

        p1234
        cnode
        Lalice
        f21
        PTCP
        tIPv6
        n[::1]:3000
        TST=LISTEN

    Connected sockets ('a->b') are skipped, as are TCP sockets whose state
    is not LISTEN.
    """
    entries: List[PortEntry] = []
    pid: Optional[int] = None
    cmd = user = proto_field = type_field = file_state = ""
    for raw in output.splitlines():
        if not raw:
            continue
        tag, value = raw[0], raw[1:]
        if tag == "p":
            try:
                pid = int(value)
            except ValueError:
                pid = None
            cmd = user = ""
        elif tag == "c":
            cmd = value
        elif tag == "L":
            user = value
        elif tag == "f":
            proto_field = type_field = file_state = ""
        elif tag == "P":
            proto_field = value.upper()
        elif tag == "t":
            type_field = value.upper()
        elif tag == "T":
            # TCP state info, e.g. 'TST=LISTEN'
            if value.startswith("ST="):
                file_state = value[3:].upper()
        elif tag == "n":
            name = value
            state = ""
            m = _LSOF_STATE_RE.search(name)
            if m:
                state = m.group(1).upper()
                name = name[: m.start()]
            elif file_state:
                state = file_state
            name = name.strip()
            if "->" in name:
                continue
            is_udp = proto_field == "UDP" or (not proto_field and udp)
            if not is_udp and state and state != "LISTEN":
                continue
            host, port = split_host_port(name)
            if port is None:
                continue
            v6 = type_field == "IPV6" or ":" in host
            if host in ("*", ""):
                host = "::" if v6 else "0.0.0.0"
            entries.append(
                PortEntry(
                    proto=("udp" if is_udp else "tcp") + ("6" if v6 else ""),
                    address=host,
                    port=port,
                    state=UDP_BOUND if is_udp else TCP_LISTEN,
                    pid=pid,
                    process=cmd,
                    user=user,
                )
            )
    return entries


def parse_lsof_columns(output: str) -> List[PortEntry]:
    """Parse classic column output of 'lsof -i -n -P' (macOS or Linux)."""
    entries: List[PortEntry] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 9 or parts[0] == "COMMAND":
            continue
        cmd, pid_s, user = parts[0], parts[1], parts[2]
        type_idx = next((i for i, p in enumerate(parts) if p in ("IPv4", "IPv6")), None)
        if type_idx is None:
            continue
        rest = parts[type_idx + 1 :]
        proto_idx = next((i for i, p in enumerate(rest) if p in ("TCP", "UDP")), None)
        if proto_idx is None or proto_idx + 1 >= len(rest):
            continue
        proto, name = rest[proto_idx], rest[proto_idx + 1]
        tail = rest[proto_idx + 2 :]
        if "->" in name:
            continue
        if proto == "TCP" and "(LISTEN)" not in tail:
            continue
        host, port = split_host_port(name)
        if port is None:
            continue
        v6 = parts[type_idx] == "IPv6" or ":" in host
        if host in ("*", ""):
            host = "::" if v6 else "0.0.0.0"
        try:
            pid: Optional[int] = int(pid_s)
        except ValueError:
            pid = None
        entries.append(
            PortEntry(
                proto=proto.lower() + ("6" if v6 else ""),
                address=host,
                port=port,
                state=UDP_BOUND if proto == "UDP" else TCP_LISTEN,
                pid=pid,
                process=cmd,
                user=user,
            )
        )
    return entries


# --------------------------------------------------------------------------
# ps (macOS / BSD / Linux enrichment)
# --------------------------------------------------------------------------


def parse_ps(output: str) -> Dict[int, ProcessInfo]:
    """Parse 'ps -axo pid=,ppid=,user=,command=' output."""
    procs: Dict[int, ProcessInfo] = {}
    for line in output.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        cmdline = parts[3].strip() if len(parts) > 3 else ""
        first = cmdline.split()[0] if cmdline else ""
        name = first.replace("\\", "/").rsplit("/", 1)[-1]
        procs[pid] = ProcessInfo(pid=pid, name=name, cmdline=cmdline, user=parts[2], ppid=ppid)
    return procs


# --------------------------------------------------------------------------
# Windows: netstat -ano, tasklist, CIM
# --------------------------------------------------------------------------

_WIN_NON_LISTEN = {
    "ESTABLISHED",
    "TIME_WAIT",
    "CLOSE_WAIT",
    "SYN_SENT",
    "SYN_RECEIVED",
    "FIN_WAIT_1",
    "FIN_WAIT_2",
    "CLOSING",
    "LAST_ACK",
    "CLOSED",
    "DELETE_TCB",
}


def parse_netstat_ano(output: str) -> List[PortEntry]:
    """Parse Windows 'netstat -ano' output.

    TCP rows are kept when the state is LISTENING or, on localized Windows
    where the state word is translated, when the foreign address is a
    wildcard and the state is not a known non-listening English state. UDP
    rows have no state; only those with a wildcard foreign endpoint are kept.
    """
    entries: List[PortEntry] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue
        local, foreign = parts[1], parts[2]
        if proto == "TCP":
            if len(parts) < 5:
                continue
            state, pid_s = parts[3].upper(), parts[4]
            foreign_wild = foreign in ("0.0.0.0:0", "[::]:0", "*:*")
            if state != "LISTENING" and (state in _WIN_NON_LISTEN or not foreign_wild):
                continue
        else:
            pid_s = parts[3]
            if foreign not in ("*:*", "0.0.0.0:0", "[::]:0"):
                continue
        host, port = split_host_port(local)
        if port is None:
            continue
        v6 = local.startswith("[") or ":" in host
        if host in ("*", ""):
            host = "::" if v6 else "0.0.0.0"
        try:
            pid: Optional[int] = int(pid_s)
        except ValueError:
            pid = None
        entries.append(
            PortEntry(
                proto=proto.lower() + ("6" if v6 else ""),
                address=host,
                port=port,
                state=TCP_LISTEN if proto == "TCP" else UDP_BOUND,
                pid=pid,
            )
        )
    return entries


def parse_tasklist_csv(output: str) -> Dict[int, ProcessInfo]:
    """Parse 'tasklist /FO CSV /NH' (image name + PID)."""
    procs: Dict[int, ProcessInfo] = {}
    for row in csv.reader(io.StringIO(output)):
        if len(row) < 2:
            continue
        try:
            pid = int(row[1].strip())
        except ValueError:
            continue
        procs[pid] = ProcessInfo(pid=pid, name=row[0])
    return procs


def parse_windows_cim_csv(output: str) -> Dict[int, ProcessInfo]:
    """Parse 'Get-CimInstance Win32_Process | ... | ConvertTo-Csv' output.

    Expected columns: ProcessId, ParentProcessId, Name, CommandLine.
    """
    procs: Dict[int, ProcessInfo] = {}
    reader = csv.DictReader(io.StringIO(output.lstrip("\ufeff")))
    for row in reader:
        try:
            pid = int((row.get("ProcessId") or "").strip())
        except ValueError:
            continue
        try:
            ppid: Optional[int] = int((row.get("ParentProcessId") or "").strip())
        except ValueError:
            ppid = None
        procs[pid] = ProcessInfo(
            pid=pid,
            name=row.get("Name") or "",
            cmdline=(row.get("CommandLine") or "").strip(),
            ppid=ppid,
        )
    return procs


def parse_tasklist_verbose_csv(output: str) -> Dict[int, str]:
    """Parse 'tasklist /FO CSV /NH /V' and return {pid: user}.

    Column order: Image Name, PID, Session Name, Session#, Mem Usage, Status,
    User Name, CPU Time, Window Title (headers are suppressed by /NH).
    """
    users: Dict[int, str] = {}
    for row in csv.reader(io.StringIO(output)):
        if len(row) < 7:
            continue
        try:
            pid = int(row[1].strip())
        except ValueError:
            continue
        user = row[6].strip()
        if user and "N/A" not in user.upper():
            users[pid] = user
    return users


# --------------------------------------------------------------------------
# Command execution
# --------------------------------------------------------------------------


def run_command(args: Sequence[str], timeout: float = 20.0) -> Optional[str]:
    """Run a command and return its stdout, or None if it could not run."""
    kwargs = {}
    if sys.platform == "win32":  # pragma: no cover - Windows only
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **kwargs
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = ""
    for enc in ("utf-8", locale.getpreferredencoding(False) or "utf-8", "latin-1"):
        try:
            text = proc.stdout.decode(enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    if proc.returncode != 0 and not text.strip():
        return None
    return text


# --------------------------------------------------------------------------
# Process enrichment
# --------------------------------------------------------------------------


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _uid_name(uid: str) -> str:
    try:
        import pwd  # POSIX only

        return pwd.getpwuid(int(uid)).pw_name
    except Exception:
        return uid


def linux_process_info(pid: int) -> ProcessInfo:
    """Read name, cmdline, user and PPID for pid from /proc."""
    info = ProcessInfo(pid=pid)
    status = _read_text("/proc/%d/status" % pid)
    if status:
        st = parse_proc_status(status)
        info.name = st.get("Name", "")
        try:
            info.ppid = int(st.get("PPid", ""))
        except ValueError:
            info.ppid = None
        uid = st.get("Uid", "").split()
        if uid:
            info.user = _uid_name(uid[0])
    cmdline = _read_text("/proc/%d/cmdline" % pid)
    if cmdline:
        info.cmdline = " ".join(a for a in cmdline.split("\0") if a).strip()
        info.cmdline = " ".join(info.cmdline.split())
    if not info.cmdline:
        info.cmdline = info.name
    # /proc/<pid>/comm is truncated to 15 chars; recover the full name from
    # the executable or script path in the command line when it matches.
    if info.cmdline and len(info.name) >= 15:
        stem = info.name.rstrip(".")
        for token in info.cmdline.split():
            base = token.rsplit("/", 1)[-1]
            if len(base) > len(info.name) and base.startswith(stem):
                info.name = base
                break
    if not info.user:
        try:
            info.user = _uid_name(str(os.stat("/proc/%d" % pid).st_uid))
        except OSError:
            pass
    return info


def _linux_inode_map() -> Dict[str, int]:
    """Map socket inode -> pid by scanning /proc/*/fd (best effort)."""
    mapping: Dict[str, int] = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return mapping
    for pid_s in pids:
        fd_dir = "/proc/%s/fd" % pid_s
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith("socket:["):
                mapping.setdefault(target[8:-1], int(pid_s))
    return mapping


def build_ancestry(pid: int, lookup: Dict[int, ProcessInfo], max_depth: int = 32) -> List[ProcessInfo]:
    """Return the parent chain of pid (parent first, root last)."""
    chain: List[ProcessInfo] = []
    seen = {pid}
    current = lookup.get(pid)
    while current is not None and current.ppid is not None and len(chain) < max_depth:
        parent_pid = current.ppid
        if parent_pid <= 0 or parent_pid in seen:
            break
        parent = lookup.get(parent_pid)
        if parent is None:
            break
        chain.append(parent)
        seen.add(parent_pid)
        current = parent
    return chain


# --------------------------------------------------------------------------
# Collection per platform
# --------------------------------------------------------------------------


def current_platform() -> str:
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform in ("win32", "cygwin"):
        return "windows"
    return sys.platform


def _collect_linux_proc() -> List[PortEntry]:
    entries: List[PortEntry] = []
    found_any = False
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        content = _read_text("/proc/net/" + proto)
        if content is None:
            continue
        found_any = True
        entries.extend(parse_proc_net(content, proto))
    if not found_any:
        return []
    inode_map = _linux_inode_map()
    for e in entries:
        if e.inode:
            e.pid = inode_map.get(e.inode)
    return entries


def _collect_lsof() -> Optional[List[PortEntry]]:
    tcp = run_command(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcLnPt"])
    udp = run_command(["lsof", "-nP", "-iUDP", "-F", "pcLnPt"])
    if tcp is None and udp is None:
        return None
    entries: List[PortEntry] = []
    if tcp:
        entries.extend(parse_lsof(tcp, udp=False))
    if udp:
        entries.extend(parse_lsof(udp, udp=True))
    return entries


def _collect_linux() -> List[PortEntry]:
    out = run_command(["ss", "-tulpnH"])
    if out is None:
        out = run_command(["ss", "-tulpn"])
    entries: List[PortEntry] = parse_ss(out) if out is not None else []
    proc_entries = _collect_linux_proc()

    if not entries:
        entries = proc_entries
    elif proc_entries:
        # Fill owners ss could not display by mapping socket inodes via /proc.
        by_key: Dict[Tuple[str, str, int], PortEntry] = {}
        for pe in proc_entries:
            by_key.setdefault((pe.proto, pe.address, pe.port), pe)
        for e in entries:
            if e.pid is not None:
                continue
            pe = by_key.get((e.proto, e.address, e.port))
            if pe is None:
                continue
            if pe.pid is not None:
                e.pid = pe.pid
            if not e.user and pe.user:
                e.user = pe.user

    if not entries and out is None and not proc_entries:
        lsof_entries = _collect_lsof()
        if not lsof_entries:
            raise DiscoveryError(
                "Could not list sockets: neither 'ss', /proc/net nor 'lsof' is available."
            )
        entries = lsof_entries

    cache: Dict[int, ProcessInfo] = {}

    def info_for(pid: int) -> ProcessInfo:
        if pid not in cache:
            cache[pid] = linux_process_info(pid)
        return cache[pid]

    for e in entries:
        if e.pid is None:
            if e.user.isdigit():
                e.user = _uid_name(e.user)
            continue
        info = info_for(e.pid)
        e.process = info.name or e.process
        e.cmdline = info.cmdline or e.cmdline
        if info.user:
            e.user = info.user
        elif e.user.isdigit():
            e.user = _uid_name(e.user)
        e.ppid = info.ppid
        cur = info
        depth = 0
        while cur.ppid and cur.ppid > 0 and cur.ppid not in cache and depth < 32:
            cur = info_for(cur.ppid)
            depth += 1
    for e in entries:
        if e.pid is not None:
            e.ancestry = build_ancestry(e.pid, cache)
    return entries


def _collect_darwin() -> List[PortEntry]:
    entries = _collect_lsof()
    if entries is None:
        raise DiscoveryError("Could not list sockets: 'lsof' is not available.")
    ps_out = run_command(["ps", "-axo", "pid=,ppid=,user=,command="])
    procs = parse_ps(ps_out) if ps_out else {}
    for e in entries:
        if e.pid is None:
            continue
        info = procs.get(e.pid)
        if info:
            e.cmdline = " ".join(info.cmdline.split())
            e.ppid = info.ppid
            e.user = e.user or info.user
            if not e.process:
                e.process = info.name
        e.ancestry = build_ancestry(e.pid, procs)
    return entries


_WIN_CIM_CMD = [
    "powershell",
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine"
    " | ConvertTo-Csv -NoTypeInformation",
]


def _collect_windows() -> List[PortEntry]:
    out = run_command(["netstat", "-ano"])
    if out is None:
        raise DiscoveryError("Could not list sockets: 'netstat' failed.")
    entries = parse_netstat_ano(out)

    procs: Dict[int, ProcessInfo] = {}
    cim = run_command(_WIN_CIM_CMD, timeout=40)
    if cim:
        procs = parse_windows_cim_csv(cim)
    if not procs:
        tl = run_command(["tasklist", "/FO", "CSV", "/NH"])
        if tl:
            procs = parse_tasklist_csv(tl)
    users: Dict[int, str] = {}
    tlv = run_command(["tasklist", "/FO", "CSV", "/NH", "/V"], timeout=40)
    if tlv:
        users = parse_tasklist_verbose_csv(tlv)

    for e in entries:
        if e.pid is None:
            continue
        info = procs.get(e.pid)
        if info:
            e.process = info.name
            e.cmdline = " ".join((info.cmdline or info.name).split())
            e.ppid = info.ppid
        e.user = users.get(e.pid, "")
        e.ancestry = build_ancestry(e.pid, procs)
    return entries


def dedupe(entries: Iterable[PortEntry]) -> List[PortEntry]:
    seen = set()
    result = []
    for e in entries:
        key = (e.proto, e.address, e.port, e.pid)
        if key in seen:
            continue
        seen.add(key)
        result.append(e)
    return result


def sort_entries(entries: Iterable[PortEntry]) -> List[PortEntry]:
    order = {"tcp": 0, "tcp6": 1, "udp": 2, "udp6": 3}
    return sorted(entries, key=lambda e: (e.port, order.get(e.proto, 9), e.address, e.pid or -1))


def collect_ports(platform_name: Optional[str] = None) -> List[PortEntry]:
    """Return all listening TCP and bound UDP sockets on this machine."""
    plat = platform_name or current_platform()
    if plat == "linux":
        entries = _collect_linux()
    elif plat == "darwin":
        entries = _collect_darwin()
    elif plat == "windows":
        entries = _collect_windows()
    else:
        entries = _collect_lsof() or []
        if not entries:
            raise DiscoveryError("Unsupported platform: %s" % platform.system())
    return sort_entries(dedupe(entries))


# --------------------------------------------------------------------------
# Filtering
# --------------------------------------------------------------------------


def parse_port_spec(spec: str) -> Tuple[int, int]:
    """Parse '3000' or '8000-8099' into an inclusive (low, high) tuple."""
    spec = spec.strip()
    m = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", spec)
    if not m:
        raise ValueError("invalid port or range: %r" % spec)
    low = int(m.group(1))
    high = int(m.group(2)) if m.group(2) is not None else low
    if not (1 <= low <= 65535 and 1 <= high <= 65535):
        raise ValueError("port out of range (1-65535): %r" % spec)
    if low > high:
        raise ValueError("range start is greater than end: %r" % spec)
    return low, high


def port_in_specs(port: int, specs: Sequence[Tuple[int, int]]) -> bool:
    return any(low <= port <= high for low, high in specs)


def filter_entries(
    entries: Iterable[PortEntry],
    ports: Optional[Sequence[Tuple[int, int]]] = None,
    name: Optional[str] = None,
    proto: Optional[str] = None,
    user: Optional[str] = None,
) -> List[PortEntry]:
    """Filter by port specs, process name/command substring, protocol and user."""
    result = []
    name_l = name.lower() if name else None
    for e in entries:
        if ports and not port_in_specs(e.port, ports):
            continue
        if proto:
            p = proto.lower()
            if p in ("tcp", "udp"):
                if e.transport != p:
                    continue
            elif e.proto != p:
                continue
        if name_l is not None:
            if name_l not in (e.process + "\n" + e.cmdline).lower():
                continue
        if user is not None:
            u = e.user.lower()
            want = user.lower()
            # Windows users may appear as DOMAIN\\name; allow bare-name match.
            if u != want and u.replace("/", "\\").split("\\")[-1] != want:
                continue
        result.append(e)
    return result
