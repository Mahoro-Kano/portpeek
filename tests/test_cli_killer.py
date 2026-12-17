"""Tests for safe port freeing (killer) and the command-line interface."""

import io
import json
import os
import signal
import socket
import subprocess
import sys
import textwrap
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, SRC)

from portpeek import cli, killer  # noqa: E402
from portpeek.inspector import PortEntry, ProcessInfo  # noqa: E402

IS_WINDOWS = sys.platform == "win32"

CHILD_SERVER = textwrap.dedent(
    """
    import socket, sys, time, signal
    ignore_term = len(sys.argv) > 1 and sys.argv[1] == "ignore"
    if ignore_term and hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(5)
    print(s.getsockname()[1], flush=True)
    while True:
        time.sleep(0.2)
    """
)


def start_child(ignore_term=False):
    args = [sys.executable, "-c", CHILD_SERVER] + (["ignore"] if ignore_term else [])
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
    port = int(proc.stdout.readline().strip())
    return proc, port


def reap(proc):
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    if proc.stdout:
        proc.stdout.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeProc:
    """Simulates a process for terminate_target."""

    def __init__(self, die_on_term=True, die_on_kill=True, deny=False):
        self.alive = True
        self.die_on_term = die_on_term
        self.die_on_kill = die_on_kill
        self.deny = deny
        self.signals = []

    def is_alive(self, pid):
        return self.alive

    def send(self, pid, force=False):
        if self.deny:
            raise PermissionError("denied")
        self.signals.append("KILL" if force else "TERM")
        if force and self.die_on_kill:
            self.alive = False
        if not force and self.die_on_term:
            self.alive = False


class KillerLogicTests(unittest.TestCase):
    def target(self, pid=4242):
        return killer.Target(pid=pid, name="node", cmdline="node server.js", ports=[3000])

    def test_select_targets_groups_by_pid(self):
        entries = [
            PortEntry("tcp", "0.0.0.0", 3000, pid=10, process="node"),
            PortEntry("tcp6", "::", 3000, pid=10, process="node"),
            PortEntry("tcp", "0.0.0.0", 3001, pid=11, process="deno"),
            PortEntry("tcp", "0.0.0.0", 3002, pid=None),
        ]
        targets = killer.select_targets(entries)
        self.assertEqual([t.pid for t in targets], [10, 11])
        self.assertEqual(targets[0].ports, [3000])

    def test_describe(self):
        text = self.target().describe()
        self.assertIn("PID 4242", text)
        self.assertIn("node server.js", text)
        self.assertIn("3000", text)

    def test_dry_run_sends_nothing(self):
        fake = FakeProc()
        res = killer.terminate_target(self.target(), dry_run=True, alive=fake.is_alive, send=fake.send)
        self.assertEqual(res.status, killer.DRY_RUN)
        self.assertEqual(fake.signals, [])
        self.assertTrue(res.ok)
        res = killer.terminate_target(self.target(), dry_run=True, force=True, alive=fake.is_alive, send=fake.send)
        self.assertIn("SIGKILL" if not IS_WINDOWS else "/F", res.message)

    def test_graceful_termination(self):
        fake = FakeProc(die_on_term=True)
        res = killer.terminate_target(self.target(), timeout=0.5, alive=fake.is_alive, send=fake.send)
        self.assertEqual(res.status, killer.TERMINATED)
        self.assertEqual(fake.signals, ["TERM"])

    def test_stubborn_without_force(self):
        fake = FakeProc(die_on_term=False)
        res = killer.terminate_target(self.target(), timeout=0.3, alive=fake.is_alive, send=fake.send)
        self.assertEqual(res.status, killer.STILL_RUNNING)
        self.assertIn("--force", res.message)
        self.assertEqual(fake.signals, ["TERM"])
        self.assertFalse(res.ok)

    def test_stubborn_with_force_escalates(self):
        fake = FakeProc(die_on_term=False, die_on_kill=True)
        res = killer.terminate_target(self.target(), force=True, timeout=0.3, alive=fake.is_alive, send=fake.send)
        self.assertEqual(res.status, killer.KILLED)
        self.assertEqual(fake.signals, ["TERM", "KILL"])

    def test_unkillable(self):
        fake = FakeProc(die_on_term=False, die_on_kill=False)
        res = killer.terminate_target(self.target(), force=True, timeout=0.2, alive=fake.is_alive, send=fake.send)
        self.assertEqual(res.status, killer.STILL_RUNNING)

    def test_permission_denied(self):
        fake = FakeProc(deny=True)
        res = killer.terminate_target(self.target(), alive=fake.is_alive, send=fake.send)
        self.assertEqual(res.status, killer.PERMISSION_DENIED)

    def test_already_exited(self):
        fake = FakeProc()
        fake.alive = False
        res = killer.terminate_target(self.target(), alive=fake.is_alive, send=fake.send)
        self.assertEqual(res.status, killer.NOT_FOUND)
        self.assertTrue(res.ok)

    def test_protected_pids(self):
        self.assertIsNotNone(killer.protected_reason(os.getpid()))
        self.assertIsNotNone(killer.protected_reason(0))
        if not IS_WINDOWS:
            self.assertIsNotNone(killer.protected_reason(1))
        fake = FakeProc()
        res = killer.terminate_target(self.target(pid=os.getpid()), alive=fake.is_alive, send=fake.send)
        self.assertEqual(res.status, killer.PROTECTED)
        self.assertEqual(fake.signals, [])

    def test_process_alive_self(self):
        self.assertTrue(killer.process_alive(os.getpid()))


@unittest.skipIf(IS_WINDOWS, "POSIX signals; Windows path uses taskkill")
class KillerLiveTests(unittest.TestCase):
    def test_sigterm_child(self):
        proc, port = start_child()
        try:
            res = killer.terminate_target(killer.Target(pid=proc.pid, ports=[port]), timeout=3)
            self.assertEqual(res.status, killer.TERMINATED, res.message)
            self.assertEqual(proc.wait(timeout=5), -signal.SIGTERM)
        finally:
            reap(proc)

    def test_stubborn_child_requires_force(self):
        proc, port = start_child(ignore_term=True)
        try:
            res = killer.terminate_target(killer.Target(pid=proc.pid, ports=[port]), timeout=0.7)
            self.assertEqual(res.status, killer.STILL_RUNNING, res.message)
            self.assertIsNone(proc.poll())
            res = killer.terminate_target(killer.Target(pid=proc.pid, ports=[port]), force=True, timeout=0.7)
            self.assertEqual(res.status, killer.KILLED, res.message)
            self.assertEqual(proc.wait(timeout=5), -signal.SIGKILL)
        finally:
            reap(proc)


def run_cli(argv, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, out=out, err=err, inp=io.StringIO(stdin_text))
    return code, out.getvalue(), err.getvalue()


def sample_entries():
    a = PortEntry("tcp", "127.0.0.1", 3000, "LISTEN", 100, "node", "node server.js", "alice", 50)
    a.ancestry = [ProcessInfo(50, "bash", "-bash", "alice", 1), ProcessInfo(1, "systemd", "/sbin/init", "root", 0)]
    b = PortEntry("tcp6", "::1", 3000, "LISTEN", 100, "node", "node server.js", "alice", 50)
    c = PortEntry("udp", "0.0.0.0", 5353, "UNCONN", 200, "mDNSResponder", "mDNSResponder", "root", 1)
    d = PortEntry("tcp", "0.0.0.0", 8080, "LISTEN", 300, "python3", "python3 -m http.server 8080", "bob", 60)
    return [a, b, c, d]


class CliTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch("portpeek.cli.collect_ports", side_effect=lambda: sample_entries())
        self.collect = patcher.start()
        self.addCleanup(patcher.stop)

    def test_list_all(self):
        code, out, err = run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("PROTO", out)
        self.assertIn("3000", out)
        self.assertIn("node server.js", out)
        self.assertIn("4 socket(s)", out)
        self.assertNotIn("\033[", out)  # StringIO is not a TTY

    def test_query_port_found(self):
        code, out, err = run_cli(["3000"])
        self.assertEqual(code, 0)
        self.assertIn("node", out)
        self.assertNotIn("8080", out)

    def test_query_port_free(self):
        code, out, err = run_cli(["9999"])
        self.assertEqual(code, 1)
        self.assertIn("free", err)

    def test_multiple_ports_one_free(self):
        code, out, err = run_cli(["3000", "9999"])
        self.assertEqual(code, 1)
        self.assertIn("3000", out)
        self.assertIn("Port 9999 is free", err)

    def test_range(self):
        code, out, err = run_cli(["5000-9000"])
        self.assertEqual(code, 0)
        self.assertIn("8080", out)
        self.assertIn("5353", out)
        self.assertNotIn("3000", out)
        code, out, err = run_cli(["10000-10100"])
        self.assertEqual(code, 1)

    def test_filters(self):
        code, out, _ = run_cli(["--name", "http.server"])
        self.assertEqual(code, 0)
        self.assertIn("8080", out)
        self.assertNotIn("3000", out)
        code, out, _ = run_cli(["--proto", "udp"])
        self.assertEqual(code, 0)
        self.assertIn("5353", out)
        self.assertNotIn("8080", out)
        code, out, _ = run_cli(["--user", "bob"])
        self.assertIn("8080", out)
        self.assertNotIn("5353", out)
        code, out, err = run_cli(["--user", "nobody"])
        self.assertEqual(code, 1)

    def test_tree(self):
        code, out, _ = run_cli(["3000", "--tree"])
        self.assertEqual(code, 0)
        self.assertIn("└─", out)
        self.assertIn("50 bash", out)
        self.assertIn("1 systemd", out)

    def test_json(self):
        code, out, _ = run_cli(["3000", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data), 2)
        self.assertEqual(data[0]["pid"], 100)
        self.assertEqual(data[0]["cmdline"], "node server.js")
        self.assertEqual([a["pid"] for a in data[0]["ancestry"]], [50, 1])
        code, out, _ = run_cli(["9999", "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out), [])

    def test_color_flags(self):
        self.assertFalse(cli.color_enabled(io.StringIO(), False))
        self.assertFalse(cli.color_enabled(mock.Mock(isatty=lambda: True), True))
        self.assertFalse(cli.color_enabled(mock.Mock(isatty=lambda: True), False, {"NO_COLOR": "1"}))
        # On Windows, colour also depends on the console supporting VT sequences;
        # stub that probe so the test checks the TTY/flag logic on every platform.
        with mock.patch.object(cli, "_enable_windows_vt", return_value=True):
            self.assertTrue(cli.color_enabled(mock.Mock(isatty=lambda: True), False, {}))
        self.assertTrue(cli.color_enabled(io.StringIO(), False, {"FORCE_COLOR": "1"}))

    def test_colored_table(self):
        text = cli.render_table(sample_entries(), cli.Palette(True), width=200)
        self.assertIn("\033[", text)
        plain = cli.render_table(sample_entries(), cli.Palette(False), width=200)
        self.assertNotIn("\033[", plain)

    def test_invalid_port(self):
        with self.assertRaises(SystemExit) as cm:
            run_cli(["abc"])
        self.assertEqual(cm.exception.code, 2)
        with self.assertRaises(SystemExit) as cm:
            run_cli(["99999"])
        self.assertEqual(cm.exception.code, 2)

    def test_kill_requires_port(self):
        code, out, err = run_cli(["kill"])
        self.assertEqual(code, 2)

    def test_kill_free_port(self):
        code, out, err = run_cli(["kill", "9999", "-y"])
        self.assertEqual(code, 1)
        self.assertIn("free", err)

    def test_kill_dry_run(self):
        with mock.patch("portpeek.killer.send_terminate") as send:
            code, out, err = run_cli(["kill", "3000", "--dry-run"])
            code2, out2, _ = run_cli(["3000", "--kill", "--dry-run", "--json"])
        send.assert_not_called()
        self.assertEqual(code, 0)
        self.assertIn("[dry-run]", out)
        self.assertIn("PID 100", out)
        self.assertEqual(code2, 0)
        data = json.loads(out2)
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["results"][0]["pid"], 100)

    def test_kill_without_confirmation_non_interactive(self):
        with mock.patch("portpeek.killer.send_terminate") as send:
            code, out, err = run_cli(["kill", "3000"])
        send.assert_not_called()
        self.assertEqual(code, 1)
        self.assertIn("--yes", err)

    def test_kill_yes(self):
        with mock.patch("portpeek.killer.terminate_target") as term:
            term.return_value = killer.KillResult(killer.Target(100, "node", ports=[3000]), killer.TERMINATED, "terminated gracefully")
            code, out, err = run_cli(["kill", "3000", "--yes"])
        self.assertEqual(code, 0)
        self.assertEqual(term.call_count, 1)
        self.assertEqual(term.call_args[0][0].pid, 100)
        self.assertIn("[ok]", out)

    def test_kill_flags_without_kill(self):
        code, out, err = run_cli(["3000", "--dry-run"])
        self.assertEqual(code, 2)

    def test_watch_keyboard_interrupt(self):
        with mock.patch("portpeek.cli.time.sleep", side_effect=KeyboardInterrupt):
            code, out, err = run_cli(["--watch", "1"])
        self.assertEqual(code, 0)
        self.assertIn("3000", out)

    def test_discovery_error(self):
        from portpeek.inspector import DiscoveryError

        self.collect.side_effect = DiscoveryError("no tools")
        code, out, err = run_cli([])
        self.assertEqual(code, 1)
        self.assertIn("no tools", err)


@unittest.skipIf(IS_WINDOWS, "live kill via POSIX signals")
class CliKillLiveTests(unittest.TestCase):
    def test_kill_yes_terminates_child(self):
        proc, port = start_child()
        try:
            code, out, err = run_cli(["kill", str(port), "-y"])
            self.assertEqual(code, 0, out + err)
            self.assertEqual(proc.wait(timeout=5), -signal.SIGTERM)
        finally:
            reap(proc)
        code, out, err = run_cli([str(port)])
        self.assertEqual(code, 1)

    def test_kill_force_stubborn_child(self):
        proc, port = start_child(ignore_term=True)
        try:
            code, out, err = run_cli(["kill", str(port), "-y", "--timeout", "0.7"])
            self.assertEqual(code, 1, out + err)
            self.assertIn("still-running", out)
            code, out, err = run_cli(["kill", str(port), "-y", "--force", "--timeout", "0.7"])
            self.assertEqual(code, 0, out + err)
            self.assertEqual(proc.wait(timeout=5), -signal.SIGKILL)
        finally:
            reap(proc)

    def test_dry_run_does_not_kill(self):
        proc, port = start_child()
        try:
            env = dict(os.environ, PYTHONPATH=SRC)
            res = subprocess.run(
                [sys.executable, "-m", "portpeek", "kill", str(port), "--dry-run"],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("dry-run", res.stdout)
            time.sleep(0.2)
            self.assertIsNone(proc.poll())
        finally:
            proc.terminate()
            reap(proc)


class LiveSocketTests(unittest.TestCase):
    """Bind real sockets and verify portpeek detects them."""

    def test_detects_tcp_listener_in_process(self):
        from portpeek.inspector import collect_ports

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        try:
            entries = [e for e in collect_ports() if e.port == port and e.transport == "tcp"]
            self.assertTrue(entries, "portpeek did not detect TCP port %d" % port)
            self.assertEqual(entries[0].address, "127.0.0.1")
            pids = {e.pid for e in entries}
            if any(p is not None for p in pids):
                self.assertIn(os.getpid(), pids)
        finally:
            s.close()

    def test_detects_udp_socket_in_process(self):
        from portpeek.inspector import collect_ports

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        try:
            entries = [e for e in collect_ports() if e.port == port and e.transport == "udp"]
            if not entries and IS_WINDOWS:
                self.skipTest("UDP enumeration unavailable")
            self.assertTrue(entries, "portpeek did not detect UDP port %d" % port)
        finally:
            s.close()

    def test_cli_subprocess_json(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        env = dict(os.environ, PYTHONPATH=SRC)
        try:
            res = subprocess.run(
                [sys.executable, "-m", "portpeek", str(port), "--json"],
                capture_output=True, text=True, env=env, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            data = json.loads(res.stdout)
            self.assertTrue(any(d["port"] == port for d in data))
        finally:
            s.close()
        res = subprocess.run(
            [sys.executable, "-m", "portpeek", str(port)],
            capture_output=True, text=True, env=env, timeout=60,
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("free", res.stderr)

    def test_detects_ipv6_listener(self):
        from portpeek.inspector import collect_ports

        if not socket.has_ipv6:
            self.skipTest("no IPv6")
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.bind(("::1", 0))
            s.listen(1)
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        port = s.getsockname()[1]
        try:
            entries = [e for e in collect_ports() if e.port == port]
            self.assertTrue(entries, "portpeek did not detect IPv6 port %d" % port)
            self.assertTrue(any(e.proto == "tcp6" for e in entries), [e.proto for e in entries])
        finally:
            s.close()


if __name__ == "__main__":
    unittest.main()
