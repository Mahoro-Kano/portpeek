"""Unit tests for the platform parsers and filters in portpeek.inspector."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from portpeek import inspector as ins  # noqa: E402


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name), encoding="utf-8") as fh:
        return fh.read()


def key(e):
    return (e.proto, e.address, e.port, e.pid)


class SplitHostPortTests(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(ins.split_host_port("127.0.0.1:3000"), ("127.0.0.1", 3000))

    def test_ipv6_bracketed(self):
        self.assertEqual(ins.split_host_port("[::1]:8080"), ("::1", 8080))
        self.assertEqual(ins.split_host_port("[::]:443"), ("::", 443))

    def test_wildcard_port(self):
        self.assertEqual(ins.split_host_port("0.0.0.0:*"), ("0.0.0.0", None))
        self.assertEqual(ins.split_host_port("*:*"), ("*", None))
        self.assertEqual(ins.split_host_port("[::]:*"), ("::", None))

    def test_scoped(self):
        self.assertEqual(ins.split_host_port("127.0.0.53%lo:53"), ("127.0.0.53", 53))
        self.assertEqual(ins.split_host_port("[fe80::1%en0]:53"), ("fe80::1", 53))

    def test_star(self):
        self.assertEqual(ins.split_host_port("*:3000"), ("*", 3000))


class SsParserTests(unittest.TestCase):
    def setUp(self):
        self.entries = ins.parse_ss(fixture("ss_linux.txt"))
        self.keys = [key(e) for e in self.entries]

    def test_ipv4_tcp(self):
        self.assertIn(("tcp", "127.0.0.1", 5900, 1120), self.keys)
        self.assertIn(("tcp", "0.0.0.0", 1339, 367), self.keys)
        self.assertIn(("tcp", "192.168.1.10", 8080, 3001), self.keys)

    def test_ipv6_detection(self):
        self.assertIn(("tcp6", "::", 1337, 515), self.keys)
        self.assertIn(("tcp6", "::", 80, 1200), self.keys)
        self.assertIn(("tcp6", "::1", 5900, 1120), self.keys)
        self.assertIn(("tcp6", "::", 443, 1200), self.keys)
        self.assertIn(("udp6", "::", 49123, 268142), self.keys)

    def test_udp(self):
        self.assertIn(("udp", "0.0.0.0", 53162, 268142), self.keys)
        self.assertIn(("udp", "224.0.0.251", 5353, 268142), self.keys)
        self.assertIn(("udp", "127.0.0.53", 53, 612), self.keys)
        udp = [e for e in self.entries if e.transport == "udp"]
        self.assertTrue(all(e.state == "UNCONN" for e in udp))

    def test_established_skipped(self):
        self.assertFalse(any(e.port == 40000 for e in self.entries))

    def test_no_process_info(self):
        row = [e for e in self.entries if e.port == 1340]
        self.assertEqual(len(row), 1)
        self.assertIsNone(row[0].pid)
        self.assertEqual(row[0].process, "")

    def test_shared_socket_multiple_pids(self):
        rows = sorted(e.pid for e in self.entries if e.port == 22)
        self.assertEqual(rows, [900, 901])

    def test_process_names(self):
        names = {e.pid: e.process for e in self.entries}
        self.assertEqual(names[367], "node")
        self.assertEqual(names[612], "systemd-resolve")

    def test_header_ignored(self):
        entries = ins.parse_ss(fixture("ss_linux_header.txt"))
        self.assertEqual(
            [key(e) for e in entries],
            [("tcp", "127.0.0.1", 3000, 777), ("tcp6", "::1", 3000, 777)],
        )

    def test_empty(self):
        self.assertEqual(ins.parse_ss(""), [])

    def test_duplicate_pid_in_users(self):
        line = 'tcp LISTEN 0 5 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=5,fd=6),("nginx",pid=5,fd=7))'
        self.assertEqual(len(ins.parse_ss(line)), 1)


class ProcNetParserTests(unittest.TestCase):
    def test_tcp(self):
        entries = ins.parse_proc_net(fixture("proc_net_tcp.txt"), "tcp")
        got = [(e.address, e.port, e.state, e.user, e.inode) for e in entries]
        self.assertEqual(
            got,
            [
                ("127.0.0.1", 5900, "LISTEN", "1000", "2114830"),
                ("0.0.0.0", 1337, "LISTEN", "0", "417"),
                ("192.168.1.10", 8080, "LISTEN", "1000", "556"),
            ],
        )
        self.assertTrue(all(e.proto == "tcp" for e in entries))

    def test_tcp_all_states(self):
        entries = ins.parse_proc_net(fixture("proc_net_tcp.txt"), "tcp", listening_only=False)
        self.assertEqual(len(entries), 4)
        self.assertIn("ESTABLISHED", [e.state for e in entries])

    def test_tcp6(self):
        entries = ins.parse_proc_net(fixture("proc_net_tcp6.txt"), "tcp6")
        self.assertEqual([e.address for e in entries], ["::", "::1", "2001:db8::1"])
        self.assertEqual([e.port for e in entries], [1337, 5900, 443])
        self.assertTrue(all(e.proto == "tcp6" for e in entries))

    def test_udp_skips_connected(self):
        entries = ins.parse_proc_net(fixture("proc_net_udp.txt"), "udp")
        self.assertEqual(
            [(e.address, e.port) for e in entries], [("0.0.0.0", 53162), ("224.0.0.251", 5353)]
        )
        self.assertTrue(all(e.state == "UNCONN" for e in entries))

    def test_udp6(self):
        entries = ins.parse_proc_net(fixture("proc_net_udp6.txt"), "udp6")
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0].proto, entries[0].address, entries[0].port), ("udp6", "::", 5353))

    def test_garbage(self):
        self.assertEqual(ins.parse_proc_net("garbage\n1: nope\n", "tcp"), [])

    def test_proc_status(self):
        st = ins.parse_proc_status("Name:\tnode\nState:\tS (sleeping)\nPPid:\t53\nUid:\t1000\t1000\t1000\t1000\n")
        self.assertEqual(st["Name"], "node")
        self.assertEqual(st["PPid"], "53")
        self.assertEqual(st["Uid"].split()[0], "1000")


class LsofParserTests(unittest.TestCase):
    def test_macos_tcp_field_output(self):
        entries = ins.parse_lsof(fixture("lsof_macos_tcp_F.txt"), udp=False)
        self.assertEqual(
            [key(e) for e in entries],
            [
                ("tcp", "0.0.0.0", 22, 501),
                ("tcp", "127.0.0.1", 3000, 777),
                ("tcp6", "::1", 3000, 777),
                ("tcp6", "::", 8000, 888),
                ("tcp6", "fe80:1::1", 9000, 999),
            ],
        )
        by_pid = {e.pid: e for e in entries}
        self.assertEqual(by_pid[888].process, "Python")
        self.assertEqual(by_pid[888].user, "bob")
        self.assertTrue(all(e.state == "LISTEN" for e in entries))

    def test_macos_udp_field_output(self):
        entries = ins.parse_lsof(fixture("lsof_macos_udp_F.txt"), udp=True)
        self.assertEqual(
            [key(e) for e in entries],
            [
                ("udp", "0.0.0.0", 5353, 300),
                ("udp6", "::", 5353, 300),
                ("udp", "192.168.1.10", 5004, 1234),
            ],
        )
        self.assertEqual(entries[0].user, "_mdnsresponder")

    def test_columns(self):
        entries = ins.parse_lsof_columns(fixture("lsof_macos_columns.txt"))
        self.assertEqual(
            [key(e) for e in entries],
            [
                ("tcp6", "::", 22, 1),
                ("tcp", "127.0.0.1", 3000, 777),
                ("tcp6", "::1", 3000, 777),
                ("tcp6", "::", 8000, 888),
            ],
        )

    def test_ps(self):
        procs = ins.parse_ps(fixture("ps_macos.txt"))
        self.assertEqual(procs[777].ppid, 450)
        self.assertEqual(procs[777].name, "node")
        self.assertEqual(procs[888].name, "python3")
        self.assertEqual(procs[888].user, "bob")
        chain = ins.build_ancestry(888, procs)
        self.assertEqual([p.pid for p in chain], [777, 450, 1])
        self.assertEqual([p.pid for p in ins.build_ancestry(1, procs)], [])


class WindowsParserTests(unittest.TestCase):
    def setUp(self):
        self.entries = ins.parse_netstat_ano(fixture("netstat_windows.txt"))
        self.keys = [key(e) for e in self.entries]

    def test_tcp_listening(self):
        for k in [
            ("tcp", "0.0.0.0", 135, 1100),
            ("tcp", "0.0.0.0", 3000, 4242),
            ("tcp", "127.0.0.1", 8080, 5252),
            ("tcp", "192.168.1.20", 139, 4),
        ]:
            self.assertIn(k, self.keys)

    def test_ipv6(self):
        self.assertIn(("tcp6", "::", 3000, 4242), self.keys)
        self.assertIn(("tcp6", "::1", 49664, 980), self.keys)
        self.assertIn(("udp6", "::", 5353, 2200), self.keys)
        self.assertIn(("udp6", "::1", 500, 1200), self.keys)

    def test_udp(self):
        self.assertIn(("udp", "0.0.0.0", 53, 2100), self.keys)
        self.assertIn(("udp", "127.0.0.1", 1900, 2300), self.keys)

    def test_non_listening_skipped(self):
        ports = {e.port for e in self.entries}
        self.assertNotIn(52344, ports)
        self.assertNotIn(52345, ports)
        self.assertNotIn(52346, ports)
        self.assertEqual(len(self.entries), 13)

    def test_localized_states(self):
        entries = ins.parse_netstat_ano(fixture("netstat_windows_de.txt"))
        self.assertEqual(
            [key(e) for e in entries],
            [("tcp", "0.0.0.0", 135, 1100), ("tcp", "0.0.0.0", 8080, 5252), ("tcp6", "::", 445, 4)],
        )

    def test_tasklist(self):
        procs = ins.parse_tasklist_csv(fixture("tasklist_windows.csv"))
        self.assertEqual(procs[4242].name, "node.exe")
        self.assertEqual(procs[4].name, "System")

    def test_cim(self):
        procs = ins.parse_windows_cim_csv(fixture("cim_windows.csv"))
        self.assertEqual(procs[4242].ppid, 4000)
        self.assertEqual(procs[4242].cmdline, "node  server.js")
        self.assertIn("PostgreSQL", procs[3300].cmdline)
        self.assertEqual([p.pid for p in ins.build_ancestry(4242, procs)], [4000])  # 1200 is unknown

    def test_tasklist_verbose_users(self):
        users = ins.parse_tasklist_verbose_csv(fixture("tasklist_windows_v.csv"))
        self.assertEqual(users[4242], "DESKTOP-ABC\\alice")
        self.assertEqual(users[1100], "NT AUTHORITY\\SYSTEM")
        self.assertNotIn(4, users)


class FilterTests(unittest.TestCase):
    def setUp(self):
        self.entries = ins.parse_ss(fixture("ss_linux.txt"))

    def test_parse_port_spec(self):
        self.assertEqual(ins.parse_port_spec("3000"), (3000, 3000))
        self.assertEqual(ins.parse_port_spec("8000-8099"), (8000, 8099))
        self.assertEqual(ins.parse_port_spec(" 80 "), (80, 80))

    def test_parse_port_spec_invalid(self):
        for bad in ["abc", "0", "70000", "9000-8000", "1-", "-5", "80,81", ""]:
            with self.assertRaises(ValueError, msg=bad):
                ins.parse_port_spec(bad)

    def test_single_port(self):
        got = ins.filter_entries(self.entries, ports=[(5900, 5900)])
        self.assertEqual(sorted(e.proto for e in got), ["tcp", "tcp6"])

    def test_multiple_ports(self):
        got = ins.filter_entries(self.entries, ports=[(1337, 1337), (1339, 1339)])
        self.assertEqual(sorted(e.port for e in got), [1337, 1339])

    def test_range(self):
        got = ins.filter_entries(self.entries, ports=[(1000, 2000)])
        self.assertEqual(sorted({e.port for e in got}), [1337, 1339, 1340])

    def test_range_boundaries_inclusive(self):
        got = ins.filter_entries(self.entries, ports=[(1337, 1339)])
        self.assertEqual(sorted({e.port for e in got}), [1337, 1339])

    def test_proto(self):
        tcp = ins.filter_entries(self.entries, proto="tcp")
        self.assertTrue(tcp and all(e.transport == "tcp" for e in tcp))
        udp = ins.filter_entries(self.entries, proto="udp")
        self.assertTrue(udp and all(e.transport == "udp" for e in udp))
        tcp6 = ins.filter_entries(self.entries, proto="tcp6")
        self.assertTrue(tcp6 and all(e.proto == "tcp6" for e in tcp6))

    def test_name(self):
        got = ins.filter_entries(self.entries, name="NGINX")
        self.assertEqual(sorted(e.port for e in got), [80, 443])
        for e in got:
            e.cmdline = "/usr/sbin/nginx -g daemon off;"
        self.assertEqual(len(ins.filter_entries(got, name="daemon off")), 2)
        self.assertEqual(ins.filter_entries(self.entries, name="does-not-exist"), [])

    def test_user(self):
        for e in self.entries:
            e.user = "root" if e.port in (22, 80, 443) else "alice"
        got = ins.filter_entries(self.entries, user="root")
        self.assertEqual(sorted({e.port for e in got}), [22, 80, 443])
        for e in self.entries:
            e.user = "DESKTOP\\Alice"
        self.assertTrue(ins.filter_entries(self.entries, user="alice"))

    def test_combined(self):
        got = ins.filter_entries(self.entries, ports=[(1, 6000)], proto="udp", name="chrome")
        self.assertEqual(sorted(e.port for e in got), [5353])

    def test_sort_and_dedupe(self):
        dup = self.entries + self.entries
        self.assertEqual(len(ins.dedupe(dup)), len(ins.dedupe(self.entries)))
        ports = [e.port for e in ins.sort_entries(self.entries)]
        self.assertEqual(ports, sorted(ports))

    def test_to_dict(self):
        e = self.entries[0]
        d = e.to_dict()
        self.assertEqual(
            set(d), {"proto", "address", "port", "state", "pid", "process", "cmdline", "user", "ppid", "ancestry"}
        )
        self.assertNotIn("ancestry", e.to_dict(include_ancestry=False))


if __name__ == "__main__":
    unittest.main()
