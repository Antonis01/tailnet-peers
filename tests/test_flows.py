# Copyright (C) 2026 Antonis01
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parsing of conntrack lines and Tailscale status: which traffic counts as live, and where it goes."""
import unittest

from support import app


def line(proto, timeout, state="", src="100.64.0.2", dst="192.168.1.10", dport="22", extra="", family=True):
    num = {"tcp": 6, "udp": 17, "icmp": 1}.get(proto, 0)
    prefix = "ipv4     2 " if family else ""
    port = f" sport=50000 dport={dport}" if dport else ""
    reply = f"src={dst} dst={src}" + (f" sport={dport} dport=50000" if dport else "")
    return f"{prefix}{proto}      {num} {timeout} {state} src={src} dst={dst}{port} {reply} {extra} mark=0 use=1"


class ParseFlowTest(unittest.TestCase):
    def test_tcp_established_with_recent_packet_is_live(self):
        flow = app.parse_flow(line("tcp", app.TCP_EST - 5, "ESTABLISHED", extra="[ASSURED]"))
        self.assertEqual(flow, ("tcp", "100.64.0.2", "192.168.1.10", "22"))

    def test_tcp_established_but_quiet_is_not_live(self):
        quiet = app.TCP_EST - app.LIVE_WINDOW - 100
        self.assertIsNone(app.parse_flow(line("tcp", quiet, "ESTABLISHED")))

    def test_tcp_connecting_is_live_and_closing_is_not(self):
        self.assertIsNotNone(app.parse_flow(line("tcp", 100, "SYN_SENT")))
        self.assertIsNone(app.parse_flow(line("tcp", 100, "TIME_WAIT")))
        self.assertIsNone(app.parse_flow(line("tcp", 100, "FIN_WAIT")))

    def test_udp_uses_stream_timeout_when_assured(self):
        self.assertIsNotNone(app.parse_flow(line("udp", app.UDP_STREAM - 1, extra="[ASSURED]", dport="53")))
        self.assertIsNotNone(app.parse_flow(line("udp", app.UDP - 1, dport="53")))
        quiet = app.UDP_STREAM - app.LIVE_WINDOW - 1
        self.assertIsNone(app.parse_flow(line("udp", quiet, extra="[ASSURED]", dport="53")))

    def test_line_without_family_prefix(self):
        flow = app.parse_flow(line("tcp", app.TCP_EST, "ESTABLISHED", family=False))
        self.assertEqual(flow[0], "tcp")

    def test_icmp_has_no_port(self):
        flow = app.parse_flow(line("icmp", app.ICMP, dport=None))
        self.assertEqual(flow, ("icmp", "100.64.0.2", "192.168.1.10", None))

    def test_uses_original_direction_not_reply(self):
        _, src, dst, _ = app.parse_flow(line("tcp", app.TCP_EST, "ESTABLISHED", src="100.64.0.9", dst="1.1.1.1"))
        self.assertEqual((src, dst), ("100.64.0.9", "1.1.1.1"))

    def test_garbage_is_ignored(self):
        for bad in ["", "conntrack v1.4.8 (conntrack-tools): 3 flow entries have been shown.",
                    "tcp 6 notanumber ESTABLISHED src=1.2.3.4", "tcp 6 100 SYN_SENT sport=1"]:
            self.assertIsNone(app.parse_flow(bad), bad)


class HelpersTest(unittest.TestCase):
    def test_is_internet(self):
        for ip in ["1.1.1.1", "8.8.8.8", "192.168.1.1", "2606:4700::1111"]:
            self.assertTrue(app.is_internet(ip), ip)
        for ip in ["100.64.0.5", "100.127.255.1", "fd7a:115c:a1e0::5", "224.0.0.251",
                   "169.254.1.1", "fe80::1", "255.255.255.255", "not-an-ip"]:
            self.assertFalse(app.is_internet(ip), ip)

    def test_port_key_sorts_numerically_then_portless_first(self):
        ports = ["tcp/443", "udp/53", "tcp/22", "icmp", "tcp/8080"]
        self.assertEqual(sorted(ports, key=app.port_key), ["icmp", "tcp/22", "udp/53", "tcp/443", "tcp/8080"])

    def test_clean_time(self):
        self.assertEqual(app.clean_time("2026-12-08T10:00:00.123456789Z"), "2026-12-08T10:00:00Z")
        self.assertEqual(app.clean_time("2026-12-08T10:00:00Z"), "2026-12-08T10:00:00Z")
        self.assertIsNone(app.clean_time("0001-01-01T00:00:00Z"))
        self.assertIsNone(app.clean_time(""))
        self.assertIsNone(app.clean_time(None))
