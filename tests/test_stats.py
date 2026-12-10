# Copyright (C) 2026 Antonis01
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Saved bandwidth totals and last handshake: accumulation, restarts, reset, and collect()."""
import json
from unittest import mock

from support import DataDirTest, FakeCommands, app, fake_status, peer


class UpdateStatsTest(DataDirTest):
    def update(self, rx, tx=0, handshake="2026-12-08T10:00:00Z", key="K", user="alice"):
        return app.update_stats(key, user, "phone", rx, tx, handshake)

    def test_new_device_counts_what_tailscale_already_has(self):
        rx, tx, hs, since = self.update(1000, 500)
        self.assertEqual((rx, tx, hs), (1000, 500, "2026-12-08T10:00:00Z"))
        self.assertTrue(since)

    def test_growth_is_added(self):
        self.update(1000)
        self.assertEqual(self.update(3000)[0], 3000)
        self.assertEqual(self.update(3000)[0], 3000)          # no traffic, no change

    def test_tailscale_restart_keeps_counting_from_zero(self):
        self.update(5000)
        self.assertEqual(self.update(200)[0], 5200)           # counter went down: restarted
        self.assertEqual(self.update(700)[0], 5700)

    def test_last_handshake_only_moves_forward(self):
        self.update(0, handshake="2026-12-08T10:00:00Z")
        self.assertEqual(self.update(0, handshake=None)[2], "2026-12-08T10:00:00Z")   # "never" after restart
        self.assertEqual(self.update(0, handshake="2026-12-08T09:00:00Z")[2], "2026-12-08T10:00:00Z")
        self.assertEqual(self.update(0, handshake="2026-12-08T11:00:00Z")[2], "2026-12-08T11:00:00Z")

    def test_marks_dirty(self):
        self.update(1)
        self.assertTrue(app.stats_dirty)


class ResetTest(DataDirTest):
    def test_reset_zeroes_only_that_users_devices(self):
        app.update_stats("A1", "alice", "phone", 100, 100, "2026-12-08T10:00:00Z")
        app.update_stats("A2", "alice", "laptop", 100, 100, "2026-12-08T10:00:00Z")
        app.update_stats("B1", "bob", "phone", 100, 100, "2026-12-08T10:00:00Z")

        self.assertEqual(app.reset_user("alice"), 2)
        for key in ("A1", "A2"):
            s = app.stats[key]
            self.assertEqual((s["rx"], s["tx"], s["last_handshake"]), (0, 0, None))
        self.assertEqual(app.stats["B1"]["rx"], 100)

    def test_after_reset_only_new_traffic_counts(self):
        app.update_stats("K", "alice", "phone", 1000, 0, None)
        app.reset_user("alice")
        rx, *_ = app.update_stats("K", "alice", "phone", 1300, 0, None)
        self.assertEqual(rx, 300)

    def test_after_reset_old_handshake_is_ignored_but_new_one_is_kept(self):
        with mock.patch.object(app, "now_iso", return_value="2026-12-08T12:00:00Z"):
            app.update_stats("K", "alice", "phone", 0, 0, "2026-12-08T11:00:00Z")
            app.reset_user("alice")
        self.assertIsNone(app.update_stats("K", "alice", "phone", 0, 0, "2026-12-08T11:00:00Z")[2])
        self.assertEqual(app.update_stats("K", "alice", "phone", 0, 0, "2026-12-08T12:05:00Z")[2],
                         "2026-12-08T12:05:00Z")

    def test_reset_unknown_user_changes_nothing(self):
        self.assertEqual(app.reset_user("nobody"), 0)
        self.assertFalse(app.STATS_FILE.exists())

    def test_reset_is_saved_immediately(self):
        app.update_stats("K", "alice", "phone", 100, 0, None)
        app.reset_user("alice")
        saved = json.loads(app.STATS_FILE.read_text())["devices"]["K"]
        self.assertEqual(saved["rx"], 0)


class PersistenceTest(DataDirTest):
    def test_save_and_load_round_trip(self):
        app.update_stats("K", "alice", "phone", 1234, 99, "2026-12-08T10:00:00Z")
        app.save_stats()
        app.stats = {}
        with mock.patch("builtins.print"):
            app.load_stats()
        self.assertEqual(app.stats["K"]["rx"], 1234)
        self.assertEqual(app.stats["K"]["last_handshake"], "2026-12-08T10:00:00Z")

    def test_totals_survive_restart_of_both_containers(self):
        app.update_stats("K", "alice", "phone", 5000, 0, None)
        app.save_stats()
        app.stats = {}
        with mock.patch("builtins.print"):
            app.load_stats()
        # Tailscale also restarted: its counter is back near zero
        self.assertEqual(app.update_stats("K", "alice", "phone", 300, 0, None)[0], 5300)

    def test_save_skips_when_nothing_changed(self):
        app.save_stats()
        self.assertFalse(app.STATS_FILE.exists())
        app.save_stats(force=True)
        self.assertTrue(app.STATS_FILE.exists())

    def test_missing_or_corrupt_file_starts_fresh(self):
        app.load_stats()
        self.assertEqual(app.stats, {})
        app.STATS_FILE.write_text("{not json")
        with mock.patch("builtins.print"):
            app.load_stats()
        self.assertEqual(app.stats, {})

    def test_no_temp_file_left_behind(self):
        app.update_stats("K", "alice", "phone", 1, 0, None)
        app.save_stats()
        self.assertEqual([p.name for p in self.dir.iterdir()], ["stats.json"])


class CollectTest(DataDirTest):
    def collect(self, fake, prev=None, flows=True):
        with mock.patch.object(app, "run", fake), \
             mock.patch.object(app, "tailscale_status", fake.tailscale_status):
            return app.collect({} if prev is None else prev, flows=flows)

    def test_peer_fields(self):
        fake = FakeCommands(fake_status([peer(rx=2048, tx=1024, active=True, cur_addr="1.2.3.4:41641")]))
        p = self.collect(fake)["peers"][0]
        self.assertEqual((p["uid"], p["user"]), ("1", "Alice Smith"))
        self.assertEqual(p["host"], "phone")
        self.assertEqual(p["ip"], "100.64.0.2")
        self.assertTrue(p["active"])
        self.assertEqual(p["last_handshake"], "2026-12-08T10:00:00Z")
        self.assertEqual((p["rx_total"], p["tx_total"]), (2048, 1024))
        self.assertIsNone(p["rx_now"])                        # no rate before a second sample
        self.assertEqual(p["path"], {"kind": "direct", "where": ""})   # public IP hidden by default

    def test_relay_path(self):
        p = self.collect(FakeCommands(fake_status([peer(relay="fra")])))["peers"][0]
        self.assertEqual(p["path"], {"kind": "relay", "where": "fra"})

    def test_rate_from_two_samples(self):
        prev = {}
        with mock.patch.object(app.time, "monotonic", side_effect=[100.0, 102.0]):
            self.collect(FakeCommands(fake_status([peer(rx=0)])), prev)
            p = self.collect(FakeCommands(fake_status([peer(rx=4096)])), prev)["peers"][0]
        self.assertEqual(p["rx_now"], 2048)

    def test_mode_from_connections(self):
        tcp = f"ipv4 2 tcp 6 {app.TCP_EST} ESTABLISHED src={{src}} dst={{dst}} sport=1 dport={{port}} [ASSURED]"
        conntrack = "\n".join([
            tcp.format(src="100.64.0.2", dst="192.168.1.10", port=22),   # phone -> homelab ssh
            tcp.format(src="100.64.0.3", dst="1.1.1.1", port=443),        # laptop -> internet via exit node
        ])
        status = fake_status([peer("K1", name="phone", ip="100.64.0.2"),
                              peer("K2", name="laptop", ip="100.64.0.3"),
                              peer("K3", name="tablet", ip="100.64.0.4")])
        with mock.patch.object(app, "LAN_IP", "192.168.1.10"):
            peers = {p["host"]: p for p in self.collect(FakeCommands(status, conntrack))["peers"]}
        self.assertEqual((peers["phone"]["mode"], peers["phone"]["ports"]), ("split", ["tcp/22"]))
        self.assertEqual(peers["laptop"]["mode"], "full")
        self.assertIsNone(peers["tablet"]["mode"])

    def test_conntrack_failure_still_shows_peers(self):
        self.enterContext(mock.patch("builtins.print"))
        snap = self.collect(FakeCommands(fake_status([peer()]), conntrack_error="permission denied"))
        self.assertIn("connection table", snap["flows_error"])
        self.assertNotIn("permission denied", snap["flows_error"])     # details only in the log
        self.assertEqual(len(snap["peers"]), 1)
        self.assertIsNone(snap["peers"][0]["mode"])

    def test_sorted_by_user_then_host(self):
        users = {"1": {"DisplayName": "Bob"}, "2": {"DisplayName": "Alice"}}
        status = fake_status([peer("K1", 1, "zeta"), peer("K2", 2, "beta"), peer("K3", 2, "alpha")], users)
        order = [(p["user"], p["host"]) for p in self.collect(FakeCommands(status))["peers"]]
        self.assertEqual(order, [("Alice", "alpha"), ("Alice", "beta"), ("Bob", "zeta")])

    def test_device_that_left_is_forgotten_for_rates_but_stats_kept(self):
        prev = {}
        self.collect(FakeCommands(fake_status([peer("K1", rx=500)])), prev)
        self.collect(FakeCommands(fake_status([])), prev)
        self.assertNotIn("K1", prev)
        self.assertEqual(app.stats["K1"]["rx"], 500)
