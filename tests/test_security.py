# Copyright (C) 2026 Antonis01
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Privacy (no emails or public IPs leak), the Tailscale socket client, resource use, and
web-server hardening (Host allowlist, malformed requests, slow clients, connection cap)."""
import http.client
import io
import json
import os
import socket
import stat
import tempfile
import threading
import time
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from support import PASSWORD, DataDirTest, FakeCommands, ServerTest, app, auth, fake_status, peer

EMAIL = "secret.person@example.com"
PUBLIC = "203.0.113.7:41641"


def leaky_status():
    users = {"1": {"LoginName": EMAIL, "DisplayName": "Secret Person"},
             "2": {"LoginName": "other@example.com", "DisplayName": "other@example.com"}}
    return fake_status([peer("K1", 1, cur_addr=PUBLIC), peer("K2", 2, name="laptop")], users)


class DisplayNameTest(DataDirTest):
    def test_display_name_preferred(self):
        self.assertEqual(app.display_name({"LoginName": EMAIL, "DisplayName": "Secret Person"}), "Secret Person")

    def test_email_shaped_names_are_masked(self):
        self.assertEqual(app.display_name({"LoginName": EMAIL, "DisplayName": EMAIL}), "se…")
        self.assertEqual(app.display_name({"LoginName": EMAIL}), "se…")
        self.assertEqual(app.display_name({}), "Unknown user")

    def test_show_emails_opt_in(self):
        with mock.patch.object(app, "SHOW_EMAILS", True):
            self.assertEqual(app.display_name({"LoginName": EMAIL, "DisplayName": "Secret Person"}), EMAIL)


class NoLeaksTest(DataDirTest):
    def setUp(self):
        super().setUp()
        self.fake = FakeCommands(leaky_status())
        self.fake.patch(self)

    def test_snapshot_has_no_emails_or_public_ips(self):
        app.sample({})
        body = app.latest_body.decode()
        for secret in (EMAIL, "other@example.com", "@example.com", "203.0.113.7"):
            self.assertNotIn(secret, body)
        self.assertIn("Secret Person", body)

    def test_stats_file_has_no_emails_or_public_ips_and_is_private(self):
        app.sample({})
        app.save_stats()
        text = app.STATS_FILE.read_text()
        self.assertNotIn("@", text)
        self.assertNotIn("203.0.113.7", text)
        self.assertEqual(stat.S_IMODE(os.stat(app.STATS_FILE).st_mode), 0o600)

    def test_old_stats_with_emails_are_cleaned_on_load(self):
        app.STATS_FILE.write_text(json.dumps({"devices": {"K1": {"user": EMAIL, "rx": 5, "tx": 0, "raw_rx": 0,
                                                                  "raw_tx": 0, "last_handshake": None,
                                                                  "since": "2026-01-01T00:00:00Z"}}}))
        with redirect_stdout(io.StringIO()):
            app.load_stats()
        app.sample({})
        app.save_stats(force=True)
        self.assertNotIn(EMAIL, app.STATS_FILE.read_text())
        self.assertEqual(app.stats["K1"]["uid"], "1")

    def test_opt_in_shows_them(self):
        with mock.patch.multiple(app, SHOW_EMAILS=True, SHOW_PUBLIC_IPS=True):
            app.sample({})
        self.assertIn(EMAIL, app.latest_body.decode())
        self.assertIn(PUBLIC, app.latest_body.decode())

    def test_error_details_go_to_the_log_once_not_to_the_browser(self):
        self.fake.status_error = f"dial unix /var/run/tailscale/tailscaled.sock: {EMAIL}"
        out = io.StringIO()
        with redirect_stdout(out):
            app.sample({})
            app.sample({})
        self.assertNotIn(EMAIL, app.latest_body.decode())
        self.assertNotIn("tailscaled.sock", app.latest_body.decode())
        self.assertEqual(out.getvalue().count("couldn't read Tailscale status"), 1)

        self.fake.status_error = None
        with redirect_stdout(io.StringIO()):
            app.sample({})                        # recovered: the next failure is logged again
        self.assertIsNone(app._logged["tailscale"])


class LogPrivacyTest(ServerTest):
    def test_account_names_are_never_logged(self):
        out = io.StringIO()
        with redirect_stdout(out):
            app.bootstrap()
            self.request("POST", "/setup", form={"code": app.setup_code, "username": EMAIL,
                                                 "password": PASSWORD, "confirm": PASSWORD})
        self.assertEqual(auth.list_users(), [EMAIL])
        self.assertNotIn(EMAIL, out.getvalue())

        auth.users = {}
        out = io.StringIO()
        with mock.patch.multiple(app, BOOT_USERNAME=EMAIL, BOOT_PASSWORD=PASSWORD), redirect_stdout(out):
            app.bootstrap()
        self.assertNotIn(EMAIL, out.getvalue())


class FakeLocalAPI(BaseHTTPRequestHandler):
    """A tiny stand-in for tailscaled's local API on a unix socket."""
    status, body, seen = 200, b"{}", []

    def do_GET(self):
        FakeLocalAPI.seen.append((self.path, self.headers.get("Host"), self.headers.get("Sec-Tailscale")))
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):
        pass


class UnixHTTPServer(HTTPServer):
    address_family = socket.AF_UNIX

    def server_bind(self):
        self.socket.bind(self.server_address)

    def get_request(self):
        conn, _ = self.socket.accept()
        return conn, ("local", 0)


class TailscaleSocketTest(DataDirTest):
    def setUp(self):
        super().setUp()
        # short path: unix socket paths are limited to ~100 characters
        sock_dir = tempfile.mkdtemp(prefix="ts-", dir="/tmp")
        self.addCleanup(os.rmdir, sock_dir)
        path = os.path.join(sock_dir, "s")
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        self.server = UnixHTTPServer(path, FakeLocalAPI)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self._patch(app, "TS_SOCKET", path)
        FakeLocalAPI.status, FakeLocalAPI.body, FakeLocalAPI.seen = 200, json.dumps(leaky_status()).encode(), []

    def test_reads_status_from_local_api(self):
        status = app.tailscale_status()
        self.assertIn("K1", status["Peer"])
        self.assertEqual(FakeLocalAPI.seen, [("/localapi/v0/status", "local-tailscaled.sock", "localapi")])

    def test_error_status(self):
        FakeLocalAPI.status = 403
        with self.assertRaisesRegex(RuntimeError, "403"):
            app.tailscale_status()

    def test_oversized_response_is_refused(self):
        with mock.patch.object(app, "MAX_STATUS_BYTES", 10):
            with self.assertRaisesRegex(RuntimeError, "too large"):
                app.tailscale_status()

    def test_missing_socket(self):
        with mock.patch.object(app, "TS_SOCKET", "/nonexistent/tailscaled.sock"):
            with self.assertRaises(OSError):
                app.tailscale_status()


class ResourceTest(DataDirTest):
    def setUp(self):
        super().setUp()
        self.fake = FakeCommands(fake_status([peer()]))
        self.fake.patch(self)

    def test_connection_table_is_only_read_while_someone_watches(self):
        app.sample({})
        self.assertEqual(self.fake.conntrack_calls, 0)
        app.note_viewer()
        app.sample({})
        self.assertEqual(self.fake.conntrack_calls, 2)          # ipv4 + ipv6

    def test_idle_snapshot_has_no_mode(self):
        app.sample({})
        self.assertIsNone(json.loads(app.latest_body)["peers"][0]["mode"])

    def test_viewer_arriving_wakes_the_sampler_once(self):
        app.wake.clear()
        app.note_viewer()
        self.assertTrue(app.wake.is_set())
        app.wake.clear()
        app.note_viewer()                                        # already watched: no extra sample
        self.assertFalse(app.wake.is_set())

    def test_viewer_times_out(self):
        app.note_viewer()
        self.assertTrue(app.watched())
        with mock.patch.object(app.time, "monotonic", return_value=time.monotonic() + app.VIEWER_TIMEOUT + 1):
            self.assertFalse(app.watched())

    def test_stats_file_not_rewritten_when_nothing_changed(self):
        app.update_stats("K", "1", "phone", 100, 0, None)
        app.save_stats()
        self.assertFalse(app.stats_dirty)
        app.update_stats("K", "1", "phone", 100, 0, None)
        self.assertFalse(app.stats_dirty)
        app.update_stats("K", "1", "phone", 101, 0, None)
        self.assertTrue(app.stats_dirty)


class HardeningTest(ServerTest):
    def raw(self, data, read=True):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(s.close)
        s.sendall(data)
        return s.recv(65536).decode("latin-1") if read else s

    def test_unknown_host_is_refused(self):
        with mock.patch.object(app, "ALLOWED_HOSTS", {"192.168.1.10:8095"}):
            resp, _ = self.request("GET", "/login", headers={"Host": "evil.example"})
            self.assertEqual(resp.status, 421)
            resp, _ = self.request("POST", "/login", form={"username": "a", "password": "b"},
                                   headers={"Host": "evil.example"})
            self.assertEqual(resp.status, 421)
            resp, _ = self.request("GET", "/login", headers={"Host": "192.168.1.10:8095"})
            self.assertNotEqual(resp.status, 421)
            for path in ["/auth.css", "/manifest.webmanifest", "/icon.svg"]:   # public files too
                self.assertEqual(self.request("GET", path, headers={"Host": "evil.example"})[0].status, 421)

    def test_default_allowed_hosts(self):
        with mock.patch.multiple(app, BIND="192.168.1.10", PORT=8095):
            self.assertEqual(app.default_hosts(), "192.168.1.10:8095")
        with mock.patch.multiple(app, BIND="0.0.0.0", PORT=8095):
            self.assertEqual(app.default_hosts(), "")

    def test_bad_content_length_is_refused_not_crashed(self):
        self.make_user()
        for value in ["abc", "-5", "999999999"]:
            reply = self.raw(f"POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                             f"Content-Length: {value}\r\n\r\n".encode())
            self.assertTrue(reply.startswith("HTTP/1.0 400"), (value, reply[:40]))

    def test_bad_content_length_on_api(self):
        self.make_user()
        cookie, csrf = self.sign_in()
        reply = self.raw(f"POST /api/reset HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n"
                         f"Content-Type: application/json\r\nContent-Length: nope\r\n\r\n".encode())
        self.assertTrue(reply.startswith("HTTP/1.0 413"), reply[:40])

    def test_too_many_form_fields(self):
        self.make_user()
        cookie, csrf = self.sign_in()
        form = {f"f{i}": "x" for i in range(50)}
        form["csrf"] = csrf
        resp, _ = self.request("POST", "/logout", form=form, cookie=cookie)
        self.assertGreaterEqual(resp.status, 400)

    def test_garbage_cookie_header(self):
        resp, _ = self.request("GET", "/login", headers={"Cookie": '"; \x01=\x02; ;;'})
        self.assertIn(resp.status, (200, 303))

    def test_slow_client_is_disconnected(self):
        with mock.patch.object(app.Handler, "timeout", 0.2):
            s = self.raw(b"GET /login HTTP/1.1\r\nHost: x\r\n", read=False)      # never finishes
            s.settimeout(3)
            start = time.monotonic()
            self.assertEqual(s.recv(100), b"")                               # server hung up
            self.assertLess(time.monotonic() - start, 2)

    def test_connection_cap(self):
        self.server.slots = threading.BoundedSemaphore(1)
        with mock.patch.object(app.Handler, "timeout", 1):
            hog = self.raw(b"GET /login HTTP/1.1\r\n", read=False)        # holds the only slot
            time.sleep(0.1)
            extra = socket.create_connection(("127.0.0.1", self.port), timeout=3)
            self.addCleanup(extra.close)
            extra.sendall(b"GET /login HTTP/1.1\r\nHost: x\r\n\r\n")
            self.assertEqual(extra.recv(100), b"")                          # dropped, no thread
            hog.close()
            time.sleep(1.2)                                                  # slot comes back
            resp, _ = self.request("GET", "/login")
            self.assertIn(resp.status, (200, 303))

    def test_status_poll_marks_a_viewer(self):
        self.make_user()
        cookie, _ = self.sign_in()
        self.assertFalse(app.watched())
        self.request("GET", "/api/status", cookie=cookie)
        self.assertTrue(app.watched())

    def test_one_request_per_connection(self):
        self.make_user()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request("GET", "/login")
        resp = conn.getresponse()
        resp.read()
        self.assertTrue(resp.will_close)


class ReverseProxyTest(ServerTest):
    """tsmon behind a reverse proxy, reached as https://tsmon.example.lan."""

    def setUp(self):
        super().setUp()
        self.make_user()
        self._patch(app, "ALLOWED_HOSTS", {"192.168.1.10:8095", "tsmon.example.lan"})

    def login(self, origin, host):
        out = io.StringIO()
        with redirect_stdout(out):
            resp, _ = self.request("POST", "/login", form={"username": "alice", "password": PASSWORD},
                                   headers={"Origin": origin, "Host": host})
        return resp.status, out.getvalue()

    def test_forms_work_through_the_proxy(self):
        for origin, host in [
            ("https://tsmon.example.lan", "tsmon.example.lan"),          # proxy passes the browser's Host
            ("https://tsmon.example.lan", "tsmon.example.lan:443"),      # ... with the port added
            ("https://tsmon.example.lan", "192.168.1.10:8095"),    # proxy sends its upstream address
            ("http://tsmon.example.lan", "tsmon.example.lan"),
            ("https://Tsmon.Example.Lan.", "TSMON.EXAMPLE.LAN"),
            ("http://192.168.1.10:8095", "192.168.1.10:8095"),  # direct, no proxy
        ]:
            self.assertEqual(self.login(origin, host)[0], 303, (origin, host))

    def test_other_sites_are_still_refused_and_logged(self):
        for origin in ["https://evil.example", "https://tsmon.example.lan.evil.example", "null",
                       "https://evil.example/tsmon.example.lan", "file://", "tsmon.example.lan"]:
            status, log = self.login(origin, "tsmon.example.lan")
            self.assertEqual(status, 403, origin)
        self.assertIn("refused a form from Origin", log)

    def test_without_allowlist_origin_must_match_host(self):
        app.ALLOWED_HOSTS = set()
        self.assertEqual(self.login("https://tsmon.example.lan", "tsmon.example.lan:443")[0], 303)
        self.assertEqual(self.login("https://evil.example", "tsmon.example.lan")[0], 403)

    def test_host_names_are_normalised(self):
        self.assertEqual(app.norm_host(" Tsmon.Example.Lan.:443 "), "tsmon.example.lan")
        self.assertEqual(app.norm_host("tsmon.example.lan:80"), "tsmon.example.lan")
        self.assertEqual(app.norm_host("192.168.1.10:8095"), "192.168.1.10:8095")


class ReferrerPolicyTest(ServerTest):
    """Regression: with "Referrer-Policy: no-referrer" browsers send "Origin: null" when a
    page submits a form to its own site (Fetch standard, "serializing a request origin"),
    so every form was refused as cross-site. The policy must let our own origin through."""

    # policies under which a same-origin form POST still carries the real Origin
    SENDS_ORIGIN = {"same-origin", "origin", "strict-origin", "origin-when-cross-origin",
                    "strict-origin-when-cross-origin", "no-referrer-when-downgrade", "unsafe-url"}
    # policies that also send nothing at all to other sites
    PRIVATE = {"same-origin"}

    def test_every_page_lets_our_own_forms_through_and_tells_other_sites_nothing(self):
        self.make_user()
        cookie, _ = self.sign_in()
        for path in ["/login", "/", "/account", "/api/status", "/auth.css", "/manifest.webmanifest", "/icon.svg"]:
            resp, _ = self.request("GET", path, cookie=cookie)
            policy = resp.getheader("Referrer-Policy")
            self.assertIn(policy, self.SENDS_ORIGIN, path)
            self.assertIn(policy, self.PRIVATE, path)

    def test_null_origin_is_still_refused(self):
        # sandboxed frames and some privacy tools send "null": it can't prove where a form came from
        self.make_user()
        self._patch(app, "_logged", {})            # the warning is logged once per message
        out = io.StringIO()
        with redirect_stdout(out):                 # keep the expected warning out of the test output
            resp, _ = self.request("POST", "/login", form={"username": "alice", "password": PASSWORD},
                                   headers={"Origin": "null"})
        self.assertEqual(resp.status, 403)
        self.assertIn("refused a form from Origin 'null'", out.getvalue())
