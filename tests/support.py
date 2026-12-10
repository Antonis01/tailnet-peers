# Copyright (C) 2026 Antonis01
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared test setup: import the app with its data files in a temporary folder."""
import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# make sure nothing touches a real /data while the modules are imported
_IMPORT_DIR = tempfile.mkdtemp(prefix="tsmon-import-")
os.environ.update(DATA_DIR=_IMPORT_DIR, STATS_FILE=f"{_IMPORT_DIR}/stats.json",
                  TSMON_PASSWORD="", COOKIE_SECURE="false")

import auth  # noqa: E402
import app   # noqa: E402

# scrypt at full cost makes every hash ~50 ms; the format is the same at lower cost
auth.N = 2 ** 10

PASSWORD = "correct horse battery"


class DataDirTest(unittest.TestCase):
    """Gives every test empty, private copies of the stats, users and sessions files."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="tsmon-test-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        for mod, attr, value in [
            (auth, "DATA_DIR", self.dir),
            (auth, "USERS_FILE", self.dir / "users.json"),
            (auth, "SESSIONS_FILE", self.dir / "sessions.json"),
            (app, "STATS_FILE", self.dir / "stats.json"),
        ]:
            self._patch(mod, attr, value)
        auth.users, auth.sessions, auth.fails = {}, {}, {}
        app.stats, app.stats_dirty, app.setup_code = {}, False, None
        self._patch(app, "last_viewed", 0.0)
        self._patch(app, "_logged", {})
        self._patch(app, "SHOW_EMAILS", False)
        self._patch(app, "SHOW_PUBLIC_IPS", False)

    def _patch(self, mod, attr, value):
        old = getattr(mod, attr)
        setattr(mod, attr, value)
        self.addCleanup(setattr, mod, attr, old)


def fake_status(peers=(), users=None, self_ips=("100.64.0.1",)):
    """A `tailscale status --json` document. Each peer is a dict of Tailscale's own fields."""
    return {
        "Self": {"TailscaleIPs": list(self_ips)},
        "User": users or {"1": {"LoginName": "alice@example.com", "DisplayName": "Alice Smith"}},
        "Peer": {p.get("PublicKey", f"k{i}"): p for i, p in enumerate(peers)},
    }


def peer(key="K1", user_id=1, name="phone", ip="100.64.0.2", rx=0, tx=0,
         handshake="2026-12-08T10:00:00.123456Z", active=False, cur_addr="", relay="fra"):
    return {"PublicKey": key, "UserID": user_id, "DNSName": f"{name}.tail1234.ts.net.",
            "TailscaleIPs": [ip, "fd7a:115c:a1e0::2"], "RxBytes": rx, "TxBytes": tx,
            "LastHandshake": handshake, "Active": active, "CurAddr": cur_addr, "Relay": relay}


class FakeCommands:
    """Stands in for app.run (conntrack -L) and app.tailscale_status (the local API)."""

    def __init__(self, status=None, conntrack="", conntrack_error=None, status_error=None):
        self.status = status or fake_status()
        self.conntrack = conntrack
        self.conntrack_error = conntrack_error
        self.status_error = status_error

        self.conntrack_calls = 0

    def __call__(self, cmd):
        assert cmd[0] == "conntrack", cmd
        self.conntrack_calls += 1
        if self.conntrack_error:
            raise RuntimeError(self.conntrack_error)
        return self.conntrack if cmd[-1] == "ipv4" else ""

    def tailscale_status(self):
        if self.status_error:
            raise RuntimeError(self.status_error)
        return json.loads(json.dumps(self.status))      # a fresh copy, like a real response

    def patch(self, test):
        """Install this fake on `app` for the rest of `test`."""
        test._patch(app, "run", self)
        test._patch(app, "tailscale_status", self.tailscale_status)


class ServerTest(DataDirTest):
    """Runs the real HTTP handler on a random local port."""

    def setUp(self):
        super().setUp()
        self.server = app.Server(("127.0.0.1", 0), app.Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self._patch(app, "latest", {"updated": None, "error": None, "flows_error": None, "peers": []})
        self._patch(app, "latest_body", b'{"peers":[]}')
        self._patch(app, "ALLOWED_HOSTS", set())
        # the deliberate 1 s pause after a wrong password would make the suite slow
        self._patch(app, "penalty", lambda: None)

    def request(self, method, path, form=None, json_body=None, cookie=None, headers=None, follow=False):
        """One HTTP request. follow=True also loads the page a 303 redirect points to,
        like a browser, and returns that page (with the redirect kept on .redirect)."""
        resp, body = self._request(method, path, form, json_body, cookie, headers)
        if follow and resp.status == 303:
            first = resp
            resp, body = self._request("GET", resp.getheader("Location"), None, None,
                                       self.cookie_of(resp) or cookie, None)
            resp.redirect = first
        return resp, body

    def _request(self, method, path, form, json_body, cookie, headers):
        h = dict(headers or {})
        body = None
        if cookie:
            h["Cookie"] = cookie
        if form is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(form)
        elif json_body is not None:
            h.setdefault("Content-Type", "application/json")
            body = json.dumps(json_body)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request(method, path, body, h)
        resp = conn.getresponse()
        return resp, resp.read().decode()

    @staticmethod
    def cookie_of(resp):
        value = resp.getheader("Set-Cookie")
        return value.split(";")[0] if value else None

    def make_user(self, name="alice", pw=PASSWORD):
        self.assertIsNone(auth.create_user(name, pw))

    def sign_in(self, name="alice", pw=PASSWORD):
        resp, _ = self.request("POST", "/login", form={"username": name, "password": pw})
        self.assertEqual(resp.status, 303)
        cookie = self.cookie_of(resp)
        _, body = self.request("GET", "/", cookie=cookie)
        csrf = re.search(r'name="csrf" content="([^"]+)"', body).group(1)
        return cookie, csrf
