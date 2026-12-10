# Copyright (C) 2026 Antonis01
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Passwords must never come back out: not in a URL, a redirect, a page, a header,
the log, a crash report, or a file on disk, whatever goes wrong.

Every test submits a unique marker string as the password (and sometimes in other
fields) and then searches everything the server produced for it."""
import contextlib
import io
import re
import sys
from pathlib import Path
from unittest import mock

from support import PASSWORD, ROOT, ServerTest, app, auth

SECRET = "Zq9-LEAK-CANARY-pw-7731"


class LeakTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.out = io.StringIO()
        # the server thread prints and reports crashes through sys.stdout / sys.stderr
        self.enterContext(contextlib.redirect_stdout(self.out))
        self.enterContext(contextlib.redirect_stderr(self.out))
        self.seen = []                     # every status line, header and body we got back

    def request(self, method, path, **kw):
        resp, body = super().request(method, path, **kw)
        self.seen.append(f"{resp.status} {resp.reason}\n{resp.headers}\n{body}")
        return resp, body

    def assertNoLeak(self, secret=SECRET):
        everything = "\n".join(self.seen) + self.out.getvalue()
        for f in self.dir.iterdir():
            everything += f.read_text(errors="replace")
        self.assertNotIn(secret, everything)
        # a URL-encoded copy would leak just the same
        self.assertNotIn(secret.replace("-", "%2D"), everything)

    def assertNoQueryString(self, resp):
        location = resp.getheader("Location") or ""
        self.assertNotIn(SECRET, location)
        self.assertNotRegex(location, r"(?i)pass|pw=|confirm=|current=")


class LoginLeakTest(LeakTest):
    def test_wrong_password(self):
        self.make_user()
        resp, _ = self.request("POST", "/login", form={"username": "alice", "password": SECRET})
        self.assertNoQueryString(resp)
        self.assertNoLeak()

    def test_password_typed_into_the_username_field(self):
        # a common slip: the username field gets the password
        self.make_user()
        resp, _ = self.request("POST", "/login", form={"username": SECRET, "password": SECRET})
        self.assertNoQueryString(resp)
        self.assertNoLeak()

    def test_lockout_page(self):
        self.make_user()
        for _ in range(auth.ADDR_MAX_FAILS + 1):
            self.request("POST", "/login", form={"username": SECRET, "password": SECRET})
        self.assertNoLeak()

    def test_successful_login(self):
        self.make_user(pw=SECRET)
        resp, _ = self.request("POST", "/login", form={"username": "alice", "password": SECRET})
        self.assertNoQueryString(resp)
        self.request("GET", resp.getheader("Location"), cookie=self.cookie_of(resp))
        self.assertNoLeak()

    def test_too_long_password(self):
        self.make_user()
        long_secret = SECRET * 100
        self.request("POST", "/login", form={"username": "alice", "password": long_secret})
        self.assertNoLeak()

    def test_cross_site_and_unknown_host(self):
        self.make_user()
        self.request("POST", "/login", form={"username": "alice", "password": SECRET},
                     headers={"Origin": "http://evil.example"})
        with mock.patch.object(app, "ALLOWED_HOSTS", {"good:1"}):
            self.request("POST", "/login", form={"username": "alice", "password": SECRET},
                         headers={"Host": "evil.example"})
        self.assertNoLeak()

    def test_credentials_in_the_url_are_ignored(self):
        # someone (or a broken form) putting them in the query string must not sign in or echo
        self.make_user(pw=SECRET)
        for method in ("GET", "POST"):
            resp, _ = self.request(method, f"/login?username=alice&password={SECRET}",
                                   form={} if method == "POST" else None)
            self.assertIsNone(self.cookie_of(resp))
        self.assertNoLeak()


class SetupLeakTest(LeakTest):
    def setUp(self):
        super().setUp()
        app.bootstrap()

    def form(self, **over):
        f = {"code": app.setup_code, "username": "alice", "password": SECRET, "confirm": SECRET}
        f.update(over)
        return f

    def test_every_setup_error(self):
        for over in [{"code": "wrong"}, {"confirm": SECRET + "x"}, {"username": "bad name"},
                     {"password": "short", "confirm": "short"}]:
            resp, _ = self.request("POST", "/setup", form=self.form(**over))
            self.assertNoQueryString(resp)
        self.assertNoLeak()

    def test_successful_setup(self):
        resp, _ = self.request("POST", "/setup", form=self.form())
        self.assertNoQueryString(resp)
        self.assertNoLeak()


class AccountLeakTest(LeakTest):
    def setUp(self):
        super().setUp()
        self.make_user()
        self.cookie, self.csrf = self.sign_in()

    def post(self, path, **form):
        form.setdefault("csrf", self.csrf)
        resp, body = self.request("POST", path, form=form, cookie=self.cookie)
        self.assertNoQueryString(resp)
        return resp, body

    def test_change_password_errors(self):
        self.post("/account/password", current=SECRET, password="new password 12", confirm="new password 12")
        self.post("/account/password", current=PASSWORD, password=SECRET, confirm=SECRET + "x")
        self.post("/account/password", current=PASSWORD, password="short", confirm="short")
        self.post("/account/password", current=PASSWORD, password=SECRET, confirm=SECRET, csrf="forged")
        self.assertNoLeak()

    def test_change_password_success(self):
        self.post("/account/password", current=PASSWORD, password=SECRET, confirm=SECRET)
        self.request("GET", "/account", cookie=self.cookie)
        self.assertTrue(auth.verify("alice", SECRET))
        self.assertNoLeak()

    def test_add_user_errors_and_success(self):
        self.post("/account/users/add", username="bob", password=SECRET, confirm=SECRET + "x")
        self.post("/account/users/add", username="bad name", password=SECRET, confirm=SECRET)
        self.post("/account/users/add", username="alice", password=SECRET, confirm=SECRET)
        self.post("/account/users/add", username="bob", password=SECRET, confirm=SECRET)
        self.request("GET", "/account", cookie=self.cookie)
        self.assertTrue(auth.verify("bob", SECRET))
        self.assertNoLeak()


class CrashLeakTest(LeakTest):
    def test_unexpected_error_in_a_handler_reveals_nothing(self):
        self.make_user()

        def boom(*args):
            raise RuntimeError(f"something broke while checking {args!r}")

        with mock.patch.object(auth, "verify", boom):
            resp, body = self.request("POST", "/login", form={"username": "alice", "password": SECRET})
        self.assertEqual(resp.status, 500)
        self.assertNotIn("Traceback", body)
        self.assertNoLeak()
        self.assertIn("RuntimeError", self.out.getvalue())      # the log still says what kind of error

    def test_env_password_problem_is_logged_without_the_password(self):
        with mock.patch.multiple(app, BOOT_USERNAME="admin", BOOT_PASSWORD="short-" + SECRET[:4]):
            app.bootstrap()
        self.assertNotIn("short-" + SECRET[:4], self.out.getvalue())


class TemplateTest(LeakTest):
    def test_every_form_posts(self):
        # a form without method="post" would send its fields, passwords included, in the URL
        for page in ROOT.glob("*.html"):
            for form in re.findall(r"<form\b[^>]*>", page.read_text()):
                self.assertRegex(form, r'method="post"', f"{page.name}: {form}")

    def test_no_page_fills_a_password_back_in(self):
        for page in ROOT.glob("*.html"):
            for field in re.findall(r'<input\b[^>]*type="password"[^>]*>', page.read_text()):
                self.assertNotIn("value=", field, f"{page.name}: {field}")

    def test_pages_are_never_cached_or_sent_as_referrer(self):
        self.make_user()
        resp, _ = self.request("POST", "/login", form={"username": "alice", "password": SECRET})
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        # never "no-referrer": browsers then send "Origin: null" on our own forms (see
        # ReferrerPolicyTest); "same-origin" still sends nothing to other sites
        self.assertEqual(resp.getheader("Referrer-Policy"), "same-origin")


class RedirectAfterPostTest(LeakTest):
    """Every form answers with a redirect, so Back/Reload never re-sends a password."""

    def test_every_form_post_answers_with_a_redirect(self):
        self.make_user()
        cookie, csrf = self.sign_in()
        posts = [
            ("/login", {"username": "alice", "password": SECRET}, None),
            ("/account/password", {"csrf": csrf, "current": SECRET, "password": "x", "confirm": "x"}, cookie),
            ("/account/password", {"csrf": csrf, "current": PASSWORD, "password": SECRET, "confirm": "no"}, cookie),
            ("/account/users/add", {"csrf": csrf, "username": "bob", "password": SECRET, "confirm": "no"}, cookie),
            ("/account/users/delete", {"csrf": csrf, "username": "alice"}, cookie),
            ("/account/theme", {"csrf": csrf, "theme": SECRET}, cookie),
            ("/account/theme", {"csrf": csrf, "theme": "oled"}, cookie),
            ("/account/motion", {"csrf": csrf, "no_animations": SECRET}, cookie),
        ]
        for path, form, c in posts:
            resp, body = self.request("POST", path, form=form, cookie=c)
            self.assertEqual(resp.status, 303, path)
            self.assertEqual(body, "", path)
            location = resp.getheader("Location")
            self.assertRegex(location, r"^/(login|account|account/appearance)\?m=[\w-]+$", path)
        self.assertNoLeak()

    def test_message_is_shown_once(self):
        self.make_user()
        resp, _ = self.request("POST", "/login", form={"username": "alice", "password": SECRET})
        where = resp.getheader("Location")
        self.assertIn("Wrong username or password", self.request("GET", where)[1])
        self.assertNotIn("Wrong username or password", self.request("GET", where)[1])   # reload: gone

    def test_message_only_shows_on_its_own_page(self):
        self.make_user()
        resp, _ = self.request("POST", "/login", form={"username": "alice", "password": SECRET})
        fid = resp.getheader("Location").split("m=")[1]
        cookie, _ = self.sign_in()
        self.assertNotIn("Wrong username", self.request("GET", f"/account?m={fid}", cookie=cookie)[1])

    def test_message_expires_and_unknown_ids_show_nothing(self):
        url = app.flash("login", "hello")
        with mock.patch.object(app.time, "monotonic", return_value=app.time.monotonic() + app.FLASH_SECONDS + 1):
            self.make_user()
            self.assertNotIn("hello", self.request("GET", url)[1])
        self.assertEqual(self.request("GET", "/login?m=nope")[0].status, 200)

    def test_flood_of_messages_is_bounded(self):
        for _ in range(app.MAX_FLASHES + 5):
            app.flash("login", "x")
        self.assertLessEqual(len(app.flashes), app.MAX_FLASHES)
        self.addCleanup(app.flashes.clear)

    def test_crash_answers_500_and_the_log_has_no_message(self):
        self.make_user()
        with mock.patch.object(auth, "verify", side_effect=ValueError(SECRET)):
            resp, body = self.request("POST", "/login", form={"username": "alice", "password": SECRET})
        self.assertEqual(resp.status, 500)
        self.assertIn("internal error in POST /login: ValueError", self.out.getvalue())
        self.assertNoLeak()

    def test_last_resort_server_error_handler_logs_no_message(self):
        try:
            raise RuntimeError(SECRET)
        except RuntimeError:
            self.server.handle_error(None, ("127.0.0.1", 1))
        self.assertIn("internal error in connection: RuntimeError", self.out.getvalue())
        self.assertNoLeak()

    def test_client_hanging_up_is_not_logged_as_an_error(self):
        self.make_user()
        for err in (BrokenPipeError(), ConnectionResetError(), TimeoutError()):
            with mock.patch.object(app.Handler, "_get", side_effect=err):
                with contextlib.suppress(Exception):
                    self.request("GET", "/login")
            try:
                raise err
            except type(err):
                self.server.handle_error(None, ("127.0.0.1", 1))
        self.assertNotIn("internal error", self.out.getvalue())
