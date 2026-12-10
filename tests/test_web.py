# Copyright (C) 2026 Antonis01
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The web server: setup, sign-in, account pages, the API, and security headers."""
import io
import json
import re
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from support import PASSWORD, ServerTest, app, auth


class SetupTest(ServerTest):
    def setUp(self):
        super().setUp()
        with mock.patch("builtins.print"):
            app.bootstrap()
        self.code = app.setup_code

    def setup_form(self, follow=True, **over):
        form = {"code": self.code, "username": "alice", "password": PASSWORD, "confirm": PASSWORD}
        form.update(over)
        return self.request("POST", "/setup", form=form, follow=follow)

    def test_everything_goes_to_setup_without_accounts(self):
        self.assertTrue(self.code)
        for path in ["/", "/login", "/account", "/api/status"]:
            resp, _ = self.request("GET", path)
            self.assertEqual((resp.status, resp.getheader("Location")), (303, "/setup"), path)

    def test_wrong_code(self):
        resp, body = self.setup_form(code="00000000")
        self.assertEqual(resp.redirect.getheader("Location").split("?")[0], "/setup")
        self.assertIn("Wrong setup code", body)
        self.assertFalse(auth.has_users())

    def test_weak_password_or_bad_name(self):
        self.assertIn("at least", self.setup_form(password="short", confirm="short")[1])
        self.assertIn("match", self.setup_form(confirm=PASSWORD + "!")[1])
        self.assertIn("Usernames", self.setup_form(username="a b")[1])
        self.assertFalse(auth.has_users())

    def test_setup_creates_account_signs_in_and_closes(self):
        with mock.patch("builtins.print"):
            resp, _ = self.setup_form(follow=False)
        self.assertEqual((resp.status, resp.getheader("Location")), (303, "/"))
        cookie = self.cookie_of(resp)
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0].status, 200)
        self.assertIsNone(app.setup_code)

        resp, _ = self.request("GET", "/setup")
        self.assertEqual(resp.getheader("Location"), "/login")
        resp, _ = self.setup_form(follow=False, username="mallory")
        self.assertEqual(resp.getheader("Location"), "/login")
        self.assertEqual(auth.list_users(), ["alice"])

    def test_setup_code_guessing_is_locked_out(self):
        for _ in range(auth.ADDR_MAX_FAILS):
            self.setup_form(code="nope")
        self.assertIn("Too many wrong attempts", self.setup_form()[1])
        self.assertFalse(auth.has_users())


class BootstrapTest(ServerTest):
    def test_password_from_env_creates_first_account(self):
        with mock.patch.multiple(app, BOOT_USERNAME="admin", BOOT_PASSWORD=PASSWORD), \
             mock.patch("builtins.print"):
            app.bootstrap()
        self.assertTrue(auth.verify("admin", PASSWORD))
        self.assertIsNone(app.setup_code)

    def test_too_short_env_password_falls_back_to_setup(self):
        with mock.patch.multiple(app, BOOT_USERNAME="admin", BOOT_PASSWORD="password"), \
             mock.patch("builtins.print"):
            app.bootstrap()
        self.assertFalse(auth.has_users())
        self.assertTrue(app.setup_code)

    def test_env_password_ignored_once_accounts_exist(self):
        self.make_user()
        with mock.patch.multiple(app, BOOT_USERNAME="admin", BOOT_PASSWORD=PASSWORD), \
             mock.patch("builtins.print"):
            app.bootstrap()
        self.assertEqual(auth.list_users(), ["alice"])


class LoginTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.make_user()

    def test_signed_out_redirects(self):
        for path in ["/", "/account"]:
            resp, _ = self.request("GET", path)
            self.assertEqual(resp.getheader("Location"), "/login", path)
        self.assertEqual(self.request("GET", "/api/status")[0].status, 401)

    def test_login_page_and_css_are_public(self):
        self.assertEqual(self.request("GET", "/login")[0].status, 200)
        resp, _ = self.request("GET", "/auth.css")
        self.assertEqual(resp.getheader("Content-Type"), "text/css; charset=utf-8")

    def test_home_screen_files_are_public(self):
        # phones fetch the manifest and icons without the session cookie
        for path, ctype in [("/manifest.webmanifest", "application/manifest+json"),
                            ("/icon.svg", "image/svg+xml"), ("/icon-192.png", "image/png"),
                            ("/icon-512.png", "image/png"), ("/icon-maskable-512.png", "image/png"),
                            ("/apple-touch-icon.png", "image/png")]:
            resp, _ = self.request("HEAD", path)          # HEAD: the helper decodes bodies as text
            self.assertEqual(resp.status, 200, path)
            self.assertEqual(resp.getheader("Content-Type"), ctype, path)

    def test_manifest_icons_exist_and_pages_link_it(self):
        manifest = json.loads(app.STATIC["/manifest.webmanifest"][0])
        self.assertEqual(manifest["display"], "standalone")
        for icon in manifest["icons"]:
            self.assertIn(icon["src"], app.STATIC)
        _, body = self.request("GET", "/login")
        for tag in ['rel="manifest" href="/manifest.webmanifest"', 'rel="apple-touch-icon"',
                    'name="apple-mobile-web-app-capable" content="yes"']:
            self.assertIn(tag, body)
        csp = self.request("GET", "/login")[0].getheader("Content-Security-Policy")
        self.assertIn("manifest-src 'self'", csp)

    def test_manifest_reveals_nothing_about_the_network(self):
        text = app.STATIC["/manifest.webmanifest"][0].decode()
        for leak in ["@", "100.", "192.168.", "ts.net", "http"]:
            self.assertNotIn(leak, text)

    def test_only_known_static_files_are_served(self):
        for path in ["/static/icon.svg", "/../app.py", "/app.py", "/.env"]:
            self.assertNotEqual(self.request("GET", path)[0].status, 200, path)

    def test_wrong_password_and_unknown_user_look_the_same(self):
        a, body_a = self.request("POST", "/login", form={"username": "alice", "password": "wrong"}, follow=True)
        b, body_b = self.request("POST", "/login", form={"username": "nobody", "password": "wrong"}, follow=True)
        self.assertIn("Wrong username or password", body_a)
        self.assertEqual(body_a, body_b)
        self.assertIsNone(self.cookie_of(a.redirect))

    def test_successful_login_sets_a_strict_cookie(self):
        resp, _ = self.request("POST", "/login", form={"username": "alice", "password": PASSWORD})
        self.assertEqual(resp.getheader("Location"), "/")
        cookie = resp.getheader("Set-Cookie")
        for attr in ["HttpOnly", "SameSite=Strict", "Path=/"]:
            self.assertIn(attr, cookie)
        self.assertEqual(self.request("GET", "/login", cookie=self.cookie_of(resp))[0].getheader("Location"), "/")

    def test_each_login_gets_a_new_token_and_drops_the_old_one(self):
        first, _ = self.sign_in()
        resp, _ = self.request("POST", "/login", form={"username": "alice", "password": PASSWORD}, cookie=first)
        second = self.cookie_of(resp)
        self.assertNotEqual(first, second)
        self.assertEqual(self.request("GET", "/api/status", cookie=first)[0].status, 401)
        self.assertEqual(self.request("GET", "/api/status", cookie=second)[0].status, 200)

    def test_lockout_after_repeated_failures(self):
        for _ in range(auth.ADDR_MAX_FAILS):
            self.request("POST", "/login", form={"username": "alice", "password": "wrong"})
        resp, body = self.request("POST", "/login", form={"username": "alice", "password": PASSWORD}, follow=True)
        self.assertIn("Too many wrong attempts", body)
        self.assertIsNone(self.cookie_of(resp.redirect))

    def test_oversized_and_non_form_bodies_are_refused(self):
        resp, _ = self.request("POST", "/login", form={"username": "alice", "password": "x" * 9000})
        self.assertEqual(resp.status, 400)
        resp, _ = self.request("POST", "/login", json_body={"username": "alice", "password": PASSWORD})
        self.assertEqual(resp.status, 400)

    def test_cross_site_post_is_refused_and_logged(self):
        self._patch(app, "_logged", {})            # the warning is logged once per message
        out = io.StringIO()
        with redirect_stdout(out):                 # keep the expected warning out of the test output
            resp, _ = self.request("POST", "/login", form={"username": "alice", "password": PASSWORD},
                                   headers={"Origin": "http://evil.example"})
        self.assertEqual(resp.status, 403)
        self.assertIn("refused a form from Origin 'http://evil.example'", out.getvalue())

    def test_logout_needs_csrf_and_ends_session(self):
        cookie, csrf = self.sign_in()
        self.assertEqual(self.request("POST", "/logout", form={}, cookie=cookie)[0].status, 403)
        resp, _ = self.request("POST", "/logout", form={"csrf": csrf}, cookie=cookie)
        self.assertEqual(resp.getheader("Location"), "/login")
        self.assertIn("Max-Age=0", resp.getheader("Set-Cookie"))
        self.assertEqual(self.request("GET", "/api/status", cookie=cookie)[0].status, 401)

    def test_unknown_paths(self):
        cookie, _ = self.sign_in()
        self.assertEqual(self.request("GET", "/nope", cookie=cookie)[0].status, 404)
        self.assertEqual(self.request("POST", "/nope", form={}, cookie=cookie)[0].status, 404)


class AccountPageTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.make_user()
        self.cookie, self.csrf = self.sign_in()

    def post(self, path, **form):
        form.setdefault("csrf", self.csrf)
        return self.request("POST", path, form=form, cookie=self.cookie, follow=True)

    def test_every_account_action_needs_csrf(self):
        for path in ["/account/password", "/account/logout-all", "/account/users/add", "/account/users/delete",
                     "/account/theme", "/account/motion"]:
            self.assertEqual(self.post(path, csrf="forged")[0].status, 403, path)

    def test_change_password(self):
        other, _ = self.sign_in()
        resp, body = self.post("/account/password", current="wrong", password="new password 12",
                               confirm="new password 12")
        self.assertIn("current password is wrong", body)
        resp, body = self.post("/account/password", current=PASSWORD, password="new password 12",
                               confirm="new password 12")
        self.assertEqual((resp.status, resp.redirect.getheader("Location").split("?")[0]), (200, "/account"))
        self.assertIn("Password changed", body)
        self.assertTrue(auth.verify("alice", "new password 12"))
        self.assertEqual(self.request("GET", "/api/status", cookie=self.cookie)[0].status, 200)
        self.assertEqual(self.request("GET", "/api/status", cookie=other)[0].status, 401)

    def test_new_password_must_follow_rules(self):
        _, body = self.post("/account/password", current=PASSWORD, password="short", confirm="short")
        self.assertIn("at least", body)
        self.assertTrue(auth.verify("alice", PASSWORD))

    def test_add_and_remove_user(self):
        _, body = self.post("/account/users/add", username="bob", password=PASSWORD, confirm=PASSWORD)
        self.assertIn("Added bob", body)
        self.assertTrue(auth.verify("bob", PASSWORD))
        _, body = self.post("/account/users/add", username="bob", password=PASSWORD, confirm=PASSWORD)
        self.assertIn("taken", body)
        _, body = self.post("/account/users/delete", username="bob")
        self.assertIn("Removed bob", body)
        self.assertEqual(auth.list_users(), ["alice"])

    def test_cannot_remove_yourself(self):
        auth.create_user("bob", PASSWORD)
        _, body = self.post("/account/users/delete", username="alice")
        self.assertIn("own account", body)
        self.assertIn("alice", auth.list_users())

    def test_sign_out_everywhere(self):
        other, _ = self.sign_in()
        resp, _ = self.post("/account/logout-all")
        self.assertEqual(resp.redirect.getheader("Location"), "/login")
        for c in (self.cookie, other):
            self.assertEqual(self.request("GET", "/api/status", cookie=c)[0].status, 401)

    def test_usernames_are_escaped_and_never_treated_as_placeholders(self):
        auth.create_user("__CSRF__", PASSWORD)
        _, body = self.request("GET", "/account", cookie=self.cookie)
        self.assertIn("<span>__CSRF__</span>", body)
        self.assertNotIn("__NONCE__", body)


class ProfileMenuTest(ServerTest):
    def test_dashboard_has_a_profile_menu_with_settings_and_sign_out(self):
        self.make_user()
        cookie, csrf = self.sign_in()
        _, body = self.request("GET", "/", cookie=cookie)
        menu = body[body.index('<details class="profile"'):body.index("</details>")]
        self.assertIn('href="/account">Settings</a>', menu)
        self.assertIn('action="/logout"', menu)
        self.assertIn(f'name="csrf" value="{csrf}"', menu)
        self.assertIn("Signed in as <strong>alice</strong>", menu)


class ThemeTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.make_user()
        self.cookie, self.csrf = self.sign_in()

    def set_theme(self, theme, csrf=None):
        form = {"csrf": self.csrf if csrf is None else csrf, "theme": theme}
        return self.request("POST", "/account/theme", form=form, cookie=self.cookie, follow=True)

    def theme_of(self, body):
        return re.search(r'<html lang="en" data-theme="([^"]*)"', body).group(1)

    def test_classic_is_the_default_everywhere(self):
        self.assertEqual(self.theme_of(self.request("GET", "/", cookie=self.cookie)[1]), "classic")
        self.assertEqual(self.theme_of(self.request("GET", "/login")[1]), "classic")
        _, body = self.request("GET", "/account/appearance", cookie=self.cookie)
        self.assertIn('value="classic" checked', body)

    def test_appearance_tab_lists_every_theme(self):
        _, body = self.request("GET", "/account/appearance", cookie=self.cookie)
        for tid, (label, _, _) in app.THEMES.items():
            self.assertIn(f'value="{tid}"', body)
            self.assertIn(f'data-theme="{tid}"', body)       # the preview shows the theme's own colours
            self.assertIn(label, body)
        self.assertIn('href="/account">Account</a>', body)  # the other tab
        _, body = self.request("GET", "/account", cookie=self.cookie)
        self.assertIn('href="/account/appearance">Appearance</a>', body)

    def test_appearance_tab_needs_sign_in(self):
        resp, _ = self.request("GET", "/account/appearance")
        self.assertEqual(resp.getheader("Location"), "/login")

    def test_choosing_a_theme_applies_it_to_every_page(self):
        resp, body = self.set_theme("oled")
        self.assertEqual(resp.redirect.getheader("Location").split("?")[0], "/account/appearance")
        self.assertIn("Theme set to OLED black", body)
        self.assertIn('value="oled" checked', body)
        for path in ["/", "/account", "/account/appearance"]:
            _, page = self.request("GET", path, cookie=self.cookie)
            self.assertEqual(self.theme_of(page), "oled", path)
            self.assertIn('<meta name="theme-color" content="#000000">', page, path)
        self.assertEqual(self.theme_of(self.request("GET", "/login")[1]), "classic")   # signed out

    def test_theme_is_saved_per_user_and_survives_restart(self):
        auth.create_user("bob", PASSWORD)
        self.set_theme("gruvbox-dark")
        auth.users = {}
        auth.load()
        self.assertEqual(auth.get_theme("alice"), "gruvbox-dark")
        self.assertEqual(auth.get_theme("bob"), "classic")

    def test_unknown_theme_is_refused_and_not_echoed(self):
        for bad in ["", "neon", '"><script>alert(1)</script>', "classic ", "__CSRF__"]:
            _, body = self.set_theme(bad)
            self.assertIn("Choose one of the themes", body, bad)
            self.assertNotIn("<script>alert", body)
        self.assertEqual(auth.get_theme("alice"), "classic")

    def test_choosing_a_theme_needs_csrf(self):
        self.assertEqual(self.set_theme("oled", csrf="forged")[0].status, 403)
        self.assertEqual(auth.get_theme("alice"), "classic")

    def test_a_bad_stored_theme_falls_back_to_classic(self):
        auth.users["alice"]["theme"] = '"><script>'
        _, body = self.request("GET", "/", cookie=self.cookie)
        self.assertEqual(self.theme_of(body), "classic")

    def test_every_theme_has_css_and_the_stylesheet_is_public(self):
        css = app.STATIC["/themes.css"][0].decode()
        in_css = set(re.findall(r'\[data-theme="([^"]+)"\]', css))
        self.assertEqual(in_css, set(app.THEMES))
        resp, _ = self.request("HEAD", "/themes.css")
        self.assertEqual((resp.status, resp.getheader("Content-Type")), (200, "text/css; charset=utf-8"))


class AnimationsTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.make_user()
        self.cookie, self.csrf = self.sign_in()

    def set_motion(self, disable, csrf=None):
        form = {"csrf": self.csrf if csrf is None else csrf}
        if disable:
            form["no_animations"] = "on"
        return self.request("POST", "/account/motion", form=form, cookie=self.cookie, follow=True)

    def motion_of(self, body):
        return re.search(r'<html lang="en" data-theme="[^"]*" data-motion="([^"]*)">', body).group(1)

    def test_animations_are_on_by_default(self):
        for path in ["/", "/account", "/account/appearance"]:
            self.assertEqual(self.motion_of(self.request("GET", path, cookie=self.cookie)[1]), "on", path)
        self.assertEqual(self.motion_of(self.request("GET", "/login")[1]), "on")
        _, body = self.request("GET", "/account/appearance", cookie=self.cookie)
        self.assertIn('name="no_animations" value="on">', body)          # not checked

    def test_disabling_turns_them_off_on_every_page_and_back(self):
        resp, body = self.set_motion(True)
        self.assertEqual(resp.redirect.getheader("Location").split("?")[0], "/account/appearance")
        self.assertIn("Animations turned off", body)
        self.assertIn('name="no_animations" value="on" checked>', body)
        for path in ["/", "/account", "/account/appearance"]:
            self.assertEqual(self.motion_of(self.request("GET", path, cookie=self.cookie)[1]), "off", path)
        self.assertFalse(auth.get_animations("alice"))
        _, body = self.set_motion(False)
        self.assertIn("Animations turned on", body)
        self.assertEqual(self.motion_of(self.request("GET", "/", cookie=self.cookie)[1]), "on")

    def test_setting_is_per_user_survives_restart_and_keeps_the_theme(self):
        auth.create_user("bob", PASSWORD)
        auth.set_theme("alice", "oled")
        self.set_motion(True)
        auth.users = {}
        auth.load()
        self.assertFalse(auth.get_animations("alice"))
        self.assertTrue(auth.get_animations("bob"))
        self.assertEqual(auth.get_theme("alice"), "oled")

    def test_needs_csrf(self):
        self.assertEqual(self.set_motion(True, csrf="forged")[0].status, 403)
        self.assertTrue(auth.get_animations("alice"))

    def test_stylesheet_stops_all_motion_when_off(self):
        css = app.STATIC["/themes.css"][0].decode()
        rule = css[css.index('[data-motion="off"] *'):]
        self.assertIn("transition: none !important", rule)
        self.assertIn("animation: none !important", rule)


class LicenseNoticeTest(ServerTest):
    REPO = 'href="https://github.com/Antonis01/tsmon"'

    def pages(self):
        """Every HTML page: setup first (no accounts yet), then the rest signed in or out."""
        yield "/setup", self.request("GET", "/setup")[1]
        self.make_user()
        cookie, _ = self.sign_in()
        yield "/login", self.request("GET", "/login")[1]
        for path in ["/", "/account", "/account/appearance"]:
            yield path, self.request("GET", path, cookie=cookie)[1]

    def test_every_page_links_the_source_and_the_licence(self):
        for path, body in self.pages():
            notice = body[body.index('<p class="legal">'):]
            notice = notice[:notice.index("</p>")]
            self.assertIn(self.REPO + ' target="_blank" rel="noopener noreferrer">tsmon</a>', notice, path)
            self.assertIn("Copyright © 2026 Antonis01", notice, path)
            self.assertIn("GNU AGPL v3 or later", notice, path)
            self.assertIn("no warranty", notice, path)
            self.assertIn("SPDX-License-Identifier: AGPL-3.0-or-later", body, path)

    def test_source_url_can_point_at_a_modified_copy_but_never_at_a_script(self):
        with mock.patch.object(app, "SOURCE_URL", "https://git.example/me/tsmon?a=1&b=2"):
            body = self.request("GET", "/setup")[1]
        self.assertIn('href="https://git.example/me/tsmon?a=1&amp;b=2"', body)
        self.assertEqual(app.source_url(" https://git.example/x "), "https://git.example/x")
        for bad in [None, "", "  ", "javascript:alert(1)", "data:text/html,x", "//evil.example"]:
            self.assertEqual(app.source_url(bad), "https://github.com/Antonis01/tsmon", bad)

    def test_version_is_shown_and_matches_everywhere(self):
        root = Path(app.__file__).parent
        self.assertRegex(app.__version__, r"^\d+\.\d+\.\d+$")
        self.assertIn(f'org.opencontainers.image.version="{app.__version__}"', (root / "Dockerfile").read_text())
        self.assertIn(f"## {app.__version__} ", (root / "CHANGELOG.md").read_text())
        for path, body in self.pages():
            self.assertIn(f">tsmon</a> {app.__version__} ·", body, path)

    def test_source_files_carry_the_licence(self):
        root = Path(app.__file__).parent
        for name in ["app.py", "auth.py", "auth.css", "static/themes.css", "Dockerfile", "compose.yaml",
                     "index.html", "login.html", "setup.html", "account.html", "appearance.html"]:
            self.assertIn("SPDX-License-Identifier: AGPL-3.0-or-later", (root / name).read_text(), name)
        self.assertIn("GNU AFFERO GENERAL PUBLIC LICENSE", (root / "LICENSE").read_text())


class ApiTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.make_user()
        self.cookie, self.csrf = self.sign_in()

    def reset(self, uid="7", csrf=None, **kw):
        headers = {"X-CSRF-Token": self.csrf if csrf is None else csrf}
        return self.request("POST", "/api/reset", json_body={"uid": uid}, cookie=self.cookie,
                            headers=headers, **kw)

    def test_status_returns_latest_snapshot(self):
        app.latest_body = b'{"peers":[{"host":"phone"}]}'
        resp, body = self.request("GET", "/api/status", cookie=self.cookie)
        self.assertEqual(resp.status, 200)
        self.assertIn('"phone"', body)

    def test_reset(self):
        app.update_stats("K", "7", "phone", 500, 500, None)
        resp, body = self.reset()
        self.assertEqual((resp.status, body), (200, '{"reset": 1}'))
        self.assertEqual(app.stats["K"]["rx"], 0)

    def test_reset_refusals(self):
        app.update_stats("K", "7", "phone", 500, 500, None)
        self.assertEqual(self.reset(csrf="forged")[0].status, 403)
        self.assertEqual(self.request("POST", "/api/reset", json_body={"uid": "7"},
                                      headers={"X-CSRF-Token": self.csrf})[0].status, 401)
        resp, _ = self.request("POST", "/api/reset", form={"uid": "7"}, cookie=self.cookie,
                               headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(resp.status, 415)
        for bad in ["", "bob@x", "7 OR 1"]:
            self.assertEqual(self.reset(uid=bad)[0].status, 400, bad)
        self.assertEqual(app.stats["K"]["rx"], 500)


class HeadersTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.make_user()
        self.cookie, _ = self.sign_in()

    def test_security_headers_everywhere(self):
        for path in ["/login", "/", "/account", "/api/status", "/auth.css", "/manifest.webmanifest", "/icon.svg"]:
            resp, _ = self.request("GET", path, cookie=self.cookie)
            self.assertEqual(resp.getheader("X-Frame-Options"), "DENY", path)
            self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff", path)
            if path.startswith("/api") or not path.split("/")[-1].count("."):
                self.assertEqual(resp.getheader("Cache-Control"), "no-store", path)
            else:                                      # stylesheet, icons, manifest: cached, privately
                self.assertTrue(resp.getheader("Cache-Control").startswith("private, max-age="), path)
            csp = resp.getheader("Content-Security-Policy")
            self.assertIn("default-src 'none'", csp, path)
            self.assertIn("frame-ancestors 'none'", csp, path)

    def test_page_scripts_carry_this_responses_nonce(self):
        resp, body = self.request("GET", "/", cookie=self.cookie)
        nonce = re.search(r"'nonce-([^']+)'", resp.getheader("Content-Security-Policy")).group(1)
        tags = re.findall(r"<(?:script|style)\b[^>]*>", body)
        self.assertTrue(tags)
        for tag in tags:
            self.assertIn(f'nonce="{nonce}"', tag)
        _, again = self.request("GET", "/", cookie=self.cookie)
        self.assertNotIn(nonce, again)                    # fresh per response

    def test_non_html_responses_allow_no_scripts(self):
        resp, _ = self.request("GET", "/api/status", cookie=self.cookie)
        self.assertIn("script-src 'none'", resp.getheader("Content-Security-Policy"))

    def test_secure_cookie_mode(self):
        with mock.patch.multiple(app, COOKIE_SECURE=True, COOKIE="__Host-tsmon"):
            resp, _ = self.request("POST", "/login", form={"username": "alice", "password": PASSWORD})
            self.assertTrue(resp.getheader("Set-Cookie").startswith("__Host-tsmon="))
            self.assertIn("Secure", resp.getheader("Set-Cookie"))
            self.assertIn("max-age", resp.getheader("Strict-Transport-Security"))
