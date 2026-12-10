# Copyright (C) 2026 Antonis01
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accounts, password hashing, sessions and sign-in throttling (auth.py)."""
import json
import os
import stat
from unittest import mock

from support import PASSWORD, DataDirTest, auth


class PasswordTest(DataDirTest):
    def test_hash_round_trip(self):
        h = auth.hash_password(PASSWORD)
        self.assertTrue(h.startswith("scrypt$"))
        self.assertNotIn(PASSWORD, h)
        self.assertTrue(auth.check_password(PASSWORD, h))
        self.assertFalse(auth.check_password(PASSWORD + "x", h))

    def test_same_password_gets_different_salt(self):
        self.assertNotEqual(auth.hash_password(PASSWORD), auth.hash_password(PASSWORD))

    def test_hash_keeps_its_own_cost(self):
        # a hash made at one cost still verifies after the default cost changes
        h = auth.hash_password(PASSWORD)
        with mock.patch.object(auth, "N", 2 ** 11):
            self.assertTrue(auth.check_password(PASSWORD, h))

    def test_malformed_hash_is_rejected(self):
        for bad in ["", "plain", "scrypt$x$8$1$00$00", None]:
            self.assertFalse(auth.check_password(PASSWORD, bad))

    def test_password_rules(self):
        self.assertIsNone(auth.password_problem("x" * auth.MIN_PASSWORD))
        self.assertIn("at least", auth.password_problem("x" * (auth.MIN_PASSWORD - 1)))
        self.assertIn("too long", auth.password_problem("x" * (auth.MAX_PASSWORD + 1)))
        self.assertIn("match", auth.password_problem(PASSWORD, PASSWORD + "!"))
        self.assertIsNone(auth.password_problem(PASSWORD, PASSWORD))

    def test_username_rules(self):
        for ok in ["alice", "a", "alice@example.com", "first.last-2_x"]:
            self.assertIsNone(auth.username_problem(ok), ok)
        for bad in ["", "a b", "<script>", "x" * 65, "a/b", 'q"']:
            self.assertIsNotNone(auth.username_problem(bad), bad)


class AccountsTest(DataDirTest):
    def test_create_and_verify(self):
        self.assertFalse(auth.has_users())
        self.assertIsNone(auth.create_user("alice", PASSWORD))
        self.assertTrue(auth.has_users())
        self.assertTrue(auth.verify("alice", PASSWORD))
        self.assertFalse(auth.verify("alice", "wrong password!"))
        self.assertFalse(auth.verify("nobody", PASSWORD))

    def test_duplicate_username(self):
        auth.create_user("alice", PASSWORD)
        self.assertIn("taken", auth.create_user("alice", PASSWORD))

    def test_users_file_holds_only_hashes_and_is_private(self):
        auth.create_user("alice", PASSWORD)
        text = auth.USERS_FILE.read_text()
        self.assertNotIn(PASSWORD, text)
        self.assertEqual(stat.S_IMODE(os.stat(auth.USERS_FILE).st_mode), 0o600)

    def test_accounts_survive_reload(self):
        auth.create_user("alice", PASSWORD)
        auth.users = {}
        auth.load()
        self.assertTrue(auth.verify("alice", PASSWORD))

    def test_delete_user(self):
        auth.create_user("alice", PASSWORD)
        auth.create_user("bob", PASSWORD)
        token = auth.new_session("bob")
        self.assertIsNone(auth.delete_user("bob"))
        self.assertEqual(auth.list_users(), ["alice"])
        self.assertIsNone(auth.get_session(token))       # their sessions end too

    def test_cannot_delete_last_or_unknown_user(self):
        auth.create_user("alice", PASSWORD)
        self.assertIn("last", auth.delete_user("alice"))
        self.assertIn("No such", auth.delete_user("nobody"))

    def test_set_password_signs_out_other_sessions(self):
        auth.create_user("alice", PASSWORD)
        keep, other = auth.new_session("alice"), auth.new_session("alice")
        auth.set_password("alice", "a brand new password", keep_session=keep)
        self.assertTrue(auth.verify("alice", "a brand new password"))
        self.assertFalse(auth.verify("alice", PASSWORD))
        self.assertIsNotNone(auth.get_session(keep))
        self.assertIsNone(auth.get_session(other))


class SessionTest(DataDirTest):
    def setUp(self):
        super().setUp()
        auth.create_user("alice", PASSWORD)

    def test_new_session(self):
        token = auth.new_session("alice")
        s = auth.get_session(token)
        self.assertEqual(s["user"], "alice")
        self.assertTrue(s["csrf"])
        self.assertNotEqual(auth.new_session("alice"), token)

    def test_unknown_empty_or_oversized_token(self):
        for bad in [None, "", "nope", "x" * 500]:
            self.assertIsNone(auth.get_session(bad))

    def test_sessions_file_stores_hashes_not_tokens(self):
        token = auth.new_session("alice")
        text = auth.SESSIONS_FILE.read_text()
        self.assertNotIn(token, text)
        self.assertIn(auth._key(token), json.loads(text)["sessions"])
        self.assertEqual(stat.S_IMODE(os.stat(auth.SESSIONS_FILE).st_mode), 0o600)

    def test_sessions_survive_reload(self):
        token = auth.new_session("alice")
        auth.sessions = {}
        auth.load()
        self.assertIsNotNone(auth.get_session(token))

    def test_expired_session(self):
        token = auth.new_session("alice")
        later = auth.time.time() + auth.SESSION_HOURS * 3600 + 1
        with mock.patch.object(auth.time, "time", return_value=later):
            self.assertIsNone(auth.get_session(token))

    def test_end_session_and_end_all(self):
        a, b = auth.new_session("alice"), auth.new_session("alice")
        auth.end_session(a)
        self.assertIsNone(auth.get_session(a))
        self.assertIsNotNone(auth.get_session(b))
        auth.end_sessions("alice")
        self.assertIsNone(auth.get_session(b))

    def test_get_session_returns_a_copy(self):
        token = auth.new_session("alice")
        auth.get_session(token)["user"] = "mallory"
        self.assertEqual(auth.get_session(token)["user"], "alice")

    def test_csrf(self):
        s = auth.get_session(auth.new_session("alice"))
        self.assertTrue(auth.csrf_ok(s, s["csrf"]))
        self.assertFalse(auth.csrf_ok(s, "wrong"))
        self.assertFalse(auth.csrf_ok(s, None))
        self.assertFalse(auth.csrf_ok(None, s["csrf"]))


class ThrottleTest(DataDirTest):
    def test_address_lockout(self):
        for i in range(auth.ADDR_MAX_FAILS):
            self.assertFalse(auth.locked_out("10.0.0.1", f"user{i}"))
            auth.record_fail("10.0.0.1", f"user{i}")
        self.assertTrue(auth.locked_out("10.0.0.1", "anyone"))
        self.assertFalse(auth.locked_out("10.0.0.2", "anyone"))

    def test_account_lockout_from_many_addresses(self):
        for i in range(auth.USER_MAX_FAILS):
            auth.record_fail(f"10.0.0.{i}", "alice")
        self.assertTrue(auth.locked_out("10.9.9.9", "alice"))
        self.assertFalse(auth.locked_out("10.9.9.9", "bob"))

    def test_lockout_expires(self):
        for _ in range(auth.ADDR_MAX_FAILS):
            auth.record_fail("10.0.0.1", "alice")
        later = auth.time.time() + auth.LOCKOUT_SECONDS + 1
        with mock.patch.object(auth.time, "time", return_value=later):
            self.assertFalse(auth.locked_out("10.0.0.1", "alice"))

    def test_clear_fails(self):
        for _ in range(auth.ADDR_MAX_FAILS):
            auth.record_fail("10.0.0.1", "alice")
        auth.clear_fails("10.0.0.1", "alice")
        self.assertFalse(auth.locked_out("10.0.0.1", "alice"))
