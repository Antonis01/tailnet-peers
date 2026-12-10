# tsmon - a live view of who is connected to a homelab's tailnet
# Copyright (C) 2026 Antonis01
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
# PARTICULAR PURPOSE. See the GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License along
# with this program. If not, see <https://www.gnu.org/licenses/>.
"""Accounts, sessions and sign-in throttling for tsmon web.

Passwords are stored as scrypt hashes in USERS_FILE. Sessions are stored in
SESSIONS_FILE so a restart doesn't sign everyone out, but only as SHA-256
hashes of the tokens: someone who reads the file can't use it to sign in.
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
USERS_FILE = DATA_DIR / "users.json"
SESSIONS_FILE = DATA_DIR / "sessions.json"

SESSION_HOURS = float(os.environ.get("SESSION_HOURS", "12"))
MIN_PASSWORD = 12
MAX_PASSWORD = 1024               # scrypt on huge inputs is a cheap way to burn our CPU
ADDR_MAX_FAILS = 5                # wrong sign-ins from one address before it is locked out
USER_MAX_FAILS = 10               # wrong sign-ins for one account (from anywhere) before it is locked
LOCKOUT_SECONDS = 15 * 60

# scrypt cost: ~16 MiB and ~50 ms per hash
N, R, P = 2 ** 14, 8, 1

lock = threading.RLock()
users = {}                        # username -> {"hash": "...", "created": epoch, "theme": "...", "animations": bool}
sessions = {}                     # sha256(token) -> {"user", "expires", "csrf", "created"}
fails = {}                        # ("addr"|"user", value) -> (count, first failure time)


# ---- password hashing ----

def hash_password(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=N, r=R, p=P, dklen=32)
    return f"scrypt${N}${R}${P}${salt.hex()}${dk.hex()}"


def check_password(pw, stored):
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(dk) // 2)
    except (ValueError, TypeError, AttributeError):    # malformed or missing hash: fail closed
        return False
    return hmac.compare_digest(got.hex(), dk)


# checked against when the username doesn't exist, so a wrong username takes as
# long as a wrong password and response times don't reveal which accounts exist
_DUMMY = hash_password(secrets.token_urlsafe(16))


def password_problem(pw, confirm=None):
    """Return a message if `pw` isn't acceptable as a new password, else None."""
    if len(pw) < MIN_PASSWORD:
        return f"The password must be at least {MIN_PASSWORD} characters."
    if len(pw) > MAX_PASSWORD:
        return "That password is too long."
    if confirm is not None and pw != confirm:
        return "The two passwords don't match."
    return None


def username_problem(name):
    if not (1 <= len(name) <= 64) or not all(c.isalnum() or c in "._-@" for c in name):
        return "Usernames can be 1 to 64 letters, digits, and . _ - @"
    return None


# ---- storage ----

def write_private(path, data):
    """Write JSON atomically, readable only by tsmon's user (mode 600)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # only the owner can read it
    os.fchmod(fd, 0o600)                          # also if an old temp file had looser permissions
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, separators=(",", ":"))
    os.replace(tmp, path)


def _read(path):
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}


def load():
    global users, sessions
    with lock:
        users = _read(USERS_FILE).get("users", {})
        sessions = _read(SESSIONS_FILE).get("sessions", {})
        _prune()


def _save_users():
    write_private(USERS_FILE, {"users": users})


def _save_sessions():
    write_private(SESSIONS_FILE, {"sessions": sessions})


def _prune():
    now = time.time()
    dead = [k for k, s in sessions.items() if s["expires"] < now or s["user"] not in users]
    for k in dead:
        del sessions[k]
    return bool(dead)


# ---- accounts ----

def has_users():
    with lock:
        return bool(users)


def list_users():
    with lock:
        return sorted(users)


def create_user(name, pw):
    with lock:
        if name in users:
            return "That username is already taken."
        users[name] = {"hash": hash_password(pw), "created": int(time.time())}
        _save_users()
    return None


def delete_user(name):
    with lock:
        if name not in users:
            return "No such user."
        if len(users) == 1:
            return "You can't remove the last account."
        del users[name]
        _save_users()
        _prune()
        _save_sessions()
    return None


def set_password(name, pw, keep_session=None):
    """Change a password and sign out every session of that user except `keep_session`."""
    with lock:
        users[name]["hash"] = hash_password(pw)
        _save_users()
        end_sessions(name, keep=keep_session)


def get_theme(name):
    with lock:
        return users.get(name, {}).get("theme", "classic")


def set_theme(name, theme):
    with lock:
        if name in users:
            users[name]["theme"] = theme
            _save_users()


def get_animations(name):
    """False if the user turned animations off in Appearance."""
    with lock:
        return users.get(name, {}).get("animations", True)


def set_animations(name, on):
    with lock:
        if name in users:
            users[name]["animations"] = bool(on)
            _save_users()


def verify(name, pw):
    """True if the username and password are right. Takes the same time either way."""
    with lock:
        stored = users.get(name, {}).get("hash")
    ok = check_password(pw, stored or _DUMMY)
    return ok and stored is not None


# ---- sessions ----

def _key(token):
    return hashlib.sha256(token.encode()).hexdigest()


def new_session(name):
    token = secrets.token_urlsafe(32)
    with lock:
        sessions[_key(token)] = {
            "user": name,
            "expires": time.time() + SESSION_HOURS * 3600,
            "created": int(time.time()),
            "csrf": secrets.token_urlsafe(32),
        }
        _prune()
        _save_sessions()
    return token


def get_session(token):
    """The session dict for a cookie value, or None if missing, expired or revoked."""
    if not token or len(token) > 100:
        return None
    with lock:
        s = sessions.get(_key(token))
        if not s or s["expires"] < time.time() or s["user"] not in users:
            return None
        return dict(s)


def end_session(token):
    with lock:
        if token and sessions.pop(_key(token), None):
            _save_sessions()


def end_sessions(name, keep=None):
    """Sign `name` out everywhere, except the session whose token is `keep`."""
    keep_key = _key(keep) if keep else None
    with lock:
        for k in [k for k, s in sessions.items() if s["user"] == name and k != keep_key]:
            del sessions[k]
        _save_sessions()


def csrf_ok(session, value):
    return bool(session and value) and hmac.compare_digest(session["csrf"], value)


# ---- throttling ----

def _count(kind, value):
    count, first = fails.get((kind, value), (0, 0))
    if time.time() - first > LOCKOUT_SECONDS:
        fails.pop((kind, value), None)
        return 0
    return count


def locked_out(addr, name):
    with lock:
        return _count("addr", addr) >= ADDR_MAX_FAILS or _count("user", name) >= USER_MAX_FAILS


def record_fail(addr, name):
    with lock:
        if len(fails) > 10000:                    # don't let a flood of usernames grow this forever
            fails.clear()
        for key in (("addr", addr), ("user", name)):
            count = _count(*key)
            first = fails.get(key, (0, time.time()))[1]
            fails[key] = (count + 1, first)


def clear_fails(addr, name):
    with lock:
        fails.pop(("addr", addr), None)
        fails.pop(("user", name), None)
