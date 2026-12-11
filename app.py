#!/usr/bin/env python3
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
"""tsmon web - live view of the Tailscale peers connected to this homelab.

A background thread reads Tailscale's status from tailscaled's local API socket
(read-only) and, while someone has the page open, the kernel conntrack table.
The web page polls /api/status for the latest snapshot. Everything except the
sign-in and first-run setup pages requires a signed-in session (see auth.py).

Privacy: login emails and peers' public IP addresses are not sent to the browser,
stored or logged unless SHOW_EMAILS / SHOW_PUBLIC_IPS are turned on.
"""
__version__ = "0.2.2"

import hmac
import html
import http.client
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import auth

def env_bool(name, default="false"):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes")


TS_SOCKET = os.environ.get("TS_SOCKET", "/var/run/tailscale/tailscaled.sock")
LAN_IP = os.environ.get("LAN_IP", "")      # the homelab's LAN address (your subnet route)
BIND = os.environ.get("BIND", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8095"))
INTERVAL = float(os.environ.get("INTERVAL", "1"))              # seconds between samples while watched
IDLE_INTERVAL = float(os.environ.get("IDLE_INTERVAL", "30"))   # seconds between samples while nobody watches
VIEWER_TIMEOUT = 10               # a viewer counts as gone this many seconds after its last poll
LIVE_WINDOW = int(os.environ.get("LIVE_WINDOW", "30"))
STATS_FILE = Path(os.environ.get("STATS_FILE", "/data/stats.json"))
SAVE_EVERY = 60                   # seconds between writes of the stats file (also written on stop)
# where the source code is (AGPL section 13: everyone using tsmon over the network is
# offered it). Point it at your own copy if you run a modified version.
def source_url(value, default="https://github.com/Antonis01/tsmon"):
    """SOURCE_URL if it is a web address, else this project's repository."""
    value = (value or "").strip()
    return value if value.startswith(("https://", "http://")) else default


SOURCE_URL = source_url(os.environ.get("SOURCE_URL"))
SHOW_EMAILS = env_bool("SHOW_EMAILS")
SHOW_PUBLIC_IPS = env_bool("SHOW_PUBLIC_IPS")
MAX_CONNECTIONS = 32              # simultaneous HTTP connections; more are dropped
MAX_STATUS_BYTES = 16 * 1024 * 1024


def default_hosts():
    # requests whose Host header isn't listed are refused, which stops DNS-rebinding
    # attacks; with a wildcard bind address any Host is accepted unless ALLOWED_HOSTS is set
    if BIND in ("0.0.0.0", "::", ""):
        return ""
    host = f"[{BIND}]" if ":" in BIND else BIND
    return f"{host}:{PORT}"


def norm_host(host):
    """'Tsmon.Example.Lan:443' -> 'tsmon.example.lan': lower case, no trailing dot, no default port."""
    host = host.strip().lower()
    for default in (":80", ":443"):
        if host.endswith(default):
            host = host[: -len(default)]
            break
    return host.rstrip(".")


ALLOWED_HOSTS = {norm_host(h) for h in os.environ.get("ALLOWED_HOSTS", default_hosts()).split(",") if h.strip()}

# only used once, to create the first account if none exists yet
BOOT_USERNAME = os.environ.get("TSMON_USERNAME", "admin")
BOOT_PASSWORD = os.environ.get("TSMON_PASSWORD", "")
COOKIE_SECURE = env_bool("COOKIE_SECURE")   # true when served over HTTPS

HERE = Path(__file__).parent
PAGES = {name: (HERE / f"{name}.html").read_text()
         for name in ("index", "login", "setup", "account", "appearance")}
AUTH_CSS = (HERE / "auth.css").read_bytes()
# logo, icons and web app manifest: public, so phones can fetch them for the home screen
STATIC_TYPES = {".svg": "image/svg+xml", ".png": "image/png", ".css": "text/css; charset=utf-8",
                ".webmanifest": "application/manifest+json"}
STATIC = {f"/{f.name}": ((HERE / "static" / f.name).read_bytes(), STATIC_TYPES[f.suffix])
          for f in sorted((HERE / "static").iterdir()) if f.suffix in STATIC_TYPES}
# colour themes (defined in static/themes.css): id -> (name, note, phone status bar colour)
THEMES = {
    "classic": ("Classic", "Light or dark, following your device", None),
    "oled": ("OLED black", "Pure black, dark", "#000000"),
    "white": ("White", "Pure white, light", "#ffffff"),
    "gruvbox-light": ("Gruvbox light", "Warm retro, light", "#f2e5bc"),
    "gruvbox-dark": ("Gruvbox dark", "Warm retro, dark", "#1d2021"),
    "catppuccin-macchiato": ("Catppuccin Macchiato", "Soft pastels, dark", "#1e2030"),
}
# the __Host- prefix makes browsers refuse the cookie unless it is Secure, host-only and Path=/
COOKIE = "__Host-tsmon" if COOKIE_SECURE else "tsmon_session"

TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def sysctl(name, default):
    try:
        return int(Path("/proc/sys/net/netfilter", name).read_text().strip())
    except (OSError, ValueError):
        return default


# conntrack resets an entry's timer to these values on every packet, so
# (max - remaining) = seconds since the flow's last packet
TCP_EST = sysctl("nf_conntrack_tcp_timeout_established", 432000)
TCP_UNACK = sysctl("nf_conntrack_tcp_timeout_unacknowledged", 300)
UDP = sysctl("nf_conntrack_udp_timeout", 30)
UDP_STREAM = sysctl("nf_conntrack_udp_timeout_stream", 120)
ICMP = sysctl("nf_conntrack_icmp_timeout", 30)
ICMPV6 = sysctl("nf_conntrack_icmpv6_timeout", 30)


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout).strip() or f"exit code {p.returncode}")
    return p.stdout


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP over a unix socket. The host name is what tailscaled's local API expects."""

    def __init__(self, path, timeout=5):
        super().__init__("local-tailscaled.sock", timeout=timeout)
        self.unix_path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.unix_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


def tailscale_status():
    """The same document `tailscale status --json` prints, from tailscaled's local API.

    tsmon runs as a non-root user, so tailscaled only grants it read access."""
    conn = UnixHTTPConnection(TS_SOCKET)
    try:
        conn.request("GET", "/localapi/v0/status", headers={"Sec-Tailscale": "localapi"})
        resp = conn.getresponse()
        body = resp.read(MAX_STATUS_BYTES + 1)
        if resp.status != 200:
            raise RuntimeError(f"local API answered HTTP {resp.status}")
        if len(body) > MAX_STATUS_BYTES:
            raise RuntimeError("status too large")
        return json.loads(body)
    finally:
        conn.close()


def display_name(user):
    """What viewers see for a Tailscale user: never an email unless SHOW_EMAILS is on."""
    login = (user.get("LoginName") or "").strip()
    if SHOW_EMAILS and login:
        return login
    name = (user.get("DisplayName") or "").strip()
    if name and "@" not in name:
        return name
    local = (name or login).split("@")[0]
    return (local[:2] + "…") if local else "Unknown user"


def recent(t, maximum):
    return t >= maximum - LIVE_WINDOW


def parse_flow(line):
    """Return (proto, src, dst, dport) for a flow that is live, else None."""
    f = line.split()
    if len(f) < 3:
        return None
    off = 2 if f[0] in ("ipv4", "ipv6") else 0
    proto = f[off]
    try:
        t = int(f[off + 2])
    except (IndexError, ValueError):
        return None
    state = f[off + 3] if len(f) > off + 3 else ""

    if proto == "tcp":
        if state == "ESTABLISHED":
            live = recent(t, TCP_EST) or (t <= TCP_UNACK and recent(t, TCP_UNACK))
        else:
            live = state.startswith("SYN_")      # connecting; closing states are not live
    elif proto == "udp":
        live = recent(t, UDP_STREAM if "[ASSURED]" in f else UDP)
    elif proto == "icmp":
        live = recent(t, ICMP)
    elif proto == "icmpv6":
        live = recent(t, ICMPV6)
    else:
        live = True
    if not live:
        return None

    src = dst = dport = None
    for tok in f:                                 # first occurrences = original direction
        if src is None and tok.startswith("src="):
            src = tok[4:]
        elif dst is None and tok.startswith("dst="):
            dst = tok[4:]
        elif dport is None and tok.startswith("dport="):
            dport = tok[6:]
    if not src or not dst:
        return None
    return proto, src, dst, dport


def is_internet(ip):
    """True if `ip` is a destination a peer can only reach through the exit node."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a in TAILNET_V4 or a in TAILNET_V6:
        return False
    if a.is_multicast or a.is_link_local or ip == "255.255.255.255":
        return False
    return True


def port_key(p):
    proto, _, port = p.partition("/")
    return (int(port) if port.isdigit() else -1, proto)


def clean_time(ts):
    """Go timestamp -> 'YYYY-MM-DDTHH:MM:SSZ', or None for never."""
    if not ts or ts.startswith("0001"):
        return None
    return re.sub(r"\.\d+", "", ts)


# ---- persistent per-device stats (bandwidth totals, last handshake) ----
# key -> {"uid", "host", "rx", "tx", "raw_rx", "raw_tx", "last_handshake", "since", "hs_after"}
#   uid             Tailscale's numeric user ID (no emails are stored)
#   rx/tx           bytes accumulated since `since` (survives restarts of both containers)
#   raw_rx/raw_tx   Tailscale's own counters at the last sample, to compute deltas
#   last_handshake  newest handshake seen (only ones after `hs_after`, set by a reset)
stats = {}
stats_lock = threading.Lock()
stats_dirty = False


def load_stats():
    global stats
    try:
        data = json.loads(STATS_FILE.read_text())
        if isinstance(data, dict):
            stats = data.get("devices", {})
            for s in stats.values():              # older versions stored the login email
                s.pop("user", None)
            print(f"loaded stats for {len(stats)} devices", flush=True)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        print(f"couldn't read the stats file, starting fresh: {type(e).__name__}", flush=True)


def save_stats(force=False):
    global stats_dirty
    with stats_lock:
        if not (stats_dirty or force):
            return
        data = {"devices": stats}
        try:
            auth.write_private(STATS_FILE, data)  # atomic and readable only by tsmon
            stats_dirty = False
        except OSError as e:
            print(f"couldn't save the stats file: {e.strerror}", flush=True)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def update_stats(key, uid, host, rx, tx, handshake):
    """Fold one sample of Tailscale's counters into the persistent record."""
    global stats_dirty
    with stats_lock:
        s = stats.get(key)
        if s is None:
            # first time we see this device: count what Tailscale already has
            s = stats[key] = {"rx": 0, "tx": 0, "raw_rx": 0, "raw_tx": 0,
                              "last_handshake": None, "since": now_iso(), "hs_after": None}
        before = dict(s)
        # a counter that went down means the Tailscale container restarted
        s["rx"] += rx - s["raw_rx"] if rx >= s["raw_rx"] else rx
        s["tx"] += tx - s["raw_tx"] if tx >= s["raw_tx"] else tx
        s["raw_rx"], s["raw_tx"] = rx, tx
        s["uid"], s["host"] = uid, host
        if handshake and handshake > (s.get("hs_after") or "") and (not s["last_handshake"] or handshake > s["last_handshake"]):
            s["last_handshake"] = handshake
        if s != before:                           # only write the file when something changed
            stats_dirty = True
        return s["rx"], s["tx"], s["last_handshake"], s["since"]


def reset_user(uid):
    """Zero the totals and last handshake of every device of user `uid`. Returns how many."""
    global stats_dirty
    n = 0
    with stats_lock:
        for s in stats.values():
            if s.get("uid") == uid:
                t = now_iso()
                s.update(rx=0, tx=0, last_handshake=None, since=t, hs_after=t)
                n += 1
        stats_dirty = stats_dirty or n > 0
    if n:
        save_stats()
    return n


def collect(prev, flows=True):
    """One snapshot. With flows=False (nobody watching) the connection table isn't read."""
    status = tailscale_status()
    now = time.monotonic()

    local = set(status.get("Self", {}).get("TailscaleIPs") or [])
    if LAN_IP:
        local.add(LAN_IP)

    flows_error = None
    ports, exitflow = {}, set()
    lines = []
    if flows:
        try:
            lines = run(["conntrack", "-L", "-f", "ipv4"]).splitlines()
            lines += run(["conntrack", "-L", "-f", "ipv6"]).splitlines()
        except Exception as e:                    # still show peers without live mode/ports
            log_once("conntrack", f"couldn't read the connection table: {e}")
            flows_error = "Couldn't read the connection table, so mode and ports aren't shown. Details are in the container log."
        else:
            log_once("conntrack", None)
    for line in lines:
        flow = parse_flow(line)
        if not flow:
            continue
        proto, src, dst, dport = flow
        if dst in local:
            ports.setdefault(src, set()).add(f"{proto}/{dport}" if dport else proto)
        elif is_internet(dst):
            exitflow.add(src)

    users = status.get("User") or {}
    peers, seen_keys = [], set()
    for p in (status.get("Peer") or {}).values():
        key = p.get("PublicKey") or p.get("ID") or ""
        seen_keys.add(key)
        ips = p.get("TailscaleIPs") or []
        dns = p.get("DNSName") or ""
        rx, tx = p.get("RxBytes") or 0, p.get("TxBytes") or 0

        rx_now = tx_now = None
        if key in prev:
            prx, ptx, pt = prev[key]
            dt = now - pt
            if dt > 0:
                rx_now = max(0, rx - prx) / dt   # negative = counters reset
                tx_now = max(0, tx - ptx) / dt
        prev[key] = (rx, tx, now)

        peer_ports = set()
        full = False
        for ip in ips:
            peer_ports |= ports.get(ip, set())
            full = full or ip in exitflow
        mode = "full" if full else ("split" if peer_ports else None)

        cur = p.get("CurAddr") or ""
        uid = str(p.get("UserID") or "")
        user = display_name(users.get(uid) or {})
        host = dns.split(".")[0] if dns else (p.get("HostName") or "unknown")
        rx_total, tx_total, handshake, since = update_stats(
            key, uid, host, rx, tx, clean_time(p.get("LastHandshake")))
        peers.append({
            "uid": uid,
            "user": user,
            "host": host,
            "ip": next((i for i in ips if ":" not in i), ips[0] if ips else None),
            "active": bool(p.get("Active")),
            "last_handshake": handshake,
            "rx_now": rx_now, "rx_total": rx_total,
            "tx_now": tx_now, "tx_total": tx_total,
            "since": since,
            "path": ({"kind": "direct", "where": cur if SHOW_PUBLIC_IPS else ""} if cur
                     else {"kind": "relay", "where": p.get("Relay") or ""}),
            "mode": mode if flows and not flows_error else None,
            "ports": sorted(peer_ports, key=port_key),
        })

    for k in list(prev):                          # forget peers that left the tailnet
        if k not in seen_keys:
            del prev[k]

    peers.sort(key=lambda x: (x["user"].lower(), x["uid"], x["host"].lower()))
    return {
        "updated": now_iso(),
        "interval": INTERVAL,
        "live_window": LIVE_WINDOW,
        "error": None,
        "flows_error": flows_error,
        "peers": peers,
    }


latest = {"updated": None, "error": "Collecting the first sample…", "flows_error": None, "peers": []}
latest_body = json.dumps(latest).encode()   # encoded once per sample, not once per request
lock = threading.Lock()
last_viewed = 0.0                 # monotonic time of the last /api/status poll
wake = threading.Event()          # set when a viewer arrives while the sampler is idling
_logged = {}


def log_once(topic, message):
    """Log a problem when it starts or changes, not on every sample. None = it's gone."""
    if _logged.get(topic) != message:
        _logged[topic] = message
        if message:
            print(message, flush=True)


def watched():
    return time.monotonic() - last_viewed < VIEWER_TIMEOUT


def note_viewer():
    global last_viewed
    idle = not watched()
    last_viewed = time.monotonic()
    if idle:
        wake.set()                                # take a fresh, full sample right away


def sample(prev):
    global latest, latest_body
    try:
        snap = collect(prev, flows=watched())
        log_once("tailscale", None)
    except Exception as e:
        prev.clear()
        log_once("tailscale", f"couldn't read Tailscale status from {TS_SOCKET}: {e}")
        snap = {
            "updated": now_iso(),
            "error": "Couldn't read Tailscale status. Details are in the container log.",
            "flows_error": None,
            "peers": [],
        }
    body = json.dumps(snap, separators=(",", ":")).encode()
    with lock:
        latest, latest_body = snap, body


def sampler():
    prev = {}
    last_save = time.monotonic()
    while True:
        start = time.monotonic()
        sample(prev)
        if time.monotonic() - last_save >= SAVE_EVERY:
            save_stats()
            last_save = time.monotonic()
        wait = (INTERVAL if watched() else IDLE_INTERVAL) - (time.monotonic() - start)
        wake.wait(max(0.0, wait))
        wake.clear()


# ---- web ----
setup_code = None                 # one-time code needed to create the first account


def bootstrap():
    """Make sure there is a way to get the first account."""
    global setup_code
    auth.load()
    if auth.has_users():
        return
    if BOOT_PASSWORD:
        problem = auth.password_problem(BOOT_PASSWORD) or auth.username_problem(BOOT_USERNAME)
        if not problem:
            auth.create_user(BOOT_USERNAME, BOOT_PASSWORD)
            print("created the first account from TSMON_PASSWORD. It is now stored hashed "
                  "in the data folder: remove TSMON_PASSWORD from your .env.", flush=True)
            return
        print(f"ignoring TSMON_PASSWORD: {problem}", flush=True)
    setup_code = secrets.token_hex(4)
    print(f"no accounts yet: open /setup and enter setup code {setup_code}", flush=True)


def theme_meta_html(theme):
    """The phone status bar colour for a theme: classic follows the device's light/dark mode."""
    color = THEMES[theme][2]
    if color:
        return f'<meta name="theme-color" content="{color}">'
    return ('<meta name="theme-color" content="#eceff3" media="(prefers-color-scheme: light)">\n'
            '<meta name="theme-color" content="#161e27" media="(prefers-color-scheme: dark)">')


def page(name, nonce, theme="classic", animations=True, **values):
    """Fill a page template. Values are HTML-escaped unless the key ends in _html."""
    theme = theme if theme in THEMES else "classic"
    values = {k.upper(): v if k.endswith("_html") else html.escape(v) for k, v in values.items()}
    values["NONCE"] = nonce
    values["THEME"] = theme
    values["MOTION"] = "on" if animations else "off"
    values["SOURCE_URL"] = html.escape(SOURCE_URL)
    values["VERSION"] = __version__
    values["THEME_META_HTML"] = theme_meta_html(theme)
    # one pass, so text inside a value (e.g. a username like __CSRF__) is never substituted again
    return re.sub(r"__([A-Z_]+?)__", lambda m: values.get(m.group(1), m.group(0)), PAGES[name]).encode()


def message_html(text, ok=False):
    if not text:
        return ""
    cls = "ok" if ok else "error"
    return f'<p class="{cls}" role="{"status" if ok else "alert"}">{html.escape(text)}</p>'


# ---- one-time messages for the page a form redirects to ----
# Every form POST answers with a redirect (Post/Redirect/Get), never with a page. Otherwise
# the browser keeps the submitted password in its history and Back/Reload re-sends it,
# which could even sign someone in again after sign-out. The message to show is kept
# here and the redirect URL carries only a random, single-use ID: never form data.
FLASH_SECONDS = 60
MAX_FLASHES = 1000
flashes = {}                      # id -> (expires, page, text, ok)
flash_lock = threading.Lock()


def flash(page_name, text, ok=False):
    """Store a message for `page_name` and return the URL to redirect to."""
    fid = secrets.token_urlsafe(12)
    now = time.monotonic()
    with flash_lock:
        for k in [k for k, f in flashes.items() if f[0] < now]:
            del flashes[k]
        if len(flashes) >= MAX_FLASHES:           # flooded: dropping messages is harmless
            flashes.clear()
        flashes[fid] = (now + FLASH_SECONDS, page_name, text, ok)
    return f"/{page_name}?m={fid}"


def take_flash(page_name, query):
    """The message for this page view, as HTML (shown once), or ''."""
    fid = parse_qs(query).get("m", [""])[0]
    with flash_lock:
        f = flashes.pop(fid, None) if fid else None
    if not f or f[0] < time.monotonic() or f[1] != page_name:
        return ""
    return message_html(f[2], f[3])


def penalty():
    """Pause after a wrong password or setup code, to slow down guessing."""
    time.sleep(1)


def content_length(headers):
    """The request's Content-Length, or -1 if it is missing a valid value."""
    try:
        n = int(headers.get("Content-Length") or 0)
    except ValueError:
        return -1
    return n if n >= 0 else -1


class Server(ThreadingHTTPServer):
    """A thread per connection, but never more than MAX_CONNECTIONS at once."""
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)        # busy: drop rather than pile up threads
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # the default prints a full traceback, whose message could contain form data
        if not isinstance(sys.exc_info()[1], CLIENT_GONE):
            log_internal_error("connection")


# a client that disconnects or stalls mid-request is normal, not a server error
CLIENT_GONE = (ConnectionError, TimeoutError)     # includes BrokenPipeError, ConnectionResetError


def log_internal_error(where):
    """Log an unexpected error by type and code line only. Its message and the request
    are left out: either could contain a password or other form data."""
    _, err, tb = sys.exc_info()
    while tb and tb.tb_next:
        tb = tb.tb_next
    line = f"{Path(tb.tb_frame.f_code.co_filename).name}:{tb.tb_lineno}" if tb else "?"
    print(f"internal error in {where}: {type(err).__name__} at {line}", flush=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "tsmon"
    sys_version = ""
    timeout = 15                  # seconds a client may take per read: stops slow-sending clients
    protocol_version = "HTTP/1.0"     # one request per connection: nothing sits idle on a thread

    def _send(self, code, body, ctype, headers=(), nonce=None, cache="no-store"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        # same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on our
        # own form posts, which _same_origin must refuse. Other sites still get nothing.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        # only <script>/<style> carrying this response's random nonce may run
        src = f"'nonce-{nonce}'" if nonce else "'none'"
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; script-src {src}; style-src 'self' {src}; "
                         "img-src 'self' data:; connect-src 'self'; manifest-src 'self'; "
                         "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if COOKIE_SECURE:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, code, name, headers=(), **values):
        nonce = secrets.token_urlsafe(16)
        self._send(code, page(name, nonce, **values), "text/html; charset=utf-8", headers, nonce)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _redirect(self, where, headers=()):
        self._send(303, b"", "text/plain", [("Location", where), *headers])

    def _token(self):
        try:
            c = SimpleCookie(self.headers.get("Cookie", ""))
        except Exception:
            return None
        return c[COOKIE].value if COOKIE in c else None

    def _session(self):
        return auth.get_session(self._token())

    def _cookie(self, value, max_age):
        attrs = f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
        return ("Set-Cookie", attrs + ("; Secure" if COOKIE_SECURE else ""))

    def _host_ok(self):
        """Refuse Host names we don't serve: a rebinding attacker's domain never matches."""
        return not ALLOWED_HOSTS or norm_host(self.headers.get("Host", "")) in ALLOWED_HOSTS

    def _same_origin(self):
        """Reject requests sent by other sites. Browsers always send Origin on POST.

        The origin must be one of ALLOWED_HOSTS: behind a reverse proxy the Host header
        tsmon receives can differ from the name in the browser (http vs https, a port,
        or the proxy's upstream address), so comparing the two directly isn't reliable."""
        origin = self.headers.get("Origin")
        if origin is None:
            return True                           # not a browser (curl etc.): CSRF doesn't apply
        scheme, sep, rest = origin.partition("://")
        origin_host = norm_host(rest.split("/", 1)[0]) if sep and scheme in ("http", "https") else ""
        host = norm_host(self.headers.get("Host", ""))
        ok = bool(origin_host) and (origin_host in ALLOWED_HOSTS if ALLOWED_HOSTS else origin_host == host)
        if not ok:
            # neither value is secret, and this is what explains the refusal
            log_once("origin", f"refused a form from Origin {origin[:100]!r} (Host {host[:100]!r}); "
                               "if that is really this site, add its name to ALLOWED_HOSTS")
        return ok

    def _form(self):
        """Parse a urlencoded body, or None if it isn't one or is too big."""
        if not self.headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded"):
            return None
        length = content_length(self.headers)
        if not 0 <= length <= 8192:
            return None
        try:
            form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), max_num_fields=20)
        except ValueError:                        # too many fields
            return None
        return {k: v[0] for k, v in form.items()}

    def _done(self, page_name, text, ok=False, headers=()):
        """Finish a form POST: redirect to `page_name`, which then shows `text` once."""
        self._redirect(flash(page_name, text, ok), headers)

    def _safely(self, method):
        try:
            method()
        except CLIENT_GONE:
            pass                                  # the client hung up or timed out: nothing to report
        except Exception:
            log_internal_error(f"{self.command} {self.path.split('?', 1)[0]}")
            try:
                self._send(500, b"Something went wrong. Details are in the server log.", "text/plain")
            except Exception:
                pass                              # headers already sent or client gone

    def _account(self, sess, message_html_=""):
        me = sess["user"]
        rows = []
        for u in auth.list_users():
            if u == me:
                action = '<span class="dim">you</span>'
            else:
                action = (f'<form method="post" action="/account/users/delete" class="inline" '
                          f'data-confirm="Remove {html.escape(u)}? They will be signed out.">'
                          f'<input type="hidden" name="csrf" value="{html.escape(sess["csrf"])}">'
                          f'<input type="hidden" name="username" value="{html.escape(u)}">'
                          f'<button type="submit" class="danger small">Remove</button></form>')
            rows.append(f"<li><span>{html.escape(u)}</span>{action}</li>")
        self._html(200, "account", csrf=sess["csrf"], user=me, users_html="".join(rows),
                   message_html=message_html_, min=str(auth.MIN_PASSWORD), **self._look(sess))

    def _appearance(self, sess, message_html_=""):
        current = auth.get_theme(sess["user"])
        cards = []
        for tid, (label, note, _) in THEMES.items():
            checked = " checked" if tid == current else ""
            # the preview carries its own data-theme, so it shows that theme's colours
            cards.append(
                f'<label class="theme"><input type="radio" name="theme" value="{tid}"{checked}>'
                f'<span class="theme-card"><span class="preview" data-theme="{tid}" aria-hidden="true">'
                f'<span class="bar"><span></span>tsmon</span>'
                f'<span class="chips"><i class="a">Split</i><i class="b">Full VPN</i><i class="c">Reset</i></span>'
                f'</span><span class="theme-name">{html.escape(label)} <small>{html.escape(note)}</small></span>'
                f'</span></label>')
        self._html(200, "appearance", csrf=sess["csrf"], user=sess["user"], themes_html="".join(cards),
                   message_html=message_html_, **self._look(sess),
                   no_animations_html="" if auth.get_animations(sess["user"]) else " checked")

    @staticmethod
    def _look(sess):
        """The signed-in user's appearance settings, for page()."""
        return {"theme": auth.get_theme(sess["user"]), "animations": auth.get_animations(sess["user"])}

    # ---- GET ----

    def do_HEAD(self):
        self._safely(self._get)

    def do_GET(self):
        self._safely(self._get)

    def _get(self):
        if not self._host_ok():
            self._send(421, b"Unknown host", "text/plain")
            return
        path, _, query = self.path.partition("?")
        if path == "/auth.css":
            self._send(200, AUTH_CSS, "text/css; charset=utf-8", cache="private, max-age=3600")
            return
        if path in STATIC:
            body, ctype = STATIC[path]
            self._send(200, body, ctype, cache="private, max-age=86400")
            return
        if path == "/setup":
            if auth.has_users():
                self._redirect("/login")
            else:
                self._html(200, "setup", message_html=take_flash("setup", query), min=str(auth.MIN_PASSWORD))
            return
        if not auth.has_users():
            self._redirect("/setup")
            return

        sess = self._session()
        if path == "/login":
            if sess:
                self._redirect("/")
            else:
                self._html(200, "login", message_html=take_flash("login", query))
        elif path in ("/", "/index.html"):
            if sess:
                self._html(200, "index", csrf=sess["csrf"], user=sess["user"], **self._look(sess))
            else:
                self._redirect("/login")
        elif path == "/account":
            if sess:
                self._account(sess, take_flash("account", query))
            else:
                self._redirect("/login")
        elif path == "/account/appearance":
            if sess:
                self._appearance(sess, take_flash("account/appearance", query))
            else:
                self._redirect("/login")
        elif path == "/api/status":
            if not sess:
                self._json(401, {"error": "Sign in required"})
                return
            note_viewer()
            with lock:
                body = latest_body
            self._send(200, body, "application/json")
        else:
            self._send(404, b"Not found", "text/plain")

    # ---- POST ----

    def do_POST(self):
        self._safely(self._post)

    def _post(self):
        path = self.path.split("?", 1)[0]          # anything in the query string is ignored
        if not self._host_ok():
            self._send(421, b"Unknown host", "text/plain")
            return
        if not self._same_origin():
            self._send(403, b"Cross-site request refused", "text/plain")
            return
        if path == "/api/reset":
            self._api_reset()
            return

        form = self._form()
        if form is None:
            self._send(400, b"Bad request", "text/plain")
            return
        if path == "/setup":
            self._setup(form)
        elif path == "/login":
            self._login(form)
        elif path in ("/logout", "/account/password", "/account/logout-all", "/account/theme", "/account/motion",
                      "/account/users/add", "/account/users/delete"):
            sess = self._session()
            if not sess:
                self._redirect("/login")
            elif not auth.csrf_ok(sess, form.get("csrf")):
                self._send(403, b"Form expired, go back and reload the page", "text/plain")
            else:
                getattr(self, "_" + path.strip("/").replace("/", "_").replace("-", "_"))(sess, form)
        else:
            self._send(404, b"Not found", "text/plain")

    def _setup(self, form):
        global setup_code
        if auth.has_users() or not setup_code:
            self._redirect("/login")
            return
        addr = self.client_address[0]
        if auth.locked_out(addr, "\0setup"):
            self._done("setup", "Too many wrong attempts. Try again in 15 minutes.")
            return
        name, pw = form.get("username", "").strip(), form.get("password", "")
        if not hmac.compare_digest(form.get("code", "").strip().encode(), setup_code.encode()):
            auth.record_fail(addr, "\0setup")
            penalty()
            problem = "Wrong setup code. Find it with: docker logs tsmon"
        else:
            problem = auth.username_problem(name) or auth.password_problem(pw, form.get("confirm", ""))
        if problem:
            self._done("setup", problem)
            return
        auth.create_user(name, pw)
        setup_code = None
        print("created the first account through /setup", flush=True)
        self._redirect("/", [self._cookie(auth.new_session(name), int(auth.SESSION_HOURS * 3600))])

    def _login(self, form):
        addr = self.client_address[0]
        name, pw = form.get("username", "").strip()[:64], form.get("password", "")
        if auth.locked_out(addr, name):
            self._done("login", "Too many wrong attempts. Try again in 15 minutes.")
            return
        if len(pw) <= auth.MAX_PASSWORD and auth.verify(name, pw):
            auth.clear_fails(addr, name)
            old = self._token()                   # a fresh token on every sign-in
            auth.end_session(old)
            self._redirect("/", [self._cookie(auth.new_session(name), int(auth.SESSION_HOURS * 3600))])
        else:
            auth.record_fail(addr, name)
            penalty()
            self._done("login", "Wrong username or password.")

    def _logout(self, sess, form):
        auth.end_session(self._token())
        self._redirect("/login", [self._cookie("", 0)])

    def _account_logout_all(self, sess, form):
        auth.end_sessions(sess["user"])
        self._redirect("/login", [self._cookie("", 0)])

    def _account_theme(self, sess, form):
        theme = form.get("theme", "")
        if theme not in THEMES:
            self._done("account/appearance", "Choose one of the themes.")
            return
        auth.set_theme(sess["user"], theme)
        self._done("account/appearance", f"Theme set to {THEMES[theme][0]}.", ok=True)

    def _account_motion(self, sess, form):
        # a checked box sends no_animations=on; an unchecked one sends nothing
        on = form.get("no_animations") != "on"
        auth.set_animations(sess["user"], on)
        self._done("account/appearance", "Animations turned on." if on else "Animations turned off.", ok=True)

    def _account_password(self, sess, form):
        me = sess["user"]
        if not auth.verify(me, form.get("current", "")[:auth.MAX_PASSWORD + 1]):
            penalty()
            self._done("account", "Your current password is wrong.")
            return
        new = form.get("password", "")
        problem = auth.password_problem(new, form.get("confirm", ""))
        if problem:
            self._done("account", problem)
            return
        auth.set_password(me, new, keep_session=self._token())
        self._done("account", "Password changed. Your other sessions were signed out.", ok=True)

    def _account_users_add(self, sess, form):
        name, pw = form.get("username", "").strip(), form.get("password", "")
        problem = (auth.username_problem(name) or auth.password_problem(pw, form.get("confirm", ""))
                   or auth.create_user(name, pw))
        if problem:
            self._done("account", problem)
        else:
            self._done("account", f"Added {name}.", ok=True)

    def _account_users_delete(self, sess, form):
        name = form.get("username", "")
        if name == sess["user"]:
            self._done("account", "You can't remove your own account.")
            return
        problem = auth.delete_user(name)
        self._done("account", problem or f"Removed {name}.", ok=not problem)

    def _api_reset(self):
        sess = self._session()
        if not sess:
            self._json(401, {"error": "Sign in required"})
            return
        if not auth.csrf_ok(sess, self.headers.get("X-CSRF-Token")):
            self._json(403, {"error": "Bad CSRF token, reload the page"})
            return
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            self._json(415, {"error": "Expected JSON"})
            return
        length = content_length(self.headers)
        if not 0 <= length <= 4096:
            self._json(413, {"error": "Request too large"})
            return
        try:
            uid = json.loads(self.rfile.read(length) or b"{}").get("uid")
        except (ValueError, AttributeError):
            uid = None
        if not isinstance(uid, str) or not uid.isdigit():
            self._json(400, {"error": "Missing user"})
            return
        self._json(200, {"reset": reset_user(uid)})

    def log_message(self, *args):                # keep the container log quiet
        pass


def shutdown(signum, frame):
    save_stats(force=True)
    sys.exit(0)


if __name__ == "__main__":
    if not os.access(auth.DATA_DIR, os.W_OK):
        sys.exit(f"{auth.DATA_DIR} isn't writable by user {os.getuid()}. On the host, run: "
                 f"sudo chown -R {os.getuid()}:{os.getgid()} <your data folder>")
    bootstrap()
    load_stats()
    signal.signal(signal.SIGTERM, shutdown)    # `docker stop` sends SIGTERM
    signal.signal(signal.SIGINT, shutdown)
    threading.Thread(target=sampler, daemon=True).start()
    if not ALLOWED_HOSTS:
        print("ALLOWED_HOSTS isn't set: any Host header is accepted", flush=True)
    print(f"tsmon web listening on http://{BIND}:{PORT}", flush=True)
    Server((BIND, PORT), Handler).serve_forever()
