# tsmon

A small web dashboard for a homelab that runs [Tailscale](https://tailscale.com) in Docker. It shows who is connected to your tailnet right now, and how they're using it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-classic-dark.png">
  <img alt="The tsmon dashboard: devices grouped by person, with state, last handshake, bandwidth, path, mode and ports. Names and addresses are made up." src="docs/dashboard-classic-light.png">
</picture>

<sub>Classic theme, with made-up people and devices.</sub>

For every device on the tailnet it shows:

- **State and last handshake**: whether the device is active, and when it last connected.
- **Bandwidth**: current speed and saved totals for received and transmitted data. Totals are kept across restarts until you press **Reset stats** for that person.
- **Path**: a direct connection or a Tailscale relay.
- **Mode and ports**: whether the device is using your exit node ("Full VPN") or only reaching homelab services ("Split"), and which ports it's using.

Devices are grouped by person. The page updates every second while it's open.

It is a single Python program using only the standard library: no dependencies, about 15 MB of memory and a few percent of one CPU core.

## Contents

- [Security and privacy](#security-and-privacy)
- [Build and run with Docker](#build-and-run-with-docker)
  1. [Share Tailscale's socket with tsmon](#1-share-tailscales-socket-with-tsmon)
  2. [Get tsmon and configure it](#2-get-tsmon-and-configure-it)
  3. [Create the data folder and start](#3-create-the-data-folder-and-start)
  4. [Create your account](#4-create-your-account)
  5. [Add it to your phone's home screen (optional)](#5-add-it-to-your-phones-home-screen-optional)
  - [Updating](#updating)
  - [Troubleshooting](#troubleshooting)
- [Tests](#tests)
- [License](#license)

## Security and privacy

**Sign-in**

- Everything needs an account except the sign-in page, the first-run setup page (until the first account exists), their stylesheets, and the logo and app manifest used for the home screen. Those public files contain no data about your network. Passwords are at least 12 characters and stored only as scrypt hashes.
- The first account is created on a setup page that needs a one-time code. The code is printed only in the container log, so nobody else on your network can claim the dashboard first.
- An address is locked out for 15 minutes after 5 wrong attempts, and an account after 10 wrong attempts from anywhere.
- Sign-ins survive restarts. Session tokens are stored only as hashes. Changing your password signs out your other devices, and **Settings → Account** can sign you out everywhere.

**Passwords never leak**

- Forms always use POST, and every form answers with a redirect. A password never appears in a URL, a page, a header or the browser's history, so Back or Reload can't send it again.
- Unexpected errors are logged by type only, never with their message or the request's data.
- The test suite checks all of this on every form and failure path.

**Privacy**

- Viewers see Tailscale display names, never login emails. Emails are not stored, logged or sent to the browser.
- Peers' public IP addresses are hidden.
- To show either, set `SHOW_EMAILS` or `SHOW_PUBLIC_IPS` to `true`.

**Web hardening**

- Every form and the reset button carry a per-session token, and requests from other websites are refused.
- A strict Content-Security-Policy only allows the page's own scripts. Pages can't be framed.
- A Host allowlist (`ALLOWED_HOSTS`) blocks DNS-rebinding attacks.
- Slow or excessive connections are cut off.

**Container**

- No Docker socket: tsmon reads Tailscale's status through Tailscale's own socket, as a normal user, which Tailscale limits to read-only. The socket sits in a folder only root and tsmon can open.
- Runs as user 1000. The filesystem is read-only except `/data`, and every Linux capability is dropped except `NET_ADMIN`.
- Only the `conntrack` program can use `NET_ADMIN`, to read the connection table. tsmon itself runs with no capabilities.
- CPU, memory and process limits are set, and logs are size-capped.
- Data files are readable only by the tsmon user.

**What you still need to do**

- tsmon serves plain HTTP, so passwords cross your LAN unencrypted. For HTTPS, put it behind a reverse proxy with a certificate and set `COOKIE_SECURE=true`.
- Once the first account exists, remove `TSMON_PASSWORD` from your `.env` (see step 4 below). Anyone with Docker access can read it with `docker inspect`.

## Build and run with Docker

You need:

- a Linux server with Docker and Docker Compose
- Tailscale running in a Docker container with host networking (`network_mode: host`). This is the container that routes your LAN and, if you use it, acts as the exit node.

The commands below use `sudo`. Leave it out if your user is in the `docker` group.

### 1. Share Tailscale's socket with tsmon

tsmon reads Tailscale's status from tailscaled's local control socket. By default the Tailscale container keeps that socket in `/tmp` inside the container, where nothing else can reach it. You tell it to put the socket in a folder, and share that folder with tsmon.

**Create a private folder for the socket** on the host. Only root (Tailscale) and user 1000 (tsmon) can open it:

```sh
sudo mkdir -p /opt/tailscale-socket
sudo chown root:1000 /opt/tailscale-socket
sudo chmod 750 /opt/tailscale-socket
```

Any path works. Pick one that isn't wiped on reboot (not under `/run` or `/var/run`), so the permissions stay.

**Add two lines to your Tailscale container's `compose.yaml`:** one under `environment:` and one under `volumes:`. Keep everything already there. For example:

```yaml
services:
  tailscale:
    image: tailscale/tailscale:latest
    network_mode: host
    # ... your existing cap_add, devices, etc. stay as they are ...
    volumes:
      - ./state:/var/lib/tailscale                         # existing
      - /opt/tailscale-socket:/var/run/tailscale           # add: shares the socket folder
    environment:
      - TS_STATE_DIR=/var/lib/tailscale                    # existing
      # ... your other existing TS_* settings ...
      - TS_SOCKET=/var/run/tailscale/tailscaled.sock       # add: puts the socket in that folder
```

**Restart Tailscale and check the socket appeared:**

```sh
sudo docker compose up -d                      # in the Tailscale stack's folder
sudo ls -l /opt/tailscale-socket/tailscaled.sock
```

Your login, routes and exit node are kept, because they live in Tailscale's state folder.

Restarting Tailscale drops every Tailscale connection for a few seconds. If you're connected to the server over Tailscale (SSH, for example), connect over your LAN for this step instead.

**What this changes in Tailscale, and why it's safe:**

- `TS_SOCKET` only moves the control socket to a file path. It opens nothing on the network, and nothing else about Tailscale changes.
- tailscaled itself lets anyone who can open the socket read status, but only root can change settings. tsmon runs as user 1000, so it can only read.
- The folder's permissions (`750`, group 1000) decide who can open the socket. Other users and containers on the host can't even read your tailnet's status.
- You can still run `tailscale` commands inside the Tailscale container as before. They now find the socket in its standard place.

To check that tsmon really can't change Tailscale settings, try a harmless write as user 1000. It should print `403`:

```sh
sudo -u '#1000' curl -s -o /dev/null -w '%{http_code}\n' --unix-socket /opt/tailscale-socket/tailscaled.sock \
  -X POST 'http://local-tailscaled.sock/localapi/v0/debug?action=rebind'
```

### 2. Get tsmon and configure it

```sh
git clone https://github.com/Antonis01/tsmon.git
cd tsmon
cp env.example .env
```

Edit `.env`. It holds your own addresses and is never committed to git:

| Setting | What it is |
|---|---|
| `LAN_IP` | Your homelab's LAN IP: the address or subnet route you advertise in Tailscale. Required. |
| `BIND`, `PORT` | Address and port the website listens on, e.g. your LAN IP and `8095` |
| `ALLOWED_HOSTS` | Names the site answers to, comma-separated: the `IP:port`, plus any name your browser or reverse proxy uses (no port for 80/443), e.g. `192.168.1.10:8095,tsmon.example.lan`. Requests for other names get "Unknown host". |
| `TS_SOCKET_DIR` | The socket folder from step 1, e.g. `/opt/tailscale-socket` |
| `TSMON_PASSWORD` | Optional, see step 4 |

Other settings, like sample intervals, privacy switches, session length and HTTPS cookies, are in [compose.yaml](compose.yaml) with comments. If you use HTTPS through a reverse proxy, set `COOKIE_SECURE=true` there.

### 3. Create the data folder and start

tsmon runs as user 1000, so its data folder must belong to that user:

```sh
mkdir -p data && sudo chown -R 1000:1000 data
sudo docker compose up -d --build
```

The `data` folder holds the saved stats, the accounts (password hashes, never passwords, plus each user's appearance settings) and sign-in sessions. Back it up if you want to keep them.

### 4. Create your account

There are no accounts at first. Create the first one in either of these ways.

**With the setup page** (recommended):

1. Get the one-time setup code from the log:

   ```sh
   sudo docker logs tsmon
   ```

   Look for `no accounts yet: open /setup and enter setup code 1a2b3c4d`. The code changes each time tsmon restarts until the first account exists.

2. Open `http://<BIND>:<PORT>/setup` (or your proxy's address), enter the code, and choose:
   - a username: letters, digits and `. _ - @`, up to 64 characters
   - a password: at least 12 characters

3. You're signed in. The setup page closes for good once an account exists.

**With `.env`:** put `TSMON_PASSWORD=` followed by a password of at least 12 characters in `.env` before the first start. It creates an account named `admin`; to use another name, set `TSMON_USERNAME` in `compose.yaml`. Once you've signed in, delete the `TSMON_PASSWORD` line and run `sudo docker compose up -d` again, because anyone with Docker access can read it with `docker inspect`. A password shorter than 12 characters is ignored, and the setup page is used instead.

**After that:**

- Sign in at `http://<BIND>:<PORT>/` with your username and password.
- The profile icon (top right) opens **Settings** and **Sign out**.
- **Settings → Account** is where you change your password, add or remove users, and sign out everywhere. Every user has the same access.
- **Settings → Appearance** picks a theme: Classic (light or dark, following your device), OLED black, White, Gruvbox light, Gruvbox dark or Catppuccin Macchiato. It can also **disable animations** on every page. Both are saved to your account, so they follow you to every device.
- Forgotten all passwords? Stop tsmon, delete `data/users.json` and `data/sessions.json`, start it again, and use a new setup code. Saved stats are kept.

### 5. Add it to your phone's home screen (optional)

tsmon can be installed as an app with its own icon. It then opens full screen, without the browser's address bar.

- **iPhone / iPad (Safari):** Share → **Add to Home Screen**. The app keeps its own sign-in, separate from Safari, so sign in once more inside it.
- **Android (Chrome):** ⋮ → **Add to Home screen** (or **Install app**). Chrome only opens it as a full-screen app when tsmon is served over **HTTPS**, for example behind a reverse proxy. Over plain `http://` it's added as a shortcut that opens in a normal browser tab.

### Updating

```sh
cd tsmon
git pull
sudo docker compose up -d --build
```

Your `.env` and `data` folder are kept. [CHANGELOG.md](CHANGELOG.md) lists what changed in each version, and the running version is shown at the bottom of every page.

### Troubleshooting

- **"Couldn't read Tailscale status"** on the page: `sudo docker logs tsmon` shows why. Usually the socket isn't there (check `ls -l <TS_SOCKET_DIR>`), `TS_SOCKET_DIR` in `.env` points somewhere else, or the folder isn't readable by group 1000.
- **The container exits saying `/data` isn't writable**: run the `chown` from step 3.
- **"Unknown host"**: add the address you typed in the browser to `ALLOWED_HOSTS` in `.env`, then run `sudo docker compose up -d`.
- **"Cross-site request refused"** when submitting a form: same fix. The log line starting `refused a form from Origin` shows which name to add.
- **Mode and ports show "–"**: they only appear for connections from the last 30 seconds. If they never appear, the container is missing host networking or `NET_ADMIN`, which `compose.yaml` already sets.
- **"Too many wrong attempts"**: wait 15 minutes. Behind a reverse proxy every visitor shares the proxy's address, so one person's mistakes can lock out everyone.

## Tests

```sh
python3 -m unittest discover -s tests
```

GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the tests on Python 3.12 and 3.13. It also builds the image and starts it locked down, the same way `compose.yaml` runs it.

## License

tsmon is free software: you can redistribute it and/or modify it under the terms of the [GNU Affero General Public License](LICENSE) as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It comes with **no warranty**. See the [LICENSE](LICENSE) file for the full terms.

Copyright (C) 2026 Antonis01

Every page links to this repository, because the AGPL asks that everyone using tsmon over a network can get its source code. If you run a modified version for other people, publish your changes and set `SOURCE_URL` in `compose.yaml` to where they are.
