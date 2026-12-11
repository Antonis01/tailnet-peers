# Changelog

tsmon uses [semantic versioning](https://semver.org). The running version is shown at the bottom of every page.

## 0.2.2 (2026-12-11)

- Fixed: on narrower windows the table cut off its own content (states, IPs, times, Full VPN). Columns now keep their full width, and the table scrolls sideways when it doesn't fit, as in 0.1.0.
- Fixed: a faint vertical line between some column headings.
- README: screenshot of the dashboard, with made-up data.

## 0.2.1 (2026-12-11)

- The dashboard fits the window: the header and the licence line at the bottom stay in place, and only the list of people scrolls. On a computer the column headings and the note about the stats stay visible too; on phones that note sits at the end of the list.

## 0.2.0 (2026-12-10)

- Profile icon with a menu for **Settings** and **Sign out**, in place of the Account and Sign out buttons.
- Settings has two tabs: **Account** (as before) and **Appearance**.
- Themes: Classic, OLED black, White, Gruvbox light, Gruvbox dark and Catppuccin Macchiato. Saved per user.
- Option to disable animations on every page. Saved per user.
- Each person's devices fold away under their name, with a smooth expand and collapse. A green dot shows when any of their devices is active.
- Licence notice and a link to the source code on every page (AGPL-3.0-or-later).

## 0.1.0 (2026-12-08)

- First release: live view of tailnet devices grouped by person, with bandwidth, path, mode and ports, accounts and sign-in.
- Renamed from "Tailnet peers" to tsmon.
- Logo, and support for adding tsmon to the home screen on iPhone and Android.
