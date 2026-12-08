# What's New

## PenHub v1.2

This release is about speed and scale. Once a project grows to hundreds of thousands of hosts and millions of logins, the old code had a hard time keeping up; that part is fixed now. The vulnerability view also got a lot more useful, and the interface itself is easier to move around in.

### Making the database keep up

The old server handled synced data one row at a time. That's fine for a small project and painful for a big one. Now the server reads its reference data once and writes everything in bulk, and the operator's client sends very large lists of links in chunks, so a single request no longer times out and the database lock is held for a shorter time. The links also go in sorted, which keeps the database file growing evenly instead of bouncing around the disk. Counters that the dashboard asks for are cached until the data actually changes, so a refresh on a huge project is instant rather than a few seconds of waiting. I gave the operator's local copy the same treatment, and the browser stopped asking for the same numbers over and over.

One trade-off: because a push can arrive in chunks, a new login that only touches an already-hidden (honeypot) host and shows up in a later chunk may not be hidden automatically right away. It's rare, and it's noted in the code.

### Catching unpatched systems earlier

`collector_enum_cve` is a copy of nxc's own `enum_cve` module, changed to write its results into the database so they reach PenHub. It reads each machine's Windows version and patch level and flags ten known privilege-escalation and relay issues: NTLM reflection, ghost service names, certificate-template abuse, and a few Kerberos and KB fixes. It installs with the other two custom modules through `--install`. After the next sync the findings show up in the app. It records a result only when it's sure, vulnerable or clean, and stays quiet when it can't tell.

### A bigger vulnerability board

That new module adds ten columns to the VULNS board in NXC Collector, spread across the remote and coerce groups, so the board now has twenty-seven. The three states are the same as before: vulnerable, clean, no data. The AND filter still narrows the list to hosts that are vulnerable in every chosen category. The Excel export matches the board exactly, and when an SMB scan and a module disagree, the stronger result wins.

### Easier navigation around a project

The controls that used to be scattered now sit in one bar at the top of NXC Collector. **PROTOCOLS** shows or hides the protocol row, while **VULNS**, **ADM CREDS** and **CUSTOM** stand next to it as their own buttons instead of hiding inside that row. A separate filter row stays put below the sub-filters, so the local table search is always in the same spot. When you're in one of the special views and press **PROTOCOLS**, the app now leaves that view cleanly — the vulnerability or admin filters reset and the protocol row opens — instead of carrying the old filters along. Combined with the grouped, labelled VULNS board, it's far less guesswork to tell where you are and how to get back.

### Local admins, rebuilt

The local admin finder moved out of the NXC Collector toolbar into its own **LOCAL ADMIN FOUNDER** block in Reports, and it was reworked. It now works out on its own which accounts are truly local: it derives the AD domains from the data (so multi-domain forests and `CORP\Administrator` vs `WS01\Administrator` collisions are handled), then sorts accounts into confidence tiers — those proven admin on SMB, and those whose local secret is reused across two or more machines (the shared local Administrator that is a lateral-movement goldmine). Guest and empty passwords are dropped. One click on **↓ LOCAL ADMINS** gives an XLSX with three sections in the same sheet: LOCAL ADMINS, REUSED LOCAL CREDENTIALS, and ALL LOCAL CREDENTIALS — the full superset, single-machine accounts included.

### Hints, now in Russian too

Explanations were added where they were missing: under the upload buttons in HashKiller, under the delete and copy actions, and in the operator-scripts block in Toolbox. The **HOW TO USE** panels — in Toolbox and both HashKiller blocks — now carry a pair of **ENG / RUS** buttons, English by default, with the Russian written the way an operator actually talks rather than machine-translated. The VULNS board also shows a one-line reminder of what **Combine filters** does: OFF means one filter at a time, ON means a host has to match every filter you picked.

### Excluding hosts by list and CIDR

The old way of hiding a host was one click at a time. There's now a dedicated **EXCLUSIONS** block in Toolbox where you keep a list of rules: plain IPv4 addresses, CIDR ranges (`10.0.0.0/24`), or exact hostnames (case-insensitive), one per line with `#` comments allowed. Excluded hosts and everything tied to them drop out of the working views, exports and reports without being deleted from the database. A **CHECK** button previews how many hosts, credentials and DPAPI secrets would be hidden or shown before you commit, and **SAVE** applies the list. Removing a rule brings the data straight back — nothing is ever deleted. If a host is covered by a broader CIDR or hostname rule, manage mode won't quietly overwrite it; it tells you to change the list instead. New data that lands on an excluded host during a sync is hidden automatically. The list is capped at 128 KB and 5,000 lines, and a bad line is reported with its line number.

## PenHub v1.1

### 🆕 New module — Reports 📄

A new reporting module (sidebar, under Toolbox) that brings project-level outputs together in one place. Three blocks:

- **TIMELINE** — an engagement route drawn as a "map": milestone nodes ("bullet holes") laid out in a zigzag and joined by dashed connectors, with the time elapsed between points shown alongside (all times UTC). Four anchor points are detected automatically — **First sync**, **First captured account**, **First PWNED**, **First Domain Admin** — each in one of three states (auto / manual override / pending). Points that carry an account also show the credential used, with its secret appended (`DOMAIN\user:secret` — the plaintext password if known, including one cracked via HashKiller, otherwise the hash). You can add your own custom nodes, edit any point through a form (native date/time picker), and download the whole timeline as a TXT report (points, intervals, total time).
- **LOCAL ADMIN FOUNDER** 💻 — one-click auto-detection of local admin accounts, exported to XLSX. Automatically separates local accounts from domain ones (auto-derived AD-domain set, handles multi-domain forests and name collisions). Two sections: **LOCAL ADMINS** (operator-marked + admin-proven on SMB) and **REUSED LOCAL CREDENTIALS** (local secrets reused across ≥2 machines — the classic shared local `Administrator`, a lateral-movement goldmine).
- **EXPORTS** — **ALL CREDS**, **ALL VULNS** (the VULNS — ALL view), **DOWNLOAD TIMELINE**, and **REUSED PASSWORDS** (every login that shares a password — one row per secret with all `domain\login` and DPAPI URLs that use it, from LSA+SAM, custom, and everywhere passwords live; cracked hashes unify with their plaintext).

### ↔ ALL CREDS moved

The **ALL CREDS ↓** export moved out of the NXC Collector toolbar into the Reports module (EXPORTS block). The export itself is unchanged.

### 🗡 HashKiller — ADD BY PASSWORD

Paste or upload a plaintext password list (one per line); each password is hashed to NT locally and stored as a `hash:plaintext` pair — a quick way to push a wordlist or a batch of known passwords straight into the global hash database without going through hashcat.

- **Fix:** passwords starting with `#` are no longer dropped as "comments" (`#` is a valid password character). Only blank lines are skipped.

### 🧰 New operator script — `dicgenerat.py`

`nxc_collector --install` now also installs **`dicgenerat.py`**, a hashcat dictionary generator for cracking the project's uncracked hashes. It pulls the workspace's credentials from the server (API) and produces two files: `<ws>_base.txt` (unique passwords + logins + domains + DPAPI creds) and `<ws>_mutated.txt` (login mutations — strip → EN↔RU transliteration → English-keyboard-layout → case variants → charset/year tails). Feed the result to hashcat together with the project's uncracked hashes:

```bash
hashcat -a 0 -m 1000 <project>_hashes.txt <project>_mutated.txt
```

It can also mutate logins from a local file instead of the API — `dicgenerat --offline-file logins.txt` (no server/config needed, same mutations).

See the [Operator Scripts Reference](wiki/en/reference/Operator-Scripts-Reference.md).

### 📦 Installation

- Added **`requirements.txt`** — install with `pip install -r requirements.txt`.
- **Fix:** added the missing **`python-multipart`** dependency, required for every file upload (HashKiller DB / potfile / password list, Toolbox XLSX import). Without it those endpoints failed.
- New **offline Windows installer** (`offline_windows_installer/`): installs Python and every dependency on an air-gapped Windows machine with no internet — `install.bat` + bundled wheels + bundled Python, with an automatic fallback if pip can't run.

### 🗂 Projects page

Projects in every tab (Active / Archive / Recycle) are now sorted by creation date, newest first.

### 🐛 Fixes

- Sidebar navigation wiring for the new module (click-to-open, active highlight, deep-link).
