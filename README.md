<h1 align="center">🦉 OWifiAudit</h1>

<p align="center"><b>Wi-Fi Security Auditor</b><br/>
interfaces · scan · assess · evil-twin · WPS · spectrum · current link · profiles · channels · report</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OWifiAudit/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **READ-ONLY.** OWifiAudit never transmits, injects, deauthenticates or
> associates. It reads what the system's own wireless tooling reports and
> assesses it. Audit only networks and devices you are authorised to assess.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

OWifiAudit is a read-only **Wi-Fi security auditor** for Linux. It discovers
your wireless interfaces (via `iw`, `nmcli` and sysfs — driver, MAC, state, PHY
capabilities and 2.4 / 5 / 6 GHz band support), passively scans nearby networks
through the system tooling, and classifies each network's security
(WEP / WPA / WPA2 / WPA3 / OWE, WPS state, cipher and AKM suites).

From that inventory it **assesses posture**: open and weakly-encrypted networks,
WPS exposure, downgrade-prone configs, **evil-twin** and lure SSIDs (duplicate
BSSIDs for one SSID, known hotspot-lure names, suspicious vendor OUIs), and
**channel interference** on 2.4 GHz with channel recommendations. Each finding
is severity-scored into a grade and posture. It also inspects the **current
connection** (link quality, randomization, gateway) and **saved profiles**
(NetworkManager, iwd, wpa_supplicant — including key-file permissions), draws a
text **spectrum** view, and exports a report to **HTML / TXT / Markdown / JSON / CSV**.

## 💭 Why I built this

The wireless auditing tools out there mostly want a monitor-mode card and are
one deauth away from being an attack tool. Most of the time I just want to know,
safely, what my own airspace looks like — which of my networks are open or on
WPS, whether there's a twin of my SSID nearby, which channel is congested, and
whether my saved profiles leak keys with bad file permissions. OWifiAudit does
all of that read-only, through the tooling already on the box, so it's safe to
run on production kit and won't disturb a single client.

## ✨ Features

- **Interfaces** — `iw` / `nmcli` / sysfs discovery, bands, PHY caps, rfkill
- **Scan** — passive network scan via system tooling, SSID/BSSID/signal/channel
- **Security** — WEP/WPA/WPA2/WPA3/OWE classification, WPS, cipher & AKM suites
- **Assess** — severity-scored findings, grade & posture
- **Evil-twin** — duplicate-BSSID, lure-SSID and suspicious-vendor detection
- **Spectrum** — 2.4 GHz interference + channel recommendations, text spectrum
- **Current link** — quality, MAC randomization, gateway
- **Profiles** — NetworkManager / iwd / wpa_supplicant audit, key-file perms
- **OUI** — vendor lookup, locally-administered / multicast MAC detection
- **Reports** — HTML, TXT, Markdown, JSON, CSV; offline audit of saved nmcli / iw / iwlist output
- Interactive menu and full CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Wi-Fi network is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OWifiAudit.git
cd OWifiAudit
pip install .           # installs the `OWifiAudit` command
# or: python3 -m owifiaudit
```

Pure standard library — no third-party dependencies. Uses the system's own
`iw`, `nmcli`, `iwlist`, `rfkill` when present and degrades gracefully when not.

## 🚀 Usage

```bash
OWifiAudit                      # interactive menu
OWifiAudit --scan                # scan + assess, human report
OWifiAudit --all --format json -o audit.json
OWifiAudit --parse scan.txt      # audit saved nmcli / iw / iwlist output
OWifiAudit --version
OWifiAudit --parse scan.txt -o report.html            # the file name decides the format
OWifiAudit --parse scan.txt --accept accepted.json    # known exceptions, see below
OWifiAudit --parse scan.txt --baseline old.json       # new and resolved findings
OWifiAudit --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file without a Wi-Fi network, `2` the
`--fail-on` level was reached (with a comparison: by a new finding).

### Accepted findings

```json
[
  {"rule": "open", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`rule` is the `check` of a finding in the JSON, CSV or HTML report. `where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`owifiaudit/`): `identity`, `colours`, `ui`, `config_store`,
`severity`, `oui`, `commands`, `radio`, `interfaces`, `networks`,
`scan_parsers`, `scan`, `assess`, `current`, `profiles`, `render`, `report`,
`output`, `interactive`, `menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `view`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OWifiAudit/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
