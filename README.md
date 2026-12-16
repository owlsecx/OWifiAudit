# 🦉 OWifiAudit

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OWifiAudit** — Wi-Fi Security Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview


OWifiAudit is a wireless-network security auditing tool that surveys nearby Wi-Fi networks and assesses their encryption and configuration posture. It enumerates access points, identifies weak or open security (WEP/WPA/WPS), and reports signal, channel and vendor details. It is intended strictly for authorized wireless assessments.

---

## ✨ Features


- Access-point discovery with SSID, BSSID, channel and signal strength
- Encryption posture assessment (open, WEP, WPA/WPA2/WPA3, WPS exposure)
- OUI vendor identification for discovered access points
- Rogue/weak-network flagging for defensive review
- Structured export of survey results for reporting
- Offline analysis of saved nmcli / iw / iwlist output (--parse)

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OWifiAudit --interfaces
./OWifiAudit --scan
./OWifiAudit --scan --iface wlan0 --spectrum channel chart too
./OWifiAudit --current
./OWifiAudit --profiles
./OWifiAudit --all -o report.md
./OWifiAudit --scan --json --fail-on high
./OWifiAudit --parse capture.txt
./OWifiAudit --oui 00:13:37:aa:bb:cc
./OWifiAudit --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OWifiAudit --help   # watch every network call
firejail --net=none ./OWifiAudit --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
