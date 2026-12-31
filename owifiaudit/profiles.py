from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from .commands import run_cmd, which
from .current import parse_nmcli_kv
from .interfaces import parse_nmcli_terse
from .severity import finding, sort_findings

_NM_KEYFILE_DIR = Path("/etc/NetworkManager/system-connections")
_IWD_DIR = Path("/var/lib/iwd")
_WPA_SUPP_FILES = [Path("/etc/wpa_supplicant/wpa_supplicant.conf"),
                   Path("/etc/wpa_supplicant.conf")]

def _profile_from_kv(name: str, kv: Dict[str, str]) -> Dict[str, Any]:
    def g(k: str) -> str:
        v = kv.get(k, "")
        return "" if v == "--" else v
    km = g("802-11-wireless-security.key-mgmt")
    wep = bool(g("802-11-wireless-security.wep-key-type") or
               g("802-11-wireless-security.wep-tx-keyidx") not in ("", "0")) and km in ("none", "")
    if km == "none":
        sec = "WEP"
    elif not km:
        sec = "OPEN"
    else:
        sec = {"wpa-psk": "WPA-PSK", "sae": "WPA3-SAE", "wpa-eap": "802.1X",
               "wpa-eap-suite-b-192": "802.1X Suite-B", "owe": "OWE",
               "ieee8021x": "Dynamic WEP"}.get(km, km)
    psk_flags = g("802-11-wireless-security.psk-flags")
    return {
        "name": name, "source": "NetworkManager",
        "ssid": g("802-11-wireless.ssid"),
        "security": sec, "key_mgmt": km, "wep_hint": wep,
        "autoconnect": g("connection.autoconnect").lower() in ("yes", "true", ""),
        "hidden": g("802-11-wireless.hidden").lower() in ("yes", "true"),
        "cloned_mac": g("802-11-wireless.cloned-mac-address"),
        "psk_storage": ("none stored" if not km or km in ("none", "owe", "wpa-eap") else
                        "agent/keyring" if psk_flags.startswith("1") else
                        "not saved (ask)" if psk_flags.startswith("2") else
                        "system keyfile"),
        "pmf": g("802-11-wireless-security.pmf"),
        "eap": g("802-1x.eap"),
        "phase2": g("802-1x.phase2-auth") or g("802-1x.phase2-autheap"),
        "ca_cert": bool(g("802-1x.ca-cert") or g("802-1x.ca-path")),
        "system_ca": g("802-1x.system-ca-certs").lower() in ("yes", "true"),
        "domain_check": bool(g("802-1x.domain-suffix-match") or g("802-1x.domain-match") or
                             g("802-1x.altsubject-matches") or g("802-1x.subject-match")),
        "permissions": g("connection.permissions"),
        "keyfile_mode": "",
    }

def _keyfile_perms() -> Dict[str, str]:
    """Map NM keyfile basename → octal mode (we only stat, never read secrets)."""
    out: Dict[str, str] = {}
    try:
        for p in _NM_KEYFILE_DIR.iterdir():
            try:
                out[p.stem] = oct(p.stat().st_mode & 0o777)
            except OSError:
                continue
    except OSError:
        pass
    return out

def list_nm_profiles(notes: List[str]) -> List[Dict[str, Any]]:
    if not which("nmcli"):
        notes.append("nmcli not installed — NetworkManager profiles skipped")
        return []
    r = run_cmd(["nmcli", "-t", "-f", "NAME,UUID,TYPE", "connection", "show"], timeout=10)
    if not r.ok:
        notes.append(r.summary())
        return []
    perms = _keyfile_perms()
    out: List[Dict[str, Any]] = []
    for line in r.out.splitlines():
        f = parse_nmcli_terse(line)
        if len(f) < 3 or f[2] not in ("802-11-wireless", "wifi"):
            continue
        name, uuid = f[0], f[1]
        r2 = run_cmd(["nmcli", "-t", "connection", "show", uuid], timeout=10)
        kv = parse_nmcli_kv(r2.out) if r2.ok else {}
        if not r2.ok:
            notes.append(f"cannot read profile '{name}': {r2.summary()}")
        p = _profile_from_kv(name, kv)
        p["uuid"] = uuid
        p["keyfile_mode"] = perms.get(name, "")
        out.append(p)
    return out

def list_iwd_profiles(notes: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        entries = sorted(_IWD_DIR.iterdir())
    except PermissionError:
        if _IWD_DIR.exists():
            notes.append("iwd profiles exist but /var/lib/iwd is not readable (root only)")
        return out
    except OSError:
        return out
    for p in entries:
        ext = p.suffix.lower()
        if ext not in (".psk", ".open", ".8021x"):
            continue
        name = p.stem
        if name.startswith("="):  # hex-encoded SSID
            try:
                name = bytes.fromhex(name[1:]).decode("utf-8", errors="replace")
            except ValueError:
                pass
        autoconnect = True
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
            autoconnect = not re.search(r"^\s*AutoConnect\s*=\s*false", txt, re.M | re.I)
        except OSError:
            pass
        out.append({"name": name, "source": "iwd", "ssid": name,
                    "security": {".psk": "WPA-PSK/SAE", ".open": "OPEN", ".8021x": "802.1X"}[ext],
                    "key_mgmt": ext[1:], "autoconnect": autoconnect, "hidden": False,
                    "cloned_mac": "", "psk_storage": "iwd file" if ext == ".psk" else "none stored",
                    "eap": "", "phase2": "", "ca_cert": True, "system_ca": False,
                    "domain_check": True, "permissions": "", "pmf": "",
                    "keyfile_mode": oct(p.stat().st_mode & 0o777), "wep_hint": False})
    return out

def list_wpa_supplicant_profiles(notes: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for f in _WPA_SUPP_FILES:
        try:
            txt = f.read_text(encoding="utf-8", errors="replace")
            mode = oct(f.stat().st_mode & 0o777)
        except PermissionError:
            notes.append(f"{f} exists but is not readable (good)")
            continue
        except OSError:
            continue
        for blk in re.findall(r"network\s*=\s*\{(.*?)\}", txt, re.S):
            def gv(k: str) -> str:
                m = re.search(rf"^\s*{k}\s*=\s*(.+)$", blk, re.M)
                return m.group(1).strip().strip('"') if m else ""
            km = gv("key_mgmt").upper()
            has_psk = bool(gv("psk") or gv("sae_password"))
            has_wep = bool(gv("wep_key0") or gv("wep_key1"))
            if has_wep:
                sec = "WEP"
            elif "SAE" in km:
                sec = "WPA3-SAE"
            elif "EAP" in km:
                sec = "802.1X"
            elif km == "NONE":
                sec = "OPEN"
            else:
                sec = "WPA-PSK" if has_psk or not km else km
            out.append({"name": gv("ssid") or "?", "source": f"wpa_supplicant ({f.name})",
                        "ssid": gv("ssid"), "security": sec, "key_mgmt": km.lower(),
                        "autoconnect": gv("disabled") != "1", "hidden": gv("scan_ssid") == "1",
                        "cloned_mac": gv("mac_addr"), "eap": gv("eap"), "phase2": gv("phase2"),
                        "ca_cert": bool(gv("ca_cert")), "system_ca": False,
                        "domain_check": bool(gv("domain_suffix_match") or gv("domain_match")),
                        "psk_storage": "plaintext config" if has_psk else "none stored",
                        "permissions": "", "pmf": gv("ieee80211w"),
                        "keyfile_mode": mode, "wep_hint": has_wep})
    return out

def audit_profiles() -> Dict[str, Any]:
    notes: List[str] = []
    profs = list_nm_profiles(notes) + list_iwd_profiles(notes) + list_wpa_supplicant_profiles(notes)
    return {"profiles": profs, "notes": notes, "findings": profile_findings(profs)}

def profile_findings(profs: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    if not profs:
        ff.append(finding("profiles", "no-profiles", "info", "No saved Wi-Fi profiles found",
                          "Nothing to audit (or the profile stores are not readable)."))
        return ff
    for p in profs:
        t = f"{p['name']} ({p['source']})"
        sec = p["security"]
        if sec == "OPEN":
            sev = "medium" if p["autoconnect"] else "low"
            ff.append(finding("profiles", "saved-open", sev,
                              f"Saved open network{' with auto-connect' if p['autoconnect'] else ''}: "
                              f"{p['name']}",
                              "Devices actively probe for saved open SSIDs; anyone can impersonate "
                              "them (karma attack) and the device will join silently.",
                              "Delete the profile, or disable auto-connect for it.", target=t))
        elif sec in ("WEP", "Dynamic WEP") or p.get("wep_hint"):
            ff.append(finding("profiles", "saved-wep", "high", f"Saved WEP profile: {p['name']}",
                              "WEP keys are trivially recoverable.",
                              "Remove the profile and upgrade the network.", target=t))
        elif sec == "WPA-PSK":
            ff.append(finding("profiles", "saved-psk", "info", f"WPA-PSK profile: {p['name']}",
                              "Pre-shared key profile (passphrase stored: "
                              f"{p['psk_storage']}).",
                              "Prefer SAE (WPA3) where the AP supports it.", target=t))
        if sec.startswith("802.1X"):
            eap = (p.get("eap") or "").lower()
            if any(x in eap for x in ("md5", "leap")):
                ff.append(finding("profiles", "eap-weak", "high",
                                  f"Weak EAP method '{eap}': {p['name']}",
                                  "EAP-MD5 / LEAP leak crackable challenge-responses.",
                                  "Use EAP-TLS or PEAP/TTLS with server validation.", target=t))
            if not p.get("ca_cert") and not p.get("system_ca"):
                ff.append(finding("profiles", "eap-no-ca", "high",
                                  f"802.1X without server certificate validation: {p['name']}",
                                  "Without a CA certificate a rogue RADIUS server (evil twin) can "
                                  "harvest your enterprise credentials (e.g. MSCHAPv2 hashes).",
                                  "Set 802-1x.ca-cert (or system-ca-certs yes) for the profile.",
                                  target=t))
            if not p.get("domain_check"):
                ff.append(finding("profiles", "eap-no-domain", "medium",
                                  f"802.1X without server name check: {p['name']}",
                                  "Any certificate signed by the trusted CA would be accepted.",
                                  "Set 802-1x.domain-suffix-match to your RADIUS server name.",
                                  target=t))
        if p.get("hidden"):
            ff.append(finding("profiles", "saved-hidden", "low",
                              f"Hidden-network profile probes by name: {p['name']}",
                              "The device broadcasts this SSID in probe requests wherever it goes.",
                              "Un-hide the SSID on the AP and clear the 'hidden' flag.", target=t))
        mode = p.get("keyfile_mode", "")
        if mode and p["psk_storage"] in ("system keyfile", "plaintext config", "iwd file"):
            try:
                if int(mode, 8) & 0o044:
                    ff.append(finding("profiles", "secret-readable", "high",
                                      f"Secret-bearing profile file is group/world readable: {p['name']}",
                                      f"File mode {mode} — other local users may read the passphrase.",
                                      "chmod 600 the file (owner root).", target=t))
            except ValueError:
                pass
        if p["psk_storage"] == "plaintext config":
            ff.append(finding("profiles", "plaintext-psk", "low",
                              f"Passphrase stored in plaintext config: {p['name']}",
                              "wpa_supplicant config contains a psk/sae_password line "
                              "(value not displayed).",
                              "Store a hashed PSK (wpa_passphrase) and restrict permissions.",
                              target=t))
        cm = (p.get("cloned_mac") or "").lower()
        if p["source"] == "NetworkManager" and cm in ("permanent", "preserve") and sec == "OPEN":
            ff.append(finding("privacy", "profile-mac", "low",
                              f"Open profile uses real MAC: {p['name']}",
                              "Public networks can track your device by its MAC.",
                              "Set cloned-mac-address to 'random' for public profiles.", target=t))
    if len(profs) >= 30:
        ff.append(finding("profiles", "many-profiles", "low", f"{len(profs)} saved Wi-Fi profiles",
                          "A long saved list widens the karma attack surface.",
                          "Prune profiles you no longer use."))
    return sort_findings(ff)
