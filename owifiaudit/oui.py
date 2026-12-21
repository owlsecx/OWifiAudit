from __future__ import annotations

import re
from typing import Dict

_OUI_RAW: Dict[str, str] = {
    # Apple
    "00:03:93": "Apple", "00:0A:95": "Apple", "00:1B:63": "Apple",
    "00:1E:C2": "Apple", "00:25:00": "Apple", "28:CF:E9": "Apple",
    "3C:07:54": "Apple", "40:6C:8F": "Apple", "70:56:81": "Apple",
    "7C:D1:C3": "Apple", "A4:5E:60": "Apple", "AC:BC:32": "Apple",
    "F0:18:98": "Apple", "D0:81:7A": "Apple", "88:66:5A": "Apple",
    # Cisco / Meraki
    "00:00:0C": "Cisco", "00:1A:A1": "Cisco", "00:1B:D4": "Cisco",
    "00:40:96": "Cisco Aironet", "00:18:0A": "Cisco Meraki",
    "88:15:44": "Cisco Meraki", "E0:55:3D": "Cisco Meraki",
    "0C:8D:DB": "Cisco Meraki",
    # TP-Link
    "14:CC:20": "TP-Link", "50:C7:BF": "TP-Link", "60:E3:27": "TP-Link",
    "98:DE:D0": "TP-Link", "C0:4A:00": "TP-Link", "EC:08:6B": "TP-Link",
    "F4:F2:6D": "TP-Link", "A4:2B:B0": "TP-Link", "30:B5:C2": "TP-Link",
    "54:C8:0F": "TP-Link",
    # Netgear
    "00:09:5B": "Netgear", "00:14:6C": "Netgear", "00:1E:2A": "Netgear",
    "20:4E:7F": "Netgear", "28:C6:8E": "Netgear", "A0:21:B7": "Netgear",
    "C0:3F:0E": "Netgear", "E0:91:F5": "Netgear", "9C:3D:CF": "Netgear",
    "44:94:FC": "Netgear",
    # Linksys
    "00:06:25": "Linksys", "00:0C:41": "Linksys", "00:12:17": "Linksys",
    "00:14:BF": "Linksys", "00:18:39": "Linksys", "00:1A:70": "Linksys",
    "00:21:29": "Linksys", "00:22:6B": "Linksys", "00:25:9C": "Linksys",
    "C0:56:27": "Linksys", "58:6D:8F": "Linksys", "20:AA:4B": "Linksys",
    # D-Link
    "00:05:5D": "D-Link", "00:0D:88": "D-Link", "00:11:95": "D-Link",
    "00:13:46": "D-Link", "00:15:E9": "D-Link", "00:17:9A": "D-Link",
    "00:19:5B": "D-Link", "00:1B:11": "D-Link", "00:1C:F0": "D-Link",
    "00:1E:58": "D-Link", "1C:7E:E5": "D-Link", "28:10:7B": "D-Link",
    "B8:A3:86": "D-Link", "C8:BE:19": "D-Link", "F0:7D:68": "D-Link",
    # ASUS
    "00:0C:6E": "ASUS", "00:11:2F": "ASUS", "00:15:F2": "ASUS",
    "00:1A:92": "ASUS", "00:1D:60": "ASUS", "00:1F:C6": "ASUS",
    "00:22:15": "ASUS", "00:24:8C": "ASUS", "08:60:6E": "ASUS",
    "10:BF:48": "ASUS", "2C:56:DC": "ASUS", "50:46:5D": "ASUS",
    "AC:22:0B": "ASUS", "BC:EE:7B": "ASUS", "F8:32:E4": "ASUS",
    "04:D4:C4": "ASUS",
    # Ubiquiti
    "00:15:6D": "Ubiquiti", "00:27:22": "Ubiquiti", "04:18:D6": "Ubiquiti",
    "24:A4:3C": "Ubiquiti", "44:D9:E7": "Ubiquiti", "68:72:51": "Ubiquiti",
    "78:8A:20": "Ubiquiti", "80:2A:A8": "Ubiquiti", "B4:FB:E4": "Ubiquiti",
    "DC:9F:DB": "Ubiquiti", "F0:9F:C2": "Ubiquiti", "FC:EC:DA": "Ubiquiti",
    "74:83:C2": "Ubiquiti", "E0:63:DA": "Ubiquiti",
    # Aruba (HPE)
    "00:0B:86": "Aruba", "00:1A:1E": "Aruba", "00:24:6C": "Aruba",
    "04:BD:88": "Aruba", "18:64:72": "Aruba", "20:4C:03": "Aruba",
    "24:DE:C6": "Aruba", "6C:F3:7F": "Aruba", "94:B4:0F": "Aruba",
    "D8:C7:C8": "Aruba", "AC:A3:1E": "Aruba",
    # Ruckus
    "00:1D:2E": "Ruckus", "00:22:7F": "Ruckus", "00:24:82": "Ruckus",
    "04:4F:AA": "Ruckus", "2C:5D:93": "Ruckus", "54:3D:37": "Ruckus",
    "58:B6:33": "Ruckus", "74:91:1A": "Ruckus", "C0:8A:DE": "Ruckus",
    "EC:58:EA": "Ruckus",
    # Huawei
    "00:18:82": "Huawei", "00:1E:10": "Huawei", "00:25:9E": "Huawei",
    "00:46:4B": "Huawei", "04:BD:70": "Huawei", "20:F3:A3": "Huawei",
    "28:6E:D4": "Huawei", "48:46:FB": "Huawei", "70:72:3C": "Huawei",
    "80:B6:86": "Huawei", "AC:E2:15": "Huawei", "E0:24:7F": "Huawei",
    "F4:C7:14": "Huawei",
    # ZTE
    "00:15:EB": "ZTE", "00:19:C6": "ZTE", "00:1E:73": "ZTE",
    "00:26:ED": "ZTE", "34:4B:50": "ZTE", "4C:09:B4": "ZTE",
    "98:F4:28": "ZTE", "D0:15:4A": "ZTE",
    # Samsung
    "00:00:F0": "Samsung", "00:07:AB": "Samsung", "00:12:47": "Samsung",
    "00:15:99": "Samsung", "00:16:32": "Samsung", "00:1D:25": "Samsung",
    "00:21:19": "Samsung", "5C:0A:5B": "Samsung", "8C:77:12": "Samsung",
    "BC:85:56": "Samsung", "F4:7B:5E": "Samsung",
    # Intel
    "00:02:B3": "Intel", "00:0E:35": "Intel", "00:13:02": "Intel",
    "00:13:E8": "Intel", "00:16:EA": "Intel", "00:1B:21": "Intel",
    "00:1C:BF": "Intel", "00:1E:64": "Intel", "00:21:5C": "Intel",
    "00:24:D7": "Intel", "3C:A9:F4": "Intel", "60:67:20": "Intel",
    "7C:5C:F8": "Intel", "A0:88:B4": "Intel", "F8:16:54": "Intel",
    # Chipset vendors
    "00:03:7F": "Qualcomm Atheros", "00:10:18": "Broadcom",
    "00:0A:F7": "Broadcom", "00:1B:E9": "Broadcom",
    "00:E0:4C": "Realtek", "00:0C:43": "Ralink / MediaTek",
    "00:0C:E7": "MediaTek",
    # Espressif (ESP8266 / ESP32)
    "24:0A:C4": "Espressif", "24:6F:28": "Espressif", "30:AE:A4": "Espressif",
    "3C:71:BF": "Espressif", "84:0D:8E": "Espressif", "A4:CF:12": "Espressif",
    "AC:67:B2": "Espressif", "BC:DD:C2": "Espressif", "CC:50:E3": "Espressif",
    "EC:FA:BC": "Espressif", "5C:CF:7F": "Espressif", "60:01:94": "Espressif",
    "18:FE:34": "Espressif",
    # Raspberry Pi
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi", "D8:3A:DD": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    # Pentest / SDR / adapters
    "00:13:37": "Hak5", "00:C0:CA": "Alfa Network",
    # AVM (FRITZ!Box)
    "00:04:0E": "AVM", "00:1F:3F": "AVM", "00:24:FE": "AVM",
    "34:31:C4": "AVM", "3C:A6:2F": "AVM", "7C:FF:4D": "AVM",
    "C0:25:06": "AVM", "E0:28:6D": "AVM",
    # MikroTik
    "00:0C:42": "MikroTik", "4C:5E:0C": "MikroTik", "64:D1:54": "MikroTik",
    "6C:3B:6B": "MikroTik", "B8:69:F4": "MikroTik", "CC:2D:E0": "MikroTik",
    "D4:CA:6D": "MikroTik", "E4:8D:8C": "MikroTik",
    # Google / Amazon / Xiaomi
    "00:1A:11": "Google", "3C:5A:B4": "Google", "54:60:09": "Google",
    "F4:F5:D8": "Google", "F4:F5:E8": "Google",
    "44:65:0D": "Amazon", "68:37:E9": "Amazon", "74:C2:46": "Amazon",
    "FC:65:DE": "Amazon", "84:D6:D0": "Amazon",
    "28:6C:07": "Xiaomi", "64:09:80": "Xiaomi", "78:11:DC": "Xiaomi",
    "8C:BE:BE": "Xiaomi", "F8:A4:5F": "Xiaomi", "50:64:2B": "Xiaomi",
    # Enterprise / SMB
    "00:09:0F": "Fortinet", "90:6C:AC": "Fortinet", "70:4C:A5": "Fortinet",
    "5C:5B:35": "Juniper Mist", "00:04:96": "Extreme Networks",
    "00:13:49": "Zyxel", "00:19:CB": "Zyxel", "00:23:F8": "Zyxel",
    "40:4A:03": "Zyxel", "B0:B2:DC": "Zyxel", "5C:F4:AB": "Zyxel",
    "C8:3A:35": "Tenda", "50:2B:73": "Tenda",
    "00:11:50": "Belkin", "00:17:3F": "Belkin", "00:1C:DF": "Belkin",
    "08:86:3B": "Belkin", "94:10:3E": "Belkin", "EC:1A:59": "Belkin",
    "00:07:40": "Buffalo", "00:16:01": "Buffalo", "00:24:A5": "Buffalo",
    "10:6F:3F": "Buffalo", "00:0E:2E": "Edimax", "74:DA:38": "Edimax",
    "00:15:5D": "Microsoft Hyper-V", "00:50:56": "VMware",
}

OUI_TABLE: Dict[str, str] = {k.upper().replace("-", ":"): v for k, v in _OUI_RAW.items()}

_SUSPICIOUS_VENDORS = {"Espressif", "Raspberry Pi", "Hak5", "Alfa Network"}

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2})([:-]?)([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})"
                     r"\2([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})$")

def normalize_mac(mac: str) -> str:
    """Return AA:BB:CC:DD:EE:FF or '' if the input is not a MAC address."""
    m = _MAC_RE.match((mac or "").strip().replace("\\:", ":"))
    if not m:
        return ""
    g = m.groups()
    return ":".join(x.upper() for x in (g[0], g[2], g[3], g[4], g[5], g[6]))

def is_locally_administered(mac: str) -> bool:
    mac = normalize_mac(mac)
    if not mac:
        return False
    return bool(int(mac[:2], 16) & 0x02)

def is_multicast_mac(mac: str) -> bool:
    mac = normalize_mac(mac)
    return bool(mac) and bool(int(mac[:2], 16) & 0x01)

def oui_lookup(mac: str) -> str:
    """Vendor for a MAC; 'Randomised/LAA' for locally-administered addresses."""
    mac = normalize_mac(mac)
    if not mac:
        return ""
    v = OUI_TABLE.get(mac[:8])
    if v:
        return v
    if is_locally_administered(mac):
        # Many vendors derive extra BSSIDs by flipping the LAA bit of their OUI.
        base = "%02X" % (int(mac[:2], 16) & ~0x02) + mac[2:8]
        v2 = OUI_TABLE.get(base)
        return f"{v2} (virtual BSSID)" if v2 else "Randomised/LAA"
    return "Unknown"

def vendor_is_suspicious(vendor: str) -> bool:
    return any(vendor.startswith(s) for s in _SUSPICIOUS_VENDORS)
