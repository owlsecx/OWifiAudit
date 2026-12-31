# OWifiAudit — Wi-Fi Security Auditor
# Read-only wireless environment and security auditor. Discovers interfaces
# (iw / nmcli / sysfs), scans nearby networks through system tooling, decodes
# security (WEP/WPA/WPA2/WPA3/OWE, WPS), assesses posture with severity-scored
# findings (open networks, weak crypto, evil-twin / lure SSIDs, channel
# interference), inspects the current link and saved profiles (NetworkManager /
# iwd / wpa_supplicant), renders a spectrum view, and exports TXT/MD/JSON/CSV.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
