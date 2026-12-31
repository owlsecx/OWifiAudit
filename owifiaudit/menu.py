from __future__ import annotations

from .interactive import module_compare
import sys
import time

from .colours import C, color, no_color
from .identity import __website__
from .interactive import module_about, module_assess, module_current, module_full, module_interfaces, module_offline, module_oui, module_profiles, module_rogue, module_scan, module_settings, module_spectrum
from .ui import banner, clear, err, pause, terminal_width, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Interfaces",          "wireless adapters, driver, bands, state"),
    ("2",  C.GREEN,   "Scan Networks",       "nearby SSIDs, signal, security, WPS"),
    ("3",  C.GREEN,   "Security Assessment", "findings + severity + remediation"),
    ("4",  C.CYAN,    "Rogue / Evil-Twin",   "cloned SSIDs, karma lures, ad-hoc"),
    ("5",  C.CYAN,    "Spectrum & Channels", "occupancy chart + recommendation"),
    ("6",  C.CYAN,    "Current Connection",  "link, security, gateway, MAC privacy"),
    ("7",  C.CYAN,    "Saved Profiles",      "open/auto-join, 802.1X, secret storage"),
    ("8",  C.MAGENTA, "Full Audit Report",   "everything → TXT / MD / JSON / CSV"),
    ("9",  C.MAGENTA, "OUI Lookup",          "BSSID → vendor"),
    ("10", C.BLUE,    "Offline Analysis",    "parse captured nmcli / iw / iwlist output"),
    ("C",  C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "backend, timeout, interface, sudo ..."),
    ("A",  C.YELLOW,  "About",               "version & ethics"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_interfaces,
    "2":  module_scan,
    "3":  module_assess,
    "4":  module_rogue,
    "5":  module_spectrum,
    "6":  module_current,
    "7":  module_profiles,
    "8":  module_full,
    "9":  module_oui,
    "10": module_offline,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
