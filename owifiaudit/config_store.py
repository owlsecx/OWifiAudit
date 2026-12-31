from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui import err

_APP_DIR     = Path.home() / "OWifiAudit"
_CONFIG_FILE = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "timeout":         15.0,     # per external command (seconds)
    "scan_backend":    "auto",   # auto | nmcli | iw | iwlist
    "rescan":          True,     # ask nmcli to trigger a fresh scan
    "interface":       "",       # preferred wireless interface ("" = auto)
    "min_signal":      -95,      # ignore networks weaker than this (dBm)
    "show_hidden":     True,
    "use_sudo":        False,    # try 'sudo -n' for iw / iwlist scans
    "save_dir":        str(_APP_DIR),
    "clipboard":       True,
}

_ALLOWED_BACKENDS = ("auto", "nmcli", "iw", "iwlist")

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    if cfg.get("scan_backend") not in _ALLOWED_BACKENDS:
        cfg["scan_backend"] = "auto"
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
