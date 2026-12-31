from __future__ import annotations

import re
from typing import Optional

from .colours import C, color

def freq_to_channel(freq: int) -> int:
    """MHz → IEEE channel number (2.4, 5, 6 GHz). 0 if unknown."""
    if freq <= 0:
        return 0
    if freq == 2484:
        return 14
    if 2412 <= freq < 2484:
        return (freq - 2407) // 5
    if 5150 <= freq <= 5895:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    if 4915 <= freq <= 4980:
        return (freq - 4000) // 5
    return 0

def channel_to_freq(ch: int, band: str = "") -> int:
    if ch <= 0:
        return 0
    if band == "6":
        return 5950 + ch * 5
    if ch == 14:
        return 2484
    if 1 <= ch <= 13 and band != "5":
        return 2407 + ch * 5
    if 32 <= ch <= 177:
        return 5000 + ch * 5
    return 0

def freq_band(freq: int) -> str:
    if 2400 <= freq < 2500:
        return "2.4"
    if 4900 <= freq < 5925:
        return "5"
    if 5925 <= freq <= 7125:
        return "6"
    return "?"

_DFS_5GHZ = set(range(52, 65, 4)) | set(range(100, 145, 4))
_UNII1_5GHZ = [36, 40, 44, 48]
_UNII3_5GHZ = [149, 153, 157, 161, 165]

def is_dfs_channel(ch: int) -> bool:
    return ch in _DFS_5GHZ

def parse_freq(text: str) -> int:
    """'2437', '2437 MHz', '2437.0', '2.437 GHz' → 2437."""
    s = (text or "").strip()
    m = re.search(r"(\d+(?:\.\d+)?)\s*(GHz|MHz)?", s, re.I)
    if not m:
        return 0
    v = float(m.group(1))
    unit = (m.group(2) or "").lower()
    if unit == "ghz" or v < 100:
        v *= 1000
    return int(round(v))

def pct_to_dbm(pct: int) -> int:
    """NetworkManager-style quality % → approx dBm (inverse of its mapping)."""
    pct = max(0, min(100, int(pct)))
    return int(round(pct / 2 - 100))

def dbm_to_pct(dbm: float) -> int:
    if dbm >= -50:
        return 100
    if dbm <= -100:
        return 0
    return int(round(2 * (dbm + 100)))

def signal_bars(dbm: Optional[float]) -> str:
    if dbm is None:
        return "····"
    for lim, bars in ((-55, "▂▄▆█"), (-67, "▂▄▆·"), (-75, "▂▄··"), (-85, "▂···")):
        if dbm >= lim:
            return bars
    return "····"

def signal_quality(dbm: Optional[float]) -> str:
    if dbm is None:
        return "unknown"
    if dbm >= -55:
        return "excellent"
    if dbm >= -67:
        return "good"
    if dbm >= -75:
        return "fair"
    if dbm >= -85:
        return "weak"
    return "very weak"

def signal_colored(dbm: Optional[float]) -> str:
    if dbm is None:
        return color("  n/a", C.DIM)
    c = C.GREEN if dbm >= -67 else (C.YELLOW if dbm >= -75 else C.RED)
    return color(f"{int(dbm):>4} {signal_bars(dbm)}", c)
