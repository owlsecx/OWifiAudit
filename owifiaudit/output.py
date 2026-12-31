from __future__ import annotations

from .oui import normalize_mac
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .colours import C, color
from .config_store import CONFIG, _APP_DIR
from .interfaces import parse_nmcli_terse
from .report import format_report, report_to_txt
from .scan_parsers import NMCLI_SCAN_FIELDS, parse_iw_scan, parse_iwlist_scan, parse_nmcli_scan
from .ui import err, info, ok, stamp, warn

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(rep: Dict[str, Any], label: str = "audit") -> None:
    """Format picker → save chooser."""
    if not rep:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  HTML")
    fmt = {"1": "txt", "2": "md", "3": "json", "4": "csv", "5": "html"}.get(
        input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1", "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    data = format_report(rep, fmt)
    offer_save(data, f"owifiaudit-{label}-{ts}.{fmt}", ask_first=False)
    offer_clipboard(data if fmt != "json" else report_to_txt(rep))

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")

# ═══════════════════════════════════════════════════════════════
# OFFLINE PARSING (captured nmcli / iw / iwlist output)
# ═══════════════════════════════════════════════════════════════

def detect_format(text: str) -> str:
    if re.search(r"^BSS\s+[0-9A-Fa-f:]{17}", text or "", re.M):
        return "iw"
    if re.search(r"Cell\s+\d+\s*-\s*Address:", text or ""):
        return "iwlist"
    return "nmcli"

def parse_any(text: str, fmt: str = "auto") -> Tuple[str, List[Dict[str, Any]]]:
    fmt = detect_format(text) if fmt == "auto" else fmt
    if fmt == "iw":
        return fmt, parse_iw_scan(text)
    if fmt == "iwlist":
        return fmt, parse_iwlist_scan(text)
    # nmcli terse: accept with or without the IN-USE column
    lines = [l for l in (text or "").splitlines() if l.strip()]
    fields = NMCLI_SCAN_FIELDS
    if lines and not re.match(r"^[ *]?:", lines[0]) and len(parse_nmcli_terse(lines[0])) == 10:
        fields = NMCLI_SCAN_FIELDS[1:]
    return "nmcli", parse_nmcli_scan(text, fields)

def offline_scan_result(text: str, fmt: str = "auto", label: str = "offline") -> Dict[str, Any]:
    used, nets = parse_any(text, fmt)
    nets = [n for n in nets if normalize_mac(n["bssid"])]     # a line without an address is no network
    nets.sort(key=lambda n: -(n["signal_dbm"] if n["signal_dbm"] is not None else -200))
    return {"interface": label, "backend": f"offline:{used}", "networks": nets,
            "notes": [f"parsed {len(nets)} BSSID(s) from captured {used} output"],
            "timestamp": stamp()}
