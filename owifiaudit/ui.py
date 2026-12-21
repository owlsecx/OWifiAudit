from __future__ import annotations

import os
import re
import shutil
import textwrap
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .colours import C, color
from .identity import __author__, __version__, __website__

def _strip_ansi(s: str) -> str:
    """Strip ANSI escape codes to get printable length."""
    return re.sub(r"\033\[[0-9;]*m", "", s)

def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")

def pause() -> None:
    input(color("\n[↩] Press Enter to return...", C.YELLOW))

def terminal_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns

# ═══════════════════════════════════════════════════════════════
# UI PRIMITIVES
# ═══════════════════════════════════════════════════════════════

def banner() -> None:
    w = terminal_width()
    art = r"""
  ██████╗ ██╗    ██╗██╗███████╗██╗ █████╗ ██╗   ██╗██████╗ ██╗████████╗
 ██╔═══██╗██║    ██║██║██╔════╝██║██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
 ██║   ██║██║ █╗ ██║██║█████╗  ██║███████║██║   ██║██║  ██║██║   ██║
 ██║   ██║██║███╗██║██║██╔══╝  ██║██╔══██║██║   ██║██║  ██║██║   ██║
 ╚██████╔╝╚███╔███╔╝██║██║     ██║██║  ██║╚██████╔╝██████╔╝██║   ██║
  ╚═════╝  ╚══╝╚══╝ ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝"""
    print(color(art, C.CYAN))
    print(color(f"  Wi-Fi Environment & Security Auditor  v{__version__}", C.MAGENTA + C.BOLD))
    print(color("  Interfaces │ Scan │ Assess │ Evil-Twin │ WPS │ Spectrum │ Report", C.WHITE))
    print(color("  Read-only auditor — audit only networks you own or are authorised to test.", C.DIM))
    print()
    print(
        color("  Author  : ", C.DIM) + color(__author__, C.CYAN) +
        color("   │   Website : ", C.DIM) + color(__website__, C.CYAN)
    )
    print(color("─" * min(w, 70), C.CYAN))
    print()

def print_header(title: str) -> None:
    w = min(terminal_width(), 70)
    print()
    print(color("─" * w, C.CYAN))
    print(color(f"  ◈  {title}", C.BOLD + C.CYAN))
    print(color("─" * w, C.CYAN))

def section(title: str) -> None:
    print()
    print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def ok(msg: str)   -> None: print(f"  {color('[✔]', C.GREEN)} {color(msg, C.WHITE)}")
def err(msg: str)  -> None: print(f"  {color('[✘]', C.RED + C.BOLD)} {color(msg, C.WHITE)}")
def warn(msg: str) -> None: print(f"  {color('[!]', C.ORANGE)} {color(msg, C.ORANGE)}")
def info(msg: str) -> None: print(f"  {color('[*]', C.YELLOW)} {color(msg, C.DIM)}")
def hint(msg: str) -> None: print(f"  {color('[→]', C.BLUE)} {color(msg, C.DIM)}")

def stamp(utc: bool = False) -> str:
    dt = datetime.now(timezone.utc) if utc else datetime.now()
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def progress_bar(current: int, total: int, width: int = 30, label: str = "") -> str:
    pct    = current / max(total, 1)
    filled = int(width * pct)
    bar = "█" * filled + "░" * (width - filled)
    return f"  {color(bar, C.CYAN)} {int(pct*100):3d}%  {color(label, C.DIM)}"

def _pad(s: str, width: int) -> str:
    """Left-justify a possibly-coloured string to a visible width."""
    vis = len(_strip_ansi(s))
    return s + " " * max(0, width - vis)

def table(headers: List[str], rows: List[List[str]], max_col: int = 48) -> None:
    """Render an ANSI-aware table with per-column widths."""
    cells = [[str(c) if len(_strip_ansi(str(c))) <= max_col
              else _strip_ansi(str(c))[:max_col - 1] + "…" for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in cells:
        for i, c in enumerate(r):
            if i < len(widths):
                widths[i] = max(widths[i], len(_strip_ansi(c)))
    line = "  " + "  ".join(_pad(color(h, C.BOLD), widths[i]) for i, h in enumerate(headers))
    print(line)
    print(color("  " + "─" * min(sum(widths) + 2 * (len(widths) - 1), terminal_width() - 4), C.DIM))
    for r in cells:
        print("  " + "  ".join(_pad(c, widths[i]) for i, c in enumerate(r) if i < len(widths)))

def wrap_print(text: str, indent: int = 6, clr: str = C.DIM) -> None:
    width = max(40, min(terminal_width(), 100) - indent - 2)
    for ln in textwrap.wrap(text, width=width) or [""]:
        print(" " * indent + color(ln, clr))

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        v = input(color(f"  [»] {prompt}{suffix}: ", C.CYAN)).strip()
    except EOFError:
        v = ""
    return v or default

def confirm(prompt: str, default: bool = False) -> bool:
    d = "Y/n" if default else "y/N"
    try:
        v = input(color(f"  [»] {prompt} [{d}]: ", C.YELLOW)).strip().lower()
    except EOFError:
        v = ""
    if not v:
        return default
    return v in ("y", "yes")

def menu_choice(options: Dict[str, str], prompt: str = "Choose") -> Optional[str]:
    """Display a numbered menu and return the key chosen."""
    for k, v in options.items():
        print(f"  {color('['+k+']', C.GREEN)}  {color(v, C.WHITE)}")
    print()
    ch = input(color(f"  [»] {prompt}: ", C.CYAN)).strip().upper()
    if ch not in options:
        err("Invalid choice."); return None
    return ch
