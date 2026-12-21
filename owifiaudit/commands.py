from __future__ import annotations

import os
import shutil
import subprocess
import time
from typing import Dict, List, Optional

from .config_store import CONFIG

_TOOL_CACHE: Dict[str, Optional[str]] = {}

def which(tool: str) -> Optional[str]:
    """Locate a binary, including sbin dirs that are often missing from PATH."""
    if tool in _TOOL_CACHE:
        return _TOOL_CACHE[tool]
    path = shutil.which(tool)
    if not path:
        for d in ("/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/bin", "/bin"):
            cand = os.path.join(d, tool)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                path = cand
                break
    _TOOL_CACHE[tool] = path
    return path

def tools_available() -> Dict[str, bool]:
    return {t: bool(which(t)) for t in ("nmcli", "iw", "iwlist", "iwconfig", "rfkill", "iwctl")}

class CmdResult:
    """Result of an external command — never raises."""
    __slots__ = ("cmd", "rc", "out", "err", "missing", "timed_out", "elapsed")

    def __init__(self, cmd: List[str]) -> None:
        self.cmd = cmd
        self.rc = -1
        self.out = ""
        self.err = ""
        self.missing = False
        self.timed_out = False
        self.elapsed = 0.0

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.missing and not self.timed_out

    @property
    def permission_denied(self) -> bool:
        blob = (self.err + " " + self.out).lower()
        return any(s in blob for s in ("operation not permitted", "permission denied",
                                        "not authorized", "insufficient privileges",
                                        "(-1)", "(-13)", "command failed: operation"))

    def summary(self) -> str:
        if self.missing:
            return f"{self.cmd[0]}: not installed"
        if self.timed_out:
            return f"{' '.join(self.cmd)}: timed out after {self.elapsed:.0f}s"
        if self.rc != 0:
            msg = (self.err or self.out).strip().splitlines()
            return f"{' '.join(self.cmd)}: rc={self.rc} {msg[0][:120] if msg else ''}"
        return f"{' '.join(self.cmd)}: ok"

_CMD_LOG: List[str] = []

def run_cmd(cmd: List[str], timeout: Optional[float] = None,
            sudo: bool = False) -> CmdResult:
    """Run a command with a timeout, C locale and no stdin. Never raises."""
    res = CmdResult(cmd)
    exe = which(cmd[0]) if cmd else None
    if not exe:
        res.missing = True
        _CMD_LOG.append(res.summary())
        return res
    full = [exe] + cmd[1:]
    if sudo and os.geteuid() != 0 and which("sudo"):
        full = [which("sudo") or "sudo", "-n"] + full
    env = dict(os.environ)
    env.update({"LC_ALL": "C", "LANG": "C"})
    t = float(timeout if timeout is not None else CONFIG.get("timeout", 15.0))
    t0 = time.time()
    try:
        p = subprocess.run(full, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=t, env=env)
        res.rc = p.returncode
        res.out = p.stdout.decode("utf-8", errors="replace")
        res.err = p.stderr.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        res.timed_out = True
    except FileNotFoundError:
        res.missing = True
    except (OSError, ValueError) as e:
        res.err = str(e)
    res.elapsed = time.time() - t0
    _CMD_LOG.append(res.summary())
    return res

def read_sysfs(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""
