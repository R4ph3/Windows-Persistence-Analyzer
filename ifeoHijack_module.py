# ifeoHijack_module.py
# MITRE ATT&CK: T1546.012 – Image File Execution Options Injection
#
# How it works:
#   HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe.exe>
#   If the "Debugger" value is set, Windows runs that binary instead of the target.
#   APTs use this to replace sethc.exe (Sticky Keys), utilman.exe, osk.exe, etc.
#   to get a SYSTEM shell. Also used by malware as a generic persistence / hijack vector.
#
# Also checks for "GlobalFlag" + "ReportingMode" (Silent Process Exit hijack — T1546.012 variant).

import json
import re
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional

from utils import (
    get_logger, get_signature, normalize_path,
    is_in_suspicious_dirs, severity_from_score,
)

logger = get_logger("ifeoHijack")

IFEO_KEY         = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
SPE_KEY          = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
SUSPICIOUS_SCORE = 40

# High-value targets: accessibility binaries and common system executables
# Modification here = instant SYSTEM shell or full code-execution on next launch
HIGH_VALUE_TARGETS = frozenset([
    "sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe",
    "displayswitch.exe", "atbroker.exe",
    "cmd.exe", "taskmgr.exe", "regedit.exe", "mmc.exe",
    "notepad.exe", "calc.exe", "explorer.exe",
])

_SUSP_DEBUGGER_RX = re.compile(
    r"(?i)(ntsd|windbg|cdb|gdb|drwtsn32|vsjitdebugger|"
    r"powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32)"
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read_key_values(key_handle) -> Dict[str, Any]:
    values = {}
    i = 0
    while True:
        try:
            name, data, _vtype = winreg.EnumValue(key_handle, i)
            values[name] = data
            i += 1
        except OSError:
            break
    return values


def _has_subkey(key_handle, name: str) -> bool:
    try:
        sub = winreg.OpenKey(key_handle, name, 0, winreg.KEY_READ)
        winreg.CloseKey(sub)
        return True
    except OSError:
        return False

# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def _score(ind: Dict, signature: Dict) -> int:
    s = 0
    if ind["debugger_set"]:                   s += 50
    if ind["high_value_target"]:              s += 30
    if ind["suspicious_debugger_binary"]:     s += 20
    if ind["debugger_in_suspicious_dir"]:     s += 20
    if ind["silent_process_exit_hijack"]:     s += 45
    if signature.get("checked") and not signature.get("signed"):
        s += 30
    return min(s, 100)

# ---------------------------------------------------------------------------
# Per-entry analysis
# ---------------------------------------------------------------------------

def _analyze_ifeo_entry(exe_name: str) -> Optional[Dict[str, Any]]:
    key_path = f"{IFEO_KEY}\\{exe_name}"
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ)
    except OSError:
        return None

    try:
        values = _read_key_values(key)
    finally:
        winreg.CloseKey(key)

    debugger = values.get("Debugger") or values.get("debugger")
    if not debugger:
        return None   # no debugger set — skip

    dbg_norm  = normalize_path(debugger)
    dbg_lower = dbg_norm.lower()

    ind = {
        "debugger_set":              True,
        "high_value_target":         exe_name.lower() in HIGH_VALUE_TARGETS,
        "suspicious_debugger_binary": bool(_SUSP_DEBUGGER_RX.search(debugger)),
        "debugger_in_suspicious_dir": bool(is_in_suspicious_dirs(dbg_lower)),
        "silent_process_exit_hijack": False,  # checked separately
        "other_values":              {k: v for k, v in values.items()
                                      if k.lower() not in ("debugger",)},
    }

    signature = get_signature(dbg_norm)
    score     = _score(ind, signature)

    return {
        "exe_name":       exe_name,
        "debugger":       debugger,
        "debugger_norm":  dbg_norm,
        "other_values":   ind["other_values"],
        "indicators":     ind,
        "signature":      signature,
        "risk_score":     score,
        "severity":       severity_from_score(score),
        "mitre":          ["T1546.012"],
    }

# ---------------------------------------------------------------------------
# Silent Process Exit hijack scan
# ---------------------------------------------------------------------------

def _scan_silent_process_exit() -> List[Dict[str, Any]]:
    r"""
    HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\<exe.exe>
    If MonitorProcess is set, that process is launched when the target exits.
    Used by attackers as a stealthy persistence/execution mechanism.
    """
    findings = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SPE_KEY, 0, winreg.KEY_READ)
    except OSError:
        return findings

    i = 0
    while True:
        try:
            exe_name = winreg.EnumKey(root, i)
            i += 1
        except OSError:
            break

        try:
            sub = winreg.OpenKey(root, exe_name, 0, winreg.KEY_READ)
            vals = _read_key_values(sub)
            winreg.CloseKey(sub)
        except OSError:
            continue

        monitor = vals.get("MonitorProcess")
        if not monitor:
            continue

        mon_norm = normalize_path(monitor)
        sig      = get_signature(mon_norm)
        ind = {
            "debugger_set":              False,
            "high_value_target":         exe_name.lower() in HIGH_VALUE_TARGETS,
            "suspicious_debugger_binary": bool(_SUSP_DEBUGGER_RX.search(monitor)),
            "debugger_in_suspicious_dir": bool(is_in_suspicious_dirs(mon_norm.lower())),
            "silent_process_exit_hijack": True,
        }
        score = _score(ind, sig)
        findings.append({
            "exe_name":       exe_name,
            "monitor_process": monitor,
            "monitor_norm":   mon_norm,
            "all_values":     vals,
            "indicators":     ind,
            "signature":      sig,
            "risk_score":     score,
            "severity":       severity_from_score(score),
            "mitre":          ["T1546.012"],
        })

    winreg.CloseKey(root)
    return findings

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def main() -> None:
    errors: List[Dict] = []

    # Enumerate IFEO keys
    try:
        root  = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, IFEO_KEY, 0, winreg.KEY_READ)
        names = []
        i     = 0
        while True:
            try:
                names.append(winreg.EnumKey(root, i))
                i += 1
            except OSError:
                break
        winreg.CloseKey(root)
    except Exception as e:
        print(json.dumps({"module": "ifeo_hijack", "error": str(e)}, indent=2))
        return

    ifeo_results: List[Dict] = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(_analyze_ifeo_entry, n): n for n in names}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                r = fut.result()
                if r:
                    ifeo_results.append(r)
            except Exception as e:
                errors.append({"entry": name, "error": str(e)})

    spe_results = _scan_silent_process_exit()

    all_results  = ifeo_results + spe_results
    suspicious   = [r for r in all_results if r["risk_score"] >= SUSPICIOUS_SCORE]

    output = {
        "module": "ifeo_hijack",
        "mitre":  ["T1546.012"],
        "counts": {
            "ifeo_entries_with_debugger": len(ifeo_results),
            "silent_process_exit_entries": len(spe_results),
            "suspicious": len(suspicious),
            "errors":     len(errors),
        },
        "errors":                     errors,
        "ifeo_debugger_entries":      ifeo_results,
        "silent_process_exit_entries": spe_results,
        "suspicious":                 suspicious,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
