# runKeys_module.py
# MITRE ATT&CK: T1547.001 – Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

import json
import re
import winreg
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

from utils import (
    get_logger, get_signature, normalize_path, expand_vars,
    extract_exe_from_command, is_in_suspicious_dirs, has_unquoted_spaces,
    severity_from_score,
)

logger = get_logger("runKeys")

SUSPICIOUS_SCORE = 1   # any indicator counts (not score-based for this module)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_POWERSHELL_RX = re.compile(
    r"(?i)\bpowershell(\.exe)?\b"
    r"|\bpwsh(\.exe)?\b"
    r"|\b-enc(odedcommand)?\b"
    r"|\bfrombase64string\b"
    r"|\biex\b|\binvoke-expression\b"
    r"|\bdownloadstring\b|\bwebclient\b"
    r"|\binvoke-webrequest\b|\binvoke-restmethod\b"
)

_LOLBIN_RX = re.compile(
    r"(?i)\b(mshta|wscript|cscript|msiexec|rundll32|regsvr32|"
    r"certutil|bitsadmin|installutil|regasm|wmic|odbcconf|"
    r"pcalua|forfiles|bash|cmstp|replace|rpcping)\b"
)

# All run key locations to scan
RUN_KEYS: List[Tuple[str, int, str]] = [
    # (label, hive_const, key_path)
    ("HKCU", winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    # 32-bit hive on 64-bit systems
    ("HKLM_32", winreg.HKEY_LOCAL_MACHINE,
     r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM_32", winreg.HKEY_LOCAL_MACHINE,
     r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
    # RunOnceEx (runs entries from sub-keys)
    ("HKLM", winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx"),
    # Winlogon userinit / shell (bonus coverage)
    ("HKLM", winreg.HKEY_LOCAL_MACHINE,
     r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
    # Load key (per-user, runs at logon)
    ("HKCU", winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows NT\CurrentVersion\Windows"),
]

# Winlogon values we want to inspect specifically
_WINLOGON_VALUES = {"userinit", "shell", "taskman"}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _reg_type_name(vtype: int) -> str:
    return {
        winreg.REG_SZ:        "REG_SZ",
        winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
        winreg.REG_DWORD:     "REG_DWORD",
        winreg.REG_QWORD:     "REG_QWORD",
        winreg.REG_MULTI_SZ:  "REG_MULTI_SZ",
        winreg.REG_BINARY:    "REG_BINARY",
    }.get(vtype, f"REG_{vtype}")


def _enum_values(hive: int, key_path: str) -> List[Tuple[str, Any, int]]:
    items = []
    with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ) as k:
        i = 0
        while True:
            try:
                name, data, vtype = winreg.EnumValue(k, i)
                items.append((name, data, vtype))
                i += 1
            except OSError:
                break
    return items

# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

def _has_powershell(cmd: str) -> bool:
    return bool(_POWERSHELL_RX.search(cmd or ""))


def _has_lolbin(cmd: str) -> bool:
    return bool(_LOLBIN_RX.search(cmd or ""))

# ---------------------------------------------------------------------------
# Dataclass for results
# ---------------------------------------------------------------------------

@dataclass
class RunEntry:
    hive:             str
    key_path:         str
    value_name:       str
    value_type:       str
    raw_data:         str
    expanded_data:    str
    exe_path:         Optional[str]
    exe_parse_note:   str
    indicators:       Dict[str, Any]
    signature:        Dict[str, Any]
    risk_score:       int
    severity:         str
    mitre:            List[str]

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def _score_entry(indicators: Dict, signature: Dict) -> int:
    s = 0
    if indicators.get("in_suspicious_dir"):   s += 30
    if indicators.get("powershell_embedded"): s += 35
    if indicators.get("lolbin_detected"):     s += 30
    if indicators.get("unquoted_path"):       s += 20
    if signature.get("checked") and not signature.get("signed"):
        s += 35
    if signature.get("checked") and not signature.get("trusted_publisher"):
        s += 15
    return min(s, 100)


def _process_value(
    hive_label: str, key_path: str,
    value_name: str, raw_data: str,
) -> RunEntry:
    # Winlogon key: only inspect specific values
    if "winlogon" in key_path.lower():
        if value_name.lower() not in _WINLOGON_VALUES:
            return None   # type: ignore

    # Expand environment variables ONCE on raw data
    expanded = expand_vars(raw_data)

    exe, note = extract_exe_from_command(expanded)

    indicators = {
        "in_suspicious_dir":   bool(is_in_suspicious_dirs(expanded)),
        "powershell_embedded": _has_powershell(expanded),
        "lolbin_detected":     _has_lolbin(expanded),
        "unquoted_path":       has_unquoted_spaces(expanded),
    }

    signature = get_signature(exe) if exe else {"checked": False, "reason": "no_exe"}
    if signature.get("checked"):
        indicators["unsigned_executable"] = not bool(signature.get("signed"))
    else:
        indicators["unsigned_executable"] = None

    score = _score_entry(indicators, signature)

    return RunEntry(
        hive          = hive_label,
        key_path      = key_path,
        value_name    = value_name,
        value_type    = "",          # filled by caller
        raw_data      = raw_data,
        expanded_data = expanded,
        exe_path      = exe,
        exe_parse_note = note,
        indicators    = indicators,
        signature     = signature,
        risk_score    = score,
        severity      = severity_from_score(score),
        mitre         = ["T1547.001"],
    )


def main() -> None:
    findings:  List[RunEntry] = []
    errors:    List[Dict]     = []

    for hive_label, hive_const, key_path in RUN_KEYS:
        try:
            values = _enum_values(hive_const, key_path)
        except FileNotFoundError:
            continue
        except PermissionError as e:
            errors.append({"hive": hive_label, "key": key_path,
                           "error": "permission_denied", "detail": str(e)})
            continue
        except OSError as e:
            errors.append({"hive": hive_label, "key": key_path,
                           "error": "os_error", "detail": str(e)})
            continue

        for value_name, data, vtype in values:
            if isinstance(data, list):
                raw = "; ".join(str(x) for x in data)
            elif isinstance(data, bytes):
                raw = data.hex()
            else:
                raw = str(data)

            entry = _process_value(hive_label, key_path, value_name, raw)
            if entry is None:
                continue
            entry.value_type = _reg_type_name(vtype)
            findings.append(entry)

    suspicious = [
        f for f in findings
        if (f.indicators.get("in_suspicious_dir")
            or f.indicators.get("powershell_embedded")
            or f.indicators.get("lolbin_detected")
            or f.indicators.get("unquoted_path")
            or f.indicators.get("unsigned_executable") is True)
    ]

    output = {
        "module": "run_keys",
        "mitre":  ["T1547.001"],
        "scanned_keys": [
            {"hive": h, "path": p} for h, _, p in RUN_KEYS
        ],
        "counts": {
            "total_entries":     len(findings),
            "suspicious_entries": len(suspicious),
            "errors":            len(errors),
        },
        "errors":    errors,
        "entries":   [asdict(f) for f in findings],
        "suspicious": [asdict(f) for f in suspicious],
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
