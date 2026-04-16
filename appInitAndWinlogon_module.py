# appInitAndWinlogon_module.py
# MITRE ATT&CK:
#   T1546.010 – AppInit DLLs
#   T1547.004 – Winlogon Helper DLL
#   T1547.002 – Authentication Package
#   T1547.008 – LSASS Driver

import json
import re
import winreg
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils import (
    get_logger, get_signature, normalize_path, expand_vars,
    is_in_suspicious_dirs, severity_from_score, TRUSTED_PUBLISHERS,
)

logger = get_logger("appInitAndWinlogon")

SUSPICIOUS_SCORE = 30

# ---------------------------------------------------------------------------
# Registry locations
# ---------------------------------------------------------------------------

# AppInit_DLLs — loaded into every process that uses user32.dll
APPINIT_KEYS: List[Tuple[str, str]] = [
    ("HKLM_64", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"),
    ("HKLM_32", r"SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows"),
]

# Winlogon — controls shell, userinit, and notify packages at logon
WINLOGON_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"

# Standard expected values (anything else is suspicious)
WINLOGON_EXPECTED = {
    "userinit": {"c:\\windows\\system32\\userinit.exe,",
                 "userinit.exe,", "userinit.exe"},
    "shell":    {"explorer.exe"},
    "taskman":  {None, ""},   # usually empty
}

# Authentication packages (LSA) — loaded into lsass.exe
LSA_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa"

STANDARD_AUTH_PACKAGES = frozenset([
    "msv1_0", "kerberos", "wdigest", "tspkg", "pku2u",
    "cloudap", "livessp", "ntlm",
])

STANDARD_NOTIFICATION_PACKAGES = frozenset([
    "scecli", "rassfm",
])

# ---------------------------------------------------------------------------
# AppInit_DLLs
# ---------------------------------------------------------------------------

def _scan_appinit() -> List[Dict[str, Any]]:
    findings = []

    for hive_label, key_path in APPINIT_KEYS:
        try:
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ
            )
        except OSError:
            continue

        try:
            def _val(name):
                try:
                    return winreg.QueryValueEx(key, name)[0]
                except OSError:
                    return None

            dll_list  = _val("AppInit_DLLs") or ""
            load_appinit = _val("LoadAppInit_DLLs")
            require_sign = _val("RequireSignedAppInit_DLLs")

        finally:
            winreg.CloseKey(key)

        if not dll_list.strip():
            # Empty list — normal
            continue

        # Split by comma or space
        dlls = [d.strip().strip('"') for d in re.split(r"[,\s]+", dll_list) if d.strip()]

        dll_details = []
        for dll in dlls:
            dll_exp  = normalize_path(expand_vars(dll))
            sig      = get_signature(dll_exp)
            susp_dir = bool(is_in_suspicious_dirs(dll_exp.lower()))
            signed   = sig.get("signed", False)

            score = 0
            if load_appinit == 1:  score += 20
            if not signed:         score += 40
            if susp_dir:           score += 30
            if require_sign == 0:  score += 10
            score = min(score, 100)

            dll_details.append({
                "dll":               dll,
                "dll_expanded":      dll_exp,
                "suspicious_dir":    susp_dir,
                "load_appinit_dlls": load_appinit,
                "require_signed":    require_sign,
                "signature":         sig,
                "risk_score":        score,
                "severity":          severity_from_score(score),
            })

        findings.append({
            "hive":          hive_label,
            "key_path":      key_path,
            "appinit_dlls":  dll_list,
            "dll_details":   dll_details,
            "load_appinit_dlls": load_appinit,
            "require_signed":   require_sign,
            "mitre":         ["T1546.010"],
        })

    return findings

# ---------------------------------------------------------------------------
# Winlogon helper DLL
# ---------------------------------------------------------------------------

def _scan_winlogon() -> List[Dict[str, Any]]:
    findings = []

    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, WINLOGON_KEY, 0, winreg.KEY_READ
        )
    except OSError:
        return findings

    def _val(name):
        try:
            return winreg.QueryValueEx(key, name)[0]
        except OSError:
            return None

    checks = {
        "Userinit": _val("Userinit"),
        "Shell":    _val("Shell"),
        "Taskman":  _val("Taskman"),
    }
    winreg.CloseKey(key)

    for value_name, value_data in checks.items():
        if value_data is None:
            continue

        expected_set = WINLOGON_EXPECTED.get(value_name.lower(), set())
        is_standard  = (value_data.lower().strip() in
                        {e.lower() for e in expected_set if e is not None})

        if is_standard:
            continue

        # Modified value — analyse
        # Split CSV (Userinit can have comma-separated list)
        entries = [e.strip() for e in value_data.split(",") if e.strip()]
        entry_details = []
        for e in entries:
            e_exp  = normalize_path(expand_vars(e))
            sig    = get_signature(e_exp)
            susp   = bool(is_in_suspicious_dirs(e_exp.lower()))
            signed = sig.get("signed", False)

            score = 0
            if not signed: score += 45
            if susp:       score += 30
            score = min(score, 100)

            entry_details.append({
                "entry":         e,
                "expanded":      e_exp,
                "suspicious_dir": susp,
                "signature":     sig,
                "risk_score":    score,
                "severity":      severity_from_score(score),
            })

        max_score = max((d["risk_score"] for d in entry_details), default=0)

        findings.append({
            "value_name":       value_name,
            "value_data":       value_data,
            "modified_from_standard": True,
            "entry_details":    entry_details,
            "risk_score":       max_score,
            "severity":         severity_from_score(max_score),
            "mitre":            ["T1547.004"],
        })

    return findings

# ---------------------------------------------------------------------------
# LSA authentication packages
# ---------------------------------------------------------------------------

def _scan_lsa_packages() -> List[Dict[str, Any]]:
    """
    Checks Authentication Packages and Notification Packages loaded into lsass.
    Custom entries = potential credential-stealing driver or DLL.
    """
    findings = []
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, LSA_KEY, 0, winreg.KEY_READ)
    except OSError:
        return findings

    def _val(name):
        try:
            v = winreg.QueryValueEx(key, name)[0]
            return v if isinstance(v, list) else [v]
        except OSError:
            return []

    auth_pkgs  = _val("Authentication Packages")
    notif_pkgs = _val("Notification Packages")
    winreg.CloseKey(key)

    for pkg_name in auth_pkgs:
        if not pkg_name or pkg_name.lower() in STANDARD_AUTH_PACKAGES:
            continue
        findings.append({
            "type":      "authentication_package",
            "name":      pkg_name,
            "note":      "Non-standard authentication package in LSA",
            "risk_score": 70,
            "severity":  "high",
            "mitre":     ["T1547.002"],
        })

    for pkg_name in notif_pkgs:
        if not pkg_name or pkg_name.lower() in STANDARD_NOTIFICATION_PACKAGES:
            continue
        findings.append({
            "type":      "notification_package",
            "name":      pkg_name,
            "note":      "Non-standard notification package in LSA",
            "risk_score": 60,
            "severity":  "high",
            "mitre":     ["T1547.008"],
        })

    return findings

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def main() -> None:
    appinit_findings  = _scan_appinit()
    winlogon_findings = _scan_winlogon()
    lsa_findings      = _scan_lsa_packages()

    all_findings = appinit_findings + winlogon_findings + lsa_findings
    suspicious   = [f for f in all_findings
                    if f.get("risk_score", 0) >= SUSPICIOUS_SCORE]

    output = {
        "module": "appinit_and_winlogon",
        "mitre":  ["T1546.010", "T1547.004", "T1547.002", "T1547.008"],
        "counts": {
            "appinit_dll_keys":       len(appinit_findings),
            "winlogon_modified_keys": len(winlogon_findings),
            "lsa_custom_packages":    len(lsa_findings),
            "suspicious":             len(suspicious),
        },
        "appinit_dlls":    appinit_findings,
        "winlogon_keys":   winlogon_findings,
        "lsa_packages":    lsa_findings,
        "suspicious":      suspicious,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
