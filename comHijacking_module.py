# comHijacking_module.py
# MITRE ATT&CK: T1546.015 – Event Triggered Execution: Component Object Model Hijacking
#
# How it works:
#   Windows resolves COM classes by checking HKCU\Software\Classes\CLSID first,
#   then HKCR (which maps to HKLM\Software\Classes).
#   If an attacker registers a CLSID in HKCU that shadows a HKLM CLSID used by
#   a privileged process, their code runs with that process's privileges.
#   No admin rights required to write to HKCU.

import json
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils import (
    get_logger, get_signature, normalize_path, expand_vars,
    is_in_suspicious_dirs, severity_from_score,
)

logger = get_logger("comHijacking")

HKCU_CLSID = r"Software\Classes\CLSID"
HKLM_CLSID = r"Software\Classes\CLSID"
SUSPICIOUS_SCORE = 40

# Known-good / safe CLSIDs that are often in HKCU for legitimate reasons
# (VS Code extensions, Office add-ins, etc.)
_SAFE_CLSID_PATTERNS = [
    "{000209ff",   # Word
    "{00024500",   # Excel
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_clsid_inprocserver(hive: int, clsid: str) -> Optional[str]:
    """Read InprocServer32 default value for a CLSID."""
    try:
        key = winreg.OpenKey(
            hive,
            f"Software\\Classes\\CLSID\\{clsid}\\InprocServer32",
            0, winreg.KEY_READ,
        )
        try:
            val, _ = winreg.QueryValueEx(key, "")
            return val
        finally:
            winreg.CloseKey(key)
    except OSError:
        return None


def _get_clsid_localserver(hive: int, clsid: str) -> Optional[str]:
    """Read LocalServer32 default value for a CLSID."""
    try:
        key = winreg.OpenKey(
            hive,
            f"Software\\Classes\\CLSID\\{clsid}\\LocalServer32",
            0, winreg.KEY_READ,
        )
        try:
            val, _ = winreg.QueryValueEx(key, "")
            return val
        finally:
            winreg.CloseKey(key)
    except OSError:
        return None


def _clsid_exists_in_hklm(clsid: str) -> bool:
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            f"{HKLM_CLSID}\\{clsid}",
            0, winreg.KEY_READ,
        )
        winreg.CloseKey(key)
        return True
    except OSError:
        return False


def _enum_clsids(hive: int, key_path: str) -> List[str]:
    clsids = []
    try:
        root = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ)
        i    = 0
        while True:
            try:
                clsids.append(winreg.EnumKey(root, i))
                i += 1
            except OSError:
                break
        winreg.CloseKey(root)
    except OSError:
        pass
    return clsids

# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def _score(ind: Dict, sig: Dict) -> int:
    s = 0
    if ind["shadows_hklm_clsid"]:        s += 40
    if ind["server_in_suspicious_dir"]:  s += 30
    if ind["server_unsigned"]:           s += 35
    if ind["server_missing"]:            s += 25   # registered but DLL doesn't exist
    return min(s, 100)

# ---------------------------------------------------------------------------
# Per-CLSID analysis
# ---------------------------------------------------------------------------

def _analyze_clsid(clsid: str) -> Optional[Dict[str, Any]]:
    # Skip known-safe prefixes
    clsid_lower = clsid.lower()
    if any(clsid_lower.startswith(p) for p in _SAFE_CLSID_PATTERNS):
        return None

    # Get the server path registered in HKCU
    server_path = (
        _get_clsid_inprocserver(winreg.HKEY_CURRENT_USER, clsid)
        or _get_clsid_localserver(winreg.HKEY_CURRENT_USER, clsid)
    )
    if not server_path:
        return None

    server_exp  = normalize_path(expand_vars(server_path))
    server_exists = Path(server_exp).exists() if server_exp else False
    shadows_hklm  = _clsid_exists_in_hklm(clsid)

    sig        = get_signature(server_exp) if server_exists else {"checked": False, "reason": "not_found"}
    susp_dir   = bool(is_in_suspicious_dirs(server_exp.lower()))
    unsigned   = (sig.get("checked") and not sig.get("signed"))

    ind = {
        "shadows_hklm_clsid":       shadows_hklm,
        "server_in_suspicious_dir": susp_dir,
        "server_unsigned":          unsigned,
        "server_missing":           not server_exists,
    }

    score = _score(ind, sig)
    if score == 0:
        return None   # nothing interesting

    return {
        "clsid":           clsid,
        "hkcu_server":     server_path,
        "server_expanded": server_exp,
        "server_exists":   server_exists,
        "shadows_hklm":    shadows_hklm,
        "indicators":      ind,
        "signature":       sig,
        "risk_score":      score,
        "severity":        severity_from_score(score),
        "mitre":           ["T1546.015"],
    }

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def main() -> None:
    errors: List[Dict] = []

    hkcu_clsids = _enum_clsids(winreg.HKEY_CURRENT_USER, HKCU_CLSID)

    if not hkcu_clsids:
        output = {
            "module":  "com_hijacking",
            "mitre":   ["T1546.015"],
            "counts":  {"hkcu_clsids_scanned": 0, "suspicious": 0, "errors": 0},
            "findings": [],
            "suspicious": [],
        }
        print(json.dumps(output, indent=2, ensure_ascii=False))
        return

    findings: List[Dict] = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(_analyze_clsid, c): c for c in hkcu_clsids}
        for fut in as_completed(futs):
            clsid = futs[fut]
            try:
                r = fut.result()
                if r:
                    findings.append(r)
            except Exception as e:
                errors.append({"clsid": clsid, "error": str(e)})

    suspicious = [f for f in findings if f["risk_score"] >= SUSPICIOUS_SCORE]

    output = {
        "module":  "com_hijacking",
        "mitre":   ["T1546.015"],
        "counts": {
            "hkcu_clsids_scanned": len(hkcu_clsids),
            "suspicious_clsids":   len(suspicious),
            "total_findings":      len(findings),
            "errors":              len(errors),
        },
        "errors":    errors,
        "findings":  findings,
        "suspicious": suspicious,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
