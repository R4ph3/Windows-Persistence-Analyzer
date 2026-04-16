# dllHijacking_module.py
# MITRE ATT&CK: T1574.001 – DLL Search Order Hijacking
#               T1574.009 – Unquoted Service Path

import json
import os
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils import (
    get_logger, get_signature, normalize_path, extract_exe_from_command,
    icacls_weak_perms, has_unquoted_spaces, severity_from_score,
)

logger = get_logger("dllHijacking")

SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
SYSTEM32     = str(Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32").lower()
SUSPICIOUS_SCORE = 40

# Known DLLs registry path — DLLs here are ALWAYS loaded from System32,
# so they CANNOT be hijacked via search-order. We use this to filter false positives.
KNOWN_DLLS_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"

# High-value DLL names commonly targeted for search-order hijacking
HIGH_VALUE_DLLS: frozenset = frozenset([
    "version.dll", "wininet.dll", "urlmon.dll", "crypt32.dll",
    "bcrypt.dll", "bcryptprimitives.dll", "ws2_32.dll", "wldap32.dll",
    "user32.dll", "advapi32.dll", "shell32.dll", "shlwapi.dll",
    "secur32.dll", "dnsapi.dll", "cryptsp.dll", "dbghelp.dll",
    "wintrust.dll", "msvcp_win.dll", "ucrtbase.dll",
])

# ---------------------------------------------------------------------------
# Known DLLs (immune to search-order hijack)
# ---------------------------------------------------------------------------

def _load_known_dlls() -> frozenset:
    known = set()
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, KNOWN_DLLS_KEY, 0, winreg.KEY_READ)
        i = 0
        while True:
            try:
                _name, data, _type = winreg.EnumValue(key, i)
                if isinstance(data, str):
                    known.add(data.lower())
                i += 1
            except OSError:
                break
    except Exception as e:
        logger.warning("Could not read KnownDLLs: %s", e)
    return frozenset(known)


KNOWN_DLLS: frozenset = _load_known_dlls()

# ---------------------------------------------------------------------------
# Unquoted path candidates
# ---------------------------------------------------------------------------

def _unquoted_candidates(image_path: str) -> List[str]:
    """
    For unquoted paths like: C:\\Program Files\\App\\svc.exe -k
    Windows may try: C:\\Program.exe, C:\\Program Files\\App.exe …
    Returns the intermediate candidates (not the real exe).
    """
    import re
    s = (image_path or "").strip()
    if s.startswith('"') or not (":\\" in s or s.startswith("\\\\")):
        return []
    m = re.search(r"(?i)\.exe\b", s)
    if not m or " " not in s[:m.end()]:
        return []

    parts   = s[:m.end()].split(" ")
    results = []
    for i in range(1, len(parts)):
        candidate = " ".join(parts[:i])
        if not candidate.lower().endswith(".exe"):
            candidate += ".exe"
        results.append(normalize_path(candidate))
    return results

# ---------------------------------------------------------------------------
# DLL presence check in app directory
# ---------------------------------------------------------------------------

def _check_dlls_in_dir(app_dir: str) -> List[Dict[str, Any]]:
    """
    Find HIGH_VALUE_DLLs in app_dir that would be loaded before System32.
    Skips DLLs that are in KNOWN_DLLS (immune to hijack).
    """
    findings = []
    d = normalize_path(app_dir)
    if not d or not Path(d).is_dir():
        return findings

    sys32 = Path(SYSTEM32)

    for dll_name in HIGH_VALUE_DLLS:
        # Skip KnownDLLs — they're always loaded from System32
        if dll_name.lower() in KNOWN_DLLS:
            continue

        local_path = Path(d) / dll_name
        if not local_path.exists():
            continue

        sys_path   = sys32 / dll_name
        sys_exists = sys_path.exists()
        sig        = get_signature(str(local_path))
        signed     = sig.get("checked") and sig.get("signed")

        reasons = []
        if sys_exists:
            reasons.append("shadows_system32_dll")
        else:
            reasons.append("dll_not_in_system32")
        if not signed:
            reasons.append("dll_unsigned")
        else:
            reasons.append("dll_signed")

        findings.append({
            "dll_name":              dll_name,
            "path":                  str(local_path),
            "system32_counterpart":  str(sys_path) if sys_exists else None,
            "in_known_dlls":         False,  # already filtered above
            "signature":             sig,
            "suspicious":            not signed,
            "reasons":               reasons,
        })

    return findings

# ---------------------------------------------------------------------------
# Per-service analysis
# ---------------------------------------------------------------------------

def _read_service(name: str) -> Optional[Dict[str, Any]]:
    try:
        key_path = f"{SERVICES_KEY}\\{name}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as k:
            def _val(n):
                try:
                    return winreg.QueryValueEx(k, n)[0]
                except OSError:
                    return None
            return {
                "service_name": name,
                "image_path":   _val("ImagePath"),
                "display_name": _val("DisplayName"),
                "object_name":  _val("ObjectName"),
            }
    except PermissionError:
        return None
    except Exception as e:
        logger.warning("Error reading service %s: %s", name, e)
        return None


def _analyze_service(svc: Dict[str, Any]) -> Dict[str, Any]:
    image_path = svc.get("image_path") or ""
    exe, note  = extract_exe_from_command(image_path)
    exe_norm   = normalize_path(exe) if exe else None

    unquoted   = has_unquoted_spaces(image_path)
    candidates = _unquoted_candidates(image_path) if unquoted else []

    exe_dir    = str(Path(exe_norm).parent) if exe_norm and (":\\" in exe_norm or exe_norm.startswith("\\\\")) else None

    perm_info  = icacls_weak_perms(exe_dir) if exe_dir else {"checked": False, "reason": "no_exe_dir"}
    dll_hits   = _check_dlls_in_dir(exe_dir) if exe_dir else []

    # Check intermediate directories (unquoted path vulnerability)
    intermediate_perms = []
    for c in candidates[:6]:
        intermediate_perms.append(icacls_weak_perms(str(Path(c).parent)))

    indicators = {
        "unquoted_service_path":       unquoted,
        "weak_directory_permissions":  bool(perm_info.get("checked") and perm_info.get("weak")),
        "suspicious_dll_pre_system32": any(d.get("suspicious") for d in dll_hits),
    }

    score = 0
    if indicators["unquoted_service_path"]:       score += 35
    if indicators["weak_directory_permissions"]:  score += 35
    if indicators["suspicious_dll_pre_system32"]: score += 45
    if indicators["unquoted_service_path"] and indicators["weak_directory_permissions"]:
        score += 15
    score = min(score, 100)

    return {
        "service_name":                svc.get("service_name"),
        "display_name":                svc.get("display_name"),
        "image_path":                  image_path,
        "exe_path":                    exe_norm,
        "exe_parse_note":              note,
        "unquoted_candidates":         candidates,
        "directory_permissions":       perm_info,
        "intermediate_dir_permissions": intermediate_perms,
        "dll_findings":                dll_hits,
        "indicators":                  indicators,
        "risk_score":                  score,
        "severity":                    severity_from_score(score),
        "mitre":                       ["T1574.001", "T1574.009"],
    }

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def main() -> None:
    errors: List[Dict] = []

    # Enumerate service names
    try:
        root  = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY, 0, winreg.KEY_READ)
        names = []
        i     = 0
        while True:
            try:
                names.append(winreg.EnumKey(root, i))
                i += 1
            except OSError:
                break
    except Exception as e:
        print(json.dumps({"module": "dll_hijacking", "error": str(e)}, indent=2))
        return

    svcs = []
    for name in names:
        svc = _read_service(name)
        if svc:
            svcs.append(svc)
        else:
            errors.append({"service": name, "stage": "read_registry"})

    results: List[Dict] = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(_analyze_service, s): s.get("service_name") for s in svcs}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                results.append(fut.result())
            except Exception as e:
                errors.append({"service": name, "stage": "analyze", "error": str(e)})

    suspicious = [r for r in results if r["risk_score"] >= SUSPICIOUS_SCORE]

    output = {
        "module":     "dll_hijacking",
        "mitre":      ["T1574.001", "T1574.009"],
        "known_dlls": sorted(KNOWN_DLLS),
        "counts": {
            "total_services":     len(results),
            "suspicious_services": len(suspicious),
            "errors":             len(errors),
        },
        "errors":    errors,
        "services":  results,
        "suspicious": suspicious,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
