# modifiedServices_module.py
# MITRE ATT&CK: T1543.003 – Create or Modify System Process: Windows Service
#               T1574.009 – Unquoted Service Path

import datetime
import json
import os
import subprocess
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional

from utils import (
    get_logger, get_signature, normalize_path, extract_exe_from_command,
    is_in_suspicious_dirs, severity_from_score, SUSPICIOUS_DIRS, TRUSTED_PUBLISHERS,
)

logger = get_logger("modifiedServices")

SERVICES_KEY        = r"SYSTEM\CurrentControlSet\Services"
RECENT_THRESHOLD    = 7   # days
SUSPICIOUS_SCORE    = 40  # threshold for "suspicious"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_recent(key_handle) -> bool:
    try:
        last_write = winreg.QueryInfoKey(key_handle)[2]
        dt = datetime.datetime.fromtimestamp(last_write / 1e7 - 11_644_473_600)
        return (datetime.datetime.now() - dt).days <= RECENT_THRESHOLD
    except Exception:
        return False


def _is_hidden_dir(path: str) -> bool:
    try:
        parent = Path(path).parent
        if not parent.exists():
            return False
        attrs = subprocess.check_output(["attrib", str(parent)], stderr=subprocess.DEVNULL)
        return b"H" in attrs.split()
    except Exception:
        return False


def _get_service_type_name(stype: Optional[int]) -> str:
    types = {
        1: "kernel_driver", 2: "filesystem_driver", 4: "adapter",
        8: "recognizer_driver", 16: "own_process", 32: "share_process",
        256: "interactive",
    }
    if stype is None:
        return "unknown"
    return types.get(stype & 0xFF, f"0x{stype:x}")


def _get_start_type_name(stype: Optional[int]) -> str:
    starts = {0: "boot", 1: "system", 2: "auto", 3: "manual", 4: "disabled"}
    return starts.get(stype, "unknown") if stype is not None else "unknown"

# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

def _calculate_score(indicators: Dict, signature: Dict) -> int:
    score = 0
    if indicators["suspicious_dir"]:          score += 30
    if indicators["hidden_directory"]:        score += 25
    if indicators["recent"]:                  score += 20
    if indicators["no_description"]:          score += 10
    if indicators["auto_start"]:              score += 10
    if indicators["non_system_account"]:      score += 20
    if signature.get("checked") and not signature.get("signed"):
        score += 35
    if signature.get("checked") and not signature.get("trusted_publisher"):
        score += 20
    # combo bonus
    if indicators["suspicious_dir"] and not signature.get("signed"):
        score += 20
    return min(score, 100)

# ---------------------------------------------------------------------------
# Per-service analysis
# ---------------------------------------------------------------------------

def _analyze_service(service_name: str) -> Optional[Dict[str, Any]]:
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            f"{SERVICES_KEY}\\{service_name}",
            0, winreg.KEY_READ,
        )

        def _val(name: str) -> Any:
            try:
                return winreg.QueryValueEx(key, name)[0]
            except OSError:
                return None

        image_path   = _val("ImagePath")
        description  = _val("Description")
        display_name = _val("DisplayName")
        object_name  = _val("ObjectName")   # account the service runs as
        start_type   = _val("Start")
        service_type = _val("Type")

        exe, _note = extract_exe_from_command(image_path) if image_path else (None, "no_imagepath")
        exe_norm   = normalize_path(exe) if exe else None

        suspicious_dirs = is_in_suspicious_dirs(exe_norm) if exe_norm else []

        # Non-LocalSystem / non-NetworkService account → escalation risk
        obj = (object_name or "").lower()
        non_system = bool(obj) and obj not in (
            "localsystem", "local system",
            "nt authority\\localservice", "nt authority\\networkservice",
            "nt authority\\local service", "nt authority\\network service",
            "localservice", "networkservice",
        )

        indicators = {
            "suspicious_dir":       bool(suspicious_dirs),
            "suspicious_dir_paths": suspicious_dirs,
            "hidden_directory":     _is_hidden_dir(exe_norm) if exe_norm else False,
            "recent":               _is_recent(key),
            "no_description":       not bool(description),
            "auto_start":           start_type == 2,
            "non_system_account":   non_system,
        }

        signature = get_signature(exe_norm)
        score     = _calculate_score(indicators, signature)

        return {
            "service_name":  service_name,
            "display_name":  display_name,
            "image_path":    image_path,
            "exe_path":      exe_norm,
            "object_name":   object_name,
            "start_type":    _get_start_type_name(start_type),
            "service_type":  _get_service_type_name(service_type),
            "description":   description,
            "indicators":    indicators,
            "signature":     signature,
            "risk_score":    score,
            "severity":      severity_from_score(score),
            "mitre":         ["T1543.003"],
        }

    except PermissionError:
        logger.debug("Permission denied reading service: %s", service_name)
        return None
    except OSError as e:
        logger.warning("OSError reading service %s: %s", service_name, e)
        return None
    except Exception as e:
        logger.warning("Unexpected error in service %s: %s", service_name, e)
        return None

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def main() -> None:
    errors: List[Dict] = []

    # Enumerate service names
    try:
        root   = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY)
        names  = []
        i      = 0
        while True:
            try:
                names.append(winreg.EnumKey(root, i))
                i += 1
            except OSError:
                break
    except Exception as e:
        result = {"module": "modified_services", "error": str(e)}
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    results: List[Dict] = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(_analyze_service, n): n for n in names}
        for fut in as_completed(futs):
            svc_name = futs[fut]
            try:
                r = fut.result()
                if r:
                    results.append(r)
            except Exception as e:
                errors.append({"service": svc_name, "error": str(e)})

    suspicious = [r for r in results if r["risk_score"] >= SUSPICIOUS_SCORE]

    output = {
        "module": "modified_services",
        "mitre":  ["T1543.003", "T1574.009"],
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
