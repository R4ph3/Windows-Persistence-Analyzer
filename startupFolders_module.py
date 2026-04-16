# startupFolders_module.py
# MITRE ATT&CK: T1547.001 – Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils import (
    get_logger, get_signature, normalize_path, run_powershell_json,
    is_in_suspicious_dirs, severity_from_score, TRUSTED_PUBLISHERS,
)

logger = get_logger("startupFolders")

USER_STARTUP_REL  = r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
ALL_USERS_STARTUP = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
SUSPICIOUS_SCORE  = 40

SCRIPT_EXTS = frozenset([".ps1", ".vbs", ".js", ".jse", ".wsf", ".wsh",
                          ".bat", ".cmd", ".hta", ".py"])
EXEC_EXTS   = frozenset([".exe", ".scr", ".com", ".pif", ".cpl"])
LNK_EXT     = ".lnk"

_DOUBLE_EXT_RX = re.compile(
    r"(?i)\.(txt|pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|gif|mp4|mp3)"
    r"\.(exe|scr|com|bat|cmd|ps1|vbs|js|hta)$"
)
_RTLO_RX = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
_SUSP_TOKENS_RX = re.compile(
    r"(?is)\b(powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|cmd)\b"
    r"|(-enc\b|-encodedcommand\b|-w\s+hidden\b|-windowstyle\s+hidden\b"
    r"|frombase64string|iex\b|invoke-expression|downloadstring|webclient)"
)

RECENT_DAYS = 7

# ---------------------------------------------------------------------------
# Startup folder enumeration
# ---------------------------------------------------------------------------

def _get_user_startup_paths() -> List[Dict[str, str]]:
    out = []
    users_root = Path(r"C:\Users")
    if not users_root.exists():
        return out
    skip = {"public", "default", "default user", "all users"}
    for p in users_root.iterdir():
        if not p.is_dir() or p.name.lower() in skip:
            continue
        startup = p / USER_STARTUP_REL
        if startup.exists():
            out.append({"user": p.name, "path": str(startup)})
    return out


def _all_targets() -> List[Dict]:
    targets = [{"scope": "all_users", "user": None, "path": ALL_USERS_STARTUP}]
    for u in _get_user_startup_paths():
        targets.append({"scope": "user", "user": u["user"], "path": u["path"]})
    return targets

# ---------------------------------------------------------------------------
# LNK parsing  (with COM timeout protection)
# ---------------------------------------------------------------------------

def _parse_lnk(lnk_path: str) -> Dict[str, Any]:
    ps = (
        f"$lnk='{lnk_path.replace(chr(39), chr(39)*2)}';"
        "$ws=New-Object -ComObject WScript.Shell;"
        "$sc=$ws.CreateShortcut($lnk);"
        "[PSCustomObject]@{"
        "TargetPath=$sc.TargetPath;"
        "Arguments=$sc.Arguments;"
        "WorkingDirectory=$sc.WorkingDirectory;"
        "IconLocation=$sc.IconLocation"
        "} | ConvertTo-Json -Compress"
    )
    data, err = run_powershell_json(ps, timeout=8)
    if err or data is None:
        return {"parsed": False, "error": err}
    if isinstance(data, list):
        data = data[0] if data else {}
    return {
        "parsed":            True,
        "target_path":       data.get("TargetPath") or "",
        "arguments":         data.get("Arguments") or "",
        "working_directory": data.get("WorkingDirectory") or "",
        "icon_location":     data.get("IconLocation") or "",
    }

# ---------------------------------------------------------------------------
# Zone.Identifier check (marks files downloaded from the internet)
# ---------------------------------------------------------------------------

def _has_zone_identifier(file_path: Path) -> bool:
    """Check for NTFS Alternate Data Stream Zone.Identifier (Mark of the Web)."""
    try:
        ads = str(file_path) + ":Zone.Identifier"
        return Path(ads).exists()
    except Exception:
        return False

# ---------------------------------------------------------------------------
# Recency check
# ---------------------------------------------------------------------------

def _is_recent(file_path: Path) -> bool:
    import datetime
    try:
        ctime = file_path.stat().st_ctime
        age   = (datetime.datetime.now().timestamp() - ctime) / 86400
        return age <= RECENT_DAYS
    except Exception:
        return False

# ---------------------------------------------------------------------------
# Indicator helpers
# ---------------------------------------------------------------------------

def _camouflage(name: str) -> Dict[str, Any]:
    out = {
        "double_extension":       bool(_DOUBLE_EXT_RX.search(name)),
        "rtlo_bidi_chars":        bool(_RTLO_RX.search(name)),
        "misleading_spaces_dots": bool(re.search(r"(\s+\.)|(\.\s+)$", name)),
    }
    out["hit"] = any(out.values())
    return out


def _lnk_suspicious(lnk_info: Dict) -> Dict[str, Any]:
    if not lnk_info.get("parsed"):
        return {"hit": False, "reason": "unparsed"}

    target   = lnk_info.get("target_path") or ""
    args     = lnk_info.get("arguments") or ""
    combined = f"{target} {args}"

    hit_tokens = bool(_SUSP_TOKENS_RX.search(combined))
    susp_locs  = bool(is_in_suspicious_dirs(os.path.expandvars(target).lower()))

    return {
        "hit":                      hit_tokens or susp_locs,
        "suspicious_tokens_lolbin": hit_tokens,
        "suspicious_target_location": susp_locs,
    }


def _risk_score(ind: Dict) -> int:
    s = 0
    if ind.get("lnk_suspicious"):               s += 35
    if ind.get("is_script"):                     s += 35
    if ind.get("camouflage", {}).get("hit"):     s += 40
    if ind.get("downloaded_from_internet"):      s += 20
    if ind.get("recently_created"):              s += 15
    if ind.get("unsigned_binary") is True:       s += 30
    if ind.get("untrusted_publisher") is True:   s += 15
    return min(s, 100)

# ---------------------------------------------------------------------------
# File analyzer
# ---------------------------------------------------------------------------

def _analyze_file(
    scope: str, user: Optional[str], folder: str, file_path: Path
) -> Dict[str, Any]:

    ext = file_path.suffix.lower()
    indicators: Dict[str, Any] = {}

    indicators["is_script"]            = ext in SCRIPT_EXTS
    indicators["camouflage"]           = _camouflage(file_path.name)
    indicators["downloaded_from_internet"] = _has_zone_identifier(file_path)
    indicators["recently_created"]     = _is_recent(file_path)

    # LNK analysis (call once, reuse)
    lnk_info    = None
    lnk_susp    = {}
    if ext == LNK_EXT:
        lnk_info = _parse_lnk(str(file_path))
        lnk_susp = _lnk_suspicious(lnk_info)
        indicators["lnk_details"]          = lnk_info
        indicators["lnk_suspicious"]       = lnk_susp.get("hit", False)
        indicators["lnk_suspicious_details"] = lnk_susp
    else:
        indicators["lnk_suspicious"] = False

    # Signature check
    signature  = {"checked": False}
    unsigned   = None
    untrusted  = None
    exec_candidate = None

    if ext in EXEC_EXTS:
        exec_candidate = str(file_path)
    elif lnk_info and lnk_info.get("parsed"):
        t = lnk_info.get("target_path") or ""
        if t and Path(os.path.expandvars(t.strip('"'))).suffix.lower() in EXEC_EXTS:
            exec_candidate = t

    if exec_candidate:
        signature = get_signature(exec_candidate)
        if signature.get("checked"):
            unsigned  = not bool(signature.get("signed"))
            untrusted = not bool(signature.get("trusted_publisher"))

    indicators["signature"]        = signature
    indicators["unsigned_binary"]  = unsigned
    indicators["untrusted_publisher"] = untrusted

    score = _risk_score({
        "lnk_suspicious":           indicators.get("lnk_suspicious"),
        "is_script":                indicators.get("is_script"),
        "camouflage":               indicators.get("camouflage", {}),
        "downloaded_from_internet": indicators.get("downloaded_from_internet"),
        "recently_created":         indicators.get("recently_created"),
        "unsigned_binary":          unsigned,
        "untrusted_publisher":      untrusted,
    })

    return {
        "scope":          scope,
        "user":           user,
        "startup_folder": folder,
        "name":           file_path.name,
        "path":           str(file_path),
        "extension":      ext,
        "indicators":     indicators,
        "risk_score":     score,
        "severity":       severity_from_score(score),
        "mitre":          ["T1547.001"],
    }

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def main() -> None:
    errors: List[Dict] = []
    all_files: List[Tuple] = []

    for t in _all_targets():
        folder = Path(t["path"])
        if not folder.exists():
            continue
        try:
            for child in folder.iterdir():
                if child.is_file():
                    all_files.append((t["scope"], t["user"], str(folder), child))
        except Exception as e:
            errors.append({"folder": str(folder), "error": str(e)})

    entries: List[Dict] = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(_analyze_file, sc, u, fo, fp) for sc, u, fo, fp in all_files]
        for fut in as_completed(futs):
            try:
                entries.append(fut.result())
            except Exception as e:
                errors.append({"stage": "analyze_file", "error": str(e)})

    suspicious = [e for e in entries if e["risk_score"] >= SUSPICIOUS_SCORE]

    output = {
        "module": "startup_folders",
        "mitre":  ["T1547.001"],
        "scanned_paths": [
            r"C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        ],
        "counts": {
            "total_items":     len(entries),
            "suspicious_items": len(suspicious),
            "errors":          len(errors),
        },
        "errors":    errors,
        "items":     entries,
        "suspicious": suspicious,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
