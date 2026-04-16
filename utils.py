# utils.py — Shared utilities for Windows Persistence Analyzer
# Centralises: signature checks, path helpers, logging, scoring schema, constants

import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def get_logger(name: str) -> logging.Logger:
    """Return a module-level logger under the 'wpa' hierarchy."""
    logger = logging.getLogger(f"wpa.{name}")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter(
            "[%(levelname)s] %(name)s — %(message)s"
        ))
        logger.addHandler(handler)
        logger.setLevel(logging.WARNING)
    return logger

# ---------------------------------------------------------------------------
# Shared constants
# ---------------------------------------------------------------------------

TRUSTED_PUBLISHERS: frozenset = frozenset([
    "microsoft",
    "vmware",
    "intel",
    "nvidia",
    "amd",
    "oracle",
    "google",
    "cisco",
    "apple",
])

SUSPICIOUS_DIRS: List[str] = [
    d.lower() for d in [
        os.environ.get("APPDATA", ""),
        os.environ.get("TEMP", ""),
        os.environ.get("TMP", ""),
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("PROGRAMDATA", ""),
        os.path.expandvars(r"%USERPROFILE%"),
    ] if d
]

# ---------------------------------------------------------------------------
# Severity schema  (unified across all modules)
# ---------------------------------------------------------------------------
# score 0-29   → low
# score 30-59  → medium
# score 60-84  → high
# score 85-100 → critical

def severity_from_score(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"

# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------

def expand_vars(s: str) -> str:
    """Expand %ENVVAR% tokens then os.path.expandvars."""
    if not s:
        return s
    return os.path.expandvars(s)


def normalize_path(p: str) -> str:
    """Strip quotes, expand env vars, normalise separators."""
    if not p:
        return p
    p = expand_vars(p.strip().strip('"'))
    try:
        return str(Path(p))
    except Exception:
        return p


def is_absolute_path(p: str) -> bool:
    return bool(p) and (":\\" in p or p.startswith("\\\\"))


def extract_exe_from_command(cmd: str) -> Tuple[Optional[str], str]:
    """
    Best-effort extraction of the executable path from a command string.
    Returns (path_or_None, parse_note).
    Always expands environment variables before returning.
    """
    s = (cmd or "").strip()
    if not s:
        return None, "empty"

    # Quoted first token
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 1:
            return expand_vars(s[1:end]), "quoted"
        return None, "malformed_quotes"

    # cmd.exe /c wrapper
    if re.match(r'(?i).*\\?cmd(\.exe)?$', s.split()[0]):
        m = re.search(r'(?i)\s/c\s+(.+)$', s)
        if m:
            inner, _ = extract_exe_from_command(m.group(1).strip())
            return inner, "cmd_wrapper"
        return None, "cmd_wrapper_no_inner"

    # PowerShell wrapper — target is a script/command, not a file path
    first = s.split()[0]
    if re.match(r'(?i).*\\?(powershell|pwsh)(\.exe)?$', first):
        return None, "powershell_wrapper"

    result = expand_vars(first)
    if is_absolute_path(result):
        return result, "unquoted_first_token_pathlike"
    return result, "unquoted_first_token_nonpath"

# ---------------------------------------------------------------------------
# Authenticode signature check  (single canonical implementation)
# ---------------------------------------------------------------------------

_logger = get_logger("utils")


def get_signature(path: Optional[str], timeout: int = 12) -> Dict[str, Any]:
    """
    Check Authenticode signature for a file.
    Returns a dict with keys:
      checked        bool
      signed         bool
      trusted_publisher bool
      subject        str
      status         str   (Valid / NotSigned / etc.)
      reason         str   (only when checked=False)
    """
    if not path:
        return {"checked": False, "reason": "no_path"}

    p = normalize_path(path)

    if not is_absolute_path(p):
        return {"checked": False, "reason": "non_absolute_path", "path": p}

    if not Path(p).exists():
        return {"checked": False, "reason": "not_found", "path": p}

    ps = (
        "$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new();"
        f"$sig = Get-AuthenticodeSignature -FilePath '{p.replace(chr(39), chr(39)*2)}';"
        "[PSCustomObject]@{"
        "  Status  = $sig.Status.ToString();"
        "  Subject = $sig.SignerCertificate.Subject"
        "} | ConvertTo-Json -Compress"
    )

    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-Command", ps],
            capture_output=True,
            timeout=timeout,
        )
        raw = r.stdout.decode("utf-8", errors="ignore").strip()
        if not raw and r.returncode != 0:
            err = r.stderr.decode("utf-8", errors="ignore")[:300]
            return {"checked": False, "reason": "powershell_error", "path": p, "error": err}

        data = json.loads(raw) if raw else {}
        status = (data.get("Status") or "").lower()
        signed = status == "valid"
        subject = (data.get("Subject") or "").lower()
        trusted = any(pub in subject for pub in TRUSTED_PUBLISHERS)

        return {
            "checked": True,
            "path": p,
            "status": data.get("Status"),
            "signed": signed,
            "trusted_publisher": trusted,
            "subject": subject,
        }
    except subprocess.TimeoutExpired:
        return {"checked": False, "reason": "timeout", "path": p}
    except Exception as e:
        _logger.warning("get_signature failed for %s: %s", p, e)
        return {"checked": False, "reason": "exception", "path": p, "error": str(e)}

# ---------------------------------------------------------------------------
# PowerShell JSON runner  (single canonical implementation)
# ---------------------------------------------------------------------------

def run_powershell_json(
    ps_script: str,
    timeout: int = 20,
) -> Tuple[Optional[Any], Optional[str]]:
    """
    Run a PowerShell snippet that outputs JSON.
    Returns (parsed_data, error_string).  data=None on failure.
    """
    wrapped = (
        "$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new();\n"
        + ps_script
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-Command", wrapped],
            capture_output=True,
            timeout=timeout,
        )
        out = (r.stdout or b"").decode("utf-8", errors="ignore").strip()
        err = (r.stderr or b"").decode("utf-8", errors="ignore").strip()

        if r.returncode != 0 and not out:
            return None, (err[:800] or f"PowerShell returned {r.returncode}")
        if not out:
            return [], None

        try:
            return json.loads(out), None
        except Exception:
            j = max(out.rfind("["), out.rfind("{"))
            if j >= 0:
                try:
                    return json.loads(out[j:]), None
                except Exception:
                    pass
            return None, f"JSON parse failed. stderr={err[:300]} stdout={out[:200]}"

    except subprocess.TimeoutExpired:
        return None, "PowerShell timeout"
    except Exception as e:
        return None, str(e)

# ---------------------------------------------------------------------------
# icacls weak-permission check  (shared, language-tolerant)
# ---------------------------------------------------------------------------

_WEAK_PRINCIPALS = frozenset([
    "everyone", "users", "authenticated users",
    "todos", "usuarios", "usuarios autenticados",       # ES
    "tous les utilisateurs", "utilisateurs",            # FR
    "jeder", "benutzer",                                # DE
])

_WEAK_RIGHTS = frozenset(["(w)", "(m)", "(f)", "write", "modify", "full"])


def icacls_weak_perms(directory: str) -> Dict[str, Any]:
    """Return {checked, weak, evidence, directory}."""
    d = normalize_path(directory)
    if not d or not Path(d).exists():
        return {"checked": False, "reason": "not_found", "directory": d}
    try:
        r = subprocess.run(
            ["icacls", d], capture_output=True, timeout=12
        )
        text = (r.stdout or b"").decode("utf-8", errors="ignore")
        hits = [
            ln.strip() for ln in text.splitlines()
            if any(p in ln.lower() for p in _WEAK_PRINCIPALS)
            and any(right in ln.lower() for right in _WEAK_RIGHTS)
        ]
        return {"checked": True, "directory": d, "weak": bool(hits), "evidence": hits[:10]}
    except Exception as e:
        return {"checked": False, "reason": "exception", "directory": d, "error": str(e)}

# ---------------------------------------------------------------------------
# Misc helpers
# ---------------------------------------------------------------------------

def is_in_suspicious_dirs(path: str) -> List[str]:
    """Return list of suspicious dir keys that match path."""
    p = path.lower()
    return [d for d in SUSPICIOUS_DIRS if d and d in p]


def has_unquoted_spaces(cmd: str) -> bool:
    """True if cmd is an unquoted path containing spaces and .exe"""
    s = (cmd or "").lstrip()
    if not s or s.startswith('"'):
        return False
    return bool(
        (":\\" in s or s.startswith("\\\\"))
        and " " in s
        and re.search(r"(?i)\.exe\b", s)
    )
