# liveProcessCorrelation_module.py
# Correlates persistence findings with currently running processes.
# If a binary flagged by another module is actively running, severity escalates to CRITICAL.
# Not a standalone persistence technique — used as a post-processing enrichment pass.

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from utils import get_logger, normalize_path, run_powershell_json, severity_from_score

logger = get_logger("liveProcessCorrelation")

# ---------------------------------------------------------------------------
# Live process enumeration
# ---------------------------------------------------------------------------

def _get_running_processes() -> List[Dict[str, Any]]:
    """
    Returns list of running processes with:
      pid, name, path, commandline, parent_pid, user
    Uses PowerShell Get-CimInstance which works without admin for most processes.
    """
    ps = r"""
Get-CimInstance Win32_Process | ForEach-Object {
    $owner = $null
    try { $owner = ($_ | Invoke-CimMethod -MethodName GetOwner).User } catch {}
    [PSCustomObject]@{
        Pid         = $_.ProcessId
        ParentPid   = $_.ParentProcessId
        Name        = $_.Name
        Path        = $_.ExecutablePath
        CommandLine = $_.CommandLine
        User        = $owner
    }
} | ConvertTo-Json -Compress
"""
    data, err = run_powershell_json(ps, timeout=30)
    if err or data is None:
        logger.warning("Process enumeration failed: %s", err)
        return []
    if isinstance(data, dict):
        data = [data]
    return data or []


def _normalize_proc_path(p: Optional[str]) -> Optional[str]:
    if not p:
        return None
    return normalize_path(p).lower()

# ---------------------------------------------------------------------------
# Suspicious command-line patterns in live processes
# ---------------------------------------------------------------------------

_SUSP_CMDLINE_RX = re.compile(
    r"(?is)"
    r"(-enc(odedcommand)?\s+[A-Za-z0-9+/]{20,})"       # encoded PS
    r"|(-w\s+hidden|-windowstyle\s+hidden)"              # hidden window
    r"|(frombase64string|invoke-expression|\biex\b)"     # in-memory exec
    r"|(downloadstring|webclient|invoke-webrequest)"     # download-exec
    r"|(\\appdata\\|\\temp\\|\\programdata\\)"           # suspicious path
)

_PARENT_CHILD_ANOMALIES = {
    # parent → unexpected children (common masquerading/injection patterns)
    "winword.exe":   {"cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe"},
    "excel.exe":     {"cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe"},
    "outlook.exe":   {"cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe"},
    "explorer.exe":  {"powershell.exe", "wscript.exe", "mshta.exe"},
    "svchost.exe":   {"powershell.exe", "cmd.exe"},
    "msiexec.exe":   {"powershell.exe", "cmd.exe", "wscript.exe"},
}

# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def _flag_suspicious_process(proc: Dict[str, Any], procs_by_pid: Dict[int, Dict]) -> Optional[Dict]:
    name    = (proc.get("Name") or "").lower()
    cmdline = (proc.get("CommandLine") or "")
    path    = proc.get("Path") or ""
    pid     = proc.get("Pid")
    ppid    = proc.get("ParentPid")

    indicators = {}
    score = 0

    # Suspicious command line
    if _SUSP_CMDLINE_RX.search(cmdline):
        indicators["suspicious_commandline"] = True
        score += 40

    # Parent-child anomaly
    parent = procs_by_pid.get(ppid or -1, {})
    parent_name = (parent.get("Name") or "").lower()
    if parent_name in _PARENT_CHILD_ANOMALIES:
        if name in _PARENT_CHILD_ANOMALIES[parent_name]:
            indicators["suspicious_parent_child"] = True
            indicators["parent_name"] = parent_name
            score += 35

    # Executable in suspicious location
    if path:
        path_low = normalize_path(path).lower()
        for susp in [os.environ.get("APPDATA","").lower(),
                     os.environ.get("TEMP","").lower(),
                     os.environ.get("LOCALAPPDATA","").lower()]:
            if susp and susp in path_low:
                indicators["executable_in_suspicious_dir"] = True
                score += 25
                break

    if score == 0:
        return None

    score = min(score, 100)
    return {
        "pid":        pid,
        "parent_pid": ppid,
        "name":       proc.get("Name"),
        "path":       path,
        "commandline": cmdline,
        "user":       proc.get("User"),
        "indicators": indicators,
        "risk_score": score,
        "severity":   severity_from_score(score),
    }


def _correlate_with_findings(
    running_paths: Set[str],
    module_findings: List[Dict],
) -> List[Dict]:
    """
    Given a set of running executable paths (normalised, lowercase)
    and persistence findings from other modules, return findings that
    are currently active (executable is running right now).
    """
    active = []
    for finding in module_findings:
        # Try common path fields
        for field in ("exe_path", "debugger_norm", "server_expanded",
                      "target_path", "path", "monitor_norm"):
            fp = finding.get(field)
            if fp:
                fp_norm = normalize_path(fp).lower()
                if fp_norm in running_paths:
                    active.append({
                        **finding,
                        "ACTIVE_PROCESS": True,
                        "risk_score":  min(finding.get("risk_score", 0) + 30, 100),
                        "severity":    "critical",
                        "note":        "This binary is currently running — immediate investigation recommended",
                    })
                    break
    return active

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def main(external_findings: Optional[List[Dict]] = None) -> None:
    """
    external_findings: list of finding dicts from other modules.
    When run standalone, prints process analysis only.
    When called from WPA_main with results, also does correlation.
    """
    procs = _get_running_processes()

    procs_by_pid = {p.get("Pid", -1): p for p in procs}
    running_paths: Set[str] = set()
    for p in procs:
        path = p.get("Path")
        if path:
            running_paths.add(normalize_path(path).lower())

    # Flag suspicious processes
    suspicious_procs = []
    for proc in procs:
        r = _flag_suspicious_process(proc, procs_by_pid)
        if r:
            suspicious_procs.append(r)

    # Correlate external persistence findings
    active_persistence = []
    if external_findings:
        active_persistence = _correlate_with_findings(running_paths, external_findings)

    output = {
        "module":  "live_process_correlation",
        "counts": {
            "total_processes":            len(procs),
            "suspicious_processes":       len(suspicious_procs),
            "active_persistence_matches": len(active_persistence),
        },
        "suspicious_processes":       suspicious_procs,
        "active_persistence_matches": active_persistence,
        "all_processes":              procs,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
