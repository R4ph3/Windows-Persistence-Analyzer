# scheduledTasks_module.py
# MITRE ATT&CK: T1053.005 – Scheduled Task/Job: Scheduled Task

import json
import os
import re
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional

from utils import (
    get_logger, get_signature, normalize_path, extract_exe_from_command,
    is_in_suspicious_dirs, severity_from_score,
)

logger = get_logger("scheduledTasks")

TASKS_DIR        = r"C:\Windows\System32\Tasks"
SUSPICIOUS_SCORE = 40

# ---------------------------------------------------------------------------
# XML parsing — namespace-agnostic
# ---------------------------------------------------------------------------

# Both the standard namespace and "legacy" (no NS) are handled
_NS_STANDARD = "http://schemas.microsoft.com/windows/2004/02/mit/task"
_NS_LEGACY   = ""


def _safe_read_xml(path: Path) -> Optional[ET.Element]:
    """Parse task XML; tries UTF-16 then UTF-8; strips BOM."""
    try:
        raw = path.read_bytes()
        for enc in ("utf-16", "utf-8-sig", "utf-8"):
            try:
                return ET.fromstring(raw.decode(enc))
            except (UnicodeDecodeError, ET.ParseError):
                continue
        return None
    except Exception as e:
        logger.debug("XML read failed for %s: %s", path, e)
        return None


def _find_ns(root: ET.Element) -> str:
    """Return the namespace string found in the root tag, or empty string."""
    m = re.match(r"\{([^}]+)\}", root.tag)
    return m.group(1) if m else ""


def _xml_find(root: ET.Element, xpath: str, ns: str) -> Optional[ET.Element]:
    """Namespace-aware find that also falls back to no-namespace."""
    if ns:
        elem = root.find(xpath.replace("ns:", f"{{{ns}}}"))
        if elem is not None:
            return elem
    # fallback: strip namespace prefix from xpath
    plain = re.sub(r"ns:", "", xpath)
    return root.find(plain)


def _xml_findall(root: ET.Element, xpath: str, ns: str) -> List[ET.Element]:
    results = []
    if ns:
        results = root.findall(xpath.replace("ns:", f"{{{ns}}}"))
    if not results:
        plain   = re.sub(r"ns:", "", xpath)
        results = root.findall(plain)
    return results

# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

_HIDDEN_PS_RX = re.compile(
    r"(?is)\b(powershell|pwsh)(\.exe)?\b.*?(-w\s+hidden|-windowstyle\s+hidden)"
)
_ENCODED_CMD_RX = re.compile(r"(?is)\s-(enc|encodedcommand)\b")
_BASE64_BLOB_RX = re.compile(r"(?is)\b[A-Za-z0-9+/]{60,}={0,2}\b")
_LOLBIN_RX = re.compile(
    r"(?is)\b(mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|"
    r"installutil|regasm|msiexec|wmic)\b"
)


def _is_hidden_powershell(command: str, args: str) -> bool:
    return bool(_HIDDEN_PS_RX.search(f"{command} {args}"))


def _has_encoded_command(command: str, args: str) -> bool:
    blob = f"{command} {args}"
    return bool(_ENCODED_CMD_RX.search(blob) or (
        _BASE64_BLOB_RX.search(blob) and "powershell" in blob.lower()
    ))


def _uses_lolbin(command: str, args: str) -> bool:
    return bool(_LOLBIN_RX.search(f"{command} {args}"))


def _run_level_elevated(root: ET.Element, ns: str) -> bool:
    """True if the task requests highest available privileges."""
    principal = _xml_find(root, ".//ns:Principal", ns)
    if principal is None:
        return False
    level_el = _xml_find(principal, ".//ns:RunLevel", ns)
    return level_el is not None and (level_el.text or "").strip().lower() == "highestavailable"


def _trigger_summary(triggers: List[ET.Element], ns: str) -> Dict[str, Any]:
    on_logon  = False
    at_boot   = False
    freq_mins = None

    for t in triggers:
        tag = t.tag.lower()
        if "logontrigger" in tag:
            on_logon = True
        if "boottrigger" in tag:
            at_boot = True
        interval = _xml_find(t, ".//ns:Interval", ns) or _xml_find(t, "Interval", ns)
        if interval is not None and interval.text:
            m = re.search(r"PT(\d+)M", interval.text)
            if m:
                mins = int(m.group(1))
                if freq_mins is None or mins < freq_mins:
                    freq_mins = mins
        # WMI event trigger (T1053.005 variant)
        if "eventtrigger" in tag or "wmieventtrigger" in tag:
            on_logon = True  # treat as high-risk trigger

    return {
        "on_logon":      on_logon,
        "at_boot":       at_boot,
        "freq_mins":     freq_mins,
        "high_freq":     freq_mins is not None and freq_mins <= 10,
    }

# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def _score(indicators: Dict, signature: Dict) -> int:
    s = 0
    if indicators["hidden_powershell"]:   s += 40
    if indicators["encoded_command"]:     s += 35
    if indicators["uses_lolbin"]:         s += 30
    if indicators["on_logon"]:            s += 20
    if indicators["at_boot"]:             s += 25
    if indicators["high_freq"]:           s += 25
    if indicators["suspicious_location"]: s += 30
    if indicators["privilege_escalation"]:s += 25
    if signature.get("checked") and not signature.get("signed"):
        s += 35
    if signature.get("checked") and not signature.get("trusted_publisher"):
        s += 15
    return min(s, 100)

# ---------------------------------------------------------------------------
# Task analyzer
# ---------------------------------------------------------------------------

def _analyze_task(file_path: Path) -> Optional[Dict[str, Any]]:
    root = _safe_read_xml(file_path)
    if root is None:
        return None

    ns = _find_ns(root)

    try:
        cmd_el  = _xml_find(root, ".//ns:Command", ns)
        args_el = _xml_find(root, ".//ns:Arguments", ns)
        triggers = _xml_findall(root, ".//ns:Triggers/*", ns)

        command = (cmd_el.text  if cmd_el  is not None else "") or ""
        args    = (args_el.text if args_el is not None else "") or ""

        exe, _note      = extract_exe_from_command(command)
        exe_expanded    = normalize_path(exe).lower() if exe else ""
        susp_dirs       = is_in_suspicious_dirs(exe_expanded)
        trigger_info    = _trigger_summary(triggers, ns)
        priv_escalation = _run_level_elevated(root, ns)

        indicators = {
            "hidden_powershell":   _is_hidden_powershell(command, args),
            "encoded_command":     _has_encoded_command(command, args),
            "uses_lolbin":         _uses_lolbin(command, args),
            "on_logon":            trigger_info["on_logon"],
            "at_boot":             trigger_info["at_boot"],
            "high_freq":           trigger_info["high_freq"],
            "freq_mins":           trigger_info["freq_mins"],
            "suspicious_location": bool(susp_dirs),
            "privilege_escalation": priv_escalation,
        }

        signature = get_signature(exe) if exe else {"checked": False}
        score     = _score(indicators, signature)

        return {
            "task_name":  str(file_path.relative_to(TASKS_DIR)),
            "command":    command,
            "arguments":  args,
            "exe_path":   exe,
            "indicators": indicators,
            "signature":  signature,
            "risk_score": score,
            "severity":   severity_from_score(score),
            "mitre":      ["T1053.005"],
        }

    except Exception as e:
        logger.warning("Error analyzing task %s: %s", file_path, e)
        return None

# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def main() -> None:
    errors: List[Dict] = []
    all_tasks: List[Path] = []

    for root_dir, _, files in os.walk(TASKS_DIR):
        for f in files:
            all_tasks.append(Path(root_dir) / f)

    findings: List[Dict] = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(_analyze_task, p): p for p in all_tasks}
        for fut in as_completed(futs):
            path = futs[fut]
            try:
                r = fut.result()
                if r:
                    findings.append(r)
            except Exception as e:
                errors.append({"file": str(path), "error": str(e)})

    suspicious = [f for f in findings if f["risk_score"] >= SUSPICIOUS_SCORE]

    output = {
        "module":            "scheduled_tasks",
        "mitre":             ["T1053.005"],
        "scanned_directory": TASKS_DIR,
        "counts": {
            "total_tasks":     len(findings),
            "suspicious_tasks": len(suspicious),
            "errors":          len(errors),
        },
        "errors":    errors,
        "tasks":     findings,
        "suspicious": suspicious,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
