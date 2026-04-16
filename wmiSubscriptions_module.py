# wmiSubscriptions_module.py
# MITRE ATT&CK: T1546.003 – Event Triggered Execution: Windows Management Instrumentation

import base64
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from utils import (
    get_logger, run_powershell_json, severity_from_score,
)

logger = get_logger("wmiSubscriptions")

SUSPICIOUS_SCORE = 40

# ---------------------------------------------------------------------------
# Detection regexes
# ---------------------------------------------------------------------------

_HIDDEN_PS_RX = re.compile(
    r"(?is)\b(powershell|pwsh)(\.exe)?\b.*?(-w\s+hidden|-windowstyle\s+hidden)"
)
_ENCODED_FLAG_RX = re.compile(r"(?is)\s-(enc|encodedcommand)\b")
_BASE64_BLOB_RX  = re.compile(r"(?is)\b[A-Za-z0-9+/]{80,}={0,2}\b")
_SCRIPT_B64_RX   = re.compile(
    r"(?is)frombase64string|base64|encodedcommand|\bIEX\b|invoke-expression"
)
_LOGON_RX = re.compile(
    r"(?is)Win32_LogonSession|Win32_LoggedOnUser|LogonTrigger|"
    r"__InstanceCreationEvent.*Win32_LogonSession|Security\s+Event"
)
_PROCESS_RX = re.compile(
    r"(?is)Win32_ProcessStartTrace|__InstanceCreationEvent.*Win32_Process|"
    r"TargetInstance\s+isa\s+'Win32_Process'"
)

# ---------------------------------------------------------------------------
# WMI data collection
# ---------------------------------------------------------------------------

def _collect_wmi_objects() -> Tuple[Dict[str, Any], List[Dict]]:
    errors: List[Dict] = []

    ps_filters = r"""
$items = Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue |
    Select-Object __RELPATH, Name, Query, QueryLanguage, EventNamespace
$items | ConvertTo-Json -Compress
"""
    filters, err = run_powershell_json(ps_filters)
    if err:
        errors.append({"stage": "__EventFilter", "error": err})
        filters = []

    ps_consumers = r"""
$classes = @("CommandLineEventConsumer","ActiveScriptEventConsumer",
             "LogFileEventConsumer","NTEventLogEventConsumer","SMTPEventConsumer")
$out = @()
foreach ($c in $classes) {
    $out += Get-CimInstance -Namespace root\subscription -ClassName $c -ErrorAction SilentlyContinue |
        Select-Object __CLASS, __RELPATH, Name,
            CommandLineTemplate, ExecutablePath, WorkingDirectory,
            ScriptText, ScriptingEngine, ScriptFileName,
            FileName, Text, EventID, EventType, SourceName,
            ToLine, FromLine, Subject
}
$out | ConvertTo-Json -Compress
"""
    consumers, err = run_powershell_json(ps_consumers)
    if err:
        errors.append({"stage": "__EventConsumer", "error": err})
        consumers = []

    ps_bindings = r"""
$items = Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue |
    Select-Object __RELPATH, Filter, Consumer
$items | ConvertTo-Json -Compress
"""
    bindings, err = run_powershell_json(ps_bindings)
    if err:
        errors.append({"stage": "__FilterToConsumerBinding", "error": err})
        bindings = []

    def _list(x):
        if x is None:
            return []
        return x if isinstance(x, list) else [x]

    return {
        "filters":   _list(filters),
        "consumers": _list(consumers),
        "bindings":  _list(bindings),
    }, errors

# ---------------------------------------------------------------------------
# Indicator helpers
# ---------------------------------------------------------------------------

def _detect_hidden_powershell(*texts: str) -> bool:
    blob = " ".join(t for t in texts if t)
    return bool(_HIDDEN_PS_RX.search(blob))


def _detect_base64(blob: str) -> Dict[str, Any]:
    if not blob:
        return {"hit": False}

    if _ENCODED_FLAG_RX.search(blob):
        m = _BASE64_BLOB_RX.search(blob)
        decoded = _try_decode_b64(m.group(0) if m else "")
        return {
            "hit": True, "reason": "encodedcommand_flag",
            "sample": (m.group(0)[:120] + "…") if m else None,
            "decoded_preview": decoded,
        }
    if _SCRIPT_B64_RX.search(blob) and _BASE64_BLOB_RX.search(blob):
        m = _BASE64_BLOB_RX.search(blob)
        decoded = _try_decode_b64(m.group(0) if m else "")
        return {
            "hit": True, "reason": "base64_hints_and_blob",
            "sample": (m.group(0)[:120] + "…") if m else None,
            "decoded_preview": decoded,
        }
    m = _BASE64_BLOB_RX.search(blob)
    if m:
        decoded = _try_decode_b64(m.group(0))
        return {
            "hit": True, "reason": "base64_blob",
            "sample": m.group(0)[:120] + "…",
            "decoded_preview": decoded,
        }
    return {"hit": False}


def _try_decode_b64(s: str) -> Optional[str]:
    """Attempt UTF-16LE then UTF-8 base64 decode; return first 200 chars or None."""
    if not s:
        return None
    for enc in ("utf-16-le", "utf-8"):
        try:
            # pad if needed
            padded  = s + "=" * (-len(s) % 4)
            decoded = base64.b64decode(padded).decode(enc, errors="ignore").strip()
            if decoded and len(decoded) > 4:
                return decoded[:200]
        except Exception:
            continue
    return None


def _filter_types(query: str) -> Dict[str, bool]:
    q = query or ""
    return {
        "on_logon_like":        bool(_LOGON_RX.search(q)),
        "on_process_start_like": bool(_PROCESS_RX.search(q)),
    }


def _consumer_blob(c: Dict) -> str:
    fields = [
        c.get("CommandLineTemplate"), c.get("ExecutablePath"),
        c.get("WorkingDirectory"),    c.get("ScriptText"),
        c.get("ScriptFileName"),      c.get("Text"),
        c.get("FileName"),
    ]
    return " ".join(f for f in fields if isinstance(f, str))


def _compute_score(ind: Dict) -> int:
    s = 0
    if ind.get("hidden_powershell"):              s += 45
    if ind.get("base64_script", {}).get("hit"):   s += 40
    if ind.get("filter_on_logon_like"):           s += 20
    if ind.get("filter_on_process_start_like"):   s += 25
    return min(s, 100)

# ---------------------------------------------------------------------------
# Reference normalisation  (defined ONCE, used inside the loop)
# ---------------------------------------------------------------------------

def _normalize_ref(ref: Any) -> Optional[str]:
    """Resolve a CIM reference (string or dict) to a __RELPATH string."""
    if not ref:
        return None
    if isinstance(ref, str):
        return ref
    if isinstance(ref, dict):
        rel = ref.get("__RELPATH")
        if rel:
            return rel
        name = ref.get("Name")
        cls  = ref.get("__CLASS")
        if name and cls:
            return f'{cls}.Name="{name}"'
    return None


def _find_by_ref(ref: Any, table: Dict[str, Dict]) -> Optional[Dict]:
    """Look up an object by CIM reference with suffix fallback."""
    ref_norm = _normalize_ref(ref)
    if not ref_norm:
        return None
    if ref_norm in table:
        return table[ref_norm]
    # suffix match (handles full \\.\root\subscription:__EventFilter.Name="X")
    for k, v in table.items():
        if k and ref_norm.endswith(k):
            return v
    return None

# ---------------------------------------------------------------------------
# Main scan
# ---------------------------------------------------------------------------

def main() -> None:
    data, errors = _collect_wmi_objects()

    filters   = data["filters"]
    consumers = data["consumers"]
    bindings  = data["bindings"]

    filters_by_rel   = {f.get("__RELPATH"): f for f in filters   if f.get("__RELPATH")}
    consumers_by_rel = {c.get("__RELPATH"): c for c in consumers if c.get("__RELPATH")}

    # ── Enrich filters ──────────────────────────────────────────────────────
    enriched_filters = []
    for f in filters:
        query  = f.get("Query") or ""
        ftypes = _filter_types(query)
        ind    = {
            "hidden_powershell":        _detect_hidden_powershell(query),
            "base64_script":            _detect_base64(query),
            "filter_on_logon_like":     ftypes["on_logon_like"],
            "filter_on_process_start_like": ftypes["on_process_start_like"],
        }
        score = _compute_score(ind)
        enriched_filters.append({
            **f,
            "indicators": ind,
            "risk_score": score,
            "severity":   severity_from_score(score),
        })

    # ── Enrich consumers ────────────────────────────────────────────────────
    enriched_consumers = []
    for c in consumers:
        blob = _consumer_blob(c)
        ind  = {
            "hidden_powershell": _detect_hidden_powershell(blob),
            "base64_script":     _detect_base64(blob),
        }
        score = _compute_score(ind)
        enriched_consumers.append({
            **c,
            "indicators": ind,
            "risk_score": score,
            "severity":   severity_from_score(score),
        })

    # ── Enrich bindings — BUG FIX: entire logic is INSIDE the loop ──────────
    enriched_bindings = []
    for b in bindings:                                    # ← every binding now processed
        fref = b.get("Filter")
        cref = b.get("Consumer")

        fobj = _find_by_ref(fref, filters_by_rel)         # ← uses module-level helper
        cobj = _find_by_ref(cref, consumers_by_rel)

        filter_query  = (fobj or {}).get("Query") or ""
        consumer_text = _consumer_blob(cobj or {}) if cobj else ""
        ftypes        = _filter_types(filter_query)

        ind = {
            "hidden_powershell":            _detect_hidden_powershell(filter_query, consumer_text),
            "base64_script":                _detect_base64(f"{filter_query} {consumer_text}"),
            "filter_on_logon_like":         ftypes["on_logon_like"],
            "filter_on_process_start_like": ftypes["on_process_start_like"],
        }
        score = _compute_score(ind)

        enriched_bindings.append({
            **b,
            "linked": {
                "filter_relpath":   (fobj or {}).get("__RELPATH"),
                "filter_name":      (fobj or {}).get("Name"),
                "consumer_relpath": (cobj or {}).get("__RELPATH"),
                "consumer_name":    (cobj or {}).get("Name"),
                "consumer_class":   (cobj or {}).get("__CLASS"),
            },
            "indicators": ind,
            "risk_score": score,
            "severity":   severity_from_score(score),
            "mitre":      ["T1546.003"],
        })

    suspicious_bindings  = [x for x in enriched_bindings  if x["risk_score"] >= SUSPICIOUS_SCORE]
    suspicious_filters   = [x for x in enriched_filters   if x["risk_score"] >= SUSPICIOUS_SCORE]
    suspicious_consumers = [x for x in enriched_consumers if x["risk_score"] >= SUSPICIOUS_SCORE]

    output = {
        "module":            "wmi_subscriptions",
        "mitre":             ["T1546.003"],
        "scanned_namespace": r"root\subscription",
        "counts": {
            "filters":              len(enriched_filters),
            "consumers":            len(enriched_consumers),
            "bindings":             len(enriched_bindings),
            "suspicious_bindings":  len(suspicious_bindings),
            "suspicious_filters":   len(suspicious_filters),
            "suspicious_consumers": len(suspicious_consumers),
            "errors":               len(errors),
        },
        "errors":                      errors,
        "event_filters":               enriched_filters,
        "event_consumers":             enriched_consumers,
        "filter_to_consumer_bindings": enriched_bindings,
        "suspicious": {
            "bindings":  suspicious_bindings,
            "filters":   suspicious_filters,
            "consumers": suspicious_consumers,
        },
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
