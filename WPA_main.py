# WPA_main.py — Windows Persistence Analyzer
# All modules integrated, structured JSON output, results panel, baseline comparison

import datetime
import hashlib
import io
import json
import multiprocessing as mp
import os
import platform
import socket
import sys
import time
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any, Dict, List, Optional

try:
    from PIL import Image, ImageTk
    _PIL = True
except ImportError:
    _PIL = False

import runKeys_module
import modifiedServices_module
import scheduledTasks_module
import wmiSubscriptions_module
import dllHijacking_module
import startupFolders_module
import ifeoHijack_module
import appInitAndWinlogon_module
import comHijacking_module
import liveProcessCorrelation_module

# ---------------------------------------------------------------------------
# Output paths
# ---------------------------------------------------------------------------

OUTPUT_DIR     = os.path.join(os.path.dirname(__file__), "output")
OUTPUT_JSON    = os.path.join(OUTPUT_DIR, "scan_results.json")
BASELINE_JSON  = os.path.join(OUTPUT_DIR, "baseline.json")

os.makedirs(OUTPUT_DIR, exist_ok=True)

# ---------------------------------------------------------------------------
# Worker (runs in subprocess — Windows spawn-safe)
# ---------------------------------------------------------------------------

def _worker(module_name: str, func, queue: mp.Queue) -> None:
    start  = time.time()
    buf    = io.StringIO()
    old_out = sys.stdout
    sys.stdout = buf

    try:
        func()
        raw    = buf.getvalue()
        duration = round(time.time() - start, 2)
        # Try to parse what the module printed
        try:
            data = json.loads(raw)
        except Exception:
            data = {"raw_output": raw}
        queue.put({
            "module":   module_name,
            "status":   "OK",
            "duration": duration,
            "data":     data,
        })
    except Exception:
        import traceback
        duration = round(time.time() - start, 2)
        queue.put({
            "module":   module_name,
            "status":   "ERROR",
            "duration": duration,
            "data":     None,
            "error":    traceback.format_exc(),
        })
    finally:
        sys.stdout = old_out

# ---------------------------------------------------------------------------
# Structured output builder
# ---------------------------------------------------------------------------

def _build_output(results: Dict[str, Dict]) -> Dict[str, Any]:
    """Build the structured JSON output from all module results."""
    scan_time = datetime.datetime.now().isoformat()

    # Collect all suspicious findings across modules
    all_suspicious: List[Dict] = []
    for mod_name, res in results.items():
        if res["status"] != "OK" or not res.get("data"):
            continue
        data = res["data"]
        for key in ("suspicious", "suspicious_items", "suspicious_entries",
                    "suspicious_processes", "findings"):
            val = data.get(key)
            if isinstance(val, list):
                for item in val:
                    item["_from_module"] = mod_name
                all_suspicious.extend(val)
                break
        # Also handle nested suspicious dicts (wmiSubscriptions)
        if isinstance(data.get("suspicious"), dict):
            for sub_key, sub_list in data["suspicious"].items():
                if isinstance(sub_list, list):
                    for item in sub_list:
                        item["_from_module"] = mod_name
                    all_suspicious.extend(sub_list)

    # Severity breakdown
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in all_suspicious:
        sev = item.get("severity", "low")
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    return {
        "scan_meta": {
            "timestamp":    scan_time,
            "hostname":     socket.gethostname(),
            "username":     os.getenv("USERNAME", "unknown"),
            "os_version":   platform.version(),
            "wpa_version":  "2.0",
        },
        "summary": {
            "total_suspicious_findings": len(all_suspicious),
            "severity_breakdown":        sev_counts,
            "modules_ok":   sum(1 for r in results.values() if r["status"] == "OK"),
            "modules_error": sum(1 for r in results.values() if r["status"] == "ERROR"),
        },
        "modules": {
            name: {
                "status":   res["status"],
                "duration": res.get("duration"),
                "error":    res.get("error"),
                "data":     res.get("data"),
            }
            for name, res in results.items()
        },
        "all_suspicious": all_suspicious,
    }


def _load_baseline() -> Optional[Dict]:
    if not os.path.exists(BASELINE_JSON):
        return None
    try:
        with open(BASELINE_JSON, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _save_baseline(output: Dict) -> None:
    with open(BASELINE_JSON, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)


def _diff_vs_baseline(current: Dict, baseline: Dict) -> List[Dict]:
    """
    Simple diff: return suspicious findings not present in the baseline.
    Matching is done by (module, a stable key like service_name/task_name/path).
    """
    def _fingerprint(item: Dict) -> str:
        for key in ("service_name", "task_name", "exe_name", "clsid",
                    "value_name", "path", "name"):
            val = item.get(key)
            if val:
                mod = item.get("_from_module", "")
                return hashlib.md5(f"{mod}:{key}:{val}".encode()).hexdigest()
        return hashlib.md5(json.dumps(item, sort_keys=True).encode()).hexdigest()

    baseline_fps = {
        _fingerprint(item)
        for item in baseline.get("all_suspicious", [])
    }
    return [
        {**item, "_new_since_baseline": True}
        for item in current.get("all_suspicious", [])
        if _fingerprint(item) not in baseline_fps
    ]

# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

DARK_BG  = "#0f1117"
CARD_BG  = "#1a1d24"
ACCENT   = "#4a6fa5"
FG       = "#e0e0e0"
FG_MUTED = "#888888"
GREEN    = "#00cc66"
RED      = "#ff4444"
AMBER    = "#ffaa00"
BORDER   = "#2a2d35"


class WPAApp(tk.Tk):

    MODULES = {
        "Run Keys":             runKeys_module.main,
        "Modified Services":    modifiedServices_module.main,
        "Scheduled Tasks":      scheduledTasks_module.main,
        "WMI Subscriptions":    wmiSubscriptions_module.main,
        "DLL Hijacking":        dllHijacking_module.main,
        "Startup Folders":      startupFolders_module.main,
        "IFEO Hijack":          ifeoHijack_module.main,
        "AppInit / Winlogon":   appInitAndWinlogon_module.main,
        "COM Hijacking":        comHijacking_module.main,
        "Live Processes":       liveProcessCorrelation_module.main,
    }

    def __init__(self):
        super().__init__()
        self.title("Windows Persistence Analyzer  v2.0")
        self.geometry("860x640")
        self.configure(bg=DARK_BG)
        self.resizable(True, True)
        self.minsize(700, 500)

        self.queue    = mp.Queue()
        self.results  = {}
        self.processes = {}

        self._build_ui()

    # ------------------------------------------------------------------
    # UI
    # ------------------------------------------------------------------

    def _build_ui(self):
        # ── Title bar ──────────────────────────────────────────────────
        top = tk.Frame(self, bg=DARK_BG)
        top.pack(fill="x", padx=24, pady=(18, 8))

        tk.Label(top, text="Windows Persistence Analyzer",
                 font=("Segoe UI", 17, "bold"), fg=FG, bg=DARK_BG).pack(side="left")
        tk.Label(top, text="v2.0", font=("Segoe UI", 10), fg=FG_MUTED, bg=DARK_BG).pack(side="left", padx=8, pady=3)

        self._baseline_var = tk.StringVar(value="")
        self._baseline_lbl = tk.Label(top, textvariable=self._baseline_var,
                                      font=("Segoe UI", 10), fg=FG_MUTED, bg=DARK_BG)
        self._baseline_lbl.pack(side="right")
        self._update_baseline_label()

        # ── Module rows ────────────────────────────────────────────────
        mid = tk.Frame(self, bg=DARK_BG)
        mid.pack(fill="both", expand=True, padx=24)

        scroll_frame = self._scrollable(mid)
        self.rows = {}

        for name in self.MODULES:
            row = tk.Frame(scroll_frame, bg=CARD_BG, highlightbackground=BORDER,
                           highlightthickness=1)
            row.pack(fill="x", pady=4)

            tk.Label(row, text=name, width=22, anchor="w",
                     fg=FG, bg=CARD_BG, font=("Segoe UI", 10)).pack(side="left", padx=12, pady=8)

            prog = ttk.Progressbar(row, mode="indeterminate", length=320)
            prog.pack(side="left", padx=8)

            status_lbl = tk.Label(row, text="Idle", width=9,
                                  fg=FG_MUTED, bg=CARD_BG, font=("Segoe UI", 10))
            status_lbl.pack(side="left")

            count_lbl = tk.Label(row, text="", width=18,
                                 fg=FG_MUTED, bg=CARD_BG, font=("Segoe UI", 9))
            count_lbl.pack(side="left", padx=4)

            self.rows[name] = {"progress": prog, "status": status_lbl, "count": count_lbl}

        # ── Bottom bar ─────────────────────────────────────────────────
        bottom = tk.Frame(self, bg=DARK_BG)
        bottom.pack(fill="x", padx=24, pady=14)

        self._summary_var = tk.StringVar(value="")
        tk.Label(bottom, textvariable=self._summary_var,
                 fg=FG_MUTED, bg=DARK_BG, font=("Segoe UI", 9)).pack(side="left")

        # Buttons
        btn_frame = tk.Frame(bottom, bg=DARK_BG)
        btn_frame.pack(side="right")

        self._baseline_btn = tk.Button(
            btn_frame, text="Save as Baseline",
            command=self._save_as_baseline,
            bg=BORDER, fg=FG, activebackground=ACCENT,
            activeforeground=FG, bd=0, padx=14, pady=6,
            font=("Segoe UI", 9), state="disabled",
        )
        self._baseline_btn.pack(side="left", padx=6)

        self.start_btn = tk.Button(
            btn_frame, text="▶  Start Scan",
            command=self._start_scan,
            bg=ACCENT, fg="#ffffff", activebackground="#3a5a8f",
            activeforeground="#ffffff", bd=0, padx=18, pady=7,
            font=("Segoe UI", 10, "bold"),
        )
        self.start_btn.pack(side="left")

    def _scrollable(self, parent) -> tk.Frame:
        """Wrap a frame in a canvas+scrollbar for vertical scrolling."""
        canvas = tk.Canvas(parent, bg=DARK_BG, highlightthickness=0)
        sb     = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
        frame  = tk.Frame(canvas, bg=DARK_BG)

        frame.bind("<Configure>",
                   lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=frame, anchor="nw")
        canvas.configure(yscrollcommand=sb.set)

        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return frame

    def _update_baseline_label(self):
        bl = _load_baseline()
        if bl:
            ts = bl.get("scan_meta", {}).get("timestamp", "?")[:16].replace("T", " ")
            self._baseline_var.set(f"Baseline: {ts}")
        else:
            self._baseline_var.set("No baseline saved")

    # ------------------------------------------------------------------
    # Scan control
    # ------------------------------------------------------------------

    def _start_scan(self):
        self.results.clear()
        self.start_btn.config(state="disabled")
        self._baseline_btn.config(state="disabled")
        self._summary_var.set("Scanning…")

        for name, func in self.MODULES.items():
            self.rows[name]["status"].config(text="Running…", fg=AMBER)
            self.rows[name]["count"].config(text="")
            self.rows[name]["progress"].start(10)

            p = mp.Process(target=_worker, args=(name, func, self.queue))
            self.processes[name] = p
            p.start()

        self.after(250, self._check_queue)

    def _check_queue(self):
        while not self.queue.empty():
            res  = self.queue.get()
            name = res["module"]
            self.results[name] = res

            self.rows[name]["progress"].stop()
            self.rows[name]["progress"].config(value=0)

            if res["status"] == "OK":
                self.rows[name]["status"].config(text="Done", fg=GREEN)
                # Show suspicious count if available
                data = res.get("data") or {}
                susp = self._extract_suspicious_count(data)
                if susp is not None:
                    color = RED if susp > 0 else GREEN
                    self.rows[name]["count"].config(
                        text=f"{susp} suspicious", fg=color
                    )
            else:
                self.rows[name]["status"].config(text="Error", fg=RED)
                self.rows[name]["count"].config(text="see log", fg=FG_MUTED)

        if len(self.results) == len(self.MODULES):
            self._finish_scan()
        else:
            self.after(250, self._check_queue)

    def _extract_suspicious_count(self, data: Dict) -> Optional[int]:
        counts = data.get("counts") or {}
        for key in counts:
            if "suspicious" in key:
                return counts[key]
        susp = data.get("suspicious")
        if isinstance(susp, list):
            return len(susp)
        if isinstance(susp, dict):
            return sum(len(v) for v in susp.values() if isinstance(v, list))
        return None

    def _finish_scan(self):
        output    = _build_output(self.results)
        baseline  = _load_baseline()

        new_findings = []
        if baseline:
            new_findings = _diff_vs_baseline(output, baseline)
            output["new_since_baseline"] = new_findings

        # Save results
        with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)

        total  = output["summary"]["total_suspicious_findings"]
        sev    = output["summary"]["severity_breakdown"]
        new_ct = len(new_findings)

        self._summary_var.set(
            f"Findings: {total}  |  "
            f"Critical: {sev.get('critical',0)}  "
            f"High: {sev.get('high',0)}  "
            f"Medium: {sev.get('medium',0)}  "
            + (f"|  {new_ct} NEW since baseline" if baseline else "")
        )

        self.start_btn.config(state="normal")
        self._baseline_btn.config(state="normal")

        msg = (
            f"Scan complete.\n\n"
            f"Total suspicious findings: {total}\n"
            f"  Critical: {sev.get('critical',0)}\n"
            f"  High:     {sev.get('high',0)}\n"
            f"  Medium:   {sev.get('medium',0)}\n"
        )
        if baseline:
            msg += f"\nNew findings since baseline: {new_ct}\n"
        msg += f"\nResults saved to:\n{OUTPUT_JSON}"

        messagebox.showinfo("Scan Complete", msg)

    def _save_as_baseline(self):
        if not self.results:
            return
        output = _build_output(self.results)
        _save_baseline(output)
        self._update_baseline_label()
        messagebox.showinfo("Baseline Saved",
                            f"Baseline saved.\nFuture scans will highlight new findings.\n\n{BASELINE_JSON}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    mp.freeze_support()
    app = WPAApp()
    app.mainloop()
