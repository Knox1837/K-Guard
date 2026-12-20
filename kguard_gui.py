from typing import Iterable, Literal, cast
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import subprocess
import threading
import os
import sys
import signal
from pathlib import Path
from datetime import datetime

KGUARD_DIR   = Path(__file__).parent
OUTPUT_DIR   = KGUARD_DIR / "output"
MONITOR_BIN  = KGUARD_DIR / "monitor"
GRAPH_ENGINE = KGUARD_DIR / "src/user/graphengine.py"
ML_DETECTOR  = KGUARD_DIR / "ml/detector.py"
VIEW_GRAPH   = KGUARD_DIR / "view_graph.py"
GEXF_FILE    = OUTPUT_DIR / "system_behavior_graph.gexf"
HTML_FILE    = OUTPUT_DIR / "kguard_interactive_graph.html"
FILTERED_HTML_FILE = OUTPUT_DIR / "subgraph_filtered.html"
CLC_DAEMON   = KGUARD_DIR / "src/user/clc_daemon.py"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

BG        = "#0d1117"
PANEL     = "#161b22"
BORDER    = "#30363d"
ACCENT    = "#58a6ff"
GREEN     = "#3fb950"
RED       = "#f85149"
YELLOW    = "#d29922"
TEXT      = "#e6edf3"
TEXT_DIM  = "#8b949e"
FONT_MONO = ("Monospace", 10)
FONT_UI   = ("Sans", 10)
FONT_TITLE= ("Sans", 13, "bold")
FONT_TINY = ("Monospace", 8)

def ts():
    return datetime.now().strftime("%H:%M:%S")


class KGuardGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("K-Guard  —  eBPF Intrusion Detection System")
        self.root.configure(bg=BG)
        self.root.geometry("1280x820")
        self.root.minsize(960, 640)
        self._maximize()

        # Process handles
        self._monitor_proc  = None
        self._engine_proc   = None
        self._running       = False

        # Live stats
        self._event_count  = tk.IntVar(value=0)
        self._node_count   = tk.IntVar(value=0)
        self._edge_count   = tk.IntVar(value=0)
        self._alert_count  = tk.IntVar(value=0)
        self._status_text  = tk.StringVar(value="Idle")
        self._enforce_count = tk.IntVar(value=0)
        self._enforce_mode  = tk.StringVar(value=os.environ.get("KGUARD_ENFORCE", "audit"))
        
        # CLC daemon
        self._clc_proc = None
        self._clc_running = False

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _maximize(self):
        """Start with the window maximized (title bar and window buttons kept)."""
        try:
            self.root.attributes("-zoomed", True)      # Linux / X11
        except tk.TclError:
            try:
                self.root.state("zoomed")              # Windows / some others
            except tk.TclError:
                self.root.geometry(f"{self.root.winfo_screenwidth()}x"
                                   f"{self.root.winfo_screenheight()}+0+0")

    def _build_ui(self):
        self._build_topbar()
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        self._build_left_panel(body)
        self._build_right_panel(body)

    def _build_topbar(self):
        bar = tk.Frame(self.root, bg=PANEL, height=52)
        bar.pack(fill=tk.X)
        bar.pack_propagate(False)
        tk.Label(bar, text="⬡  K-Guard", bg=PANEL, fg=ACCENT,
                 font=FONT_TITLE).pack(side=tk.LEFT, padx=16, pady=12)
        tk.Label(bar, text="eBPF  ·  Causal Provenance  ·  ML Ensemble (IF + LOF + DBSCAN)",
                 bg=PANEL, fg=TEXT_DIM, font=FONT_UI).pack(side=tk.LEFT, padx=4)
        self._status_dot = tk.Label(bar, text="●", bg=PANEL, fg=TEXT_DIM, font=("", 14))
        self._status_dot.pack(side=tk.RIGHT, padx=(0, 12))
        tk.Label(bar, textvariable=self._status_text,
                 bg=PANEL, fg=TEXT_DIM, font=FONT_UI).pack(side=tk.RIGHT, padx=4)

    def _build_left_panel(self, parent):
        outer = tk.Frame(parent, bg=BG, width=230)
        outer.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10), pady=10)
        outer.pack_propagate(False)

        canvas = tk.Canvas(outer, bg=BG, highlightthickness=0, bd=0)
        canvas.pack(fill=tk.BOTH, expand=True)
        left = tk.Frame(canvas, bg=BG)
        win = canvas.create_window((0, 0), window=left, anchor="nw")
        left.bind("<Configure>",
                  lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win, width=e.width))

        def _scroll(delta):
            if left.winfo_reqheight() > canvas.winfo_height():
                canvas.yview_scroll(delta, "units")

        def _bind_wheel(_e):
            canvas.bind_all("<MouseWheel>", lambda e: _scroll(-1 if e.delta > 0 else 1))
            canvas.bind_all("<Button-4>", lambda _e: _scroll(-1))
            canvas.bind_all("<Button-5>", lambda _e: _scroll(1))

        def _unbind_wheel(_e):
            for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                canvas.unbind_all(seq)

        outer.bind("<Enter>", _bind_wheel)
        outer.bind("<Leave>", _unbind_wheel)

        # Stage 1
        self._section(left, "STAGE 1  —  CAPTURE")
        self._btn_start = self._btn(left, "▶  Start Monitor", GREEN, self._start_monitor)
        self._btn_start.pack(fill=tk.X, pady=(0, 4))
        self._btn_stop = self._btn(left, "■  Stop & Save Graph", RED, self._stop_monitor,
                                   state=tk.DISABLED)
        self._btn_stop.pack(fill=tk.X, pady=(0, 12))

        # Stage 2
        self._section(left, "STAGE 2  —  ANALYZE")
        self._btn_ml = self._btn(left, "⚙  Run ML Detector", ACCENT, self._run_ml)
        self._btn_ml.pack(fill=tk.X, pady=(0, 12))
        
        # Stage 2.5
        self._section(left, "STAGE 2.5 - INTEGRITY")
        self._btn_clc = self._btn(left, "🛡  Start CLC Daemon", ACCENT, self._toggle_clc)
        self._btn_clc.pack(fill=tk.X, pady=(0, 12))

        # Stage 3
        self._section(left, "STAGE 3  —  VISUALIZE")
        self._btn_render = self._btn(left, "🗺  Render Graph", YELLOW, self._render_graph)
        self._btn_render.pack(fill=tk.X, pady=(0, 4))
        self._btn_browser = self._btn(left, "🌐  Open in Browser", TEXT_DIM,
                                      self._open_in_browser)
        self._btn_browser.pack(fill=tk.X, pady=(0, 20))
        
        self._section(left, "ENFORCEMENT MODE")
        style = ttk.Style()
        style.theme_use("default")
        style.configure("KG.TCombobox", fieldbackground=PANEL, background=PANEL,
                        foreground=TEXT, arrowcolor=ACCENT, bordercolor=BORDER,
                        lightcolor=PANEL, darkcolor=PANEL, selectbackground=PANEL,
                        selectforeground=TEXT)
        style.map("KG.TCombobox", fieldbackground=[("readonly", PANEL)],
                  foreground=[("readonly", TEXT)], background=[("readonly", PANEL)])
        left.option_add("*TCombobox*Listbox.background", PANEL)
        left.option_add("*TCombobox*Listbox.foreground", TEXT)
        left.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        left.option_add("*TCombobox*Listbox.selectForeground", BG)
        ttk.Combobox(left, textvariable=self._enforce_mode, state="readonly",
                     style="KG.TCombobox", font=FONT_UI,
                     values=["audit", "stop", "kill", "deny"]).pack(fill=tk.X, pady=(0, 8))
        self._build_controls(left)
        # Live stats
        self._section(left, "LIVE STATS")
        self._stat_row(left, "Events captured",  self._event_count)
        self._stat_row(left, "Graph nodes",       self._node_count)
        self._stat_row(left, "Graph edges",       self._edge_count)
        self._stat_row(left, "Anomalies found",   self._alert_count)
        self._stat_row(left, "Enforcement actions", self._enforce_count)

        tk.Frame(left, bg=BORDER, height=1).pack(fill=tk.X, pady=12)
        self._gexf_label = tk.Label(left, text=self._gexf_status(),
                                    bg=BG, fg=TEXT_DIM, font=FONT_TINY,
                                    justify=tk.LEFT, anchor="w", wraplength=210)
        self._gexf_label.pack(anchor="w", pady=(0, 10))
        self._poll_gexf_status()

    def _build_right_panel(self, parent):
        right = tk.Frame(parent, bg=BG)
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, pady=10)

        nb = ttk.Notebook(right)
        nb.pack(fill=tk.BOTH, expand=True)

        style = ttk.Style()
        style.theme_use("default")
        style.configure("TNotebook",     background=PANEL, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=TEXT_DIM,
                        padding=[12, 6], font=FONT_UI)
        style.map("TNotebook.Tab",
                  background=[("selected", BG)],
                  foreground=[("selected", ACCENT)])

        t1 = self._tab_frame(nb);  nb.add(t1, text="  Live Events  ")
        self._event_log = self._logw(t1)

        t2 = self._tab_frame(nb);  nb.add(t2, text="  Graph Engine  ")
        self._graph_log = self._logw(t2)

        t3 = self._tab_frame(nb);  nb.add(t3, text="  ML Report  ")
        self._ml_log = self._logw(t3, fg=TEXT)

        t4 = self._tab_frame(nb);  nb.add(t4, text="  Provenance Graph  ")
        self._build_graph_tab(t4)
        
        t_clc = self._tab_frame(nb);
        nb.add(t_clc, text="   CLC Integrity  ")
        self._clc_log = self._logw(t_clc)

        t_enf = self._tab_frame(nb)
        nb.add(t_enf, text="  Enforcement  ")
        self._enforce_log = self._logw(t_enf)

        self._nb = nb

    def _build_graph_tab(self, parent):
        bar = tk.Frame(parent, bg=PANEL)
        bar.pack(fill=tk.X)
        self._btn(bar, "⟳  Re-render & Refresh", ACCENT,
                self._refresh_graph_view, pad=6).pack(side=tk.LEFT, padx=6, pady=4)
        self._btn(bar, "🌐  Open in Browser", TEXT,
                self._open_in_browser, pad=6).pack(side=tk.LEFT, padx=4, pady=4)
        self._graph_info = tk.Label(bar, text="No graph rendered yet.",
                                    bg=PANEL, fg=TEXT_DIM, font=FONT_UI)
        self._graph_info.pack(side=tk.LEFT, padx=12)

        legend_frame = tk.Frame(parent, bg=PANEL)
        legend_frame.pack(fill=tk.X)
        for color, label_text in [
            ("#ff7675", "● Process"),
            ("#74b9ff", "◆ Binary"),
            ("#55efc4", "■ Data File"),
            ("#a29bfe", "▲ Network"),
        ]:
            tk.Label(legend_frame, text=label_text, bg=PANEL, fg=color,
                    font=FONT_UI).pack(side=tk.LEFT, padx=10, pady=2)

        tk.Frame(parent, bg=BORDER, height=1).pack(fill=tk.X)

        self._html_frame = None   # pywebview opens a separate window, not embedded
        info_canvas = tk.Canvas(parent, bg="#0d1117", highlightthickness=0)
        info_canvas.pack(fill=tk.BOTH, expand=True)
        self._graph_placeholder = info_canvas
        self._draw_graph_placeholder("Click Render Graph  to generate the interactive graph.")

    def _draw_graph_placeholder(self, message):
        c = self._graph_placeholder
        c.delete("all")
        # Get canvas size (may be 1x1 until drawn; schedule after layout)
        def _draw():
            w = c.winfo_width() or 800
            h = c.winfo_height() or 500
            c.create_text(w//2, h//2 - 20, text="⬡", fill=ACCENT,
                          font=("Sans", 48))
            c.create_text(w//2, h//2 + 40, text=message, fill=TEXT_DIM,
                          font=FONT_UI, anchor="center")
        c.after(50, _draw)

    def _tab_frame(self, parent):
        f = tk.Frame(parent, bg=BG)
        return f

    def _logw(self, parent, fg=None):
        w = scrolledtext.ScrolledText(
            parent, bg=BG, fg=fg or TEXT_DIM,
            font=FONT_MONO, bd=0, wrap=tk.WORD,
            insertbackground=TEXT, relief=tk.FLAT)
        w.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        w.configure(state=tk.DISABLED)
        w.tag_config("ts",      foreground=TEXT_DIM)
        w.tag_config("exec",    foreground=GREEN)
        w.tag_config("open",    foreground=ACCENT)
        w.tag_config("alert",   foreground=RED,    font=(*FONT_MONO[:2], "bold"))
        w.tag_config("warn",    foreground=YELLOW)
        w.tag_config("info",    foreground=TEXT)
        w.tag_config("dim",     foreground=TEXT_DIM)
        w.tag_config("heading", foreground=ACCENT, font=(*FONT_MONO[:2], "bold"))
        return w

    def _btn(self, parent, text, color, cmd, state=tk.NORMAL, pad=8):
        return tk.Button(parent, text=text, bg=PANEL, fg=color,
                         activebackground=BORDER, activeforeground=color,
                         font=FONT_UI, bd=0, pady=pad, cursor="hand2",
                         command=cmd, state=cast(Literal['normal', 'active', 'disabled'], state), relief=tk.FLAT,
                         highlightthickness=1, highlightbackground=BORDER)

    def _section(self, parent, title):
        tk.Label(parent, text=title, bg=BG, fg=TEXT_DIM,
                 font=FONT_TINY).pack(anchor="w", pady=(8, 4))

    def _stat_row(self, parent, label_text, var):
        row = tk.Frame(parent, bg=BG)
        row.pack(fill=tk.X, pady=1)
        tk.Label(row, text=label_text, bg=BG, fg=TEXT_DIM, font=FONT_UI).pack(side=tk.LEFT)
        tk.Label(row, textvariable=var, bg=BG, fg=ACCENT,
                 font=(*FONT_UI[:2], "bold")).pack(side=tk.RIGHT)

    def _log(self, widget, text, tag="info"):
        def _a():
            widget.configure(state=tk.NORMAL)
            widget.insert(tk.END, f"[{ts()}] ", "ts")
            widget.insert(tk.END, text + "\n", tag)
            widget.see(tk.END)
            widget.configure(state=tk.DISABLED)
        self.root.after(0, _a)

    def _log_raw(self, widget, text, tag="dim"):
        def _a():
            widget.configure(state=tk.NORMAL)
            widget.insert(tk.END, text + "\n", tag)
            widget.see(tk.END)
            widget.configure(state=tk.DISABLED)
        self.root.after(0, _a)

    def _clear_log(self, widget):
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.configure(state=tk.DISABLED)

    def _set_status(self, text, color):
        def _d():
            self._status_text.set(text)
            self._status_dot.configure(fg=color)
        self.root.after(0, _d)

    def _gexf_status(self):
        if GEXF_FILE.exists():
            mtime = datetime.fromtimestamp(GEXF_FILE.stat().st_mtime).strftime("%H:%M:%S")
            size_kb = GEXF_FILE.stat().st_size // 1024
            return f"output/system_behavior_graph.gexf\n{size_kb} KB  (saved {mtime})"
        return "No graph file yet."

    def _refresh_gexf_label(self):
        self._gexf_label.configure(text=self._gexf_status())

    def _poll_gexf_status(self):
        self._refresh_gexf_label()
        self.root.after(5000, self._poll_gexf_status)


    def _start_monitor(self):
        if self._running:
            return

        if not MONITOR_BIN.exists():
            messagebox.showerror("Binary not found",
                f"'{MONITOR_BIN}' not found.\nRun 'make' in the K-Guard directory first.")
            return

        if not GRAPH_ENGINE.exists():
            messagebox.showerror("Graph engine not found",
                f"'{GRAPH_ENGINE}' not found.\n"
                "The graph engine module needs to exist at src/user/graphengine.py.")
            return

        self._running = True
        self._event_count.set(0)
        self._node_count.set(0)
        self._edge_count.set(0)
        self._clear_log(self._event_log)
        self._clear_log(self._graph_log)
        self._clear_log(self._enforce_log)
        self._enforce_count.set(0)
        mode = self._enforce_mode.get()
        self._log(self._enforce_log, f"Enforcement mode: {mode}", "heading")

        self._set_status("Capturing", GREEN)
        self._btn_start.configure(state=tk.DISABLED)
        self._btn_stop.configure(state=tk.NORMAL)

        self._log(self._event_log, "Starting eBPF monitor pipeline...", "info")
        self._log(self._event_log,
                   "If prompted, enter your sudo password in the terminal "
                   "you launched this app from.", "warn")
        self._log(self._graph_log, "Graph engine initializing...", "info")

        try:
            # Only the eBPF monitor itself needs root - requested here via a scoped sudo call, not for the whole app. sudo will prompt on the controlling terminal (not through this GUI) if needed.
            self._monitor_proc = subprocess.Popen(
                ["sudo", str(MONITOR_BIN)] + (["--kernel-enforce", "deny"] if mode == "deny" else []),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            #graphengine.py reads JSON from stdin, writes progress to stdout
            self._engine_proc = subprocess.Popen(
                [sys.executable, "-u", str(GRAPH_ENGINE)],
                stdin=self._monitor_proc.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True, bufsize=1,
                cwd=str(KGUARD_DIR),
                env={**os.environ, "KGUARD_ENFORCE": mode, "KGUARD_ENFORCE_SUDO": "1"},
            )
            if self._monitor_proc.stdout:
                self._monitor_proc.stdout.close()

        except Exception as e:
            self._log(self._event_log, f"Failed to start: {e}", "alert")
            self._running = False
            self._set_status("Error", RED)
            return

        threading.Thread(target=self._read_engine_stdout, daemon=True).start()
        threading.Thread(target=self._read_engine_stderr, daemon=True).start()
        # Thread: stream monitor stderr → Live Events tab (kernel debug lines)
        threading.Thread(target=self._read_monitor_stderr, daemon=True).start()
       
        self._event_count_thread_active = True

    def _read_engine_stdout(self):
        """Read graphengine stdout — parse stats, route to Graph Engine tab."""
        for line in cast(Iterable[str], getattr(self._engine_proc, 'stdout')):
            line = line.rstrip()
            if not line:
                continue

            # Parse node/edge counts from periodic refresh lines
            if "Nodes," in line and "Edges" in line:
                # e.g. "[LIVE REFRESH] Graph updated: 42 Nodes, 17 Edges mapped."
                try:
                    parts = line.split(":")[-1].split(",")
                    nodes = int(parts[0].strip().split()[0])
                    edges = int(parts[1].strip().split()[0])
                    self.root.after(0, lambda n=nodes, e=edges: (
                        self._node_count.set(n), self._edge_count.set(e)))
                except (ValueError, IndexError):
                    pass

            if "[ENFORCE]" in line or "[INTENT_VIOLATION]" in line:
                if "[ENFORCE]" in line:
                    self.root.after(0, lambda: self._enforce_count.set(
                        self._enforce_count.get() + 1))
                self._log_raw(self._enforce_log, line, "alert")
                self._log_raw(self._graph_log, line, "alert")
                continue

            # Classify and colour-code
            if "GRAPH ADD" in line or "LIVE REFRESH" in line:
                self._log_raw(self._graph_log, line, "info")
            elif "ERROR" in line or "error" in line.lower():
                self._log_raw(self._graph_log, line, "alert")
            else:
                self._log_raw(self._graph_log, line, "dim")

        self._log(self._graph_log, "Graph engine stdout closed.", "warn")

    def _read_engine_stderr(self):
        """Read graphengine stderr (import errors, tracebacks) → Graph Engine tab."""
        for line in cast(Iterable[str], getattr(self._engine_proc, 'stderr')):
            line = line.rstrip()
            if line:
                self._log_raw(self._graph_log, f"[ERR] {line}", "alert")

    def _read_monitor_stderr(self):
        """Read monitor binary stderr → Live Events tab.
        This is where the C binary prints its status / BPF debug messages.
        The JSON event stream goes to graphengine via stdout pipe."""
        for raw in cast(Iterable[bytes], getattr(self._monitor_proc, 'stderr')):
            line = raw.decode(errors="replace").rstrip()
            if not line:
                continue

            # Count events — monitor typically prints one line per event
            self.root.after(0, lambda: self._event_count.set(self._event_count.get() + 1))

            # Simple colour routing
            low = line.lower()
            if "execve" in low or "exec" in low:
                tag = "exec"
            elif "open" in low or "file" in low:
                tag = "open"
            elif "error" in low or "failed" in low:
                tag = "alert"
            else:
                tag = "dim"
            self._log_raw(self._event_log, line, tag)

    def _stop_monitor(self):
        if not self._running:
            return

        self._log(self._event_log, "Stopping monitor — saving graph...", "warn")
        self._log(self._graph_log, "Sending SIGINT to graph engine → triggers GEXF save...", "warn")

        # SIGINT to graphengine → KeyboardInterrupt → saves GEXF
        if self._engine_proc and self._engine_proc.poll() is None:
            try:
                self._engine_proc.send_signal(signal.SIGINT)
            except ProcessLookupError:
                pass

        if self._monitor_proc and self._monitor_proc.poll() is None:
            try:
                self._monitor_proc.terminate()
            except ProcessLookupError:
                pass

        self._running = False
        self._set_status("Idle", TEXT_DIM)
        self._btn_start.configure(state=tk.NORMAL)
        self._btn_stop.configure(state=tk.DISABLED)

        self.root.after(1500, self._refresh_gexf_label)
        self._log(self._event_log, "Monitor stopped. Graph saved to output/system_behavior_graph.gexf", "info")
        self._log(self._graph_log, "Run Stage 2 (ML Detector) or Stage 3 (Render Graph) next.", "info")

    # ML Detector 

    def _run_ml(self):
        if not GEXF_FILE.exists():
            messagebox.showwarning("No graph data",
                f"'{GEXF_FILE.name}' not found.\n"
                "Run Stage 1 first to capture events and build the graph.")
            return

        self._clear_log(self._ml_log)
        self._log(self._ml_log, "Running ML ensemble anomaly detector (IsolationForest + LOF + DBSCAN)...", "heading")
        self._btn_ml.configure(state=tk.DISABLED, text="⚙  Running…")
        self._set_status("Analyzing", ACCENT)

        def _run():
            try:
                result = subprocess.run(
                    [sys.executable, "-m", "ml.detector"],
                    cwd=str(KGUARD_DIR),
                    capture_output=True, text=True, timeout=120
                )
                output = result.stdout + (result.stderr or "")
                alert_count = 0

                if result.returncode != 0 and not output.strip():
                    self.root.after(0, lambda: self._log(
                        self._ml_log,
                        f"ML detector exited with code {result.returncode}. "
                        "Check that networkx/sklearn/numpy are installed.", "alert"))
                    return

                for line in output.splitlines():
                    if "ANOMALY DETECTED" in line or "⚠️" in line:
                        self._log_raw(self._ml_log, line, "alert")
                        alert_count += 1
                    elif "CRITICAL" in line or "🚨" in line:
                        self._log_raw(self._ml_log, line, "alert")
                    elif "->" in line:
                        self._log_raw(self._ml_log, line, "warn")
                    elif "---" in line:
                        self._log_raw(self._ml_log, line, "heading")
                    elif line.strip():
                        self._log_raw(self._ml_log, line, "info")

                self.root.after(0, lambda: self._alert_count.set(alert_count))

                if alert_count == 0:
                    self._log(self._ml_log, "✓ No anomalies detected.", "info")
                else:
                    self._log(self._ml_log,
                              f"⚠  {alert_count} anomal{'y' if alert_count==1 else 'ies'} flagged.",
                              "alert")

            except subprocess.TimeoutExpired:
                self._log(self._ml_log, "ML detector timed out (>120s).", "alert")
            except Exception as e:
                self._log(self._ml_log, f"Error running detector: {e}", "alert")
            finally:
                self.root.after(0, lambda: self._btn_ml.configure(
                    state=tk.NORMAL, text="⚙  Run ML Detector"))
                self.root.after(0, lambda: self._set_status("Idle", TEXT_DIM))

        threading.Thread(target=_run, daemon=True).start()

        # Switch to ML Report tab automatically
        self.root.after(100, lambda: self._nb.select(2))

    # Render Graph 
    def _render_graph(self):
        if not GEXF_FILE.exists():
            messagebox.showwarning("No graph data",
                "Run Stage 1 first to generate graph data.")
            return

        self._set_status("Rendering…", YELLOW)
        self._btn_render.configure(state=tk.DISABLED, text="🗺  Rendering…")
        self._draw_graph_placeholder("Rendering interactive graph, please wait…")

        def _run():
            try:
                result = subprocess.run(
                    [sys.executable, str(VIEW_GRAPH)],
                    cwd=str(KGUARD_DIR),
                    capture_output=True, text=True, timeout=60
                )
                if result.returncode == 0 and HTML_FILE.exists():
                    self.root.after(0, self._on_render_success)
                else:
                    err = result.stderr or result.stdout or "Unknown error"
                    self.root.after(0, lambda: messagebox.showerror("Render failed", err))
                    self.root.after(0, lambda: self._set_status("Error", RED))
                    self.root.after(0, lambda: self._draw_graph_placeholder(
                        f"Render failed: {err[:120]}"))
            except subprocess.TimeoutExpired:
                self.root.after(0, lambda: messagebox.showerror(
                    "Timeout", "Graph render timed out."))
            except Exception as e:
                self.root.after(0, lambda: self._open_in_browser())
            finally:
                self.root.after(0, lambda: self._btn_render.configure(
                    state=tk.NORMAL, text="🗺  Render Graph"))

        threading.Thread(target=_run, daemon=True).start()

    def _on_render_success(self):
        self._set_status("Idle", TEXT_DIM)
        mtime = datetime.fromtimestamp(HTML_FILE.stat().st_mtime).strftime("%H:%M:%S")
        self._graph_info.configure(
            text=f"output/kguard_interactive_graph.html  —  saved {mtime}")
        self._draw_graph_placeholder(f"✓ Graph rendered — click 🌐 Open in Browser to view")
        self._open_in_browser()
        self._nb.select(3)

    
    def _refresh_graph_view(self):
        """Re-render then update the info label."""
        self._render_graph()

    def _resolve_browser_command(self):
        """Find a real web browser to launch, independent of the (possibly
        misconfigured) default handler for .html files.

        Strategy, in order:
          1. Ask xdg-settings for the system's default *web browser*
             (a separate setting from "default app for .html files").
          2. Parse that browser's .desktop Exec line directly.
          3. Fall back to a shortlist of common browser binaries on PATH.
        Returns a list of argv, or None.
        """
        import shutil

        # 1 & 2: default-web-browser setting -> .desktop Exec line
        try:
            out = subprocess.run(
                ["xdg-settings", "get", "default-web-browser"],
                capture_output=True, text=True, timeout=5
            )
            desktop_id = out.stdout.strip()
            if out.returncode == 0 and desktop_id.endswith(".desktop"):
                search_dirs = [
                    Path.home() / ".local/share/applications",
                    Path("/usr/local/share/applications"),
                    Path("/usr/share/applications"),
                ]
                for d in search_dirs:
                    desktop_path = d / desktop_id
                    if desktop_path.exists():
                        for line in desktop_path.read_text(errors="ignore").splitlines():
                            if line.startswith("Exec="):
                                exec_line = line[len("Exec="):].strip()
                                # Strip desktop-entry field codes like %u %U %f %F
                                binary = exec_line.split()[0]
                                for code in ("%u", "%U", "%f", "%F"):
                                    binary = binary.replace(code, "")
                                if shutil.which(binary.split("/")[-1]) or Path(binary).exists():
                                    return [binary]
                        break
        except Exception:
            pass

        # 3: common browser binaries, first one that exists wins.
        # xdg-open is last since it's what caused the original .html
        # mime-type misconfiguration in the first place.
        for candidate in ("firefox", "google-chrome", "chromium",
                           "chromium-browser", "brave-browser", "epiphany",
                           "xdg-open"):
            if shutil.which(candidate):
                return [candidate]

        return None

    def _open_in_browser(self):
        if not HTML_FILE.exists():
            messagebox.showwarning("No graph file",
                "Render the graph first (Stage 3).")
            return

        try:
            browser_cmd = self._resolve_browser_command()
            if not browser_cmd:
                messagebox.showerror(
                    "No browser found",
                    "Couldn't find a web browser to open the graph with.\n\n"
                    f"You can open it manually:\n{HTML_FILE}")
                return

            full_cmd = browser_cmd + [str(HTML_FILE)]
            proc = subprocess.Popen(
                full_cmd,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )

            # Give it a moment, then check if it died immediately (real
            # browsers stay running; a failed launch exits right away)
            def _check_launch():
                ret = proc.poll()
                if ret is not None and ret != 0:
                    _, err = proc.communicate()
                    messagebox.showerror(
                        "Browser failed to launch",
                        f"Command: {' '.join(full_cmd)}\n"
                        f"Exit code: {ret}\n\n"
                        f"{err.strip() or '(no error output)'}\n\n"
                        f"You can open the file manually:\n{HTML_FILE}")
            self.root.after(1500, _check_launch)

        except Exception as e:
            messagebox.showerror("Error", f"Failed to open browser: {e}\n\n"
                                  f"You can open it manually:\n{HTML_FILE}")


    def _on_close(self):
        if self._running:
            if messagebox.askyesno("Quit", "Monitor is running. Stop it and quit?"):
                self._stop_monitor()
                self.root.after(900, self.root.destroy)
        else:
            self.root.destroy()

    def _toggle_clc(self):
        if not self._clc_running:
            if not CLC_DAEMON.exists():
                messagebox.showerror("CLC daemon not found",
                    f"'{CLC_DAEMON}' not found.")
                return
            self._clc_running = True
            self._btn_clc.configure(text="🛡  Stop CLC Daemon", fg=RED)
            self._log(self._clc_log, "Launching CLC Integrity Daemon...", "info")
            
            self._clc_proc = subprocess.Popen(
                [sys.executable, "-u", str(CLC_DAEMON)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True, bufsize=1
            )
            threading.Thread(target=self._read_clc_stdout, daemon=True).start()
        else:
            self._clc_running = False
            self._btn_clc.configure(text="🛡  Start CLC Daemon", fg=ACCENT)
            if self._clc_proc:
                self._clc_proc.terminate()
            self._log(self._clc_log, "CLC Daemon stopped.", "warn")

    def _read_clc_stdout(self):
        for line in cast(Iterable[str], getattr(self._clc_proc, 'stdout')):
            if not self._clc_running: break
            tag = "alert" if "CRITICAL" in line or "HIDDEN" in line else "info"
            self._log_raw(self._clc_log, line.rstrip(), tag)
    
    def _build_controls(self, parent):
        section = tk.Frame(parent, bg=BG)
        section.pack(fill=tk.X, pady=10)

        tk.Label(section, text="Trace PID/Name:", bg=BG, fg=TEXT_DIM, font=FONT_UI).pack(anchor="w")
        self.pid_entry = tk.Entry(section, bg=PANEL, fg=TEXT, insertbackground=TEXT, relief=tk.FLAT,
                      highlightthickness=1, highlightbackground=BORDER)
        self.pid_entry.pack(fill=tk.X, pady=2)

        self._btn(parent, "Filter Graph", ACCENT, self._trace_pid, pad=6).pack(fill=tk.X)

    def _trace_pid(self):
        pid = self.pid_entry.get()

        if not GEXF_FILE.exists():
            messagebox.showwarning("No graph data",
                "Run Stage 1 first to generate graph data.")
            return

        try:
            from src.user.graph import export_interactive_graph
        except ImportError:
            messagebox.showerror(
                "Module not found",
                "'src/user/graph.py' (export_interactive_graph) was not found.")
            return

        from networkx import read_gexf
        try:
            graph = read_gexf(str(GEXF_FILE))
            if pid.isdigit():
                export_interactive_graph(graph, filter_pid=int(pid), html_path=FILTERED_HTML_FILE)
            else:
                export_interactive_graph(graph, filter_name=pid, html_path=FILTERED_HTML_FILE)
            messagebox.showinfo("Filtered graph saved",
                f"Saved to {FILTERED_HTML_FILE.name}")
        except Exception as e:
            messagebox.showerror("Filter failed", str(e))

if __name__ == "__main__":
    try:
        import importlib.util
        importlib.util.find_spec('PIL.ImageTk')
    except ImportError:
        pass  

    root = tk.Tk()
    app  = KGuardGUI(root)
    root.mainloop()