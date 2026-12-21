

from .deps import Dict, List, Optional, csv, datetime, filedialog, json, messagebox, os, platform, queue, re, scrolledtext, sys, threading, time, tk, ttk
from .constants_meta import ALGORITHMS, ASCII_OWL, DEV, SITE, TOOL_NAME, VERSION, YEAR
from .engine import compare_files, compute_all_hashes, compute_entropy, compute_hash, detect_algo, detect_file_type, file_meta, human_size, read_hex_dump
from .history import load_persistent_history, save_persistent_history
from .ui import BG, BL, BORDER, CY, DM, FONT_BOLD, FONT_HEX, FONT_LABEL, FONT_MID, FONT_MONO_S, FONT_MONO_XS, FONT_SMALL, FONT_TITLE, GR, LG, MG, OR, RD, ROW_BAD, ROW_BLUE, ROW_OK, SB, WH, YL

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN GUI CLASS
# ─────────────────────────────────────────────────────────────────────────────
class OVerifyXGUI(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title(f"{TOOL_NAME}  —  File Integrity Suite  ·  {SITE}")
        self.geometry("1380x900")
        self.minsize(1100, 720)
        self.configure(bg=BG)

        self._eq             = queue.Queue()
        self._history        = load_persistent_history()
        self._current_file: Optional[str]   = None
        self._compare_file_a: Optional[str] = None
        self._compare_file_b: Optional[str] = None
        self._stop_event     = threading.Event()
        self._monitor_jobs: Dict[str, Dict] = {}

        self._build_ui()
        self._populate_history_tree()
        self._poll()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ─── BUILD UI ─────────────────────────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        tk.Frame(body, bg=BORDER, width=1).pack(side="left", fill="y")
        self._build_main(body)
        self._build_statusbar()

    # ── HEADER ────────────────────────────────────────────────────────────────
    def _build_header(self):
        hdr = tk.Frame(self, bg=SB, height=68)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        lf = tk.Frame(hdr, bg=SB)
        lf.pack(side="left", padx=20, pady=10)
        tk.Label(lf, text=TOOL_NAME, font=FONT_TITLE, fg=CY, bg=SB).pack(side="left")
        tk.Label(lf, text=f"  File Integrity Suite  ·  {VERSION}",
                 font=("Consolas", 12), fg=MG, bg=SB).pack(side="left", pady=4)

        rf = tk.Frame(hdr, bg=SB)
        rf.pack(side="right", padx=20)
        tk.Label(rf, text=f"{DEV}  ·  {SITE}  ·  {YEAR}",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="e")
        tk.Label(rf, text=f"Python {sys.version.split()[0]}  ·  {platform.system()} {platform.machine()}",
                 font=FONT_MONO_XS, fg=BORDER, bg=SB).pack(anchor="e")

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

    # ── SIDEBAR ───────────────────────────────────────────────────────────────
    def _build_sidebar(self, parent):
        sb_frame = tk.Frame(parent, bg=SB, width=310)
        sb_frame.pack(side="left", fill="y")
        sb_frame.pack_propagate(False)

        canvas = tk.Canvas(sb_frame, bg=SB, highlightthickness=0)
        vsb    = ttk.Scrollbar(sb_frame, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        inner = tk.Frame(canvas, bg=SB)
        inner_win = canvas.create_window((0, 0), window=inner, anchor="nw")

        def _on_frame_configure(e):
            canvas.configure(scrollregion=canvas.bbox("all"))
        def _on_canvas_configure(e):
            canvas.itemconfig(inner_win, width=e.width)
        inner.bind("<Configure>", _on_frame_configure)
        canvas.bind("<Configure>", _on_canvas_configure)
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(-1*(e.delta//120), "units"))

        # ── File Selection ──
        self._sec(inner, "FILE SELECTION")
        fs = tk.Frame(inner, bg=SB)
        fs.pack(fill="x", padx=12, pady=2)
        self._make_btn(fs, "📂  Select File", CY, self._browse_file).pack(fill="x", pady=2)
        self._make_btn(fs, "📁  Batch Folder Scan", MG, self._browse_folder).pack(fill="x", pady=2)
        self._make_btn(fs, "📋  Paste Path", DM, self._paste_path).pack(fill="x", pady=2)

        self._lbl_file = tk.Label(inner, text="No file selected",
                                   font=FONT_SMALL, fg=DM, bg=SB,
                                   wraplength=280, justify="left")
        self._lbl_file.pack(padx=12, pady=2, anchor="w")

        # ── Algorithms ──
        self._sec(inner, "ALGORITHMS")
        alg = tk.Frame(inner, bg=SB)
        alg.pack(fill="x", padx=12, pady=2)

        self._algo_vars: Dict[str, tk.BooleanVar] = {}
        defaults = {"MD5", "SHA1", "SHA256"}
        cols_per_row = 2
        row_frame = None
        for idx, name in enumerate(ALGORITHMS):
            if idx % cols_per_row == 0:
                row_frame = tk.Frame(alg, bg=SB)
                row_frame.pack(fill="x")
            v  = tk.BooleanVar(value=(name in defaults))
            self._algo_vars[name] = v
            cb = tk.Checkbutton(row_frame, text=name, variable=v,
                                font=FONT_SMALL, fg=DM, bg=SB,
                                activeforeground=CY, activebackground=SB,
                                selectcolor=BG, width=10, anchor="w")
            cb.configure(command=lambda _cb=cb, _v=v:
                         _cb.config(fg=CY if _v.get() else DM))
            cb.pack(side="left")

        bf2 = tk.Frame(inner, bg=SB)
        bf2.pack(fill="x", padx=12)
        self._make_btn(bf2, "All", DM, self._select_all_algos).pack(side="left", padx=2)
        self._make_btn(bf2, "None", DM, self._clear_all_algos).pack(side="left", padx=2)
        self._make_btn(bf2, "Secure", GR, self._select_secure_algos).pack(side="left", padx=2)

        # ── Reference Hash ──
        self._sec(inner, "REFERENCE HASH")
        rh = tk.Frame(inner, bg=SB)
        rh.pack(fill="x", padx=12, pady=2)
        tk.Label(rh, text="Paste hash to verify against:",
                 font=FONT_SMALL, fg=DM, bg=SB).pack(anchor="w")
        self._ref_var = tk.StringVar()
        ref_entry = tk.Entry(rh, textvariable=self._ref_var,
                             font=FONT_MONO_S, fg=WH, bg=BG,
                             insertbackground=CY, relief="flat",
                             highlightthickness=1,
                             highlightbackground=BORDER,
                             highlightcolor=CY)
        ref_entry.pack(fill="x", pady=2)
        bf3 = tk.Frame(rh, bg=SB)
        bf3.pack(fill="x")
        self._make_btn(bf3, "📋 Paste", DM, lambda: self._paste_ref(ref_entry)).pack(side="left", padx=(0,2))
        self._make_btn(bf3, "✖ Clear", DM, lambda: self._ref_var.set("")).pack(side="left")
        self._lbl_algo_detect = tk.Label(rh, text="", font=FONT_SMALL, fg=YL, bg=SB)
        self._lbl_algo_detect.pack(anchor="w")
        self._ref_var.trace_add("write", self._on_ref_change)

        # ── Action ──
        self._sec(inner, "ACTION")
        ac = tk.Frame(inner, bg=SB)
        ac.pack(fill="x", padx=12, pady=4)
        self._btn_calc = self._make_btn(ac, "▶  CALCULATE HASH", GR, self._on_calculate)
        self._btn_calc.pack(fill="x", pady=3)
        self._btn_stop = self._make_btn(ac, "■  STOP", RD, self._on_stop)
        self._btn_stop.pack(fill="x", pady=3)
        self._btn_stop.config(state="disabled")

        self._progress = ttk.Progressbar(inner, orient="horizontal",
                                          mode="determinate", maximum=100)
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("cyan.Horizontal.TProgressbar",
                        troughcolor=BG, background=CY,
                        bordercolor=BORDER, lightcolor=CY, darkcolor=CY)
        self._progress.configure(style="cyan.Horizontal.TProgressbar")
        self._progress.pack(fill="x", padx=12, pady=4)

        self._lbl_progress = tk.Label(inner, text="", font=FONT_MONO_XS, fg=DM, bg=SB)
        self._lbl_progress.pack(padx=12, anchor="w")

        # ── File Metadata ──
        self._sec(inner, "FILE METADATA")
        meta_frame = tk.Frame(inner, bg=SB)
        meta_frame.pack(fill="x", padx=12, pady=2)
        self._meta_labels: Dict[str, tk.Label] = {}
        meta_fields = [
            ("name","Name"), ("size","Size"), ("ext","Extension"),
            ("mime","MIME"), ("modified","Modified"), ("created","Created"),
            ("permissions","Perms"), ("type","Magic Type"),
        ]
        for key, label in meta_fields:
            row = tk.Frame(meta_frame, bg=SB)
            row.pack(fill="x", pady=1)
            tk.Label(row, text=f"{label}:", font=FONT_MONO_XS,
                     fg=DM, bg=SB, width=11, anchor="w").pack(side="left")
            lbl = tk.Label(row, text="—", font=FONT_MONO_XS,
                           fg=WH, bg=SB, anchor="w", wraplength=165)
            lbl.pack(side="left", fill="x", expand=True)
            self._meta_labels[key] = lbl

        # ── Entropy ──
        self._sec(inner, "ENTROPY")
        self._lbl_entropy = tk.Label(inner, text="—",
                                      font=FONT_BOLD, fg=CY, bg=SB)
        self._lbl_entropy.pack(padx=12, anchor="w")
        self._entropy_bar = ttk.Progressbar(inner, orient="horizontal",
                                             mode="determinate", maximum=100)
        style.configure("ent.Horizontal.TProgressbar",
                        troughcolor=BG, background=MG,
                        bordercolor=BORDER, lightcolor=MG, darkcolor=MG)
        self._entropy_bar.configure(style="ent.Horizontal.TProgressbar")
        self._entropy_bar.pack(fill="x", padx=12, pady=2)
        self._lbl_entropy_note = tk.Label(inner, text="", font=FONT_MONO_XS, fg=DM, bg=SB)
        self._lbl_entropy_note.pack(padx=12, anchor="w")

        # ── Export ──
        self._sec(inner, "EXPORT")
        exp = tk.Frame(inner, bg=SB)
        exp.pack(fill="x", padx=12, pady=2)
        for label, color, cmd in [
            ("💾  Export JSON", DM, self._export_json),
            ("💾  Export CSV",  DM, self._export_csv),
            ("💾  Export TXT",  DM, self._export_txt),
            ("💾  Export HTML", BL, self._export_html),
            ("🗑   Clear History", OR, self._clear_history),
        ]:
            self._make_btn(exp, label, color, cmd).pack(fill="x", pady=2)

    # ── MAIN AREA ─────────────────────────────────────────────────────────────
    def _build_main(self, parent):
        main = tk.Frame(parent, bg=BG)
        main.pack(side="left", fill="both", expand=True)

        nb = ttk.Notebook(main)
        nb.pack(fill="both", expand=True)

        style = ttk.Style()
        style.configure("TNotebook",       background=BG, borderwidth=0)
        style.configure("TNotebook.Tab",   background=SB, foreground=DM,
                        font=FONT_BOLD, padding=[14, 6], borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", BG)],
                  foreground=[("selected", CY)])

        tabs = [
            ("  HASH RESULTS  ",  self._build_results_tab),
            ("  HISTORY  ",       self._build_history_tab),
            ("  BATCH SCAN  ",    self._build_batch_tab),
            ("  HEX VIEWER  ",    self._build_hex_tab),
            ("  FILE COMPARE  ",  self._build_compare_tab),
            ("  MONITOR  ",       self._build_monitor_tab),
            ("  ABOUT  ",         self._build_about_tab),
        ]
        for label, builder in tabs:
            frame = tk.Frame(nb, bg=BG)
            nb.add(frame, text=label)
            builder(frame)

    # ── HASH RESULTS TAB ──────────────────────────────────────────────────────
    def _build_results_tab(self, parent):
        tb = tk.Frame(parent, bg=SB, height=32)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="+-- HASH RESULTS  &  INTEGRITY VERIFICATION",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=14).pack(side="left", pady=6)

        # Verdict banner
        self._verdict_frame = tk.Frame(parent, bg=BG)
        self._verdict_frame.pack(fill="x", padx=16, pady=8)
        self._verdict_lbl = tk.Label(
            self._verdict_frame,
            text="Select a file and click  ▶  CALCULATE",
            font=FONT_MID, fg=DM, bg=BG)
        self._verdict_lbl.pack(anchor="w")

        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", padx=16)

        # Scrollable cards
        cards_canvas = tk.Canvas(parent, bg=BG, highlightthickness=0)
        cards_vsb    = ttk.Scrollbar(parent, orient="vertical",
                                     command=cards_canvas.yview)
        cards_canvas.configure(yscrollcommand=cards_vsb.set)
        cards_vsb.pack(side="right", fill="y")
        cards_canvas.pack(fill="both", expand=True)

        cards = tk.Frame(cards_canvas, bg=BG)
        cards_win = cards_canvas.create_window((0, 0), window=cards, anchor="nw")
        cards.bind("<Configure>",
                   lambda e: cards_canvas.configure(scrollregion=cards_canvas.bbox("all")))
        cards_canvas.bind("<Configure>",
                          lambda e: cards_canvas.itemconfig(cards_win, width=e.width))

        self._hash_cards: Dict[str, Dict] = {}

        for algo in ALGORITHMS:
            card = tk.Frame(cards, bg=SB, bd=0,
                            highlightthickness=1,
                            highlightbackground=BORDER)
            card.pack(fill="x", padx=16, pady=3)

            header = tk.Frame(card, bg=SB)
            header.pack(fill="x", padx=12, pady=(7, 2))
            tk.Label(header, text=f"  {algo}", font=FONT_BOLD,
                     fg=CY, bg=SB, width=12, anchor="w").pack(side="left")

            copy_btn = self._make_btn(header, "📋 Copy", DM,
                                      lambda a=algo: self._copy_hash(a))
            copy_btn.pack(side="right")
            compare_btn = self._make_btn(header, "↔ Compare", DM,
                                         lambda a=algo: self._compare_with_ref(a))
            compare_btn.pack(side="right", padx=(0, 4))

            hash_lbl = tk.Label(card, text="—", font=FONT_HEX,
                                fg=DM, bg=SB, anchor="w", padx=14)
            hash_lbl.pack(fill="x", pady=(0, 7))

            self._hash_cards[algo] = {
                "frame":       card,
                "hash_lbl":    hash_lbl,
                "copy_btn":    copy_btn,
                "compare_btn": compare_btn,
            }

        # Integrity detail
        det_frame = tk.Frame(cards, bg=SB, bd=0,
                             highlightthickness=1, highlightbackground=BORDER)
        det_frame.pack(fill="x", padx=16, pady=6)
        tk.Label(det_frame, text="+-- INTEGRITY CHECK DETAIL",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=12).pack(anchor="w", pady=(6, 0))
        self._integrity_text = scrolledtext.ScrolledText(
            det_frame, font=FONT_MONO_S, bg=BG, fg=WH,
            relief="flat", padx=12, pady=6, height=6, state="disabled")
        self._integrity_text.pack(fill="both", expand=True, pady=(0, 6))
        for tag, col, fnt in [
            ("ok",   GR, FONT_BOLD),
            ("err",  RD, FONT_BOLD),
            ("warn", YL, FONT_MONO_S),
            ("dim",  DM, FONT_MONO_S),
            ("match_detail", CY, FONT_MONO_S),
        ]:
            self._integrity_text.tag_config(tag, foreground=col, font=fnt)

    # ── HISTORY TAB ───────────────────────────────────────────────────────────
    def _build_history_tab(self, parent):
        tb = tk.Frame(parent, bg=SB, height=32)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="+-- SCAN HISTORY",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=14).pack(side="left", pady=6)

        toolbar = tk.Frame(parent, bg=BG)
        toolbar.pack(fill="x", padx=12, pady=4)
        tk.Label(toolbar, text="Filter:", font=FONT_SMALL, fg=DM, bg=BG).pack(side="left")
        self._hist_filter = tk.StringVar()
        fe = tk.Entry(toolbar, textvariable=self._hist_filter,
                      font=FONT_MONO_S, fg=WH, bg=SB,
                      relief="flat", highlightthickness=1,
                      highlightbackground=BORDER, insertbackground=CY, width=30)
        fe.pack(side="left", padx=6)
        self._make_btn(toolbar, "🔍", DM, self._filter_history).pack(side="left")
        self._make_btn(toolbar, "↺ Reload", DM, self._populate_history_tree).pack(side="left", padx=6)
        self._make_btn(toolbar, "📋 Copy SHA256", DM, self._copy_selected_sha256).pack(side="left")

        style = ttk.Style()
        style.configure("Hist.Treeview", background=BG, foreground=WH,
                        fieldbackground=BG, rowheight=22, font=FONT_SMALL)
        style.configure("Hist.Treeview.Heading", background=SB, foreground=YL,
                        font=FONT_BOLD, relief="flat")
        style.map("Hist.Treeview",
                  background=[("selected", BORDER)],
                  foreground=[("selected", CY)])

        cols = ("ts", "file", "size", "algo", "hash_preview", "verdict")
        self._hist_tree = ttk.Treeview(parent, columns=cols, show="headings",
                                        style="Hist.Treeview")
        for col, hdr, w in [
            ("ts",          "Timestamp",  140),
            ("file",        "File",       180),
            ("size",        "Size",        70),
            ("algo",        "Algorithm",   80),
            ("hash_preview","Hash Preview",340),
            ("verdict",     "Verdict",     90),
        ]:
            self._hist_tree.heading(col, text=hdr,
                                    command=lambda c=col: self._sort_history(c))
            self._hist_tree.column(col, width=w, anchor="w")

        vsb_h = ttk.Scrollbar(parent, orient="vertical", command=self._hist_tree.yview)
        self._hist_tree.configure(yscrollcommand=vsb_h.set)
        vsb_h.pack(side="right", fill="y")
        self._hist_tree.pack(fill="both", expand=True)

        self._hist_tree.tag_configure("match",    background=ROW_OK)
        self._hist_tree.tag_configure("mismatch", background=ROW_BAD)
        self._hist_tree.tag_configure("noref",    background=SB)
        self._hist_tree.tag_configure("batch",    background=ROW_BLUE)

        self._hist_tree.bind("<Double-1>", self._on_history_double_click)
        self._hist_sort_reverse: Dict[str, bool] = {}

    # ── BATCH TAB ─────────────────────────────────────────────────────────────
    def _build_batch_tab(self, parent):
        tb = tk.Frame(parent, bg=SB, height=32)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="+-- BATCH FOLDER SCAN",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=14).pack(side="left", pady=6)

        ctrl = tk.Frame(parent, bg=BG)
        ctrl.pack(fill="x", padx=12, pady=4)
        tk.Label(ctrl, text="Algorithm:", font=FONT_SMALL, fg=DM, bg=BG).pack(side="left")
        self._batch_algo = tk.StringVar(value="SHA256")
        batch_algos = ["MD5", "SHA1", "SHA256", "SHA512", "BLAKE2b"]
        om = ttk.Combobox(ctrl, textvariable=self._batch_algo, values=batch_algos,
                          font=FONT_SMALL, width=10, state="readonly")
        om.pack(side="left", padx=6)
        self._batch_recursive_var = tk.BooleanVar(value=True)
        tk.Checkbutton(ctrl, text="Recursive", variable=self._batch_recursive_var,
                       font=FONT_SMALL, fg=DM, bg=BG, activeforeground=CY,
                       activebackground=BG, selectcolor=SB).pack(side="left", padx=6)
        tk.Label(ctrl, text="Ext filter:", font=FONT_SMALL, fg=DM, bg=BG).pack(side="left")
        self._batch_ext_filter = tk.StringVar()
        tk.Entry(ctrl, textvariable=self._batch_ext_filter, font=FONT_MONO_S,
                 fg=WH, bg=SB, relief="flat", highlightthickness=1,
                 highlightbackground=BORDER, insertbackground=CY, width=12).pack(side="left", padx=4)
        tk.Label(ctrl, text="(e.g. .py .exe)", font=FONT_MONO_XS, fg=DM, bg=BG).pack(side="left")

        self._batch_log = scrolledtext.ScrolledText(
            parent, font=FONT_HEX, bg=BG, fg=WH,
            relief="flat", padx=12, pady=6, state="disabled")
        self._batch_log.pack(fill="both", expand=True)

        for tag, col, fnt in [
            ("ok",   GR,  FONT_MONO_XS),
            ("err",  RD,  FONT_MONO_XS),
            ("warn", YL,  FONT_MONO_XS),
            ("dim",  DM,  FONT_MONO_XS),
            ("head", YL,  FONT_BOLD),
            ("ts",   BORDER, FONT_MONO_XS),
        ]:
            self._batch_log.tag_config(tag, foreground=col, font=fnt)

        btm = tk.Frame(parent, bg=BG)
        btm.pack(fill="x", padx=12, pady=4)
        self._make_btn(btm, "💾  Export Batch Results", DM,
                       self._export_batch_txt).pack(side="left")
        self._make_btn(btm, "🗑  Clear Log", OR,
                       lambda: (self._batch_log.config(state="normal"),
                                self._batch_log.delete("1.0","end"),
                                self._batch_log.config(state="disabled"))).pack(side="left", padx=8)

    # ── HEX VIEWER TAB ────────────────────────────────────────────────────────
    def _build_hex_tab(self, parent):
        tb = tk.Frame(parent, bg=SB, height=32)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="+-- HEX VIEWER",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=14).pack(side="left", pady=6)

        ctrl = tk.Frame(parent, bg=BG)
        ctrl.pack(fill="x", padx=12, pady=4)
        self._make_btn(ctrl, "📂 Load File", CY, self._load_hex_file).pack(side="left")
        tk.Label(ctrl, text="  Bytes:", font=FONT_SMALL, fg=DM, bg=BG).pack(side="left")
        self._hex_bytes_var = tk.StringVar(value="4096")
        tk.Entry(ctrl, textvariable=self._hex_bytes_var, font=FONT_MONO_S,
                 fg=WH, bg=SB, relief="flat", highlightthickness=1,
                 highlightbackground=BORDER, insertbackground=CY, width=8).pack(side="left", padx=4)
        self._make_btn(ctrl, "Refresh", DM, self._refresh_hex).pack(side="left", padx=4)

        self._hex_file_lbl = tk.Label(parent, text="No file loaded",
                                       font=FONT_SMALL, fg=DM, bg=BG)
        self._hex_file_lbl.pack(padx=12, anchor="w")

        self._hex_text = scrolledtext.ScrolledText(
            parent, font=FONT_HEX, bg=BG, fg=LG,
            relief="flat", padx=12, pady=6, state="disabled")
        self._hex_text.pack(fill="both", expand=True)

        self._hex_filepath: Optional[str] = None

    # ── FILE COMPARE TAB ──────────────────────────────────────────────────────
    def _build_compare_tab(self, parent):
        tb = tk.Frame(parent, bg=SB, height=32)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="+-- FILE COMPARISON",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=14).pack(side="left", pady=6)

        row_a = tk.Frame(parent, bg=BG)
        row_a.pack(fill="x", padx=12, pady=8)
        self._make_btn(row_a, "📂 File A", CY, self._pick_compare_a).pack(side="left")
        self._lbl_compare_a = tk.Label(row_a, text="— not selected —",
                                        font=FONT_SMALL, fg=DM, bg=BG)
        self._lbl_compare_a.pack(side="left", padx=12)

        row_b = tk.Frame(parent, bg=BG)
        row_b.pack(fill="x", padx=12, pady=2)
        self._make_btn(row_b, "📂 File B", MG, self._pick_compare_b).pack(side="left")
        self._lbl_compare_b = tk.Label(row_b, text="— not selected —",
                                        font=FONT_SMALL, fg=DM, bg=BG)
        self._lbl_compare_b.pack(side="left", padx=12)

        self._make_btn(parent, "⚖  COMPARE FILES", GR, self._run_compare).pack(padx=12, pady=8, anchor="w")

        self._compare_result = scrolledtext.ScrolledText(
            parent, font=FONT_MONO_S, bg=BG, fg=WH,
            relief="flat", padx=12, pady=6, state="disabled")
        self._compare_result.pack(fill="both", expand=True)
        for tag, col, fnt in [
            ("ok",   GR, FONT_BOLD),
            ("err",  RD, FONT_BOLD),
            ("warn", YL, FONT_MONO_S),
            ("dim",  DM, FONT_MONO_S),
            ("key",  CY, FONT_MONO_S),
        ]:
            self._compare_result.tag_config(tag, foreground=col, font=fnt)

    # ── MONITOR TAB ───────────────────────────────────────────────────────────
    def _build_monitor_tab(self, parent):
        tb = tk.Frame(parent, bg=SB, height=32)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="+-- FILE INTEGRITY MONITOR",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=14).pack(side="left", pady=6)

        ctrl = tk.Frame(parent, bg=BG)
        ctrl.pack(fill="x", padx=12, pady=6)
        self._make_btn(ctrl, "📂 Add File to Monitor", CY, self._add_monitor_file).pack(side="left")
        tk.Label(ctrl, text="  Interval (s):", font=FONT_SMALL, fg=DM, bg=BG).pack(side="left")
        self._monitor_interval = tk.StringVar(value="30")
        tk.Entry(ctrl, textvariable=self._monitor_interval, font=FONT_MONO_S,
                 fg=WH, bg=SB, relief="flat", highlightthickness=1,
                 highlightbackground=BORDER, insertbackground=CY, width=6).pack(side="left", padx=4)
        self._make_btn(ctrl, "■ Stop All", RD, self._stop_all_monitors).pack(side="left", padx=8)
        self._make_btn(ctrl, "🗑 Clear Log", OR, self._clear_monitor_log).pack(side="left")

        # Monitor file list
        style = ttk.Style()
        style.configure("Mon.Treeview", background=BG, foreground=WH,
                        fieldbackground=BG, rowheight=20, font=FONT_SMALL)
        style.configure("Mon.Treeview.Heading", background=SB, foreground=YL,
                        font=FONT_BOLD, relief="flat")

        list_frame = tk.Frame(parent, bg=BG)
        list_frame.pack(fill="x", padx=12)

        cols = ("file", "interval", "last_check", "status", "changes")
        self._mon_tree = ttk.Treeview(list_frame, columns=cols, show="headings",
                                       style="Mon.Treeview", height=6)
        for col, hdr, w in [
            ("file","File",300), ("interval","Interval(s)",90),
            ("last_check","Last Check",140), ("status","Status",100),
            ("changes","Changes",80)
        ]:
            self._mon_tree.heading(col, text=hdr)
            self._mon_tree.column(col, width=w, anchor="w")
        self._mon_tree.pack(fill="x")
        self._mon_tree.tag_configure("ok",      background=ROW_OK)
        self._mon_tree.tag_configure("changed", background=ROW_BAD)

        self._monitor_log = scrolledtext.ScrolledText(
            parent, font=FONT_MONO_XS, bg=BG, fg=WH,
            relief="flat", padx=12, pady=6, state="disabled")
        self._monitor_log.pack(fill="both", expand=True)
        for tag, col in [("ok",GR),("err",RD),("warn",YL),("dim",DM),("ts",BORDER)]:
            self._monitor_log.tag_config(tag, foreground=col, font=FONT_MONO_XS)

    # ── ABOUT TAB ─────────────────────────────────────────────────────────────
    def _build_about_tab(self, parent):
        f = tk.Frame(parent, bg=BG)
        f.pack(expand=True)
        tk.Label(f, text=ASCII_OWL, font=("Courier New", 14),
                 fg=CY, bg=BG, justify="center").pack(pady=20)
        tk.Label(f, text=TOOL_NAME, font=("Consolas", 28, "bold"), fg=CY, bg=BG).pack()
        tk.Label(f, text="Professional File Integrity Suite",
                 font=("Consolas", 13), fg=MG, bg=BG).pack(pady=4)
        for label, val in [
            ("Version",    VERSION),
            ("Developer",  DEV),
            ("Website",    SITE),
            ("Year",       YEAR),
            ("Platform",   platform.system() + " " + platform.release()),
            ("Python",     sys.version.split()[0]),
        ]:
            row = tk.Frame(f, bg=BG)
            row.pack()
            tk.Label(row, text=f"{label}:", font=FONT_BOLD,
                     fg=DM, bg=BG, width=12, anchor="e").pack(side="left")
            tk.Label(row, text=val, font=FONT_LABEL, fg=WH, bg=BG).pack(side="left")

        tk.Label(f, text="\nAlgorithms:", font=FONT_BOLD, fg=DM, bg=BG).pack()
        tk.Label(f, text="  ·  ".join(ALGORITHMS), font=FONT_LABEL, fg=CY, bg=BG).pack()

        features = [
            "Multi-algorithm simultaneous hashing",
            "CRC32 / MD5 / SHA1 / SHA224 / SHA256 / SHA384 / SHA512",
            "SHA3-256 / SHA3-512 / BLAKE2b / BLAKE2s",
            "Reference hash auto-detection & comparison",
            "File entropy analysis (detect encryption/compression)",
            "Magic byte file type detection",
            "Batch folder scan with extension filter",
            "Hex dump viewer with ASCII panel",
            "File-to-file comparison",
            "Real-time file integrity monitoring",
            "Persistent history (500 records)",
            "Export: JSON / CSV / TXT / HTML",
        ]
        tk.Label(f, text="\nFeatures:", font=FONT_BOLD, fg=YL, bg=BG).pack()
        for feat in features:
            tk.Label(f, text=f"  ✔  {feat}", font=FONT_SMALL, fg=DM, bg=BG).pack(anchor="w")

    # ── STATUS BAR ────────────────────────────────────────────────────────────
    def _build_statusbar(self):
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        bar = tk.Frame(self, bg=SB, height=26)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        self._dot = tk.Label(bar, text="●", font=FONT_SMALL, fg=DM, bg=SB)
        self._dot.pack(side="left", padx=(12, 4))
        self._status_lbl = tk.Label(bar, text="Ready", font=FONT_SMALL, fg=DM, bg=SB)
        self._status_lbl.pack(side="left")
        self._time_lbl = tk.Label(bar, text="", font=FONT_MONO_XS, fg=BORDER, bg=SB)
        self._time_lbl.pack(side="right", padx=12)
        tk.Label(bar, text=f"{TOOL_NAME}  ·  {DEV}  ·  {SITE}",
                 font=FONT_SMALL, fg=BORDER, bg=SB).pack(side="right", padx=10)
        self._update_clock()

    def _update_clock(self):
        self._time_lbl.config(text=datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        self.after(1000, self._update_clock)

    # ─── HELPERS ──────────────────────────────────────────────────────────────
    def _sec(self, parent, text):
        tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", padx=10, pady=(10, 0))
        tk.Label(parent, text=f"+-- {text}",
                 font=FONT_BOLD, fg=YL, bg=SB, padx=10).pack(anchor="w", pady=(2, 1))

    def _make_btn(self, parent, text, colour, cmd) -> tk.Button:
        btn = tk.Button(
            parent, text=text, font=FONT_BOLD,
            fg=colour, bg=BG,
            activeforeground=WH, activebackground=colour,
            relief="flat", cursor="hand2",
            bd=0, highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=colour,
            padx=8, pady=5, command=cmd)
        btn.bind("<Enter>", lambda e: btn.config(bg=colour, fg=BG))
        btn.bind("<Leave>", lambda e: btn.config(bg=BG, fg=colour))
        return btn

    def _set_status(self, text, col=DM):
        self._dot.config(fg=col)
        self._status_lbl.config(text=text, fg=col)

    def _write_integrity(self, msg, tag=""):
        self._integrity_text.config(state="normal")
        self._integrity_text.insert("end", msg + "\n", tag)
        self._integrity_text.config(state="disabled")
        self._integrity_text.see("end")

    def _write_batch(self, msg, tag=""):
        ts = datetime.now().strftime("%H:%M:%S")
        self._batch_log.config(state="normal")
        self._batch_log.insert("end", f"[{ts}] ", "ts")
        self._batch_log.insert("end", msg + "\n", tag)
        self._batch_log.config(state="disabled")
        self._batch_log.see("end")

    def _write_monitor_log(self, msg, tag=""):
        ts = datetime.now().strftime("%H:%M:%S")
        self._monitor_log.config(state="normal")
        self._monitor_log.insert("end", f"[{ts}] ", "ts")
        self._monitor_log.insert("end", msg + "\n", tag)
        self._monitor_log.config(state="disabled")
        self._monitor_log.see("end")

    def _write_compare(self, msg, tag=""):
        self._compare_result.config(state="normal")
        self._compare_result.insert("end", msg + "\n", tag)
        self._compare_result.config(state="disabled")

    # ─── ALGORITHM SELECTION ──────────────────────────────────────────────────
    def _select_all_algos(self):
        for v in self._algo_vars.values():
            v.set(True)

    def _clear_all_algos(self):
        for v in self._algo_vars.values():
            v.set(False)

    def _select_secure_algos(self):
        secure = {"SHA256", "SHA512", "SHA3-256", "SHA3-512", "BLAKE2b"}
        for name, v in self._algo_vars.items():
            v.set(name in secure)

    # ─── REF HASH DETECT ──────────────────────────────────────────────────────
    def _on_ref_change(self, *_):
        ref = self._ref_var.get().strip()
        if not ref:
            self._lbl_algo_detect.config(text="")
            return
        algo = detect_algo(ref)
        if algo:
            self._lbl_algo_detect.config(text=f"✔  Detected: {algo}", fg=GR)
        else:
            self._lbl_algo_detect.config(
                text=f"Length {len(ref)} chars — not recognized", fg=OR)

    # ─── PASTE / COPY ─────────────────────────────────────────────────────────
    def _paste_ref(self, entry):
        try:
            clip = self.clipboard_get()
            self._ref_var.set(clip.strip())
        except Exception:
            pass

    def _paste_path(self):
        try:
            path = self.clipboard_get().strip()
            if os.path.isfile(path):
                self._load_file(path)
            else:
                messagebox.showerror(TOOL_NAME, f"Not a valid file path:\n{path}")
        except Exception:
            pass

    def _copy_hash(self, algo: str):
        val = self._hash_cards[algo]["hash_lbl"].cget("text")
        if val and val not in ("—", "ERROR"):
            self.clipboard_clear()
            self.clipboard_append(val)
            self._set_status(f"Copied {algo} hash to clipboard.", CY)

    def _compare_with_ref(self, algo: str):
        val = self._hash_cards[algo]["hash_lbl"].cget("text")
        if val and val not in ("—", "ERROR"):
            self._ref_var.set(val)
            self._set_status(f"{algo} hash set as reference.", YL)

    # ─── BROWSE / LOAD ────────────────────────────────────────────────────────
    def _browse_file(self):
        path = filedialog.askopenfilename(
            title="Select File", filetypes=[("All Files", "*.*")])
        if path:
            self._load_file(path)

    def _load_file(self, path: str):
        self._current_file = path
        meta = file_meta(path)
        ftype = detect_file_type(path)

        self._lbl_file.config(text=meta.get("name", "?"), fg=CY)
        for key in ("name", "size", "ext", "mime", "modified", "created", "permissions"):
            val = meta.get(key, "—")
            if key == "size":
                val = human_size(int(val)) if val not in ("—", "") else "—"
            self._meta_labels[key].config(text=str(val))
        self._meta_labels["type"].config(text=ftype)

        # Reset cards
        for algo, card in self._hash_cards.items():
            card["hash_lbl"].config(text="—", fg=DM)
            card["frame"].config(highlightbackground=BORDER)
        self._integrity_text.config(state="normal")
        self._integrity_text.delete("1.0", "end")
        self._integrity_text.config(state="disabled")
        self._verdict_lbl.config(text=f"File loaded:  {meta.get('name','?')}", fg=DM)
        self._progress["value"] = 0
        self._lbl_progress.config(text="")

        # Entropy
        self._lbl_entropy.config(text="Calculating…", fg=DM)
        self._lbl_entropy_note.config(text="")

        def _ent():
            ent = compute_entropy(path)
            self._eq.put({"type": "entropy", "value": ent})

        threading.Thread(target=_ent, daemon=True).start()
        self._set_status(f"Loaded:  {meta.get('name','?')}", CY)

    def _browse_folder(self):
        folder = filedialog.askdirectory(title="Select Folder for Batch Scan")
        if folder:
            threading.Thread(target=self._batch_scan, args=(folder,), daemon=True).start()

    # ─── CALCULATE ────────────────────────────────────────────────────────────
    def _on_calculate(self):
        if not self._current_file:
            messagebox.showerror(TOOL_NAME, "No file selected.")
            return
        selected = [a for a, v in self._algo_vars.items() if v.get()]
        if not selected:
            messagebox.showerror(TOOL_NAME, "Select at least one algorithm.")
            return

        self._btn_calc.config(state="disabled")
        self._btn_stop.config(state="normal")
        self._set_status("Calculating…", OR)
        self._progress["value"] = 0
        self._lbl_progress.config(text="")
        self._stop_event.clear()

        for card in self._hash_cards.values():
            card["hash_lbl"].config(text="—", fg=DM)
            card["frame"].config(highlightbackground=BORDER)

        self._integrity_text.config(state="normal")
        self._integrity_text.delete("1.0", "end")
        self._integrity_text.config(state="disabled")

        start = time.monotonic()
        threading.Thread(
            target=self._calculate_worker,
            args=(self._current_file, selected, start),
            daemon=True).start()

    def _on_stop(self):
        self._stop_event.set()
        self._set_status("Stopping…", YL)
        self._btn_stop.config(state="disabled")

    def _calculate_worker(self, filepath: str, algos: List[str], start: float):
        hashes: Dict[str, str] = {}
        n = len(algos)

        def _prog(pct):
            self._eq.put({"type": "progress", "value": pct})
            elapsed = time.monotonic() - start
            self._eq.put({"type": "progress_label", "value": f"{pct:.1f}%  —  {elapsed:.1f}s"})

        def _algo_cb(algo):
            self._eq.put({"type": "log_algo", "algo": algo})

        hashes = compute_all_hashes(
            filepath, algos, _prog, _algo_cb, self._stop_event
        )

        for algo, h in hashes.items():
            self._eq.put({"type": "hash_done", "algo": algo, "value": h})

        elapsed = time.monotonic() - start
        self._eq.put({
            "type":     "all_done",
            "filepath": filepath,
            "hashes":   hashes,
            "ref":      self._ref_var.get().strip(),
            "elapsed":  elapsed,
        })

    # ─── BATCH SCAN ───────────────────────────────────────────────────────────
    def _batch_scan(self, folder: str):
        algo      = self._batch_algo.get()
        recursive = self._batch_recursive_var.get()
        ext_str   = self._batch_ext_filter.get().strip()
        exts      = {e.lower().strip() for e in ext_str.split() if e} if ext_str else None

        self._eq.put({"type": "batch_log",
                      "msg": f"Scanning  {folder}  [{algo}]  recursive={recursive}", "tag": "head"})
        count = ok_count = err_count = 0

        walker = os.walk(folder) if recursive else [(folder, [], os.listdir(folder))]
        for root, dirs, files in walker:
            for fname in files:
                if exts and os.path.splitext(fname)[1].lower() not in exts:
                    continue
                path = os.path.join(root, fname)
                h    = compute_hash(path, algo)
                meta = file_meta(path)
                size = human_size(meta.get("size", 0))
                rel  = os.path.relpath(path, folder)
                if h:
                    self._eq.put({"type": "batch_log",
                                  "msg": f"{rel:<50}  {size:<10}  {h}", "tag": "ok"})
                    ok_count += 1
                    self._history.append({
                        "ts":      datetime.now().isoformat(),
                        "file":    fname,
                        "path":    path,
                        "size":    meta.get("size", 0),
                        "algo":    algo,
                        "sha256":  h if algo == "SHA256" else "",
                        "hash":    h,
                        "verdict": "batch",
                    })
                else:
                    self._eq.put({"type": "batch_log",
                                  "msg": f"{rel}  — ERROR", "tag": "err"})
                    err_count += 1
                count += 1

        self._eq.put({"type": "batch_log",
                      "msg": f"─── Done ─── {count} files  |  {ok_count} OK  |  {err_count} errors",
                      "tag": "head"})
        self._eq.put({"type": "batch_done"})

    # ─── HEX VIEWER ───────────────────────────────────────────────────────────
    def _load_hex_file(self):
        path = filedialog.askopenfilename(
            title="Open file for Hex View", filetypes=[("All Files", "*.*")])
        if path:
            self._hex_filepath = path
            self._hex_file_lbl.config(text=path, fg=CY)
            self._refresh_hex()

    def _refresh_hex(self):
        if not self._hex_filepath:
            return
        try:
            nb = int(self._hex_bytes_var.get())
        except ValueError:
            nb = 4096
        dump = read_hex_dump(self._hex_filepath, nb)
        self._hex_text.config(state="normal")
        self._hex_text.delete("1.0", "end")
        self._hex_text.insert("end", dump)
        self._hex_text.config(state="disabled")

    # ─── FILE COMPARE ─────────────────────────────────────────────────────────
    def _pick_compare_a(self):
        path = filedialog.askopenfilename(title="Select File A")
        if path:
            self._compare_file_a = path
            self._lbl_compare_a.config(text=path, fg=CY)

    def _pick_compare_b(self):
        path = filedialog.askopenfilename(title="Select File B")
        if path:
            self._compare_file_b = path
            self._lbl_compare_b.config(text=path, fg=MG)

    def _run_compare(self):
        if not self._compare_file_a or not self._compare_file_b:
            messagebox.showerror(TOOL_NAME, "Select both files first.")
            return
        self._compare_result.config(state="normal")
        self._compare_result.delete("1.0", "end")
        self._compare_result.config(state="disabled")
        self._set_status("Comparing files…", OR)

        def _worker():
            r = compare_files(self._compare_file_a, self._compare_file_b)
            self._eq.put({"type": "compare_done", "result": r})

        threading.Thread(target=_worker, daemon=True).start()

    # ─── MONITOR ──────────────────────────────────────────────────────────────
    def _add_monitor_file(self):
        path = filedialog.askopenfilename(title="Add file to monitor")
        if not path:
            return
        try:
            interval = int(self._monitor_interval.get())
        except ValueError:
            interval = 30
        if path in self._monitor_jobs:
            messagebox.showinfo(TOOL_NAME, "File already being monitored.")
            return
        baseline = compute_hash(path, "SHA256")
        if not baseline:
            messagebox.showerror(TOOL_NAME, "Could not hash file.")
            return
        job = {
            "path":     path,
            "baseline": baseline,
            "interval": interval,
            "changes":  0,
            "stop":     threading.Event(),
            "tree_id":  None,
        }
        fname = os.path.basename(path)
        tid   = self._mon_tree.insert("", "end",
                                       values=(fname, interval, "now", "✔ OK", 0),
                                       tags=("ok",))
        job["tree_id"] = tid
        self._monitor_jobs[path] = job
        self._write_monitor_log(f"Monitoring: {fname}  baseline SHA256: {baseline[:16]}…", "ok")

        def _monitor_worker(job=job):
            while not job["stop"].is_set():
                time.sleep(job["interval"])
                if job["stop"].is_set():
                    break
                h = compute_hash(job["path"], "SHA256")
                ts = datetime.now().strftime("%H:%M:%S")
                if h == job["baseline"]:
                    self._eq.put({"type": "monitor_ok",
                                  "path": job["path"], "ts": ts})
                else:
                    job["changes"] += 1
                    self._eq.put({"type": "monitor_changed",
                                  "path": job["path"], "ts": ts,
                                  "old": job["baseline"], "new": h,
                                  "changes": job["changes"]})

        threading.Thread(target=_monitor_worker, daemon=True).start()

    def _stop_all_monitors(self):
        for job in self._monitor_jobs.values():
            job["stop"].set()
        self._monitor_jobs.clear()
        self._write_monitor_log("All monitors stopped.", "warn")
        for tid in self._mon_tree.get_children():
            self._mon_tree.delete(tid)

    def _clear_monitor_log(self):
        self._monitor_log.config(state="normal")
        self._monitor_log.delete("1.0", "end")
        self._monitor_log.config(state="disabled")

    # ─── EVENT POLL ───────────────────────────────────────────────────────────
    def _poll(self):
        try:
            while True:
                ev = self._eq.get_nowait()
                et = ev["type"]

                if et == "progress":
                    self._progress["value"] = ev["value"]

                elif et == "progress_label":
                    self._lbl_progress.config(text=ev["value"], fg=DM)

                elif et == "log_algo":
                    self._set_status(f"Hashing with {ev['algo']}…", OR)

                elif et == "hash_done":
                    algo = ev["algo"]
                    val  = ev["value"]
                    card = self._hash_cards.get(algo)
                    if card:
                        col = WH if val != "ERROR" else RD
                        card["hash_lbl"].config(text=val, fg=col)

                elif et == "all_done":
                    self._btn_calc.config(state="normal")
                    self._btn_stop.config(state="disabled")
                    elapsed = ev.get("elapsed", 0)
                    self._set_status(f"Complete in {elapsed:.2f}s", GR)
                    self._on_all_done(ev["filepath"], ev["hashes"], ev["ref"])

                elif et == "entropy":
                    self._update_entropy_display(ev["value"])

                elif et == "batch_log":
                    self._write_batch(ev["msg"], ev.get("tag", ""))

                elif et == "batch_done":
                    self._set_status("Batch scan complete.", GR)
                    self._populate_history_tree()

                elif et == "compare_done":
                    self._show_compare_result(ev["result"])

                elif et == "monitor_ok":
                    path = ev["path"]
                    job  = self._monitor_jobs.get(path)
                    if job:
                        self._mon_tree.item(job["tree_id"],
                            values=(os.path.basename(path), job["interval"],
                                    ev["ts"], "✔ OK", job["changes"]),
                            tags=("ok",))
                    self._write_monitor_log(
                        f"✔ OK  {os.path.basename(path)}", "ok")

                elif et == "monitor_changed":
                    path = ev["path"]
                    job  = self._monitor_jobs.get(path)
                    if job:
                        job["baseline"] = ev["new"]
                        self._mon_tree.item(job["tree_id"],
                            values=(os.path.basename(path), job["interval"],
                                    ev["ts"], "⚠ CHANGED", ev["changes"]),
                            tags=("changed",))
                    self._write_monitor_log(
                        f"⚠ CHANGED  {os.path.basename(path)}", "err")
                    self._write_monitor_log(
                        f"  Was: {ev['old'][:32]}…", "dim")
                    self._write_monitor_log(
                        f"  Now: {ev['new'][:32]}…", "dim")
                    messagebox.showwarning(
                        "OVerifyX Monitor",
                        f"FILE CHANGED DETECTED!\n\n{os.path.basename(path)}\n\n"
                        f"New SHA256:\n{ev['new']}")

        except queue.Empty:
            pass
        self.after(50, self._poll)

    def _on_all_done(self, filepath: str, hashes: Dict[str, str], ref: str):
        self._integrity_text.config(state="normal")
        self._integrity_text.delete("1.0", "end")
        self._integrity_text.config(state="disabled")

        verdict = "noref"
        if ref:
            algo = detect_algo(ref)
            # also try all algos if auto-detect fails
            matched_algo = None
            if algo and algo in hashes:
                matched_algo = algo
            else:
                for a, h in hashes.items():
                    if h.lower() == ref.lower():
                        matched_algo = a
                        break

            if matched_algo:
                calculated = hashes[matched_algo]
                if calculated.lower() == ref.lower():
                    self._write_integrity(
                        f"✓  MATCH  [{matched_algo}]  File integrity verified.", "ok")
                    self._write_integrity(
                        f"   Hash  : {calculated}", "match_detail")
                    self._verdict_lbl.config(text="✓  INTEGRITY VERIFIED", fg=GR)
                    self._hash_cards[matched_algo]["frame"].config(highlightbackground=GR)
                    verdict = "match"
                    self._set_status("MATCH — integrity verified.", GR)
                else:
                    self._write_integrity(
                        f"✗  MISMATCH  [{matched_algo}]  File has been altered or is corrupt!", "err")
                    self._write_integrity(f"   Expected : {ref}", "dim")
                    self._write_integrity(f"   Got      : {calculated}", "dim")
                    self._verdict_lbl.config(
                        text="✗  INTEGRITY MISMATCH — FILE TAMPERED!", fg=RD)
                    self._hash_cards[matched_algo]["frame"].config(highlightbackground=RD)
                    verdict = "mismatch"
                    self._set_status("MISMATCH — file may be tampered!", RD)
            else:
                self._write_integrity(
                    f"Reference hash length {len(ref)} chars — algorithm not detected.\n"
                    f"Supported: MD5(32) SHA1(40) SHA224(56) SHA256(64) SHA384(96) SHA512(128) CRC32(8)",
                    "warn")
                verdict = "noref"
        else:
            self._write_integrity("No reference hash provided — hashes calculated only.", "dim")
            self._verdict_lbl.config(
                text="Hashes calculated — no reference provided.", fg=DM)

        # History record
        ts   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        meta = file_meta(filepath)
        record = {
            "ts":      ts,
            "file":    meta.get("name", "?"),
            "path":    filepath,
            "size":    meta.get("size", 0),
            "algo":    ", ".join(hashes.keys()),
            "sha256":  hashes.get("SHA256", ""),
            "hashes":  hashes,
            "ref":     ref,
            "verdict": verdict,
        }
        self._history.append(record)
        save_persistent_history(self._history)

        self._hist_tree.insert(
            "", "end",
            values=(
                ts,
                meta.get("name", "?"),
                human_size(meta.get("size", 0)),
                ", ".join(hashes.keys())[:20],
                (hashes.get("SHA256") or next(iter(hashes.values()), ""))[:48],
                verdict.upper()
            ),
            tags=({"match": "match", "mismatch": "mismatch"}.get(verdict, "noref"),)
        )

    def _update_entropy_display(self, ent: Optional[float]):
        if ent is None:
            self._lbl_entropy.config(text="Error", fg=RD)
            return
        self._lbl_entropy.config(text=f"{ent:.4f} bits/byte", fg=CY)
        pct = (ent / 8.0) * 100
        self._entropy_bar["value"] = pct
        if ent > 7.8:
            note = "⚠  Very high entropy — likely encrypted or compressed"
            col  = YL
        elif ent > 6.5:
            note = "   High entropy — binary / compressed data"
            col  = OR
        elif ent > 4.5:
            note = "   Medium entropy — mixed content"
            col  = DM
        else:
            note = "   Low entropy — plain text or structured data"
            col  = GR
        self._lbl_entropy_note.config(text=note, fg=col)

    def _show_compare_result(self, r: Dict):
        self._compare_result.config(state="normal")
        self._compare_result.delete("1.0", "end")
        self._compare_result.config(state="disabled")

        def _w(msg, tag=""):
            self._compare_result.config(state="normal")
            self._compare_result.insert("end", msg + "\n", tag)
            self._compare_result.config(state="disabled")

        _w("=" * 70, "dim")
        if r["identical"]:
            _w("✓  FILES ARE IDENTICAL", "ok")
        else:
            _w("✗  FILES ARE DIFFERENT", "err")
        _w("=" * 70, "dim")

        _w(f"\nFile A : {r['name_a']}", "key")
        _w(f"  SHA256 : {r['sha256_a']}", "dim")
        _w(f"  Size   : {human_size(r['size_a'])}", "dim")

        _w(f"\nFile B : {r['name_b']}", "key")
        _w(f"  SHA256 : {r['sha256_b']}", "dim")
        _w(f"  Size   : {human_size(r['size_b'])}", "dim")

        _w(f"\nSize match : {'✔ Yes' if r['size_match'] else '✗ No'}",
           "ok" if r["size_match"] else "err")
        _w(f"Hash match : {'✔ Yes' if r['identical'] else '✗ No'}",
           "ok" if r["identical"] else "err")

        if not r["identical"] and r["sha256_a"] != "ERROR" and r["sha256_b"] != "ERROR":
            # Highlight first differing character position
            diff_pos = next((i for i, (a, b) in enumerate(zip(r["sha256_a"], r["sha256_b"])) if a != b), None)
            if diff_pos is not None:
                _w(f"\nFirst hash difference at position: {diff_pos}", "warn")

        self._set_status(
            "Files IDENTICAL" if r["identical"] else "Files DIFFERENT",
            GR if r["identical"] else RD
        )

    # ─── HISTORY ──────────────────────────────────────────────────────────────
    def _populate_history_tree(self):
        for iid in self._hist_tree.get_children():
            self._hist_tree.delete(iid)
        for r in reversed(self._history[-200:]):
            verdict = r.get("verdict", "noref")
            h_prev  = r.get("sha256") or r.get("hash", "")
            self._hist_tree.insert(
                "", "end",
                values=(
                    r.get("ts", "")[:19],
                    r.get("file", "?"),
                    human_size(r.get("size", 0)),
                    r.get("algo", "?")[:20],
                    h_prev[:48],
                    verdict.upper()
                ),
                tags=({"match": "match", "mismatch": "mismatch",
                       "batch": "batch"}.get(verdict, "noref"),)
            )

    def _filter_history(self):
        q = self._hist_filter.get().strip().lower()
        for iid in self._hist_tree.get_children():
            self._hist_tree.delete(iid)
        filtered = [r for r in self._history
                    if q in r.get("file","").lower() or
                       q in r.get("path","").lower() or
                       q in r.get("verdict","").lower() or
                       q in r.get("sha256","").lower()]
        for r in reversed(filtered[-200:]):
            verdict = r.get("verdict", "noref")
            self._hist_tree.insert(
                "", "end",
                values=(
                    r.get("ts","")[:19],
                    r.get("file","?"),
                    human_size(r.get("size", 0)),
                    r.get("algo","?")[:20],
                    (r.get("sha256") or r.get("hash",""))[:48],
                    verdict.upper()
                ),
                tags=({"match":"match","mismatch":"mismatch",
                       "batch":"batch"}.get(verdict,"noref"),)
            )

    def _sort_history(self, col: str):
        reverse = self._hist_sort_reverse.get(col, False)
        items   = [(self._hist_tree.set(k, col), k) for k in self._hist_tree.get_children()]
        items.sort(reverse=reverse)
        for idx, (_, iid) in enumerate(items):
            self._hist_tree.move(iid, "", idx)
        self._hist_sort_reverse[col] = not reverse

    def _on_history_double_click(self, event):
        sel = self._hist_tree.selection()
        if not sel:
            return
        vals = self._hist_tree.item(sel[0], "values")
        if vals:
            # Show detail popup
            popup = tk.Toplevel(self)
            popup.title("History Record Detail")
            popup.configure(bg=BG)
            popup.geometry("700x400")
            txt = scrolledtext.ScrolledText(
                popup, font=FONT_MONO_S, bg=BG, fg=WH, relief="flat",
                padx=12, pady=6)
            txt.pack(fill="both", expand=True)
            # Find matching record
            ts_val = vals[0]
            for r in self._history:
                if r.get("ts","")[:19] == ts_val and r.get("file","?") == vals[1]:
                    for k, v in r.items():
                        if k != "hashes":
                            txt.insert("end", f"{k:<12}: {v}\n")
                    if "hashes" in r:
                        txt.insert("end", "\nHashes:\n")
                        for algo, h in r["hashes"].items():
                            txt.insert("end", f"  {algo:<12}: {h}\n")
                    break

    def _copy_selected_sha256(self):
        sel = self._hist_tree.selection()
        if not sel:
            return
        vals = self._hist_tree.item(sel[0], "values")
        if vals and len(vals) >= 5:
            self.clipboard_clear()
            self.clipboard_append(vals[4])
            self._set_status("Copied SHA256 from history.", CY)

    # ─── EXPORT ───────────────────────────────────────────────────────────────
    def _export_json(self):
        if not self._history:
            messagebox.showinfo(TOOL_NAME, "No history to export.")
            return
        fn = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile=f"overifyx_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        if not fn:
            return
        out = {"tool": TOOL_NAME, "version": VERSION, "dev": DEV, "site": SITE,
               "exported": datetime.now().isoformat(), "records": self._history}
        with open(fn, "w") as f:
            json.dump(out, f, indent=2)
        self._set_status(f"Exported → {fn}", GR)

    def _export_csv(self):
        if not self._history:
            messagebox.showinfo(TOOL_NAME, "No history to export.")
            return
        fn = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
            initialfile=f"overifyx_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")
        if not fn:
            return
        with open(fn, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Timestamp", "File", "Path", "Size", "Algorithm",
                        "SHA256", "Reference", "Verdict"])
            for r in self._history:
                w.writerow([r.get("ts",""), r.get("file",""), r.get("path",""),
                             r.get("size",""), r.get("algo",""),
                             r.get("sha256",""), r.get("ref",""), r.get("verdict","")])
        self._set_status(f"Exported → {fn}", GR)

    def _export_txt(self):
        if not self._history:
            messagebox.showinfo(TOOL_NAME, "No history to export.")
            return
        fn = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text", "*.txt")],
            initialfile=f"overifyx_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        if not fn:
            return
        with open(fn, "w", encoding="utf-8") as f:
            f.write(f"{TOOL_NAME} {VERSION}  —  {DEV}  ·  {SITE}\n")
            f.write("=" * 70 + "\n\n")
            for r in self._history:
                f.write(f"[{r.get('ts','')}]  {r.get('file','')}\n")
                for algo, h in r.get("hashes", {}).items():
                    f.write(f"  {algo:<12}: {h}\n")
                f.write(f"  Verdict   : {r.get('verdict','').upper()}\n\n")
        self._set_status(f"Exported → {fn}", GR)

    def _export_html(self):
        if not self._history:
            messagebox.showinfo(TOOL_NAME, "No history to export.")
            return
        fn = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML", "*.html")],
            initialfile=f"overifyx_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
        if not fn:
            return
        rows = ""
        for r in self._history:
            verdict = r.get("verdict","noref")
            color   = {"match":"#0d2117","mismatch":"#1c0d0d"}.get(verdict,"#161b22")
            rows += (f'<tr style="background:{color}">'
                     f'<td>{r.get("ts","")}</td>'
                     f'<td>{r.get("file","")}</td>'
                     f'<td>{human_size(r.get("size",0))}</td>'
                     f'<td style="font-family:monospace;font-size:11px">{r.get("sha256","")}</td>'
                     f'<td><b>{verdict.upper()}</b></td>'
                     f'</tr>\n')
        html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<title>{TOOL_NAME} Report</title>
<style>
body{{background:#0d1117;color:#e6edf3;font-family:Consolas,monospace;padding:24px}}
h1{{color:#39c5cf}} table{{width:100%;border-collapse:collapse}}
th{{background:#161b22;color:#e3b341;padding:8px;text-align:left}}
td{{padding:6px 8px;border-bottom:1px solid #30363d;font-size:12px}}
</style></head><body>
<h1>{TOOL_NAME} {VERSION}</h1>
<p>{DEV} · {SITE} · Generated: {datetime.now().isoformat()}</p>
<table><tr><th>Timestamp</th><th>File</th><th>Size</th><th>SHA256</th><th>Verdict</th></tr>
{rows}</table></body></html>"""
        with open(fn, "w", encoding="utf-8") as f:
            f.write(html)
        self._set_status(f"Exported → {fn}", GR)

    def _export_batch_txt(self):
        content = self._batch_log.get("1.0", "end")
        if not content.strip():
            messagebox.showinfo(TOOL_NAME, "No batch results to export.")
            return
        fn = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text", "*.txt")],
            initialfile=f"batch_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        if not fn:
            return
        with open(fn, "w", encoding="utf-8") as f:
            f.write(f"{TOOL_NAME} {VERSION} — Batch Scan Results\n")
            f.write("=" * 70 + "\n\n")
            # Strip ANSI-like sequences
            f.write(re.sub(r'\x1b\[[0-9;]*m', '', content))
        self._set_status(f"Exported → {fn}", GR)

    def _clear_history(self):
        self._history.clear()
        save_persistent_history(self._history)
        for item in self._hist_tree.get_children():
            self._hist_tree.delete(item)
        self._set_status("History cleared.", DM)

    # ─── CLOSE ────────────────────────────────────────────────────────────────
    def _on_close(self):
        self._stop_event.set()
        for job in self._monitor_jobs.values():
            job["stop"].set()
        save_persistent_history(self._history)
        self.destroy()
