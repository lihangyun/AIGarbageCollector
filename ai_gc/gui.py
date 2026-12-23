"""轻量现代中文桌面 GUI（基于 Python 标准库 tkinter / ttk）。"""

from __future__ import annotations

import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional

from . import __app_name__, __version__
from .cleaner import (
    MODE_PERMANENT,
    MODE_QUARANTINE,
    MODE_RECYCLE,
    CleanReport,
    QuarantineRecord,
    clean_items,
    list_quarantine_records,
    purge_quarantine_record,
    restore_batch,
    restore_record,
)
from .config import (
    AppConfig,
    DEFAULT_WHITELIST_PATTERNS,
    load_config,
    save_config,
)
from .rules import RISK_CAUTION, RISK_NOTICE, RISK_SAFE
from .scanner import ScanItem, ScanSummary, scan_all
from .utils import format_mtime, human_size, open_in_file_manager


DAY_LABELS = {
    "3 天": 3,
    "7 天": 7,
    "14 天": 14,
    "30 天": 30,
    "全部": 0,
}

DAY_TO_LABEL = {v: k for k, v in DAY_LABELS.items()}


class AIGarbageCollectorApp:
    """主应用窗口。"""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{__app_name__} v{__version__} — AI 垃圾回收与中间产物清理工具")
        self.root.geometry("1120x700")
        self.root.minsize(920, 560)

        self.config: AppConfig = load_config()
        self.scan_summary: ScanSummary = ScanSummary()
        self.items_by_id: Dict[str, ScanItem] = {}
        self.quarantine_records: List[QuarantineRecord] = []
        self._busy = False
        self._cancel_scan = False

        self._setup_style()
        self._build_ui()
        self._refresh_quarantine_tab()
        self._load_settings_into_ui()

    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        available = style.theme_names()
        for preferred in ("vista", "xpnative", "clam"):
            if preferred in available:
                style.theme_use(preferred)
                break

        self.bg_main = "#F6F8FB"
        self.card_bg = "#FFFFFF"
        self.accent = "#2563EB"
        self.accent_dark = "#1D4ED8"
        self.text_muted = "#5B6472"

        self.root.configure(bg=self.bg_main)
        style.configure("TFrame", background=self.bg_main)
        style.configure("Card.TFrame", background=self.card_bg)
        style.configure("TLabel", background=self.bg_main, font=("Microsoft YaHei UI", 9))
        style.configure("Header.TLabel", background=self.bg_main, font=("Microsoft YaHei UI", 13, "bold"))
        style.configure("SubHeader.TLabel", background=self.bg_main, foreground=self.text_muted, font=("Microsoft YaHei UI", 9))
        style.configure("TNotebook", background=self.bg_main)
        style.configure("TNotebook.Tab", padding=(14, 7), font=("Microsoft YaHei UI", 9, "bold"))
        style.configure("Primary.TButton", font=("Microsoft YaHei UI", 9, "bold"), padding=(12, 6))
        style.configure("TButton", font=("Microsoft YaHei UI", 9), padding=(8, 5))
        style.configure("Treeview", rowheight=26, font=("Microsoft YaHei UI", 9))
        style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 9, "bold"))

    def _build_ui(self) -> None:
        # 顶部标题区
        header = ttk.Frame(self.root, padding=(16, 12, 16, 6))
        header.pack(fill=tk.X)
        ttk.Label(header, text="AI 垃圾回收与中间产物清理工具", style="Header.TLabel").pack(side=tk.LEFT)
        ttk.Label(
            header,
            text="只读探测 · 安全分级 · 回收站 / 隔离区可还原",
            style="SubHeader.TLabel",
        ).pack(side=tk.LEFT, padx=(12, 0), pady=(4, 0))

        # 主 Notebook 标签页
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=14, pady=(4, 8))

        self.tab_scan = ttk.Frame(self.notebook, padding=10)
        self.tab_quarantine = ttk.Frame(self.notebook, padding=10)
        self.tab_settings = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(self.tab_scan, text="  扫描与清理  ")
        self.notebook.add(self.tab_quarantine, text="  隔离区还原  ")
        self.notebook.add(self.tab_settings, text="  工作区与白名单  ")

        self._build_scan_tab()
        self._build_quarantine_tab()
        self._build_settings_tab()

        # 底部状态栏
        status_frame = ttk.Frame(self.root, padding=(16, 4, 16, 10))
        status_frame.pack(fill=tk.X)
        self.status_var = tk.StringVar(value="就绪。点击“一键扫描”开始只读探测 AI 缓存与中间产物。")
        ttk.Label(status_frame, textvariable=self.status_var, foreground=self.text_muted).pack(side=tk.LEFT)
        self.progress = ttk.Progressbar(status_frame, mode="indeterminate", length=180)
        self.progress.pack(side=tk.RIGHT)

    def _build_scan_tab(self) -> None:
        # 顶部控制栏
        toolbar = ttk.Frame(self.tab_scan)
        toolbar.pack(fill=tk.X, pady=(0, 8))

        self.btn_scan = ttk.Button(toolbar, text="一键扫描", style="Primary.TButton", command=self._start_scan)
        self.btn_scan.pack(side=tk.LEFT)

        ttk.Label(toolbar, text="仅扫描超过：").pack(side=tk.LEFT, padx=(14, 2))
        default_day_label = DAY_TO_LABEL.get(self.config.default_min_age_days, "7 天")
        self.day_var = tk.StringVar(value=default_day_label)
        self.day_combo = ttk.Combobox(
            toolbar, textvariable=self.day_var, values=list(DAY_LABELS.keys()), width=7, state="readonly"
        )
        self.day_combo.pack(side=tk.LEFT)
        ttk.Label(toolbar, text="未修改").pack(side=tk.LEFT, padx=(2, 10))

        ttk.Label(toolbar, text="筛选类别：").pack(side=tk.LEFT, padx=(6, 2))
        self.cat_filter_var = tk.StringVar(value="全部类别")
        self.cat_combo = ttk.Combobox(
            toolbar, textvariable=self.cat_filter_var, values=["全部类别"], width=18, state="readonly"
        )
        self.cat_combo.pack(side=tk.LEFT)
        self.cat_combo.bind("<<ComboboxSelected>>", lambda _e: self._render_scan_tree())

        # 快捷选择按钮
        ttk.Button(toolbar, text="取消全选", command=lambda: self._bulk_select("none")).pack(side=tk.RIGHT, padx=(4, 0))
        ttk.Button(toolbar, text="全选全部", command=lambda: self._bulk_select("all")).pack(side=tk.RIGHT, padx=(4, 0))
        ttk.Button(toolbar, text="全选安全", command=lambda: self._bulk_select("safe")).pack(side=tk.RIGHT, padx=(4, 0))

        # 扫描结果表格
        table_frame = ttk.Frame(self.tab_scan)
        table_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("checked", "risk", "category", "size", "files", "mtime", "path")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        self.tree.heading("checked", text="选")
        self.tree.heading("risk", text="风险")
        self.tree.heading("category", text="类别")
        self.tree.heading("size", text="大小")
        self.tree.heading("files", text="文件数")
        self.tree.heading("mtime", text="最后修改")
        self.tree.heading("path", text="具体路径")

        self.tree.column("checked", width=44, anchor=tk.CENTER, stretch=False)
        self.tree.column("risk", width=62, anchor=tk.CENTER, stretch=False)
        self.tree.column("category", width=150, anchor=tk.W, stretch=False)
        self.tree.column("size", width=95, anchor=tk.E, stretch=False)
        self.tree.column("files", width=68, anchor=tk.E, stretch=False)
        self.tree.column("mtime", width=130, anchor=tk.CENTER, stretch=False)
        self.tree.column("path", width=520, anchor=tk.W, stretch=True)

        self.tree.tag_configure(RISK_SAFE, background="#ECFDF5", foreground="#065F46")
        self.tree.tag_configure(RISK_NOTICE, background="#FFFBEB", foreground="#92400E")
        self.tree.tag_configure(RISK_CAUTION, background="#FEF2F2", foreground="#991B1B")

        vsb = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        hsb = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.tree.bind("<ButtonRelease-1>", self._on_tree_click)
        self.tree.bind("<Double-1>", self._on_tree_double_click)
        self.tree.bind("<Button-3>", self._on_tree_right_click)

        # 右键菜单
        self.ctx_menu = tk.Menu(self.root, tearoff=0)
        self.ctx_menu.add_command(label="切换勾选状态", command=self._ctx_toggle_selected)
        self.ctx_menu.add_command(label="打开所在文件夹", command=self._ctx_open_folder)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="将文件名加入白名单（不再扫描）", command=self._ctx_add_whitelist)

        # 底部清理操作区
        bottom = ttk.Frame(self.tab_scan, padding=(0, 10, 0, 0))
        bottom.pack(fill=tk.X)

        self.clean_mode_var = tk.StringVar(
            value=self.config.default_clean_mode if self.config.default_clean_mode in (MODE_RECYCLE, MODE_QUARANTINE) else MODE_RECYCLE
        )
        ttk.Label(bottom, text="清理方式：").pack(side=tk.LEFT)
        ttk.Radiobutton(bottom, text="移入 Windows 回收站（推荐）", variable=self.clean_mode_var, value=MODE_RECYCLE).pack(side=tk.LEFT, padx=(6, 8))
        ttk.Radiobutton(bottom, text="移入隔离区（可一键还原）", variable=self.clean_mode_var, value=MODE_QUARANTINE).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Radiobutton(bottom, text="永久删除（高危）", variable=self.clean_mode_var, value=MODE_PERMANENT).pack(side=tk.LEFT, padx=(0, 8))

        self.btn_clean = ttk.Button(bottom, text="一键清理选中项", style="Primary.TButton", command=self._start_clean)
        self.btn_clean.pack(side=tk.RIGHT)
        self.selection_stats_var = tk.StringVar(value="已选 0 项 / 0 B")
        ttk.Label(bottom, textvariable=self.selection_stats_var, font=("Microsoft YaHei UI", 9, "bold")).pack(
            side=tk.RIGHT, padx=(0, 14)
        )

    def _build_quarantine_tab(self) -> None:
        bar = ttk.Frame(self.tab_quarantine)
        bar.pack(fill=tk.X, pady=(0, 8))

        ttk.Button(bar, text="刷新列表", command=self._refresh_quarantine_tab).pack(side=tk.LEFT)
        ttk.Button(bar, text="还原选中项", style="Primary.TButton", command=self._restore_selected_quarantine).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(bar, text="按批次一键还原", command=self._restore_selected_batch).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(bar, text="彻底删除选中项", command=self._purge_selected_quarantine).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(bar, text="打开隔离区目录", command=self._open_quarantine_dir).pack(side=tk.RIGHT)

        frame = ttk.Frame(self.tab_quarantine)
        frame.pack(fill=tk.BOTH, expand=True)

        cols = ("batch", "time", "risk", "size", "original")
        self.q_tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        self.q_tree.heading("batch", text="批次号")
        self.q_tree.heading("time", text="隔离时间")
        self.q_tree.heading("risk", text="风险")
        self.q_tree.heading("size", text="大小")
        self.q_tree.heading("original", text="原始路径")

        self.q_tree.column("batch", width=180, anchor=tk.W, stretch=False)
        self.q_tree.column("time", width=140, anchor=tk.CENTER, stretch=False)
        self.q_tree.column("risk", width=65, anchor=tk.CENTER, stretch=False)
        self.q_tree.column("size", width=95, anchor=tk.E, stretch=False)
        self.q_tree.column("original", width=560, anchor=tk.W, stretch=True)

        vsb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.q_tree.yview)
        self.q_tree.configure(yscrollcommand=vsb.set)
        self.q_tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

    def _build_settings_tab(self) -> None:
        # 自定义 AI 任务工作区
        ws_frame = ttk.LabelFrame(self.tab_settings, text="自定义 AI 任务工作区（支持扫描临时文件、__pycache__ 与超期截图/导出）", padding=10)
        ws_frame.pack(fill=tk.X, pady=(0, 10))

        self.ws_listbox = tk.Listbox(ws_frame, height=5, font=("Microsoft YaHei UI", 9))
        self.ws_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        ws_btns = ttk.Frame(ws_frame, padding=(8, 0, 0, 0))
        ws_btns.pack(side=tk.RIGHT, fill=tk.Y)
        ttk.Button(ws_btns, text="添加目录...", command=self._add_workspace).pack(fill=tk.X, pady=(0, 6))
        ttk.Button(ws_btns, text="移除选中", command=self._remove_workspace).pack(fill=tk.X)

        # 扩展名与截图开关
        ext_frame = ttk.LabelFrame(self.tab_settings, text="工作区扫描扩展名与选项（逗号分隔）", padding=10)
        ext_frame.pack(fill=tk.X, pady=(0, 10))

        row1 = ttk.Frame(ext_frame)
        row1.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(row1, text="临时文件扩展名：", width=16).pack(side=tk.LEFT)
        self.ws_ext_var = tk.StringVar()
        ttk.Entry(row1, textvariable=self.ws_ext_var).pack(side=tk.LEFT, fill=tk.X, expand=True)

        row2 = ttk.Frame(ext_frame)
        row2.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(row2, text="截图/导出扩展名：", width=16).pack(side=tk.LEFT)
        self.shot_ext_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self.shot_ext_var).pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.scan_shots_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(ext_frame, text="在自定义工作区中扫描超期截图/导出图片", variable=self.scan_shots_var).pack(anchor=tk.W)

        # 白名单编辑器
        wl_frame = ttk.LabelFrame(self.tab_settings, text="保护白名单规则（每行一个通配符，命中的文件与包含它们的目录一律跳过）", padding=10)
        wl_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        self.wl_text = tk.Text(wl_frame, height=8, font=("Consolas", 10))
        wl_vsb = ttk.Scrollbar(wl_frame, orient=tk.VERTICAL, command=self.wl_text.yview)
        self.wl_text.configure(yscrollcommand=wl_vsb.set)
        self.wl_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        wl_vsb.pack(side=tk.RIGHT, fill=tk.Y)

        # 底部保存按钮
        save_bar = ttk.Frame(self.tab_settings)
        save_bar.pack(fill=tk.X)
        ttk.Button(save_bar, text="恢复默认白名单", command=self._reset_whitelist).pack(side=tk.LEFT)
        ttk.Button(save_bar, text="保存全部配置", style="Primary.TButton", command=self._save_settings_from_ui).pack(side=tk.RIGHT)

    # --- 业务逻辑绑定 ---

    def _set_busy(self, busy: bool, status_text: str = "") -> None:
        self._busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        self.btn_scan.configure(state=state)
        self.btn_clean.configure(state=state)
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()
        if status_text:
            self.status_var.set(status_text)

    def _start_scan(self) -> None:
        if self._busy:
            return
        self._cancel_scan = False
        min_days = DAY_LABELS.get(self.day_var.get(), 7)
        self._set_busy(True, "正在进行只读安全扫描...")

        def worker() -> None:
            summary = scan_all(
                self.config,
                min_age_days=min_days,
                progress_cb=lambda msg: self.root.after(0, lambda m=msg: self.status_var.set(m)),
                cancel_check=lambda: self._cancel_scan,
            )
            self.root.after(0, lambda: self._on_scan_finished(summary))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_finished(self, summary: ScanSummary) -> None:
        self.scan_summary = summary
        self.items_by_id = {item.item_id: item for item in summary.items}
        cats = sorted({i.category for i in summary.items})
        self.cat_combo.configure(values=["全部类别"] + cats)
        if self.cat_filter_var.get() not in ["全部类别"] + cats:
            self.cat_filter_var.set("全部类别")
        self._render_scan_tree()
        self._set_busy(
            False,
            f"扫描完成（{summary.elapsed_seconds:.2f}s）：发现 {len(summary.items)} 项 / {human_size(summary.total_bytes)}，"
            f"安全跳过白名单或保护项 {summary.skipped_protected} 项，跳过近期活跃 {summary.skipped_recent} 项。",
        )

    def _render_scan_tree(self) -> None:
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        selected_cat = self.cat_filter_var.get()
        for item in self.scan_summary.items:
            if selected_cat != "全部类别" and item.category != selected_cat:
                continue
            mark = "☑" if item.selected else "☐"
            self.tree.insert(
                "",
                tk.END,
                iid=item.item_id,
                values=(
                    mark,
                    item.risk,
                    item.category,
                    human_size(item.size_bytes),
                    item.file_count,
                    format_mtime(item.mtime),
                    str(item.path),
                ),
                tags=(item.risk,),
            )
        self._update_selection_stats()

    def _update_selection_stats(self) -> None:
        sel = [i for i in self.scan_summary.items if i.selected]
        total = sum(i.size_bytes for i in sel)
        self.selection_stats_var.set(f"已选 {len(sel)} 项 / {human_size(total)}")

    def _bulk_select(self, mode: str) -> None:
        selected_cat = self.cat_filter_var.get()
        for item in self.scan_summary.items:
            if selected_cat != "全部类别" and item.category != selected_cat:
                continue
            if mode == "none":
                item.selected = False
            elif mode == "all":
                item.selected = True
            elif mode == "safe":
                item.selected = item.risk == RISK_SAFE
        self._render_scan_tree()

    def _on_tree_click(self, event: tk.Event) -> None:
        iid = self.tree.identify_row(event.y)
        col = self.tree.identify_column(event.x)
        if not iid or iid not in self.items_by_id:
            return
        # 点击勾选列或风险列直接切换
        if col == "#1":
            item = self.items_by_id[iid]
            item.selected = not item.selected
            self.tree.set(iid, "checked", "☑" if item.selected else "☐")
            self._update_selection_stats()

    def _on_tree_double_click(self, event: tk.Event) -> None:
        iid = self.tree.identify_row(event.y)
        if iid and iid in self.items_by_id:
            open_in_file_manager(self.items_by_id[iid].path)

    def _on_tree_right_click(self, event: tk.Event) -> None:
        iid = self.tree.identify_row(event.y)
        if iid:
            self.tree.selection_set(iid)
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _get_focused_item(self) -> Optional[ScanItem]:
        sel = self.tree.selection()
        if not sel:
            return None
        return self.items_by_id.get(sel[0])

    def _ctx_toggle_selected(self) -> None:
        item = self._get_focused_item()
        if not item:
            return
        item.selected = not item.selected
        self.tree.set(item.item_id, "checked", "☑" if item.selected else "☐")
        self._update_selection_stats()

    def _ctx_open_folder(self) -> None:
        item = self._get_focused_item()
        if item:
            open_in_file_manager(item.path)

    def _ctx_add_whitelist(self) -> None:
        item = self._get_focused_item()
        if not item:
            return
        name = item.path.name
        if name not in self.config.whitelist_patterns:
            self.config.whitelist_patterns.append(name)
            save_config(self.config)
            self._load_settings_into_ui()
        item.selected = False
        self.scan_summary.items = [i for i in self.scan_summary.items if i.item_id != item.item_id]
        self._render_scan_tree()
        self.status_var.set(f"已将 “{name}” 加入白名单并从列表移除。")

    def _start_clean(self) -> None:
        if self._busy:
            return
        selected = [i for i in self.scan_summary.items if i.selected]
        if not selected:
            messagebox.showinfo("提示", "请先勾选至少一项需要清理的条目。")
            return

        mode = self.clean_mode_var.get()
        total_bytes = sum(i.size_bytes for i in selected)
        confirm_perm = False

        if mode == MODE_PERMANENT:
            first = messagebox.askyesno(
                "高危确认：永久删除",
                f"你选择了【永久删除】{len(selected)} 项（约 {human_size(total_bytes)}）。\n"
                "永久删除后将无法从回收站或隔离区恢复！\n\n确定继续吗？",
                icon=messagebox.WARNING,
            )
            if not first:
                return
            second = messagebox.askyesno(
                "二次确认：不可撤销",
                "请再次确认：是否彻底永久删除以上选中文件/目录？\n"
                "建议优先使用“移入回收站”或“移入隔离区”。",
                icon=messagebox.WARNING,
            )
            if not second:
                return
            confirm_perm = True
        else:
            mode_name = "移入 Windows 回收站" if mode == MODE_RECYCLE else "移入隔离区（可一键还原）"
            caution_count = sum(1 for i in selected if i.risk == RISK_CAUTION)
            extra = f"\n注意：其中包含 {caution_count} 项【谨慎】大体积缓存。" if caution_count else ""
            if not messagebox.askyesno(
                "确认清理",
                f"即将把 {len(selected)} 项（约 {human_size(total_bytes)}）{mode_name}。{extra}\n\n确认执行吗？",
            ):
                return

        self._set_busy(True, "正在安全清理选中项目...")

        def worker() -> None:
            report = clean_items(
                selected,
                self.config,
                mode=mode,
                confirm_permanent=confirm_perm,
                progress_cb=lambda msg: self.root.after(0, lambda m=msg: self.status_var.set(m)),
            )
            self.root.after(0, lambda: self._on_clean_finished(report, selected))

        threading.Thread(target=worker, daemon=True).start()

    def _on_clean_finished(self, report: CleanReport, attempted: List[ScanItem]) -> None:
        failed_paths = {f.path for f in report.failures}
        attempted_ids = {i.item_id for i in attempted if str(i.path) not in failed_paths}
        self.scan_summary.items = [i for i in self.scan_summary.items if i.item_id not in attempted_ids]
        self.items_by_id = {i.item_id: i for i in self.scan_summary.items}
        self._render_scan_tree()
        self._refresh_quarantine_tab()
        self._set_busy(False, f"清理完成：释放 {human_size(report.freed_bytes)}，成功 {report.cleaned_items} 项。")
        messagebox.showinfo("清理报告", report.format_summary())

    # --- 隔离区页逻辑 ---

    def _refresh_quarantine_tab(self) -> None:
        q_dir = self.config.resolved_quarantine_dir()
        self.quarantine_records = list_quarantine_records(q_dir)
        for iid in self.q_tree.get_children():
            self.q_tree.delete(iid)
        for r in self.quarantine_records:
            self.q_tree.insert(
                "",
                tk.END,
                iid=r.record_id,
                values=(r.batch_id, r.timestamp, r.risk, human_size(r.size_bytes), r.original_path),
            )

    def _restore_selected_quarantine(self) -> None:
        sel = self.q_tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先在列表中选择一条要还原的记录。")
            return
        ok, msg = restore_record(self.config.resolved_quarantine_dir(), sel[0])
        self._refresh_quarantine_tab()
        if ok:
            messagebox.showinfo("还原成功", msg)
            self.status_var.set(msg)
        else:
            messagebox.showwarning("还原失败", msg)

    def _restore_selected_batch(self) -> None:
        sel = self.q_tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先选择该批次中的任意一条记录。")
            return
        rec = next((r for r in self.quarantine_records if r.record_id == sel[0]), None)
        if not rec:
            return
        ok_count, errs = restore_batch(self.config.resolved_quarantine_dir(), rec.batch_id)
        self._refresh_quarantine_tab()
        msg = f"批次 {rec.batch_id} 已成功还原 {ok_count} 项。"
        if errs:
            msg += f"\n失败 {len(errs)} 项：\n" + "\n".join(errs[:5])
        messagebox.showinfo("批次还原结果", msg)

    def _purge_selected_quarantine(self) -> None:
        sel = self.q_tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先选择要彻底删除的记录。")
            return
        if not messagebox.askyesno("确认彻底删除", "此操作会永久删除隔离区中的该文件/目录，不可恢复。确定吗？"):
            return
        ok, msg = purge_quarantine_record(self.config.resolved_quarantine_dir(), sel[0])
        self._refresh_quarantine_tab()
        if ok:
            self.status_var.set(msg)
        else:
            messagebox.showwarning("删除失败", msg)

    def _open_quarantine_dir(self) -> None:
        q_dir = self.config.resolved_quarantine_dir()
        q_dir.mkdir(parents=True, exist_ok=True)
        open_in_file_manager(q_dir)

    # --- 设置页逻辑 ---

    def _load_settings_into_ui(self) -> None:
        self.ws_listbox.delete(0, tk.END)
        for ws in self.config.custom_workspaces:
            self.ws_listbox.insert(tk.END, ws)
        self.ws_ext_var.set(", ".join(self.config.workspace_extensions))
        self.shot_ext_var.set(", ".join(self.config.screenshot_extensions))
        self.scan_shots_var.set(self.config.scan_workspace_screenshots)
        self.wl_text.delete("1.0", tk.END)
        self.wl_text.insert("1.0", "\n".join(self.config.whitelist_patterns))

    def _add_workspace(self) -> None:
        chosen = filedialog.askdirectory(title="选择你的 AI 任务/对话产物工作区目录")
        if not chosen:
            return
        if chosen not in self.config.custom_workspaces:
            self.ws_listbox.insert(tk.END, chosen)
            self.config.custom_workspaces.append(chosen)
            save_config(self.config)
            self.status_var.set(f"已添加自定义工作区：{chosen}")

    def _remove_workspace(self) -> None:
        sel = self.ws_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        removed = self.ws_listbox.get(idx)
        self.ws_listbox.delete(idx)
        self.config.custom_workspaces = [w for w in self.config.custom_workspaces if w != removed]
        save_config(self.config)
        self.status_var.set(f"已移除工作区：{removed}")

    def _reset_whitelist(self) -> None:
        if messagebox.askyesno("恢复默认", "确定将白名单规则恢复为内置默认安全列表吗？"):
            self.wl_text.delete("1.0", tk.END)
            self.wl_text.insert("1.0", "\n".join(DEFAULT_WHITELIST_PATTERNS))

    def _save_settings_from_ui(self) -> None:
        def parse_exts(raw: str) -> List[str]:
            result = []
            for part in raw.replace("，", ",").split(","):
                item = part.strip().lower()
                if not item:
                    continue
                if not item.startswith("."):
                    item = "." + item
                result.append(item)
            return result

        self.config.workspace_extensions = parse_exts(self.ws_ext_var.get())
        self.config.screenshot_extensions = parse_exts(self.shot_ext_var.get())
        self.config.scan_workspace_screenshots = bool(self.scan_shots_var.get())
        self.config.whitelist_patterns = [
            line.strip() for line in self.wl_text.get("1.0", tk.END).splitlines() if line.strip()
        ]
        self.config.default_min_age_days = DAY_LABELS.get(self.day_var.get(), 7)
        path = save_config(self.config)
        self.status_var.set(f"配置已保存到 {path}")
        messagebox.showinfo("已保存", f"工作区与白名单配置已持久化到：\n{path}")


def run_gui() -> None:
    root = tk.Tk()
    AIGarbageCollectorApp(root)
    root.mainloop()
