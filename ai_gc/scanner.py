"""安全扫描引擎：只读探测、白名单强保护、符号链接/边界防护、时间筛选与风险分级。"""

from __future__ import annotations

import fnmatch
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Set, Tuple

from .config import AppConfig
from .rules import RISK_CAUTION, RISK_NOTICE, RISK_SAFE, ScanRule, build_builtin_rules
from .utils import is_reparse_or_symlink, is_within_roots

# 跳过这些常见系统/版本控制目录，避免误入 .git 或巨型 node_modules
SKIP_WALK_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv"}


@dataclass
class ScanItem:
    """单条可清理扫描结果。"""

    item_id: str
    rule_id: str
    category: str
    rule_name: str
    path: Path
    root_path: Path
    is_dir: bool
    size_bytes: int
    file_count: int
    mtime: float
    risk: str
    reason: str = ""
    selected: bool = False


@dataclass
class ScanSummary:
    """扫描汇总结果。"""

    items: List[ScanItem] = field(default_factory=list)
    skipped_protected: int = 0
    skipped_recent: int = 0
    skipped_errors: int = 0
    missing_roots: int = 0
    elapsed_seconds: float = 0.0

    @property
    def total_bytes(self) -> int:
        return sum(i.size_bytes for i in self.items)

    @property
    def total_files(self) -> int:
        return sum(i.file_count for i in self.items)


def matches_whitelist(path: Path, patterns: Iterable[str]) -> bool:
    """检查文件或目录名是否命中保护白名单。"""
    name_lower = path.name.lower()
    if not name_lower:
        return True
    for raw_pat in patterns:
        pat = raw_pat.strip().lower()
        if not pat:
            continue
        if fnmatch.fnmatch(name_lower, pat):
            return True
    return False


def _inspect_dir(
    directory: Path,
    whitelist_patterns: Tuple[str, ...],
    max_entries: int = 50000,
) -> Tuple[int, int, float, bool]:
    """统计目录总大小、文件数、最新 mtime，以及是否包含受保护白名单文件。

    返回 (size_bytes, file_count, latest_mtime, contains_protected)
    """
    total_size = 0
    file_count = 0
    latest_mtime = 0.0
    contains_protected = False
    seen_entries = 0

    try:
        latest_mtime = os.lstat(directory).st_mtime
    except OSError:
        return 0, 0, 0.0, False

    for cur_root, dirnames, filenames in os.walk(directory, followlinks=False):
        # 检查子目录名是否受保护或为符号链接
        safe_dirnames: List[str] = []
        for d in dirnames:
            dp = Path(cur_root) / d
            if is_reparse_or_symlink(dp):
                contains_protected = True
                continue
            if matches_whitelist(dp, whitelist_patterns):
                contains_protected = True
                continue
            safe_dirnames.append(d)
        dirnames[:] = safe_dirnames

        for f in filenames:
            seen_entries += 1
            fp = Path(cur_root) / f
            if is_reparse_or_symlink(fp):
                contains_protected = True
                continue
            if matches_whitelist(fp, whitelist_patterns):
                contains_protected = True
                continue
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            total_size += st.st_size
            file_count += 1
            if st.st_mtime > latest_mtime:
                latest_mtime = st.st_mtime
            if seen_entries >= max_entries:
                return total_size, file_count, latest_mtime, contains_protected

    return total_size, file_count, latest_mtime, contains_protected


def _should_pass_age(mtime: float, min_age_days: int, now_ts: float) -> bool:
    if min_age_days <= 0:
        return True
    cutoff = now_ts - (min_age_days * 86400.0)
    return mtime <= cutoff


def _compute_item_risk(rule: ScanRule, size_bytes: int, is_screenshot: bool = False) -> str:
    if rule.risk == RISK_CAUTION:
        return RISK_CAUTION
    if is_screenshot:
        return RISK_NOTICE
    # 超过 500 MB 的单项自动升档为“注意”提醒用户确认
    if rule.risk == RISK_SAFE and size_bytes >= 500 * 1024 * 1024:
        return RISK_NOTICE
    return rule.risk


def scan_all(
    config: AppConfig,
    min_age_days: Optional[int] = None,
    rules: Optional[List[ScanRule]] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> ScanSummary:
    """执行只读安全扫描并返回汇总结果。"""
    t0 = time.monotonic()
    now_ts = time.time()
    age_days = config.default_min_age_days if min_age_days is None else min_age_days
    active_rules = rules if rules is not None else build_builtin_rules(config)
    whitelist = tuple(config.whitelist_patterns)
    disabled_cats = set(config.disabled_categories)

    summary = ScanSummary()
    seen_paths: Set[str] = set()
    item_counter = 0

    def _add_item(
        rule: ScanRule,
        path: Path,
        root_path: Path,
        is_dir: bool,
        size_bytes: int,
        file_count: int,
        mtime: float,
        reason: str,
        is_screenshot: bool = False,
    ) -> None:
        nonlocal item_counter
        norm_key = os.path.normcase(str(path.resolve(strict=False)))
        if norm_key in seen_paths:
            return
        if not is_within_roots(path, [root_path]):
            return
        seen_paths.add(norm_key)
        item_counter += 1
        risk = _compute_item_risk(rule, size_bytes, is_screenshot=is_screenshot)
        summary.items.append(
            ScanItem(
                item_id=f"item_{item_counter}",
                rule_id=rule.rule_id,
                category=rule.category,
                rule_name=rule.name,
                path=path,
                root_path=root_path,
                is_dir=is_dir,
                size_bytes=size_bytes,
                file_count=file_count,
                mtime=mtime,
                risk=risk,
                reason=reason,
                # 默认仅预选“安全”项，避免误删“注意/谨慎”项目
                selected=(risk == RISK_SAFE),
            )
        )

    for rule in active_rules:
        if cancel_check and cancel_check():
            break
        if rule.category in disabled_cats:
            continue
        if progress_cb:
            progress_cb(f"正在扫描：{rule.name}")

        for root in rule.target_paths:
            if cancel_check and cancel_check():
                break
            if not root.exists() or not root.is_dir():
                summary.missing_roots += 1
                continue
            if is_reparse_or_symlink(root):
                summary.skipped_protected += 1
                continue

            if rule.mode == "children":
                _scan_children(
                    rule, root, whitelist, age_days, now_ts, summary, _add_item, cancel_check
                )
            elif rule.mode == "workspace":
                _scan_workspace(
                    rule, root, whitelist, age_days, now_ts, summary, _add_item, cancel_check
                )

    summary.items.sort(key=lambda x: x.size_bytes, reverse=True)
    summary.elapsed_seconds = time.monotonic() - t0
    return summary


def _scan_children(
    rule: ScanRule,
    root: Path,
    whitelist: Tuple[str, ...],
    age_days: int,
    now_ts: float,
    summary: ScanSummary,
    add_item: Callable[..., None],
    cancel_check: Optional[Callable[[], bool]],
) -> None:
    ext_filter = tuple(e.lower() for e in rule.extensions)
    try:
        entries = list(os.scandir(root))
    except OSError:
        summary.skipped_errors += 1
        return

    for entry in entries:
        if cancel_check and cancel_check():
            break
        p = Path(entry.path)
        if is_reparse_or_symlink(p):
            summary.skipped_protected += 1
            continue
        if matches_whitelist(p, whitelist):
            summary.skipped_protected += 1
            continue

        try:
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError:
            summary.skipped_errors += 1
            continue

        if is_dir:
            if ext_filter:
                # 仅按扩展名清理系统 Temp 时，跳过普通目录避免误删
                continue
            size_bytes, file_count, latest_mtime, contains_protected = _inspect_dir(p, whitelist)
            if contains_protected:
                summary.skipped_protected += 1
                continue
            if file_count == 0 and size_bytes == 0:
                continue
            if not _should_pass_age(latest_mtime, age_days, now_ts):
                summary.skipped_recent += 1
                continue
            add_item(
                rule, p, root, True, size_bytes, file_count, latest_mtime,
                reason=rule.description,
            )
        else:
            if ext_filter and p.suffix.lower() not in ext_filter:
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                summary.skipped_errors += 1
                continue
            if not _should_pass_age(st.st_mtime, age_days, now_ts):
                summary.skipped_recent += 1
                continue
            add_item(
                rule, p, root, False, st.st_size, 1, st.st_mtime,
                reason=rule.description,
            )


def _scan_workspace(
    rule: ScanRule,
    root: Path,
    whitelist: Tuple[str, ...],
    age_days: int,
    now_ts: float,
    summary: ScanSummary,
    add_item: Callable[..., None],
    cancel_check: Optional[Callable[[], bool]],
) -> None:
    """递归扫描用户自定义 AI 任务工作区：临时目录、临时扩展名、超期截图/导出。"""
    dir_patterns = {d.lower() for d in rule.dir_names}
    temp_exts = set(e.lower() for e in rule.extensions)
    shot_exts = set(e.lower() for e in rule.screenshot_extensions)

    for cur_root, dirnames, filenames in os.walk(root, followlinks=False):
        if cancel_check and cancel_check():
            break

        next_dirs: List[str] = []
        for d in dirnames:
            dp = Path(cur_root) / d
            d_lower = d.lower()
            if d_lower in SKIP_WALK_DIRS:
                continue
            if is_reparse_or_symlink(dp) or matches_whitelist(dp, whitelist):
                summary.skipped_protected += 1
                continue

            if d_lower in dir_patterns:
                size_bytes, file_count, latest_mtime, contains_protected = _inspect_dir(dp, whitelist)
                if contains_protected:
                    # 目录内含受保护文件时，改为下钻逐个文件检查，绝不整目录删除
                    summary.skipped_protected += 1
                    next_dirs.append(d)
                    continue
                if file_count == 0 and size_bytes == 0:
                    continue
                if not _should_pass_age(latest_mtime, age_days, now_ts):
                    summary.skipped_recent += 1
                    continue
                add_item(
                    rule, dp, root, True, size_bytes, file_count, latest_mtime,
                    reason=f"工作区临时/缓存目录 ({d})",
                    is_screenshot=d_lower in {"screenshot", "screenshots", "exports", "snapshots"},
                )
                # 已整体命中，不再下钻重复计算
                continue
            next_dirs.append(d)
        dirnames[:] = next_dirs

        for f in filenames:
            fp = Path(cur_root) / f
            if is_reparse_or_symlink(fp) or matches_whitelist(fp, whitelist):
                summary.skipped_protected += 1
                continue
            suffix = fp.suffix.lower()
            is_temp = suffix in temp_exts
            is_shot = suffix in shot_exts
            if not is_temp and not is_shot:
                continue
            try:
                st = os.lstat(fp)
            except OSError:
                summary.skipped_errors += 1
                continue
            if not _should_pass_age(st.st_mtime, age_days, now_ts):
                summary.skipped_recent += 1
                continue
            reason = f"工作区临时文件 ({suffix})" if is_temp else f"工作区超期截图/媒体 ({suffix})"
            add_item(
                rule, fp, root, False, st.st_size, 1, st.st_mtime,
                reason=reason,
                is_screenshot=is_shot and not is_temp,
            )
