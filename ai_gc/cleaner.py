"""可逆清理引擎：Windows 回收站、隔离区（一键还原）与二次确认永久删除。"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Tuple

from .config import AppConfig
from .scanner import ScanItem, _inspect_dir, matches_whitelist
from .utils import human_size, is_dangerous_root, is_reparse_or_symlink, is_windows, is_within_roots, unique_path

MODE_RECYCLE = "recycle"
MODE_QUARANTINE = "quarantine"
MODE_PERMANENT = "permanent"


@dataclass
class CleanFailure:
    path: str
    reason: str


@dataclass
class CleanReport:
    """清理执行结果报告。"""

    mode: str
    batch_id: str = ""
    cleaned_items: int = 0
    cleaned_files: int = 0
    freed_bytes: int = 0
    skipped_protected: int = 0
    failures: List[CleanFailure] = field(default_factory=list)

    def format_summary(self) -> str:
        mode_labels = {
            MODE_RECYCLE: "移入回收站",
            MODE_QUARANTINE: "移入隔离区（可一键还原）",
            MODE_PERMANENT: "永久删除",
        }
        lines = [
            f"清理方式：{mode_labels.get(self.mode, self.mode)}",
            f"释放空间：{human_size(self.freed_bytes)}",
            f"已清理条目：{self.cleaned_items} 项（约 {self.cleaned_files} 个文件）",
        ]
        if self.skipped_protected:
            lines.append(f"安全跳过（白名单/越界/链接）：{self.skipped_protected} 项")
        if self.failures:
            lines.append(f"失败或被占用：{len(self.failures)} 项")
            for fail in self.failures[:5]:
                lines.append(f"  - {fail.path}：{fail.reason}")
            if len(self.failures) > 5:
                lines.append(f"  ...其余 {len(self.failures) - 5} 项未展开")
        if self.mode == MODE_QUARANTINE and self.batch_id and self.cleaned_items > 0:
            lines.append(f"隔离区批次号：{self.batch_id}（可在“隔离区还原”页一键恢复）")
        return "\n".join(lines)


@dataclass
class QuarantineRecord:
    record_id: str
    batch_id: str
    original_path: str
    quarantine_path: str
    is_dir: bool
    size_bytes: int
    file_count: int
    category: str
    risk: str
    timestamp: str


def _win32_send_to_recycle_bin(path: Path) -> Tuple[bool, str]:
    """使用 Windows 标准 Shell API SHFileOperationW 将文件/目录移入回收站。"""
    if not is_windows():
        return False, "当前非 Windows 环境且未安装 send2trash"

    try:
        from ctypes import wintypes

        class SHFILEOPSTRUCTW(ctypes.Structure):
            _fields_ = [
                ("hwnd", wintypes.HWND),
                ("wFunc", wintypes.UINT),
                ("pFrom", wintypes.LPCWSTR),
                ("pTo", wintypes.LPCWSTR),
                ("fFlags", ctypes.c_ushort),
                ("fAnyOperationsAborted", wintypes.BOOL),
                ("hNameMappings", ctypes.c_void_p),
                ("lpszProgressTitle", wintypes.LPCWSTR),
            ]

        FO_DELETE = 0x0003
        FOF_SILENT = 0x0004
        FOF_NOCONFIRMATION = 0x0010
        FOF_ALLOWUNDO = 0x0040
        FOF_NOERRORUI = 0x0400

        op = SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = FO_DELETE
        # SHFileOperationW 要求 pFrom 以双空字符结尾
        op.pFrom = str(path.resolve(strict=False)) + "\0\0"
        op.pTo = None
        op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT

        rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
        if rc == 0 and not op.fAnyOperationsAborted:
            return True, ""
        return False, f"SHFileOperationW 返回错误码 {rc}"
    except Exception as exc:
        return False, f"Win32 回收站调用失败：{exc}"


def send_to_recycle_bin(path: Path) -> Tuple[bool, str]:
    """优先使用 send2trash，失败或未安装时在 Windows 上使用 SHFileOperationW 兜底。"""
    try:
        from send2trash import send2trash  # type: ignore

        send2trash(str(path))
        return True, ""
    except ImportError:
        if is_windows():
            return _win32_send_to_recycle_bin(path)
        return False, "未安装 send2trash，非 Windows 环境请改用“隔离区（可还原）”模式"
    except Exception as exc:
        if is_windows():
            ok, err = _win32_send_to_recycle_bin(path)
            if ok:
                return True, ""
            return False, f"{exc}；兜底亦失败：{err}"
        return False, str(exc)


def _manifest_path(quarantine_dir: Path) -> Path:
    return quarantine_dir / "manifest.json"


def _load_manifest(quarantine_dir: Path) -> List[QuarantineRecord]:
    mp = _manifest_path(quarantine_dir)
    if not mp.exists():
        return []
    try:
        raw = json.loads(mp.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return []
        records: List[QuarantineRecord] = []
        for row in raw:
            if isinstance(row, dict) and "record_id" in row and "original_path" in row:
                records.append(QuarantineRecord(**row))
        return records
    except (OSError, ValueError, TypeError):
        return []


def _save_manifest(quarantine_dir: Path, records: List[QuarantineRecord]) -> None:
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    mp = _manifest_path(quarantine_dir)
    mp.write_text(
        json.dumps([asdict(r) for r in records], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def list_quarantine_records(quarantine_dir: Path) -> List[QuarantineRecord]:
    """列出隔离区当前仍可还原的记录（按时间倒序）。"""
    records = _load_manifest(quarantine_dir)
    records.sort(key=lambda r: r.timestamp, reverse=True)
    return records


def _validate_before_clean(
    item: ScanItem,
    whitelist: Tuple[str, ...],
) -> Tuple[bool, str]:
    """清理前二次强校验：绝不删除越界路径、根目录、符号链接或白名单文件。"""
    p = item.path
    if not p.exists():
        return False, "文件或目录已不存在"
    if is_dangerous_root(p):
        return False, "命中系统或用户根目录保护"
    if is_reparse_or_symlink(p):
        return False, "命中符号链接/目录联接保护"
    if not is_within_roots(p, [item.root_path]):
        return False, "路径超出允许扫描根目录"
    if matches_whitelist(p, whitelist):
        return False, "命中白名单保护规则"
    if p.is_dir():
        _, _, _, contains_protected = _inspect_dir(p, whitelist)
        if contains_protected:
            return False, "目录内含受保护白名单文件"
    return True, ""


def clean_items(
    items: Iterable[ScanItem],
    config: AppConfig,
    mode: str = MODE_RECYCLE,
    confirm_permanent: bool = False,
    quarantine_dir: Optional[Path] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> CleanReport:
    """按指定模式安全清理选中的扫描项。"""
    if mode not in (MODE_RECYCLE, MODE_QUARANTINE, MODE_PERMANENT):
        raise ValueError(f"不支持的清理模式：{mode}")
    if mode == MODE_PERMANENT and not confirm_permanent:
        raise PermissionError("永久删除必须显式二次确认 (confirm_permanent=True)")

    batch_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    report = CleanReport(mode=mode, batch_id=batch_id)
    whitelist = tuple(config.whitelist_patterns)
    q_root = quarantine_dir or config.resolved_quarantine_dir()
    existing_records: List[QuarantineRecord] = []
    if mode == MODE_QUARANTINE:
        existing_records = _load_manifest(q_root)

    for item in items:
        if progress_cb:
            progress_cb(f"正在处理：{item.path.name}")

        ok, err = _validate_before_clean(item, whitelist)
        if not ok:
            if "白名单" in err or "保护" in err or "超出" in err:
                report.skipped_protected += 1
            else:
                report.failures.append(CleanFailure(str(item.path), err))
            continue

        if mode == MODE_RECYCLE:
            success, msg = send_to_recycle_bin(item.path)
            if success:
                report.cleaned_items += 1
                report.cleaned_files += item.file_count
                report.freed_bytes += item.size_bytes
            else:
                report.failures.append(CleanFailure(str(item.path), msg or "移入回收站失败"))

        elif mode == MODE_QUARANTINE:
            batch_dir = q_root / batch_id
            try:
                batch_dir.mkdir(parents=True, exist_ok=True)
                dest = unique_path(batch_dir / item.path.name)
                shutil.move(str(item.path), str(dest))
                rec = QuarantineRecord(
                    record_id=uuid.uuid4().hex[:12],
                    batch_id=batch_id,
                    original_path=str(item.path),
                    quarantine_path=str(dest),
                    is_dir=item.is_dir,
                    size_bytes=item.size_bytes,
                    file_count=item.file_count,
                    category=item.category,
                    risk=item.risk,
                    timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                )
                existing_records.append(rec)
                report.cleaned_items += 1
                report.cleaned_files += item.file_count
                report.freed_bytes += item.size_bytes
            except Exception as exc:
                report.failures.append(CleanFailure(str(item.path), f"移入隔离区失败：{exc}"))

        elif mode == MODE_PERMANENT:
            try:
                if item.path.is_dir():
                    shutil.rmtree(item.path)
                else:
                    item.path.unlink()
                report.cleaned_items += 1
                report.cleaned_files += item.file_count
                report.freed_bytes += item.size_bytes
            except Exception as exc:
                report.failures.append(CleanFailure(str(item.path), f"永久删除失败：{exc}"))

    if mode == MODE_QUARANTINE and report.cleaned_items > 0:
        _save_manifest(q_root, existing_records)

    return report


def restore_record(quarantine_dir: Path, record_id: str) -> Tuple[bool, str]:
    """将隔离区中的单条记录还原到原始路径（若目标已存在则自动重命名避免覆盖）。"""
    records = _load_manifest(quarantine_dir)
    target_rec: Optional[QuarantineRecord] = None
    remaining: List[QuarantineRecord] = []
    for r in records:
        if r.record_id == record_id:
            target_rec = r
        else:
            remaining.append(r)

    if target_rec is None:
        return False, "未找到对应的隔离区记录"

    q_path = Path(target_rec.quarantine_path)
    if not q_path.exists():
        _save_manifest(quarantine_dir, remaining)
        return False, f"隔离区文件已不存在：{q_path}"

    orig_path = Path(target_rec.original_path)
    try:
        orig_path.parent.mkdir(parents=True, exist_ok=True)
        dest = unique_path(orig_path)
        shutil.move(str(q_path), str(dest))
        _save_manifest(quarantine_dir, remaining)
        # 尝试清理空的批次目录
        if q_path.parent.exists() and not any(q_path.parent.iterdir()):
            q_path.parent.rmdir()
        if dest != orig_path:
            return True, f"原位置已有同名文件，已安全还原为：{dest}"
        return True, f"已还原至：{dest}"
    except Exception as exc:
        return False, f"还原失败：{exc}"


def restore_batch(quarantine_dir: Path, batch_id: str) -> Tuple[int, List[str]]:
    """一键还原指定批次下的全部隔离区记录。"""
    records = [r for r in _load_manifest(quarantine_dir) if r.batch_id == batch_id]
    ok_count = 0
    errors: List[str] = []
    for r in records:
        ok, msg = restore_record(quarantine_dir, r.record_id)
        if ok:
            ok_count += 1
        else:
            errors.append(f"{r.original_path}：{msg}")
    return ok_count, errors


def purge_quarantine_record(quarantine_dir: Path, record_id: str) -> Tuple[bool, str]:
    """永久清空隔离区中的某一条记录。"""
    records = _load_manifest(quarantine_dir)
    target_rec: Optional[QuarantineRecord] = None
    remaining: List[QuarantineRecord] = []
    for r in records:
        if r.record_id == record_id:
            target_rec = r
        else:
            remaining.append(r)

    if target_rec is None:
        return False, "未找到对应的隔离区记录"

    q_path = Path(target_rec.quarantine_path)
    try:
        if q_path.exists():
            if not is_within_roots(q_path, [quarantine_dir]):
                return False, "隔离区路径校验失败，已阻止删除"
            if q_path.is_dir():
                shutil.rmtree(q_path)
            else:
                q_path.unlink()
        _save_manifest(quarantine_dir, remaining)
        if q_path.parent.exists() and q_path.parent != quarantine_dir and not any(q_path.parent.iterdir()):
            q_path.parent.rmdir()
        return True, "已从隔离区彻底移除"
    except Exception as exc:
        return False, f"删除失败：{exc}"
