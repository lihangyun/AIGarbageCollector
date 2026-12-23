"""通用工具函数：路径解析、大小格式化、系统打开文件夹、安全边界检查。"""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional


def human_size(num_bytes: int) -> str:
    """将字节数格式化为易读的 KB / MB / GB 字符串。"""
    if num_bytes < 0:
        return "0 B"
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


def format_mtime(timestamp: float) -> str:
    """将 Unix 时间戳格式化为 YYYY-MM-DD HH:MM。"""
    try:
        return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return "未知"


def get_env_dir(env_name: str, fallback: Optional[Path] = None) -> Optional[Path]:
    """安全获取环境变量对应的目录路径。"""
    raw = os.environ.get(env_name)
    if raw:
        return Path(os.path.expandvars(raw)).expanduser()
    return fallback


def is_windows() -> bool:
    return sys.platform == "win32"


def is_reparse_or_symlink(path: Path) -> bool:
    """判断路径是否为符号链接或 Windows 目录联接 (reparse point)。"""
    try:
        if path.is_symlink():
            return True
        if is_windows():
            st = os.lstat(path)
            # FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
            attrs = getattr(st, "st_file_attributes", 0)
            return bool(attrs & 0x0400)
    except OSError:
        return True
    return False


def is_dangerous_root(path: Path) -> bool:
    """阻止对盘符根目录、系统目录、用户主目录本身进行清理。"""
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        return True

    # 盘符根目录或 /
    if resolved == resolved.parent:
        return True

    home = Path.home().resolve(strict=False)
    protected_exact = {
        home,
        home / "Desktop",
        home / "Documents",
        home / "Downloads",
        home / "Pictures",
        home / "Videos",
        home / "Music",
    }
    if resolved in protected_exact:
        return True

    if is_windows():
        for env_key in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            val = os.environ.get(env_key)
            if val:
                p = Path(val).resolve(strict=False)
                if resolved == p:
                    return True

    return False


def is_within_roots(path: Path, allowed_roots: Iterable[Path]) -> bool:
    """检查目标路径（realpath）是否严格位于允许的根目录之一内部。"""
    try:
        target = path.resolve(strict=False)
    except OSError:
        return False

    if is_dangerous_root(target):
        return False

    target_str = os.path.normcase(str(target))
    for root in allowed_roots:
        try:
            root_resolved = root.resolve(strict=False)
        except OSError:
            continue
        root_str = os.path.normcase(str(root_resolved))
        try:
            common = os.path.commonpath([target_str, root_str])
        except ValueError:
            # Windows 上不同盘符
            continue
        if common == root_str and target_str != root_str:
            return True
    return False


def open_in_file_manager(path: Path) -> bool:
    """在系统文件管理器中打开文件所在目录并尽量选中该文件。"""
    target = path if path.exists() else path.parent
    if not target.exists():
        return False

    try:
        if is_windows():
            if target.is_file():
                subprocess.Popen(["explorer", "/select,", str(target)])
            else:
                os.startfile(str(target))  # type: ignore[attr-defined]
            return True
        if sys.platform == "darwin":
            if target.is_file():
                subprocess.Popen(["open", "-R", str(target)])
            else:
                subprocess.Popen(["open", str(target)])
            return True
        folder = target if target.is_dir() else target.parent
        subprocess.Popen(["xdg-open", str(folder)])
        return True
    except Exception:
        return False


def unique_path(dest: Path) -> Path:
    """如果目标路径已存在，自动追加时间戳/序号避免覆盖。"""
    if not dest.exists():
        return dest
    stem = dest.stem
    suffix = dest.suffix
    parent = dest.parent
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    candidate = parent / f"{stem}_restored_{stamp}{suffix}"
    idx = 1
    while candidate.exists():
        candidate = parent / f"{stem}_restored_{stamp}_{idx}{suffix}"
        idx += 1
    return candidate
