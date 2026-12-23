"""配置与 JSON 持久化模块：白名单、自定义 AI 工作区、清理偏好设置。"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List

DEFAULT_APP_DIR = Path.home() / ".ai_garbage_collector"

# 默认强保护白名单（大小写不敏感通配符匹配）
DEFAULT_WHITELIST_PATTERNS: List[str] = [
    ".env",
    ".env.*",
    "*secret*",
    "*credential*",
    "*api_key*",
    "*apikey*",
    "*access_token*",
    "*refresh_token*",
    "*.key",
    "*.pem",
    "*.pfx",
    "*.p12",
    "auth.json",
    "credentials.json",
    "settings.json",
    "config.json",
    "mcp.json",
    "claude_desktop_config.json",
    "id_rsa*",
    "id_ed25519*",
    "*.lock",
    "*.pid",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite",
    "*.sqlite3",
    "*.sqlite-wal",
    "*.sqlite-shm",
    "*.vscdb",
    "*.vscdb-journal",
]

# 自定义 AI 任务工作区默认扫描的临时文件扩展名
DEFAULT_WORKSPACE_EXTENSIONS: List[str] = [
    ".tmp",
    ".temp",
    ".part",
    ".crdownload",
    ".log",
    ".bak",
    ".old",
    ".dump",
    ".dmp",
]

# 自定义 AI 任务工作区默认扫描的超期导出/截图扩展名
DEFAULT_SCREENSHOT_EXTENSIONS: List[str] = [
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".bmp",
]

# 自定义 AI 任务工作区默认匹配的临时/产物目录名（大小写不敏感）
DEFAULT_WORKSPACE_DIR_PATTERNS: List[str] = [
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "screenshots",
    "screenshot",
    "tmp",
    "temp",
    "logs",
    "exports",
    "snapshots",
]

# 允许的预设天数筛选
DAY_FILTER_OPTIONS = [3, 7, 14, 30, 0]  # 0 表示全部


@dataclass
class AppConfig:
    """持久化用户配置。"""

    custom_workspaces: List[str] = field(default_factory=list)
    whitelist_patterns: List[str] = field(
        default_factory=lambda: list(DEFAULT_WHITELIST_PATTERNS)
    )
    workspace_extensions: List[str] = field(
        default_factory=lambda: list(DEFAULT_WORKSPACE_EXTENSIONS)
    )
    screenshot_extensions: List[str] = field(
        default_factory=lambda: list(DEFAULT_SCREENSHOT_EXTENSIONS)
    )
    workspace_dir_patterns: List[str] = field(
        default_factory=lambda: list(DEFAULT_WORKSPACE_DIR_PATTERNS)
    )
    scan_workspace_screenshots: bool = True
    default_min_age_days: int = 7
    default_clean_mode: str = "recycle"  # "recycle" | "quarantine"
    disabled_categories: List[str] = field(default_factory=list)
    quarantine_dir: str = ""

    def resolved_quarantine_dir(self, base_dir: Path = DEFAULT_APP_DIR) -> Path:
        if self.quarantine_dir.strip():
            return Path(os.path.expandvars(self.quarantine_dir)).expanduser()
        return base_dir / "quarantine"


def get_config_path(base_dir: Path = DEFAULT_APP_DIR) -> Path:
    return base_dir / "config.json"


def load_config(base_dir: Path = DEFAULT_APP_DIR) -> AppConfig:
    """从 JSON 文件加载配置；不存在或损坏时回退到安全默认值。"""
    path = get_config_path(base_dir)
    if not path.exists():
        return AppConfig()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return AppConfig()
        defaults = AppConfig()
        return AppConfig(
            custom_workspaces=list(raw.get("custom_workspaces", defaults.custom_workspaces)),
            whitelist_patterns=list(raw.get("whitelist_patterns", defaults.whitelist_patterns)),
            workspace_extensions=list(raw.get("workspace_extensions", defaults.workspace_extensions)),
            screenshot_extensions=list(
                raw.get("screenshot_extensions", defaults.screenshot_extensions)
            ),
            workspace_dir_patterns=list(
                raw.get("workspace_dir_patterns", defaults.workspace_dir_patterns)
            ),
            scan_workspace_screenshots=bool(
                raw.get("scan_workspace_screenshots", defaults.scan_workspace_screenshots)
            ),
            default_min_age_days=int(raw.get("default_min_age_days", defaults.default_min_age_days)),
            default_clean_mode=str(raw.get("default_clean_mode", defaults.default_clean_mode)),
            disabled_categories=list(raw.get("disabled_categories", defaults.disabled_categories)),
            quarantine_dir=str(raw.get("quarantine_dir", "")),
        )
    except (OSError, ValueError, TypeError):
        return AppConfig()


def save_config(config: AppConfig, base_dir: Path = DEFAULT_APP_DIR) -> Path:
    """保存配置到 JSON 文件。"""
    base_dir.mkdir(parents=True, exist_ok=True)
    path = get_config_path(base_dir)
    path.write_text(
        json.dumps(asdict(config), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return path
