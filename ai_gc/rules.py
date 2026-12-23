"""内置 AI 工具、本地模型缓存、包管理缓存与自定义工作区扫描规则。

所有路径均仅做只读安全探测，不存在自动跳过，并严格规避 API Key、认证文件、
settings.json / config.json 与活跃对话数据库。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Tuple

from .config import AppConfig
from .utils import get_env_dir

RISK_SAFE = "安全"
RISK_NOTICE = "注意"
RISK_CAUTION = "谨慎"

RISK_ORDER = {
    RISK_SAFE: 0,
    RISK_NOTICE: 1,
    RISK_CAUTION: 2,
}


@dataclass(frozen=True)
class ScanRule:
    """单条扫描规则定义。"""

    rule_id: str
    category: str
    name: str
    description: str
    risk: str
    target_paths: Tuple[Path, ...]
    mode: str = "children"  # "children" | "dir_as_item" | "workspace" | "recursive_dir_names"
    dir_names: Tuple[str, ...] = field(default_factory=tuple)
    extensions: Tuple[str, ...] = field(default_factory=tuple)
    screenshot_extensions: Tuple[str, ...] = field(default_factory=tuple)
    only_dir_subnames: Tuple[str, ...] = field(default_factory=tuple)
    is_custom: bool = False


def _platform_base_dirs() -> Tuple[Path, Path, Path]:
    """返回 (home, appdata, localappdata)。非 Windows 下优雅回退到常见 XDG/home 目录。"""
    home = Path.home()
    appdata = get_env_dir("APPDATA", home / ".config") or (home / ".config")
    localappdata = get_env_dir("LOCALAPPDATA", home / ".cache") or (home / ".cache")
    return home, appdata, localappdata


def _dedupe_paths(paths: List[Path]) -> Tuple[Path, ...]:
    seen = set()
    result: List[Path] = []
    for p in paths:
        key = os.path.normcase(str(p))
        if key not in seen:
            seen.add(key)
            result.append(p)
    return tuple(result)


def build_builtin_rules(config: AppConfig) -> List[ScanRule]:
    """构建内置扫描规则与用户自定义工作区规则。"""
    home, appdata, localappdata = _platform_base_dirs()
    temp_dir = get_env_dir("TEMP") or get_env_dir("TMP") or Path(os.path.join(str(home), "AppData", "Local", "Temp"))
    xdg_cache = get_env_dir("XDG_CACHE_HOME", home / ".cache") or (home / ".cache")

    cat_agent = "AI 编程/Agent 缓存"
    cat_model = "本地 AI 与模型缓存"
    cat_pkg = "包管理与构建缓存"
    cat_browser = "无头浏览器缓存"
    cat_workspace = "自定义 AI 工作区"

    rules: List[ScanRule] = [
        # --- AI 编程 / Agent 工具 ---
        ScanRule(
            rule_id="claude_code_cache",
            category=cat_agent,
            name="Claude Code 临时日志与缓存",
            description="仅扫描 logs/cache/tmp/debug/shell-snapshots/todos-bak 等子目录，跳过凭证与 settings.json",
            risk=RISK_SAFE,
            target_paths=_dedupe_paths([
                home / ".claude" / "logs",
                home / ".claude" / "cache",
                home / ".claude" / "tmp",
                home / ".claude" / "debug",
                home / ".claude" / "file-history",
                home / ".claude" / "shell-snapshots",
                appdata / "Claude" / "logs",
                appdata / "Claude" / "Cache",
                appdata / "Claude" / "Code Cache",
                appdata / "Claude" / "GPUCache",
                appdata / "Claude" / "Crashpad",
                localappdata / "Claude" / "cache",
            ]),
            mode="children",
        ),
        ScanRule(
            rule_id="codex_cache",
            category=cat_agent,
            name="OpenAI Codex CLI 日志与临时产物",
            description="仅扫描 ~/.codex 下的 log/logs/tmp/cache 与旧会话快照",
            risk=RISK_NOTICE,
            target_paths=_dedupe_paths([
                home / ".codex" / "log",
                home / ".codex" / "logs",
                home / ".codex" / "tmp",
                home / ".codex" / "cache",
                home / ".codex" / "archived_sessions",
            ]),
            mode="children",
        ),
        ScanRule(
            rule_id="cursor_cache",
            category=cat_agent,
            name="Cursor 缓存与崩溃转储",
            description="跳过 User/settings.json 与 state.vscdb，仅扫描 Cache/logs/Crashpad/CachedData",
            risk=RISK_SAFE,
            target_paths=_dedupe_paths([
                appdata / "Cursor" / "Cache",
                appdata / "Cursor" / "CachedData",
                appdata / "Cursor" / "Code Cache",
                appdata / "Cursor" / "GPUCache",
                appdata / "Cursor" / "logs",
                appdata / "Cursor" / "Crashpad",
                appdata / "Cursor" / "CachedExtensionVSIXs",
                home / ".cursor" / "logs",
                home / ".cursor" / "cache",
            ]),
            mode="children",
        ),
        ScanRule(
            rule_id="windsurf_cache",
            category=cat_agent,
            name="Windsurf / Codeium 缓存与日志",
            description="跳过配置与认证信息，仅清理浏览器缓存、日志与崩溃报告",
            risk=RISK_SAFE,
            target_paths=_dedupe_paths([
                appdata / "Windsurf" / "Cache",
                appdata / "Windsurf" / "CachedData",
                appdata / "Windsurf" / "Code Cache",
                appdata / "Windsurf" / "GPUCache",
                appdata / "Windsurf" / "logs",
                appdata / "Windsurf" / "Crashpad",
                home / ".codeium" / "windsurf" / "logs",
                home / ".codeium" / "windsurf" / "cache",
                home / ".codeium" / "logs",
            ]),
            mode="children",
        ),
        ScanRule(
            rule_id="cline_continue_aider",
            category=cat_agent,
            name="Cline / Continue / Aider 临时缓存",
            description="仅扫描 Cline 任务日志/截图临时目录、Continue index/cache、Aider cache",
            risk=RISK_NOTICE,
            target_paths=_dedupe_paths([
                appdata / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "cache",
                appdata / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline" / "cache",
                home / ".continue" / "logs",
                home / ".continue" / "cache",
                home / ".continue" / "index",
                home / ".aider" / "caches",
                home / ".aider.tags.cache.v3",
                home / ".aider.tags.cache.v4",
            ]),
            mode="children",
        ),
        ScanRule(
            rule_id="gemini_antigravity_cache",
            category=cat_agent,
            name="Gemini CLI / Antigravity 临时缓存与日志",
            description="仅扫描 tmp/cache/logs/screenshots 子目录，跳过 oauth/认证/设置 JSON",
            risk=RISK_SAFE,
            target_paths=_dedupe_paths([
                home / ".gemini" / "tmp",
                home / ".gemini" / "cache",
                home / ".gemini" / "logs",
                home / ".gemini" / "antigravity" / "cache",
                home / ".gemini" / "antigravity" / "logs",
                home / ".gemini" / "antigravity" / "tmp",
                home / ".antigravity" / "cache",
                home / ".antigravity" / "logs",
                home / ".antigravity" / "tmp",
                appdata / "Antigravity" / "Cache",
                appdata / "Antigravity" / "Code Cache",
                appdata / "Antigravity" / "GPUCache",
                appdata / "Antigravity" / "logs",
                appdata / "Antigravity" / "Crashpad",
            ]),
            mode="children",
        ),
        ScanRule(
            rule_id="system_ai_temp",
            category=cat_agent,
            name="系统 Temp 中的 AI 临时文件",
            description="扫描系统临时目录下的 .tmp / .part / .log / 崩溃转储等文件",
            risk=RISK_SAFE,
            target_paths=_dedupe_paths([temp_dir]) if temp_dir else (),
            mode="children",
            extensions=(".tmp", ".dmp", ".log"),
        ),
        # --- 本地 AI 与模型缓存 ---
        ScanRule(
            rule_id="huggingface_cache",
            category=cat_model,
            name="HuggingFace 本地模型与数据集缓存",
            description="清理后重新下载可能耗时较长，请谨慎勾选（不会删除 token 文件）",
            risk=RISK_CAUTION,
            target_paths=_dedupe_paths([
                get_env_dir("HF_HUB_CACHE", xdg_cache / "huggingface" / "hub") or (xdg_cache / "huggingface" / "hub"),
                xdg_cache / "huggingface" / "datasets",
                xdg_cache / "huggingface" / "xet",
                home / ".cache" / "huggingface" / "hub",
            ]),
            mode="children",
        ),
        ScanRule(
            rule_id="torch_transformers_cache",
            category=cat_model,
            name="PyTorch / Whisper / Sentence-Transformers 缓存",
            description="大体积本地推理缓存，清理后下次使用会重新拉取",
            risk=RISK_CAUTION,
            target_paths=_dedupe_paths([
                xdg_cache / "torch" / "hub",
                xdg_cache / "whisper",
                xdg_cache / "sentence_transformers",
                xdg_cache / "modelscope",
            ]),
            mode="children",
        ),
        # --- 包管理与构建缓存 ---
        ScanRule(
            rule_id="pip_uv_cache",
            category=cat_pkg,
            name="pip / uv 临时下载缓存",
            description="Python 包下载缓存，清理后安全，仅在重装包时重新下载",
            risk=RISK_SAFE,
            target_paths=_dedupe_paths([
                localappdata / "pip" / "Cache",
                xdg_cache / "pip",
                localappdata / "uv" / "cache",
                xdg_cache / "uv",
            ]),
            mode="children",
        ),
        ScanRule(
            rule_id="npm_pnpm_cache",
            category=cat_pkg,
            name="npm / pnpm 临时缓存",
            description="Node 包管理缓存目录（仅 _cacache / cache），不影响已安装 node_modules",
            risk=RISK_SAFE,
            target_paths=_dedupe_paths([
                localappdata / "npm-cache",
                appdata / "npm-cache",
                home / ".npm" / "_cacache",
                home / ".npm" / "_logs",
                localappdata / "pnpm" / "store",
                localappdata / "pnpm-cache",
                xdg_cache / "pnpm",
            ]),
            mode="children",
        ),
        # --- 无头浏览器缓存 ---
        ScanRule(
            rule_id="playwright_puppeteer_cache",
            category=cat_browser,
            name="Playwright / Puppeteer 浏览器缓存",
            description="AI 自动化/网页 Agent 下载的无头浏览器二进制缓存，清理后体积较大需按需重下",
            risk=RISK_CAUTION,
            target_paths=_dedupe_paths([
                localappdata / "ms-playwright",
                xdg_cache / "ms-playwright",
                home / ".cache" / "ms-playwright",
                home / ".cache" / "puppeteer",
                localappdata / "puppeteer",
            ]),
            mode="children",
        ),
    ]

    # --- 用户自定义“AI 任务工作区” ---
    for idx, ws in enumerate(config.custom_workspaces):
        ws_path = Path(os.path.expandvars(ws)).expanduser()
        rules.append(
            ScanRule(
                rule_id=f"custom_workspace_{idx}",
                category=cat_workspace,
                name=f"工作区: {ws_path.name or str(ws_path)}",
                description=f"扫描 {ws_path} 下的临时文件、__pycache__/.pytest_cache 与超期截图/导出",
                risk=RISK_NOTICE,
                target_paths=(ws_path,),
                mode="workspace",
                dir_names=tuple(d.lower() for d in config.workspace_dir_patterns),
                extensions=tuple(e.lower() for e in config.workspace_extensions),
                screenshot_extensions=(
                    tuple(e.lower() for e in config.screenshot_extensions)
                    if config.scan_workspace_screenshots
                    else ()
                ),
                is_custom=True,
            )
        )

    return rules
