# AIGarbageCollector（AI 垃圾回收与中间产物清理工具）

轻量、安全、可直接开源的 **Windows 桌面端 AI 缓存与中间产物清理工具**。基于 Python 3.10+ 与标准库 `tkinter` / `ttk` 构建，零冗余重型依赖，支持 **可视化扫描 → 安全分级 → 按天数筛选 → 移入回收站 / 隔离区一键还原**。

## 核心特性

1. **内置常见 AI 工具与缓存预设（全部只读安全探测，不存在自动跳过）**
   - **AI 编程 / Agent 工具**：Claude Code、OpenAI Codex CLI、Cursor、Windsurf / Codeium、Cline / Roo Cline、Continue、Aider、Gemini CLI、Antigravity 等常见路径下的临时日志、缓存、崩溃转储与旧会话快照（明确跳过 API Key、认证文件、`settings.json` / `config.json` 与活跃对话数据库）。
   - **本地 AI 与模型缓存**：HuggingFace（`hub` / `datasets` / `xet`）、PyTorch / Whisper / Sentence-Transformers / ModelScope。
   - **包管理与无头浏览器缓存**：pip、uv、npm、pnpm 临时缓存，以及 Playwright / Puppeteer 浏览器缓存。
   - **自定义 AI 任务工作区**：支持添加你自己的 AI 任务/对话产物目录，扫描其中的临时文件（`.tmp`、`.part`、`.log`、`.bak` 等）、`__pycache__` / `.pytest_cache` 与超期截图/导出文件。

2. **安全分级与多重保护（绝不盲删）**
   - 每条结果均标注：**风险等级**（`安全` / `注意` / `谨慎`）、类别、大小、文件数量、最后修改时间与具体路径；默认仅预选 `安全` 项。
   - 支持 **“仅扫描/清理超过 N 天未修改”**（默认 7 天，可选 3 / 7 / 14 / 30 / 全部）。
   - **白名单强保护**：默认排除 `.env`、`.env.*`、密钥/凭证/Token、`settings.json`、`config.json`、锁文件（`*.lock`/`*.pid`）与数据库文件（`*.db`/`*.sqlite*`/`*.vscdb*`）；目录内只要包含白名单文件，绝不整目录删除。
   - **边界与符号链接防护**：自动跳过符号链接/目录联接、盘符根目录与用户主目录，并在清理前再次校验路径边界。

3. **可逆清理机制**
   - **移入 Windows 回收站（默认推荐）**：优先使用 `send2trash`，未安装时自动回退到标准 Win32 `SHFileOperationW` API。
   - **移入隔离区（可一键还原）**：将清理项移动到本地隔离区 `~/.ai_garbage_collector/quarantine/` 并记录 `manifest.json`，支持单条或按批次一键还原（若原位置已有同名文件会自动重命名避免覆盖）。
   - **永久删除**：仅在用户显式勾选并通过两次弹窗确认后才执行。

4. **极简中文桌面界面**
   - 一键扫描、按风险/类别快捷全选、右键打开所在文件夹或加入白名单、自定义工作区与白名单 JSON 持久化（`~/.ai_garbage_collector/config.json`）。

---

## 设计方案 / 架构说明

### 1. 项目背景与设计原则

AI 对话、编程 Agent、自动化浏览器任务与本地推理工作流会在用户磁盘上持续堆积大量日志、崩溃转储、截图、临时脚本、旧会话快照与包/模型缓存。传统系统清理器难以区分哪些文件是“可安全回收的 AI 中间产物”，哪些是“凭证、配置或活跃会话数据库”。

本工具遵循四项核心原则：
- **安全优先**：扫描阶段全程只读探测，绝不主动修改任何文件；所有规则均明确避开 API Key、认证文件、设置 JSON 与活跃数据库。
- **默认可逆**：默认清理模式为 **移入 Windows 回收站**，并内置 **隔离区（带元数据清单与一键还原）**；永久删除必须显式勾选并通过二次弹窗确认。
- **零盲删**：不按“猜目录名”随意扫全盘；每项结果均展示类别、路径、体积、文件数、最后修改时间与风险等级，且默认仅预选 `安全` 项。
- **轻量可审计**：核心逻辑仅依赖 Python 标准库（`send2trash` 为可选依赖，Windows 上有 Win32 `SHFileOperationW` 原生兜底），无后台常驻服务或隐藏联网行为。

### 2. 整体架构与模块职责

```text
main.py (入口: GUI / --scan-only 只读 CLI)
   │
   ├── ai_gc/config.py   ── 配置持久化 (~/.ai_garbage_collector/config.json)
   │                        默认白名单、自定义工作区、扩展名与天数偏好
   │
   ├── ai_gc/rules.py    ── 预设扫描规则定义 (ScanRule)
   │                        AI 工具缓存 / 本地模型缓存 / 包与浏览器缓存 / 自定义工作区
   │
   ├── ai_gc/scanner.py  ── 只读安全扫描引擎
   │                        时间阈值过滤、白名单匹配、符号链接与边界校验、风险分级
   │
   ├── ai_gc/cleaner.py  ── 可逆清理引擎
   │                        清理前二次强校验 → 回收站 / 隔离区(+manifest.json) / 二次确认永久删除
   │
   ├── ai_gc/utils.py    ── 基础工具与安全护栏
   │                        is_dangerous_root / is_within_roots / is_reparse_or_symlink / 打开文件夹
   │
   └── ai_gc/gui.py      ── 轻量中文桌面界面 (tkinter / ttk)
                            扫描与清理、隔离区还原、工作区与白名单三个标签页
```

### 3. 扫描目标与风险分级策略

扫描结果分为三个风险等级，界面上以不同配色区分并控制默认勾选行为：

| 风险等级 | 判定标准 | 典型目标 | 默认是否勾选 |
| :--- | :--- | :--- | :---: |
| **安全** | 可随时再生、删除不影响配置或会话的临时缓存与日志 | 编辑器/Agent 的 `Cache`/`Code Cache`/`GPUCache`/`logs`/`Crashpad`、系统 Temp 中 `.tmp/.dmp/.log`、pip/uv/npm/pnpm 缓存 | 是 |
| **注意** | 旧产物或体积异常大的缓存，建议人工扫一眼再清 | 旧会话快照、Cline/Continue/Aider 临时缓存、自定义工作区超期截图/导出、单项 ≥ 500 MB 的缓存自动升档 | 否 |
| **谨慎** | 大体积本地模型或无头浏览器二进制，清理后重新拉取耗时较长 | HuggingFace `hub`/`datasets`/`xet`、PyTorch/Whisper/ModelScope、Playwright/Puppeteer 浏览器缓存 | 否 |

- **时间阈值筛选**：默认仅扫描超过 **7 天** 未修改的条目（可选 `3` / `7` / `14` / `30` / `全部`）；对目录取其内部文件的最新修改时间（`latest_mtime`），避免误删仍在活跃写入的目录。
- **自定义 AI 任务工作区**：用户可添加任意存放 AI 任务或对话产物的文件夹，工具会递归查找临时目录（如 `__pycache__`、`.pytest_cache`、`logs`、`tmp`、`screenshots` 等）以及可配置的临时/导出扩展名（自动跳过 `.git`、`node_modules`、`.venv`/`venv`）。

### 4. 安全边界与防误删机制

本工具在 **扫描阶段** 与 **清理执行前** 均执行双重安全校验：

1. **强白名单保护**
   - 默认保护通配符包括：`.env`、`.env.*`、`*secret*`、`*credential*`、`*api_key*`、`*apikey*`、`*access_token*`、`*refresh_token*`、`*.key`、`*.pem`、`*.pfx`、`*.p12`、`auth.json`、`credentials.json`、`settings.json`、`config.json`、`mcp.json`、`claude_desktop_config.json`、`id_rsa*`、`id_ed25519*`、`*.lock`、`*.pid`、`*.db`/`*.sqlite*`/`*.vscdb*` 等。
   - **目录污染防护**：扫描目录时若发现内部包含任意白名单文件或符号链接，立即禁止整目录删除（在自定义工作区模式下改为安全下钻逐文件排查，跳过受保护文件）。
2. **路径边界与系统根目录保护**
   - `is_dangerous_root()` 明确拦截盘符根目录、系统目录（`SystemRoot`、`ProgramFiles` 等）与用户主目录（`~`、`Desktop`、`Documents`、`Downloads` 等）。
   - `is_within_roots()` 通过 `os.path.commonpath` 对 `resolve()` 后的真实路径进行校验，确保待清理目标严格位于对应规则允许的根目录内部。
3. **符号链接 / 目录联接防护**
   - `is_reparse_or_symlink()` 检测符号链接及 Windows `FILE_ATTRIBUTE_REPARSE_POINT`，不跟随、不删除，避免通过软链接逃逸到目标目录之外。
4. **隔离区元数据与一键还原流程**
   - 每次隔离区清理都会生成唯一批次号 `batch_id`，文件/目录被移动到 `~/.ai_garbage_collector/quarantine/<batch_id>/`，同时将 `record_id`、`batch_id`、`original_path`、`quarantine_path`、体积、文件数、类别、风险等级与时间戳写入 `manifest.json`。
   - 还原时支持 **单条还原** 或 **按批次一键还原**；若原路径已存在同名文件/目录，自动调用 `unique_path()` 追加 `_restored_<timestamp>` 后缀避免覆盖现有数据。
5. **永久删除双确认**
   - API 层强制校验 `confirm_permanent=True`（否则抛出 `PermissionError`）；GUI 层需先手动切换单选框到“永久删除（高危）”，再连续确认两次警告弹窗才会执行。

### 5. 数据流与扩展方式

典型数据流：

```text
加载 config.json ─▶ build_builtin_rules(config) ─▶ scan_all() 只读探测 & 分级
        ▲                                                   │
        │                                                   ▼
  用户调整白名单/工作区 ◀── GUI 交互筛选 / 右键加白名单 ── 展示可清理列表
                                                            │
                                                            ▼
                                     clean_items() 二次强校验 & 执行
                                     (回收站 / 隔离区+manifest / 永久删除)
                                                            │
                                                            ▼
                                          输出清理报告 & 刷新隔离区视图
```

- **新增预设规则**：在 `ai_gc/rules.py` 的 `build_builtin_rules()` 中追加一条 `ScanRule`（指定 `rule_id`、`category`、`name`、`risk`、`target_paths` 与 `mode` 即可）。
- **新增保护/排除规则**：无需改代码，在 GUI 的 **“工作区与白名单”** 标签页每行添加一条通配符并保存（或直接编辑 `~/.ai_garbage_collector/config.json` 中的 `whitelist_patterns`）；也可在扫描列表右键选中任意条目，选择 **“将文件名加入白名单（不再扫描）”**。

### 6. 构建与 CI/CD 设计

- **本地一键构建（`build_exe.bat`）**：依次检测 Python 环境 → 安装 `requirements.txt` → 运行 `python -m unittest discover -s tests -v` → 使用 PyInstaller `--onefile --windowed --name AIGarbageCollector` 编译无控制台单文件 `dist\AIGarbageCollector.exe`。
- **GitHub Actions 自动构建（`.github/workflows/build-windows-exe.yml`）**：
  - 监听 `main` / `master` 分支推送、PR、标签 `v*` 推送与手动 `workflow_dispatch` 触发；
  - 在 `windows-latest` Runner（Python 3.11）上自动执行单元测试、构建单文件 `.exe` 并通过 `actions/upload-artifact@v4` 上传产物 `AIGarbageCollector-Windows-EXE`；
  - 推送形如 `v1.0.0` 的 Tag 时，自动创建 GitHub Release 并附带 `AIGarbageCollector.exe`。

---

## 项目结构

```text
AIGarbageCollector/
├── .github/workflows/
│   └── build-windows-exe.yml   # GitHub Actions 自动测试并编译单文件 .exe
├── ai_gc/
│   ├── __init__.py
│   ├── config.py               # JSON 配置与默认白名单/扩展名
│   ├── rules.py                # 内置 AI 工具与工作区扫描规则
│   ├── scanner.py              # 只读安全扫描引擎
│   ├── cleaner.py              # 回收站 / 隔离区还原 / 二次确认永久删除
│   ├── utils.py                # 格式化、边界检查与打开文件夹
│   └── gui.py                  # tkinter / ttk 中文桌面界面
├── tests/
│   └── test_core.py            # 核心安全与还原逻辑单元测试
├── main.py                     # 程序入口（支持 GUI 与 --scan-only 只读探测）
├── requirements.txt            # 最小依赖清单
├── build_exe.bat               # Windows 一键打包脚本
├── .gitignore
├── LICENSE                     # MIT 开源协议
└── README.md
```

## 快速使用

### 1. 从源码运行（Windows / Linux / macOS）

```bash
git clone <你的仓库地址>
cd AIGarbageCollector
pip install -r requirements.txt
python main.py
```

只读命令行探测预览：

```bash
python main.py --scan-only --days 7
```

### 2. 本地一键打包 Windows 单文件 `.exe`

在 Windows 电脑上安装 Python 3.10+ 后，双击运行项目根目录下的 `build_exe.bat` 即可自动安装依赖、运行测试并生成：

```text
dist\AIGarbageCollector.exe
```

### 3. 运行单元测试

```bash
python -m unittest discover -s tests -v
```

## 免责声明与验证说明

- 本工具为开源工具，遵循 MIT 协议。虽然已内置白名单、路径边界、符号链接跳过、时间筛选与可逆回收站/隔离区机制，但在执行批量清理前仍建议核对列表。
- 开发测试环境为 Linux 沙盒，已通过 Python 语法编译与核心逻辑/安全边界单元测试；**尚未在真实 Windows 桌面环境下实测 GUI 外观与 Win32 回收站接口**，建议首次在 Windows 上先使用“隔离区”模式或小范围条目试运行。
