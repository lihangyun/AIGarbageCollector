"""AIGarbageCollector 启动入口。"""

from __future__ import annotations

import argparse
import sys

from ai_gc import __app_name__, __version__


def main() -> int:
    parser = argparse.ArgumentParser(
        prog=__app_name__,
        description="轻量、安全的 Windows AI 垃圾回收与中间产物清理工具",
    )
    parser.add_argument("--version", action="store_true", help="显示版本号")
    parser.add_argument("--scan-only", action="store_true", help="以只读命令行模式执行扫描并打印结果")
    parser.add_argument("--days", type=int, default=7, help="仅扫描超过 N 天未修改（0 表示全部）")
    args = parser.parse_args()

    if args.version:
        print(f"{__app_name__} v{__version__}")
        return 0

    if args.scan_only:
        from ai_gc.config import load_config
        from ai_gc.scanner import scan_all
        from ai_gc.utils import human_size

        cfg = load_config()
        summary = scan_all(cfg, min_age_days=args.days)
        print(f"扫描完成：发现 {len(summary.items)} 项，总计 {human_size(summary.total_bytes)}")
        for item in summary.items[:50]:
            print(f"[{item.risk}] {human_size(item.size_bytes):>10} | {item.category} | {item.path}")
        if len(summary.items) > 50:
            print(f"... 其余 {len(summary.items) - 50} 项未展开")
        return 0

    from ai_gc.gui import run_gui

    run_gui()
    return 0


if __name__ == "__main__":
    sys.exit(main())
