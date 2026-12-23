"""核心逻辑与安全边界单元测试（不依赖 Windows 回收站，跨平台可运行）。"""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

from ai_gc.cleaner import (
    MODE_PERMANENT,
    MODE_QUARANTINE,
    clean_items,
    list_quarantine_records,
    purge_quarantine_record,
    restore_batch,
    restore_record,
)
from ai_gc.config import AppConfig, load_config, save_config
from ai_gc.rules import RISK_NOTICE, RISK_SAFE, ScanRule
from ai_gc.scanner import ScanItem, matches_whitelist, scan_all
from ai_gc.utils import is_dangerous_root, is_within_roots


def _set_old_mtime(path: Path, days_ago: int = 15) -> None:
    ts = time.time() - days_ago * 86400
    os.utime(path, (ts, ts))


class TestAIGarbageCollectorCore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aigc_test_")
        self.base = Path(self._tmp.name)
        self.workspace = self.base / "workspace"
        self.workspace.mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.quarantine = self.base / "quarantine"
        self.cfg_dir = self.base / "cfg"
        self.config = AppConfig(custom_workspaces=[str(self.workspace)])

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_config_roundtrip(self) -> None:
        self.config.custom_workspaces = [str(self.workspace)]
        self.config.default_min_age_days = 14
        save_config(self.config, self.cfg_dir)
        loaded = load_config(self.cfg_dir)
        self.assertEqual(loaded.custom_workspaces, [str(self.workspace)])
        self.assertEqual(loaded.default_min_age_days, 14)
        self.assertIn(".env", loaded.whitelist_patterns)

    def test_whitelist_protects_sensitive_files(self) -> None:
        self.assertTrue(matches_whitelist(Path(".env"), self.config.whitelist_patterns))
        self.assertTrue(matches_whitelist(Path(".env.local"), self.config.whitelist_patterns))
        self.assertTrue(matches_whitelist(Path("openai_api_key.txt"), self.config.whitelist_patterns))
        self.assertTrue(matches_whitelist(Path("credentials.json"), self.config.whitelist_patterns))
        self.assertTrue(matches_whitelist(Path("settings.json"), self.config.whitelist_patterns))
        self.assertTrue(matches_whitelist(Path("chat.db-wal"), self.config.whitelist_patterns))
        self.assertTrue(matches_whitelist(Path("running.lock"), self.config.whitelist_patterns))
        self.assertFalse(matches_whitelist(Path("debug_output.log"), self.config.whitelist_patterns))
        self.assertFalse(matches_whitelist(Path("temp_script.tmp"), self.config.whitelist_patterns))

    def test_boundary_protection(self) -> None:
        target_in = self.workspace / "a.tmp"
        target_in.write_text("x", encoding="utf-8")
        target_out = self.outside / "important.tmp"
        target_out.write_text("keep", encoding="utf-8")

        self.assertTrue(is_within_roots(target_in, [self.workspace]))
        self.assertFalse(is_within_roots(target_out, [self.workspace]))
        self.assertFalse(is_within_roots(self.workspace, [self.workspace]))
        self.assertTrue(is_dangerous_root(Path.home()))

    def test_scan_workspace_skips_protected_and_recent(self) -> None:
        # 旧临时文件 -> 应扫描到
        old_log = self.workspace / "old.log"
        old_log.write_text("log data", encoding="utf-8")
        _set_old_mtime(old_log, 20)

        # 新临时文件 -> 7天筛选应跳过
        new_log = self.workspace / "new.log"
        new_log.write_text("fresh", encoding="utf-8")

        # 旧白名单文件 -> 必须跳过
        secret_file = self.workspace / "my_secret.log"
        secret_file.write_text("top-secret", encoding="utf-8")
        _set_old_mtime(secret_file, 20)

        # 含白名单文件的临时目录 -> 绝不整目录删除
        logs_dir = self.workspace / "logs"
        logs_dir.mkdir()
        inner_safe = logs_dir / "old_run.log"
        inner_safe.write_text("ok to clean", encoding="utf-8")
        _set_old_mtime(inner_safe, 20)
        inner_env = logs_dir / ".env"
        inner_env.write_text("KEY=123", encoding="utf-8")
        _set_old_mtime(inner_env, 20)
        _set_old_mtime(logs_dir, 20)

        # 纯干净的 __pycache__ -> 可整目录命中
        pycache = self.workspace / "__pycache__"
        pycache.mkdir()
        pyc = pycache / "demo.pyc"
        pyc.write_bytes(b"123456")
        _set_old_mtime(pyc, 20)
        _set_old_mtime(pycache, 20)

        rule = ScanRule(
            rule_id="test_ws",
            category="自定义 AI 工作区",
            name="测试工作区",
            description="测试",
            risk=RISK_NOTICE,
            target_paths=(self.workspace,),
            mode="workspace",
            dir_names=("__pycache__", "logs"),
            extensions=(".log", ".tmp"),
            screenshot_extensions=(".png",),
        )

        summary = scan_all(self.config, min_age_days=7, rules=[rule])
        found_paths = {item.path.resolve() for item in summary.items}

        self.assertIn(old_log.resolve(), found_paths)
        self.assertIn(pycache.resolve(), found_paths)
        self.assertIn(inner_safe.resolve(), found_paths)
        self.assertNotIn(new_log.resolve(), found_paths)
        self.assertNotIn(secret_file.resolve(), found_paths)
        self.assertNotIn(logs_dir.resolve(), found_paths)
        self.assertNotIn(inner_env.resolve(), found_paths)

    def test_cleaner_refuses_outside_and_whitelist(self) -> None:
        outside_file = self.outside / "do_not_touch.log"
        outside_file.write_text("keep", encoding="utf-8")
        secret_in = self.workspace / "api_key.log"
        secret_in.write_text("keep", encoding="utf-8")

        fake_outside_item = ScanItem(
            item_id="x1",
            rule_id="r",
            category="test",
            rule_name="test",
            path=outside_file,
            root_path=self.workspace,  # 故意错配根目录验证越界拦截
            is_dir=False,
            size_bytes=4,
            file_count=1,
            mtime=time.time() - 86400 * 10,
            risk=RISK_SAFE,
        )
        fake_secret_item = ScanItem(
            item_id="x2",
            rule_id="r",
            category="test",
            rule_name="test",
            path=secret_in,
            root_path=self.workspace,
            is_dir=False,
            size_bytes=4,
            file_count=1,
            mtime=time.time() - 86400 * 10,
            risk=RISK_SAFE,
        )

        report = clean_items(
            [fake_outside_item, fake_secret_item],
            self.config,
            mode=MODE_QUARANTINE,
            quarantine_dir=self.quarantine,
        )
        self.assertEqual(report.cleaned_items, 0)
        self.assertEqual(report.skipped_protected, 2)
        self.assertTrue(outside_file.exists())
        self.assertTrue(secret_in.exists())

    def test_permanent_delete_requires_confirmation(self) -> None:
        f = self.workspace / "a.tmp"
        f.write_text("abc", encoding="utf-8")
        item = ScanItem(
            item_id="p1",
            rule_id="r",
            category="test",
            rule_name="test",
            path=f,
            root_path=self.workspace,
            is_dir=False,
            size_bytes=3,
            file_count=1,
            mtime=time.time() - 86400 * 10,
            risk=RISK_SAFE,
        )
        with self.assertRaises(PermissionError):
            clean_items([item], self.config, mode=MODE_PERMANENT, confirm_permanent=False)
        self.assertTrue(f.exists())

    def test_quarantine_and_restore_roundtrip(self) -> None:
        f1 = self.workspace / "cache1.tmp"
        f1.write_text("hello", encoding="utf-8")
        f2 = self.workspace / "cache2.log"
        f2.write_text("world!", encoding="utf-8")

        items = [
            ScanItem("i1", "r", "c", "n", f1, self.workspace, False, 5, 1, time.time() - 86400 * 10, RISK_SAFE),
            ScanItem("i2", "r", "c", "n", f2, self.workspace, False, 6, 1, time.time() - 86400 * 10, RISK_SAFE),
        ]
        report = clean_items(items, self.config, mode=MODE_QUARANTINE, quarantine_dir=self.quarantine)
        self.assertEqual(report.cleaned_items, 2)
        self.assertEqual(report.freed_bytes, 11)
        self.assertFalse(f1.exists())
        self.assertFalse(f2.exists())

        records = list_quarantine_records(self.quarantine)
        self.assertEqual(len(records), 2)

        # 单条还原
        ok, _ = restore_record(self.quarantine, records[0].record_id)
        self.assertTrue(ok)
        self.assertTrue(Path(records[0].original_path).exists())

        # 按批次还原剩余项
        count, errs = restore_batch(self.quarantine, report.batch_id)
        self.assertEqual(count, 1)
        self.assertEqual(errs, [])
        self.assertTrue(f1.exists())
        self.assertTrue(f2.exists())
        self.assertEqual(len(list_quarantine_records(self.quarantine)), 0)

    def test_purge_quarantine_record(self) -> None:
        f = self.workspace / "temp.tmp"
        f.write_text("bye", encoding="utf-8")
        item = ScanItem("i1", "r", "c", "n", f, self.workspace, False, 3, 1, time.time() - 86400 * 10, RISK_SAFE)
        clean_items([item], self.config, mode=MODE_QUARANTINE, quarantine_dir=self.quarantine)
        recs = list_quarantine_records(self.quarantine)
        self.assertEqual(len(recs), 1)
        ok, _ = purge_quarantine_record(self.quarantine, recs[0].record_id)
        self.assertTrue(ok)
        self.assertEqual(len(list_quarantine_records(self.quarantine)), 0)

    def test_symlink_is_skipped(self) -> None:
        outside_target = self.outside / "real.log"
        outside_target.write_text("keep", encoding="utf-8")
        link_path = self.workspace / "evil_link.log"
        try:
            os.symlink(outside_target, link_path)
        except OSError:
            self.skipTest("当前环境不支持创建符号链接")

        rule = ScanRule(
            rule_id="sym_test",
            category="自定义 AI 工作区",
            name="符号链接测试",
            description="测试",
            risk=RISK_SAFE,
            target_paths=(self.workspace,),
            mode="workspace",
            extensions=(".log",),
        )
        summary = scan_all(self.config, min_age_days=0, rules=[rule])
        self.assertEqual(len(summary.items), 0)
        self.assertTrue(outside_target.exists())


if __name__ == "__main__":
    unittest.main()
