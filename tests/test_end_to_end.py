"""端到端：review 产出凭证 -> 独立 checker 复算 -> 篡改检测 -> 确定性。"""

import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

from wlcore.review import review_files, write_manifest

ROOT = Path(__file__).resolve().parent.parent
OLD = ROOT / "examples" / "policy_old.json"
NEW = ROOT / "examples" / "policy_new.json"
CHECKER = ROOT / "checker.py"


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = ROOT / "tests" / "_tmp_manifest.json"
        self.manifest = review_files(OLD, NEW, 6)
        write_manifest(self.manifest, self.tmp)

    def tearDown(self):
        if self.tmp.exists():
            self.tmp.unlink()

    def test_manifest_basic_fields(self):
        m = self.manifest
        self.assertEqual(m.schema, "wl-diff-review/v1")
        self.assertEqual(
            int(m.unexpected_allow_count),
            sum(int(e.size) for e in m.cover),
        )
        rendered = [e.mask for e in m.cover]
        self.assertEqual(rendered, sorted(rendered, key=lambda s: (-s.count("x"), s)))

    def test_checker_subprocess_accepts(self):
        proc = subprocess.run(
            [sys.executable, str(CHECKER), "--old", str(OLD),
             "--new", str(NEW), "--manifest", str(self.tmp)],
            capture_output=True, text=True, cwd=ROOT,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("复核通过", proc.stdout)

    def test_checker_detects_tampered_count(self):
        data = json.loads(self.tmp.read_text(encoding="utf-8"))
        tampered = copy.deepcopy(data)
        tampered["unexpected_allow_count"] = str(
            int(tampered["unexpected_allow_count"]) + 1
        )
        bad = self.tmp.with_name("_tmp_bad.json")
        bad.write_text(json.dumps(tampered), encoding="utf-8")
        try:
            proc = subprocess.run(
                [sys.executable, str(CHECKER), "--old", str(OLD),
                 "--new", str(NEW), "--manifest", str(bad)],
                capture_output=True, text=True, cwd=ROOT,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("复核失败", proc.stdout)
        finally:
            bad.unlink()

    def test_checker_detects_tampered_cover(self):
        data = json.loads(self.tmp.read_text(encoding="utf-8"))
        tampered = copy.deepcopy(data)
        if tampered["cover"]:
            # 把某块的一个固定位改成不关心，扩大其覆盖范围
            mask = tampered["cover"][0]["mask"]
            tampered["cover"][0]["mask"] = "x" + mask[1:]
            tampered["cover"][0]["size"] = str(
                int(tampered["cover"][0]["size"]) * 2
            )
        bad = self.tmp.with_name("_tmp_bad2.json")
        bad.write_text(json.dumps(tampered), encoding="utf-8")
        try:
            proc = subprocess.run(
                [sys.executable, str(CHECKER), "--old", str(OLD),
                 "--new", str(NEW), "--manifest", str(bad)],
                capture_output=True, text=True, cwd=ROOT,
            )
            self.assertEqual(proc.returncode, 1)
        finally:
            bad.unlink()

    def test_deterministic_output(self):
        again = review_files(OLD, NEW, 6)
        self.assertEqual(
            [e.mask for e in self.manifest.cover],
            [e.mask for e in again.cover],
        )
        self.assertEqual(self.manifest.sha256, again.sha256)

    def test_empty_diff(self):
        m = review_files(OLD, OLD, 6)
        self.assertEqual(int(m.unexpected_allow_count), 0)
        self.assertEqual(m.cover, [])
        out = ROOT / "tests" / "_tmp_same.json"
        write_manifest(m, out)
        try:
            proc = subprocess.run(
                [sys.executable, str(CHECKER), "--old", str(OLD),
                 "--new", str(OLD), "--manifest", str(out)],
                capture_output=True, text=True, cwd=ROOT,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        finally:
            out.unlink()


if __name__ == "__main__":
    unittest.main()
