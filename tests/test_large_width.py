"""大位宽路径（greedy 覆盖）的语义验证与性能边界。

位宽 12 仍可枚举 4096 个点，用来验证超过 EXACT_LIMIT_WIDTH 后切换的
确定性贪心覆盖在语义上仍然精确；位宽 64/256 则只做符号运算，不枚举。
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

from wlcore.bdd import BDD
from wlcore.cover import EXACT_LIMIT_WIDTH, greedy_disjoint_cover, validate_cover
from wlcore.cubes import Cube
from wlcore.policy import Rule, build_allow_set, naive_allow
from wlcore.review import review_files, write_manifest

ROOT = Path(__file__).resolve().parent.parent


class GreedyPathSemantics(unittest.TestCase):
    def test_width12_greedy_cover_matches_enumeration(self):
        self.assertGreater(12, EXACT_LIMIT_WIDTH)
        width = 12
        old = [
            Rule(Cube.parse("10xxxxxxxxxx", width), "allow", 10),
            Rule(Cube.parse("1011xxxxxxxx", width), "deny", 20),
        ]
        new = old + [
            Rule(Cube.parse("0110xxxxxxxx", width), "allow", 10),
            Rule(Cube.parse("01101xxxxxxx", width), "deny", 10),
        ]
        bdd = BDD(width)
        old_root = build_allow_set(bdd, old)
        new_root = build_allow_set(bdd, new)
        diff = bdd.diff(new_root, old_root)

        cover = greedy_disjoint_cover(bdd, diff)
        validate_cover(cover, bdd, diff)

        expected = {
            a
            for a in range(1 << width)
            if naive_allow(new, width, a) and not naive_allow(old, width, a)
        }
        covered = set()
        for cube in cover:
            for a in range(1 << width):
                if (a & cube.fixed) == (cube.value & cube.fixed):
                    covered.add(a)
        self.assertEqual(covered, expected)
        self.assertEqual(sum(c.size() for c in cover), len(expected))

        # 确定性：同样输入两次结果逐块相同
        again = greedy_disjoint_cover(bdd, diff)
        self.assertEqual([c.render() for c in cover], [c.render() for c in again])

    def test_width64_end_to_end_with_checker(self):
        width = 64
        old_path = ROOT / "tests" / "_old64.json"
        new_path = ROOT / "tests" / "_new64.json"
        manifest_path = ROOT / "tests" / "_manifest64.json"
        old_doc = {
            "width": width,
            "rules": [
                {"mask": "1" + "x" * (width - 1), "action": "allow", "priority": 1},
                {"deny": "1" + "0" * (width - 1), "priority": 5},
            ],
        }
        new_doc = {
            "width": width,
            "rules": old_doc["rules"]
            + [
                {"mask": "01" + "x" * (width - 2), "action": "allow", "priority": 1},
            ],
        }
        old_path.write_text(json.dumps(old_doc), encoding="utf-8")
        new_path.write_text(json.dumps(new_doc), encoding="utf-8")
        try:
            manifest = review_files(old_path, new_path, width)
            write_manifest(manifest, manifest_path)
            # 新增区域 01xxxx... 共 2^(width-2) 个标识，单块即可表示
            self.assertEqual(int(manifest.unexpected_allow_count), 1 << (width - 2))
            self.assertEqual(manifest.cover_mode, "greedy")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "checker.py"),
                 "--old", str(old_path), "--new", str(new_path),
                 "--manifest", str(manifest_path)],
                capture_output=True, text=True, cwd=ROOT,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("复核通过", proc.stdout)
        finally:
            for p in (old_path, new_path, manifest_path):
                if p.exists():
                    p.unlink()


if __name__ == "__main__":
    unittest.main()
