"""策略语义专项：多重覆盖、同优先级分歧拒绝、显式禁止项、默认封闭。"""

import unittest

from wlcore.bdd import BDD
from wlcore.policy import Rule, build_allow_set, naive_allow
from wlcore.cubes import Cube


def rules(width: int, specs) -> list[Rule]:
    out = []
    for i, (mask, action, priority) in enumerate(specs):
        out.append(
            Rule(mask=Cube.parse(mask, width), action=action,
                 priority=priority, name=f"r{i}")
        )
    return out


class PolicySemantics(unittest.TestCase):
    WIDTH = 4

    def _allowed_set(self, rs: list[Rule]) -> set[int]:
        bdd = BDD(self.WIDTH)
        root = build_allow_set(bdd, rs)
        return {a for a in range(1 << self.WIDTH) if bdd.eval(root, a)}

    def test_default_deny_when_no_rule_matches(self):
        rs = rules(self.WIDTH, [("111x", "allow", 0)])
        allowed = self._allowed_set(rs)
        self.assertEqual(allowed, {0b1110, 0b1111})
        self.assertNotIn(0, allowed)

    def test_multi_cover_union(self):
        # 多条 allow 重叠覆盖同一区域，结果是并集且计数精确
        rs = rules(
            self.WIDTH,
            [("10xx", "allow", 0), ("1x1x", "allow", 0), ("110x", "allow", 0)],
        )
        allowed = self._allowed_set(rs)
        expected = {
            a
            for a in range(1 << self.WIDTH)
            if ((a >> 3) & 1)
            and (
                ((a >> 2) & 1) == 0
                or ((a >> 1) & 1) == 1
                or (((a >> 2) & 1) == 1 and ((a >> 1) & 1) == 0)
            )
        }
        self.assertEqual(allowed, expected)
        bdd = BDD(self.WIDTH)
        self.assertEqual(bdd.sat_count(build_allow_set(bdd, rs)), len(expected))

    def test_equal_priority_conflict_denies(self):
        # 同优先级 allow 与 deny 交叠：交叠域拒绝，allow 的其余部分仍放行
        rs = rules(
            self.WIDTH,
            [("10xx", "allow", 5), ("101x", "deny", 5)],
        )
        allowed = self._allowed_set(rs)
        # 1000,1001 放行；1010,1011 因同级分歧拒绝
        self.assertEqual(allowed, {0b1000, 0b1001})

    def test_higher_priority_deny_wins_over_lower_allow(self):
        rs = rules(
            self.WIDTH,
            [("1xxx", "allow", 1), ("101x", "deny", 9)],
        )
        allowed = self._allowed_set(rs)
        self.assertNotIn(0b1010, allowed)
        self.assertNotIn(0b1011, allowed)
        self.assertIn(0b1000, allowed)

    def test_higher_priority_allow_revokes_lower_deny(self):
        rs = rules(
            self.WIDTH,
            [("1xxx", "deny", 1), ("101x", "allow", 9)],
        )
        allowed = self._allowed_set(rs)
        self.assertIn(0b1010, allowed)
        # 高层未命中的标识沿用低层 deny
        self.assertNotIn(0b1000, allowed)

    def test_three_way_same_priority_mixed(self):
        rs = rules(
            self.WIDTH,
            [
                ("10xx", "allow", 3),
                ("1x1x", "allow", 3),
                ("101x", "deny", 3),
            ],
        )
        allowed = self._allowed_set(rs)
        for a in range(1 << self.WIDTH):
            self.assertEqual(a in allowed, naive_allow(rs, self.WIDTH, a))
        # 101x 同时被 allow 和 deny 命中 -> 拒绝
        self.assertNotIn(0b1010, allowed)
        self.assertNotIn(0b1011, allowed)

    def test_explicit_deny_shorthand(self):
        rs = [
            Rule.from_dict({"mask": "1xxx", "action": "allow", "priority": 0},
                           self.WIDTH, 0),
            Rule.from_dict({"deny": "1010"}, self.WIDTH, 1),
        ]
        allowed = self._allowed_set(rs)
        self.assertNotIn(0b1010, allowed)
        self.assertIn(0b1011, allowed)

    def test_identical_allow_deny_same_priority_denies_all(self):
        rs = rules(self.WIDTH, [("10xx", "allow", 2), ("10xx", "deny", 2)])
        self.assertEqual(self._allowed_set(rs), set())


if __name__ == "__main__":
    unittest.main()
