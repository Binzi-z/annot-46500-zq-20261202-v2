"""小位宽独立穷举对拍：BDD 引擎 vs 朴素逐条解释器 vs 独立检查器分区法。

只在小位宽（<=6，即 <=64 个标识）上全量枚举标识——这正是题面允许的
“小位宽独立穷举对拍”；大位宽路径由另外的测试保证不枚举。
"""

import random
import unittest

from checker import (
    QCube,
    allow_partition,
    diff_partition,
    parse_rules,
    partition_count,
)
from wlcore.bdd import BDD
from wlcore.cover import (
    EXACT_LIMIT_WIDTH,
    exact_min_cover,
    greedy_disjoint_cover,
    validate_cover,
)
from wlcore.cubes import Cube
from wlcore.policy import Rule, build_allow_set, naive_allow
from wlcore.review import make_manifest


def random_rule(rng: random.Random, width: int, index: int) -> dict:
    chars = [rng.choice("01x") for _ in range(width)]
    mask = "".join(chars)
    action = rng.choice(["allow", "deny"])
    return {
        "mask": mask,
        "action": action,
        "priority": rng.randrange(0, 4),
        "name": f"r{index}",
    }


def dict_rules_to_objects(items: list[dict], width: int) -> list[Rule]:
    return [Rule.from_dict(item, width, i) for i, item in enumerate(items)]


class ExhaustiveCrossCheck(unittest.TestCase):
    WIDTH = 6

    def test_bdd_matches_naive_on_random_policies(self):
        rng = random.Random(20261202)
        for trial in range(60):
            items = [random_rule(rng, self.WIDTH, i) for i in range(rng.randrange(1, 9))]
            rules = dict_rules_to_objects(items, self.WIDTH)
            bdd = BDD(self.WIDTH)
            root = build_allow_set(bdd, rules)
            for assignment in range(1 << self.WIDTH):
                self.assertEqual(
                    bdd.eval(root, assignment),
                    naive_allow(rules, self.WIDTH, assignment),
                    f"trial={trial} assignment={assignment:0{self.WIDTH}b}",
                )
            self.assertEqual(
                bdd.sat_count(root),
                sum(
                    1
                    for a in range(1 << self.WIDTH)
                    if naive_allow(rules, self.WIDTH, a)
                ),
            )

    def test_checker_partition_matches_naive(self):
        rng = random.Random(777)
        for trial in range(40):
            items = [random_rule(rng, self.WIDTH, i) for i in range(rng.randrange(1, 8))]
            _, parsed = parse_rules(items, self.WIDTH)
            partition = allow_partition(self.WIDTH, parsed)
            for assignment in range(1 << self.WIDTH):
                in_partition = any(
                    (assignment & c.fixed) == (c.value & c.fixed) for c in partition
                )
                rules = dict_rules_to_objects(items, self.WIDTH)
                self.assertEqual(
                    in_partition,
                    naive_allow(rules, self.WIDTH, assignment),
                    f"trial={trial} assignment={assignment:0{self.WIDTH}b}",
                )

    def test_diff_and_cover_exhaustive(self):
        rng = random.Random(4242)
        for trial in range(30):
            old_items = [random_rule(rng, self.WIDTH, i) for i in range(rng.randrange(1, 6))]
            new_items = [random_rule(rng, self.WIDTH, i) for i in range(rng.randrange(1, 6))]
            old_rules = dict_rules_to_objects(old_items, self.WIDTH)
            new_rules = dict_rules_to_objects(new_items, self.WIDTH)

            bdd = BDD(self.WIDTH)
            old_root = build_allow_set(bdd, old_rules)
            new_root = build_allow_set(bdd, new_rules)
            diff_root = bdd.diff(new_root, old_root)

            expected_diff = {
                a
                for a in range(1 << self.WIDTH)
                if naive_allow(new_rules, self.WIDTH, a)
                and not naive_allow(old_rules, self.WIDTH, a)
            }
            self.assertEqual(bdd.sat_count(diff_root), len(expected_diff))

            exact = exact_min_cover(bdd, diff_root)
            greedy = greedy_disjoint_cover(bdd, diff_root)
            validate_cover(exact, bdd, diff_root)
            validate_cover(greedy, bdd, diff_root)

            # 精确解必须达到全局最少块数：用独立的第二求解器对拍
            if expected_diff:
                self.assertLessEqual(len(exact), len(greedy))
                oracle = self._independent_exact_cover(bdd, diff_root)
                self.assertEqual(
                    len(exact),
                    len(oracle),
                    "精确覆盖块数未达到独立穷举求解器的最优值",
                )
            else:
                self.assertEqual(exact, [])

            # 端到端凭证与检查器分区法一致
            manifest = make_manifest(self.WIDTH, old_rules, new_rules)
            _, old_parsed = parse_rules(old_items, self.WIDTH)
            _, new_parsed = parse_rules(new_items, self.WIDTH)
            independent_diff = diff_partition(
                allow_partition(self.WIDTH, new_parsed),
                allow_partition(self.WIDTH, old_parsed),
            )
            self.assertEqual(
                int(manifest.unexpected_allow_count),
                partition_count(independent_diff),
            )
            cover_cubes = [QCube.parse(e.mask, self.WIDTH) for e in manifest.cover]
            for a in expected_diff:
                self.assertTrue(
                    any((a & c.fixed) == (c.value & c.fixed) for c in cover_cubes)
                )

    def _independent_exact_cover(self, bdd: BDD, root: int) -> list[set[int]]:
        """独立第二求解器：直接在 minterm 集合上做分支限界。

        与 wlcore.cover.exact_min_cover 实现完全不同：先一次性枚举所有
        整体属于 root 的立方体（表示为 minterm 集合），再 DFS 求最少
        不交叠划分，仅用于小位宽对拍。
        """
        width = bdd.width
        universe = (1 << width) - 1
        minterms = frozenset(a for a in range(1 << width) if bdd.eval(root, a))
        valid: list[frozenset[int]] = []
        for fixed in range(1 << width):
            sub = fixed
            while True:
                cube = Cube(width, fixed, sub)
                members = frozenset(
                    a
                    for a in minterms
                    if (a & cube.fixed) == (cube.value & cube.fixed)
                )
                # 必须验证立方体的**全部**点都在集合内，而不只是集合内的
                # 命中点构成子集，否则会把漏算集合外点的“假立方体”当成合法块
                if len(members) == cube.size():
                    valid.append(members)
                if sub == 0:
                    break
                sub = (sub - 1) & fixed
        # 注意：不能按“真子集”剪枝——不交叠约束下，大立方体可能与已选块
        # 冲突而小立方体不会，故 DFS 必须保留全部合法立方体。
        valid.sort(key=lambda m: -len(m))

        best: list[frozenset[int]] | None = None

        def dfs(covered: frozenset[int], chosen: list[frozenset[int]]) -> None:
            nonlocal best
            if best is not None and len(chosen) >= len(best):
                return
            if covered == minterms:
                best = list(chosen)
                return
            target = min(minterms - covered)
            candidates = [m for m in valid if target in m and not (m & covered)]
            for m in candidates:
                chosen.append(m)
                dfs(covered | m, chosen)
                chosen.pop()

        dfs(frozenset(), [])
        assert best is not None
        return best

    def test_exact_limit_constant_is_small(self):
        # 保护：精确穷举路径永远不允许用于大位宽
        self.assertLessEqual(EXACT_LIMIT_WIDTH, 10)


if __name__ == "__main__":
    unittest.main()
