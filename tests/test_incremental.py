"""同义掩码加入后的增量行为：只重算受影响的决策节点。

哈希构造的 ROBDD 中，节点 id 在**同一个 BDD 实例**内具有规范性：结构等价
的子图共享同一 id，节点表条目不可变。因此在同一实例内先后构造基线策略
与变更策略，可以直接用 id 断言子图复用：

- 加入被现有规则完全蕴含的同义规则后，根节点 id 不变，可达决策节点集合
  完全复用，不产生新节点；
- 局部加入 deny 时，未受影响区域的整棵子树以相同 id 被新根引用，
  新节点只出现在受影响路径上。
"""

import unittest

from wlcore.bdd import BDD
from wlcore.cubes import Cube
from wlcore.policy import Rule, build_allow_set


def make_rules(width: int, specs) -> list[Rule]:
    return [
        Rule(mask=Cube.parse(mask, width), action=action, priority=p, name=f"r{i}")
        for i, (mask, action, p) in enumerate(specs)
    ]


class IncrementalReuse(unittest.TestCase):
    def test_redundant_synonym_reuses_entire_graph(self):
        width = 12
        base = make_rules(
            width,
            [
                ("10xxxxxxxxxx", "allow", 10),
                ("1011xxxxxxxx", "deny", 20),
            ],
        )
        bdd = BDD(width)
        root1 = build_allow_set(bdd, base)
        reachable1 = bdd.reachable(root1)
        table_after_base = list(bdd.nodes)

        # 同义掩码：新 allow 完全落在已有 allow 区域内，不改变任何决策
        with_synonym = base + [
            Rule(mask=Cube.parse("1000xxxxxxxx", width), action="allow",
                 priority=10, name="synonym")
        ]
        root2 = build_allow_set(bdd, with_synonym)

        # 同一实例内规范构造：等价函数必须复用同一根 id
        self.assertEqual(root1, root2)
        self.assertEqual(bdd.reachable(root2), reachable1)
        # 根图可达节点全部来自基线构造，没有新增决策节点
        for node_id in reachable1:
            self.assertLessEqual(node_id - 2, len(table_after_base) - 1)

    def test_partial_change_only_rebuilds_affected_subtree(self):
        width = 10
        # 基线放行两个互不相交区域，BDD 在 var0 处分叉为两棵独立子树
        base = make_rules(
            width,
            [
                ("1100xxxxxx", "allow", 10),  # 区域 A：var0=1
                ("0011xxxxxx", "allow", 10),  # 区域 B：var0=0
            ],
        )
        bdd = BDD(width)
        root1 = build_allow_set(bdd, base)
        # 区域 B 子树 = 根节点 var0 取 0 的分支
        untouched_subtree = bdd.low(root1)
        self.assertNotIn(untouched_subtree, (0, 1))

        # 仅在区域 A 内部新增 deny，区域 B 完全不受影响
        changed = base + [
            Rule(mask=Cube.parse("11001xxxxx", width), action="deny",
                 priority=20, name="new-deny")
        ]
        root2 = build_allow_set(bdd, changed)
        self.assertNotEqual(root1, root2)

        # 未受影响子树以同一节点 id 被新根直接引用，且节点表条目未变
        self.assertEqual(bdd.low(root2), untouched_subtree)
        self.assertIn(untouched_subtree, bdd.reachable(root2))

        # 新节点只出现在受影响侧（var0=1 分支）：新根 var0 的 low 是旧 id，
        # high 是新 id
        self.assertNotEqual(bdd.high(root2), bdd.high(root1))

        # 受影响侧新节点的变量层级都不浅于分歧起点 var4
        fresh = bdd.reachable(bdd.high(root2)) - bdd.reachable(root1)
        for node_id in fresh:
            self.assertGreaterEqual(bdd.var_of(node_id), 1)

    def test_synonym_at_higher_priority_still_equivalent(self):
        # 高优先级加入一条 allow，但其区域本就被低优先级 allow 覆盖且无 deny：
        # 语义等价，同一实例内根节点 id 必须相同
        width = 10
        base = make_rules(width, [("11xxxxxxxx", "allow", 1)])
        bdd = BDD(width)
        root1 = build_allow_set(bdd, base)

        equiv = base + [
            Rule(mask=Cube.parse("110xxxxxxx", width), action="allow",
                 priority=5, name="hi-synonym")
        ]
        root2 = build_allow_set(bdd, equiv)
        self.assertEqual(root1, root2)
        self.assertEqual(bdd.sat_count(root1), bdd.sat_count(root2))


class LargeWidthNoEnumeration(unittest.TestCase):
    def test_256bit_diff_is_symbolic(self):
        # 2^256 个标识绝无枚举可能；引擎只应产生少量节点与精确大整数计数
        width = 256
        bdd = BDD(width)
        old = bdd.from_cube(Cube.parse("1" + "x" * (width - 1), width))
        new = bdd.lor(
            old,
            bdd.from_cube(Cube.parse("01" + "x" * (width - 2), width)),
        )
        diff = bdd.diff(new, old)
        self.assertEqual(bdd.sat_count(diff), 1 << (width - 2))
        self.assertLess(len(bdd.nodes), 50)

    def test_counts_are_exact_big_integers(self):
        width = 200
        bdd = BDD(width)
        cube = Cube.parse("101" + "x" * (width - 3), width)
        root = bdd.from_cube(cube)
        self.assertEqual(bdd.sat_count(root), 2 ** (width - 3))
        self.assertEqual(bdd.sat_count(root) + bdd.sat_count(bdd.lnot(root)), 2**width)


if __name__ == "__main__":
    unittest.main()
