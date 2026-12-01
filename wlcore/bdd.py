"""哈希构造的归约有序二元决策图（ROBDD）。

变量编号 0..width-1（与位串位置一致，0 为最高位）。节点用整数 id 表示：
0/1 为常量终端，其余节点为 (var, low, high)，low 为变量取 0 的分支。

哈希构造保证结构等价的函数共享同一节点 id，因此：

- 集合运算（与/或/差）规模只随节点数增长，与 2**width 无关；
- 新增一条同义规则时，未受影响的子树全部复用旧节点，天然只重算
  受影响的决策节点；
- ``sat_count`` 用 memo 化的大整数递推精确计数，不枚举任何标识。
"""

from __future__ import annotations

import sys
from dataclasses import dataclass

from .cubes import Cube

# 大位宽（如 256）下递归构造可能超过默认深度
if hasattr(sys, "setrecursionlimit"):
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 10000))

FALSE = 0
TRUE = 1


@dataclass(frozen=True)
class Node:
    var: int
    low: int
    high: int


class BDD:
    def __init__(self, width: int):
        if width <= 0:
            raise ValueError("位宽必须为正整数")
        self.width = width
        # id -> Node（终端不在该表中）
        self.nodes: list[Node] = []
        # (var, low, high) -> id，哈希构造表
        self._cons: dict[tuple[int, int, int], int] = {}
        self._ite_memo: dict[tuple[int, int, int], int] = {}
        self._count_memo: dict[int, int] = {}

    # ---- 节点构造 ---------------------------------------------------
    def mk(self, var: int, low: int, high: int) -> int:
        """归约构造：两条分支相同则折叠，否则哈希复用。"""
        if low == high:
            return low
        key = (var, low, high)
        existing = self._cons.get(key)
        if existing is not None:
            return existing
        node_id = len(self.nodes) + 2
        self.nodes.append(Node(var, low, high))
        self._cons[key] = node_id
        return node_id

    def var_of(self, node_id: int) -> int:
        if node_id in (FALSE, TRUE):
            return self.width
        return self.nodes[node_id - 2].var

    def low(self, node_id: int) -> int:
        return self.nodes[node_id - 2].low

    def high(self, node_id: int) -> int:
        return self.nodes[node_id - 2].high

    # ---- 核心布尔运算：memo 化 ITE ----------------------------------
    def ite(self, p: int, t: int, e: int) -> int:
        """if p then t else e，ROBDD 上的通用三元运算。"""
        if p == TRUE:
            return t
        if p == FALSE:
            return e
        if t == TRUE and e == FALSE:
            return p
        if t == e:
            return t
        key = (p, t, e)
        cached = self._ite_memo.get(key)
        if cached is not None:
            return cached

        top = min(self.var_of(p), self.var_of(t), self.var_of(e))

        def branch(node: int, value: int) -> int:
            if node in (FALSE, TRUE) or self.var_of(node) > top:
                return node  # top 变量在该子图中不出现，两条分支相同
            return self.high(node) if value else self.low(node)

        low = self.ite(branch(p, 0), branch(t, 0), branch(e, 0))
        high = self.ite(branch(p, 1), branch(t, 1), branch(e, 1))
        result = self.mk(top, low, high)
        self._ite_memo[key] = result
        return result

    def lnot(self, node: int) -> int:
        return self.ite(node, FALSE, TRUE)

    def land(self, a: int, b: int) -> int:
        return self.ite(a, b, FALSE)

    def lor(self, a: int, b: int) -> int:
        return self.ite(a, TRUE, b)

    def diff(self, a: int, b: int) -> int:
        """a AND NOT b。"""
        return self.ite(a, self.lnot(b), FALSE)

    # ---- 立方体 / 单变量 --------------------------------------------
    def from_cube(self, cube: Cube) -> int:
        if cube.width != self.width:
            raise ValueError("立方体位宽与 BDD 位宽不一致")
        return self._build_cube(cube, 0)

    def _build_cube(self, cube: Cube, start_var: int) -> int:
        for var in range(start_var, self.width):
            mask = 1 << (self.width - 1 - var)
            if cube.fixed & mask:
                branch = self._build_cube(cube, var + 1)
                if cube.value & mask:
                    # 该位固定为 1：取 0 的分支为空，取 1 进入剩余子立方体
                    return self.mk(var, FALSE, branch)
                # 该位固定为 0：取 1 的分支为空，取 0 进入剩余子立方体
                return self.mk(var, branch, FALSE)
            # 自由变量跳过（不产生节点），保持归约形式
        return TRUE

    def from_cubes(self, cubes) -> int:
        result = FALSE
        for cube in cubes:
            result = self.lor(result, self.from_cube(cube))
        return result

    # ---- 精确计数 ---------------------------------------------------
    def sat_count(self, node: int) -> int:
        """node 表示集合中的标识数量，精确大整数，不枚举标识。"""
        return self._count(node, 0)

    def _count(self, node: int, top_var: int) -> int:
        if node == FALSE:
            return 0
        if node == TRUE:
            return 1 << (self.width - top_var)
        cached = self._count_memo.get(node)
        if cached is not None and top_var == self.var_of(node):
            return cached
        var = self.var_of(node)
        gap = var - top_var  # 被跳过的不关心变量，每条路径翻倍
        count = (
            self._count(self.low(node), var + 1)
            + self._count(self.high(node), var + 1)
        ) << gap
        if top_var == var:
            self._count_memo[node] = count
        return count

    # ---- 求值与检查 -------------------------------------------------
    def eval(self, node: int, assignment: int) -> bool:
        """对某个具体标识（整数）求值；仅测试/小位宽对拍使用。"""
        while node not in (FALSE, TRUE):
            n = self.nodes[node - 2]
            mask = 1 << (self.width - 1 - n.var)
            node = n.high if assignment & mask else n.low
        return node == TRUE

    def reachable(self, root: int) -> set[int]:
        """从 root 可达的全部非终端节点 id（同义复用分析用）。"""
        seen: set[int] = set()
        stack = [root]
        while stack:
            cur = stack.pop()
            if cur in (FALSE, TRUE) or cur in seen:
                continue
            seen.add(cur)
            stack.append(self.low(cur))
            stack.append(self.high(cur))
        return seen

    def stats(self) -> dict:
        return {"width": self.width, "decision_nodes": len(self.nodes)}
