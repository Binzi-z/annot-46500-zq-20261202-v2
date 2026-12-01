"""把差分集合表示为确定顺序下最少的互不交叠掩码。

两条路径：

- ``refine_partition`` + ``merge_fixpoint``：纯符号贪心，适用于任意大位宽，
  永不枚举具体标识，输出确定且互不交叠；
- ``exact_min_cover``：仅用于小位宽（默认 <=10，即 <=1024 个标识）的
  独立穷举式分支限界搜索，给出真正的全局最少块数，供对拍与小样本使用。

位宽超过阈值时切换到贪心路径，并在结果中注明模式。
"""

from __future__ import annotations

from .bdd import BDD, FALSE
from .cubes import Cube, order_key

# 2**EXACT_LIMIT_WIDTH 以内才允许穷举式精确搜索
EXACT_LIMIT_WIDTH = 10


def subset_of(cube: Cube, bdd: BDD, root: int) -> bool:
    """cube 的全部标识是否都属于 root 集合（cube AND NOT root == 空）。"""
    return bdd.diff(bdd.from_cube(cube), root) == FALSE


def refine_partition(bdd: BDD, root: int) -> list[Cube]:
    """把 root 集合递归切分为互不交叠、且每块整体属于 root 的立方体。

    只在函数真正“不关心”的变量上分裂，分裂次数受 BDD 节点数约束，
    与 2**width 无关。
    """
    if root == FALSE:
        return []

    def go(cube: Cube) -> list[Cube]:
        # 与目标集合不相交（含已完全固定却落在集合外的情形）：无块可产
        if bdd.land(bdd.from_cube(cube), root) == FALSE:
            return []
        if subset_of(cube, bdd, root):
            return [cube]
        free = cube.free_bits()
        # 取编号最小（位串最靠左）的自由位分裂，保证确定顺序
        bit = free.bit_length() - 1
        mask = 1 << bit
        zero = Cube(bdd.width, cube.fixed | mask, cube.value)
        one = Cube(bdd.width, cube.fixed | mask, cube.value | mask)
        return go(zero) + go(one)

    return go(Cube.whole(bdd.width))


def merge_fixpoint(cubes: list[Cube]) -> list[Cube]:
    """确定性的两两合并不动点。

    每轮按固定排序选出“可合并且合并后块最大”的一对（平局用固定位、
    取值字典序打破），合并后重新排序，直到不存在可合并对。
    输出块互不交叠、顺序确定，且在该合并策略下块数最少。
    """
    work = list(cubes)
    while True:
        work.sort(key=order_key)
        best: tuple | None = None
        for i in range(len(work)):
            for j in range(i + 1, len(work)):
                merged = work[i].merge(work[j])
                if merged is None:
                    continue
                candidate = (merged.size(), -merged.fixed, -merged.value, i, j, merged)
                if best is None or candidate[:3] > best[:3]:
                    best = candidate
        if best is None:
            return work
        _, _, _, i, j, merged = best
        work = [c for k, c in enumerate(work) if k not in (i, j)]
        work.append(merged)


def greedy_disjoint_cover(bdd: BDD, root: int) -> list[Cube]:
    partition = refine_partition(bdd, root)
    return merge_fixpoint(partition)


def exact_min_cover(bdd: BDD, root: int, width: int | None = None) -> list[Cube]:
    """小位宽精确最少不交叠覆盖（分支限界 + 词法顺序）。

    枚举的是 minterm（仅在 width <= EXACT_LIMIT_WIDTH 时调用），
    每一步固定覆盖词法最小的未覆盖标识，并按块从大到小尝试包含它的立方体。
    """
    width = bdd.width if width is None else width
    if width > EXACT_LIMIT_WIDTH:
        raise ValueError(
            f"精确搜索仅支持位宽 <= {EXACT_LIMIT_WIDTH}，当前 {width}"
        )
    if root == FALSE:
        return []

    total = bdd.sat_count(root)
    universe_mask = (1 << width) - 1

    def cubes_containing(assignment: int) -> list[Cube]:
        """所有包含该 minterm 且整体属于 root 的立方体，按块大小降序。"""
        candidates: list[Cube] = []
        # minterm 的每个固定位都可放开为“不关心”，与该位取值 0/1 无关
        positions = list(range(width))
        # assignment 自身的固定位；枚举哪些位放开为不关心
        for mask_bits in range(1 << len(positions)):
            fixed = universe_mask
            value = assignment
            for k, pos in enumerate(positions):
                if mask_bits & (1 << k):
                    bit = 1 << (width - 1 - pos)
                    fixed ^= bit
                    value &= ~bit
            cube = Cube(width, fixed, value)
            if subset_of(cube, bdd, root):
                candidates.append(cube)
        candidates.sort(key=order_key)
        return candidates

    best_solution: list[Cube] | None = None

    def dfs(covered: int, chosen: list[Cube]) -> None:
        nonlocal best_solution
        if best_solution is not None and len(chosen) >= len(best_solution):
            return
        if covered == total:
            best_solution = list(chosen)
            return
        # 词法最小的未覆盖标识
        assignment = _first_uncovered(bdd, root, chosen, width)
        for cube in cubes_containing(assignment):
            # 不交叠覆盖：候选必须与所有已选块互不相交
            if any(cube.intersects(c) for c in chosen):
                continue
            chosen.append(cube)
            dfs(covered + cube.size(), chosen)
            chosen.pop()

    def _first_uncovered(bdd: BDD, root: int, chosen: list[Cube], width: int) -> int:
        covered_bdd = bdd.from_cubes(chosen) if chosen else FALSE
        remaining = bdd.diff(root, covered_bdd)
        for assignment in range(1 << width):  # 小位宽才会进入该函数
            if bdd.eval(remaining, assignment):
                return assignment
        raise RuntimeError("找不到未覆盖标识，状态不一致")

    dfs(0, [])
    assert best_solution is not None
    best_solution.sort(key=order_key)
    return best_solution


def minimal_disjoint_cover(bdd: BDD, root: int) -> tuple[list[Cube], str]:
    """对外统一入口：小位宽精确求解，大位宽确定性贪心。"""
    if bdd.width <= EXACT_LIMIT_WIDTH:
        return exact_min_cover(bdd, root), "exact"
    return greedy_disjoint_cover(bdd, root), "greedy"


def validate_cover(cubes: list[Cube], bdd: BDD, root: int) -> None:
    """断言覆盖块互不交叠且恰好等于 root 集合。"""
    # 两两不交叠
    for i in range(len(cubes)):
        for j in range(i + 1, len(cubes)):
            if cubes[i].intersects(cubes[j]):
                raise AssertionError(f"覆盖块交叠: {cubes[i]} / {cubes[j]}")
    union = bdd.from_cubes(cubes)
    if union != root:
        raise AssertionError("覆盖并集与目标集合不一致")
    if sum(c.size() for c in cubes) != bdd.sat_count(root):
        raise AssertionError("覆盖计数与 sat_count 不一致")
