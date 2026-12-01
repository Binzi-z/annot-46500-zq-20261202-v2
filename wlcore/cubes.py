"""固定宽度标识掩码（布尔立方体）运算。

标识为 ``width`` 位宽的位串；掩码由 ``0`` / ``1`` / ``x``（不关心）组成，
例如 8 位宽的 ``10xx01x1``。内部表示：

- ``fixed`` : 取值已固定的位为 1（掩码位）
- ``value`` : 在固定位上的取值（其余位必须为 0）

该模块只做位运算与立方体级别的分区/合并，复杂度只与规则数量和位宽成
多项式关系，**不会**枚举 2**width 个具体标识。
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Cube:
    """一个固定宽度立方体（掩码）。"""

    width: int
    fixed: int
    value: int

    # ---- 构造与表示 -------------------------------------------------
    @classmethod
    def parse(cls, text: str, width: int | None = None) -> "Cube":
        text = text.strip().lower()
        if not text:
            raise ValueError("空掩码")
        w = len(text) if width is None else width
        if len(text) != w:
            raise ValueError(f"掩码宽度 {len(text)} 与声明位宽 {w} 不一致: {text!r}")
        fixed = 0
        value = 0
        for i, ch in enumerate(text):
            bit = w - 1 - i  # 最左侧为最高位
            if ch == "1":
                fixed |= 1 << bit
                value |= 1 << bit
            elif ch == "0":
                fixed |= 1 << bit
            elif ch in ("x", "*", "?"):
                pass
            else:
                raise ValueError(f"非法掩码字符 {ch!r}: {text!r}")
        return cls(w, fixed, value)

    @classmethod
    def whole(cls, width: int) -> "Cube":
        return cls(width, 0, 0)

    def render(self) -> str:
        chars = []
        for bit in range(self.width - 1, -1, -1):
            mask = 1 << bit
            if not (self.fixed & mask):
                chars.append("x")
            elif self.value & mask:
                chars.append("1")
            else:
                chars.append("0")
        return "".join(chars)

    def __str__(self) -> str:  # pragma: no cover - 便于调试
        return self.render()

    # ---- 基本性质 ---------------------------------------------------
    def size(self) -> int:
        """该掩码覆盖的具体标识数量（大整数）。"""
        return 1 << (self.width - self.fixed.bit_count())

    def free_bits(self) -> int:
        return (~self.fixed) & ((1 << self.width) - 1)

    def contains(self, other: "Cube") -> bool:
        """self 是否包含 other（同一位宽）。"""
        if self.width != other.width:
            raise ValueError("位宽不同无法比较")
        return (other.fixed & self.fixed) == self.fixed and (
            other.value & self.fixed
        ) == (self.value & self.fixed)

    def intersects(self, other: "Cube") -> bool:
        if self.width != other.width:
            raise ValueError("位宽不同无法比较")
        common = self.fixed & other.fixed
        return (self.value & common) == (other.value & common)

    def intersection(self, other: "Cube") -> "Cube | None":
        """两个立方体的交；不相交返回 None。"""
        if not self.intersects(other):
            return None
        fixed = self.fixed | other.fixed
        value = self.value | other.value
        return Cube(self.width, fixed, value & fixed)

    # ---- 分区运算 ---------------------------------------------------
    def subtract(self, other: "Cube") -> list["Cube"]:
        """返回 self - other 的**互不交叠**立方体划分。

        - 不相交：原样返回 [self]
        - other 包含 self：返回 []
        - 部分相交：在每个分歧的固定位上切出一块，至多 popcount(fixed) 块，
          与 2**width 无关。
        """
        if not self.intersects(other):
            return [self]
        if other.contains(self):
            return []
        # other 固定而 self 自由的位，就是需要从 self 中切走的维度
        split_bits = other.fixed & ~self.fixed & ((1 << self.width) - 1)
        result: list[Cube] = []
        remaining_fixed = self.fixed
        remaining_value = self.value
        bit = 0
        while split_bits:
            if split_bits & 1:
                mask = 1 << bit
                # 取与 other 在该位相反的取值，整块保留
                opposite = 0 if (other.value & mask) else mask
                result.append(
                    Cube(
                        self.width,
                        remaining_fixed | mask,
                        remaining_value | opposite,
                    )
                )
                # 剩余部分固定为 other 的取值，继续切下一个分歧位
                remaining_fixed |= mask
                remaining_value |= other.value & mask
            split_bits >>= 1
            bit += 1
        return result

    def merge(self, other: "Cube") -> "Cube | None":
        """若两立方体可合并为一个立方体则返回合并结果，否则 None。

        合并条件：固定位集合相同，且取值恰好在一个位上相反。
        完全相同的立方体返回自身（调用方负责去重）。
        """
        if self.width != other.width or self.fixed != other.fixed:
            return None
        diff = self.value ^ other.value
        if diff == 0:
            return self
        if diff & (diff - 1):  # 多于一个分歧位，无法合并
            return None
        return Cube(self.width, self.fixed ^ diff, self.value & ~diff)


def add_to_partition(partition: list[Cube], cube: Cube) -> list[Cube]:
    """把 cube 并入一个已互不交叠的划分，返回仍互不交叠的新划分。

    逐块做差集，全程不枚举具体标识。
    """
    pieces = [cube]
    for block in partition:
        next_pieces: list[Cube] = []
        for piece in pieces:
            next_pieces.extend(piece.subtract(block))
        pieces = next_pieces
        if not pieces:
            break
    return partition + pieces


def partition_from_cubes(cubes: list[Cube]) -> list[Cube]:
    """由任意（可重叠、可冗余）立方体列表构造互不交叠划分。"""
    partition: list[Cube] = []
    for cube in cubes:
        partition = add_to_partition(partition, cube)
    return partition


def order_key(cube: Cube):
    """确定性排序：大块在前，其次按固定位、取值的字典序。"""
    return (-cube.size(), cube.fixed, cube.value)
