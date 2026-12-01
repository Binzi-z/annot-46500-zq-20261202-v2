#!/usr/bin/env python3
"""凭证独立小检查器（仅 Python 标准库，不依赖 wlcore）。

复算思路与 BDD 引擎完全独立：用“互不交叠立方体分区”直接表示集合，
所有集合运算都退化为立方体 subtract / 交集，天然符号化、不枚举标识。

复算内容：
1. 两版白名单各自的放行集合分区（含最高优先级匹配、同级分歧拒绝）；
2. 意外放行集合 new - old 的分区与精确计数；
3. 清单中的覆盖块是否互不交叠、计数之和是否等于差分计数、
   其并集是否恰好等于独立复算的差分集合；
4. 规范化 JSON 的 sha256 凭证，以及任何字段被篡改后的检测。

用法:
    python checker.py --old old.json --new new.json --manifest manifest.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path


# ---------------------------------------------------------------------
# 独立的立方体运算（与 wlcore.cubes 无共享代码，刻意重写一遍）
# ---------------------------------------------------------------------
@dataclass(frozen=True)
class QCube:
    width: int
    fixed: int
    value: int

    @classmethod
    def parse(cls, text: str, width: int) -> "QCube":
        text = text.strip().lower()
        if len(text) != width:
            raise ValueError(f"掩码宽度不符: {text!r}")
        fixed = value = 0
        for i, ch in enumerate(text):
            bit = width - 1 - i
            if ch == "1":
                fixed |= 1 << bit
                value |= 1 << bit
            elif ch == "0":
                fixed |= 1 << bit
            elif ch not in ("x", "*", "?"):
                raise ValueError(f"非法掩码字符: {ch!r}")
        return cls(width, fixed, value)

    def size(self) -> int:
        return 1 << (self.width - self.fixed.bit_count())

    def intersects(self, other: "QCube") -> bool:
        common = self.fixed & other.fixed
        return (self.value & common) == (other.value & common)

    def intersection(self, other: "QCube") -> "QCube | None":
        if not self.intersects(other):
            return None
        fixed = self.fixed | other.fixed
        return QCube(self.width, fixed, (self.value | other.value) & fixed)

    def subtract(self, other: "QCube") -> list["QCube"]:
        """self - other 的互不交叠划分。"""
        if not self.intersects(other):
            return [self]
        common = self.fixed & other.fixed
        if (other.fixed & ~self.fixed) == 0 and (self.value & common) == (
            other.value & common
        ):
            return []  # other 包含 self
        full = (1 << self.width) - 1
        split_bits = other.fixed & ~self.fixed & full
        out: list[QCube] = []
        cur_fixed, cur_value = self.fixed, self.value
        bit = 0
        while split_bits:
            if split_bits & 1:
                m = 1 << bit
                opposite = 0 if (other.value & m) else m
                out.append(QCube(self.width, cur_fixed | m, cur_value | opposite))
                cur_fixed |= m
                cur_value |= other.value & m
            split_bits >>= 1
            bit += 1
        return out


def partition_subtract(partition: list[QCube], cube: QCube) -> list[QCube]:
    """从分区中挖掉 cube 覆盖的部分。"""
    out: list[QCube] = []
    for block in partition:
        out.extend(block.subtract(cube))
    return out


def partition_union(partition: list[QCube], cube: QCube) -> list[QCube]:
    """把 cube 并入分区（先挖去已覆盖部分，保证互不交叠）。"""
    fresh = [cube]
    for block in partition:
        nxt: list[QCube] = []
        for piece in fresh:
            nxt.extend(piece.subtract(block))
        fresh = nxt
        if not fresh:
            break
    return partition + fresh


def partition_count(partition: list[QCube]) -> int:
    return sum(b.size() for b in partition)


def partitions_equal(a: list[QCube], b: list[QCube]) -> bool:
    """两个互不交叠分区是否表示同一集合：互相做差后均为空。"""
    for cube in a:
        # 用 cube 逐个减去 b 的块，若最终无剩余则 cube 含于 b
        remaining = [cube]
        for block in b:
            nxt: list[QCube] = []
            for piece in remaining:
                nxt.extend(piece.subtract(block))
            remaining = nxt
        if remaining:
            return False
    for cube in b:
        remaining = [cube]
        for block in a:
            nxt = []
            for piece in remaining:
                nxt.extend(piece.subtract(block))
            remaining = nxt
        if remaining:
            return False
    return True


# ---------------------------------------------------------------------
# 独立的策略解释器（分区实现，语义与题面一致）
# ---------------------------------------------------------------------
def parse_rules(data: list | dict, width: int):
    if isinstance(data, dict):
        width = int(data.get("width", width))
        items = data.get("rules", [])
    else:
        items = data
    rules = []
    for i, item in enumerate(items):
        if "deny" in item:
            mask = QCube.parse(item["deny"], width)
            action = "deny"
        else:
            mask = QCube.parse(item["mask"], width)
            action = str(item.get("action", "allow")).lower()
        rules.append((mask, action, int(item.get("priority", 0))))
    return width, rules


def allow_partition(width: int, rules: list[tuple[QCube, str, int]]) -> list[QCube]:
    """按最高优先级匹配、同级分歧拒绝计算放行集合分区。

    从最低优先级向上累加：高层规则命中的域覆盖低层结论；
    同级 allow 与 deny 重叠的分歧域整体拒绝。
    """
    groups: dict[int, dict[str, list[QCube]]] = {}
    for mask, action, priority in rules:
        groups.setdefault(priority, {"allow": [], "deny": []})[action].append(mask)

    result: list[QCube] = []  # 默认拒绝，起点为空集
    for priority in sorted(groups):  # 低层到高层
        allow_domain: list[QCube] = []
        for c in groups[priority]["allow"]:
            allow_domain = partition_union(allow_domain, c)
        deny_domain: list[QCube] = []
        for c in groups[priority]["deny"]:
            deny_domain = partition_union(deny_domain, c)

        # 同级分歧拒绝：allow 域中挖掉 deny 域
        allow_only = list(allow_domain)
        for dc in deny_domain:
            allow_only = partition_subtract(allow_only, dc)

        match_domain = list(allow_domain)
        for dc in deny_domain:
            match_domain = partition_union(match_domain, dc)

        # 命中域内用本层结论覆盖，未命中域保留低层结论
        lower_kept = list(result)
        for mc in match_domain:
            lower_kept = partition_subtract(lower_kept, mc)
        result = lower_kept + allow_only
    return result


def diff_partition(
    new_allow: list[QCube], old_allow: list[QCube]
) -> list[QCube]:
    """new - old：逐块从 new 分区中挖掉 old 的每个块。"""
    remaining = list(new_allow)
    for old_block in old_allow:
        remaining = partition_subtract(remaining, old_block)
    return remaining


# ---------------------------------------------------------------------
# 凭证复算
# ---------------------------------------------------------------------
def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def verify(old_path: Path, new_path: Path, manifest_path: Path) -> list[str]:
    errors: list[str] = []
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    width = int(manifest["width"])

    old_width, old_rules = parse_rules(
        json.loads(old_path.read_text(encoding="utf-8")), width
    )
    new_width, new_rules = parse_rules(
        json.loads(new_path.read_text(encoding="utf-8")), width
    )
    if old_width != width or new_width != width:
        errors.append("策略文件位宽与清单不一致")

    old_p = allow_partition(width, old_rules)
    new_p = allow_partition(width, new_rules)
    diff_p = diff_partition(new_p, old_p)

    old_count, new_count, diff_count = (
        partition_count(old_p),
        partition_count(new_p),
        partition_count(diff_p),
    )

    if str(old_count) != str(manifest["old_allow_count"]):
        errors.append(
            f"旧放行计数不符: 清单 {manifest['old_allow_count']} != 复算 {old_count}"
        )
    if str(new_count) != str(manifest["new_allow_count"]):
        errors.append(
            f"新放行计数不符: 清单 {manifest['new_allow_count']} != 复算 {new_count}"
        )
    if str(diff_count) != str(manifest["unexpected_allow_count"]):
        errors.append(
            "意外放行计数不符: "
            f"清单 {manifest['unexpected_allow_count']} != 复算 {diff_count}"
        )

    # 覆盖块本身的性质
    cover_cubes = [QCube.parse(e["mask"], width) for e in manifest["cover"]]
    for i in range(len(cover_cubes)):
        for j in range(i + 1, len(cover_cubes)):
            if cover_cubes[i].intersects(cover_cubes[j]):
                errors.append(f"覆盖块交叠: 第 {i} / {j} 块")
    size_sum = 0
    for entry, cube in zip(manifest["cover"], cover_cubes):
        if str(cube.size()) != str(entry["size"]):
            errors.append(f"覆盖块 size 字段错误: {entry['mask']}")
        size_sum += cube.size()
    if str(size_sum) != str(diff_count):
        errors.append(f"覆盖块计数之和 {size_sum} != 差分计数 {diff_count}")
    if not partitions_equal(cover_cubes, diff_p):
        errors.append("覆盖块并集与独立复算的意外放行集合不一致")

    # 哈希凭证：取清单中除 sha256 外的全部字段
    claimed = manifest.get("sha256")
    payload = {k: v for k, v in manifest.items() if k != "sha256"}
    recomputed = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    if claimed != recomputed:
        errors.append(f"sha256 凭证不符: 清单 {claimed} != 复算 {recomputed}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="白名单差分凭证独立检查器")
    parser.add_argument("--old", required=True)
    parser.add_argument("--new", required=True)
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args()

    errors = verify(Path(args.old), Path(args.new), Path(args.manifest))
    if errors:
        print("复核失败：")
        for e in errors:
            print(f"  - {e}")
        return 1
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    print("复核通过：")
    print(f"  意外放行标识数 = {manifest['unexpected_allow_count']}")
    print(f"  互不交叠覆盖块 = {len(manifest['cover'])}")
    print(f"  sha256 凭证    = {manifest['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
