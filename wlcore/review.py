"""两版白名单的差分复核与凭证清单。

意外放行集合定义为 ``new_allow - old_allow``：合并前会拒绝、合并后却
被放行的标识。整个流程在 ROBDD 上完成，计数与覆盖均为符号运算，
不枚举大位宽空间。

凭证清单（manifest）采用规范化 JSON（排序键、无多余空白、大整数用
十进制字符串），对规范化字节计算 sha256，另一个独立小检查器可仅凭
标准库复算全部数字并校验哈希。
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from .bdd import BDD
from .cover import minimal_disjoint_cover, validate_cover
from .policy import Rule, build_allow_set, load_policy


@dataclass
class CoverEntry:
    mask: str
    size: str  # 十进制字符串，避免超大位宽下的浮点/语言互操作问题


@dataclass
class Manifest:
    schema: str
    width: int
    old_rule_count: int
    new_rule_count: int
    old_allow_count: str
    new_allow_count: str
    unexpected_allow_count: str
    cover_mode: str
    cover: list[CoverEntry]
    sha256: str

    def to_payload(self) -> dict:
        data = asdict(self)
        data.pop("sha256")
        return data


def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def make_manifest(width: int, old_rules: list[Rule], new_rules: list[Rule]) -> Manifest:
    bdd = BDD(width)
    old_root = build_allow_set(bdd, old_rules)
    new_root = build_allow_set(bdd, new_rules)
    diff_root = bdd.diff(new_root, old_root)

    old_count = bdd.sat_count(old_root)
    new_count = bdd.sat_count(new_root)
    diff_count = bdd.sat_count(diff_root)
    # 恒等检查：差分计数必须等于两边计数之差（new 包含关系外的精确集合差）
    if diff_count != new_count - bdd.sat_count(bdd.land(new_root, old_root)):
        raise AssertionError("差分计数内部校验失败")

    cubes, mode = minimal_disjoint_cover(bdd, diff_root)
    validate_cover(cubes, bdd, diff_root)
    if sum(c.size() for c in cubes) != diff_count:
        raise AssertionError("覆盖块计数之和与差分计数不一致")

    payload = {
        "schema": "wl-diff-review/v1",
        "width": width,
        "old_rule_count": len(old_rules),
        "new_rule_count": len(new_rules),
        "old_allow_count": str(old_count),
        "new_allow_count": str(new_count),
        "unexpected_allow_count": str(diff_count),
        "cover_mode": mode,
        "cover": [
            {"mask": c.render(), "size": str(c.size())} for c in cubes
        ],
    }
    digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    return _manifest_from_payload(payload, digest)


def _manifest_from_payload(payload: dict, digest: str) -> Manifest:
    return Manifest(
        schema=payload["schema"],
        width=payload["width"],
        old_rule_count=payload["old_rule_count"],
        new_rule_count=payload["new_rule_count"],
        old_allow_count=payload["old_allow_count"],
        new_allow_count=payload["new_allow_count"],
        unexpected_allow_count=payload["unexpected_allow_count"],
        cover_mode=payload["cover_mode"],
        cover=[CoverEntry(**e) for e in payload["cover"]],
        sha256=digest,
    )


def write_manifest(manifest: Manifest, path: str | Path) -> None:
    out = manifest.to_payload()
    out["sha256"] = manifest.sha256
    Path(path).write_text(
        json.dumps(out, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def review_files(old_path: str | Path, new_path: str | Path, width: int) -> Manifest:
    old_rules = load_policy(old_path, width)
    new_rules = load_policy(new_path, width)
    return make_manifest(width, old_rules, new_rules)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="只读白名单差分复核（符号 BDD，不枚举大位宽标识）"
    )
    parser.add_argument("--old", required=True, help="合并前白名单 JSON")
    parser.add_argument("--new", required=True, help="合并后白名单 JSON")
    parser.add_argument("--width", type=int, required=True, help="标识位宽")
    parser.add_argument("--out", required=True, help="凭证清单输出路径")
    args = parser.parse_args(argv)

    manifest = review_files(args.old, args.new, args.width)
    write_manifest(manifest, args.out)
    print(
        f"位宽 {manifest.width} | 旧放行 {manifest.old_allow_count} | "
        f"新放行 {manifest.new_allow_count} | "
        f"意外放行 {manifest.unexpected_allow_count} | "
        f"覆盖块 {len(manifest.cover)}（{manifest.cover_mode}）"
    )
    print(f"凭证 sha256: {manifest.sha256}")
    print(f"清单已写入: {args.out}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
