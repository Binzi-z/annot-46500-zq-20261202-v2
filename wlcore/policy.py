"""白名单规则的离线解释器语义。

规则 JSON 形式：

    {"mask": "10xx01", "action": "allow", "priority": 30}
    {"mask": "101xxx", "action": "deny",  "priority": 30}
    {"deny": "101010"}                       # 显式禁止项简写

语义（与离线解释器一致）：

1. 对每个具体标识，先匹配**最高优先级**上命中的规则；
2. 若该优先级上同时存在 allow 与 deny 命中（等优先级分歧），按**拒绝**处理；
3. 只有该优先级上仅命中 allow 时才放行；
4. 没有任何规则命中时默认拒绝（默认封闭，白名单语义）。

整个求值在 ROBDD 上按优先级分层完成，不枚举标识。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .bdd import BDD, FALSE
from .cubes import Cube


@dataclass(frozen=True)
class Rule:
    mask: Cube
    action: str  # "allow" / "deny"
    priority: int
    name: str = ""

    @classmethod
    def from_dict(cls, data: dict, width: int, index: int) -> "Rule":
        if "deny" in data:
            mask_text = data["deny"]
            action = "deny"
        else:
            mask_text = data["mask"]
            action = str(data.get("action", "allow")).lower()
        if action not in ("allow", "deny"):
            raise ValueError(f"非法动作 {action!r}（第 {index} 条规则）")
        priority = int(data.get("priority", 0))
        return Rule(
            mask=Cube.parse(mask_text, width),
            action=action,
            priority=priority,
            name=str(data.get("name", f"r{index}")),
        )


def load_policy(path: str | Path, width: int) -> list[Rule]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        width = int(data.get("width", width))
        raw_rules = data.get("rules", [])
    else:
        raw_rules = data
    return [Rule.from_dict(item, width, i) for i, item in enumerate(raw_rules)]


def build_allow_set(bdd: BDD, rules: list[Rule]) -> int:
    """按离线解释器语义计算放行集合的 BDD 根节点。

    从最低优先级向最高优先级分层归并：在本层匹配域内，
    仅 allow（无同级 deny）才放行，分歧域拒绝；本层未命中则保留
    更低层的既有结论，高层命中域整体覆盖低层结论。
    """
    if any(rule.mask.width != bdd.width for rule in rules):
        raise ValueError("存在与 BDD 位宽不一致的规则")

    groups: dict[int, list[Rule]] = {}
    for rule in rules:
        groups.setdefault(rule.priority, []).append(rule)

    result = FALSE  # 最低层之下：默认拒绝
    # 从低优先级向高优先级累加：高层在其命中域覆盖低层既有结论
    for priority in sorted(groups):
        allow_cubes = [r.mask for r in groups[priority] if r.action == "allow"]
        deny_cubes = [r.mask for r in groups[priority] if r.action == "deny"]
        allow_bdd = bdd.from_cubes(allow_cubes) if allow_cubes else FALSE
        deny_bdd = bdd.from_cubes(deny_cubes) if deny_cubes else FALSE

        match_domain = bdd.lor(allow_bdd, deny_bdd)
        # 同级分歧按拒绝：放行部分 = 命中 allow 且未命中 deny
        allow_only = bdd.diff(allow_bdd, deny_bdd)
        # 本层未命中的标识沿用更低层的既有结论
        result = bdd.ite(match_domain, allow_only, result)
    return result


def naive_allow(rules: list[Rule], width: int, assignment: int) -> bool:
    """独立的朴素解释器：对单个标识直接按规则语义求值（仅供对拍）。"""
    best_priority = None
    saw_allow = False
    saw_deny = False
    for rule in rules:
        cube = rule.mask
        if (assignment & cube.fixed) != (cube.value & cube.fixed):
            continue
        if best_priority is None or rule.priority > best_priority:
            best_priority = rule.priority
            saw_allow = rule.action == "allow"
            saw_deny = rule.action == "deny"
        elif rule.priority == best_priority:
            saw_allow = saw_allow or rule.action == "allow"
            saw_deny = saw_deny or rule.action == "deny"
    if best_priority is None:
        return False  # 默认拒绝
    return saw_allow and not saw_deny
