"""범용 DSL 규칙 평가기 (WBS 3.1).

`src/scengen/rules/*.yaml`의 선언적 규칙을 그대로 실행해 공격자 상태 사실(Fact)과 유도 단계(DerivationStep)를
고정점까지 만든다. 얇은 엔진(`thin.py`)이 Python으로 직접 짠 R1~R11을 대체하는 것이 목적이며,
얇은 엔진은 사실 집합 회귀 기준선으로 남긴다.

평가 순서 (규칙 1건):
1. `requires`의 사실 패턴(단, `knows` 제외)을 현재 사실 집합과 맞춰 변수를 묶는다.
2. `when` 절을 계획기(planner)가 고른 순서로 평가한다. 변수가 모두 묶인 절(검사)을 먼저,
   그다음 관계·자산 생성 절, 마지막으로 도메인 열거가 필요한 절을 평가한다.
3. `knows` 전제를 확인한다 (`uninformed` 변형만. `informed`에서는 전제에서 빠진다).
4. 확률 = base 분포 기대값 × 일치한 modifiers × (capability_scale이면 역량 계수) × Π(사용한 IR 관계·속성 confidence).
   단계에는 IR 근거 이외의 계수(`factor` = modifiers × 역량 계수)와 IR 근거별 확신도(`evidence`)를 따로 남긴다.
   몬테카를로(`montecarlo.py`, WBS 3.4)는 base를 beta 분포에서 뽑고 IR 근거를 표본 안에서 공유한다.

재현성: 사실·자산·관계를 항상 정해진 순서로 순회하므로 PYTHONHASHSEED와 무관하게 같은 결과가 나온다.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from ..ir.validate import profile_variants
from ..rules.loader import RULES_DIR, WHEN_CLAUSES, load_rules
from .common import c2_notes, graph_for_profile, record_only_notes, initial_facts, resolve_profiles, segment_notes
from .dag import evaluate_goals
from .attrs import REL_ATTR_DOMAINS, attr_distribution, ev_in, negate
from .graph import InfraGraph, is_group_ref, strip_group_prefix
from .model import CAPABILITY_FACTOR, PRIVILEGE_ORDER, DerivationStep, Fact, VariantResult, obj_confidence, priv_at_least, unwrap_attr

# 관계 속성이 생략됐을 때의 의미 (IR 스펙 기본값)
REL_ATTR_DEFAULTS: dict[str, Any] = {
    "effect": "allow",
    "action": "read",
    "encrypted": False,
    "privilege": "user",
    "frequency": "unknown",
    "logon": "unknown",
}

# 조건부 권한(has_permission.condition)은 조건 충족 여부를 모르므로 확률을 낮춘다 (얇은 엔진과 같은 값)
CONDITION_FACTOR = 0.7

PROB_MAX = 0.99

FACT_PAT_RE = re.compile(r"^([a-z_]+)\(([^)]*)\)$")
VAR_RE = re.compile(r"\$([a-zA-Z_][a-zA-Z0-9_]*)")

# 계획기 우선순위: 변수를 직접 만들어 내는 절
GENERATOR_CLAUSES = {"relation", "asset_type", "asset_role", "in_group", "group_parent"}



class RuleEvalError(ValueError):
    """규칙을 실행할 수 없을 때 (규칙 검증기가 놓친 형식 오류)."""


@dataclass(frozen=True)
class Bind:
    """변수 바인딩 1건과 그 바인딩을 만들 때 쓴 IR 근거."""

    env: tuple[tuple[str, Any], ...] = ()
    conf: float = 1.0
    evidence: tuple[tuple[str, float], ...] = ()  # (IR 근거 키, 확신도). 같은 키는 몬테카를로 표본 안에서 공유
    premises: tuple[Fact, ...] = ()
    perm_action: str | None = None

    def get(self, var: str) -> Any:
        for k, v in self.env:
            if k == var:
                return v
        return None

    def has(self, var: str) -> bool:
        return any(k == var for k, _ in self.env)

    def with_var(self, var: str, value: Any) -> Bind:
        return Bind(self.env + ((var, value),), self.conf, self.evidence, self.premises, self.perm_action)

    def scaled(self, factor: float, evidence: str) -> Bind:
        """IR 근거 1건(키 = 어떤 관계·속성인지)의 확신도를 곱한다. 같은 근거를 두 번 쓰면 한 번만 곱한다."""
        if any(k == evidence for k, _ in self.evidence):
            return self
        return Bind(self.env, self.conf * factor, self.evidence + ((evidence, factor),), self.premises, self.perm_action)

    def with_premise(self, fact: Fact) -> Bind:
        return Bind(self.env, self.conf, self.evidence, self.premises + (fact,), self.perm_action)

    def with_action(self, action: str) -> Bind:
        return Bind(self.env, self.conf, self.evidence, self.premises, action)


@dataclass(frozen=True)
class FactPattern:
    kind: str
    args: tuple[str, ...]

    @classmethod
    def parse(cls, expr: str) -> FactPattern:
        m = FACT_PAT_RE.match(expr.strip())
        if not m:
            raise RuleEvalError(f"잘못된 사실 패턴 '{expr}'")
        args = tuple(a.strip() for a in m.group(2).split(",") if a.strip())
        return cls(m.group(1), args)


@dataclass
class CompiledRule:
    id: str
    name: str
    category: str
    vars: dict[str, dict[str, Any]]
    when: list[dict[str, Any]]
    requires: list[Any]  # FactPattern 또는 ("any", [FactPattern...])
    adds: list[FactPattern]
    base_mean: float
    capability_scale: bool
    modifiers: list[tuple[dict[str, Any], float]] = field(default_factory=list)
    techniques: tuple[str, ...] = ()
    alpha: float = 1.0
    beta: float = 1.0


def _compile_requires(items: list[Any]) -> list[Any]:
    out: list[Any] = []
    for item in items:
        if isinstance(item, dict) and "any" in item:
            out.append(("any", [FactPattern.parse(str(x)) for x in item["any"]]))
        elif isinstance(item, dict) and "all" in item:
            out.extend(_compile_requires(item["all"]))
        else:
            out.append(FactPattern.parse(str(item)))
    return out


def compile_rule(raw: dict[str, Any]) -> CompiledRule:
    prob = raw.get("probability") or {}
    base = prob.get("base") or {}
    a, b = float(base.get("alpha", 1.0)), float(base.get("beta", 1.0))
    mods = [(m["when"], float(m["factor"])) for m in prob.get("modifiers") or []]
    return CompiledRule(
        id=raw["id"],
        name=raw.get("name", raw["id"]),
        category=raw["category"],
        vars=raw.get("vars") or {},
        when=list(raw.get("when") or []),
        requires=_compile_requires(list(raw.get("requires") or [])),
        adds=[FactPattern.parse(str(x)) for x in raw.get("adds") or []],
        base_mean=a / (a + b),
        capability_scale=bool(prob.get("capability_scale")),
        modifiers=mods,
        techniques=tuple(raw.get("attack_techniques") or ()),
        alpha=a,
        beta=b,
    )


def load_ruleset(rules_dir: str | Path = RULES_DIR, files: list[str] | None = None) -> list[CompiledRule]:
    """규칙 검증기를 통과한 규칙만 컴파일한다. files를 주면 해당 파일명(예: core.yaml)만 읽는다."""
    res = load_rules(rules_dir, files=files)
    if not res.ok:
        raise RuleEvalError("규칙 검증 실패: " + "; ".join(res.errors))
    return [compile_rule(r) for r in res.rules]


_CLAUSE_VARS_CACHE: dict[int, tuple[Any, frozenset[str]]] = {}


def _clause_vars(clause: Any) -> frozenset[str]:
    """절에 나오는 변수 이름. 규칙 객체는 실행 중 바뀌지 않으므로 객체 id로 캐시한다."""
    if isinstance(clause, str):
        return frozenset(VAR_RE.findall(clause))
    hit = _CLAUSE_VARS_CACHE.get(id(clause))
    if hit is not None and hit[0] is clause:
        return hit[1]
    result = frozenset(_collect_clause_vars(clause))
    _CLAUSE_VARS_CACHE[id(clause)] = (clause, result)  # 원본 참조를 함께 들고 있어 id 재사용을 막는다
    return result


def _collect_clause_vars(clause: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(clause, str):
        found.update(VAR_RE.findall(clause))
    elif isinstance(clause, list):
        for x in clause:
            found |= _collect_clause_vars(x)
    elif isinstance(clause, dict):
        for v in clause.values():
            found |= _collect_clause_vars(v)
    return found


def _is_var(x: Any) -> bool:
    return isinstance(x, str) and x.startswith("$")


class RuleEvaluator:
    """InfraGraph 위에서 CompiledRule 목록을 고정점까지 실행한다."""

    def __init__(self, graph: InfraGraph, rules: list[CompiledRule], capability: str, knowledge: str) -> None:
        self.g = graph
        self.rules = rules
        self.cap = CAPABILITY_FACTOR.get(capability, CAPABILITY_FACTOR["medium"])
        self.knowledge = knowledge
        self.facts: set[Fact] = set()
        self._facts_by_kind: dict[str, list[Fact]] = {}
        self._pending: list[tuple[CompiledRule, list[FactPattern], Bind]] = []
        self._top_level: dict[str, int] = {}
        # modifier 결과 캐시: modifier는 IR만 읽으므로 (규칙, modifier, 쓰는 변수 값)이 같으면 결과가 같다
        self._mod_cache: dict[tuple[Any, ...], tuple[tuple[str, float], ...] | None] = {}
        self._semi_naive = True
        self._direct_groups: dict[str, set[str]] = {
            aid: set(a.get("groups") or []) for aid, a in graph.assets.items()
        }

    # ------------------------------------------------------------------ 실행
    def run(
        self, facts: set[Fact], derivs: dict[Fact, list[DerivationStep]], semi_naive: bool = True
    ) -> tuple[set[Fact], dict[Fact, list[DerivationStep]]]:
        """고정점까지 실행한다.

        semi-naive(기본): 두 번째 반복부터는 직전 반복에서 새로 생긴 사실(delta)을 전제로 하나 이상 쓰는
        바인딩만 when 절을 평가한다. when 절은 IR만 읽으므로 옛 사실만 쓰는 바인딩은 결과가 같다.
        uninformed에서 `knows` 전제만 모자랐던 바인딩은 보류 목록에 두고 매 반복 다시 맞춰 본다.
        `semi_naive=False`는 매번 전부 다시 평가하는 기준 구현 (테스트에서 결과 일치 확인용).
        """
        self.facts = set(facts)
        derivs = defaultdict(list, {k: list(v) for k, v in derivs.items()})
        index: dict[tuple[str, Fact, tuple[Fact, ...], str], int] = {}
        active = [r for r in self.rules if r.category != "discovery" or self.knowledge == "uninformed"]
        self._pending = []
        self._semi_naive = semi_naive
        delta: set[Fact] | None = None

        changed = True
        while changed:
            changed = False
            self._index_facts()
            new_steps: list[DerivationStep] = []
            if semi_naive and delta is not None:
                new_steps.extend(self._retry_pending())
            for rule in active:
                new_steps.extend(self._apply(rule, delta if semi_naive else None))
            delta = set()
            for step in new_steps:
                # 같은 규칙·전제·결론이라도 변수 바인딩(note)이 다르면 다른 기회다 (예: 한 서버의 노출 서비스 둘, 11-30 C08)
                key = (step.rule_id, step.conclusion, step.premises, step.note)
                if key in index:
                    # 같은 바인딩이 다른 IR 근거로 다시 나오면 확률이 더 높은 것만 남긴다 (이중 계산 방지)
                    steps = derivs[step.conclusion]
                    i = index[key]
                    if step.prob > steps[i].prob:
                        steps[i] = step
                    continue
                index[key] = len(derivs[step.conclusion])
                derivs[step.conclusion].append(step)
                if step.conclusion not in self.facts:
                    self.facts.add(step.conclusion)
                    delta.add(step.conclusion)
                    changed = True
        self._pending = []
        return self.facts, dict(derivs)

    def _index_facts(self) -> None:
        """반복 시작 시점의 사실 스냅숏을 종류별로 정렬해 둔다 (같은 반복에서 생긴 사실은 다음 반복부터 보인다)."""
        by_kind: dict[str, list[Fact]] = defaultdict(list)
        top: dict[str, int] = {}
        for f in sorted(self.facts, key=str):
            by_kind[f.kind].append(f)
            if f.kind == "foothold":
                top[f.args[0]] = max(top.get(f.args[0], -1), PRIVILEGE_ORDER[f.args[1]])
        self._facts_by_kind = by_kind
        self._top_level = top

    def _match_knows(self, rule: CompiledRule, knows_pats: list[FactPattern], b: Bind) -> Bind | None:
        fb = b
        for kp in knows_pats:
            matched = next(iter(self._match_fact(rule, kp, fb)), None)
            if matched is None:
                return None
            fb = matched
        return fb

    def _retry_pending(self) -> Iterator[DerivationStep]:
        """knows 전제만 모자랐던 바인딩을 다시 맞춘다. 맞으면 단계를 만들고 목록에서 뺀다."""
        keep: list[tuple[CompiledRule, list[FactPattern], Bind]] = []
        for rule, knows_pats, wb in self._pending:
            fb = self._match_knows(rule, knows_pats, wb)
            if fb is None:
                keep.append((rule, knows_pats, wb))
            else:
                yield from self._emit(rule, fb)
        self._pending = keep

    def _apply(self, rule: CompiledRule, delta: set[Fact] | None = None) -> Iterator[DerivationStep]:
        knows_pats: list[FactPattern] = []
        binds: list[Bind] = [Bind()]
        for req in rule.requires:
            if isinstance(req, FactPattern) and req.kind == "knows":
                knows_pats.append(req)
                continue
            alts = req[1] if isinstance(req, tuple) else [req]
            binds = [nb for b in binds for alt in alts for nb in self._match_fact(rule, alt, b)]
            if not binds:
                return

        need_knows = self.knowledge == "uninformed" and bool(knows_pats)
        for b in binds:
            if delta is not None and not any(p in delta for p in b.premises):
                continue  # 이전 반복에서 이미 평가한 바인딩
            for wb in self._solve(rule, list(rule.when), b):
                fb: Bind | None = wb
                if need_knows:
                    fb = self._match_knows(rule, knows_pats, wb)
                    if fb is None:
                        if delta is not None or self._semi_naive:
                            self._pending.append((rule, knows_pats, wb))
                        continue
                yield from self._emit(rule, fb)

    def _emit(self, rule: CompiledRule, b: Bind) -> Iterator[DerivationStep]:
        factor = 1.0  # 확정된 계수 (확신도 1인 근거의 modifiers × 역량 계수)
        cond: list[tuple[tuple[tuple[str, float], ...], float]] = []
        expected = 1.0  # 불확실한 modifier의 기대 계수 (점 추정용)
        have = set(b.evidence)
        for i, (mcond, mf) in enumerate(rule.modifiers):
            ev = self._modifier_evidence(rule, i, mcond, b)
            if ev is None:
                continue
            unsure = tuple(e for e in ev if e not in have and e[1] < 1.0)
            if not unsure:
                factor *= mf
                continue
            q = 1.0
            for _, c in unsure:
                q *= c
            cond.append((unsure, mf))
            expected *= q * mf + (1.0 - q)
        if rule.capability_scale:
            factor *= self.cap
        p = round(min(PROB_MAX, rule.base_mean * factor * expected * b.conf), 4)
        if p <= 0.0:
            return
        sources = tuple(k for k, _ in b.evidence)
        for pat in rule.adds:
            concl = Fact(pat.kind, tuple(str(self._value(a, b)) for a in pat.args))
            if concl in b.premises:
                continue  # 자기 자신을 다시 유도하는 단계는 만들지 않는다
            note = ", ".join(f"{k}={v}" for k, v in b.env if not str(k).startswith("_"))
            yield DerivationStep(rule.id, concl, b.premises, p, note, sources, factor, b.evidence, tuple(cond))

    def _modifier_evidence(
        self, rule: CompiledRule, idx: int, mcond: dict[str, Any], b: Bind
    ) -> tuple[tuple[str, float], ...] | None:
        """modifier가 맞으면 그 modifier 자체가 쓴 근거, 안 맞으면 None (변수 값별 캐시)."""
        names = sorted(_clause_vars(mcond))
        key = (rule.id, idx, b.perm_action, tuple(b.get(n) for n in names))
        if key in self._mod_cache:
            return self._mod_cache[key]
        fresh = Bind(tuple((n, b.get(n)) for n in names if b.has(n)), 1.0, (), (), b.perm_action)
        mb = next(iter(self._solve(rule, [mcond], fresh)), None)
        out = None if mb is None else mb.evidence
        self._mod_cache[key] = out
        return out

    # ------------------------------------------------------------------ 사실 패턴
    def _match_fact(self, rule: CompiledRule, pat: FactPattern, b: Bind) -> Iterator[Bind]:
        if pat.kind == "foothold":
            # foothold(asset, level): level 이상인 거점 사실 하나하나와 맞춘다 (각각 별도 유도 단계 = OR 대안).
            # 11-30 전에는 자산별 최고 수준 하나와만 맞췄는데, 낮은 수준과 높은 수준이 같은 반복에 생기면
            # 낮은 수준 경로(예: user → R10b → admin)가 사라져 확률이 낮아졌다 (표현력 실험 S03)
            a_expr, min_lvl_expr = pat.args
            min_lvl = str(self._value(min_lvl_expr, b) or "none")
            for f in self._facts_by_kind.get("foothold", ()):
                if not priv_at_least(f.args[1], min_lvl):
                    continue
                nb = self._unify(rule, a_expr, f.args[0], b)
                if nb is not None:
                    yield nb.with_premise(f)
            return

        for f in self._facts_by_kind.get(pat.kind, ()):
            if len(f.args) != len(pat.args):
                continue
            nb: Bind | None = b
            for expr, val in zip(pat.args, f.args):
                nb = self._unify(rule, expr, val, nb)
                if nb is None:
                    break
            if nb is not None:
                yield nb.with_premise(f)

    # ------------------------------------------------------------------ 변수
    def _unify(self, rule: CompiledRule, expr: str, value: Any, b: Bind | None) -> Bind | None:
        if b is None:
            return None
        if not _is_var(expr):
            return b if str(expr) == str(value) else None
        var = expr[1:]
        if b.has(var):
            return b if b.get(var) == value else None
        if not self._in_domain(rule, var, value):
            return None
        return b.with_var(var, value)

    def _in_domain(self, rule: CompiledRule, var: str, value: Any) -> bool:
        spec = rule.vars.get(var)
        if spec is None:
            raise RuleEvalError(f"{rule.id}: 선언되지 않은 변수 ${var}")
        vtype = spec.get("type", "asset")
        if vtype == "group":
            return value in self.g.groups
        if vtype == "level":
            return value in PRIVILEGE_ORDER
        if vtype in ("asset", "identity"):
            asset = self.g.assets.get(value) if isinstance(value, str) else None
            if asset is None:
                return False
            if vtype == "identity" and asset.get("type") != "identity":
                return False
            if "asset_type" in spec and asset.get("type") != spec["asset_type"]:
                return False
            if "kind" in spec and asset.get("kind") != spec["kind"]:
                return False
            return True
        return True  # value 등 자유 타입

    def _domain(self, rule: CompiledRule, var: str) -> list[Any]:
        spec = rule.vars.get(var) or {}
        vtype = spec.get("type", "asset")
        if vtype == "group":
            return list(self.g.groups)
        if vtype == "level":
            return list(PRIVILEGE_ORDER)
        if vtype in ("asset", "identity"):
            return [aid for aid in self.g.assets if self._in_domain(rule, var, aid)]
        raise RuleEvalError(f"{rule.id}: ${var}({vtype})는 열거할 수 없음. 먼저 묶는 절이 필요")

    def _value(self, expr: Any, b: Bind) -> Any:
        """$var 또는 $var.attr 값을 꺼낸다. 변수가 아니면 그대로 돌려준다."""
        if not _is_var(expr):
            return expr
        name, _, attr = expr[1:].partition(".")
        val = b.get(name)
        if not attr:
            return val
        asset = self.g.assets.get(val) or {}
        v, _, _ = unwrap_attr(asset.get(attr))
        return v

    def _ground(self, rule: CompiledRule, clause: Any, b: Bind) -> Iterator[Bind]:
        """절에 나오는 묶이지 않은 변수를 도메인에서 열거해 모두 묶는다."""
        unbound = sorted(v for v in _clause_vars(clause) if not b.has(v))
        if not unbound:
            yield b
            return
        var, rest = unbound[0], unbound[1:]
        for val in self._domain(rule, var):
            nb = b.with_var(var, val)
            if rest:
                yield from self._ground(rule, clause, nb)
            else:
                yield nb

    # ------------------------------------------------------------------ when 절
    def _priority(self, clause: dict[str, Any], b: Bind) -> int:
        if all(b.has(v) for v in _clause_vars(clause)):
            return 0
        if set(clause) & GENERATOR_CLAUSES or self._reach_target_var(clause, b) is not None:
            return 1
        return 2

    @staticmethod
    def _reach_target_var(clause: Any, b: Bind) -> str | None:
        """`reaches`에서 출발점만 묶였고 도착점이 묶이지 않은 단순 변수면 그 변수 (후보 열거 가능)."""
        if not isinstance(clause, dict) or len(clause) != 1 or "reaches" not in clause:
            return None
        arg = clause["reaches"]
        to = arg.get("to")
        if not (_is_var(to) and "." not in to) or b.has(to[1:]):
            return None
        unbound = {v for v in _clause_vars(arg) if not b.has(v)}
        return to[1:] if unbound == {to[1:]} else None

    def _solve(self, rule: CompiledRule, clauses: list[dict[str, Any]], b: Bind) -> Iterator[Bind]:
        if not clauses:
            yield b
            return
        idx = min(range(len(clauses)), key=lambda i: (self._priority(clauses[i], b), i))
        clause, rest = clauses[idx], clauses[:idx] + clauses[idx + 1 :]
        for nb in self._eval_clause(rule, clause, b):
            yield from self._solve(rule, rest, nb)

    def _eval_clause(self, rule: CompiledRule, clause: dict[str, Any], b: Bind) -> Iterator[Bind]:
        if not isinstance(clause, dict):
            raise RuleEvalError(f"{rule.id}: when 절은 매핑이어야 함: {clause!r}")
        if len(clause) > 1:
            yield from self._solve(rule, [{k: v} for k, v in clause.items()], b)
            return
        (key, arg), = clause.items()
        handler = getattr(self, f"_c_{key}", None) if key in WHEN_CLAUSES else None
        if handler is None:
            raise RuleEvalError(f"{rule.id}: 알 수 없는 when 절 '{key}'")
        yield from handler(rule, arg, b)

    def _c_all(self, rule: CompiledRule, arg: list[dict[str, Any]], b: Bind) -> Iterator[Bind]:
        yield from self._solve(rule, list(arg), b)

    def _c_any(self, rule: CompiledRule, arg: list[dict[str, Any]], b: Bind) -> Iterator[Bind]:
        for branch in arg:
            yield from self._eval_clause(rule, branch, b)

    def _c_not(self, rule: CompiledRule, arg: dict[str, Any], b: Bind) -> Iterator[Bind]:
        """안쪽 절이 확정으로 맞으면 실패. 불확실한 근거 하나로만 맞으면 그 근거의 부정을 달고 성립 (스펙 3.1).

        안쪽 바인딩 하나가 불확실한 근거를 둘 이상 쓰면 부정이 OR가 되어 근거 목록(AND)으로 적을 수 없으므로
        실패로 본다 (보수적 근사).
        """
        have = set(b.evidence)
        out = b
        for ib in self._eval_clause(rule, arg, b):
            added = [e for e in ib.evidence if e not in have]
            unsure = [e for e in added if e[1] < 1.0]
            if len(unsure) != 1 or len(added) != len(unsure):
                return
            key, conf = negate(*unsure[0])
            out = out.scaled(conf, key)
        yield out

    def _c_neq(self, rule: CompiledRule, arg: list[Any], b: Bind) -> Iterator[Bind]:
        for gb in self._ground(rule, arg, b):
            if self._value(arg[0], gb) != self._value(arg[1], gb):
                yield gb

    def _c_eq(self, rule: CompiledRule, arg: list[Any], b: Bind) -> Iterator[Bind]:
        for gb in self._ground(rule, arg, b):
            if str(self._value(arg[0], gb)) == str(self._value(arg[1], gb)):
                yield gb

    def _c_asset_type(self, rule: CompiledRule, arg: dict[str, Any], b: Bind) -> Iterator[Bind]:
        expr = arg["asset"]
        cands = [self._value(expr, b)] if not _is_var(expr) or b.has(expr[1:]) else self._domain(rule, expr[1:])
        for aid in cands:
            asset = self.g.assets.get(aid)
            if asset and asset.get("type") == arg["type"]:
                nb = self._unify(rule, expr, aid, b)
                if nb is not None:
                    yield nb

    def _c_asset_role(self, rule: CompiledRule, arg: dict[str, Any], b: Bind) -> Iterator[Bind]:
        expr = arg["asset"]
        cands = [self._value(expr, b)] if not _is_var(expr) or b.has(expr[1:]) else list(self.g.assets)
        for aid in cands:
            asset = self.g.assets.get(aid)
            if not asset or asset.get("role") != arg["role"]:
                continue
            nb = self._unify(rule, expr, aid, b)
            if nb is None:
                continue
            if "in_group" not in arg:
                yield nb
                continue
            for gid in sorted(self._direct_groups.get(aid, ())):
                grp = self.g.groups.get(gid)
                if grp is None:
                    continue
                if "group_kind" in arg and grp.get("kind") != arg["group_kind"]:
                    continue
                gb = self._unify(rule, arg["in_group"], gid, nb)
                if gb is not None:
                    yield gb

    def _c_in_group(self, rule: CompiledRule, arg: dict[str, Any], b: Bind) -> Iterator[Bind]:
        """자산이 그룹(조상 그룹 포함)에 속한다."""
        a_expr, g_expr = arg["asset"], arg["group"]
        if _is_var(g_expr) and not b.has(g_expr[1:]) and _is_var(a_expr) and b.has(a_expr[1:]):
            aid = self._value(a_expr, b)
            for gid in sorted(self.g.asset_groups(aid)):
                nb = self._unify(rule, g_expr, gid, b)
                if nb is not None:
                    yield nb
            return
        gids = [self._value(g_expr, b)] if not _is_var(g_expr) or b.has(g_expr[1:]) else self._domain(rule, g_expr[1:])
        for gid in gids:
            gb = self._unify(rule, g_expr, gid, b)
            if gb is None:
                continue
            for aid in self.g.assets_in_group(str(gid)):
                nb = self._unify(rule, a_expr, aid, gb)
                if nb is not None:
                    yield nb

    def _c_group_parent(self, rule: CompiledRule, arg: dict[str, Any], b: Bind) -> Iterator[Bind]:
        for gid, grp in self.g.groups.items():
            parent = grp.get("parent")
            if not parent:
                continue
            nb = self._unify(rule, arg["child"], gid, b)
            nb = self._unify(rule, arg["parent"], parent, nb)
            if nb is not None:
                yield nb

    def _c_same_group(self, rule: CompiledRule, arg: list[Any], b: Bind) -> Iterator[Bind]:
        for gb in self._ground(rule, arg, b):
            a1, a2 = self._value(arg[0], gb), self._value(arg[1], gb)
            if self._direct_groups.get(a1, set()) & self._direct_groups.get(a2, set()):
                yield gb

    def _c_config(self, rule: CompiledRule, arg: list[Any], b: Bind) -> Iterator[Bind]:
        """설정 값이 맞는지. 값이 불확실하면(스펙 3.1) 맞을 수 있는 값마다 "그 값이다" 근거를 단다."""
        for gb in self._ground(rule, arg[0], b):
            aid = self._value(arg[0], gb)
            attr, dist = self.g.config_dist(aid, arg[1])
            for v, p in dist.items():
                if v is None or p <= 0.0:
                    continue
                nb = self._unify(rule, arg[2], v, gb) if _is_var(arg[2]) else (gb if v == arg[2] else None)
                if nb is None:
                    continue
                if p >= 1.0:
                    yield nb
                else:
                    key, q = ev_in(attr, dist, v)
                    yield nb.scaled(q, key)

    def _c_config_set(self, rule: CompiledRule, arg: list[Any], b: Bind) -> Iterator[Bind]:
        for gb in self._ground(rule, arg[0], b):
            val, _, _ = self.g.get_config(self._value(arg[0], gb), arg[1])
            if val not in (None, "", [], {}):
                yield gb

    def _c_not_denied(self, rule: CompiledRule, arg: dict[str, Any], b: Bind) -> Iterator[Bind]:
        for gb in self._ground(rule, arg, b):
            actor, target = self._value(arg["from"], gb), self._value(arg["to"], gb)
            denied = False
            for r in self.g.by_type.get("has_permission", []):
                if r.get("effect") != "deny" or r["from"] != actor:
                    continue
                if not (self.g.matches_target(target, r["to"]) or strip_group_prefix(r["to"]) == target):
                    continue
                act = r.get("action", REL_ATTR_DEFAULTS["action"])
                if gb.perm_action is None or act in (gb.perm_action, "admin"):
                    denied = True
                    break
            if not denied:
                yield gb

    def _c_reaches(self, rule: CompiledRule, arg: dict[str, Any], b: Bind) -> Iterator[Bind]:
        tvar = self._reach_target_var({"reaches": arg}, b)
        if tvar is not None:
            # 도착 자산을 전체 도메인 대신 도달 후보에서 (같은 IR 순서로) 열거한다
            src = self._value(arg["from"], b)
            grounded: Iterator[Bind] = (
                b.with_var(tvar, aid) for aid in self.g.reach_candidates(src) if self._in_domain(rule, tvar, aid)
            )
        else:
            grounded = self._ground(rule, arg, b)
        for gb in grounded:
            src, dst = self._value(arg["from"], gb), self._value(arg["to"], gb)
            port = self._value(arg.get("port"), gb) if "port" in arg else None
            proto = self._value(arg.get("protocol"), gb) if "protocol" in arg else None
            matches = self.g.can_reach(src, dst, port=port, protocol=proto)
            if matches:
                best = max(matches, key=lambda m: m.confidence)
                yield gb.scaled(best.confidence, f"reaches:{src}->{dst}")

    def _endpoint(self, rule: CompiledRule, expr: Any, ref: str, b: Bind, expand: bool) -> Iterator[Bind]:
        """관계 끝점 ref를 expr(변수/상수)와 맞춘다. 그룹 참조는 그룹 변수 또는 소속 자산으로 푼다."""
        if expr is None:
            yield b
            return
        if not _is_var(expr):
            if str(expr) == ref:
                yield b
            return
        var = expr[1:]
        vtype = (rule.vars.get(var) or {}).get("type", "asset")
        if is_group_ref(ref):
            gid = strip_group_prefix(ref)
            if vtype == "group":
                nb = self._unify(rule, expr, gid, b)
                if nb is not None:
                    yield nb
            elif expand:
                for aid in self.g.assets_in_group(gid):
                    nb = self._unify(rule, expr, aid, b)
                    if nb is not None:
                        yield nb
            return
        if vtype == "group":
            return
        nb = self._unify(rule, expr, ref, b)
        if nb is not None:
            yield nb

    def _endpoint_refs(self, rule: CompiledRule, expr: Any, b: Bind) -> list[str] | None:
        """끝점 expr이 이미 정해졌으면 관계에 적혔을 수 있는 참조 목록(자산 id + 소속 그룹 참조), 아니면 None."""
        if expr is None:
            return None
        if not _is_var(expr):
            return [str(expr)]
        var = expr[1:]
        if not b.has(var):
            return None
        val = b.get(var)
        if (rule.vars.get(var) or {}).get("type") == "group":
            return [f"group:{val}"]
        return [val] + [f"group:{gid}" for gid in sorted(self.g.asset_groups(val))]

    def _candidate_relations(self, rule: CompiledRule, rtype: str, arg: dict[str, Any], b: Bind) -> list[dict[str, Any]]:
        """끝점이 정해진 쪽의 인덱스로 후보 관계를 좁힌다. 순서는 IR에 적힌 순서를 유지한다."""
        for side, index in (("from", self.g.rel_index_from), ("to", self.g.rel_index_to)):
            refs = self._endpoint_refs(rule, arg.get(side), b)
            if refs is None:
                continue
            pos: set[int] = set()
            for ref in refs:
                pos.update(index.get((rtype, ref), ()))
            rels = self.g.by_type.get(rtype, [])
            return [rels[i] for i in sorted(pos)]
        return self.g.by_type.get(rtype, [])

    def _c_relation(self, rule: CompiledRule, arg: dict[str, Any], b: Bind) -> Iterator[Bind]:
        rtype = arg["type"]
        attrs = {k: v for k, v in arg.items() if k not in ("type", "from", "to", "action_in", "expand_groups")}
        for r in self._candidate_relations(rule, rtype, arg, b):
            if "action_in" in arg and r.get("action", REL_ATTR_DEFAULTS["action"]) not in arg["action_in"]:
                continue
            expand = arg.get("expand_groups", True) and r.get("inherit") is not False
            rel_key = f"{rtype}:{r['from']}->{r['to']}"
            base = b.scaled(obj_confidence(r), rel_key)
            if r.get("condition"):
                base = base.scaled(CONDITION_FACTOR, f"condition:{rel_key}")
            if rtype == "has_permission":
                base = base.with_action(r.get("action", REL_ATTR_DEFAULTS["action"]))
            for fb in self._endpoint(rule, arg.get("from"), r["from"], base, expand):
                for tb in self._endpoint(rule, arg.get("to"), r["to"], fb, expand):
                    yield from self._rel_attrs(rule, r, rel_key, list(attrs.items()), tb)

    def _rel_attrs(
        self, rule: CompiledRule, r: dict[str, Any], rel_key: str, items: list[tuple[str, Any]], b: Bind
    ) -> Iterator[Bind]:
        """관계 속성 조건. 속성이 불확실하면(스펙 3.1) 맞을 수 있는 값마다 근거를 달아 나눈다."""
        if not items:
            yield b
            return
        (k, expected), rest = items[0], items[1:]
        raw = r.get(k)
        if raw is None:
            default = REL_ATTR_DEFAULTS.get(k)
            dist = {} if default is None else {default: 1.0}
        else:
            dist = attr_distribution(raw, REL_ATTR_DOMAINS.get(k))
        for v, p in dist.items():
            if v is None or p <= 0.0:
                continue
            xb = self._unify(rule, expected, v, b) if _is_var(expected) else (b if v == expected else None)
            if xb is None:
                continue
            if p < 1.0:
                key, q = ev_in(f"{rel_key}.{k}", dist, v)
                xb = xb.scaled(q, key)
            yield from self._rel_attrs(rule, r, rel_key, rest, xb)


# ---------------------------------------------------------------------- 변형 실행
def derive_facts(
    graph: InfraGraph,
    profile: dict[str, Any],
    knowledge: str,
    rules: list[CompiledRule],
) -> tuple[set[Fact], dict[Fact, list[DerivationStep]]]:
    """(profile, knowledge)의 사실·유도 단계를 고정점까지 만든다. 외부 반출 가정(egress)과는 무관하다."""
    facts, derivs = initial_facts(graph, profile, knowledge)
    ev = RuleEvaluator(graph, rules, profile.get("capability", "medium"), knowledge)
    return ev.run(facts, derivs)


def _result(
    graph: InfraGraph,
    profile: dict[str, Any],
    knowledge: str,
    egress: str,
    facts: set[Fact],
    derivs: dict[Fact, list[DerivationStep]],
) -> VariantResult:
    goals, dag = evaluate_goals(graph, facts, derivs, egress)
    return VariantResult(
        profile_id=profile.get("id", "default"),
        knowledge=knowledge,
        egress=egress,
        facts=facts,
        derivations=derivs,
        goals=goals,
        dag=dag,
    )


def run_variant_rules(
    graph: InfraGraph,
    profile: dict[str, Any],
    knowledge: str,
    egress: str,
    rules: list[CompiledRule] | None = None,
) -> VariantResult:
    """단일 (profile, knowledge, egress) 변형을 DSL 규칙으로 고정점까지 실행한다.

    초기 사실은 얇은 엔진과 같은 함수(`common.initial_facts`)를 쓰고, 목표는 역방향 DAG(`dag.py`)로 판정한다.
    """
    if rules is None:
        rules = load_ruleset()
    facts, derivs = derive_facts(graph, profile, knowledge, rules)
    return _result(graph, profile, knowledge, egress, facts, derivs)


def analyze_doc_rules(
    doc: dict[str, Any], rules: list[CompiledRule] | None = None, notes: list[str] | None = None
) -> list[VariantResult]:
    """IR 문서의 모든 공격자 프로필 × 분석 변형을 DSL 규칙으로 실행한다.

    egress 가정은 목표 판정에만 쓰이므로 고정점은 (프로필, knowledge)마다 한 번만 계산하고 공유한다.
    변형마다 사실 집합·유도 사전은 얕은 복사본을 받는다. notes에는 자동 시작점 가정이 덧붙는다.
    """
    base = InfraGraph(doc)
    if rules is None:
        rules = load_ruleset()
    if notes is not None:
        notes.extend(segment_notes(base))
        notes.extend(c2_notes(base))
        notes.extend(record_only_notes(base))
    out: list[VariantResult] = []
    for prof in resolve_profiles(base, notes):
        graph = graph_for_profile(doc, prof, base)
        cache: dict[str, tuple[set[Fact], dict[Fact, list[DerivationStep]]]] = {}
        for var in profile_variants(prof):
            kn = var["knowledge"]
            if kn not in cache:
                cache[kn] = derive_facts(graph, prof, kn, rules)
            facts, derivs = cache[kn]
            out.append(_result(graph, prof, kn, var["egress"], set(facts), dict(derivs)))
    return out
