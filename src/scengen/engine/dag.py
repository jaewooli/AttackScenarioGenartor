"""목표에서 거꾸로 펼친 AND/OR 공격 DAG (WBS 3.3, docs/ir-spec.md 10장).

입력은 평가기가 고정점까지 만든 유도 그래프(사실 → 유도 단계 목록)다. 여기서:

1. **목표 조건 트리**: 목표의 `condition`(all/any/잎)을 조건 노드로 옮긴다. 잎은 사실 노드를 가리킨다.
2. **역방향 펼침 + tabling**: 목표 잎 사실에서 출발해 유도 단계의 전제를 거꾸로 따라간다.
   사실 노드는 한 번만 펼치고 모든 목표가 공유한다. 목표와 상관없는 사실은 DAG에 들어오지 않는다.
3. **순환 끊기**: 사실 의존 그래프(결론 → 전제)의 강결합 요소(SCC)를 구한다.
   - 전제가 다른 SCC에 있는 단계는 항상 남긴다 (순환이 생길 수 없음).
   - 같은 SCC 안에서는 전제의 순위(최단 유도 깊이)가 결론보다 낮은 단계만 남긴다.
   그래서 (SCC 위상 순서, 순위)가 위상 순서가 되고, 모든 사실은 최단 유도 단계를 하나 이상 가진다.
   11-28 임시 계산(순위만 사용)은 순환과 무관한 우회 경로까지 버렸는데, 여기서는 SCC 밖 우회 경로를 모두 남긴다.
4. **확률(점 추정)**: AND = 곱, OR = noisy-OR. 공유 전제를 독립으로 보므로 근사다.
   분포·공유 표본 기반 계산은 `montecarlo.py`(WBS 3.4)가 한다. 표본 안에서는 순환을 끊을 필요가 없으므로
   몬테카를로는 순환이라 뺀 단계까지 포함한 `all_steps`를 쓴다.

재현성: 사실은 문자열 순서, 단계는 유도 그래프에 기록된 순서로 순회한다.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .common import egress_path, expected_factor
from .goals import generate_auto_goals
from .graph import InfraGraph, is_group_ref, strip_group_prefix
from .model import DerivationStep, Fact, GoalOutcome, priv_at_least


@dataclass(frozen=True)
class CondNode:
    """목표 조건 트리의 노드. op: all | any | fact | never | always.

    `fact` 잎의 `factor`는 사실 확률에 곱하는 상수다 (예: 외부 반출 경로 확신도).
    `never`는 판정 시점에 성립할 수 없는 잎(사실이 유도되지 않음, 반출 경로 없음)이다.
    `always`는 변형의 가정으로 이미 성립한 잎이다 (informed 변형의 `knows`).
    """

    op: str
    children: tuple[CondNode, ...] = ()
    fact: Fact | None = None
    factor: float = 1.0
    label: str = ""
    evidence_key: str = ""  # factor를 몬테카를로 근거로 뽑을 때의 키 (같은 반출 경로를 쓰는 잎끼리 공유)

    def leaf_facts(self) -> list[Fact]:
        if self.op == "fact":
            return [self.fact] if self.fact is not None else []
        return [f for c in self.children for f in c.leaf_facts()]


NEVER = CondNode("never")
ALWAYS = CondNode("always")

# 스키마가 허용하는 조건 잎 (스펙 8.3). 엔진이 모르는 잎이 조용히 NEVER가 되지 않도록 여기서 확인한다
LEAF_KINDS = ("exfiltrated", "read", "tampered", "destroyed", "disrupted", "misused",
              "acts_as", "has_credential", "controls", "privilege", "knows")


@dataclass
class GoalDag:
    """목표 1건: 조건 트리와 판정 결과."""

    goal_id: str
    harm: str
    impact_level: str
    root: CondNode
    achieved: bool = False
    prob: float = 0.0


@dataclass
class AttackDag:
    """변형 1건의 목표 DAG. 사실 노드(OR)와 유도 단계(AND)를 모든 목표가 공유한다."""

    goals: list[GoalDag]
    steps: dict[Fact, list[DerivationStep]] = field(default_factory=dict)  # 남긴 단계 (DAG 간선)
    all_steps: dict[Fact, list[DerivationStep]] = field(default_factory=dict)  # 목표 쪽 모든 단계 (순환 단계 포함, 몬테카를로용)
    rank: dict[Fact, int] = field(default_factory=dict)
    scc: dict[Fact, int] = field(default_factory=dict)
    prob: dict[Fact, float] = field(default_factory=dict)
    best: dict[Fact, DerivationStep] = field(default_factory=dict)
    dropped: int = 0  # 같은 SCC 안에서 순환을 끊느라 뺀 단계 수 (목표 쪽으로 펼친 범위 안에서)

    @property
    def order(self) -> list[Fact]:
        """위상 순서 (전제가 먼저)."""
        return sorted(self.steps, key=lambda f: (self.scc[f], self.rank[f], str(f)))

    def stats(self) -> dict[str, int]:
        return {
            "goals": len(self.goals),
            "facts": len(self.steps),
            "steps": sum(len(v) for v in self.steps.values()),
            "dropped_cyclic_steps": self.dropped,
            "sccs": len(set(self.scc.values())),
        }

    def subdag(self, goal_id: str) -> set[Fact]:
        """목표 1건의 DAG에 속한 사실 (남긴 단계로 도달 가능한 것)."""
        goal = next(g for g in self.goals if g.goal_id == goal_id)
        seen: set[Fact] = set()
        stack = [f for f in goal.root.leaf_facts() if f in self.steps]
        while stack:
            f = stack.pop()
            if f in seen:
                continue
            seen.add(f)
            for s in self.steps[f]:
                stack.extend(p for p in s.premises if p not in seen)
        return seen

    def representative_path(self, fact: Fact) -> list[DerivationStep]:
        """확률 기여가 가장 큰 단계를 따라 내려간 대표 경로 (공유 하위 단계는 한 번만, 전제가 먼저)."""
        path: list[DerivationStep] = []
        seen: set[Fact] = set()
        stack: list[tuple[Fact, bool]] = [(fact, False)]
        while stack:
            f, expanded = stack.pop()
            if expanded:
                path.append(self.best[f])
                continue
            if f in seen or f not in self.best:
                continue
            seen.add(f)
            stack.append((f, True))
            for pr in reversed(self.best[f].premises):
                stack.append((pr, False))
        return path


# ---------------------------------------------------------------------- 조건 트리
def build_condition(
    cond: dict[str, Any],
    graph: InfraGraph,
    facts: set[Fact],
    egress: str,
) -> CondNode:
    """IR 목표 조건을 조건 노드로 옮긴다 (스펙 8.3: all/any 중첩 + 잎). 성립할 수 없는 잎은 NEVER.

    잎 의미:
    - exfiltrated: data_access(d, read) × 반출 경로 확신도 / read: data_access(d, read) / tampered·destroyed: data_access(d, write)
    - disrupted: 업무 서비스·의존 자산·그 실행 호스트 중 하나의 admin 이상 거점
    - misused: 대상 종류에 따라 그룹 → controls, 신원 → acts_as, 자격증명 → has_credential, 데이터 → 쓰기,
      업무 서비스 → disrupted와 같은 거점, 그 밖의 자산(호스트·서비스·장비·저장소·정책) → admin 이상 거점
    - privilege: {asset, level} → 그 수준 이상의 거점 / acts_as, has_credential, controls: 그 사실
    - knows: uninformed 변형에서는 그 사실, informed 변형(구조를 안다고 가정, knows 사실 없음)에서는 이미 성립
    """
    if "all" in cond:
        return CondNode("all", tuple(build_condition(c, graph, facts, egress) for c in cond["all"]))
    if "any" in cond:
        return CondNode("any", tuple(build_condition(c, graph, facts, egress) for c in cond["any"]))

    def leaf(f: Fact, factor: float = 1.0, label: str = "", key: str = "") -> CondNode:
        return CondNode("fact", fact=f, factor=factor, label=label, evidence_key=key) if f in facts else NEVER

    if "exfiltrated" in cond:
        did = str(cond["exfiltrated"])
        ok, p, src = egress_path(graph, facts, did, egress)
        key = f"egress:{src}" if src else ""
        return leaf(Fact.data_access(did, "read"), p, f"egress={egress}", key) if ok else NEVER
    if "read" in cond:
        return leaf(Fact.data_access(str(cond["read"]), "read"))
    if "tampered" in cond:
        return leaf(Fact.data_access(str(cond["tampered"]), "write"))
    if "destroyed" in cond:
        # 변경 불가·분리 보관된 사본이 있으면 쓰기 권한을 얻어도 데이터가 사라지지 않는다 (11-30 키 정리)
        did = str(cond["destroyed"])
        survive = _backup_factor(graph, did)
        if survive <= 0.0:
            return NEVER
        return leaf(Fact.data_access(did, "write"), survive, "backup", f"backup:{did}" if survive < 1.0 else "")
    if "disrupted" in cond:
        return _service_control(str(cond["disrupted"]), graph, facts, "disrupt")
    if "misused" in cond:
        target = str(cond["misused"])
        if is_group_ref(target) or target in graph.groups:
            return leaf(Fact.controls(strip_group_prefix(target)))
        kind = (graph.assets.get(target) or {}).get("type")
        if kind == "identity":
            return leaf(Fact.acts_as(target))
        if kind == "credential":
            return leaf(Fact.has_credential(target))
        if kind == "data":
            return leaf(Fact.data_access(target, "write"))
        if kind == "business_service":
            return _service_control(target, graph, facts, "misuse")
        holders = [target] + [r["from"] for r in graph.by_type.get("hosts", []) if r["to"] == target]
        alts = []
        for h in holders:
            ot = _ot_factor(graph, h)
            alts += [CondNode("fact", fact=n.fact, label=n.label, factor=ot, evidence_key=f"ot:{h}" if ot < 1.0 else "")
                     for n in _footholds_at_least(facts, h, "admin", f"misuse via {h}")]
        return _any_or_never(alts)
    if "privilege" in cond:
        spec = cond["privilege"] or {}
        return _any_or_never(_footholds_at_least(facts, str(spec.get("asset")), str(spec.get("level", "admin")), "privilege"))
    if "knows" in cond:
        f = Fact.knows(str(cond["knows"]))
        if f in facts:
            return leaf(f)
        return ALWAYS if not any(x.kind == "knows" for x in facts) else NEVER
    if "acts_as" in cond:
        return leaf(Fact.acts_as(str(cond["acts_as"])))
    if "has_credential" in cond:
        return leaf(Fact.has_credential(str(cond["has_credential"])))
    if "controls" in cond:
        return leaf(Fact.controls(strip_group_prefix(str(cond["controls"]))))
    raise ValueError(f"알 수 없는 목표 조건 잎: {sorted(cond)} (허용: {LEAF_KINDS})")


def _footholds_at_least(facts: set[Fact], asset: str, level: str, label: str) -> list[CondNode]:
    """asset의 level 이상 거점 사실 각각 (OR 대안). 최고 수준 하나만 보면 낮은 수준 경로를 놓친다."""
    return [
        CondNode("fact", fact=f, label=label)
        for f in sorted(facts, key=str)
        if f.kind == "foothold" and f.args[0] == asset and priv_at_least(f.args[1], level)
    ]


def _any_or_never(alts: list[CondNode]) -> CondNode:
    return CondNode("any", tuple(alts)) if alts else NEVER


def _service_control(biz: str, graph: InfraGraph, facts: set[Fact], verb: str) -> CondNode:
    """업무 서비스 자체 또는 의존 자산(과 그 실행 호스트) 중 하나의 admin 이상 거점."""
    deps = [r["to"] for r in graph.by_type.get("depends_on", []) if r["from"] == biz]
    alts: list[CondNode] = []
    for cid in [biz] + deps:
        for hid in [cid] + [r["from"] for r in graph.by_type.get("runs", []) if r["to"] == cid]:
            ot = _ot_factor(graph, hid)
            for n in _footholds_at_least(facts, hid, "admin", f"{verb} via {hid}"):
                alts.append(CondNode("fact", fact=n.fact, label=n.label, factor=ot,
                                     evidence_key=f"ot:{hid}" if ot < 1.0 else ""))
    return _any_or_never(alts)


# 백업 보호: 저장소별로 사본이 살아남지 못할 확률에 곱한다. 제어기 잠금: 공정 중단·변조가 통할 확률에 곱한다
BACKUP_FACTORS = {"storage.immutable": {True: 0.0}, "storage.offsite": {True: 0.7}}
OT_FACTORS = {"ot.operating_mode_locked": {True: 0.4}, "ot.variable_write_restricted": {True: 0.6}}
OT_ROLES = ("plc", "hmi", "scada_server")


def _backup_factor(graph: InfraGraph, data_id: str) -> float:
    """데이터를 담은 저장소 중 보호된 사본이 하나라도 살아남으면 파괴 실패. 반환 = 파괴가 통할 확률."""
    f = 1.0
    for r in graph.by_type.get("contains", []):
        if r["to"] != data_id:
            continue
        for key, factors in BACKUP_FACTORS.items():
            f *= expected_factor(graph, r["from"], key, factors)
    return f


def _ot_factor(graph: InfraGraph, host_id: str) -> float:
    if (graph.assets.get(host_id) or {}).get("role") not in OT_ROLES:
        return 1.0
    f = 1.0
    for key, factors in OT_FACTORS.items():
        f *= expected_factor(graph, host_id, key, factors)
    return f


def _achieved(node: CondNode) -> bool:
    if node.op in ("fact", "always"):
        return True
    if node.op == "all":
        return bool(node.children) and all(_achieved(c) for c in node.children)
    if node.op == "any":
        return any(_achieved(c) for c in node.children)
    return False


def _cond_prob(node: CondNode, prob: dict[Fact, float]) -> float:
    """조건 트리 확률 (AND = 곱, OR = noisy-OR). 중간 반올림은 하지 않는다 (작은 결합 목표가 0이 되던 문제)."""
    if node.op == "always":
        return 1.0
    if node.op == "fact":
        return prob.get(node.fact, 0.0) * node.factor  # type: ignore[arg-type]
    if node.op == "all":
        if not _achieved(node):
            return 0.0
        p = 1.0
        for c in node.children:
            p *= _cond_prob(c, prob)
        return p
    if node.op == "any":
        fail = 1.0
        for c in node.children:
            if _achieved(c):
                fail *= max(0.0, 1.0 - _cond_prob(c, prob))
        return 1.0 - fail if _achieved(node) else 0.0
    return 0.0


# ---------------------------------------------------------------------- DAG 구성
def _backward_closure(roots: list[Fact], derivs: dict[Fact, list[DerivationStep]]) -> list[Fact]:
    """목표 잎에서 전제를 거꾸로 따라간 사실 (tabling: 사실마다 한 번만 펼친다). 결과는 문자열 순서."""
    seen: set[Fact] = set()
    stack = sorted(set(roots), key=str, reverse=True)
    while stack:
        f = stack.pop()
        if f in seen:
            continue
        seen.add(f)
        for s in derivs.get(f, ()):
            for p in s.premises:
                if p not in seen:
                    stack.append(p)
    return sorted(seen, key=str)


def _ranks(nodes: list[Fact], derivs: dict[Fact, list[DerivationStep]]) -> dict[Fact, int]:
    """최단 유도 깊이 (전제 없는 단계 = 0, 그 밖 = 1 + 전제 순위 최댓값). 층별 선형 시간."""
    node_set = set(nodes)
    waiting: dict[Fact, list[tuple[Fact, int]]] = defaultdict(list)  # 전제 → (결론, 단계 번호)
    remaining: dict[tuple[Fact, int], int] = {}
    rank: dict[Fact, int] = {}
    layer: list[Fact] = []
    for f in nodes:
        for i, s in enumerate(derivs.get(f, ())):
            prem = set(s.premises)
            if not prem <= node_set:
                continue
            if not prem:
                if f not in rank:
                    rank[f] = 0
                    layer.append(f)
                continue
            remaining[(f, i)] = len(prem)
            for p in prem:
                waiting[p].append((f, i))
    depth = 0
    while layer:
        nxt: list[Fact] = []
        for p in layer:
            for key in waiting.get(p, ()):
                remaining[key] -= 1
                if remaining[key] == 0 and key[0] not in rank:
                    rank[key[0]] = depth + 1
                    nxt.append(key[0])
        layer, depth = nxt, depth + 1
    return rank


def _sccs(nodes: list[Fact], succ: dict[Fact, list[Fact]]) -> dict[Fact, int]:
    """Tarjan (반복형). 반환 번호는 SCC가 완성된 순서 = 의존 대상이 먼저 (결론 → 전제 간선 기준)."""
    index: dict[Fact, int] = {}
    low: dict[Fact, int] = {}
    on_stack: set[Fact] = set()
    stack: list[Fact] = []
    comp: dict[Fact, int] = {}
    counter = 0
    n_comp = 0
    for root in nodes:
        if root in index:
            continue
        work: list[tuple[Fact, int]] = [(root, 0)]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            v, i = work[-1]
            nbrs = succ.get(v, [])
            if i < len(nbrs):
                work[-1] = (v, i + 1)
                w = nbrs[i]
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    work.append((w, 0))
                elif w in on_stack:
                    low[v] = min(low[v], index[w])
                continue
            work.pop()
            if work:
                u = work[-1][0]
                low[u] = min(low[u], low[v])
            if low[v] == index[v]:
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp[w] = n_comp
                    if w == v:
                        break
                n_comp += 1
    return comp


def build_dag(goals: list[GoalDag], derivs: dict[Fact, list[DerivationStep]]) -> AttackDag:
    """목표 조건 트리에서 출발해 공유 AND/OR DAG를 만들고 사실 확률을 계산한다."""
    roots = [f for g in goals for f in g.root.leaf_facts()]
    nodes = _backward_closure(roots, derivs)
    rank = _ranks(nodes, derivs)
    nodes = [f for f in nodes if f in rank]  # 순환으로만 지지되는 사실은 없다 (고정점이 만든 사실이므로). 방어용

    succ: dict[Fact, list[Fact]] = {}
    for f in nodes:
        seen: dict[Fact, None] = {}
        for s in derivs.get(f, ()):
            for p in s.premises:
                seen.setdefault(p, None)
        succ[f] = list(seen)
    scc = _sccs(nodes, succ)

    dag = AttackDag(goals=goals, rank=rank, scc=scc)
    kept_all: dict[Fact, list[DerivationStep]] = {}
    for f in nodes:
        kept: list[DerivationStep] = []
        for s in derivs.get(f, ()):
            if any(p not in rank for p in s.premises):
                continue
            if all(scc[p] != scc[f] or rank[p] < rank[f] for p in s.premises):
                kept.append(s)
            else:
                dag.dropped += 1
        kept_all[f] = kept
    dag.all_steps = {f: [s for s in derivs.get(f, ()) if all(p in rank for p in s.premises)] for f in nodes}
    # 버린 순환 단계로만 이어지던 사실은 목표와 무관해졌으므로 남긴 단계로 다시 거꾸로 펼친다
    for f in _backward_closure(roots, kept_all):
        if f in kept_all:
            dag.steps[f] = kept_all[f]

    for f in dag.order:
        fail_all = 1.0
        best_val = -1.0
        for s in dag.steps[f]:
            v = s.prob
            for p in s.premises:
                v *= dag.prob[p]
            fail_all *= max(0.0, 1.0 - v)
            if v > best_val:
                best_val, dag.best[f] = v, s
        dag.prob[f] = 1.0 - fail_all

    for g in goals:
        g.achieved = _achieved(g.root)
        g.prob = round(_cond_prob(g.root, dag.prob), 6) if g.achieved else 0.0  # 반올림은 마지막에 한 번만
    return dag


def evaluate_goals(
    graph: InfraGraph,
    facts: set[Fact],
    derivs: dict[Fact, list[DerivationStep]],
    egress: str,
) -> tuple[list[GoalOutcome], AttackDag]:
    """IR 목표(없으면 자동 생성 목표)를 DAG로 판정한다. 대표 경로는 목표 잎 사실마다 하나."""
    raw_goals = graph.doc.get("impact_goals") or generate_auto_goals(graph)
    goal_dags = [
        GoalDag(
            goal_id=g["id"],
            harm=g["harm"],
            impact_level=(g.get("impact") or {}).get("level", "medium"),
            root=build_condition(g["condition"], graph, facts, egress),
        )
        for g in raw_goals
    ]
    dag = build_dag(goal_dags, derivs)
    outcomes = [
        GoalOutcome(
            goal_id=g.goal_id,
            harm=g.harm,
            achieved=g.achieved,
            impact_level=g.impact_level,
            prob=g.prob,
            paths=[dag.representative_path(f) for f in g.root.leaf_facts()] if g.achieved else [],
        )
        for g in goal_dags
    ]
    return outcomes, dag
