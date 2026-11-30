"""역방향 AND/OR DAG(WBS 3.3)와 semi-naive 평가 테스트."""

import time
from pathlib import Path

import pytest

from scengen.engine import Fact, InfraGraph
from scengen.engine.common import initial_facts, resolve_profiles
from scengen.engine.dag import CondNode, GoalDag, build_dag
from scengen.engine.model import DerivationStep
from scengen.engine.rule_eval import RuleEvaluator, analyze_doc_rules, load_ruleset
from scengen.ir import load_ir
from scengen.ir.validate import validate_ir

from synth_infra import make_synth_ir

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "docs" / "samples"


@pytest.fixture(scope="module")
def rules():
    return load_ruleset()


def _docs():
    return {
        "shop-hybrid": load_ir(SAMPLES / "shop-hybrid.ir.yaml"),
        "goad-infra": load_ir(SAMPLES / "goad-infra.ir.yaml"),
        "synth4": make_synth_ir(4),
    }


# ---------------------------------------------------------------------- 손으로 만든 유도 그래프
def _f(name: str) -> Fact:
    return Fact("acts_as", (name,))


def _step(concl: str, prems: tuple[str, ...], p: float) -> DerivationStep:
    return DerivationStep("T", _f(concl), tuple(_f(x) for x in prems), p)


def _derivs(*steps: DerivationStep) -> dict[Fact, list[DerivationStep]]:
    out: dict[Fact, list[DerivationStep]] = {}
    for s in steps:
        out.setdefault(s.conclusion, []).append(s)
    return out


def _goal(fact: str) -> GoalDag:
    return GoalDag("g", "misuse", "high", CondNode("fact", fact=_f(fact)))


def test_dag_keeps_non_cyclic_detour():
    """순환이 없는 더 깊은 우회 경로는 남긴다 (순위만 쓰던 임시 계산은 버렸음)."""
    derivs = _derivs(
        _step("s", (), 1.0),
        _step("x", ("s",), 0.5),
        _step("z", ("s",), 0.5),
        _step("y", ("z",), 0.5),
        _step("g", ("x",), 0.5),  # 순위 2
        _step("g", ("y",), 0.5),  # 순위 3 경로, 순환 아님
    )
    goal = _goal("g")
    dag = build_dag([goal], derivs)
    assert dag.dropped == 0
    assert len(dag.steps[_f("g")]) == 2
    expected = 1 - (1 - 0.5 * 0.5) * (1 - 0.5 * 0.25)
    assert goal.prob == pytest.approx(expected)


def test_dag_breaks_cycles_and_prunes_irrelevant():
    derivs = _derivs(
        _step("s", (), 1.0),
        _step("a", ("s",), 0.5),
        _step("b", ("a",), 0.5),
        _step("a", ("b",), 0.9),  # a ↔ b 순환
        _step("g", ("b",), 0.8),
        _step("other", ("s",), 0.9),  # 목표와 무관
    )
    goal = _goal("g")
    dag = build_dag([goal], derivs)
    assert _f("other") not in dag.steps
    assert dag.dropped == 1
    assert dag.scc[_f("a")] == dag.scc[_f("b")]
    assert goal.achieved and goal.prob == pytest.approx(0.5 * 0.5 * 0.8)
    path = dag.representative_path(_f("g"))
    assert [s.conclusion for s in path] == [_f("s"), _f("a"), _f("b"), _f("g")]


def test_unreachable_goal_is_empty():
    goal = GoalDag("g", "misuse", "high", CondNode("all", (CondNode("fact", fact=_f("s")), CondNode("never"))))
    dag = build_dag([goal], _derivs(_step("s", (), 1.0)))
    assert not goal.achieved and goal.prob == 0.0


# ---------------------------------------------------------------------- 샘플 DAG 성질
@pytest.mark.parametrize("name", ["shop-hybrid", "goad-infra", "synth4"])
def test_dag_is_topologically_ordered(name, rules):
    for v in analyze_doc_rules(_docs()[name], rules):
        dag = v.dag
        assert dag is not None
        key = {f: (dag.scc[f], dag.rank[f]) for f in dag.steps}
        relevant: set[Fact] = set()
        for g in dag.goals:
            relevant |= dag.subdag(g.goal_id)
        assert relevant == set(dag.steps)  # 목표와 무관한 사실은 없다
        for f, steps in dag.steps.items():
            assert steps, f"{f}: 남은 유도 단계가 없음"
            for s in steps:
                assert all(key[p] < key[f] for p in s.premises), (f, s)
        for g in v.goals:
            for path in g.paths:
                seen: set[Fact] = set()
                for s in path:
                    assert all(p in seen for p in s.premises)
                    seen.add(s.conclusion)


def test_goal_dag_shared_across_goals(rules):
    """여러 목표가 같은 사실 노드를 공유한다 (tabling)."""
    v = analyze_doc_rules(_docs()["shop-hybrid"], rules)[0]
    subs = [v.dag.subdag(g.goal_id) for g in v.dag.goals if g.achieved]
    assert len(subs) >= 2
    assert set.intersection(*subs)
    assert sum(len(s) for s in subs) > len(v.dag.steps)


# ---------------------------------------------------------------------- semi-naive
@pytest.mark.parametrize("name", ["shop-hybrid", "goad-infra", "synth4"])
def test_semi_naive_matches_naive(name, rules):
    doc = _docs()[name]
    graph = InfraGraph(doc)
    for prof in resolve_profiles(graph):
        for kn in ("informed", "uninformed"):
            results = []
            for semi in (False, True):
                facts, derivs = initial_facts(graph, prof, kn)
                ev = RuleEvaluator(graph, rules, prof.get("capability", "medium"), kn)
                facts, derivs = ev.run(facts, derivs, semi_naive=semi)
                steps = {(s.rule_id, s.conclusion, s.premises, s.prob) for v in derivs.values() for s in v}
                results.append((facts, steps))
            assert results[0] == results[1], f"{name}/{prof['id']}/{kn}"


# ---------------------------------------------------------------------- 규모
def test_synth_infra_is_valid():
    res = validate_ir(make_synth_ir(3))
    assert res.ok, res.errors
    assert not res.warnings


def test_scale_regression(rules):
    """합성 인프라 184 자산(서브넷 14개), 변형 4개를 수 초 안에 분석한다 (11-30 측정 약 1.3초)."""
    doc = make_synth_ir(14)
    t = time.perf_counter()
    res = analyze_doc_rules(doc, rules)
    elapsed = time.perf_counter() - t
    assert len(doc["assets"]) == 184
    assert len(res) == 4
    for v in res:
        # 서브넷마다 데이터 반출·변조 목표 2개 + 도메인 장악 1개, 모두 사슬을 따라 도달 가능.
        # 합성 인프라에는 밖으로 나가는 도달성이 없으므로 from_ir에서는 반출 목표만 미달성
        assert len(v.goals) == 2 * 14 + 1
        missed = {g.goal_id for g in v.goals if not g.achieved}
        if v.egress == "assumed_open":
            assert not missed
        else:
            assert missed == {f"auto-exfil-data-{k}" for k in range(14)}
    takeover = {v.knowledge: next(g for g in v.goals if g.goal_id.startswith("auto-takeover")) for v in res}
    assert 0 < takeover["uninformed"].prob <= takeover["informed"].prob
    assert elapsed < 10.0, f"{elapsed:.1f}초"
