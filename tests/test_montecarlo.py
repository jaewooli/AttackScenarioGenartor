"""WBS 3.4 몬테카를로 확률: 공유 전제·공유 IR 근거·규칙 분포 공유·순환 우회 경로, 재현성, 샘플 회귀."""

from __future__ import annotations

from pathlib import Path

import pytest

from scengen.engine.dag import CondNode, GoalDag, build_dag
from scengen.engine.model import DerivationStep, Fact
from scengen.engine.montecarlo import MCConfig, attach_mc, estimate_dag, rule_betas
from scengen.engine.rule_eval import analyze_doc_rules, load_ruleset
from scengen.ir import load_ir

SAMPLES = Path(__file__).resolve().parents[1] / "docs" / "samples"

A, B, C, S, X, Y = (Fact("knows", (n,)) for n in "ABCSXY")


def _leaf(f: Fact) -> CondNode:
    return CondNode("fact", fact=f)


def _goal(gid: str, root: CondNode) -> GoalDag:
    return GoalDag(goal_id=gid, harm="misuse", impact_level="high", root=root, achieved=True)


def _init(f: Fact) -> DerivationStep:
    return DerivationStep("INIT", f, (), 1.0)


@pytest.fixture(scope="module")
def rules():
    return load_ruleset()


def test_shared_premise_is_not_independent():
    """B, C가 같은 전제 S(확률 0.1)에서 확실히 나오면 P(B ∧ C) = 0.1. 점 추정은 독립 가정으로 0.01."""
    derivs = {
        A: [_init(A)],
        S: [DerivationStep("FIX", S, (A,), 0.1)],
        B: [DerivationStep("FIX", B, (S,), 1.0)],
        C: [DerivationStep("FIX", C, (S,), 1.0)],
    }
    dag = build_dag([_goal("both", CondNode("all", (_leaf(B), _leaf(C)))), _goal("one", _leaf(B))], derivs)
    assert dag.goals[0].prob == pytest.approx(0.01)
    est = estimate_dag(dag, {}, MCConfig(outer=200, inner=100))
    assert est["both"].mean == pytest.approx(0.1, abs=0.01)
    assert est["both"].mean == pytest.approx(est["one"].mean)


def test_ir_evidence_shared_within_sample():
    """같은 IR 근거(확신도 0.5)를 쓰는 두 단계는 함께 성공·실패한다: P(B ∧ C) = 0.5 (독립이면 0.25)."""
    ev = (("relation:a->b", 0.5),)
    derivs = {
        A: [_init(A)],
        B: [DerivationStep("R-test", B, (A,), 0.5, factor=1.0, evidence=ev)],
        C: [DerivationStep("R-test", C, (A,), 0.5, factor=1.0, evidence=ev)],
    }
    dag = build_dag([_goal("both", CondNode("all", (_leaf(B), _leaf(C))))], derivs)
    est = estimate_dag(dag, {}, MCConfig(outer=2000, inner=10))
    assert est["both"].mean == pytest.approx(0.5, abs=0.04)
    # 바깥 표본마다 근거가 참(P=1) 또는 거짓(P=0)이므로 구간이 [0, 1]로 벌어진다
    assert (est["both"].lo, est["both"].hi) == (0.0, 1.0)


def test_rule_rate_shared_across_steps():
    """같은 규칙 두 단계는 성공률 θ ~ Beta(1, 1)을 공유: P = E[θ²] = 1/3 (독립 점 추정은 1/4)."""
    derivs = {
        A: [_init(A)],
        B: [DerivationStep("R-beta", B, (A,), 0.5, factor=1.0)],
        C: [DerivationStep("R-beta", C, (A,), 0.5, factor=1.0)],
    }
    dag = build_dag([_goal("both", CondNode("all", (_leaf(B), _leaf(C))))], derivs)
    assert dag.goals[0].prob == pytest.approx(0.25)
    est = estimate_dag(dag, {"R-beta": (1.0, 1.0)}, MCConfig(outer=4000, inner=20))
    assert est["both"].mean == pytest.approx(1 / 3, abs=0.03)
    assert est["both"].lo < 0.1 and est["both"].hi > 0.7  # θ 불확실성이 구간 폭으로 나타난다


def test_cyclic_bypass_counted():
    """X ↔ Y 순환: X는 A에서 직접(0.1) 또는 Y를 거쳐 얻는다. 참값 1 - 0.9² = 0.19.
    DAG는 같은 SCC 안 순환 단계를 버려 점 추정이 0.1이지만, 표본 고정점은 모든 단계를 쓴다."""
    derivs = {
        A: [_init(A)],
        X: [DerivationStep("FIX", X, (A,), 0.1), DerivationStep("FIX", X, (Y,), 1.0)],
        Y: [DerivationStep("FIX", Y, (A,), 0.1), DerivationStep("FIX", Y, (X,), 1.0)],
    }
    dag = build_dag([_goal("x", _leaf(X))], derivs)
    assert dag.dropped > 0
    assert dag.goals[0].prob == pytest.approx(0.1)
    est = estimate_dag(dag, {}, MCConfig(outer=200, inner=100))
    assert est["x"].mean == pytest.approx(0.19, abs=0.015)


def test_step_decomposition_matches_point_estimate(rules):
    """평가기가 남긴 분해(factor, evidence)로 다시 계산한 확률이 기록된 점 추정과 같다."""
    doc = load_ir(SAMPLES / "shop-hybrid.ir.yaml")
    rule_by_id = {r.id: r for r in rules}
    n = 0
    for v in analyze_doc_rules(doc, rules):
        for steps in v.derivations.values():
            for s in steps:
                if s.rule_id not in rule_by_id:
                    continue
                assert s.factor is not None
                p = rule_by_id[s.rule_id].base_mean * s.factor
                for items, mf in s.cond_factors:
                    q = 1.0
                    for _, c in items:
                        q *= c
                    p *= q * mf + (1 - q)
                for _, conf in s.evidence:
                    p *= conf
                assert round(min(0.99, p), 4) == s.prob, s
                assert len({k for k, _ in s.evidence}) == len(s.evidence)  # 같은 근거를 두 번 곱하지 않는다
                n += 1
    assert n > 0


@pytest.fixture(scope="module")
def shop_mc(rules):
    doc = load_ir(SAMPLES / "shop-hybrid.ir.yaml")
    res = analyze_doc_rules(doc, rules)
    attach_mc(res, rule_betas(rules), MCConfig(seed=0))
    return res


def test_combined_goal_no_longer_vanishes(shop_mc):
    """shop-hybrid `goal-combined-exfil`(같은 저장소의 두 데이터): 점 추정은 독립 가정으로 ≈ 1e-5 이하,
    몬테카를로는 개별 목표 확률과 비슷해야 한다."""
    checked = 0
    for v in shop_mc:
        goals = {g.goal_id: g for g in v.goals}
        comb, cust = goals["goal-combined-exfil"], goals["goal-customer-exfil"]
        if not comb.achieved:
            continue
        assert comb.prob < 0.1 * comb.mc.mean  # 점 추정(독립 가정)은 결합 목표를 한 자릿수 이상 낮게 잡는다
        # 절대값 대신 상대 기준 (샘플의 통제가 엔진에 반영될 때마다 개별 확률 자체가 바뀌므로)
        assert comb.mc.mean > 50 * max(comb.prob, 1e-6)
        assert comb.mc.mean <= cust.mc.mean + 1e-9
        assert comb.mc.mean >= 0.5 * cust.mc.mean
        checked += 1
    assert checked >= 2


def test_estimates_well_formed(shop_mc):
    for v in shop_mc:
        for g in v.goals:
            assert g.mc is not None
            # 평균은 치우친 분포에서 95% 분위수보다 클 수 있다 (드문 바깥 표본이 평균을 끌어올림)
            assert 0.0 <= g.mc.lo <= g.mc.hi <= 1.0 and 0.0 <= g.mc.mean <= 1.0
            if not g.achieved:
                assert g.mc.mean == 0.0


def test_seed_reproducible(rules):
    doc = load_ir(SAMPLES / "goad-infra.ir.yaml")
    res = analyze_doc_rules(doc, rules)[:2]
    betas = rule_betas(rules)

    def run(seed: int) -> list:
        out = []
        for v in res:
            est = estimate_dag(v.dag, betas, MCConfig(outer=100, inner=50, seed=seed))
            out.append(sorted((k, e.mean, e.lo, e.hi) for k, e in est.items()))
        return out

    assert run(7) == run(7)
    assert run(7) != run(8)
    # 공통 난수: 같은 DAG면 변형이 달라도 같은 값 (egress만 다른 informed 두 변형은 GOAD에서 DAG가 같다)
    assert run(7)[0] == run(7)[1]
