"""스펙 3.1: IR 속성 값의 표본화 (attrs.py, 평가기 config·not·관계 속성, 몬테카를로 구간 근거)."""

from __future__ import annotations

import numpy as np
import pytest

from probes import PROBE_BY_ID, base_infra, goal_probs
from scengen.engine.attrs import attr_distribution, config_domain, ev_in, negate, parse_interval
from scengen.engine.common import resolve_profiles
from scengen.engine.graph import InfraGraph
from scengen.engine.model import Fact
from scengen.engine.montecarlo import MCConfig, _Sampler
from scengen.engine.rule_eval import derive_facts, load_ruleset

PATCH = config_domain("host.patch_currency")  # current, lagging, unsupported


@pytest.fixture(scope="module")
def rules():
    return load_ruleset()


# ------------------------------------------------------------------ 3.1 표
def test_declared_and_plain_values_are_certain():
    assert attr_distribution("lagging", PATCH) == {"lagging": 1.0}
    assert attr_distribution({"value": "lagging", "source": "declared"}, PATCH) == {"lagging": 1.0}


def test_inferred_mixes_value_with_prior():
    """inferred: confidence로 value, 나머지는 사전분포(균등)."""
    d = attr_distribution({"value": "lagging", "source": "inferred", "confidence": 0.7}, PATCH)
    assert d["lagging"] == pytest.approx(0.7 + 0.3 / 3)
    assert d["current"] == pytest.approx(0.1) and d["unsupported"] == pytest.approx(0.1)
    assert sum(d.values()) == pytest.approx(1.0)


def test_assumed_distribution_and_unknown_prior():
    d = attr_distribution({"source": "assumed", "distribution": {"kind": "categorical", "p": {"lagging": 3, "current": 1}}}, PATCH)
    assert d == pytest.approx({"lagging": 0.75, "current": 0.25})
    assert attr_distribution({"source": "unknown"}, PATCH) == pytest.approx({v: 1 / 3 for v in PATCH})
    b = attr_distribution({"source": "assumed", "distribution": {"kind": "bernoulli", "p": 0.2}}, (True, False))
    assert b == pytest.approx({True: 0.2, False: 0.8})
    # categorical 키 'true'/'false'는 참/거짓으로
    c = attr_distribution({"source": "assumed", "distribution": {"kind": "categorical", "p": {"true": 1, "false": 3}}}, (True, False))
    assert c == pytest.approx({True: 0.25, False: 0.75})


def test_value_without_domain_leaves_rest_as_absent():
    """허용값을 모르는 속성(목록형 설정 등)은 나머지 확률이 '값 없음'."""
    d = attr_distribution({"value": ["password"], "source": "inferred", "confidence": 0.6}, None)
    assert d == pytest.approx({("password",): 0.6, None: 0.4})


def test_unwritten_attribute_is_neutral():
    """적지 않은 속성은 분포를 만들지 않는다 (규칙 base가 이미 모름을 평균함 → 이중 계산 방지)."""
    g = InfraGraph(base_infra())
    assert g.config_dist("web-01", "host.patch_currency") == ("", {})


# ------------------------------------------------------------------ 근거 키
def test_interval_keys_and_negation():
    dist = {"current": 0.2, "lagging": 0.5, "unsupported": 0.3}
    key, p = ev_in("config:web-01.host.patch_currency", dist, "lagging")
    attr, inside, lo, hi = parse_interval(key)
    assert attr == "config:web-01.host.patch_currency" and inside and p == pytest.approx(0.5)
    assert (lo, hi) == pytest.approx((0.2, 0.7))
    nkey, nq = negate(key, p)
    assert parse_interval(nkey)[1] is False and nq == pytest.approx(0.5)
    assert negate(*negate("runs:h->s", 0.7)) == ("runs:h->s", pytest.approx(0.7))


def test_values_of_one_attribute_are_exclusive_and_shared():
    """같은 속성의 값 구간은 표본마다 정확히 하나만 참이고, 빈도는 확률과 같다."""
    dist = {"current": 0.2, "lagging": 0.5, "unsupported": 0.3}
    s = _Sampler(MCConfig(outer=20000, inner=1, seed=3), {})
    hits = [s.evidence(*ev_in("a.k", dist, v)) for v in dist]
    total = np.sum(hits, axis=0)
    assert (total == 1).all()
    assert [h.mean() for h in hits] == pytest.approx([0.2, 0.5, 0.3], abs=0.015)
    # 같은 키는 다시 물어도 같은 표본
    assert (s.evidence(*ev_in("a.k", dist, "lagging")) == hits[1]).all()


def test_group_value_shared_by_members():
    """그룹에 적힌 값은 소속 자산 모두가 같은 근거 키(= 같은 표본 값)를 쓴다."""
    doc = base_infra()
    next(g for g in doc["groups"] if g["id"] == "net-dmz")["config"] = {
        "host.patch_currency": {"value": "lagging", "source": "inferred", "confidence": 0.5}}
    doc["assets"].append({"id": "web-02", "type": "host", "groups": ["net-dmz"]})
    g = InfraGraph(doc)
    assert g.config_dist("web-01", "host.patch_currency")[0] == g.config_dist("web-02", "host.patch_currency")[0] \
        == "config:group:net-dmz.host.patch_currency"


# ------------------------------------------------------------------ 평가기
def _mini_llmnr(value) -> dict:
    """사내 단말 둘. ws-a의 레거시 이름 해석 설정만 바꿔 R13(같은 망 스푸핑)이 생기는지 본다."""
    return {
        "ir_version": "0.2",
        "groups": [{"id": "lan", "kind": "subnet"}],
        "assets": [
            {"id": "ws-a", "type": "host", "role": "workstation", "groups": ["lan"],
             "config": {"network.legacy_name_resolution": value}},
            {"id": "ws-b", "type": "host", "role": "workstation", "groups": ["lan"]},
            {"id": "u-b", "type": "identity", "kind": "user"},
        ],
        "relations": [{"type": "session", "from": "u-b", "to": "ws-b", "frequency": "periodic"}],
        "attacker_profiles": [{"id": "in", "start": ["ws-a"], "initial_privilege": "user", "knowledge": "informed"}],
    }


def _r13_steps(doc, rules):
    g = InfraGraph(doc)
    prof = resolve_profiles(g)[0]
    _, derivs = derive_facts(g, prof, "informed", rules)
    return [s for s in derivs.get(Fact.acts_as("u-b"), []) if s.rule_id == "R13"]


def test_wrong_value_alternative_enables_rule(rules):
    """'꺼짐'으로 확정이면 R13 없음. '꺼짐'을 추정(0.6)으로 적으면 나머지 확률의 '켜짐'(0.4 × 1/2)으로 R13이 생긴다."""
    assert _r13_steps(_mini_llmnr(False), rules) == []
    steps = _r13_steps(_mini_llmnr({"value": False, "source": "inferred", "confidence": 0.6}), rules)
    assert steps  # 거점 수준(user, admin)마다 하나씩
    for st in steps:
        (key, q), = [e for e in st.evidence if "legacy_name_resolution" in e[0]]
        assert q == pytest.approx(0.2) and parse_interval(key)[1]


def test_not_clause_negates_uncertain_evidence(rules):
    """R10-unknown의 `not runs`: 서비스 실행 관계가 불확실(0.7)하면 '관계가 없다'(0.3) 근거로 성립한다."""
    doc = base_infra()
    r = next(r for r in doc["relations"] if r["type"] == "runs" and r["from"] == "web-01")
    r["source"], r["confidence"] = "inferred", 0.7
    g = InfraGraph(doc)
    _, derivs = derive_facts(g, resolve_profiles(g)[0], "informed", rules)
    st = [s for s in derivs[Fact.foothold("web-01", "user")] if s.rule_id == "R10-unknown"]
    assert st and any(k == "!runs:web-01->svc-web" and q == pytest.approx(0.3) for k, q in st[0].evidence)


# ------------------------------------------------------------------ 결과 크기
def _p(pid: str, rules) -> float:
    doc = base_infra()
    PROBE_BY_ID[pid].edit(doc)
    return goal_probs(doc, rules)[PROBE_BY_ID[pid].goal]


def test_distribution_equal_to_declared_when_certain(rules):
    """분포가 한 값에 몰리면(lagging 1.0) 확정 값과 같은 결과."""
    doc = base_infra()
    next(a for a in doc["assets"] if a["id"] == "web-01")["config"] = {
        "host.patch_currency": {"source": "assumed", "distribution": {"kind": "categorical", "p": {"lagging": 1.0}}}}
    assert goal_probs(doc, rules)["g-dom"] == pytest.approx(_p("S01", rules))


def test_uncertain_values_sit_between(rules):
    base = goal_probs(base_infra(), rules)
    assert base["g-dom"] < _p("U02", rules) < _p("S01", rules)        # lagging 0.8 < lagging 확정
    assert _p("N11", rules) < _p("U03", rules) < base["g-exfil"]     # DLP 확정 < DLP 추정 0.5 < DLP 없음
