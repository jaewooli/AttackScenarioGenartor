"""스펙 8.3 목표 조건: 스키마가 허용하는 모든 잎과 all/any 중첩이 엔진에서 판정되는지."""

from __future__ import annotations

import pytest

from probes import base_infra
from scengen.engine.dag import LEAF_KINDS, build_condition
from scengen.engine.graph import InfraGraph
from scengen.engine.montecarlo import MCConfig, attach_mc, rule_betas
from scengen.engine.rule_eval import analyze_doc_rules, load_ruleset
from scengen.ir.validate import validate_ir

MC = MCConfig(outer=100, inner=400, seed=0)


@pytest.fixture(scope="module")
def rules():
    return load_ruleset()


def _goals(conds: dict[str, dict], rules, knowledge: str = "informed") -> dict:
    doc = base_infra()
    doc["impact_goals"] = [{"id": gid, "harm": "misuse", "condition": c, "impact": {"level": "high"}}
                           for gid, c in conds.items()]
    doc["attacker_profiles"][0]["knowledge"] = knowledge
    res = validate_ir(doc)
    assert res.ok, [str(i) for i in res.errors]
    v = analyze_doc_rules(doc, rules)[:1]
    attach_mc(v, rule_betas(rules), MC)
    return {g.goal_id: g for g in v[0].goals}


def test_schema_leaf_kinds_all_handled():
    import json
    from pathlib import Path

    schema = json.loads((Path(__file__).resolve().parents[1] / "src/scengen/schema/ir.schema.json").read_text())
    assert set(schema["$defs"]["condition_leaf"]["propertyNames"]["enum"]) == set(LEAF_KINDS)


def test_unknown_leaf_is_an_error_not_silent_never():
    g = InfraGraph(base_infra())
    with pytest.raises(ValueError):
        build_condition({"owned": "web-01"}, g, set(), "from_ir")


def test_every_leaf_kind_is_judged(rules):
    gs = _goals({
        "misused-group": {"misused": "group:dom-corp"},
        "controls": {"controls": "group:dom-corp"},
        "misused-identity": {"misused": "u-admin"},
        "misused-host": {"misused": "web-01"},
        "misused-cred": {"misused": "cred-db"},
        "misused-data": {"misused": "data-cust"},
        "privilege-admin": {"privilege": {"asset": "web-01", "level": "admin"}},
        "privilege-user": {"privilege": {"asset": "web-01", "level": "user"}},
        "knows": {"knows": "dc-01"},
        "read": {"read": "data-cust"},
        "tampered": {"tampered": "data-cust"},
        "has_credential": {"has_credential": "cred-db"},
        "acts_as": {"acts_as": "u-admin"},
    }, rules)
    for gid, g in gs.items():
        assert g.achieved and g.mc.mean > 0, gid
    assert gs["misused-group"].mc.mean == gs["controls"].mc.mean
    # 낮은 수준 요구는 높은 수준 요구 이상 (수준 이상 거점 각각이 OR 대안)
    assert gs["privilege-user"].mc.mean >= gs["privilege-admin"].mc.mean
    assert gs["knows"].prob == 1.0 and gs["knows"].mc.mean == 1.0  # informed: 구조를 안다고 가정


def test_knows_leaf_in_uninformed_is_a_fact(rules):
    g = _goals({"knows": {"knows": "dc-01"}}, rules, knowledge="uninformed")["knows"]
    assert g.achieved and 0 < g.mc.mean < 1


def test_nested_all_any(rules):
    gs = _goals({
        "a": {"read": "data-cust"},
        "b": {"controls": "group:dom-corp"},
        "a_and_b": {"all": [{"read": "data-cust"}, {"controls": "group:dom-corp"}]},
        "a_or_b": {"any": [{"read": "data-cust"}, {"controls": "group:dom-corp"}]},
        "nested": {"any": [{"all": [{"read": "data-cust"}, {"controls": "group:dom-corp"}]}, {"acts_as": "u-admin"}]},
        "a_and_a": {"all": [{"read": "data-cust"}, {"read": "data-cust"}]},
        "never": {"all": [{"read": "data-cust"}, {"acts_as": "fw-edge"}]},
    }, rules)
    a, b = gs["a"].mc.mean, gs["b"].mc.mean
    assert gs["a_and_b"].mc.mean <= min(a, b)
    assert gs["a_or_b"].mc.mean >= max(a, b)
    assert gs["a_or_b"].mc.mean == pytest.approx(a + b - gs["a_and_b"].mc.mean)  # 같은 표본에서 포함·배제
    assert gs["nested"].mc.mean >= gs["a_and_b"].mc.mean
    assert gs["a_and_a"].mc.mean == a  # 같은 조건을 두 번 AND 해도 그대로 (공유 표본)
    assert not gs["never"].achieved and gs["never"].mc.mean == 0.0
