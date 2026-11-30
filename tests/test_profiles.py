"""공격자 프로필 해석: 자동 시작점 후보, group: 시작점, initial_state (11-30)."""

import copy
from pathlib import Path

from scengen.engine import Fact, InfraGraph
from scengen.engine.common import MAX_AUTO_PER_CATEGORY, graph_for_profile, initial_facts, resolve_profiles
from scengen.engine.rule_eval import analyze_doc_rules
from scengen.ir import load_ir
from scengen.ir.validate import validate_ir

SAMPLES = Path(__file__).resolve().parents[1] / "docs" / "samples"


def _doc(assets, groups=None, relations=None):
    return {"ir_version": "0.2", "groups": groups or [], "assets": assets, "relations": relations or []}


def test_auto_candidates_one_profile_per_start():
    """외부 노드와 사용자 단말을 모두, 시작점마다 따로 프로필로 만든다. DC·서버는 고르지 않는다."""
    doc = _doc([
        {"id": "inet", "type": "external"},
        {"id": "partner", "type": "external"},
        {"id": "ws1", "type": "host", "role": "workstation"},
        {"id": "ws2", "type": "host", "role": "workstation"},
        {"id": "jump", "type": "host", "role": "jump_host"},
        {"id": "dc", "type": "host", "role": "domain_controller"},
        {"id": "web", "type": "host", "role": "web_server"},
    ])
    notes: list[str] = []
    profs = resolve_profiles(InfraGraph(doc), notes)
    assert [p["id"] for p in profs] == [
        "auto-ext-inet", "auto-ext-partner", "auto-insider-ws1", "auto-insider-ws2", "auto-insider-jump"
    ]
    assert all(len(p["start"]) == 1 for p in profs)
    assert all(p["initial_privilege"] == "user" for p in profs if p["id"].startswith("auto-insider"))
    assert not notes


def test_auto_adjacent_when_no_external_or_endpoint():
    doc = _doc(
        [{"id": "dc", "type": "host", "role": "domain_controller", "groups": ["lan"]},
         {"id": "srv", "type": "host", "role": "app_server", "groups": ["lan"]}],
        groups=[{"id": "lan", "kind": "subnet"}, {"id": "empty", "kind": "subnet"}],
    )
    notes: list[str] = []
    profs = resolve_profiles(InfraGraph(doc), notes)
    assert [(p["id"], p["start"]) for p in profs] == [("auto-adjacent-lan", ["group:lan"])]
    assert notes and "인접 공격자" in notes[0]


def test_auto_candidates_capped_with_note():
    n = MAX_AUTO_PER_CATEGORY + 3
    doc = _doc([{"id": f"ws{i}", "type": "host", "role": "workstation"} for i in range(n)])
    notes: list[str] = []
    profs = resolve_profiles(InfraGraph(doc), notes)
    assert len(profs) == MAX_AUTO_PER_CATEGORY
    assert any(f"{n}개 중" in x for x in notes)


def test_no_candidates_gives_note():
    notes: list[str] = []
    assert resolve_profiles(InfraGraph(_doc([{"id": "u", "type": "identity", "kind": "user"}])), notes) == []
    assert notes


def test_group_start_places_virtual_attacker_per_profile():
    doc = load_ir(SAMPLES / "goad-infra.ir.yaml")
    base = InfraGraph(doc)
    prof = {"id": "p", "start": ["group:net-lab"]}
    g = graph_for_profile(doc, prof, base)
    assert "attacker@net-lab" in g.assets and "attacker@net-lab" not in base.assets
    assert g.can_reach("attacker@net-lab", "dc01")
    facts, _ = initial_facts(g, prof, "informed")
    assert facts == {Fact.foothold("attacker@net-lab", "none")}
    # 원본 문서는 바뀌지 않는다
    assert all(a["id"] != "attacker@net-lab" for a in doc["assets"])


def test_initial_state_is_per_profile():
    doc = load_ir(SAMPLES / "goad-infra.ir.yaml")
    res = {(v.profile_id, v.knowledge, v.egress): v for v in analyze_doc_rules(doc)}
    breach = res[("breach-north-user", "informed", "assumed_open")]
    lab = res[("lab-unauth", "informed", "assumed_open")]
    assert Fact.acts_as("u-hodor") in breach.facts
    assert Fact.acts_as("u-hodor") not in lab.facts
    step = breach.derivations[Fact.acts_as("u-hodor")][0]
    assert step.rule_id == "INITIAL_STATE" and step.premises == ()


def test_initial_state_reference_checked():
    doc = copy.deepcopy(load_ir(SAMPLES / "goad-infra.ir.yaml"))
    doc["attacker_profiles"][1]["initial_state"] = [{"fact": {"acts_as": "nobody"}}]
    res = validate_ir(doc)
    assert not res.ok
    assert any("initial_state" in str(e) for e in res.errors)
