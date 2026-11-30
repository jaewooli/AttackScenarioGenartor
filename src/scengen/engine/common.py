"""엔진 공용 부분: 시작 상태, 공격자 프로필 해석, 거점 조회, 외부 반출 경로.

얇은 엔진(`thin.py`)과 규칙 평가기(`rule_eval.py`)가 같이 쓴다. WBS 3.3에서 `thin.py`에서 분리했다.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .graph import InfraGraph, strip_group_prefix
from .model import PRIVILEGE_ORDER, DerivationStep, Fact, obj_confidence, priv_at_least

def best_footholds(facts: set[Fact]) -> dict[str, str]:
    """자산별 현재 최고 foothold 권한 수준을 반환한다."""
    best: dict[str, str] = {}
    for f in facts:
        if f.kind != "foothold":
            continue
        asset, lvl = f.args
        if asset not in best or PRIVILEGE_ORDER[lvl] > PRIVILEGE_ORDER[best[asset]]:
            best[asset] = lvl
    return best


def foothold_fact_for(facts: set[Fact], asset: str, min_level: str) -> Fact | None:
    """min_level 이상인 foothold 사실 중 가장 높은 것을 반환한다."""
    best_lvl: str | None = None
    for f in facts:
        if f.kind == "foothold" and f.args[0] == asset and priv_at_least(f.args[1], min_level):
            if best_lvl is None or PRIVILEGE_ORDER[f.args[1]] > PRIVILEGE_ORDER[best_lvl]:
                best_lvl = f.args[1]
    return Fact.foothold(asset, best_lvl) if best_lvl else None


def initial_facts(graph: InfraGraph, profile: dict[str, Any], knowledge: str) -> tuple[set[Fact], dict[Fact, list[DerivationStep]]]:
    facts: set[Fact] = set()
    derivs: dict[Fact, list[DerivationStep]] = defaultdict(list)

    init_priv = profile.get("initial_privilege", "none")
    for start_id in profile.get("start") or []:
        asset = graph.assets.get(start_id)
        if not asset:
            continue
        lvl = "none" if asset.get("type") == "external" else init_priv
        f = Fact.foothold(start_id, lvl)
        facts.add(f)
        derivs[f].append(DerivationStep("INIT", f, (), 1.0, f"시작점 {start_id} ({lvl})"))
        if knowledge == "uninformed":
            kf = Fact.knows(start_id)
            facts.add(kf)
            derivs[kf].append(DerivationStep("INIT", kf, (), 1.0, "시작점 인지"))

        # 내부자 시작 단말의 session에 연결된 주체가 있으면 acts_as 추가 (attacker-state.md 4장)
        if lvl != "none":
            for r in graph.by_type.get("session", []):
                if r["to"] == start_id:
                    ident = graph.assets.get(r["from"])
                    if ident and ident.get("type") == "identity" and ident.get("kind") != "group":
                        af = Fact.acts_as(r["from"])
                        facts.add(af)
                        derivs[af].append(
                            DerivationStep("INIT_SESSION", af, (f,), obj_confidence(r), f"{start_id} 초기 세션")
                        )

    # context.known_state 반영
    for item in graph.context.get("known_state") or []:
        prob = float(item.get("probability", 1.0))
        fact_dict = item.get("fact") or {}
        for k, v in fact_dict.items():
            f: Fact | None = None
            if k == "exfiltrated":
                f = Fact.data_access(str(v), "read")
            elif k == "acts_as":
                f = Fact.acts_as(str(v))
            elif k == "has_credential":
                f = Fact.has_credential(str(v))
            elif k == "controls":
                f = Fact.controls(strip_group_prefix(str(v)))
            if f:
                facts.add(f)
                derivs[f].append(DerivationStep("KNOWN_STATE", f, (), prob, item.get("evidence", "known_state")))

    return facts, derivs


def egress_prob(graph: InfraGraph, facts: set[Fact], data_id: str, egress: str) -> tuple[bool, float]:
    """data_id를 외부로 반출할 수 있는지(assumed_open vs from_ir) 판정한다."""
    if Fact.data_access(data_id, "read") not in facts:
        return False, 0.0
    if egress == "assumed_open":
        return True, 1.0

    # from_ir: 데이터를 읽을 수 있는 저장소/호스트(또는 거점이 있는 자산) 중 external로 나가는 경로 확인
    best_fh = best_footholds(facts)
    best_p = 0.0
    # 1) 데이터를 담은 저장소/호스트에서 직접 external로 나가는 경우
    for cr in graph.by_type.get("contains", []):
        if cr["to"] != data_id:
            continue
        store_id = cr["from"]
        candidates = [store_id] + [r["from"] for r in graph.by_type.get("hosts", []) if r["to"] == store_id]
        for cid in candidates:
            for m in graph.has_egress_to_external(cid):
                best_p = max(best_p, m.confidence)
    # 2) 또는 공격자가 확보한 거점(user 이상) 중 external로 나가는 경로가 있는 경우
    if best_p == 0.0:
        for aid, lvl in best_fh.items():
            if priv_at_least(lvl, "user"):
                for m in graph.has_egress_to_external(aid):
                    best_p = max(best_p, m.confidence)
    return (best_p > 0.0), best_p


def resolve_profiles(graph: InfraGraph) -> list[dict[str, Any]]:
    """IR의 attacker_profiles, 없으면 자동 후보(외부 노드 또는 내부 단말)를 돌려준다."""
    profiles = graph.doc.get("attacker_profiles")
    if not profiles:
        ext_ids = [aid for aid, a in graph.assets.items() if a.get("type") == "external"]
        if ext_ids:
            profiles = [{"id": "external", "start": ext_ids, "capability": "medium"}]
        else:
            # 외부 노드가 없는 내부 랩/망 IR: 워크스테이션·점프호스트·첫 호스트를 자동 후보로 제안
            ws_ids = [
                aid for aid, a in graph.assets.items()
                if a.get("type") == "host" and a.get("role") in ("workstation", "jump_host")
            ]
            if not ws_ids:
                ws_ids = [aid for aid, a in graph.assets.items() if a.get("type") == "host"][:1]
            profiles = [{
                "id": "insider-auto",
                "start": ws_ids,
                "initial_privilege": "user",
                "capability": "medium",
            }]
    return list(profiles)
