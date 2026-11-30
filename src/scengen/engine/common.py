"""엔진 공용 부분: 시작 상태, 공격자 프로필 해석, 거점 조회, 외부 반출 경로.

얇은 엔진(`thin.py`)과 규칙 평가기(`rule_eval.py`)가 같이 쓴다. WBS 3.3에서 `thin.py`에서 분리했다.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .graph import SEGMENT_KINDS, InfraGraph, is_group_ref, strip_group_prefix
from .model import PRIVILEGE_ORDER, DerivationStep, Fact, obj_confidence, priv_at_least

# 외부 전송 통제(network.dlp)가 반출 경로의 출발 자산(또는 그 망)에 적용되면 반출 경로 확신도에 곱한다
DLP_FACTOR = 0.5
# 탐지·대응 운영 수준(detection.monitoring)이 반출 출발 자산에 적용되면 곱한다 (탐지되어 반출이 막힐 가능성)
MONITORING_FACTOR = {"continuous": 0.70, "business_hours": 0.85}
# 포트 단위 접속 통제(NAC)가 망 구간에 있으면 공격자 단말이 그 망에 붙을 가능성에 곱한다
NAC_FACTOR = 0.30


def expected_factor(graph: InfraGraph, asset_id: str, key: str, factors: dict) -> float:
    """설정 값 분포(스펙 3.1)에 대한 계수의 기대값. 적지 않았으면 1."""
    _, dist = graph.config_dist(asset_id, key)
    if not dist:
        return 1.0
    return sum(p * factors.get(v, 1.0) for v, p in dist.items())


def group_expected_factor(graph: InfraGraph, group_id: str, key: str, factors: dict) -> float:
    raw = graph.group_config_raw(group_id, key)
    if raw is None:
        return 1.0
    from .attrs import attr_distribution, config_domain

    return sum(p * factors.get(v, 1.0) for v, p in attr_distribution(raw, config_domain(key)).items())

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


ATTACKER_NODE_PREFIX = "attacker@"

# 자동 시작점 후보 (docs/attacker-state.md 4.1)
USER_ENDPOINT_ROLES = ("workstation", "jump_host", "mobile_device")
MAX_AUTO_PER_CATEGORY = 10


def attacker_node_id(group_ref: str) -> str:
    """`start`의 group:<망 구간> 참조가 가리키는 가상 공격자 단말 id."""
    return ATTACKER_NODE_PREFIX + strip_group_prefix(group_ref)


def graph_for_profile(doc: dict[str, Any], profile: dict[str, Any], base: InfraGraph) -> InfraGraph:
    """프로필의 `start`에 group: 참조가 있으면 그 망에 가상 공격자 단말(external, 자격증명 없음)을 붙인 그래프.

    단말은 그 그룹에 속하므로 그룹 단위 도달성(reaches)을 그대로 받는다. 외부 반출 목적지도 된다
    (공격자 자신의 단말로 빼내는 경우). 다른 프로필에 영향을 주지 않도록 프로필마다 따로 만든다.
    """
    refs = [r for r in profile.get("start") or [] if is_group_ref(r)]
    if not refs:
        return base
    extra = [
        {
            "id": attacker_node_id(r),
            "type": "external",
            "trust_level": "untrusted",
            "groups": [strip_group_prefix(r)],
            "name": f"가정: {strip_group_prefix(r)}에 붙은 공격자 단말",
            "source": "assumed",
        }
        for r in dict.fromkeys(refs)
        if attacker_node_id(r) not in base.assets
    ]
    return InfraGraph({**doc, "assets": list(doc.get("assets") or []) + extra})


def _state_fact(key: str, value: Any) -> Fact | None:
    """known_state / initial_state의 사실 1건."""
    if key == "exfiltrated":
        return Fact.data_access(str(value), "read")
    if key == "acts_as":
        return Fact.acts_as(str(value))
    if key == "has_credential":
        return Fact.has_credential(str(value))
    if key == "controls":
        return Fact.controls(strip_group_prefix(str(value)))
    return None


def initial_facts(graph: InfraGraph, profile: dict[str, Any], knowledge: str) -> tuple[set[Fact], dict[Fact, list[DerivationStep]]]:
    facts: set[Fact] = set()
    derivs: dict[Fact, list[DerivationStep]] = defaultdict(list)

    init_priv = profile.get("initial_privilege", "none")
    for ref in profile.get("start") or []:
        start_id = attacker_node_id(ref) if is_group_ref(ref) else ref
        asset = graph.assets.get(start_id)
        if not asset:
            continue
        lvl = "none" if asset.get("type") == "external" else init_priv
        f = Fact.foothold(start_id, lvl)
        facts.add(f)
        # 망 구간에 붙은 가상 공격자 단말은 포트 단위 접속 통제(NAC)가 있으면 붙을 가능성이 낮다 (11-30 키 정리)
        p0 = group_expected_factor(graph, strip_group_prefix(ref), "network.port_access_control", {True: NAC_FACTOR}) \
            if is_group_ref(ref) else 1.0
        derivs[f].append(DerivationStep("INIT", f, (), p0, f"시작점 {start_id} ({lvl})"))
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

    # 조직 전체 상태(context.known_state)와 프로필별 시작 상태(attacker_profile.initial_state)
    items = [("KNOWN_STATE", it) for it in graph.context.get("known_state") or []]
    items += [("INITIAL_STATE", it) for it in profile.get("initial_state") or []]
    for rule_id, item in items:
        prob = float(item.get("probability", 1.0))
        for k, v in (item.get("fact") or {}).items():
            f = _state_fact(k, v)
            if f:
                facts.add(f)
                derivs[f].append(DerivationStep(rule_id, f, (), prob, item.get("evidence", rule_id.lower())))

    return facts, derivs


def _dlp(graph: InfraGraph, asset_id: str) -> float:
    """반출 통제 계수의 기대값: DLP(있을 확률 q: q × DLP_FACTOR + (1 − q)) × 탐지·대응 운영 수준."""
    _, dist = graph.config_dist(asset_id, "network.dlp")
    q = dist.get(True, 0.0)
    f = q * DLP_FACTOR + (1.0 - q)
    _, mon = graph.config_dist(asset_id, "detection.monitoring")
    f *= sum(p * MONITORING_FACTOR.get(v, 1.0) for v, p in mon.items()) if mon else 1.0
    return f


def egress_path(graph: InfraGraph, facts: set[Fact], data_id: str, egress: str) -> tuple[bool, float, str]:
    """egress_prob과 같고, 고른 반출 출발 자산(몬테카를로에서 같은 경로를 쓰는 데이터끼리 공유할 근거 키)도 돌려준다."""
    if Fact.data_access(data_id, "read") not in facts:
        return False, 0.0, ""
    if egress == "assumed_open":
        return True, 1.0, ""
    best_fh = best_footholds(facts)
    best_p, best_src = 0.0, ""
    for cr in graph.by_type.get("contains", []):
        if cr["to"] != data_id:
            continue
        store_id = cr["from"]
        candidates = [store_id] + [r["from"] for r in graph.by_type.get("hosts", []) if r["to"] == store_id]
        for cid in candidates:
            for m in graph.has_egress_to_external(cid):
                p = m.confidence * _dlp(graph, cid)
                if p > best_p:
                    best_p, best_src = p, cid
    if best_p == 0.0:
        for aid, lvl in best_fh.items():
            if priv_at_least(lvl, "user"):
                for m in graph.has_egress_to_external(aid):
                    p = m.confidence * _dlp(graph, aid)
                    if p > best_p:
                        best_p, best_src = p, aid
    return (best_p > 0.0), best_p, best_src


def egress_prob(graph: InfraGraph, facts: set[Fact], data_id: str, egress: str) -> tuple[bool, float]:
    """data_id를 외부로 반출할 수 있는지(assumed_open vs from_ir) 판정한다.

    from_ir: 데이터를 담은 저장소·호스트, 없으면 공격자가 user 이상으로 쥔 거점에서 external로 나가는 경로 중 확신도 최대.
    출발 자산에 `network.dlp: true`가 적용되면(자산·망·context 순) 경로 확신도 × DLP_FACTOR.
    assumed_open은 "반출 경로는 열려 있다고 가정"이므로 통제도 반영하지 않는다.
    """
    ok, p, _ = egress_path(graph, facts, data_id, egress)
    return ok, p


def segment_notes(graph: InfraGraph) -> list[str]:
    """호스트가 둘 이상인 망 구간 중 내부 도달 규칙도, 상호 도달 가정(network.intra_segment_reach)도 없는 구간 안내.

    reaches는 허용 목록이라 적지 않은 구간 내부 이동은 분석되지 않는다. 조용히 가정하지 않고 알린다.
    """
    silent: list[str] = []
    reaches = graph.by_type.get("reaches", [])
    for gid, g in graph.groups.items():
        if g.get("kind") not in SEGMENT_KINDS or gid in graph.open_segments:
            continue
        members = [a for a, asset in graph.assets.items() if gid in (asset.get("groups") or [])
                   and asset.get("type") == "host"]
        if len(members) < 2:
            continue
        side = {f"group:{gid}", *members}
        if any(r["from"] in side and r["to"] in side for r in reaches):
            continue
        silent.append(gid)
    if not silent:
        return []
    return [
        f"망 구간 {', '.join(silent)}: 호스트가 여럿인데 구간 내부 도달 규칙이 없어 구간 안 이동은 분석하지 않음. "
        "서로 닿는다고 가정하려면 그룹에 network.intra_segment_reach: true (확신도는 confidence)"
    ]


def record_only_notes(graph: InfraGraph) -> list[str]:
    """IR에 쓴 기록용 설정 키 안내 (적었지만 결과에 반영되지 않음)."""
    from ..ir.vocab import RECORD_ONLY

    used: set[str] = set(graph.defaults)
    for obj in list(graph.groups.values()) + list(graph.assets.values()):
        used |= set(obj.get("config") or {})
    keys = sorted(k for k in used if k in RECORD_ONLY)
    if not keys:
        return []
    return [f"기록용 설정 키 {len(keys)}개는 결과에 반영되지 않음 (이유: docs/config-keys.md): {', '.join(keys)}"]


def c2_notes(graph: InfraGraph) -> list[str]:
    """사용자 단말 중 외부로 나가는 도달 규칙이 없는 단말 안내 (피싱 진입의 조종 통로를 은닉 통로로만 봄)."""
    has_ext = any(a.get("type") == "external" for a in graph.assets.values())
    if not has_ext:
        return []
    silent = [
        aid for aid, a in graph.assets.items()
        if a.get("type") == "host" and a.get("role") in USER_ENDPOINT_ROLES and not graph.has_egress_to_external(aid)
    ]
    if not silent:
        return []
    shown = ", ".join(silent[:5]) + (f" 외 {len(silent) - 5}개" if len(silent) > 5 else "")
    return [
        f"사용자 단말 {shown}: 외부로 나가는 도달 규칙이 없어 피싱 진입(R14)의 조종 통로를 DNS 같은 은닉 통로로만 봄 "
        "(확률 × 0.35). 웹 접속이 열려 있으면 reaches로 적는다"
    ]


def resolve_profiles(graph: InfraGraph, notes: list[str] | None = None) -> list[dict[str, Any]]:
    """IR의 attacker_profiles. 없으면 시작점 후보마다 별도 프로필을 만든다 (docs/attacker-state.md 4.1).

    후보 (모두 만들고, 범주마다 최대 MAX_AUTO_PER_CATEGORY개):
    1. 외부 노드마다 `auto-ext-<id>` (권한 none)
    2. 사용자 단말(workstation, jump_host, mobile_device)마다 `auto-insider-<id>` (피싱·내부자, user)
    3. 1·2가 모두 없으면 호스트가 있는 망 구간마다 `auto-adjacent-<그룹>` (그 망에 붙은 자격증명 없는 단말)
    도메인 컨트롤러·서버는 시작점으로 고르지 않는다 (시작부터 핵심 자산을 쥔 결과가 되어 분석이 무의미해짐).
    여러 후보를 한 프로필의 start에 넣지 않는다 (동시에 모두 장악한 공격자가 되어 과대평가).
    notes에는 어떤 가정을 했는지 사람이 읽을 문장을 덧붙인다.
    """
    notes = notes if notes is not None else []
    profiles = graph.doc.get("attacker_profiles")
    if profiles:
        return list(profiles)

    def capped(kind: str, ids: list[str]) -> list[str]:
        if len(ids) > MAX_AUTO_PER_CATEGORY:
            notes.append(
                f"자동 시작점 후보({kind}) {len(ids)}개 중 앞의 {MAX_AUTO_PER_CATEGORY}개만 분석함. "
                "나머지는 attacker_profiles에 직접 적어야 분석된다"
            )
        return ids[:MAX_AUTO_PER_CATEGORY]

    out: list[dict[str, Any]] = []
    ext_ids = [aid for aid, a in graph.assets.items() if a.get("type") == "external"]
    for aid in capped("외부 노드", ext_ids):
        out.append({"id": f"auto-ext-{aid}", "start": [aid], "capability": "medium",
                    "description": f"자동 후보: 외부 노드 {aid}에서 시작"})
    ep_ids = [
        aid for aid, a in graph.assets.items()
        if a.get("type") == "host" and a.get("role") in USER_ENDPOINT_ROLES
    ]
    for aid in capped("사용자 단말", ep_ids):
        out.append({"id": f"auto-insider-{aid}", "start": [aid], "initial_privilege": "user", "capability": "medium",
                    "description": f"자동 후보: 사용자 단말 {aid}의 사용자 권한 (피싱·내부자)"})
    if not out:
        seg_ids = [
            gid for gid, g in graph.groups.items()
            if g.get("kind") in SEGMENT_KINDS
            and any(graph.assets[a].get("type") == "host" for a in graph.assets_in_group(gid))
        ]
        for gid in capped("망 구간", seg_ids):
            out.append({"id": f"auto-adjacent-{gid}", "start": [f"group:{gid}"], "capability": "medium",
                        "description": f"자동 후보: 망 구간 {gid}에 붙은 자격증명 없는 공격자 단말"})
        if seg_ids:
            notes.append(
                "attacker_profiles·외부 노드·사용자 단말이 없어 망 구간마다 자격증명 없는 인접 공격자를 가정함 "
                f"({', '.join(o['id'] for o in out)})"
            )
    if not out:
        notes.append("시작점 후보가 없음 (외부 노드, 사용자 단말, 호스트가 있는 망 구간 모두 없음). attacker_profiles를 적어야 한다")
    return out
