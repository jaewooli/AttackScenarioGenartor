"""인프라 표현력 실험 (docs/expressiveness-audit.md).

질문: "서버·네트워크의 세부를 IR에 적으면, 엔진 결과가 그 세부를 따라 바뀌는가?"

방법: 현실적인 기준 인프라 하나(DMZ 웹 → 앱 → DB, 사내망·DC, 경계 방화벽)에 세부 하나만 바꾼 변형을 만들고,
각 변형을 (1) 검증기에 통과시키고 (2) 분석해서 목표 확률이 기대 방향으로 움직이는지 본다.

판정:
- `표현 불가`: 그 세부를 자연스럽게 적은 IR이 검증을 통과하지 못함
- `무시됨`: 검증은 통과하지만 결과가 기대와 달리 그대로
- `반대`: 결과가 기대와 반대로 움직임
- `반영`: 기대 방향으로 움직임

기준 인프라는 구성만 담는다 (자격증명·취약 설정 상세·절차 없음, CLAUDE.md 5장).
실행: `.venv/bin/python tests/probes.py` (표를 출력), 회귀 테스트: `tests/test_expressiveness.py`.
"""

from __future__ import annotations

import copy
import sys
from dataclasses import dataclass
from typing import Any, Callable

from scengen.engine.montecarlo import MCConfig, attach_mc, rule_betas
from scengen.engine.rule_eval import analyze_doc_rules, load_ruleset
from scengen.ir.validate import validate_ir

Doc = dict[str, Any]

GOALS = ("g-exfil", "g-read", "g-dom", "g-dom2", "g-ws")


def base_infra() -> Doc:
    """기준 인프라. 외부 공격자 → DMZ 웹 → 앱 → (DB 데이터, 사내 DC)."""
    return {
        "ir_version": "0.2",
        "meta": {"name": "probe-base"},
        "groups": [
            {"id": "vpc-main", "kind": "vpc"},
            {"id": "net-dmz", "kind": "dmz", "parent": "vpc-main"},
            {"id": "net-app", "kind": "subnet", "parent": "vpc-main"},
            {"id": "net-db", "kind": "subnet", "parent": "vpc-main"},
            {"id": "net-corp", "kind": "subnet"},
            {"id": "dom-corp", "kind": "directory_domain", "fqdn": "corp.example"},
        ],
        "assets": [
            {"id": "internet", "type": "external", "trust_level": "untrusted"},
            {"id": "fw-edge", "type": "network_device", "role": "firewall"},
            {"id": "web-01", "type": "host", "role": "web_server", "groups": ["net-dmz"], "os": {"family": "linux"}},
            {"id": "svc-web", "type": "service", "kind": "web_app", "port": 443, "protocol": "tcp"},
            {"id": "app-01", "type": "host", "role": "app_server", "groups": ["net-app", "dom-corp"], "os": {"family": "windows"}},
            {"id": "svc-app", "type": "service", "kind": "web_app", "port": 8080, "protocol": "tcp"},
            {"id": "db-01", "type": "host", "role": "db_server", "groups": ["net-db"], "os": {"family": "linux"}},
            {"id": "svc-db", "type": "service", "kind": "network_service", "port": 5432, "protocol": "tcp"},
            {"id": "ds-db", "type": "data_store", "role": "db_server"},
            {"id": "data-cust", "type": "data", "categories": ["personal"]},
            {"id": "ws-01", "type": "host", "role": "workstation", "groups": ["net-corp", "dom-corp"]},
            {"id": "dc-01", "type": "host", "role": "domain_controller", "groups": ["net-corp", "dom-corp"], "os": {"family": "windows"}},
            {"id": "svc-ldap", "type": "service", "kind": "network_service", "port": 389, "protocol": "tcp"},
            {"id": "u-admin", "type": "identity", "kind": "user"},
            {"id": "u-dbsvc", "type": "identity", "kind": "service_account"},
            {"id": "cred-db", "type": "credential", "kind": "password"},
        ],
        "relations": [
            {"type": "reaches", "from": "internet", "to": "group:net-dmz", "ports": [443], "protocol": "tcp", "via": "fw-edge"},
            {"type": "reaches", "from": "group:net-dmz", "to": "group:net-app", "ports": [8080], "protocol": "tcp"},
            {"type": "reaches", "from": "group:net-app", "to": "group:net-db", "ports": [5432], "protocol": "tcp"},
            {"type": "reaches", "from": "group:net-app", "to": "group:net-corp", "ports": [389, 445], "protocol": "tcp"},
            {"type": "reaches", "from": "group:net-app", "to": "internet", "ports": [443], "protocol": "tcp"},
            {"type": "runs", "from": "web-01", "to": "svc-web"},
            {"type": "runs", "from": "app-01", "to": "svc-app"},
            {"type": "runs", "from": "db-01", "to": "svc-db", "as": "u-dbsvc"},
            {"type": "runs", "from": "dc-01", "to": "svc-ldap"},
            {"type": "hosts", "from": "db-01", "to": "ds-db"},
            {"type": "contains", "from": "ds-db", "to": "data-cust", "encrypted": False},
            {"type": "session", "from": "u-admin", "to": "app-01", "logon": "remote_interactive", "frequency": "periodic"},
            {"type": "authenticates_to", "from": "u-admin", "to": "dc-01", "privilege": "admin"},
            {"type": "stores", "from": "app-01", "to": "cred-db"},
            {"type": "grants", "from": "cred-db", "to": "u-dbsvc"},
            {"type": "has_permission", "from": "u-dbsvc", "to": "ds-db", "action": "read"},
        ],
        "impact_goals": [
            {"id": "g-exfil", "harm": "exfiltrate", "condition": {"exfiltrated": "data-cust"}, "impact": {"level": "high"}},
            {"id": "g-read", "harm": "exfiltrate", "condition": {"read": "data-cust"}, "impact": {"level": "high"}},
            {"id": "g-dom", "harm": "misuse", "condition": {"controls": "group:dom-corp"}, "impact": {"level": "critical"}},
            # 사용자 단말 장악 (피싱 진입과 조종 통로 실험용)
            {"id": "g-ws", "harm": "misuse", "condition": {"privilege": {"asset": "ws-01", "level": "user"}},
             "impact": {"level": "medium"}},
        ],
        "attacker_profiles": [
            {"id": "external", "start": ["internet"], "capability": "medium", "knowledge": "informed", "egress": "from_ir"}
        ],
    }


# ---------------------------------------------------------------------- 편집 도우미
def _asset(doc: Doc, aid: str) -> dict[str, Any]:
    return next(a for a in doc["assets"] if a["id"] == aid)


def _rels(doc: Doc, rtype: str, frm: str | None = None, to: str | None = None) -> list[dict[str, Any]]:
    return [
        r for r in doc["relations"]
        if r["type"] == rtype and (frm is None or r["from"] == frm) and (to is None or r["to"] == to)
    ]


def _drop(doc: Doc, rtype: str, frm: str | None = None, to: str | None = None) -> None:
    gone = {id(r) for r in _rels(doc, rtype, frm, to)}
    assert gone, (rtype, frm, to)
    doc["relations"] = [r for r in doc["relations"] if id(r) not in gone]


def _cfg(doc: Doc, aid: str, key: str, value: Any) -> None:
    _asset(doc, aid).setdefault("config", {})[key] = value


def _gcfg(doc: Doc, gid: str, key: str, value: Any) -> None:
    next(g for g in doc["groups"] if g["id"] == gid).setdefault("config", {})[key] = value


def _ctx(doc: Doc, key: str, value: Any) -> None:
    doc.setdefault("context", {}).setdefault("defaults", {})[key] = value


@dataclass(frozen=True)
class Probe:
    id: str
    area: str          # 네트워크 | 서버 | 세부 수준
    detail: str        # 무엇을 적었나
    goal: str          # 보는 목표
    expect: str        # down | up | same | unreach | reach
    edit: Callable[[Doc], None]
    note: str = ""
    # 기준과 변형 모두에 먼저 적용하는 전제 (그 세부가 의미를 가지려면 필요한 구조). 기준 확률도 전제 위에서 잰다
    setup: Callable[[Doc], None] | None = None


def _p(id: str, area: str, detail: str, goal: str, expect: str, note: str = "", setup=None):
    def deco(fn: Callable[[Doc], None]) -> Probe:
        return Probe(id, area, detail, goal, expect, fn, note, setup)
    return deco


PROBES: list[Probe] = []


def probe(*a: Any, **k: Any):
    def deco(fn: Callable[[Doc], None]) -> Callable[[Doc], None]:
        PROBES.append(_p(*a, **k)(fn))
        return fn
    return deco


# ---------------------------------------------------------------------- 네트워크
@probe("N01", "네트워크", "인터넷→DMZ 허용 규칙 삭제", "g-dom", "unreach")
def _(d: Doc) -> None:
    _drop(d, "reaches", "internet")


@probe("N02", "네트워크", "허용 포트가 서비스 포트와 다름 (443 → 80만 허용)", "g-dom", "unreach")
def _(d: Doc) -> None:
    _rels(d, "reaches", "internet")[0]["ports"] = [80]


@probe("N03", "네트워크", "허용 프로토콜이 다름 (tcp → udp)", "g-dom", "unreach")
def _(d: Doc) -> None:
    _rels(d, "reaches", "internet")[0]["protocol"] = "udp"


@probe("N04", "네트워크", "방향: DMZ→인터넷만 허용 (들어오는 방향 없음)", "g-dom", "unreach")
def _(d: Doc) -> None:
    r = _rels(d, "reaches", "internet")[0]
    r["from"], r["to"] = "group:net-dmz", "internet"


@probe("N05", "네트워크", "상위 그룹(VPC) 단위 허용 규칙이 하위 서브넷에 상속", "g-dom", "same")
def _(d: Doc) -> None:
    _rels(d, "reaches", "internet")[0]["to"] = "group:vpc-main"


@probe("N06", "네트워크", "그룹 허용 중 특정 자산만 차단 (자산 단위 거부 규칙)", "g-dom", "unreach")
def _(d: Doc) -> None:
    d["relations"].append({"type": "reaches", "from": "internet", "to": "web-01", "effect": "deny"})


@probe("N07", "네트워크", "경유 장비(via)가 분석 범위에서 빠짐", "g-dom", "unreach")
def _(d: Doc) -> None:
    d.setdefault("context", {})["scope"] = {"exclude": ["fw-edge"]}


@probe("N08", "네트워크", "도달 규칙의 확신도 0.3 (추정 규칙)", "g-dom", "down")
def _(d: Doc) -> None:
    r = _rels(d, "reaches", "internet")[0]
    r["source"], r["confidence"] = "inferred", 0.3


@probe("N09", "네트워크", "포트 범위로 적은 허용 규칙 (8000-8100)", "g-dom", "same")
def _(d: Doc) -> None:
    _rels(d, "reaches", "group:net-dmz", "group:net-app")[0]["ports"] = ["8000-8100"]


@probe("N10", "네트워크", "외부 반출 경로 삭제 (앱망→인터넷)", "g-exfil", "unreach")
def _(d: Doc) -> None:
    _drop(d, "reaches", "group:net-app", "internet")


@probe("N11", "네트워크", "외부 전송 통제(DLP)를 반출 구간에 적용", "g-exfil", "down")
def _(d: Doc) -> None:
    _gcfg(d, "net-app", "network.dlp", True)


@probe("N12", "네트워크", "같은 서브넷 안 무규칙 이동 (같은 DMZ의 다른 서버, 내부 규칙·가정 없음)", "g-read", "unreach",
       note="reaches는 허용 목록이라 적지 않은 도달은 없다 (설계). 분석 시 안내 문구로 알리고, 가정은 N13처럼 명시")
def _(d: Doc) -> None:
    _drop(d, "reaches", "group:net-app", "group:net-db")
    d["assets"] += [
        {"id": "web-02", "type": "host", "role": "file_server", "groups": ["net-dmz"]},
        {"id": "svc-smb2", "type": "service", "kind": "network_service", "port": 445, "protocol": "tcp"},
        {"id": "ds-copy", "type": "data_store", "role": "file_server"},
    ]
    d["relations"] += [
        {"type": "runs", "from": "web-02", "to": "svc-smb2"},
        {"type": "hosts", "from": "web-02", "to": "ds-copy"},
        {"type": "contains", "from": "ds-copy", "to": "data-cust", "encrypted": False},
    ]
    _drop(d, "hosts", "db-01", "ds-db")
    _drop(d, "has_permission", "u-dbsvc", "ds-db")


@probe("N13", "네트워크", "같은 서브넷 상호 도달을 가정으로 명시 (network.intra_segment_reach)", "g-read", "reach",
       note="N12와 같은 구성 + DMZ 그룹에 '같은 망 안은 서로 닿음' 가정")
def _(d: Doc) -> None:
    PROBE_BY_ID["N12"].edit(d)
    _gcfg(d, "net-dmz", "network.intra_segment_reach", True)


@probe("N14", "네트워크", "네트워크 침입 차단(IPS)을 DMZ에 적용", "g-dom", "down")
def _(d: Doc) -> None:
    _gcfg(d, "net-dmz", "network.intrusion_prevention", True)


@probe("N15", "네트워크", "웹 방화벽(애플리케이션 필터링)을 웹 서비스에 적용", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "svc-web", "network.application_filtering", True)


@probe("N16", "네트워크", "보안 그룹(겹치는 정책 묶음) 단위 허용", "g-dom", "same")
def _(d: Doc) -> None:
    d["groups"].append({"id": "sg-web", "kind": "security_group"})
    _asset(d, "web-01")["groups"].append("sg-web")
    _rels(d, "reaches", "internet")[0]["to"] = "group:sg-web"


@probe("N17", "네트워크", "VPN 게이트웨이(경계 장비) 자체 침해 → 사내망", "g-dom", "reach",
       note="웹 경로를 막고, 인터넷에 노출된 취약 VPN 장비만 남김")
def _(d: Doc) -> None:
    _drop(d, "reaches", "internet")
    d["groups"].append({"id": "net-vpn", "kind": "network_segment"})
    d["assets"].append({"id": "vpn-gw", "type": "network_device", "role": "vpn_gateway", "groups": ["net-vpn"],
                        "port": 443, "protocol": "tcp",
                        "config": {"host.patch_currency": "lagging", "vuln.remote_code_execution": "known_exploited"}})
    d["relations"] += [
        {"type": "reaches", "from": "internet", "to": "vpn-gw", "ports": [443], "protocol": "tcp"},
        {"type": "reaches", "from": "group:net-vpn", "to": "group:net-corp", "ports": [389, 445], "protocol": "tcp"},
    ]


@probe("N18", "네트워크", "호스트 방화벽 켜짐 (앱 서버)", "g-dom", "same",
       note="호스트 방화벽 효과는 도달 규칙(reaches)으로 적는 것이 원칙. 키만으로 결과가 바뀌지 않아야 이중 계산이 없다")
def _(d: Doc) -> None:
    _cfg(d, "app-01", "host.firewall", "enabled")


# ---------------------------------------------------------------------- 서버
@probe("S01", "서버", "패치 지연 (웹 서버)", "g-dom", "up")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.patch_currency", "lagging")


@probe("S02", "서버", "패치 최신 (웹 서버)", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.patch_currency", "current")


@probe("S03", "서버", "서비스가 SYSTEM 권한으로 실행 (웹)", "g-dom", "up")
def _(d: Doc) -> None:
    _rels(d, "runs", "web-01", "svc-web")[0]["privilege"] = "system"


@probe("S04", "서버", "알려진 원격 코드 실행 취약점(악용 확인)이 있는 서비스", "g-dom", "up")
def _(d: Doc) -> None:
    _cfg(d, "svc-web", "vuln.remote_code_execution", "known_exploited")


@probe("S05", "서버", "알려진 로컬 권한 상승 취약점이 있는 호스트", "g-dom", "up")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "vuln.privilege_escalation", "known")


@probe("S06", "서버", "운영체제 보안 기준 적용 (baseline)", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.os_hardening", "baseline")


@probe("S07", "서버", "백신·악성코드 방지 동작", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.endpoint_protection", True)


@probe("S08", "서버", "익스플로잇 방지 기능", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.exploit_protection", True)


@probe("S09", "서버", "메모리 속 자격증명 보호 (관리자 세션이 있는 앱 서버)", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "app-01", "host.credential_protection", True)


@probe("S10", "서버", "관리자 세션 빈도 상시 (persistent)", "g-dom", "up")
def _(d: Doc) -> None:
    _rels(d, "session", "u-admin", "app-01")[0]["frequency"] = "persistent"


@probe("S11", "서버", "여러 서버가 같은 로컬 관리자 자격증명 공유", "g-read", "up",
       note="웹·DB가 공유. 웹 관리자 → DB 관리자 (DMZ→DB 관리 포트 허용)")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.local_admin_shared", True)
    _cfg(d, "db-01", "host.local_admin_shared", True)
    d["relations"].append({"type": "reaches", "from": "group:net-dmz", "to": "group:net-db", "ports": [22], "protocol": "tcp"})


@probe("S12", "서버", "서비스를 내리면 (runs 삭제 + 서비스 목록 완전 표시) 노출 침해 불가", "g-dom", "unreach",
       note="runs만 지우면 '서비스를 모르는 L0 호스트'와 구분되지 않으므로 host.service_inventory: complete로 명시")
def _(d: Doc) -> None:
    _drop(d, "runs", "web-01", "svc-web")
    _cfg(d, "web-01", "host.service_inventory", "complete")


@probe("S13", "서버", "하이퍼바이저가 게스트를 호스팅 (웹 서버 = DB VM의 호스트)", "g-read", "up")
def _(d: Doc) -> None:
    d["relations"].append({"type": "hosts", "from": "web-01", "to": "db-01", "kind": "hypervisor"})


@probe("S14", "서버", "특권 컨테이너 → 노드 탈출", "g-read", "up",
       note="웹을 특권 컨테이너로, DB 저장소가 있는 노드가 그 컨테이너를 호스팅")
def _(d: Doc) -> None:
    w = _asset(d, "web-01")
    w["role"] = "container"
    w["config"] = {"container.privileged": True}
    d["relations"].append({"type": "hosts", "from": "db-01", "to": "web-01", "kind": "container"})


@probe("S15", "서버", "제조사 기본 계정 사용 중 (앱 서비스)", "g-dom", "up")
def _(d: Doc) -> None:
    _cfg(d, "svc-app", "auth.default_credentials", True)


@probe("S16", "서버", "서비스가 인증을 요구 (익명 접근 없음)", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "svc-web", "auth.methods", ["password"])
    _cfg(d, "svc-web", "access.anonymous", False)


@probe("S17", "서버", "저장소 암호화 (키는 공격자 손에 없음)", "g-read", "unreach")
def _(d: Doc) -> None:
    d["assets"].append({"id": "key-db", "type": "credential", "kind": "key"})
    r = _rels(d, "contains", "ds-db")[0]
    r["encrypted"], r["key_ref"] = True, "key-db"


@probe("S18", "서버", "설정 파일 속 자격증명 제거 (stores 삭제)", "g-read", "down")
def _(d: Doc) -> None:
    _drop(d, "stores", "app-01")


@probe("S19", "서버", "DC 관리자 로그인에 다중 인증", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "dc-01", "auth.mfa", True)


@probe("S20", "서버", "권한 높은 프로세스 보호 (실행 계정 탈취 방어, DB 서버)", "g-read", "down",
       note="DB 서비스 실행 계정(u-dbsvc)을 R4로 얻는 경로만 남김")
def _(d: Doc) -> None:
    _drop(d, "stores", "app-01")
    _cfg(d, "db-01", "host.privileged_process_protection", True)
    _drop(d, "hosts", "db-01", "ds-db")  # 저장소 직접 접근이 아니라 실행 계정 권한으로만 읽게


@probe("S21", "서버", "허용 프로그램만 실행 (서버)", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.execution_control", "enforce")


# ---------------------------------------------------------------------- 2차: 값의 우선순위·조합
@probe("C01", "조합", "망(그룹) 단위 설정이 소속 서버에 적용 (DMZ 전체 패치 지연)", "g-dom", "up")
def _(d: Doc) -> None:
    _gcfg(d, "net-dmz", "host.patch_currency", "lagging")


@probe("C02", "조합", "조직 기본값(context.defaults)이 서버에 적용 (전사 패치 최신)", "g-dom", "down")
def _(d: Doc) -> None:
    _ctx(d, "host.patch_currency", "current")


@probe("C03", "조합", "자산 값이 그룹 값보다 우선 (DMZ는 지연, 웹 서버만 최신)", "g-dom", "down",
       note="기준(설정 없음)보다 낮아야 함: 자산의 current가 그룹의 lagging을 덮음")
def _(d: Doc) -> None:
    _gcfg(d, "net-dmz", "host.patch_currency", "lagging")
    _cfg(d, "web-01", "host.patch_currency", "current")


@probe("C04", "조합", "설정 값의 확신도 (패치 지연, 추정 0.5)", "g-dom", "up",
       note="상승하되 확정(S01)보다 덜 올라야 함 → 테스트에서 크기 비교")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.patch_currency", {"value": "lagging", "source": "inferred", "confidence": 0.5})


@probe("C05", "조합", "포트 한정 거부 (22만 차단, 443은 허용)", "g-dom", "same")
def _(d: Doc) -> None:
    d["relations"].append({"type": "reaches", "from": "internet", "to": "web-01", "ports": [22], "effect": "deny"})


@probe("C06", "조합", "망 그룹을 분석 범위에서 제외 (scope.exclude)", "g-dom", "unreach")
def _(d: Doc) -> None:
    d.setdefault("context", {})["scope"] = {"exclude": ["group:net-dmz"]}


@probe("C07", "조합", "한 서버에 서비스 둘 (하나만 외부 노출)", "g-dom", "same",
       note="노출되지 않은 서비스(내부 관리 포트)는 외부 경로를 늘리지 않음")
def _(d: Doc) -> None:
    d["assets"].append({"id": "svc-web-admin", "type": "service", "kind": "network_service", "port": 9000, "protocol": "tcp"})
    d["relations"].append({"type": "runs", "from": "web-01", "to": "svc-web-admin"})


@probe("C08", "조합", "한 서버에 서비스 둘 (둘 다 외부 노출)", "g-dom", "up")
def _(d: Doc) -> None:
    PROBE_BY_ID["C07"].edit(d)
    _rels(d, "reaches", "internet")[0]["ports"] = [443, 9000]


@probe("C09", "조합", "점프 호스트 경유 관리 접속 (관리자가 점프 호스트로만 DC 접속)", "g-dom", "same",
       note="u-admin의 DC 로그인은 점프 호스트에서만 닿음. 점프 호스트에 이르는 경로가 없으면 그 로그인은 못 씀")
def _(d: Doc) -> None:
    d["groups"].append({"id": "net-mgmt", "kind": "network_segment"})
    d["assets"].append({"id": "jump-01", "type": "host", "role": "jump_host", "groups": ["net-mgmt"],
                        "config": {"host.service_inventory": "complete"}})
    d["relations"].append({"type": "reaches", "from": "group:net-mgmt", "to": "group:net-corp", "ports": [3389], "protocol": "tcp"})


@probe("C10", "조합", "도메인 신뢰 (다른 도메인 DC가 우리 도메인을 신뢰)", "g-dom2", "reach")
def _(d: Doc) -> None:
    d["groups"].append({"id": "dom-sub", "kind": "directory_domain"})
    d["assets"].append({"id": "dc-02", "type": "host", "role": "domain_controller", "groups": ["net-corp", "dom-sub"],
                        "config": {"host.service_inventory": "complete"}})
    d["relations"].append({"type": "trusts", "from": "dc-02", "to": "dc-01", "kind": "domain", "direction": "one_way"})
    d["impact_goals"].append({"id": "g-dom2", "harm": "misuse", "condition": {"controls": "group:dom-sub"},
                              "impact": {"level": "critical"}})


@probe("C11", "조합", "익명 공개 저장소 (외부 누구나 읽기)", "g-read", "up")
def _(d: Doc) -> None:
    d["relations"].append({"type": "has_permission", "from": "internet", "to": "ds-db", "action": "read"})


@probe("C12", "조합", "저장소 쓰기 권한만 (읽기 없음) → 읽기 목표는 그대로", "g-read", "same")
def _(d: Doc) -> None:
    d["relations"].append({"type": "has_permission", "from": "internet", "to": "ds-db", "action": "write"})


@probe("C13", "조합", "권한 거부가 허용보다 우선 (DB 서비스 계정 읽기 거부)", "g-read", "down")
def _(d: Doc) -> None:
    d["relations"].append({"type": "has_permission", "from": "u-dbsvc", "to": "ds-db", "action": "read", "effect": "deny"})


@probe("C14", "조합", "관계(세션) 자체의 확신도 0.3", "g-dom", "down")
def _(d: Doc) -> None:
    r = _rels(d, "session", "u-admin", "app-01")[0]
    r["source"], r["confidence"] = "assumed", 0.3


# ---------------------------------------------------------------------- 3차: 불확실한 값 (스펙 3.1)
@probe("U01", "불확실성", "패치 수준을 모른다고 명시 (source: unknown → 사전분포)", "g-dom", "up",
       note="균등 사전분포에서 current·lagging·unsupported 중 하나. 계수 기대값이 1보다 커서 상승")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.patch_currency", {"source": "unknown"})


@probe("U02", "불확실성", "패치 수준을 분포로 (assumed, lagging 0.8 / current 0.2)", "g-dom", "up")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.patch_currency",
         {"source": "assumed", "distribution": {"kind": "categorical", "p": {"lagging": 0.8, "current": 0.2}}})


@probe("U03", "불확실성", "DLP가 있다고 추정 (inferred 0.5)", "g-exfil", "down",
       note="확정(N11)보다 덜 내려가야 함")
def _(d: Doc) -> None:
    _gcfg(d, "net-app", "network.dlp", {"value": True, "source": "inferred", "confidence": 0.5})


@probe("U04", "불확실성", "서비스 실행 권한을 user로 추정 (inferred 0.5) → 고권한일 가능성", "g-dom", "up",
       note="나머지 확률의 사전분포에 system·admin이 있어 R10-priv가 생김")
def _(d: Doc) -> None:
    _rels(d, "runs", "web-01", "svc-web")[0]["privilege"] = {"value": "user", "source": "inferred", "confidence": 0.5}


@probe("U05", "불확실성", "같은 구간 상호 도달을 분포로 (bernoulli 0.5)", "g-read", "reach")
def _(d: Doc) -> None:
    PROBE_BY_ID["N12"].edit(d)
    _gcfg(d, "net-dmz", "network.intra_segment_reach", {"source": "assumed", "distribution": {"kind": "bernoulli", "p": 0.5}})


# ---------------------------------------------------------------------- 4차: 실무 방법론 점검 반영 (docs/practice-review.md)
@probe("S22", "서버", "관리자 세션이 네트워크 로그인 (자격증명이 메모리에 안 남음)", "g-dom", "down")
def _(d: Doc) -> None:
    _rels(d, "session", "u-admin", "app-01")[0]["logon"] = "network"


@probe("D01", "탐지", "탐지·대응 상시 운영 (조직 기본값)", "g-dom", "down")
def _(d: Doc) -> None:
    _ctx(d, "detection.monitoring", "continuous")


@probe("D02", "탐지", "탐지·대응 업무 시간만 (조직 기본값)", "g-dom", "down",
       note="상시(D01)보다 덜 내려가야 함 → 테스트에서 크기 비교")
def _(d: Doc) -> None:
    _ctx(d, "detection.monitoring", "business_hours")


@probe("D03", "탐지", "DC 로그 중앙 수집", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "dc-01", "logging.centralized", True)


@probe("D04", "탐지", "행위 기반 차단 (관리자 세션이 있는 앱 서버)", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "app-01", "host.behavior_prevention", True)


@probe("D05", "탐지", "반출 출발 망(앱망) 상시 탐지·대응", "g-exfil", "down")
def _(d: Doc) -> None:
    _gcfg(d, "net-app", "detection.monitoring", "continuous")


@probe("P01", "조종 통로", "사내 단말에서 인터넷으로 나가는 웹 접속 허용", "g-ws", "up",
       note="기준에는 사내망 → 인터넷 규칙이 없어 피싱 진입의 조종 통로를 은닉 통로로만 봄")
def _(d: Doc) -> None:
    d["relations"].append({"type": "reaches", "from": "group:net-corp", "to": "internet", "ports": [80, 443], "protocol": "tcp"})


@probe("P02", "조종 통로", "사내망 웹 필터링", "g-ws", "down")
def _(d: Doc) -> None:
    _gcfg(d, "net-corp", "network.web_filtering", True)


@probe("P03", "조종 통로", "사내망 암호화 트래픽 검사", "g-ws", "down")
def _(d: Doc) -> None:
    _gcfg(d, "net-corp", "network.tls_inspection", True)


# ---------------------------------------------------------------------- 5차: 읽지 않던 설정 키 정리 (docs/config-keys.md "결과 반영")
def _brute_setup(d: Doc) -> None:
    d["relations"].append({"type": "authenticates_to", "from": "u-admin", "to": "svc-web", "privilege": "admin"})


def _mfa_setup(d: Doc) -> None:
    _cfg(d, "dc-01", "auth.mfa", True)


def _token_setup(d: Doc) -> None:
    """관리자가 앱 서비스에 웹 세션을 갖고, DB 서비스 계정이 그 서비스의 관리 권한을 가짐."""
    d["relations"] += [
        {"type": "session", "from": "u-admin", "to": "svc-app", "logon": "network", "frequency": "persistent"},
        {"type": "has_permission", "from": "u-dbsvc", "to": "svc-app", "action": "admin"},
    ]
    _drop(d, "session", "u-admin", "app-01")


def _nac_setup(d: Doc) -> None:
    d["attacker_profiles"][0]["start"] = ["group:net-dmz"]


def _backup_setup(d: Doc) -> None:
    d["assets"].append({"id": "ds-backup", "type": "data_store", "role": "backup"})
    d["relations"] += [
        {"type": "hosts", "from": "db-01", "to": "ds-backup"},
        {"type": "contains", "from": "ds-backup", "to": "data-cust", "encrypted": False},
    ]
    d["impact_goals"].append({"id": "g-destroy", "harm": "destroy", "condition": {"destroyed": "data-cust"},
                              "impact": {"level": "high"}})


def _ot_setup(d: Doc) -> None:
    d["assets"].append({"id": "plc-01", "type": "host", "role": "plc", "groups": ["net-app"]})
    d["relations"].append({"type": "reaches", "from": "group:net-app", "to": "plc-01"})
    d["impact_goals"].append({"id": "g-ot", "harm": "misuse", "condition": {"misused": "plc-01"},
                              "impact": {"level": "critical"}})


@probe("K01", "키 정리", "관리자 계정 비활성화 (account.enabled: false)", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "u-admin", "account.enabled", False)


@probe("K02", "키 정리", "빈 비밀번호 계정 (무차별 대입 대상)", "g-dom", "up", setup=_brute_setup)
def _(d: Doc) -> None:
    _cfg(d, "u-admin", "account.password_empty", True)


@probe("K03", "키 정리", "설정 파일 속 자격증명 자동 교체", "g-read", "down")
def _(d: Doc) -> None:
    _cfg(d, "cred-db", "auth.credential_rotation", "automatic")


@probe("K04", "키 정리", "DC 다중 인증을 피싱 방지형으로", "g-dom", "down", setup=_mfa_setup)
def _(d: Doc) -> None:
    _cfg(d, "dc-01", "auth.mfa_strength", "phishing_resistant")


@probe("K05", "키 정리", "웹 세션 토큰을 기기에 묶음 (토큰 탈취 재사용 방지)", "g-dom", "down", setup=_token_setup)
def _(d: Doc) -> None:
    _cfg(d, "svc-app", "auth.token_binding", True)


@probe("K06", "키 정리", "웹 서비스 격리·샌드박스", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "svc-web", "host.application_isolation", True)


@probe("K07", "키 정리", "권한 상승 확인 절차 엄격", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.elevation_prompt", "strict")


@probe("K08", "키 정리", "권한 상승 확인 절차 꺼짐", "g-dom", "up")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.elevation_prompt", "disabled")


@probe("K09", "키 정리", "시스템 설정 저장소 권한 제한", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.registry_permissions_restricted", True)


@probe("K10", "키 정리", "환경 변수 변경 권한 제한", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.env_permissions_restricted", True)


@probe("K11", "키 정리", "신뢰된 라이브러리만 로드", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.library_loading_restricted", True)


@probe("K12", "키 정리", "서명된 코드만 실행 (서버)", "g-dom", "down")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.code_signing_enforced", True)


@probe("K13", "키 정리", "메일 발신 도메인 인증 (조직)", "g-ws", "down")
def _(d: Doc) -> None:
    _ctx(d, "mail.sender_authentication", True)


@probe("K14", "키 정리", "단말 임의 소프트웨어 설치 제한", "g-ws", "down")
def _(d: Doc) -> None:
    _cfg(d, "ws-01", "host.software_install_restricted", True)


@probe("K15", "키 정리", "단말 서명된 코드만 실행", "g-ws", "down")
def _(d: Doc) -> None:
    _cfg(d, "ws-01", "host.code_signing_enforced", True)


@probe("K16", "키 정리", "포트 단위 접속 통제(NAC) — DMZ에 붙은 공격자 단말", "g-dom", "down", setup=_nac_setup)
def _(d: Doc) -> None:
    _gcfg(d, "net-dmz", "network.port_access_control", True)


@probe("K17", "키 정리", "변경 불가 백업 사본 → 데이터 파괴 불가", "g-destroy", "unreach", setup=_backup_setup)
def _(d: Doc) -> None:
    _cfg(d, "ds-backup", "storage.immutable", True)


@probe("K18", "키 정리", "분리 보관 백업 사본", "g-destroy", "down", setup=_backup_setup)
def _(d: Doc) -> None:
    _cfg(d, "ds-backup", "storage.offsite", True)


@probe("K19", "키 정리", "제어기 운전 모드 잠금", "g-ot", "down", setup=_ot_setup)
def _(d: Doc) -> None:
    _cfg(d, "plc-01", "ot.operating_mode_locked", True)


@probe("K20", "키 정리", "제어 변수 쓰기 제한", "g-ot", "down", setup=_ot_setup)
def _(d: Doc) -> None:
    _cfg(d, "plc-01", "ot.variable_write_restricted", True)


# ---------------------------------------------------------------------- 세부 수준 (LoD)
@probe("L01", "세부 수준", "웹 서버를 L0로 (역할·망만, 서비스 모름)", "g-dom", "reach",
       note="정보가 적어도 동작해야 함 (CLAUDE.md 1장). 확률은 L1보다 낮아도 됨")
def _(d: Doc) -> None:
    _drop(d, "runs", "web-01", "svc-web")
    d["assets"] = [a for a in d["assets"] if a["id"] != "svc-web"]
    _rels(d, "reaches", "internet")[0].pop("ports")


@probe("L03", "세부 수준", "서비스 목록이 일부만 적힘 (partial) → 모르는 노출면도 고려", "g-dom", "up")
def _(d: Doc) -> None:
    _cfg(d, "web-01", "host.service_inventory", "partial")


@probe("L02", "세부 수준", "서비스 포트를 모름 (서비스는 있으나 port 없음)", "g-dom", "reach")
def _(d: Doc) -> None:
    _asset(d, "svc-web").pop("port")


PROBE_BY_ID = {p.id: p for p in PROBES}


# ---------------------------------------------------------------------- 실행
# 판정은 기준 결과인 몬테카를로 평균으로 한다 (점 추정은 같은 SCC 안 단계를 버려 세부 변화를 놓친다).
# 공통 난수라 단계 확률이 바뀌면 결과가 같은 방향으로만 움직인다. 기준 확률이 작아 안 표본을 넉넉히 둔다
PROBE_MC = MCConfig(outer=100, inner=1000, seed=0)


def goal_probs(doc: Doc, rules: list | None = None) -> dict[str, float]:
    rules = rules if rules is not None else load_ruleset()
    res = analyze_doc_rules(doc, rules)[:1]
    attach_mc(res, rule_betas(rules), PROBE_MC)
    return {g.goal_id: (g.mc.mean if g.achieved else 0.0) for g in res[0].goals}


@dataclass
class ProbeResult:
    probe: Probe
    valid: bool
    errors: list[str]
    base: float
    after: float | None
    verdict: str


def judge(expect: str, base: float, after: float) -> bool:
    eps = 1e-9
    return {
        "down": after < base - eps,
        "up": after > base + eps,
        "same": abs(after - base) <= eps,
        "unreach": after == 0.0,
        "reach": after > 0.0,
    }[expect]


def run_probe(p: Probe, base_probs: dict[str, float], rules: list | None = None) -> ProbeResult:
    doc = base_infra()
    if p.setup is not None:
        base_doc = base_infra()
        p.setup(base_doc)
        base_probs = goal_probs(base_doc, rules)
        p.setup(doc)
    p.edit(doc)
    res = validate_ir(copy.deepcopy(doc))
    base = base_probs.get(p.goal, 0.0)
    # 사전에 없는 설정 키는 검증 경고지만 규칙이 읽을 수 없으므로 표현 불가로 본다
    problems = [str(i) for i in res.issues if i.level == "error" or "사전에 없는 키" in i.message]
    if problems:
        return ProbeResult(p, False, problems, base, None, "표현 불가")
    after = goal_probs(doc, rules)[p.goal]
    if judge(p.expect, base, after):
        verdict = "반영"
    elif p.expect in ("down", "up") and judge("up" if p.expect == "down" else "down", base, after):
        verdict = "반대"
    else:
        verdict = "무시됨"
    return ProbeResult(p, True, [], base, after, verdict)


def run_all(rules: list | None = None) -> list[ProbeResult]:
    rules = rules if rules is not None else load_ruleset()
    base_probs = goal_probs(base_infra(), rules)
    return [run_probe(p, base_probs, rules) for p in PROBES]


EXPECT_KO = {"down": "하락", "up": "상승", "same": "불변", "unreach": "도달 불가", "reach": "도달"}


def render(results: list[ProbeResult]) -> str:
    lines = ["| ID | 영역 | 적은 세부 | 목표 | 기대 | 기준 → 변형 | 판정 |", "|---|---|---|---|---|---|---|"]
    for r in results:
        after = "-" if r.after is None else f"{r.after:.4g}"
        lines.append(
            f"| {r.probe.id} | {r.probe.area} | {r.probe.detail} | `{r.probe.goal}` | {EXPECT_KO[r.probe.expect]} "
            f"| {r.base:.4g} → {after} | {r.verdict} |"
        )
    counts: dict[str, int] = {}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    lines.append("")
    lines.append("요약: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + f" (전체 {len(results)})")
    return "\n".join(lines)


if __name__ == "__main__":
    results = run_all()
    print(render(results))
    if "-v" in sys.argv:
        for r in results:
            if r.errors:
                print(f"\n[{r.probe.id}] 검증 오류:")
                for e in r.errors[:5]:
                    print("  ", e)
