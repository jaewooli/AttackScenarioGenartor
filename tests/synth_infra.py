"""규모 회귀용 합성 인프라 생성기 (WBS 3.3).

서브넷 n개가 사슬로 이어진 디렉터리 도메인. 서브넷마다:
- 단말 3대(사용자 세션), 앱 서버(웹 서비스), DB 서버(저장소 → 데이터)
- 사용자 3명, 서브넷 관리자 1명(단말 0번에 주기적 세션, 서버·DB 관리자 로그인)
- 앱 서버에 저장된 자격증명이 다음 서브넷 관리자 신원을 준다 (서브넷 사이 이동 경로)
- 서브넷 k → k+1 도달성, 인터넷 → 0번 앱 서버 443
마지막 서브넷 관리자는 DC에 관리자로 로그인할 수 있다 (도메인 장악 목표).

자산 수 = 13 × n + 2. 인프라 구성만 담고 실제 조직·자격증명 값은 없다.
"""

from __future__ import annotations

from typing import Any


def make_synth_ir(n_subnets: int) -> dict[str, Any]:
    groups: list[dict[str, Any]] = [{"id": "dom", "kind": "directory_domain", "fqdn": "synth.example"}]
    assets: list[dict[str, Any]] = [
        {"id": "ext-internet", "type": "external", "trust_level": "untrusted"},
        {"id": "dc01", "type": "host", "role": "domain_controller", "groups": ["subnet-0", "dom"]},
    ]
    rels: list[dict[str, Any]] = [
        {"type": "manages", "from": "dc01", "to": "group:dom", "kind": "domain_controller_of"},
        {"type": "reaches", "from": "ext-internet", "to": "srv-0", "ports": [443], "protocol": "tcp"},
    ]
    for k in range(n_subnets):
        sn = f"subnet-{k}"
        groups.append({"id": sn, "kind": "subnet", "cidr": f"10.{k // 250}.{k % 250}.0/24"})
        ws = [f"ws-{k}-{i}" for i in range(3)]
        for w in ws:
            assets.append({"id": w, "type": "host", "role": "workstation", "groups": [sn, "dom"]})
        assets += [
            {"id": f"srv-{k}", "type": "host", "role": "app_server", "groups": [sn, "dom"]},
            {"id": f"svc-{k}", "type": "service", "kind": "web_app", "port": 443},
            {"id": f"db-{k}", "type": "host", "role": "db_server", "groups": [sn, "dom"]},
            {"id": f"store-{k}", "type": "data_store", "role": "db_server"},
            {"id": f"data-{k}", "type": "data", "categories": ["personal"], "environment": "prod"},
            {"id": f"adm-{k}", "type": "identity", "kind": "user", "groups": ["dom"]},
            {"id": f"cred-{k}", "type": "credential", "kind": "password"},
        ]
        rels += [
            {"type": "runs", "from": f"srv-{k}", "to": f"svc-{k}"},
            {"type": "hosts", "from": f"db-{k}", "to": f"store-{k}"},
            {"type": "contains", "from": f"store-{k}", "to": f"data-{k}"},
            {"type": "reaches", "from": f"group:{sn}", "to": f"group:{sn}", "ports": [445, 3389], "protocol": "tcp"},
            {"type": "authenticates_to", "from": f"adm-{k}", "to": f"srv-{k}", "privilege": "admin"},
            {"type": "authenticates_to", "from": f"adm-{k}", "to": f"db-{k}", "privilege": "admin"},
            {"type": "session", "from": f"adm-{k}", "to": ws[0], "logon": "interactive", "frequency": "periodic"},
            {"type": "has_permission", "from": f"adm-{k}", "to": f"store-{k}", "action": "admin", "effect": "allow"},
        ]
        for i, w in enumerate(ws):
            u = f"u-{k}-{i}"
            assets.append({"id": u, "type": "identity", "kind": "user", "groups": ["dom"]})
            rels += [
                {"type": "authenticates_to", "from": u, "to": w, "privilege": "user"},
                {"type": "session", "from": u, "to": w, "logon": "interactive", "frequency": "persistent"},
            ]
        if k + 1 < n_subnets:
            rels += [
                {"type": "reaches", "from": f"group:{sn}", "to": f"group:subnet-{k + 1}", "ports": [445, 3389],
                 "protocol": "tcp"},
                {"type": "stores", "from": f"srv-{k}", "to": f"cred-{k}", "location": "설정 파일"},
                {"type": "grants", "from": f"cred-{k}", "to": f"adm-{k + 1}"},
            ]
        else:
            rels.append({"type": "authenticates_to", "from": f"adm-{k}", "to": "dc01", "privilege": "admin"})
    return {
        "ir_version": "0.2",
        "meta": {"name": f"합성 인프라 (서브넷 {n_subnets}개)"},
        "groups": groups,
        "assets": assets,
        "relations": rels,
        "attacker_profiles": [{"id": "external", "start": ["ext-internet"], "capability": "medium"}],
    }
