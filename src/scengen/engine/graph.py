"""IR 그래프 인덱스와 그룹 상속·도달성·설정 해석기."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from .attrs import attr_distribution, config_domain
from .model import obj_confidence, unwrap_attr

GROUP_PREFIX = "group:"

# 망 구간 그룹 종류 (같은 구간 상호 도달 가정 `network.intra_segment_reach`, 자동 시작점 후보)
SEGMENT_KINDS = ("subnet", "vlan", "network_segment", "dmz", "wireless", "vpc", "vcn")
INTRA_SEGMENT_KEY = "network.intra_segment_reach"


def port_matches(ports: Any, port: int) -> bool:
    """reaches.ports(정수 또는 'a-b' 범위 목록)에 port가 들어가는지."""
    if not isinstance(ports, list):
        return True
    for p in ports:
        if isinstance(p, int) and p == port:
            return True
        if isinstance(p, str) and "-" in p:
            lo, hi = (int(x) for x in p.split("-", 1))
            if lo <= port <= hi:
                return True
    return False


def is_group_ref(ref: str) -> bool:
    return ref.startswith(GROUP_PREFIX)


def strip_group_prefix(ref: str) -> str:
    return ref[len(GROUP_PREFIX) :] if is_group_ref(ref) else ref


@dataclass(frozen=True)
class ReachMatch:
    """도달성 엣지 매칭 결과."""

    src_asset: str
    dst_asset: str
    confidence: float
    relation: dict[str, Any]


class InfraGraph:
    """IR 문서를 엔진이 조회하기 쉬운 그래프 구조로 색인한다."""

    def __init__(self, doc: dict[str, Any]) -> None:
        self.doc = doc
        self.context: dict[str, Any] = doc.get("context") or {}
        self.defaults: dict[str, Any] = self.context.get("defaults") or {}

        excluded = set((self.context.get("scope") or {}).get("exclude") or [])
        self.excluded_groups = {strip_group_prefix(x) for x in excluded if is_group_ref(x)}
        self.excluded_assets = {x for x in excluded if not is_group_ref(x)}

        self.groups: dict[str, dict[str, Any]] = {
            g["id"]: g for g in (doc.get("groups") or []) if g["id"] not in self.excluded_groups
        }
        self.assets: dict[str, dict[str, Any]] = {
            a["id"]: a
            for a in (doc.get("assets") or [])
            if a["id"] not in self.excluded_assets
            and not (set(a.get("groups") or []) & self.excluded_groups)
        }
        self.relations: list[dict[str, Any]] = [
            r
            for r in (doc.get("relations") or [])
            if not self._is_excluded_ref(r["from"]) and not self._is_excluded_ref(r["to"])
        ]

        self.by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
        # (관계 타입, 끝점 참조) → by_type[타입] 안의 위치. 규칙 평가기가 관계 전체를 훑지 않도록
        self.rel_index_from: dict[tuple[str, str], list[int]] = defaultdict(list)
        self.rel_index_to: dict[tuple[str, str], list[int]] = defaultdict(list)
        for r in self.relations:
            lst = self.by_type[r["type"]]
            self.rel_index_from[(r["type"], r["from"])].append(len(lst))
            self.rel_index_to[(r["type"], r["to"])].append(len(lst))
            lst.append(r)

        # 거부(effect: deny) 도달 규칙은 허용 후보에서 빼고 따로 둔다 (거부 우선)
        reach_all = self.by_type.get("reaches", [])
        self.reach_deny: list[dict[str, Any]] = [r for r in reach_all if r.get("effect") == "deny"]
        if self.reach_deny:
            self.by_type["reaches"] = [r for r in reach_all if r.get("effect") != "deny"]
            for k in [k for k in self.rel_index_from if k[0] == "reaches"]:
                del self.rel_index_from[k]
            for k in [k for k in self.rel_index_to if k[0] == "reaches"]:
                del self.rel_index_to[k]
            for i, r in enumerate(self.by_type["reaches"]):
                self.rel_index_from[("reaches", r["from"])].append(i)
                self.rel_index_to[("reaches", r["to"])].append(i)

        self._asset_pos: dict[str, int] = {aid: i for i, aid in enumerate(self.assets)}
        self._reach_cand_cache: dict[str, list[str]] = {}

        # 그룹별 routes_via 원본 매핑 (경유 장비 제외 여부 판정용)
        self._group_routes_via: dict[str, list[str]] = defaultdict(list)
        for r in doc.get("relations") or []:
            if r.get("type") == "routes_via":
                self._group_routes_via[strip_group_prefix(r["from"])].append(r["to"])

        # 그룹 조상 캐시 (자신 포함)
        self._group_ancestors: dict[str, set[str]] = {}
        for gid in self.groups:
            self._group_ancestors[gid] = self._compute_ancestors(gid)

        # 자산별 유효 그룹 집합 (직접 소속 + 조상 그룹)
        self._asset_groups: dict[str, set[str]] = {}
        for aid, asset in self.assets.items():
            eff: set[str] = set()
            for gid in asset.get("groups") or []:
                eff |= self._group_ancestors.get(gid, {gid})
            self._asset_groups[aid] = eff

        # 같은 구간 상호 도달: 가정이 켜진 망 구간(직접 소속 그룹) → (확신도, 소속 자산)
        self.open_segments: dict[str, float] = {}
        for gid, g in self.groups.items():
            if g.get("kind") not in SEGMENT_KINDS:
                continue
            raw = self.group_config_raw(gid, INTRA_SEGMENT_KEY)
            p_open = attr_distribution(raw, (True, False)).get(True, 0.0) if raw is not None else 0.0
            if p_open > 0.0:
                self.open_segments[gid] = p_open
        self._segment_members: dict[str, list[str]] = defaultdict(list)
        if self.open_segments:
            for aid, asset in self.assets.items():
                for gid in asset.get("groups") or []:
                    if gid in self.open_segments:
                        self._segment_members[gid].append(aid)

    def _is_excluded_ref(self, ref: str) -> bool:
        if is_group_ref(ref):
            return strip_group_prefix(ref) in self.excluded_groups
        return ref in self.excluded_assets

    def _compute_ancestors(self, gid: str) -> set[str]:
        seen: set[str] = set()
        cur: str | None = gid
        while cur and cur not in seen:
            seen.add(cur)
            g = self.groups.get(cur)
            cur = g.get("parent") if g else None
        return seen

    def asset_groups(self, asset_id: str) -> set[str]:
        return self._asset_groups.get(asset_id, set())

    def assets_in_group(self, group_id: str) -> list[str]:
        gid = strip_group_prefix(group_id)
        return [aid for aid, gs in self._asset_groups.items() if gid in gs]

    def matches_target(self, node_id: str, ref: str) -> bool:
        """자산 node_id가 관계 끝점 ref(자산 id 또는 group:id)에 해당하는지 판정."""
        if is_group_ref(ref):
            return strip_group_prefix(ref) in self.asset_groups(node_id)
        return node_id == ref

    def expand_ref_assets(self, ref: str) -> list[str]:
        """참조(자산 id 또는 group:id)가 가리키는 모든 자산 id 목록."""
        if is_group_ref(ref):
            return self.assets_in_group(ref)
        return [ref] if ref in self.assets else []

    def config_raw(self, asset_id: str, key: str) -> tuple[Any, str]:
        """우선순위(자산 > 그룹 > 상위 그룹 > context.defaults)로 찾은 설정 원본과 그 값이 적힌 곳.

        적힌 곳(`config:<자산>`, `config:group:<그룹>`, `config:context`)은 몬테카를로 근거 키가 된다.
        그룹에 적힌 값은 소속 자산 모두가 같은 표본 값을 쓴다 (스펙 3.1: 같은 속성은 표본 안에서 공유).
        """
        asset = self.assets.get(asset_id)
        if asset:
            cfg = asset.get("config") or {}
            if key in cfg:
                return cfg[key], f"config:{asset_id}"
            queue = list(asset.get("groups") or [])
            visited: set[str] = set()
            while queue:
                gid = queue.pop(0)
                if gid in visited:
                    continue
                visited.add(gid)
                g = self.groups.get(gid)
                if not g:
                    continue
                gcfg = g.get("config") or {}
                if key in gcfg:
                    return gcfg[key], f"config:group:{gid}"
                if g.get("parent"):
                    queue.append(g["parent"])
        if key in self.defaults:
            return self.defaults[key], "config:context"
        return None, ""

    def get_config(self, asset_id: str, key: str, default: Any = None) -> tuple[Any, float, str]:
        """우선순위(자산 > 그룹 > context.defaults > 기본값)로 설정 값을 조회한다 (점 값, 얇은 엔진용)."""
        raw, origin = self.config_raw(asset_id, key)
        if not origin:
            return default, 0.0, "unknown"
        return unwrap_attr(raw, default)

    def config_dist(self, asset_id: str, key: str) -> tuple[str, dict[Any, float]]:
        """설정 값의 분포 (스펙 3.1)와 근거 키. 적지 않은 설정은 빈 분포."""
        raw, origin = self.config_raw(asset_id, key)
        if not origin:
            return "", {}
        return f"{origin}.{key}", attr_distribution(raw, config_domain(key))

    def group_config_raw(self, group_id: str, key: str) -> Any:
        cur: str | None = group_id
        seen: set[str] = set()
        while cur and cur not in seen:
            seen.add(cur)
            g = self.groups.get(cur)
            if not g:
                break
            gcfg = g.get("config") or {}
            if key in gcfg:
                return gcfg[key]
            cur = g.get("parent")
        return self.defaults.get(key)

    def get_group_config(self, group_id: str, key: str, default: Any = None) -> tuple[Any, float, str]:
        """그룹 설정 값 (그룹 > 상위 그룹 > context.defaults)."""
        raw = self.group_config_raw(group_id, key)
        if raw is None:
            return default, 0.0, "unknown"
        return unwrap_attr(raw, default)

    def _denied(self, src_asset: str, dst_asset: str, port: int | None, protocol: str | None) -> bool:
        """거부 도달 규칙이 이 연결을 막는지. 포트가 적힌 거부는 그 포트만 막는다 (포트를 묻지 않으면 막지 않음)."""
        for r in self.reach_deny:
            if not (self.matches_target(src_asset, r["from"]) and self.matches_target(dst_asset, r["to"])):
                continue
            if "ports" in r and (port is None or not port_matches(r["ports"], port)):
                continue
            r_proto = r.get("protocol")
            if r_proto and r_proto != "any" and protocol is not None and r_proto != protocol:
                continue
            return True
        return False

    def can_reach(
        self,
        src_asset: str,
        dst_asset: str,
        port: int | None = None,
        protocol: str | None = None,
    ) -> list[ReachMatch]:
        """src_asset에서 dst_asset(특정 포트·프로토콜 옵션)으로 도달 가능한 reaches 엣지 목록.

        via 경유 장비나 routes_via 라우팅 장비가 scope.exclude로 제외된 경우 도달 불가로 처리한다.
        거부 규칙(effect: deny)이 맞으면 허용 규칙과 상관없이 도달 불가다.
        같은 구간 상호 도달 가정(`network.intra_segment_reach`)이 켜진 구간에 함께 직접 속하면 그 확신도로 도달한다.
        """
        if src_asset == dst_asset:
            return [ReachMatch(src_asset, dst_asset, 1.0, {"type": "local"})]
        if self.reach_deny and self._denied(src_asset, dst_asset, port, protocol):
            return []

        # 출발·도착 그룹 중 한쪽에만 속한 그룹에 routes_via가 지정되어 있고, 그 장비가 모두 제외된 경우 도달 불가
        src_groups = self.asset_groups(src_asset)
        dst_groups = self.asset_groups(dst_asset)
        for gid in (src_groups ^ dst_groups):
            route_devs = self._group_routes_via.get(gid)
            if route_devs and not any(d in self.assets for d in route_devs):
                return []

        # 출발 자산 자신 또는 소속 그룹에서 시작하는 reaches만 후보 (IR 순서 유지)
        pos: set[int] = set(self.rel_index_from.get(("reaches", src_asset), ()))
        for gid in src_groups:
            pos.update(self.rel_index_from.get(("reaches", GROUP_PREFIX + gid), ()))
        all_reaches = self.by_type.get("reaches", [])
        matches: list[ReachMatch] = []
        for r in (all_reaches[i] for i in sorted(pos)):
            if not self.matches_target(dst_asset, r["to"]):
                continue
            via = r.get("via")
            if via is not None and via not in self.assets:
                continue
            if port is not None and "ports" in r and not port_matches(r["ports"], port):
                continue
            if protocol is not None and "protocol" in r:
                r_proto = r["protocol"]
                if r_proto and r_proto != "any" and r_proto != protocol:
                    continue
            matches.append(ReachMatch(src_asset, dst_asset, obj_confidence(r), r))
        if self.open_segments:
            src_direct = set(self.assets.get(src_asset, {}).get("groups") or [])
            for gid in self.assets.get(dst_asset, {}).get("groups") or []:
                if gid in src_direct and gid in self.open_segments:
                    ref = GROUP_PREFIX + gid
                    rel = {"type": "reaches", "from": ref, "to": ref, "source": "assumed", "note": INTRA_SEGMENT_KEY}
                    matches.append(ReachMatch(src_asset, dst_asset, self.open_segments[gid], rel))
        return matches

    def reach_candidates(self, src_asset: str) -> list[str]:
        """src_asset에서 reaches 엣지가 가리킬 수 있는 자산(자신 포함), IR 자산 순서.

        도달 여부는 확정하지 않는다 (포트·경유 장비는 can_reach로 다시 확인). 규칙 평가기가
        도착 자산을 전체 자산 대신 이 후보에서 열거하도록 쓴다.
        """
        hit = self._reach_cand_cache.get(src_asset)
        if hit is not None:
            return hit
        cands: set[str] = {src_asset} if src_asset in self.assets else set()
        refs = [src_asset] + [GROUP_PREFIX + gid for gid in self.asset_groups(src_asset)]
        all_reaches = self.by_type.get("reaches", [])
        for ref in refs:
            for i in self.rel_index_from.get(("reaches", ref), ()):
                cands.update(self.expand_ref_assets(all_reaches[i]["to"]))
        for gid in self.assets.get(src_asset, {}).get("groups") or []:
            if gid in self.open_segments:
                cands.update(self._segment_members[gid])
        out = sorted(cands, key=self._asset_pos.__getitem__)
        self._reach_cand_cache[src_asset] = out
        return out

    def has_egress_to_external(self, src_asset: str) -> list[ReachMatch]:
        """src_asset에서 external 타입 자산으로 나가는 reaches 엣지가 있는지 확인."""
        externals = [aid for aid, a in self.assets.items() if a.get("type") == "external"]
        out: list[ReachMatch] = []
        for ext in externals:
            out.extend(self.can_reach(src_asset, ext))
        return out
