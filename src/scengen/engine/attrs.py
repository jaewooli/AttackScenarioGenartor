"""IR 속성 값의 분포와 몬테카를로 근거 키 (스펙 3.1).

스펙 3.1 표를 그대로 옮긴다. 표본 1회에서 속성 값을 정하는 방법:

| source | 값 |
|---|---|
| declared | 항상 value (confidence를 1보다 작게 적었으면 inferred처럼) |
| inferred | 확률 confidence로 value, 나머지 확률은 사전분포 |
| assumed | distribution이 있으면 거기서, 없으면 value를 confidence로, 나머지는 사전분포 |
| unknown | 사전분포 |

사전분포: 설정 키 사전(`vocab.py`)이나 관계 속성의 허용값에 대한 **균등 분포**. 사전분포의 출처(공개 통계 vs 전문가)는
스펙 13장의 남은 결정이므로, 근거 없는 숫자를 만들지 않고 최대 무지(균등)로 둔다. 허용값을 모르는 속성(목록형 설정,
수치 분포 beta/uniform)은 나머지 확률을 "값 없음"(None, 어떤 절도 맞지 않음)으로 둔다.

**적지 않은 속성은 분포를 만들지 않는다** (중립). 규칙의 base 분포가 이미 "그 설정을 모르는" 모집단 성공률이므로
여기서 다시 사전분포를 뽑으면 이중 계산이 된다. 스펙 3.1의 unknown은 `source: unknown`으로 **명시한** 속성에만 적용한다.

몬테카를로 근거 키: 속성마다 표본당 균등 난수 U 하나를 뽑고, 값마다 [lo, hi) 구간을 정해 U가 들어간 값을 그 표본의 값으로
쓴다. 근거 키 `"<속성>#in[lo,hi]"`는 "그 값이다", `"<속성>#out[lo,hi]"`는 "그 값이 아니다". 키에 구간이 들어 있으므로
몬테카를로가 그래프 없이도 같은 속성을 쓰는 모든 단계에서 같은 값을 쓴다 (값끼리는 서로 배타적).
그 밖의 근거 키(관계 존재, 도달성 등)는 참/거짓 하나이고, `"!<키>"`는 그 부정이다.
"""

from __future__ import annotations

import re
from typing import Any

from ..ir.vocab import CONFIG_KEYS

# 관계 속성의 허용값 (스키마와 같음). 사전분포의 정의역
REL_ATTR_DOMAINS: dict[str, tuple[Any, ...]] = {
    "privilege": ("system", "admin", "user", "restricted"),
    "frequency": ("persistent", "periodic", "occasional", "unknown"),
    "logon": ("interactive", "remote_interactive", "network", "service", "batch", "unknown"),
    "encrypted": (True, False),
    "effect": ("allow", "deny"),
    "direction": ("one_way", "bidirectional"),
}

_EV_RE = re.compile(r"^(.*)#(in|out)\[([0-9.eE+-]+),([0-9.eE+-]+)\]$")


def config_domain(key: str) -> tuple[Any, ...] | None:
    spec = CONFIG_KEYS.get(key)
    if spec is None:
        return None
    if spec.kind == "bool":
        return (True, False)
    if spec.kind == "enum":
        return spec.values
    return None  # 목록형: 정의역이 조합이라 균등 사전분포를 두지 않음


def _hashable(v: Any) -> Any:
    return tuple(v) if isinstance(v, list) else v


def _norm_label(v: Any, domain: tuple[Any, ...] | None) -> Any:
    """categorical 분포의 키(문자열)를 정의역 값으로 (예: 'true' → True)."""
    if domain and True in domain and isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    return v


def _prior(domain: tuple[Any, ...] | None) -> dict[Any, float]:
    if not domain:
        return {None: 1.0}
    return {v: 1.0 / len(domain) for v in domain}


def is_uncertain(raw: Any) -> bool:
    """분포를 따로 다뤄야 하는 Attr인지 (값 하나가 확정이면 False)."""
    if not isinstance(raw, dict) or not ("source" in raw or "value" in raw or "distribution" in raw):
        return False
    if "distribution" in raw:
        return True
    src = raw.get("source", "declared")
    if src == "unknown":
        return True
    conf = float(raw.get("confidence", 1.0 if src == "declared" else 0.5))
    return conf < 1.0


def attr_distribution(raw: Any, domain: tuple[Any, ...] | None, default: Any = None) -> dict[Any, float]:
    """속성 원본(값 또는 Attr 래퍼) → {값: 확률}. 키 None = 값 없음. 적지 않은 속성(raw None)은 {default: 1}."""
    if raw is None:
        return {} if default is None else {default: 1.0}
    if not (isinstance(raw, dict) and ("source" in raw or "value" in raw or "distribution" in raw)):
        return {_hashable(raw): 1.0}
    src = raw.get("source", "declared")
    conf = float(raw.get("confidence", 1.0 if src == "declared" else 0.5))
    dist = raw.get("distribution")
    if dist:
        kind = dist.get("kind")
        if kind == "bernoulli":
            p = float(dist["p"])
            return {True: p, False: 1.0 - p}
        if kind == "categorical":
            items = {_norm_label(k, domain): float(v) for k, v in dist["p"].items()}
            total = sum(items.values())
            out = {k: v / total for k, v in items.items()} if total > 0 else {}
            return out or _prior(domain)
        return _prior(domain)  # beta / uniform: 수치형. 규칙이 읽는 수치 속성이 아직 없음
    if src == "unknown" or "value" not in raw:
        return _prior(domain)
    v = _hashable(raw["value"])
    if conf >= 1.0:
        return {v: 1.0}
    out: dict[Any, float] = {v: conf}
    for pv, pp in _prior(domain).items():
        out[pv] = out.get(pv, 0.0) + (1.0 - conf) * pp
    return out


def _interval(dist: dict[Any, float], value: Any) -> tuple[float, float]:
    lo = 0.0
    for v in sorted(dist, key=repr):
        if v == value and type(v) is type(value):
            return lo, lo + dist[v]
        lo += dist[v]
    raise KeyError(value)


def ev_in(attr: str, dist: dict[Any, float], value: Any) -> tuple[str, float]:
    """"attr가 value다" 근거 (키, 확률)."""
    lo, hi = _interval(dist, value)
    return f"{attr}#in[{lo:.9g},{hi:.9g}]", hi - lo


def negate(key: str, conf: float) -> tuple[str, float]:
    """근거의 부정."""
    m = _EV_RE.match(key)
    if m:
        return f"{m.group(1)}#{'out' if m.group(2) == 'in' else 'in'}[{m.group(3)},{m.group(4)}]", 1.0 - conf
    if key.startswith("!"):
        return key[1:], 1.0 - conf
    return "!" + key, 1.0 - conf


def parse_interval(key: str) -> tuple[str, bool, float, float] | None:
    """구간 근거 키 → (속성, 안쪽이면 True, lo, hi). 구간 키가 아니면 None."""
    m = _EV_RE.match(key)
    if not m:
        return None
    return m.group(1), m.group(2) == "in", float(m.group(3)), float(m.group(4))


def prob_of(dist: dict[Any, float], pred) -> float:
    return sum(p for v, p in dist.items() if v is not None and pred(v))
