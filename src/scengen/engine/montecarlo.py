"""목표 DAG 위의 몬테카를로 확률 (WBS 3.4, docs/rule-dsl.md 7장).

점 추정(`dag.py`)은 공유 전제를 독립으로 보고 같은 SCC 안의 우회 단계를 버린다. 여기서는 표본마다
"어떤 단계가 성공했는가"를 뽑고 성공한 단계만으로 고정점을 다시 구해 목표를 판정하므로 둘 다 생기지 않는다.

두 층 표본 (바깥 = 인식 불확실성, 안 = 시도의 우연):
- 바깥 표본 o (`outer`개)
  - 규칙마다 성공률 θ_r ~ Beta(α_r, β_r). 같은 규칙의 모든 단계가 공유한다 (그 기법이 이 환경에서 얼마나 잘 통하는가).
  - IR 근거(관계·설정·도달성, 반출 경로)마다 참/거짓 ~ Bernoulli(confidence). 같은 근거는 그 근거를 쓴 모든 단계가 공유한다
    (결정 11-21: 같은 속성은 표본 안에서 공유).
- 안 표본 k (`inner`개): 단계마다 성공 ~ Bernoulli(min(PROB_MAX, θ_r × factor)), 그리고 IR 근거가 모두 참이어야 성공.
  `factor`가 없는 단계(시작 상태, 얇은 엔진)는 기록된 `prob`을 고정 확률로 쓴다.
- (o, k)마다 성공한 단계만으로 고정점을 구하고 목표 조건 트리를 판정한다.
- 출력: P_o = 바깥 표본 o에서 목표가 성립한 안 표본 비율. 평균 = mean(P_o), 90% 구간 = P_o의 5%·95% 분위수.
  구간은 규칙 분포와 IR 확신도에서 오는 폭이다 (안 표본 수가 적으면 작은 확률의 구간은 표본 잡음이 섞인다).

재현성: 난수는 (시드, 키)로 만든 별도 생성기에서 뽑는다. 키는 규칙 id, IR 근거 키, 단계(규칙·결론·전제)다.
그래서 같은 시드면 순회 순서·다른 변형과 무관하게 같은 값이 나오고, 변형 간에 같은 근거는 같은 표본을 쓴다
(공통 난수: 변형 간 순위 차이가 표본 잡음에 덜 흔들린다).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable

import numpy as np

from .attrs import parse_interval
from .dag import AttackDag, CondNode
from .model import DerivationStep, Fact, VariantResult

PROB_MAX = 0.99  # rule_eval.PROB_MAX와 같은 값 (순환 import 회피)


@dataclass(frozen=True)
class MCConfig:
    outer: int = 200
    inner: int = 100
    seed: int = 0


@dataclass(frozen=True)
class MCEstimate:
    mean: float
    lo: float  # 5% 분위수
    hi: float  # 95% 분위수
    outer: int
    inner: int

    @property
    def coarse(self) -> bool:
        """안 표본에서 목표가 성립한 횟수가 바깥 표본당 평균 5회 미만: 구간에 안 표본 잡음이 크게 섞인다."""
        return 0.0 < self.mean * self.inner < 5.0

    def __str__(self) -> str:
        return f"{self.mean:.4g} [90%: {self.lo:.4g}, {self.hi:.4g}]" + (" (구간 거침)" if self.coarse else "")


def _rng(seed: int, *parts: str) -> np.random.Generator:
    h = hashlib.blake2b("\x1f".join(parts).encode(), digest_size=8).digest()
    return np.random.default_rng([seed, int.from_bytes(h, "little")])


def _step_key(s: DerivationStep) -> str:
    return f"{s.rule_id}|{s.conclusion}|{','.join(map(str, s.premises))}|{s.note}"


class _Sampler:
    """바깥 표본(규칙 θ, IR 근거)을 키마다 한 번만 뽑아 둔다."""

    def __init__(self, cfg: MCConfig, betas: dict[str, tuple[float, float]]) -> None:
        self.cfg = cfg
        self.betas = betas
        self._theta: dict[str, np.ndarray] = {}
        self._ev: dict[str, np.ndarray] = {}
        self._u: dict[str, np.ndarray] = {}

    def _uniform(self, attr: str) -> np.ndarray:
        """속성 하나의 표본당 균등 난수 (그 속성의 값을 고르는 데 쓴다)."""
        if attr not in self._u:
            self._u[attr] = _rng(self.cfg.seed, "attr", attr).random(self.cfg.outer)
        return self._u[attr]

    def theta(self, rule_id: str) -> np.ndarray:
        if rule_id not in self._theta:
            a, b = self.betas[rule_id]
            self._theta[rule_id] = _rng(self.cfg.seed, "rule", rule_id).beta(a, b, self.cfg.outer)
        return self._theta[rule_id]

    def evidence(self, key: str, conf: float) -> np.ndarray:
        """IR 근거가 참인 바깥 표본. 같은 키는 처음 본 확신도로 고정한다.

        구간 키(`속성#in[lo,hi]`)는 그 속성의 균등 난수가 구간에 들어가는지, `!키`는 그 근거의 부정이다.
        """
        iv = parse_interval(key)
        if iv is not None:
            attr, inside, lo, hi = iv
            u = self._uniform(attr)
            hit = (u >= lo) & (u < hi)
            return hit if inside else ~hit
        if key.startswith("!"):
            return ~self.evidence(key[1:], 1.0 - conf)
        if key not in self._ev:
            if conf >= 1.0:
                self._ev[key] = np.ones(self.cfg.outer, dtype=bool)
            else:
                self._ev[key] = _rng(self.cfg.seed, "ev", key).random(self.cfg.outer) < conf
        return self._ev[key]

    def step_success(self, s: DerivationStep) -> np.ndarray:
        """단계 성공 여부, 모양 (outer × inner,) — 바깥 o의 안 표본은 [o*inner, (o+1)*inner)."""
        n, k = self.cfg.outer, self.cfg.inner
        if s.factor is not None and s.rule_id in self.betas:
            p_outer = self.theta(s.rule_id) * s.factor
            for ev_items, mf in s.cond_factors:
                hit = np.ones(n, dtype=bool)
                for key, conf in ev_items:
                    hit = hit & self.evidence(key, conf)
                p_outer = p_outer * np.where(hit, mf, 1.0)
            p_outer = np.minimum(PROB_MAX, p_outer)
            for key, conf in s.evidence:
                p_outer = p_outer * self.evidence(key, conf)
        elif s.factor is not None:
            p_outer = np.full(n, min(1.0, s.factor))
            for key, conf in s.evidence:
                p_outer = p_outer * self.evidence(key, conf)
        else:
            p_outer = np.full(n, s.prob)
        if not p_outer.any():
            return np.zeros(n * k, dtype=bool)
        if (p_outer >= 1.0).all():
            return np.ones(n * k, dtype=bool)
        u = _rng(self.cfg.seed, "step", _step_key(s)).random(n * k)
        return u < np.repeat(p_outer, k)


def _fixpoint(dag: AttackDag, sampler: _Sampler) -> dict[Fact, np.ndarray]:
    """성공한 단계만으로 사실을 고정점까지 전파한다 (표본 축으로 벡터화). 순환 단계도 포함."""
    m = sampler.cfg.outer * sampler.cfg.inner
    order = sorted(dag.all_steps, key=lambda f: (dag.scc[f], dag.rank[f], str(f)))
    val: dict[Fact, np.ndarray] = {f: np.zeros(m, dtype=bool) for f in order}
    work: list[tuple[Fact, tuple[Fact, ...], np.ndarray]] = []
    for f in order:
        for s in dag.all_steps[f]:
            ok = sampler.step_success(s)
            if ok.any():
                work.append((f, s.premises, ok))
    changed = True
    while changed:  # 위상 순서로 돌므로 순환 단계가 없으면 한 번에 끝난다
        changed = False
        for concl, premises, ok in work:
            fire = ok
            for p in premises:
                fire = fire & val[p]
            new = fire & ~val[concl]
            if new.any():
                val[concl] |= new
                changed = True
    return val


def _cond(node: CondNode, val: dict[Fact, np.ndarray], sampler: _Sampler) -> np.ndarray:
    m = sampler.cfg.outer * sampler.cfg.inner
    if node.op == "always":
        return np.ones(m, dtype=bool)
    if node.op == "fact":
        out = val.get(node.fact, np.zeros(m, dtype=bool))  # type: ignore[arg-type]
        if node.factor < 1.0:
            ev = sampler.evidence(node.evidence_key or f"goal:{node.label}:{node.fact}", node.factor)
            out = out & np.repeat(ev, sampler.cfg.inner)
        return out
    if node.op == "all":
        if not node.children:
            return np.zeros(m, dtype=bool)
        out = np.ones(m, dtype=bool)
        for c in node.children:
            out = out & _cond(c, val, sampler)
        return out
    if node.op == "any":
        out = np.zeros(m, dtype=bool)
        for c in node.children:
            out = out | _cond(c, val, sampler)
        return out
    return np.zeros(m, dtype=bool)


def estimate_dag(
    dag: AttackDag, betas: dict[str, tuple[float, float]], cfg: MCConfig = MCConfig()
) -> dict[str, MCEstimate]:
    """목표 id → 몬테카를로 추정. 달성되지 않은 목표는 0."""
    sampler = _Sampler(cfg, betas)
    val = _fixpoint(dag, sampler)
    out: dict[str, MCEstimate] = {}
    for g in dag.goals:
        if not g.achieved:
            out[g.goal_id] = MCEstimate(0.0, 0.0, 0.0, cfg.outer, cfg.inner)
            continue
        hit = _cond(g.root, val, sampler).reshape(cfg.outer, cfg.inner)
        p_outer = hit.mean(axis=1)
        lo, hi = np.quantile(p_outer, [0.05, 0.95])
        out[g.goal_id] = MCEstimate(
            round(float(p_outer.mean()), 6), round(float(lo), 6), round(float(hi), 6), cfg.outer, cfg.inner
        )
    return out


def rule_betas(rules: Iterable[Any]) -> dict[str, tuple[float, float]]:
    """컴파일된 규칙 목록 → 규칙 id별 (alpha, beta)."""
    return {r.id: (r.alpha, r.beta) for r in rules}


def attach_mc(
    variants: list[VariantResult], betas: dict[str, tuple[float, float]], cfg: MCConfig = MCConfig()
) -> None:
    """변형마다 몬테카를로를 돌려 GoalOutcome.mc를 채운다. 모든 변형이 같은 시드(공통 난수)를 쓴다."""
    for v in variants:
        if v.dag is None:
            continue
        est = estimate_dag(v.dag, betas, cfg)
        for g in v.goals:
            g.mc = est.get(g.goal_id)
