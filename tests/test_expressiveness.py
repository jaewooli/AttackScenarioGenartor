"""인프라 표현력 실험 회귀 (tests/probes.py, docs/expressiveness-audit.md).

세부 하나를 바꾼 IR 변형마다 (1) 검증을 통과하고 (2) 목표 확률이 기대 방향으로 움직여야 한다.
"""

from __future__ import annotations

import pytest

from probes import PROBE_BY_ID, PROBES, base_infra, goal_probs, run_probe
from scengen.engine.rule_eval import load_ruleset
from scengen.ir.validate import validate_ir
from scengen.rules.loader import load_rules


@pytest.fixture(scope="module")
def rules():
    return load_ruleset()


@pytest.fixture(scope="module")
def base_probs(rules):
    return goal_probs(base_infra(), rules)


def test_base_infra_valid_and_all_goals_reachable(base_probs):
    res = validate_ir(base_infra())
    assert not res.issues, [str(i) for i in res.issues]
    assert all(base_probs[g] > 0 for g in ("g-exfil", "g-read", "g-dom"))


@pytest.mark.parametrize("probe", PROBES, ids=[p.id for p in PROBES])
def test_probe_reflected(probe, base_probs, rules):
    r = run_probe(probe, base_probs, rules)
    assert r.verdict == "반영", (r.verdict, r.errors, r.base, r.after)


def _after(pid: str, rules) -> float:
    doc = base_infra()
    PROBE_BY_ID[pid].edit(doc)
    return goal_probs(doc, rules)[PROBE_BY_ID[pid].goal]


def test_uncertain_setting_moves_less_than_confirmed(base_probs, rules):
    """확신도 0.5로 적은 '패치 지연'(C04)은 기준보다 높고 확정(S01)보다 낮다."""
    base = base_probs["g-dom"]
    half, full = _after("C04", rules), _after("S01", rules)
    assert base < half < full


def test_detection_levels_are_ordered(base_probs, rules):
    """상시 탐지·대응 < 업무 시간 < 없음."""
    assert _after("D01", rules) < _after("D02", rules) < base_probs["g-dom"]


def test_vuln_levels_are_ordered(rules):
    """취약점 수준이 높을수록 확률이 높다 (none < 기준(모름) < suspected < known < known_exploited)."""
    vals = []
    for lvl in ("none", None, "suspected", "known", "known_exploited"):
        doc = base_infra()
        if lvl:
            next(a for a in doc["assets"] if a["id"] == "svc-web")["config"] = {"vuln.remote_code_execution": lvl}
        vals.append(goal_probs(doc, rules)["g-dom"])
    assert vals == sorted(vals) and len(set(vals)) == len(vals), vals


def test_rule_loader_rejects_config_value_outside_vocab(tmp_path):
    """사전에 없는 값을 비교하는 절은 영원히 발동하지 않으므로 로더 오류 (11-30 R10b 'strict' 사례)."""
    (tmp_path / "bad.yaml").write_text(
        """rule_version: "0.1"
rules:
  - id: X1
    name: test
    category: privilege_escalation
    vars: { host: { type: asset, asset_type: host } }
    when: [ { asset_type: { asset: $host, type: host } } ]
    requires: [ "foothold($host, user)" ]
    adds: [ "foothold($host, admin)" ]
    probability:
      base: { kind: beta, alpha: 1, beta: 1 }
      modifiers:
        - when: { config: [$host, host.os_hardening, strict] }
          factor: 0.5
""",
        encoding="utf-8",
    )
    res = load_rules(tmp_path)
    assert not res.ok and any("host.os_hardening" in e for e in res.errors), res.errors
