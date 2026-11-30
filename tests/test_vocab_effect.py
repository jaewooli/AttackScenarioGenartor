"""설정 키는 결과에 반영되거나(규칙·엔진이 읽음) 기록용(이유 있음) 둘 중 하나여야 한다.

적을 수 있는데 조용히 무시되는 키를 막는다 (docs/expressiveness-audit.md, docs/practice-review.md).
"""

from __future__ import annotations

from pathlib import Path

from scengen.ir.vocab import CONFIG_KEYS, ENGINE_KEYS, RECORD_ONLY, rule_read_keys

ENGINE_SRC = Path(__file__).resolve().parents[1] / "src" / "scengen" / "engine"


def test_every_key_is_reflected_or_record_only():
    read = rule_read_keys() | set(ENGINE_KEYS)
    silent = sorted(k for k, spec in CONFIG_KEYS.items() if not spec.record_only and k not in read)
    assert not silent, f"적을 수 있는데 결과에 안 쓰이는 키 (규칙이 읽게 하거나 RECORD_ONLY에 이유를 적을 것): {silent}"


def test_record_only_keys_are_really_unread():
    read = rule_read_keys() | set(ENGINE_KEYS)
    both = sorted(k for k in RECORD_ONLY if k in read)
    assert not both, f"기록용인데 실제로 읽히는 키 (RECORD_ONLY에서 뺄 것): {both}"


def test_engine_keys_appear_in_engine_code():
    src = "\n".join(p.read_text(encoding="utf-8") for p in ENGINE_SRC.glob("*.py"))
    missing = [k for k in ENGINE_KEYS if f'"{k}"' not in src]
    assert not missing, missing
