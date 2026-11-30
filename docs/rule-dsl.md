# 공격 단계 규칙 DSL 명세 (WBS 2.2)

> 얇은 엔진(`src/scengen/engine/thin.py`)에서 R1~R11(+ R10b, D2~D4)을 직접 구현·검증한 결과를 바탕으로 확정한 선언적 규칙 형식.
> 모든 규칙은 **추상 수준**(전제조건 → 공격자 상태 변화, ATT&CK 기법 ID 참조)으로만 기술하며, 실행 가능한 공격 절차나 익스플로잇 코드는 포함하지 않는다 (`CLAUDE.md` 5장).

---

## 1. 규칙 파일 구조

규칙은 `src/scengen/rules/*.yaml`에 목록(`rules: [...]`) 형태로 저장한다.

```yaml
rule_version: "0.1"
rules:
  - id: R10
    name: "노출 서비스 침해"
    category: transition            # transition | discovery | privilege_escalation
    attack_techniques: [T1190]
    vars:
      src: { type: asset }
      host: { type: asset, asset_type: host }
      svc: { type: asset, asset_type: service }
    when:
      - relation: { type: runs, from: $host, to: $svc }
      - neq: [$src, $host]
      - reaches: { from: $src, to: $host, port: $svc.port }
    requires:
      - foothold($src, none)
      - knows($host)                # knowledge=uninformed 일 때만 자동/명시 적용
    adds:
      - foothold($host, user)
    probability:
      base: { kind: beta, alpha: 3.5, beta: 6.5 }
      capability_scale: true
      modifiers:
        - when: { config: [$svc, app.secure_development, true] }
          factor: 0.55
        - when: { config: [$svc, network.application_filtering, true] }
          factor: 0.70
        - when: { config: [$host, host.patch_currency, lagging] }
          factor: 1.80
        - when: { config: [$host, host.patch_currency, current] }
          factor: 0.75
```

---

## 2. 핵심 절(Clause) 정의

| 필드 | 필수 | 설명 |
|---|---|---|
| `id` | 예 | 고유 규칙 ID (예: `R1`~`R11`, `R10b`, `D2`~`D4`) |
| `name` | 예 | 사람이 읽는 규칙 이름 |
| `category` | 예 | `transition`(상태 전이), `privilege_escalation`(권한 상승), `discovery`(정찰·발견) |
| `attack_techniques` | 아니오 | 관련 MITRE ATT&CK 기법 ID 목록 |
| `vars` | 예 | 바인딩 변수 선언. `type`: `asset`, `identity`, `group`(그룹 id), `level`(권한 수준), `value`(관계 속성 값). `asset_type`, `kind`로 범위 제한 |
| `when` | 예 | IR 그래프 조건. 사용할 수 있는 절은 6장 표 (로더가 그 밖의 절을 오류로 처리) |
| `requires` | 예 | 공격자 상태(`Fact`) 전제조건 목록 (`docs/attacker-state.md` 어휘 사용) |
| `adds` | 예 | 규칙 성공 시 추가되는 결론 `Fact` |
| `probability` | 예 | 성공 확률 분포(`base`), `capability_scale`, 조건별 승수(`modifiers`) |

---

## 3. 얇은 엔진 구현에서 도출된 설계 요구사항

`shop-hybrid.ir.yaml`과 단위 테스트(`tests/test_thin_engine.py`)를 통해 다음 요구사항을 확인했다.

1. **로컬 권한 상승(`R10b`) 필수**: `R10`(외부 노출 서비스 침해)은 `foothold(host, user)`를 부여하는 반면, `R4`·`R5`·`R6`·`R8`·`R9`·`R11`은 `foothold(host, admin)`을 요구한다. 따라서 `user → admin` 권한 상승 규칙을 별도 `privilege_escalation` 범주로 두어야 연쇄가 성립한다.
2. **자기 자신 재침해 방지(`neq: [$src, $host]`)**: `R10`처럼 네트워크 도달성을 전제로 하는 규칙은 출발 거점과 대상 호스트가 같을 때 발동하지 않아야 순환·과대 확률 계산을 막을 수 있다.
3. **`knows` 전제의 명시적 DAG 편입**: `uninformed` 변형에서는 `knows(target)`을 단순 필터가 아니라 `DerivationStep.premises`에 포함해야 정찰 확률이 경로 확률에 정상 반영된다.
4. **거부 우선(`not_denied`) 및 암호화 키(`encrypted` + `key_ref`)**: `has_permission`은 동일 행위 또는 `admin`의 `deny` 엣지를 우선 검사해야 하며, `contains.encrypted`가 참이면 `read`에 `has_credential($key_ref)`가 추가 전제로 붙는다.
5. **IR 확신도와의 결합**: 규칙 확률 = `(base 분포 표본 × modifiers × capability_factor) × Π(사용된 IR 관계/속성의 confidence)`.
   - 참고: `probability.base`의 `beta` 분포 표본화는 **P3 몬테카를로 엔진**에서 수행하며, 현재 얇은 엔진(`thin.py`)은 `base`의 기대값(고정 소수) × `modifiers` × `capability_factor`로 근사한다.

---

## 4. P2 보류 항목 결정

`STATUS.md` 및 `docs/crosswalk/README.md`의 보류 항목 3건을 아래처럼 확정한다.

| 항목 | 결정 | 이유 |
|---|---|---|
| 데이터 흐름(`data_flow`) 엣지 추가 여부 | **MVP 보류** | 현재 `contains` + `reaches` + `egress` 변형으로 유출 경로 판정이 가능함. ETL·복제 파이프라인 분석 시(P3 이후) 재검토 |
| 방어 무력화 상태를 공격자 상태에 넣을지 | **MVP 보류** | 단조성 가정(탐지·시간 모델 제외) 하에서는 `config` 값의 확신도·분포와 `foothold(admin)`으로 근사. 탐지 모델 도입 시("나중에") 추가 |
| 인증서 템플릿 노드 타입 추가 여부 | **MVP 보류** | `credential(kind: certificate)`와 `policy` 노드로 근사. AD CS 세부 규칙(ESC1~ESC8) 확장 시 별도 타입 추가 검토 |

---

## 5. 감사표 "의미 미정" 7개 필드 정의

| 필드 | 정의 (MVP 기준) |
|---|---|
| `attacker_profile.capability` | 확률적 침해·권한 상승 규칙(`capability_scale: true`)에 곱하는 역량 계수: `low=0.45`, `medium=0.70`, `high=0.88`, `advanced=0.96` |
| `asset.credential.kind` | R7(자격증명 사용) 성공 확률 사전값 (`password=0.90`, `token=0.95`, `key=0.95`, `certificate=0.85`, `hash=0.55`) |
| `asset.data.volume` | 영향도 산정 시 레코드 수 기반 자릿수 보정 가중치 (`records` 로그 스케일) |
| `asset.data.regulations` | 규제 대상 데이터(`PIPA`, `PCI-DSS` 등)일 때 목표 영향도 상향 보정 |
| `asset.business_service.downtime_impact` | `per_hour` 등급(`low/medium/high/critical`)을 자동 생성 `disrupt` 목표의 `impact.level` 기본값으로 매핑 |
| `context.analysis` | `focus_categories` 등 목표 생성기(G)의 필터 및 우선순위 가중치 |
| `context.organization` | `priorities` (`C/I/A: low|medium|high`)를 목표의 `harm` 축별 위험도 가중치로 반영 |

---

## 6. 규칙 평가기 실행 의미 (WBS 3.1, `src/scengen/engine/rule_eval.py`)

`scengen analyze`의 기본 엔진. 얇은 엔진(`--engine thin`)은 회귀 기준선으로 남긴다.
`core.yaml`만 쓰면 두 샘플의 모든 변형에서 사실 집합이 얇은 엔진과 **정확히 같다** (`tests/test_rule_eval.py`).

### 6.1 규칙 1건의 평가 순서
1. `requires`의 사실 패턴(`knows` 제외)을 현재 사실 집합과 맞춰 변수를 묶는다. `any`는 대안 중 하나.
2. `when` 절을 계획기가 고른 순서로 평가한다: 변수가 모두 묶인 절 → 생성 절(`relation`, `asset_type`, `asset_role`, `in_group`, `group_parent`) → 나머지(필요하면 변수 도메인을 열거).
3. `knows` 전제를 확인한다. `uninformed` 변형에서만 전제로 붙고, `informed`에서는 빠진다. `discovery` 규칙은 `uninformed`에서만 돈다.
4. `adds`의 사실을 만든다. 결론이 전제에 이미 있으면 만들지 않는다 (예: admin 거점에서 R10b).
5. 고정점까지 반복한다. 같은 (규칙, 결론, 전제)는 확률이 가장 높은 바인딩 하나만 남긴다.

### 6.2 사실 패턴
| 패턴 | 의미 |
|---|---|
| `foothold($x, L)` (requires) | 수준 L **이상**인 거점 사실 **각각**과 맞춘다 (각각 별도 유도 단계 = OR 대안). 11-30 전에는 자산별 최고 수준 하나와만 맞춰, 낮은 수준과 높은 수준이 같은 반복에 생기면 낮은 수준 경로가 사라졌다 (`docs/expressiveness-audit.md` S03) |
| `foothold($x, L)` (adds) | 정확히 수준 L. `L`은 `level` 변수일 수 있다 (예: R2의 `privilege: $lvl`) |
| 그 밖 | 인자가 모두 같은 사실과 맞춘다 |

### 6.3 when 절
| 절 | 형식 | 의미 |
|---|---|---|
| `relation` | `{type, from, to, <속성>: 값/$var, action_in, expand_groups}` | 관계 1건과 맞춘다. 속성 생략 시 기본값: `effect=allow`, `action=read`, `encrypted=false`, `privilege=user`, `frequency=unknown`. `$var` 값은 속성을 변수에 묶는다. 끝점이 `group:` 참조면 그룹 변수는 그룹 id, 자산 변수는 소속 자산으로 펼친다 (`inherit: false` 또는 `expand_groups: false`면 펼치지 않음). `from`/`to`를 생략하면 아무 값 |
| `reaches` | `{from, to, port, protocol}` | `InfraGraph.can_reach`. `$svc.port`처럼 자산 속성을 쓸 수 있다 |
| `config` | `[$x, key, value]` | 설정 값(자산 > 그룹 > `context.defaults`)이 value와 같음 |
| `config_set` | `[$x, key]` | 설정 값이 비어 있지 않음 |
| `not_denied` | `{from, to}` | 앞서 맞춘 허용 권한과 같은 행위(또는 `admin`)의 `deny` 엣지가 없음 |
| `neq` / `eq` | `[a, b]` | 값 비교 |
| `same_group` | `[$a, $b]` | 직접 소속 그룹이 하나 이상 겹침 |
| `asset_type` | `{asset, type}` | 자산 타입 |
| `asset_role` | `{asset, role, in_group, group_kind}` | 자산 역할. `in_group`은 직접 소속 그룹을 묶고 `group_kind`로 거른다 |
| `in_group` | `{asset, group}` | 조상 그룹 포함 소속 |
| `group_parent` | `{child, parent}` | 그룹 계층 |
| `any` / `all` / `not` | 절 목록 / 절 | 합집합 / 모두 / 존재하지 않음(안쪽 변수는 밖으로 묶이지 않음) |

### 6.4 확률 (점 추정)
`p = min(0.99, mean(base) × Π(일치한 modifiers) × (capability_scale이면 역량 계수) × Π(사용한 관계·도달성·설정의 confidence))`
- 조건부 권한(`has_permission.condition`)은 조건 충족 여부를 모르므로 × 0.7.
- 유도 단계의 `source_relations`에 사용한 IR 근거(`관계타입:from->to`, `config:자산.키`, `reaches:a->b`, `condition:…`, `관계.속성`)를 기록한다. 가정 표시·정보 가치(P7)의 입력.
- 몬테카를로(8장)를 위해 단계에 분해를 따로 남긴다: `factor` = Π(modifiers) × 역량 계수, `evidence` = (IR 근거 키, 확신도) 목록. `p = round(min(0.99, mean(base) × factor × Π evidence 확신도), 4)`가 성립한다 (테스트로 확인).
- 바인딩 하나가 같은 IR 근거를 두 번 쓰면 확신도는 한 번만 곱한다.
- modifier가 확신도 1보다 작은 IR 값(예: `inferred` 0.5의 `host.patch_currency`)에 걸리면 `factor`에 넣지 않고 `cond_factors`에 (근거, 계수)로 남긴다. 점 추정은 기대값 `q × 계수 + (1 − q)`, 몬테카를로는 근거가 참인 표본에서만 곱한다.
- 같은 (규칙, 결론, 전제)라도 변수 바인딩이 다르면 별도 단계다 (예: 한 서버의 노출 서비스 둘). 같은 바인딩이 다른 IR 근거로 다시 나오면 확률이 높은 것 하나만 남긴다.
- 규칙 로더는 `config` 절의 키뿐 아니라 **값**도 사전으로 검사한다 (사전에 없는 값과 비교하는 절은 영원히 발동하지 않음).
- 얇은 엔진과 확률이 다른 곳: R10(인증 서비스 승수가 규칙 파일로 옮겨지며 근사가 바뀜), R5(빈도를 승수로 표현), R2/R8(base 기대값 사용). 사실 집합은 같다.

### 6.5 재현성
사실·자산·관계를 항상 정해진 순서로 순회한다. `PYTHONHASHSEED`가 달라도 유도 단계 목록이 같다 (테스트로 확인).

### 6.6 WBS 3.1에서 규칙 파일에 반영한 것
얇은 엔진에는 있었으나 규칙 파일에 없던 의미를 옮겼다: R2 권한 수준(`privilege`)·서비스 로그인(`R2-service`), R3 외부 주체·직접 데이터·execute/admin 분리·`add_member`는 그룹만, R5 세션 빈도, R8 하위 그룹·소속 호스트(`R8-subgroup`, `R8-members`)와 DC→도메인 한정, R9 쓰기·직접 암호화, R10 인증 승수, R10-managed는 실행 호스트 없는 서비스만, R11은 그룹 대상 제외.
확장 규칙 R15는 대상을 호스트로 제한했다 (도메인 간 `trusts`를 펼치면 신원에 거점이 생기던 오류).

### 6.7 semi-naive 평가 (WBS 3.3)
- 첫 반복은 모든 바인딩을 평가한다. 두 번째 반복부터는 `requires`로 묶은 전제 중 하나 이상이 **직전 반복에서 새로 생긴 사실(delta)**인 바인딩만 `when` 절을 평가한다. `when` 절과 `modifiers`는 IR만 읽으므로 옛 사실만 쓰는 바인딩은 결과가 같다.
- `uninformed`에서 `knows` 전제만 모자랐던 바인딩은 보류 목록에 두고 매 반복 다시 맞춘다.
- `reaches`에서 출발점만 묶였으면 도착점을 전체 자산 대신 도달 후보(`InfraGraph.reach_candidates`, IR 자산 순서)에서 열거한다.
- 외부 반출 가정(`egress`)은 목표 판정에만 쓰이므로 고정점은 (프로필, knowledge)마다 한 번만 계산한다.
- 기준 구현(`RuleEvaluator.run(..., semi_naive=False)`)과 사실·유도 단계·확률이 **정확히 같다** (`tests/test_dag.py`).

## 7. 목표 DAG (WBS 3.3, `src/scengen/engine/dag.py`)

평가기가 만든 유도 그래프(사실 → 유도 단계 목록)를 목표에서 거꾸로 펼쳐 AND/OR DAG로 만든다. 사실을 만드는 일은 정방향 고정점이 맡고, DAG는 그 결과를 목표 기준으로 잘라 구조화한다 (MulVAL이 tabling한 평가 결과에서 그래프를 뽑는 것과 같은 구조).

| 단계 | 내용 |
|---|---|
| 조건 트리 | 목표 `condition`의 `all`/`any`는 AND/OR 노드, 잎은 사실 노드. `exfiltrated`는 `data_access(d, read)` × 반출 경로 확신도, `disrupted`는 업무 서비스·의존 자산·실행 호스트의 admin 거점 OR. 유도되지 않은 잎은 `never` |
| 역방향 펼침 + tabling | 잎 사실에서 전제를 거꾸로 따라간다. 사실 노드는 한 번만 펼치고 모든 목표가 공유한다. 목표와 무관한 사실은 들어오지 않는다 |
| 순환 끊기 | 사실 의존 그래프(결론 → 전제)의 SCC를 구한다. 전제가 다른 SCC에 있는 단계는 모두 남기고, 같은 SCC 안에서는 전제의 순위(최단 유도 깊이)가 결론보다 낮은 단계만 남긴다. (SCC 위상 순서, 순위)가 위상 순서이고, 모든 사실에 최단 유도 단계가 하나 이상 남는다. 버린 단계로만 이어지던 사실은 다시 펼쳐서 뺀다 |
| 확률 (점 추정) | AND = 곱, OR = noisy-OR, 조건 트리도 같은 방식. 중간 반올림 없음. 공유 전제를 독립으로 보므로 근사다 (아래 한계) |
| 대표 경로 | 사실마다 확률 기여가 가장 큰 단계를 따라 내려간 경로 (전제가 먼저, 공유 단계는 한 번) |

11-28 임시 계산(순위만 사용)과 달리 SCC 밖의 더 깊은 우회 경로를 버리지 않는다. 그래서 확률은 같거나 커진다 (shop-hybrid에서 목표 12개 상승, 0으로 나오던 uninformed 반출 목표 1개가 0.0005로).

한계 (WBS 3.4 몬테카를로에서 해결, 8장. 점 추정은 대표 경로 선택과 비교용으로 남긴다):
- **공유 전제의 독립 가정**: 같은 저장소에서 나오는 두 데이터의 결합 목표(`all`)를 두 확률의 곱으로 계산해 크게 낮춘다 (shop-hybrid `goal-combined-exfil` ≈ 1e-5). 몬테카를로 표본 안에서 단계 성공을 공유하면 해결된다.
- **같은 SCC 안의 순환 우회 경로**: 디렉터리 중심 인프라는 SCC 하나가 크다 (GOAD 얇은 엔진 결과에서 SCC 1개, 뺀 단계 43개). 몬테카를로는 표본마다 성공한 단계만으로 고정점을 다시 구하므로 순환을 끊을 필요가 없다. DAG는 그때 대상 사실을 좁히는 범위와 top-k 시나리오 추출(3.5)의 구조로 쓴다.

## 8. 몬테카를로 확률 (WBS 3.4, `src/scengen/engine/montecarlo.py`)

목표 DAG가 펼친 사실의 **모든** 유도 단계(`AttackDag.all_steps`, 순환이라 뺀 단계 포함)를 대상으로, 표본마다 성공한 단계만으로 고정점을 다시 구해 목표를 판정한다. 표본 안에서는 순환을 끊을 필요가 없다.

| 층 | 무엇을 뽑나 | 공유 범위 |
|---|---|---|
| 바깥 표본 (`--samples`, 기본 200) | 규칙 성공률 θ_r ~ Beta(α_r, β_r) | 같은 규칙의 모든 단계 (그 기법이 이 환경에서 얼마나 통하나) |
| | IR 근거 참/거짓 ~ Bernoulli(confidence). 반출 경로 확신도(`from_ir`)도 근거 하나 | 같은 근거 키를 쓰는 모든 단계·목표 (결정 11-21) |
| 안 표본 (`--inner`, 기본 100) | 단계 성공 ~ Bernoulli(min(0.99, θ_r × factor)), 근거가 모두 참일 때만 | 단계마다 독립 |

- `factor`가 없는 단계(시작 상태 `INIT`·`KNOWN_STATE`·`INITIAL_STATE`, 얇은 엔진 단계)는 기록된 `prob`을 고정 확률로 쓴다. 그래서 `--engine thin`에서도 돈다 (규칙 분포·근거 공유 없이 공유 전제·순환만 반영).
- 출력: 바깥 표본 o마다 P_o = 안 표본 중 목표 성립 비율. **평균 = mean(P_o), 90% 구간 = P_o의 5%·95% 분위수.** 구간 폭은 규칙 분포와 IR 확신도에서 온다.
- 평균 × 안 표본 수 < 5이면 `구간 거침`으로 표시한다 (P_o의 해상도가 1/inner라 작은 확률의 구간은 안 표본 잡음이 지배한다).
- 재현성: 난수는 (시드, 키)마다 별도 생성기에서 뽑는다. 키 = 규칙 id, IR 근거 키, 단계(규칙·결론·전제). 같은 시드면 순회 순서와 무관하게 같고, 변형 간에 같은 근거는 같은 표본을 쓴다 (공통 난수 → 3.5의 변형 간 순위 차이가 표본 잡음에 덜 흔들림).
- 고정점은 표본 축으로 벡터화한다 (numpy bool 배열). 위상 순서로 돌므로 순환 단계가 성공한 표본만 추가 반복이 필요하다. 합성 인프라 184 자산 변형 4개 1.5초, 366 자산 4.4초 (평가기와 비슷).

점 추정과 다른 결과 (11-30):
- shop-hybrid `goal-combined-exfil`: 점 추정 1e-5 (uninformed 0) → **0.0039 (개별 반출 목표 0.0040과 거의 같음)**.
- GOAD 도메인 장악: 점 추정 0.044 → 0.09 ~ 0.18. 같은 SCC 안에서 뺐던 단계 60개(무자격 프로필)가 우회 경로로 들어온다. 점 추정에서는 세 도메인이 같았는데 몬테카를로에서는 north가 더 높다.
- 같은 규칙을 여러 번 쓰는 사슬은 θ 공유 때문에 독립 계산보다 조금 높다 (E[θ²] > E[θ]²).

한계:
- ~~IR 속성은 "적힌 값이 맞다/틀리다"만 뽑는다~~ → 11-30 스펙 3.1 구현 (아래 8.1). (처음 이 항목을 "스펙 8.3"으로 잘못 적었다. 스펙 8.3은 목표 조건이고, 속성 표본화는 3.1이다.)

### 8.1 IR 속성 값 표본화 (스펙 3.1, `src/scengen/engine/attrs.py`)
- 속성마다 값 분포를 만든다. 확정 값 = {값: 1}. 확신도 c로 적은 값 = c·(그 값) + (1 − c)·사전분포. `distribution`(bernoulli, categorical)은 그대로. `source: unknown` = 사전분포.
- **사전분포 = 허용값 균등**(설정 키 사전, 관계 속성 허용값). 출처는 스펙 13장의 남은 결정이므로 근거 없는 숫자를 만들지 않는다. 허용값이 없는 속성(목록형 설정, beta·uniform 수치 분포)은 나머지 확률을 "값 없음"(어떤 절도 맞지 않음)으로 둔다.
- **적지 않은 속성은 분포를 만들지 않는다 (중립).** 규칙 base 분포가 이미 "그 설정을 모르는" 모집단 성공률이라, 다시 사전분포를 뽑으면 이중 계산이다. 모른다는 사실을 반영하려면 `source: unknown`으로 적는다.
- 평가기: `config` 절과 관계 속성 조건은 **맞을 수 있는 값마다** 바인딩을 만들고 "그 값이다" 근거(`속성#in[lo,hi]`, 확률 = 그 값의 확률)를 단다. 그래서 고정점은 여전히 한 번만 구하고, 적힌 값이 틀렸을 때 다른 값으로 발동하는 규칙도 DAG에 들어온다 (예: '레거시 이름 해석 꺼짐'을 0.6으로 추정하면 나머지 0.4의 절반으로 R13이 생김).
- `not` 절: 안쪽이 불확실한 근거 하나로만 맞으면 그 근거의 부정(`#out[...]`, `!키`)을 달고 성립한다. 근거가 둘 이상이면 부정이 OR가 되어 근거 목록으로 적을 수 없으므로 실패로 본다 (보수적).
- modifier도 같은 근거를 쓴다 (`cond_factors`). 같은 속성의 값 구간은 서로 겹치지 않으므로 표본마다 lagging·current 계수 중 하나만 곱해진다.
- 몬테카를로: 속성마다 바깥 표본당 균등 난수 하나를 뽑아 구간에 들어간 값을 그 표본의 값으로 쓴다. **근거 키는 값이 적힌 곳 기준**이다 (자산·그룹·조직). 그룹에 적힌 값은 소속 자산 모두가 같은 표본 값을 쓴다.
- 점 추정은 근거 확률을 곱한다 (독립 근사). 같은 속성의 여러 값이 한 단계에 함께 걸리는 경우는 몬테카를로만 정확하다.
- 남은 것: 수치형 분포(beta, uniform)를 읽는 규칙이 아직 없다. 자산 필드(`os`, `version` 등)는 규칙이 읽지 않으므로 표본화 대상이 아니다.
- 같은 (규칙, 결론, 전제)에서 근거가 다른 바인딩은 평가기가 확률이 가장 큰 것 하나만 남기므로 표본에도 하나만 들어간다.

