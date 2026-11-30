# 설정 키 사전

> 생성된 문서다. 직접 고치지 말고 `src/scengen/ir/vocab.py`를 고친 뒤
> `.venv/bin/scengen vocab --markdown > docs/config-keys.md`로 다시 만든다.

키 70개. 붙일 수 있는 곳: 자산 타입, `group`(그룹), `context`(`context.defaults`, 조직 전체 기본값).

YAML 주의: 따옴표 없는 `on`/`off`/`yes`/`no`는 참/거짓으로 읽힌다. 그래서 허용값에 이 단어들을 쓰지 않는다.

"결과 반영" 칸: **규칙**(공격 단계 규칙이 읽음), **엔진**(도달성·시작 상태·목표 판정 코드가 읽음), **기록용**(적을 수 있지만 지금 모델에서는 결과가 바뀌지 않음, 이유 표시). 기록용 키를 쓰면 분석 시 안내 문구가 나온다.

| 키 | 값 | 붙일 수 있는 곳 | 의미 | 결과 반영 |
|---|---|---|---|---|
| `auth.methods` | 목록: password, key, certificate, kerberos, ntlm, oauth, saml, biometric, none | service, host, network_device, group, context | 허용되는 인증 방식 | 규칙 |
| `auth.mfa` | true / false | service, identity, network_device, group, context | 다중 인증 강제 | 규칙 |
| `auth.default_credentials` | true / false | service, network_device | 제조사 기본 계정 사용 중 | 규칙 |
| `auth.password_policy` | none / weak / standard / strong | identity, service, group, context | 비밀번호 정책 강도 | 규칙 |
| `auth.lockout` | true / false | identity, service, host, group, context | 반복 실패 시 계정·단말 잠금 | 규칙 |
| `auth.mfa_strength` | otp / push / phishing_resistant | identity, service, group, context | 다중 인증 방식의 강도 (일회용 코드 / 푸시 승인 / 피싱 방지형) | 규칙 |
| `auth.token_binding` | true / false | service, context | 토큰을 발급받은 기기·연결에 묶음 (탈취 토큰 재사용 방지) | 규칙 |
| `auth.credential_rotation` | none / periodic / automatic | identity, credential, service, group, context | 자격증명 주기적 교체 | 규칙 |
| `account.enabled` | true / false | identity | 계정 활성 상태 (false = 비활성화됨) | 규칙 |
| `account.dormant` | true / false | identity, credential | 장기간 사용되지 않은 계정·자격증명 | 규칙 |
| `account.password_empty` | true / false | identity | 비밀번호가 비어 있는 계정 | 규칙 |
| `account.service_principal` | true / false | identity | 서비스 주체 이름(SPN)이 등록된 계정 | 기록용: AD 계정 속성 기반 경로는 샘플·규칙에 넣지 않기로 결정 (11-30, CLAUDE.md 5장) |
| `account.kerberos_preauth` | true / false | identity | Kerberos 사전 인증 요구 (false = 요구하지 않음) | 기록용: AD 계정 속성 기반 경로는 샘플·규칙에 넣지 않기로 결정 (11-30, CLAUDE.md 5장) |
| `access.anonymous` | true / false | service, data_store, credential | 인증 없이 접근 가능 (공개 저장소·공개 키 포함). 읽기/쓰기 구분은 external → has_permission | 규칙 |
| `transport.encryption` | none / optional / required | service, group, context | 전송 구간 암호화 | 규칙 |
| `transport.signing` | none / optional / required | service, group, context | 메시지 서명 | 규칙 |
| `transport.certificate_pinning` | true / false | service | 인증서 고정 (중간자 차단) | 기록용: 암호화 구간 중간자 모델 없음 (스니핑은 transport.encryption: none만) |
| `directory.hardening` | none / partial / baseline | group, context | 디렉터리 서비스 보안 기준 적용 수준 (그룹 정책 등) | 기록용: 정책 묶음 수준이라 효과가 host.os_hardening 등 개별 키와 겹침 (이중 계산 방지) |
| `host.firewall` | disabled / partial / enabled | host, group, context | 호스트 방화벽 | 기록용: 효과는 reaches로 적는 것이 원칙 (이중 계산 방지) |
| `host.endpoint_protection` | true / false | host, group, context | 백신/악성코드 방지 동작 | 규칙 |
| `host.behavior_prevention` | true / false | host, group, context | 행위 기반 차단 동작 | 규칙 |
| `vuln.remote_code_execution` | none / suspected / known / known_exploited | service, host, network_device, group, context | 원격 코드 실행 취약점 (none = 점검했고 없음, suspected = 버전으로 추정, known = 확인됨, known_exploited = 실제 악용 사례 있음). 취약점 식별자는 evidence에 | 규칙 |
| `vuln.privilege_escalation` | none / suspected / known / known_exploited | host, group, context | 로컬 권한 상승 취약점 (값 의미는 vuln.remote_code_execution과 같음) | 규칙 |
| `host.service_inventory` | complete / partial / unknown | host, group, context | 적힌 서비스(runs) 목록이 얼마나 완전한가. complete = 적힌 것 말고는 노출 서비스 없음, partial = 더 있을 수 있음, unknown(기본) = 서비스를 하나도 안 적었으면 모름으로 봄 | 규칙 |
| `host.patch_currency` | current / lagging / unsupported | host, service, network_device, group, context | 패치 수준 | 규칙 |
| `host.local_admin_shared` | true / false | host, group, context | 여러 호스트가 같은 로컬 관리자 자격증명 공유 | 규칙 |
| `host.os_hardening` | none / partial / baseline | host, group, context | 운영체제 보안 기준 적용 수준 | 규칙 |
| `host.registry_permissions_restricted` | true / false | host, group, context | 시스템 설정 저장소 권한 제한 | 규칙 |
| `host.env_permissions_restricted` | true / false | host, group, context | 환경 변수 변경 권한 제한 | 규칙 |
| `host.privileged_process_protection` | true / false | host, group, context | 권한 높은 프로세스 보호 | 규칙 |
| `host.credential_protection` | true / false | host, group, context | 메모리 속 자격증명 보호 기능 | 규칙 |
| `host.execution_control` | none / audit / enforce | host, group, context | 허용된 프로그램만 실행 | 규칙 |
| `host.software_install_restricted` | true / false | host, group, context | 사용자 임의 소프트웨어 설치 제한 | 규칙 |
| `host.removable_media_restricted` | true / false | host, group, context | 이동식 장치 사용 제한 | 기록용: 물리 매체 진입 경로 모델 없음 |
| `host.library_loading_restricted` | true / false | host, group, context | 신뢰된 라이브러리만 로드 | 규칙 |
| `host.code_signing_enforced` | true / false | host, group, context | 서명된 코드만 실행 | 규칙 |
| `host.boot_integrity` | true / false | host, group, context | 부팅 무결성 검증 | 기록용: 지속(재부팅 후 유지)은 단조성 가정으로 대신함 |
| `host.application_isolation` | true / false | host, service, group, context | 애플리케이션 격리·샌드박스 | 규칙 |
| `host.exploit_protection` | true / false | host, group, context | 익스플로잇 방지 기능 | 규칙 |
| `host.elevation_prompt` | disabled / default / strict | host, group, context | 권한 상승 시 확인 절차 | 규칙 |
| `host.session_lock` | true / false | host, group, context | 자리 비움 시 자동 화면 잠금 | 기록용: 물리 접근 경로 모델 없음 |
| `host.metadata_service_protection` | true / false | host, group, context | 클라우드 인스턴스 메타데이터 서비스 보호 (토큰 요구 등) | 규칙 |
| `container.privileged` | true / false | host, group, context | 특권 모드로 실행 | 규칙 |
| `container.host_mounts` | true / false | host, group, context | 호스트 디렉터리·소켓을 마운트 | 규칙 |
| `container.pod_security_level` | privileged / baseline / restricted | host, group, context | 컨테이너 보안 수준 (쿠버네티스 Pod Security Standards 단계) | 규칙 |
| `container.service_account_token` | true / false | host, group, context | 플랫폼 API 토큰 자동 탑재 | 기록용: 컨테이너 플랫폼 API(쿠버네티스 등) 권한 모델이 없음 |
| `network.legacy_name_resolution` | true / false | host, group, context | 브로드캐스트 기반 이름 해석 사용 | 규칙 |
| `network.intrusion_prevention` | true / false | group, network_device, context | 네트워크 침입 차단 | 규칙 |
| `network.tls_inspection` | true / false | group, network_device, context | 암호화 트래픽 검사 | 규칙 |
| `network.web_filtering` | true / false | group, network_device, context | 웹 콘텐츠 필터링 | 규칙 |
| `network.dlp` | true / false | group, network_device, context | 데이터 유출 방지 (외부 전송 통제) | 엔진 |
| `network.intra_segment_reach` | true / false | group, context | 같은 망 구간(subnet, vlan, dmz 등) 안의 자산끼리 서로 도달 가능 (구간 내부 규칙을 모를 때의 가정. 확신도는 값의 confidence) | 엔진 |
| `network.trusted_dns` | true / false | host, group, context | 신뢰된 DNS 서버만 사용 | 기록용: DNS 위조 경로 모델 없음 |
| `network.port_access_control` | true / false | group, network_device, context | 포트 단위 접속 통제 (장비 인증 후 연결) | 엔진 |
| `network.application_filtering` | true / false | service, group, network_device, context | 애플리케이션 계층 필터링 (웹 방화벽 등) | 규칙 |
| `network.ddos_protection` | true / false | service, group, network_device, context | 대규모 트래픽 공격 방어 | 기록용: 대량 트래픽 서비스 거부 모델 없음 (중단 목표는 거점 장악으로 판정) |
| `logging.centralized` | true / false | host, service, group, context | 중앙 로그 수집 (원격 보관) | 규칙 |
| `logging.audit` | none / partial / full | host, service, data_store, group, context | 감사 로그 수준 | 기록용: 사후 조사용. 탐지 근사는 detection.monitoring·logging.centralized로 |
| `detection.monitoring` | none / business_hours / continuous | host, group, context | 보안 이벤트를 보고 대응하는 운영 수준 (없음 / 업무 시간 / 상시). 로그 수집(logging.*)과 달리 사람이나 자동 대응이 실제로 반응하는지 | 규칙 + 엔진 |
| `storage.immutable` | true / false | data_store | 변경·삭제 불가 보관 (백업 보호) | 엔진 |
| `storage.offsite` | true / false | data_store | 원본과 분리된 위치에 보관 | 엔진 |
| `ot.operating_mode_locked` | true / false | host, group, context | 제어기 운전 모드 변경 잠금 | 엔진 |
| `ot.variable_write_restricted` | true / false | host, group, context | 제어 변수 쓰기 제한 | 엔진 |
| `mail.sender_authentication` | true / false | service, context | 발신 도메인 인증 (위조 메일 차단) | 규칙 |
| `mail.content_filtering` | true / false | service, context | 첨부 파일 형식 차단·악성코드 검사 | 규칙 |
| `app.secure_development` | true / false | service, business_service, context | 보안 개발 지침 적용 | 규칙 |
| `org.user_training` | none / basic / regular | context | 보안 인식 교육 | 규칙 |
| `org.vulnerability_scanning` | none / periodic / continuous | context | 취약점 점검 | 기록용: 절차 키. 효과는 결과 값(host.patch_currency, vuln.*)으로 적음 |
| `org.threat_intel` | true / false | context | 위협 인텔리전스 운영 | 기록용: 탐지 성숙도 요소. 효과는 detection.monitoring 값으로 적음 |
| `org.attack_surface_management` | true / false | context | 외부 노출 정보·자산 관리 (공격 전 단계 대응) | 기록용: 공격 전 정찰은 knowledge 변형(informed/uninformed)으로 대신함 |
