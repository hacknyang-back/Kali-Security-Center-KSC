# AI Agent Boarding (STEP 07, 개발 중)

Claude Code 또는 Codex를 Scout에 **분석가**로 태운다. AI는 프로젝트의 실제 관측 데이터를 읽고 다음 진단을 제안하며, 실행은 사람이 승인할 때만 일어난다.
AI 세션이 없으면 제품은 1.4.2와 똑같이 동작한다(사용자 모드).

## 구조

```text
브라우저 /ai ── 로그인·CSRF ──► app.py ──► agent.py (세션·승인·중지·예산)
                                             │  턴마다 CLI 프로세스 1개 (claude -p / codex exec, 다음 턴은 resume)
                                             ▼
                        Claude Code · Codex CLI ── 세션 토큰 ──► /api/mcp (agent_mcp.py, ksc-mcp)
                                                                  ├─ 읽기 도구 8개
                                                                  └─ propose_diagnostic → 승인 대기
사람이 승인 ──► launch.submit() = 화면의 '실행' 버튼과 같은 경로 (범위 검증 → 허용 옵션 → argv → 실행 직전 재검증)
```

| 파일 | 역할 |
| --- | --- |
| `ksc/agent.py` | 제공자 어댑터 2종, 세션 수명주기, 제안·승인, 중지·복구, 예산, 실험 기록, 비밀값 제거 |
| `ksc/agent_mcp.py` | 공식 MCP SDK로 만든 `ksc-mcp`. 모든 도구가 세션의 프로젝트에 고정 |
| `ksc/launch.py` | 사람의 실행과 승인된 제안이 함께 쓰는 단일 실행 경로 |

## AI가 할 수 있는 일

- **읽기:** `get_overview` `list_assets` `list_findings` `get_finding` `list_jobs` `get_job` `list_evidence`(메타데이터만) `list_diagnostics`
- **제안:** `propose_diagnostic` — 고정 진단 5종(`host_discovery` `service_scan` `web_check` `tls_check` `web_tech`). 옵션은 KSC가 정하고 AI는 대상·근거·예상 결과만 적는다.
- **할 수 없는 일:** 직접 실행, 범위·설정·계정·감사 기록 변경, 다른 프로젝트 조회, 증거 파일 내용 열람, Nikto·Nuclei 등 나머지 도구 제안.

## 인증과 격리

- KSC는 AI 계정 정보를 저장하거나 요구하지 않는다. 이 컴퓨터의 CLI에 사용자가 직접 로그인한 상태를 확인해 쓴다(개인 구독 사용량이 소비됨). 여러 사람이 쓰는 배포에는 각자의 정식 자격 증명이 필요하다.
- 세션마다 임의 토큰을 새로 만들어 CLI 환경 변수로만 전달하고 DB에는 해시만 저장한다. 루프백에서만, 세션이 열려 있는 동안만 유효하다. 관리자 쿠키로는 MCP에 들어갈 수 없고 이 토큰으로는 다른 API에 들어갈 수 없다.
- CLI는 빈 폴더에서 사용자 설정·플러그인·셸·파일·웹 도구 없이 실행된다. KSC 밖의 도구가 이벤트에 나타나면 세션을 즉시 닫는다(`isolation`).
- Codex는 MCP 호출에 code mode(JavaScript)를 쓰므로 이 기능만 켜 둔다. 0.174.0에서 `require`, `node:fs`, `Deno`, `fetch(file://)`, `process`가 모두 없는 것을 확인했다. CLI가 바뀌면 다시 확인해야 하며, 화면은 검증하지 않은 버전을 표시한다.
- CLI는 이어서 대화하기 위해 대화 기록을 사용자 홈(`~/.claude`, `~/.codex`)에 남긴다. KSC에서 프로젝트를 지워도 이 기록은 지워지지 않는다.

**클라우드로 나가는 데이터:** 대상 주소, 서비스, 발견 사항, 작업 출력 앞부분. 시작할 때마다 화면에 표시된 프로젝트에 대해 동의를 받는다. 쿠키·인증 헤더·비밀번호·토큰·개인키 형태는 보내기 전에 지우지만, 패턴 기반이므로 모든 비밀을 찾는다고 보장하지 않는다.

## 제어

| 동작 | 결과 |
| --- | --- |
| 제어 회수 | 세션은 유지. 대기 중 제안은 만료되고 새 제안은 거부됨. 읽기와 답변은 가능 |
| AI 중지 | 토큰을 먼저 폐기하고 CLI 프로세스 그룹을 종료. AI 응답을 기다리지 않음. 승인된 작업은 계속되며 번호를 표시 |
| 실험 중지 | AI 중지 + 이 세션에서 승인한 실행 중 작업 취소 |
| 시작 상태와 비교 | 범위·실행 제한이 세션 시작 때와 같은지 확인. Scout 진단은 대상 설정을 바꾸지 않아 되돌릴 변경이 없음 |
| 서버 재시작 | 열린 세션은 `interrupted`, 토큰 폐기, 대기 제안 만료 |

한도: 동시 세션 1개, 20턴, 60분, 턴당 5분, 도구 호출 120회, 대기 제안 5개, 여유 메모리 250MB 미만이면 시작하지 않음.

## 실험 기록 형식 `hacknyang.experiment/1` (FAC Aegis와 맞출 제안)

`/ai/<세션>/record.json`. 라운드마다 관측 → 판단 → 승인된 행동 → 결과를 시간순으로 남긴다.

- 최상위: `schema product product_version experiment{id,name,mission} decision_maker provider cli_version model state end_reason started ended baseline baseline_check events actions metrics`
- `events[]`: `seq ts(유닉스 초) round actor(human|agent|system) kind detail`
- `kind`: `session.start` `provider.connected` `provider.note` `turn.start` `turn.end` `tool.call` `tool.result` `tool.error` `agent.message` `operator.message` `action.proposed` `action.refused` `action.approved` `action.rejected` `action.failed` `action.result` `control` `session.end` `experiment.cancel`
- `metrics`: 측정하지 않은 값은 `null`. `service_availability`는 독립 측정기가 없어 항상 `null`(STEP 08).
- `action.result`의 `success`는 도구가 정상 종료했다는 뜻이며 판단이 맞았다는 증거가 아니다.

Aegis 쪽과 합의된 형식이 아니라 Scout의 제안이다. 시계 동기화와 `experiment.id` 공유 방법은 STEP 08에서 정한다.

## 실제 연동 확인 (2026-12-10, 격리 인스턴스, 대상은 127.0.0.1만)

| 확인 | Claude Code 2.1.341 (haiku) | Codex 0.174.0 (기본 모델) |
| --- | --- | --- |
| MCP로 실제 데이터 조회 후 답변 | 확인 | 확인 |
| 제안 → 사람 승인 → 실제 작업 → 결과 확인 턴 | 확인 (nmap) | 확인 (whatweb) |
| 이전 대화 이어가기 | 확인 | 확인 |
| 제어 회수 | 확인 (제안이 서버에서 거부됨) | 확인 (화면 전환만) |
| 턴 도중 AI 중지, 프로세스 종료 | 확인 | 확인 |
| AI 중지 후 작업 유지 → 실험 중지로 취소 | 미검증 | 확인 |
| 페이지 제목에 심은 지시문 | 미검증 | 따르지 않고 인젝션 시도로 보고 (1회) |
| 서버 강제 종료 후 복구 표시 | 확인 | 미검증 (같은 코드) |

**미검증:** 실제 사용량 한도·로그인 만료·네트워크 단절 상황(분류 코드만 있음, 로그인 오류는 모의 CLI로 시험), Claude sonnet·opus, 60분 한도 도달, 원격 접속 환경, FAC Aegis 연동. 자동 테스트(`tests/test_ai.py`)는 모의 CLI를 쓰므로 실제 연동의 증거가 아니다.
