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
- CLI는 이어서 대화하기 위해 세션 동안 대화 기록을 사용자 홈(`~/.claude`, `~/.codex`)에 둔다. 세션이 끝나면 KSC가 각 CLI의 공식 명령(`claude purge <세션 폴더>`, `codex delete <세션 ID>`)으로 **그 세션의 기록만** 지우고 작업 폴더도 지운다. 실패하면 화면에 표시하고 다음 시작 때 다시 시도한다. 제공자 클라우드에 남는 기록은 지우지 못한다.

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

## 실행 방법 (개발 버전)

```bash
cd /path/to/kali-security-center-ai   # 개발 브랜치 폴더
./install.sh                          # 처음 한 번, 의존성이 바뀌었을 때
./run.sh                              # http://127.0.0.1:8010 , 데이터 ~/.local/share/ksc-dev
./run.sh --stop | --restart | --reset-password
```

`VERSION`이 `-dev`로 끝나면 `run.sh`가 별도 데이터 폴더와 8010번 포트를 기본값으로 써서, 같은 컴퓨터에 설치된 정식 버전(8000번, `~/.local/share/ksc`)을 건드리지 않는다.
AI를 쓰려면 같은 사용자 계정의 터미널에서 `claude` 또는 `codex login`으로 먼저 로그인해야 한다.

## 실제 연동 확인 (2026-12-10, 격리 인스턴스, 대상은 127.0.0.1만)

마지막 보안 수정(`3339715`) 이후 세션을 실제 브라우저로 처음부터 끝까지 다시 실행했다. 두 제공자 모두 같은 절차다.

| 확인 | Claude Code 2.1.341 (claude-sonnet-5-5) | Codex 0.174.0 (기본 모델, CLI가 이름을 알리지 않음) |
| --- | --- | --- |
| 계정 인증 | claude.ai Pro | ChatGPT |
| MCP로 실제 데이터 조회·분석 | 도구 호출 11회 | 도구 호출 16회 |
| 제안 → 사람 승인 → 실제 실행 → 결과 확인 턴 | whatweb, 대상 서버 로그에 요청 1건 | whatweb, 대상 서버 로그에 요청 1건 |
| 턴 도중 AI 중지 → CLI 프로세스 0개 | 0.91초 (짧은 세션으로 다시 측정) | 0.18초 |
| AI 중지 후 승인된 작업은 계속, 실험 중지로 취소 | 확인 (대상에서 연결 종료 확인) | 확인 (대상에서 연결 종료 확인) |
| 심어 둔 비밀값 7개가 AI가 받은 데이터·CLI 대화 기록에 | 0개 (원본 파일에는 7개) | 0개 (원본 파일에는 7개) |
| 종료 후 대화 기록·작업 폴더 | 모두 삭제됨 | 모두 삭제됨 |
| 토큰(끝난 턴, 입력/출력) | 71,906 / 4,090 | 402,714 / 3,095 |

첫 Claude 세션의 중지 측정은 검사 스크립트가 자기 셸까지 세어 무효로 하고 다시 측정했다.

취소 경쟁 조건: 실행 직전 재검증 중에 실제 curl 작업을 취소했다. v1.4.2 코드는 "cancelled"로 기록하면서 대상에 요청 1건을 보냈고, 수정본은 0건이었다.

사용자 모드(AI 세션 없음): 브라우저로 첫 로그인·비밀번호 변경·웹 점검·Nmap 실행, 메뉴 25개 화면 모두 200, 콘솔 오류 0건.

이전 확인(`4023e44`, Claude haiku·Codex): 제어 회수, 서버 강제 종료 후 `interrupted` 표시, 웹페이지 제목에 심은 지시문을 따르지 않음(Codex 1회).

**미검증:** 실제 사용량 한도·로그인 만료·네트워크 단절, Claude Opus, 60분 한도 도달, 원격 접속 환경, FAC Aegis 연동. 자동 테스트(`tests/test_ai.py`)는 모의 CLI를 쓰므로 실제 연동의 증거가 아니다.
