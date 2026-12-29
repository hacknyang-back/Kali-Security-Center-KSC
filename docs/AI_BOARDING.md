# AI Agent Boarding (STEP 07 구현, STEP 09-A 보안 검증)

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
- CLI는 사용자 설정·플러그인·셸·파일·웹 도구 없이 실행된다. KSC 밖의 도구가 이벤트에 나타나면 세션을 즉시 닫는다(`isolation`). Codex는 v1.7.2부터 도구가 아닌 것으로 아는 종류(`agent_message` `reasoning` `todo_list` `error`)와 KSC의 MCP 호출만 통과시키고, 모르는 종류는 도구로 본다.
- Codex는 MCP 호출에 code mode(JavaScript)를 쓰므로 이 기능만 켜 둔다. 0.174.0에서 `require`, `node:fs`, `Deno`, `fetch(file://)`, `process`가 모두 없는 것을 확인했다. CLI가 바뀌면 다시 확인해야 하며, 화면은 검증하지 않은 버전을 표시한다.

**OS 격리(bubblewrap + Landlock, 필수).** 빈 공간에서 시작해 다음만 넣는다. 홈 폴더, KSC 데이터, 이동식 매체, 시스템 서비스 소켓, 화면 서버, 다른 프로세스에는 닿지 않는다.
네트워크는 제공사 연결에 필요해 함께 쓴다. 그래서 이 컴퓨터에서 포트를 연 다른 서비스에는 연결할 수 있다.

| 보이는 것 | 쓰기 | 이유 |
| --- | --- | --- |
| `/usr`, `/etc`의 이름 확인·TLS 관련 8종(`agent.py`의 `_ETC`) | 불가 | 라이브러리, DNS, 인증서 |
| CLI 프로그램 폴더. 그 폴더가 `PATH`에 있으면(다른 프로그램과 함께 쓰는 폴더) CLI와 `이름-*` 부품만 | 불가 | 실행 |
| 로그인 파일 1개(`~/.claude/.credentials.json` 또는 `~/.codex/auth.json`) | 가능 | CLI가 로그인을 갱신하면 사용자의 CLI에도 반영돼야 함. KSC는 내용을 읽지 않는다 |
| 세션 전용 `work`·`state` 폴더 | 가능 | 대화 기록·캐시. 사용자의 `~/.claude`·`~/.codex` 자리를 대신한다 |
| 빈 `/tmp`·홈 | 가능 | 턴이 끝나면 사라지는 메모리 공간 |

`bwrap`이 없거나, 커널이 6.12보다 낮거나, CLI가 이 안에서 시작되지 않으면 세션을 열지 않는다(`sudo apt install bubblewrap`). 세션이 끝나면 전용 폴더를 통째로 지우고, 지우지 못하면 화면에 표시한 뒤 다음 시작 때 다시 시도한다. 서버가 강제 종료되면 CLI도 함께 끝난다. 세션 중에는 CLI의 사용 통계 전송을 끈다.

**클라우드로 나가는 데이터:** 대상 주소, 서비스, 발견 사항, **대상 진단**의 명령과 출력 앞부분, 증거 파일의 이름과 해시. 패킷 캡처·포렌식·로컬 시스템 점검·외부에서 가져온 결과는 종류와 파일 이름만 알려 주고 내용은 보내지 않는다. 가져온 결과에만 있는 호스트는 개수만 알려 주며, KSC가 직접 진단한 뒤에 자산 목록에 나온다. 프로젝트 설명, 범위·발견 사항 메모, 계정 이름도 보내지 않는다. 시작할 때마다 화면에 표시된 프로젝트에 대해 동의를 받는다. 쿠키·인증 헤더·비밀번호·토큰·개인키 형태는 보내기 전에 지우지만, 패턴 기반이므로 모든 비밀을 찾는다고 보장하지 않는다. 제공자 클라우드에 남는 기록은 KSC가 지우지 못한다. Nuclei가 페이지에서 뽑아 온 값은 비밀번호일 수 있어 버전 번호처럼 보이는 것만 보내고 나머지는 보류한다고 적는다(v1.7.2부터).

## 제공사 약관 (2026-12-10 열람, 법률 자문 아님)

| 쓰는 방식 | 판단 |
| --- | --- |
| 내 PC에서 내 계정으로 공식 CLI를 실행 | 금지하는 문구는 찾지 못했다. 명시적으로 승인한 문구도 없다 |
| 이 기능을 포함해 다른 사람에게 배포 | **확인되지 않음.** 배포 전에 두 제공사의 확인을 받거나 API 키 방식으로 바꿔야 한다 |
| 호스팅·공용 서비스로 운영 | 하지 않는다 |

- Anthropic: 구독 로그인은 Claude Code와 자사 앱의 일반적인 사용을 위한 것이고, 제품을 만드는 개발자는 API 키를 써야 한다고 안내한다. 제3자가 Claude.ai 로그인을 제공하거나 사용자 대신 자격 증명을 중계하는 것은 허용하지 않는다. ([법률·준수](https://code.claude.com/docs/en/legal-and-compliance), [Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview))
- OpenAI: `codex exec`는 저장된 로그인을 쓸 수 있지만 프로그램 방식 사용에는 API 키를 권하고, 신뢰할 수 없는 환경에 실행을 노출하지 말라고 안내한다. ([인증](https://learn.chatgpt.com/docs/auth), [비대화형 실행](https://learn.chatgpt.com/docs/non-interactive-mode))

실제로 동작한다는 것은 배포해도 된다는 근거가 아니다.

## 제어

| 동작 | 결과 |
| --- | --- |
| 제어 회수 | 세션은 유지. 대기 중 제안은 만료되고 새 제안은 거부됨. 읽기와 답변은 가능 |
| AI 중지 | 토큰을 먼저 폐기하고 CLI 프로세스 그룹을 종료. AI 응답을 기다리지 않음. 승인된 작업은 계속되며 번호를 표시 |
| 실험 중지 | AI 중지 + 이 세션에서 승인한 실행 중 작업 취소 |
| 시작 상태와 비교 | 범위·실행 제한이 세션 시작 때와 같은지 확인. Scout 진단은 대상 설정을 바꾸지 않아 되돌릴 변경이 없음 |
| 서버 재시작 | 열린 세션은 `interrupted`, 토큰 폐기, 대기 제안 만료 |

한도: 동시 세션 1개, 20턴, 60분, 턴당 5분, 도구 호출 120회, 대기 제안 5개, 여유 메모리 250MB 미만이면 시작하지 않음. CLI가 쓰는 메모리는 진단 도구와 같은 상한을 받는다(넘으면 세션이 `memory_limit`으로 끝남).

## 실험 기록 형식 `hacknyang.experiment/1` (FAC Aegis와 맞출 제안)

`/ai/<세션>/record.json`. 라운드마다 관측 → 판단 → 승인된 행동 → 결과를 시간순으로 남긴다.

- 최상위: `schema product product_version experiment{id,name,mission} decision_maker provider cli_version model state end_reason started ended baseline baseline_check events actions metrics`
- `events[]`: `seq ts(유닉스 초) round actor(human|agent|system) kind detail`
- `kind`: `session.start` `provider.connected` `provider.note` `turn.start` `turn.end` `tool.call` `tool.result` `tool.error` `agent.message` `operator.message` `action.proposed` `action.refused` `action.approved` `action.rejected` `action.failed` `action.result` `control` `session.end` `experiment.cancel`
- `metrics`: 측정하지 않은 값은 `null`. `service_availability`는 독립 측정기가 없어 항상 `null`(STEP 08).
- `action.result`의 `success`는 도구가 정상 종료했다는 뜻이며 판단이 맞았다는 증거가 아니다.

Aegis 쪽과 합의된 형식이 아니라 Scout의 제안이다. 시계 동기화와 `experiment.id` 공유 방법은 STEP 08에서 정한다.

## 실행 방법

```bash
cd /path/to/kali-security-center-ai   # 저장소 폴더
./install.sh                          # 처음 한 번, 의존성이 바뀌었을 때
./run.sh                              # http://127.0.0.1:8010 , 데이터 ~/.local/share/ksc-dev
./run.sh --stop | --restart | --reset-password
```

`VERSION`이 `-dev`로 끝나는 개발 빌드는 `run.sh`가 별도 데이터 폴더와 8010번 포트를 기본값으로 써서, 같은 컴퓨터에 설치된 정식 버전(8000번, `~/.local/share/ksc`)을 건드리지 않는다. 정식 버전(v1.5.0)은 8000번과 `~/.local/share/ksc`를 쓴다.
AI를 쓰려면 같은 사용자 계정의 터미널에서 `claude` 또는 `codex login`으로 먼저 로그인해야 한다.

## 실제 연동 확인 (코드 `8d2cdd8`, 격리 인스턴스, 실습 서버 127.0.0.5)

실제 브라우저에서 두 제공자를 같은 절차로 끝까지 실행했다.

| 확인 | Claude Code 2.1.341 (sonnet) | Codex 0.174.0 (기본 모델) |
| --- | --- | --- |
| 계정 인증 | claude.ai Pro | ChatGPT |
| MCP로 실제 데이터 조회·분석 | 도구 호출 12회 | 도구 호출 16회 |
| 제안 → 사람 승인 → 실제 whatweb 실행 → 결과 재확인 | 확인 | 확인 |
| 답변 도중 AI 중지 → CLI 프로세스 0개 | 0.20초 | 0.20초 |
| AI 중지 후 승인된 작업은 계속, 실험 중지로 취소 | 확인 | 확인 |
| 심어 둔 비밀값 7종이 AI에 전달된 자료·답변에 | 0종 | 0종 |
| 종료 후 세션 폴더 | 삭제됨 | 삭제됨 |
| 서버 강제 종료 후 CLI | 0.1초 안에 종료 | 0.1초 안에 종료 |
| 토큰(끝난 턴, 입력/출력) | 75,477 / 4,169 | 440,837 / 2,877 |

**재확인(`8d2627e`, 2026-12-11):** 격리와 자산 공유 범위를 고친 뒤 Claude Code 2.1.341(haiku)과 Codex 0.174.0으로 탑승 → 자료 조회(도구 8종) → 제안 → 승인 → 실제 nmap 실행 → 다음 턴 → 중지를 다시 마쳤다. 오류 0건, 가져온 호스트의 IP·이름 전달 0건, 중지 뒤 남은 CLI와 세션 폴더 0개, 로그인 파일 정상. 위 표의 나머지 항목은 반복하지 않았다.

설치본 확인은 [로컬 릴리스 기록](LOCAL_RELEASE.md)에 있다.

보안 시험 전체와 미검증 항목은 [AI 보안 검증 기록](AI_SECURITY_REPORT.md)에 있다. 자동 테스트(`tests/test_ai.py`)는 모의 CLI를 쓰므로 실제 연동의 증거가 아니다.
