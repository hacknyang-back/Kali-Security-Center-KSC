# TROUBLESHOOTING

| 증상 | 원인 | 해결 |
|---|---|---|
| 모든 요청이 `TypeError: get_logger() takes 1 positional argument` | opentelemetry-api 1.46 ↔ fastapi 0.165 텔레메트리 비호환 | requirements.txt에서 `opentelemetry-api<1.46` (install.sh가 적용) |
| 폼 저장 시 422 "Field required" | 미들웨어에서 `req.form()` 호출 시 본문 소비 | 미들웨어는 `req.body()` + parse_qs 사용 (수정됨) |
| 초기 비밀번호를 잊음 | 새 데이터 디렉터리에서 처음 실행할 때만 출력 | `./run.sh --reset-password`로 재발급 후 `admin`으로 로그인해 변경. 별도 데이터 디렉터리를 사용했다면 동일한 `KSC_DATA` 지정 |
| 8001에서 접속할 수 없음 | 시작 포트가 사용 중이면 다음 빈 포트로 이동 | `KSC_PORT=8001 ./run.sh` 실행 후 터미널에 표시된 주소로 접속 |
| 시작할 때 "port ... is used by another program" 경고 | 다른 프로그램이 그 포트를 쓰고 있어 다음 빈 포트로 열림 | 터미널에 표시된 주소로만 접속. 원래 포트에 보이는 로그인 화면에는 비밀번호를 적지 않는다 |
| "이 컴퓨터의 이름이 아닌 주소로 온 요청이라 거절했습니다" (400) | IP 주소, `localhost`, 이 컴퓨터의 이름이 아닌 이름으로 접속 | 터미널에 표시된 주소로 접속하거나, 그 이름을 쓰려면 `KSC_BIND=이름 ./run.sh` |
| 작업이 메모리나 출력 크기 때문에 중단됨 | 대상 서버가 끝나지 않는 응답을 보냈거나 결과가 너무 큼 | 대상 주소를 좁히거나 설정에서 출력 상한을 올린다. 메모리 상한은 이 컴퓨터의 절반(작은 컴퓨터는 4분의 3, 2GB까지)으로 고정 |
| 가져오기가 "결과가 너무 많아 하나도 가져오지 않았습니다"로 실패 | 파일 하나에 결과가 20,000개를 넘음 | 도구에서 기간이나 대상을 나눠 내보낸다 |
| "KSC is already running" | pid 파일 존재 | `./run.sh --restart` |
| `scripts/ui_check.py`: `Cannot find module '/usr/share/nodejs/playwright/cli.js'` | Kali `python3-playwright` 패키지에 node 드라이버가 없음 | `.venv/bin/pip install playwright` 후 `.venv/bin/python scripts/ui_check.py` (브라우저는 시스템 `/usr/bin/chromium`, 다운로드 불필요) |
| Playwright MCP: `chrome not found` | MCP 플러그인이 Google Chrome 채널 사용 | `scripts/ui_check.py`(시스템 chromium) 사용 |
| SYN 스캔 선택 불가 | nmap에 cap_net_raw 없음 | docs/USER_ACTIONS.md 참고, 또는 -sT 사용 |

## 교실 자료 백업과 복구

교실 데이터를 복사하기 전에 해당 KSC 인스턴스를 정상 종료합니다. 첨부 근거를 포함한 데이터 디렉터리를 통째로 보관합니다. SQLite의 변경 사항은 WAL 파일에도 있을 수 있으므로 DB 파일만 바꿔 끼우면 백업과 현재 기록이 섞일 수 있습니다.

업데이트가 실패하면 보관본을 새 디렉터리에 풀고 검증한 버전을 그 경로의 `KSC_DATA`로 기동합니다. 기존 사용 폴더는 복구가 확인될 때까지 별도로 보관합니다. 다시 로그인해 대표 작업, 첨부, 학생 보고서를 확인합니다.
