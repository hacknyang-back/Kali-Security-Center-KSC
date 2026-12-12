# Changelog

## 1.5.0-dev — main 통합 (2026-12-12): AI Agent Boarding + 디자인 시스템·Scout + 최신 README
- `kali-security-center-ai`의 `main`을 단일 공식 개발 기준선으로 정리: AI 개발 브랜치(`feature/ai-agent-boarding`, STEP 07·09-A·10-A)와 디자인 브랜치(`feature/hacknyang-design-system`)를 합치고 새 README·스크린샷·STEP 11 기록을 포함. 두 브랜치는 이력으로 보존
- 공개 릴리스 v1.4.2(AI 없음)는 그대로이며 이 기준선은 미공개 개발 버전이다

## 1.5.0-dev — STEP 11: HackNyang Design System & Scout Branding (2026-12-12, UI만 변경, 새 태그·릴리스 없음)
- **HackNyang Design System 1.0.0 통합**: 토큰 파일 `ksc/static/hn/hn-tokens.css`(수정 없음, 해시를 테스트가 고정) + KSC 청록·파란색 브랜드 `ksc.css`. 기존 변수는 `--hn-*` 별칭으로 연결해 기존 클래스·라이트/다크 테마 유지. 상태색(정상·주의·위험)은 브랜드색과 구분
- **고해상도 Scout**: 전달받은 `HackNyang_KSC_real_REFERENCE.png`(1312×1199 투명 PNG)에서 `scout-ksc-{master,512,128,64,32}.png` 생성. 이전 남청색 고양이(`logo.svg`, `nyang-*.svg` 6종)는 제품 화면에서 제거. 출처·해시: `docs/brand/PROVENANCE.md`
- **브랜드 캐릭터와 기능 아이콘 분리**: Scout는 브랜드·안내자 역할에만(사이드바·로그인·파비콘·정보·보고서 머리·안내 화면 히어로 1개씩·주 빈 상태·"KSC" 다이어그램 노드). Easy Center는 상단 큰 Scout 1개만 두고 하단 시나리오 카드 11개·단계 머리의 Scout 제거(분야 아이콘만). 상태 표시는 캐릭터가 아니라 상태 배지·아이콘
- **교육형 UI 컴포넌트 5종**(`macros.html`): PrincipleCard, GuidedStepCard, SafeLabNotice(승인 범위 개수 표시, 범위가 비면 기본 거부 경고), EmptyLearningState, ToolCapabilityBadge(`tools.json` 분류 그대로: 직접 실습·결과 가져오기·외부 프로그램·학습)
- 서버 Python 변경은 `ksc/app.py` 8줄(이미지 경로 전역, 읽기 전용 범위 개수 조회, 파비콘 경로). 범위 검증·실행·인증·감사 코드 변경 없음
- 테스트: 디자인 변경 후에도 기존 AI·진단 테스트 전부 통과, `tests/test_design.py` 4개 추가(Design System 토큰 해시, Scout 배치 상한, 교육형 컴포넌트, 옛 캐릭터 부재). 기존 테스트의 변경은 `tests/test_m4.py`의 입력 파일 경로 1줄(제품에서 제거한 `logo.svg` → `tests/fixtures/sample-image.svg`, 단언 동일)
- **v1.4.2 시점의 보안 검증(`docs/SECURITY_ASSURANCE_REPORT.md`)과 STEP 09-A의 AI 보안 검증(`docs/AI_SECURITY_REPORT.md`)은 이번 UI 변경 뒤 다시 실행하지 않았다**(소스 지문이 달라져 보안 검증 화면이 경고를 표시한다)
- README·스크린샷 개편: 최신 제품 화면 촬영, 이전 41장은 `docs/SCREENSHOTS.md`에 보존. 문서: `docs/design/`

## 1.5.0-dev — 로컬 연구 버전 `v1.5.0-local.2`, 2026-12-11, 미공개 (STEP 07 AI Agent Boarding, STEP 09-A 보안 검증, STEP 10-A 로컬 보존)
- **local.2 보안 수정**: AI CLI 격리를 빈 공간에 필요한 것만 넣는 방식으로 변경(이동식 매체·시스템 서비스 소켓·화면 서버 차단, 커널 6.12 이상 필요), 가져온 결과에만 있는 호스트 IP를 AI에 보내지 않음, 격리 범위를 잘못 적은 기록 정정
- STEP 10-A(local.1): 설치본과 검증 코드 일치 확인, 설치 패키지 목록 기록, 의존성 '버전 고정' 기록 정정. 제품 코드 변경 없음
- **AI 탑승 센터(`/ai`)**: 설치된 Claude Code·Codex CLI를 분석가로 연결. 실제 프로젝트 데이터를 읽고 진단을 제안하며, 사람이 승인해야 실행됨. 제어 회수·AI 중지·실험 중지, 활동 기록, 측정값, 실험 기록(JSON)
- `ksc-mcp`(`/api/mcp`): 공식 MCP SDK, 세션별 토큰, 프로젝트 고정, 읽기 8 + 제안 1
- 실행 경로를 `ksc/launch.py`로 모아 화면 실행과 승인된 제안이 같은 검증을 거침(동작 변화 없음)
- 수정(1.4.2에도 있던 결함): 실행 직전 재검증 중에 취소하면 도구가 끝까지 실행되면서 "취소됨"으로 기록되던 문제. 이제 도구를 시작하지 않음
- 세션이 끝나면 CLI 대화 기록이 든 세션 폴더 삭제, AI 중지 뒤에도 남은 진단을 실험 중지로 취소 가능, 취소된 제안은 "취소됨"으로 표시
- 개발 버전(`-dev`)의 `run.sh`는 별도 데이터 폴더(`~/.local/share/ksc-dev`)와 8010번 포트를 기본값으로 사용
- **STEP 09-A 보안 강화**: AI CLI를 bubblewrap으로 격리(필수), 대상 진단 결과만 AI에 공유, nmap 서비스 지문 제외, CLI 통계 전송 끔, 세션 한도에서 진행 중인 턴도 종료, 깨진 JSON에 400 — `docs/AI_SECURITY_REPORT.md`
- 보안 검증 화면에 AI 탑승 검증 13개와 검사별 대상 커밋 표시
- 새 시스템 요구 사항: AI 탑승에는 `bubblewrap`이 필요(`sudo apt install bubblewrap`). 없으면 AI 세션만 시작되지 않고 사용자 모드는 그대로 동작
- 새 의존성 `mcp`: 기존 설치는 `./install.sh`를 다시 실행해야 함
- 테스트: 전체 359건. 새 라이브러리 버전에서 드러난 프로젝트 쿠키 테스트 도우미 수정

## 1.4.2 Stable Baseline — 2026-12-10 (공개 기준선, 제품 코드 변경 없음)
- AI Agent Boarding(STEP 07) 이전 단독 Scout의 안정 기준선으로 공개. README에 검증 결과·알려진 제한·개발 진행도 추가
- 보안 기록 정정: 로그인 시도 제한을 '없음'으로 잘못 적었던 기록을 실제 동작(IP당 1분 5회 실패, 메모리 기반)으로 정정하고 회귀 테스트 추가. 상태는 잔여 위험으로 ACCEPTED RISK 유지
- 공개 보고서 한계 항목에 메모리 부족으로 완료하지 못한 하위 검사, CSP 인라인 스타일, SHA256SUMS 무서명, 강제 종료 시 잔류 프로세스, DB 비암호화, 원격 VM 미검증 명시

## 1.4.2 — 2026-12-10 (Security Assurance & Trust Center — 기능 추가 없음, 보안 검증·수정·공개)
- 보안 검증 10개 분야 실행: Bandit, pip-audit, Gitleaks, OWASP ZAP, ClamAV, TShark, strace, SHA-256, pytest(전 경로 인증·CSRF·입력) — `docs/SECURITY_ASSURANCE_REPORT.md`
- 보안(Medium) SEC-01: 업로드 이름 `.`/`..`이 증거 폴더 자체를 가리켜, 프로젝트 삭제 시 모든 프로젝트의 증거가 지워질 수 있던 문제. 삭제는 항목별 폴더로만 제한
- 보안(Low) SEC-02 Referer 기반 리다이렉트가 `//`로 사이트 밖 이동, SEC-03 로그인 전 응답에 보안 헤더 누락(로그인 화면 프레임 삽입), SEC-04 CSP `form-action`·`base-uri` 추가
- 교육용 MD5·SHA-1에 `usedforsecurity=False` 명시
- 관리 → **보안 검증 · Security & Trust** 화면(`/trust`): 검증 빌드 지문과 실행 중 빌드 비교(다르면 경고), 상태별 개수(미검사는 통과로 세지 않음), 10개 분야·제품 특화 검증 세부, 보완 이력, 한계.
  데이터는 비식별 `ksc/content/trust.json`, 공개 보고서 `docs/SECURITY_AND_TRUST.md`는 같은 JSON에서 생성(`scripts/trust_md.py`, 테스트로 일치 확인)
- `scripts/security_scan.sh`: 자동 검사 재실행(증거는 저장소 밖)
- 테스트 124개 추가(`tests/test_security.py`, `tests/test_trust.py`), 기존 테스트의 순서 의존 결함 2건 수정

## 1.4.1 — 2026-12-09 (기능 실증 감사·결함 수정 — 기능 추가 없음)
- 감사: 70개 기능을 실제 도구·실습 대상(127.0.0.1)으로 6단계 검증, 원본 출력과 화면/DB 대조 — `docs/verification/`
- 보안(High): URL 범위 항목이 그 출처(scheme·host·port)만 허용하도록 수정. 이전에는 같은 호스트의 모든 포트·Nmap 전체 스캔을 허용
- 작업 엔진: 서버 종료 시 실행 중 도구 종료(고아 스캔 방지), 동시 실행 수 설정을 재시작 없이 적용, 같은 데이터 디렉터리 이중 실행 거부,
  `run.sh --stop/--restart`가 종료 완료까지 대기
- 결과 정확도: Nikto·Lynis에서 같은 ID의 서로 다른 항목이 하나로 합쳐지던 문제, 재스캔에서 닫힌 포트(extraports)가 열림으로 남던 문제,
  curl 7.81 `%{json}` 파싱
- 오류 처리: 구조가 다른 가져오기 파일이 500·'실행 중' 고착 대신 실패로 기록, 프로젝트 삭제 시 작업 기록·원본 출력·증거 파일까지 삭제,
  무결성 확인 후 원래 화면으로 복귀
- 계정: 비밀번호 변경 시 다른 세션 종료, 최초 비밀번호 변경 전 상태 변경 요청 차단
- 회귀 테스트 19개 추가(`tests/test_audit.py`, 모두 수정 전 실패 확인)

## 1.4.0 — 2026-12-09 (엔터프라이즈 UI/UX 고도화 — 기능 추가 없음)
- 디자인 시스템 통합: 1.0~1.3에서 덧씌운 스타일 4계층을 하나의 토큰 계층으로 정리(다크/라이트 동일 토큰 이름), HackNyang 네이비 레일·블루(행동)·민트(활성/실시간) 유지,
  심각도 5단계·작업 상태 색 체계 통일(모든 상태는 점+글자 병기), 대문자 라벨 제거, 텍스트 명암비 전부 WCAG AA 이상(최저 4.6:1)
- 글꼴 로컬 번들: Pretendard Variable 1.3.9 + JetBrains Mono 2.304(SIL OFL 1.1, 원본 그대로, `ksc/static/fonts/README.md`에 출처·해시). CDN·외부 URL 없음
- 셸: 사이드바를 HackNyang KSC 브랜드 레일로, 메뉴 분류 재구성(개요·운영·진단·분석·탐지·대응·보고·학습·지식·관리), 활성 표시(민트 막대 + `aria-current`),
  데스크톱 아이콘 레일 접기(쿠키 기억), 상단바 프로젝트 컨텍스트·사용자 표시, 본문 건너뛰기 링크, 빵부스러기 그룹을 메뉴에서 자동 계산(`nav_group`)
- 대시보드 정보 구조: 보안 상태 요약(자산·열린 서비스·발견 사항+심각도 막대·긴급/높음·작업)을 맨 위 한 줄 계기판으로, Kali 시스템 모니터는 아래로.
  토폴로지에 궤도선·노드 툴팁·범례, 모니터는 첫 표본 전까지 로딩 표시
- 표: `data-grid` 표에 열 정렬(심각도 순위·IP 숫자 순 인식, 키보드 가능), 빠른 찾기(서버 검색이 있는 카드는 생략), 건수, 25/50/100 페이지 이동, 일치 없음 행.
  420px 이하에서는 행을 '라벨: 값' 카드로 표시
- 상태 화면·피드백: 버튼 로딩 표시(aria-busy), 네트워크·서버 오류를 알림(토스트)+제자리 오류로 표시(작업 출력은 재시도), 복사 완료 알림,
  확인 대화상자를 `window.confirm()` 대신 접근 가능한 `<dialog>`로, 명령어 미리보기 갱신 중 표시와 늦게 온 응답 무시
- 교육: 개념도에 도면 배경·단계 설명 aria-live·←/→ 키 이동, 퀴즈 정답/오답 기호 병기, 학습 패널·카드 위계 정리
- 문구: 대시보드의 오래된 'M2에서 연결됩니다'·'M3에서 추가됩니다' 문구 교체, 로그인·정보 화면에 HackNyang KSC 표기
- 검증 도구: `scripts/ui_check.py`에 420px 화면과 UX 상호작용 검사(확인 대화상자·표 필터/정렬·복사 알림·네트워크 오류·레일·모바일 메뉴) 추가,
  `scripts/ui_shots.py`(docs/ui 전후 캡처), `tests/test_ui.py`. 개선 전후 캡처 `docs/ui/`

## 1.3.0 — 2026-12-05 (1차 개발 마무리)
- Tool Discovery: 도구센터를 카드형 탐험 화면으로 재구성(분야 칩·이름/용도/키워드 검색·설치 상태·실행 환경·KSC 활용 방식 필터), 등록 도구 54 → 88
- A/B/C 등급 표시를 사용자용 활용 방식 4가지로 교체: KSC 직접 실습 · 결과 가져오기 및 분석 · 외부 프로그램 활용 · 기술 소개 및 학습 자료
- 설치 상태(실측) · KSC 활용 방식 · 실행 환경을 독립 표시. Kali 패키지가 아닌 도구에는 apt 명령을 만들지 않음
- 도구 상세 재구성(KSC에서는 · 설치 상태·다시 감지 · 공식 자료 · 비교 · 같은 분야 도구 · 학습 패널 그림), 비교 10쌍(/tools/compare/{id})
- 모든 기술 메뉴(11개 영역)의 제목·소개 바로 아래에 '이 분야의 도구 탐험': 대표 도구 4개(직접 실습·가져오기·설치됨 우선)를 항상 표시,
  나머지는 제자리 펼치기, 비교·도구센터 연결, '실습 바로 가기'. 모바일은 대표 도구를 가로로 넘겨 보는 줄로 표시해 실습 영역과의 거리를 줄임.
  Easy Center 사이드에 '이 분야의 다른 도구'
- 콘텐츠: CVSS v4.0 설명(4개 지표 그룹·AT·UI 수동/능동·후속 시스템 영향), 깨진 참고 링크 2건 교체, 참고 링크 250개 접속 확인,
  Trivy 0.76.2·sslscan 2.1.5 실제 출력 가져오기 확인

## 1.2.0 — 2026-12-05
- Easy Center: 11개 가이드 실습(기존 엔진·범위·가져오기·실습 재사용, 진행 상태 유지, 정보 점진 공개 5단계), Nmap -sn
- 학습/Pro 통합(전환 제거), 교육 시각화 9종 추가와 재생 컨트롤, 도구 발견·설치 안내 연결
- 레이아웃 수정(옵션 설명·PingCastle 점수·명령어 줄바꿈·KB 표·모바일), Lynis 실행 경로 버그 수정
- OWASP Top 10 2025 매핑, 콘텐츠 정정, docs/CONTENT_VERIFICATION.md

## 1.1.0 — 2026-12-05
- Kali 시스템 실시간 대시보드(/api/system), 프로젝트 없는 교육 모드(명령어 미리보기·교육용 샘플 15종·해석), 전체 UI/UX 개선(지표·차트·스테퍼·교육센터 섹션·모바일)

## 1.0.0 — 2026-12-05
- M0~M4 완료. run.sh 알 수 없는 옵션은 사용법 출력 후 종료

## 0.1.0 — 2026-12-05
- M0 기반, M1 핵심 진단 흐름(Nmap) 구현
- M2: Findings 엔진, 웹 보안(curl/sslscan/WhatWeb), 취약점 진단(Nuclei/Nikto), 조치·재검증, 보고서(HTML/PDF/MD/JSON/CSV)
- M3: 취약점 카드 13·도구 카드 22·개념 11, 시각화 5종, Knowledge Base, Auth & Crypto 실습
- M4: 증거 보관소(해시·읽기 전용·무결성 확인), PCAP 분석·범위 제한 실시간 캡처(tshark/dumpcap), 포렌식(file/exiftool), 결과 가져오기 7종(OpenVAS·Suricata·PingCastle·Trivy·Checkov·Lynis·airodump), Lynis 로컬 감사, 영역 교육 카드 8
