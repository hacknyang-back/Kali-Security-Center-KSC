# PROJECT_STATUS

Version: see `VERSION` · Updated: 2027-01-02

## 스카우트 교실 후보

공개 최신판 v1.7.2와 Academy 개발 계보를 유지합니다. 교실 후보에서는 결과 비교, 정상 기능 확인, 학습 기록과 학생 보고서를 검증했습니다. [단원별 시험과 남은 범위](docs/education/SCOUT_CLASSROOM_VERIFICATION.md)를 기준으로 발행 검토를 진행합니다.

현재 작업 브랜치 `feat/scout-classroom-final`은 19단원을 포함한 Academy의 후속입니다. 제품 코드 `2d36300`에서 975건과 별도 격리 2건, Chromium 수업 965회, 화면 검사 2,640건을 통과했습니다. [검증 기록](VERIFICATION.md)과 [검토 범위](docs/security/2027-01-02-classroom-review.md)를 참조하세요. 아래는 당시의 인수 기록입니다.

## v1.8.0 정보보안 교육 과정 · 2026-12-31 기록

브랜치 `feat/v1.8.0-academy`. main 병합, 태그, Release는 하지 않았다. 공개된 최신 버전은 v1.7.2 그대로다.

**끝난 것**
- 19단원(한국어, English), 메뉴 "정보보안 교육 과정"과 주소 `/academy`, `/academy/ch01`~`ch19`. 기존 메뉴 25개는 그대로
- 연습 서버와 실측 명령(`scripts/academy_lab.py`, `academy_runs.py`), 교육 문서 다섯(`docs/education/`)
- 바뀐 곳의 보안 점검. 틀리거나 모자란 보안 설명 3개(03 SSH, 13 계정 잠금, 14 AD 문제의 정답)를 고침: docs/security/2026-12-31-academy-review.md
- `VERSION`은 1.8.0. DEV_LOG, TO_VERIFY, 릴리스 글 초안(`docs/releases/v1.8.0.md`), README에 쓸 사진(`docs/screenshots/ksc-academy.webp`)

**확인한 결과**: 전체 시험 978 통과(글 세 곳을 고치기 전), 고친 뒤 과정 시험 50 통과, 실측 106개 일치 · NOT RUN 4, 실제 앱의 브라우저 시험 통과, 화면 감사 2,790회 오류 0, v1.7.2 자료로 올리기 통과. 자세히: VERIFICATION의 "1.8.0 발행 전"

**남은 일 (이 순서로)**
1. **가장 먼저**: `.venv/bin/python -m pytest -q`와 `.venv/bin/python scripts/academy_runs.py check`를 다시 돌린다. 마지막에 단원 글 세 곳과 SSH 예제 2개를 고친 뒤로 전체는 돌리지 않았다
2. README, CHANGELOG, CLAUDE.md의 화면 수, 이 글의 버전 줄을 고친다. 고칠 글은 저장소 밖 작업 폴더의 `work/reldocs.py`에 준비돼 있다. `@@TESTS@@`에 1번의 수를 넣고 저장소 폴더에서 한 번 돌린다. 발행 날짜(2026-12-31로 적혀 있음)도 고친다
3. `graphify update .`, `scripts/make_checksums.sh`로 SHA256SUMS
4. `memory/LOG.md`에 v1.8.0 세 줄, 커밋, `git gate test`, `git gate review`
5. main에 합치고 태그 `v1.8.0`을 올린 뒤 Release. 태그를 올리면 발행 문이 HKC에 교훈을 적는다. 적혔는지 확인한다
6. 공개된 것을 새 폴더에 받아 설치, 실행, 교육 메뉴를 확인한다

알아 둘 것: 이 VM은 메모리가 2GB라 `ui_audit.py`를 여러 개 한꺼번에 돌리면 시간 초과가 난다. 디자인별로 하나씩 돌린다.

**v1.7.2 (저장소 전체 보안 점검, 2026-12-27)**: 약점 43개를 고치고 시험을 붙였다. 컨테이너에서 시험과 화면 감사를 끝냈다. Kali에서 돌린 전체 시험의 결과는 GitHub Release와 `memory/LOG.md`의 시험 줄에 있다. 기록은 docs/security/2026-12-26-full-review.md와 `memory/LOG.md`.

**v1.7.1 발행함 (마스코트 교체만, 2026-12-26)**: Kali에서 전체 시험 819개 통과. 처음에 시험 1개가 Python 3.14에서 실패했고(시험이 가짜 오류를 심는 방식이 3.13부터 듣지 않음) 제품 코드는 두고 시험을 고쳤다. 기록은 VERIFICATION의 "1.7.1 발행 (Kali)"과 `memory/LOG.md`.

## 개발 진행도 (Roadmap)

| STEP | Development Stage | Status |
|---|---|---|
| 01 | Core Product Development | Completed |
| 02 | Development Environment | Completed |
| 03 | Enterprise UI/UX Redesign | Completed (1.4.0) |
| 04 | Deep Functional Audit & Remediation | Completed (1.4.1) |
| 05 | Security Assurance & Trust Center | Completed (1.4.2) |
| 06 | Stable Baseline Release | Completed (v1.4.2, 2026-12-10, AI 이전의 안정 버전) |
| 07 | AI Agent Boarding (Claude Code·Codex) | Completed (v1.5.0에 포함) — docs/AI_BOARDING.md |
| 09-A | Standalone AI Security & Regression | Completed (v1.5.0에 포함, AI 개발 커밋 시점 코드 기준) — docs/AI_SECURITY_REPORT.md |
| 08 | Red Team / Blue Team Integration Validation (FAC Aegis 연동) | Postponed — 두 제품을 단독으로 충분히 사용한 뒤 시작 |
| 09 | Final Security & Regression (통합 이후) | Planned |
| 10-A | Local AI Research Release | 개인 연구용 로컬 버전 (태그 `v1.5.0-local.1`·`local.2`, 연구·교육 준비용) — docs/LOCAL_RELEASE.md |
| 10 | AI-Integrated Public Release | On hold — AI 제공사 이용 조건 검토 후 |
| 11 | HackNyang Design System & Scout Branding | Completed (2026-12-12, UI만 변경 · docs/design/README.md) |
| 11-A | 재검증 신뢰성 · OSINT 8종 · 검증 상태 표현 · 근거 흐름 | Completed (2026-12-15, 진단 판단 코드 변경 · CHANGELOG) |
| 11-B | HackNyang KSC Scout UI 개편 (Scout 블루 · 디자인 체계 패키지 정식 배치) | Completed (2026-12-15, UI만 변경 · docs/design/README.md §10) |
| 12 | KSC v1.5.0 정식 릴리스 | Completed (2026-12-16) — 점검·결과는 CHANGELOG 1.5.0 |
| 13 | KSC v1.6.0 정식 릴리스 — 범위·격리·안정성·결과 정확성 | Completed (2026-12-23) — 자동 테스트 712개 통과, 독립 검토 반영, 실제 도구 확인(컨테이너), 실제 Kali 확인은 docs/TO_VERIFY.md · docs/verification/IMPROVEMENT_2026-12-22.md |
| 14 | KSC v1.6.1 정식 릴리스 — 보안 점검과 약점 24개 수정 | Completed (2026-12-23) — Cloudflare 보안 점검 스킬로 전체 코드 점검, 중간 4 · 낮음 20과 기능 결함 1개 수정, 자동 테스트 812개 통과 · docs/security/2026-12-23-cloudflare-security-audit.md |
| 15 | KSC v1.7.0 — 공통 틀(HSF 1.3.0)과 디자인 네 가지 | Completed (2026-12-25, 화면만 변경) — 자동 테스트 818개 통과, 1개는 커널 6.12가 필요해 시험 컴퓨터에서 실패(v1.6.1도 같음), 실제 Kali 확인은 docs/TO_VERIFY.md · docs/design/HSF.md |
| 16 | 라이선스(Apache-2.0), 개발 기록과 발행 문 | Completed (2026-12-25, 실행 파일은 그대로) — 다음 버전에 함께 나감 · DEV_LOG |
| 17 | KSC v1.7.1 — 마스코트 Scout 교체 | Completed (2026-12-26) — 그림과 경로만 바꿈. 첫 컴퓨터(커널 6.8, nmap 없음)에서는 시험 6개가 실패해 발행 문에 걸렸고, Kali에서 819개 통과 후 발행 · VERIFICATION |
| 18 | KSC v1.7.2 — 저장소 전체 보안 점검과 약점 43개 수정 | Completed (2026-12-27) — 결과가 확인한 만큼만 말하게 함(11), 밖으로 나가는 글(7), 점검 범위(4), 큰 결과와 나쁜 파일(14), 로그인과 AI 탑승(7) · docs/security/2026-12-26-full-review.md |

AI 진단·통합 실증(STEP 07~10)은 허가된 격리 실습 환경과 등록된 진단 범위에서만 수행한다. 공식 저장소는 `hacknyang-back/Kali-Security-Center-KSC`이고 최신 정식 버전은 v1.7.2이다(AI 탑승 포함).

| Milestone | State |
|---|---|
| 1.4.2 보안 검증·Security & Trust | ✅ 완료 (10개 분야 실측, SEC-01~04 수정·재검사, /trust 화면 — docs/SECURITY_ASSURANCE_REPORT.md) |
| M0 기반 | ✅ 완료·검증 (VERIFICATION.md) |
| M1 핵심 진단 흐름 | ✅ 완료·검증 (Nmap 실행→XML 파싱→자산·서비스→대시보드) |
| M2 취약점·웹·보고 | ✅ 완료·검증 (curl/sslscan/WhatWeb/Nikto/Nuclei 실행→정규화→조치→재검증→보고서) |
| M3 교육 | ✅ 완료·검증 (카드 71: 취약점 13·포트 25·개념 11·도구 22, 시각화 5, KB, 인증·암호 실습) |
| 1.1 UI/UX·교육 접근성 | ✅ 완료·검증 (Kali 시스템 대시보드, 프로젝트 없는 교육 모드·샘플, 디자인 개선) |
| M4 확장 영역 | ✅ 완료·검증 (7개 영역 실제 실행/가져오기 + 증거 보관소 + 교육 카드 8) |
| 1.2 Easy Center·교육 경험 | ✅ 완료·검증 (가이드 실습 11종, 학습/Pro 통합, 시각화 14종, 콘텐츠 검증 기록) |
| 1.5.0 재검증 신뢰성·OSINT·근거 흐름 | ✅ 완료, `main`에 병합(2026-12-15) — CHANGELOG |
| 1.5.0 HackNyang KSC Scout UI 개편 | ✅ 완료·검증 (Scout 블루, LAC v1.1.0의 디자인 체계 패키지 1.0.0 원본 배치, 화면 감사 804회, 스크린샷 65장 재촬영 — CHANGELOG 맨 위) |
| 1.3 Tool Discovery·1차 마무리 | ✅ 완료·검증 (당시 도구 88·비교 10, 11개 메뉴 관련 도구, 활용 방식 4종, 링크·출력 형식 검증) |
| 1.4.1 기능 실증 감사·결함 수정 | ✅ 완료·검증 (70개 기능 6단계 실측, 결함 12건 수정·재검증, 회귀 테스트 19 — docs/verification/) |
| 1.4 엔터프라이즈 UI/UX 고도화 | ✅ 완료·검증 (디자인 토큰 통합·로컬 글꼴, 메뉴 재분류·아이콘 레일, 대시보드 위계, 표 정렬/필터/페이지, 알림·모달·로딩, 420px — docs/ui/) |

## 구현됨 (실제 동작)
- 로그인(scrypt, 최초 1회 비밀번호 출력·강제 변경, 실패 rate limit), 세션 쿠키 HttpOnly+SameSite=Strict, CSRF, 보안 헤더/CSP
- 한/영, Light/Dark, (1.2: 학습/Pro 전환 제거 — 교육 정보는 항상 표시), 반응형(사이드바 오프캔버스), About(VERSION 연동)
- 작업 엔진: argv 실행, 프로세스 그룹 취소, 타임아웃, 출력 상한, 동시 실행 제한, 재시작 시 interrupted 처리
- 프로젝트·범위(IP/CIDR/호스트/URL, 제외, 공인 IP 확인, 호스트 IP 고정), 감사 로그
- Network Discovery(Nmap 허용 옵션 목록, 실시간 명령어 미리보기=실행 argv, 옵션 설명, 실시간 출력, 스캔 비교)
- Assets(목록·검색·정렬·상세), Dashboard(실데이터 집계, 스캐너 관점 토폴로지, 포트→학습 카드)
- Tool Center(96개 도구, 활용 방식 4종, 설치 여부·버전 감지, 설치 명령 복사, 다시 감지)
- Learning Center(카드 검색, 퀴즈, 프로젝트 내 발견 위치 연동)
- Findings 엔진: 7단계 상태, 도구 간 병합(dedup_key), 같은 범위의 재진단이 끝까지 성공했을 때만 자동 재검증, 재발 감지, 이벤트 이력, 발견 사항별 근거 흐름
- Web Security(/web): HTTP 헤더·쿠키(curl), TLS(sslscan), 기술 식별(WhatWeb), 리다이렉트 미추적, 호스트→검증 IP 고정
- Vulnerability Assessment(/vulns): Nuclei(침투적·DoS·퍼징·무차별 대입 태그 제외, interactsh 끔), Nikto(Tuning 123be)
- Remediation(/remediation): 상태 보드, 유형별 체크리스트, 재진단 전후 비교 · Finding 상세(근거/9.2 분석/이력/상태 변경)
- Reports(/reports): DB 데이터만으로 HTML(인쇄→PDF)/Markdown/JSON/CSV, 사실·분석 구분
- 취약점 카드 13종(9.2 구조 6단계, CWE·OWASP 2021·KISA 대상 범주, 변경 영향) → Finding·보고서 '분석' 자동 연결, 카드에 '이 프로젝트에서 발견된 위치'
- 도구 카드 22종(A등급 전부 + B/C 대표, C등급 미실행 사유), 시각화 5종(TCP, HTTP, DNS, TLS 핸드셰이크, 해시 vs 암호화)
- Knowledge Base(/kb): CVE·CWE·CVSS·OWASP·KISA 설명(출처·판·갱신일), 도구 보고 CVE/CWE만 표시, KISA 항목 번호 미표기
- M4 증거 보관소: 업로드 즉시 SHA-256·file 매직 기록, 읽기 전용(0444) 보관, 분석 후 해시 재확인, 무결성 확인 버튼(감사 로그)
- Traffic(/traffic): PCAP→tshark 필드 추출·집계(프로토콜·흐름·DNS/HTTP Host/SNI), 평문 프로토콜→Finding; dumpcap 실시간 캡처(범위 검증 IP `host` 필터, 10/30/60초, 50MB, root 불필요) → 증거 보관 → 자동 분석
- Forensics(/forensics): file + exiftool 메타데이터(그룹별, 개인정보성 태그 표시)
- 결과 가져오기(공용 업로드 경로 → job → findings → 재검증): OpenVAS XML(/vulns, QoD≤80 의심), Suricata eve.json(경보=사건, Finding 미생성), PingCastle XML, Trivy JSON(비밀 값 미저장), Checkov JSON(심각도 없음→info), Lynis report, airodump-ng CSV. XML DTD 거부
- System(/system): Lynis 로컬 감사(--pentest, 일반 사용자) — Lynis 설치 시 실행, 미설치 시 가져오기
- M4 교육 카드 8종: 하드닝, AD 구조, 패킷 구조, IDS/IPS·오탐/미탐, 컨테이너·클라우드, 포렌식 증거 보존, Wi-Fi·모바일 권한, 약한 무선 암호화
- Auth & Crypto(/crypto): 해시·Salt(scrypt), 파일 SHA-256 + file 매직 넘버, openssl x509 인증서 해석 — 로컬 계산, 저장 안 함

## 1.1 추가 (2026-12-05)
- 대시보드: Kali 시스템 실시간 모니터(CPU·코어별·부하, RAM/Swap, 디스크(/·KSC 데이터), 네트워크 송수신·인터페이스, 호스트명·IP·OS·커널·가동 시간·프로세스),
  2초 갱신(탭 숨김 시 중지, 일시정지 버튼), 최근 2분 스파크라인, 보안 도구 현황, 전체 프로젝트의 실행 중 작업. 진단 현황은 아래 섹션으로 통합
- 교육 모드(프로젝트 없음): 모든 진단·분석 화면이 인터페이스·옵션 설명·명령어 미리보기(문서용 192.0.2.10, 실행 불가)·학습 패널·교육용 샘플 결과+해석을 표시.
  샘플은 content/samples.json(문서용 주소만)에서 렌더링, DB·대시보드·보고서에 섞이지 않음. 조치·보고서는 생애 주기·보고서 구성 안내
- 디자인: 지표 카드·스파크라인·미터, 위험도 도넛, 진행 단계 스테퍼, 시작 카드, 샘플 카드(점선·SAMPLE 배지), 교육센터 유형별 섹션,
  학습 패널 sticky, 표 헤더 줄바꿈 방지, 페이지 진입 애니메이션(감소된 동작 설정 존중), 모바일 가로 스크롤 제거

## 1.2 추가 (2026-12-05)
- Easy Center(/easy): `content/easy.json`의 11개 시나리오(48단계)를 기존 엔진 위에서 진행. 단계 종류:
  network(범위 대역 선택·이 Kali의 사설 대역 원클릭 범위 추가) · run(기존 /api/{tool}/preview·run, 같은 argv) · pick/pickurl(이전 단계 실제 자산·HTTP 서비스 재사용)
  · services(포트 카드 + 다음 시나리오 추천) · local(Lynis) · upload(기존 가져오기) · lab(인증·암호 실습 재사용) · verify(증거 무결성) · learn · summary
- 진행 상태 `easy_progress`(프로젝트별) — 다른 화면에 다녀와도 유지, 작업은 `?job=`으로 단계에 연결(같은 프로젝트 작업만), 처음부터 버튼
- 정보 점진 공개: L1 실행 버튼·핵심 결과 → L2 실제 명령어 → L3 옵션 의미(펼침) → L4 그림(펼침) → L5 원본 실행 기록·공식 레퍼런스
- Nmap `-sn` 호스트 탐색 옵션 추가(포트·버전·스크립트·OS 옵션 자동 제외). 캡처 단계는 이어지는 tshark 분석 결과를 바로 표시
- 시각화 9종 추가(장비 발견, 캡슐화, 평문 vs TLS, 무결성, IDS/IPS, 취약점 생애주기, AD 권한 경로, 무선, 컨테이너 격리) + 재생/일시정지/이전/다음/다시 보기/단계 표시
- 도구 발견: 시나리오별 준비물(설치 여부·버전·설치 명령/공식 사이트·다시 감지), 도구 상세에 'Easy Center에서 체험하기', 도구센터 Easy 배지, Aircrack-ng 등록
- 학습/Pro 전환 제거, 안내 문구를 '무엇을 체험하는지' 중심으로 재작성
- 레이아웃 수정: 옵션 설명 세로 글자, PingCastle 점수(막대형으로 교체), 명령어 토큰 중간 줄바꿈, KB 표 전체 폭, 카드 제목·배지 줄바꿈, 문장형 배지 모바일 넘침
- 버그 수정: `/api/lynis/run`이 범용 `/api/{tid}/run`에 가려져 Lynis 실행이 안 되던 문제 → `/api/local/lynis`
- 콘텐츠: OWASP Top 10 2025 매핑, concept-ip 카드, 공개키 설명 오류 수정, 참고 자료 보강 → docs/CONTENT_VERIFICATION.md
- ui_check: Easy Center 화면 추가, 카드 밖 넘침·세로 글자 검사, 390/768px 전 화면 가로 스크롤 검사

## 1.3 추가 (2026-12-05) — 1차 개발 마무리
- 단일 데이터: `content/tools.json`(도구) + `content/compare.json`(비교) → `tools.catalog()`가 감지 결과·활용 방식(mode)·설치 상태(status)·설치 명령을 붙여
  도구센터·도구 상세·비교·영역 화면의 관련 도구·Easy Center 준비물/다른 도구·대시보드·학습 카드가 모두 같은 값을 사용
- 도구 96개(활용 방식: 직접 실습 13 · 결과 가져오기 8 · 외부 프로그램 52 · 학습 23; 2026-12-15 OSINT 8종 추가 전에는 88개), 분야 다중 지정(areas), 환경(env: kali/windows/service/source/hardware/dataset)
- 설치 상태는 `shutil.which`/파일 존재로 실측(설치됨·미설치), 실측할 수 없는 것은 환경으로 표시(Windows 필요·별도 환경 필요·확인 필요)
- 새 패키지명은 pkg.kali.org와 Debian 파일 목록으로 확인한 것만 기록. Kali 패키지가 없는 도구(kube-bench·Prowler·Falco·Volatility 3·NetworkMiner·Wazuh·MobSF·PingCastle)는 공식 문서 링크만 제공
- 비교 10쌍, 기준 6개(목적·환경·데이터·출력·활용·학습 포인트)
- 배치(최종): 11개 기술 메뉴 모두 제목·소개 바로 아래에 '이 분야의 도구 탐험' — 대표 4개 카드 기본 표시(직접 실습→가져오기→외부→학습, 설치됨 우선),
  '나머지 N개 도구 모두 보기' 펼치기, 비교 칩, 도구센터·'실습 바로 가기(#work)' 버튼. 기존 실행·명령어·학습 패널·시각화·결과 화면은 그대로 아래에 유지
- 대시보드 도구 현황·학습 카드의 도구 상자도 활용 방식으로 표시(A/B/C 등급은 내부 안전 구분으로만 유지: C는 실행 불가)

## 1.4 추가 (2026-12-09) — UI/UX만, 기능·API 변경 없음
- 디자인 토큰 1계층(다크/라이트), HackNyang 네이비 레일, 심각도·상태 색 체계 통일, Pretendard·JetBrains Mono 로컬 번들(OFL)
- 메뉴 7개 그룹(개요·운영·진단·분석·탐지·대응·보고·학습·지식·관리), 활성 표시, 아이콘 레일 접기, 빵부스러기 자동 계산
- 대시보드: 보안 상태 요약 계기판을 맨 위로, Kali 모니터는 아래로. 토폴로지 범례·툴팁
- 표(`data-grid`): 정렬·빠른 찾기·페이지 이동, 420px 행 카드. 알림(토스트)·`<dialog>` 확인·버튼 로딩·네트워크 오류 표시
- 기록: docs/ui/README.md(개선 내역·전후 캡처·검증·미해결)

## 준비 중 (이유)
- Trivy·Checkov·Suricata 직접 실행: 미구현 — 결과 가져오기는 동작(2026-12-15 기준 이 Kali에 Lynis·Trivy 설치됨, Checkov·Suricata 미설치). Lynis는 이 PC 점검을 직접 실행함
- BloodHound·Kismet·MobSF 가져오기: 미구현(PingCastle·airodump로 대표), Netdiscover: ARP raw 권한 필요 → nmap ARP 탐색으로 대체

## 다음 작업
v1.7.0은 2026-12-25에, v1.7.1은 2026-12-26에 발행했고, v1.7.2는 보안 점검 결과를 담은 버전이다. 다음은 예전 계획 그대로다. 실사용 확인은 2027년 2~3월에 한꺼번에 한다.
1. docs/TO_VERIFY.md의 표를 위에서부터 확인한다(실제 Kali, 실제 AI 세션, 다른 브라우저). 특히 Nuclei 실패율 기준 10%를 정상 실행 값으로 확정한다
2. 결과에 따라 고칠 것은 다음 버전(1.7.3 또는 1.8.0)으로 낸다
3. 다음 개선 묶음은 그 뒤에 정한다
4. 태그를 올리기 전에 `git gate`가 세 줄 기록, 시험, 보안 점검을 확인한다(CLAUDE.md "끝날 때"). 저장소 전체 점검은 v1.7.2에서 했으므로 다음부터는 바뀐 곳만 점검한다

**개발 종료(2026-12-11):** 로컬 연구 버전으로 보존하고 단독 사용 기간에 들어간다. 사용 경험과 개선 후보는 `docs/USER_FEEDBACK.md`에 모은다. Python 보안 업데이트는 별도 작업이다.

다음에 이어서 할 때:
- **보안 점검 기록**: 점검할 때마다 `docs/security/`에 언제, 어떤 도구로, 무엇이 나왔고 왜 생겼고 어떻게 고쳤는지 적는다. 고친 것만 적고, 아직 고치지 않은 것은 고칠 때 적는다. v1.6.1에서 위험이 거의 없어 남겨 둔 것이 있다
- **보안 검증 도구**: v1.6.1(2026-12-23)에서 Bandit(높음 0), pip-audit(0), Gitleaks(0)를 다시 실행했다. ZAP은 v1.5.0에서 로그인 전 스파이더·패시브만 했다. **NOT TESTED**: ZAP 로그인 후·액티브 스캔, ClamAV, TShark/strace, 무결성 재검증. 앱의 보안 검증 화면(`trust.json`)은 기준 커밋 `8d2627e`의 기록 그대로라 "검증한 빌드와 다름" 경고가 계속 뜬다. 전체 재검증을 하면 `trust.json`과 지문을 갱신한다
- UI 개편 후 남은 확인: 프로젝트 없는 빈 인스턴스의 전체 감사 조합, Chromium 외 브라우저, HTML 보고서의 실제 인쇄(PDF) 결과, 브랜드색(213°)과 정보색이 가까운 점 — docs/design/README.md §10.5
- 화면을 바꾸면 `scripts/ui_audit.py <outdir>`로 모든 화면 × 30개 조합(디자인 네 가지)을 다시 확인하고, README 이미지는 `scripts/readme_shots.py docs/screenshots`로 다시 찍는다
- 사람이 브라우저로 확인: Epieos의 무료·유료 범위와 운영자, whatsmyname.app의 운영자 표기·이용 조건(자동 확인이 차단됨) → docs/CONTENT_VERIFICATION.md §7
- 향후 확장(데이터가 없어 만들지 않음): 작업 간 인과 연결, 실행별 자산·포트 이력, 검사 계획(미실행 표시)
- 디자인: Scout는 홈페이지 카드 그림(`docs/brand/scout-card.webp` → `scripts/brand_crop.py`), 브랜드/안내자에만 사용(규칙: docs/brand/PROVENANCE.md). 화면 사진은 2026-12-26에 마스코트 자리만 바꿨고, 다음에 Kali에서 다시 찍는다
- STEP 08: 실험 기록 형식(`hacknyang.experiment/1`)을 FAC Aegis와 합의, 실험 ID 공유·시계 동기화, Mission 01 네트워크(현재 Kali 트래픽은 Aegis를 거치지 않음), 정상 서비스 유지율 측정기
- 남은 필수 확인: AI 제공사 약관 확인(배포 적합성 BLOCKED), 세션 중 로그인 토큰 갱신·실제 사용 한도·로그인 만료 확인
- 릴리스 점검(2026-12-16): 개발 빌드(`-dev`)로 쓰던 이 폴더의 `VERSION`이 `1.5.0`이 되면서 `./run.sh`의 기본 포트·데이터 폴더가 8010·`~/.local/share/ksc-dev`에서 8000·`~/.local/share/ksc`로 바뀐다. 예전 개발 데이터를 계속 쓰려면 `KSC_DATA=~/.local/share/ksc-dev KSC_PORT=8010 ./run.sh`로 실행한다(데이터는 지워지지 않음)
- 완료(2026-12-15): 대상이 연결을 거부해도 whatweb 작업이 "성공"으로 표시되던 문제 → 응답이 없으면 실패로 기록(1.4.2에는 남아 있음)
- CLI 업데이트 시 docs/AI_BOARDING.md의 격리 확인을 다시 하고 `agent.py`의 `tested` 갱신

v1.4.2 기준선 이후 후보:
1. 콘텐츠: KISA 상세가이드 최신 판을 공식 사이트에서 확인, 학습 카드 본문과 원문 내용 대조(링크 접속은 1.3에서 확인)
2. 실제 출력 확인이 남은 가져오기: Suricata eve.json·PingCastle XML·Checkov·airodump-ng·OpenVAS(실 센서·도메인·장비 필요)
3. Easy Center: HTTPS 실습 노드에서 sslscan 단계, Nuclei 재검증 단계, Trivy 직접 실행 시나리오
4. 후보: BloodHound/Kismet/MobSF 가져오기, 보고서에 Easy Center 실습 요약
5. curl 7.81(Ubuntu 22.04) 실물에서 웹 점검 확인(1.4.1에서 파서 수정, 형식은 자동 테스트로만 확인)
6. (완료 2026-12-15) README 스크린샷의 nmap 실행·자산 화면을 실제 Kali에서 촬영
7. (완료 2026-12-15) README·`docs/SCREENSHOTS.md`의 이미지 65장을 새 UI로 다시 촬영. v1.4.2 시점의 이전 UI 증거 화면 41개 파일은 `docs/screenshots/v1.4.2-evidence/`에 원본 그대로 복원(새 UI 화면은 `ksc-*`·`scout-*`)
8. 보안 검증 BLOCKED 항목을 메모리 4GB 이상 환경에서 재실행: 수정 후 로그인 전 ZAP 전체 재스캔, ZAP DOM XSS 규칙, 전체 `scripts/ui_check.py`(/trust 포함)
9. 재검사 후 `ksc/content/trust.json` 갱신 → `scripts/trust_md.py` → 지문은 `python -c "from ksc import trust; print(trust.fingerprint())"`
10. 감사 미수정 Low(AUD-13): 조작된 요청(숫자 아닌 설정 값 등)에 FastAPI 기본 422 JSON — docs/verification/REMEDIATION_REPORT.md
- 알려진 한계: Nuclei quick 프로필도 로컬 대상에 약 5~8분; SIGKILL로 죽으면 실행 중 도구는 다음 시작 때 정리(1.7.2부터); 시스템 모니터는 이 호스트만 표시; 프로젝트 없이 Easy Center 진행 상태는 저장하지 않음
