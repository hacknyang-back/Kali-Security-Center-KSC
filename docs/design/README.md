# HackNyang Design System 통합 · Scout 브랜드 통일 (STEP 11)

> **2026-12-26(v1.7.1)**: Scout 그림이 홈페이지 카드의 냥이 그림으로 바뀌었다. 지금 상태는 `docs/brand/PROVENANCE.md`이고, 아래는 당시의 기록이다.

> **지난 기록이다.** v1.7.0부터 화면 틀은 HackNyang Shared Foundation이고 지금의 구조는 [HSF.md](HSF.md)에 있다. 아래의 파일 경로와 `ksc/static/hn/KSC.md`는 v1.6.1까지의 것이다. Scout를 쓰는 규칙은 그대로다.

KSC의 진단·교육 기능은 그대로 두고 **화면 계층만** 바꿨다. 백엔드 실행·범위 검증·인증·감사 로그 코드는 변경하지 않았다(`app.py`는 템플릿 전역 2개, 템플릿 변수 1개 `scope_n`(범위 개수 읽기 전용 COUNT), 파비콘 경로만 수정).

## 1. 적용한 공통 디자인 시스템 파일
`hacknyang-design-system-1.0.0.tar.gz` — SHA-256 일치 확인, 패키지 내부 `SHA256SUMS` 전부 일치. 기록: `ksc/static/hn/KSC.md`.

> 아래 표는 STEP 11 당시의 배치다. 2026-12-15 개편에서 패키지 구조(`ksc/static/hn/css/…`)로 옮기고 브랜드 색을 Scout 블루로 바꿨다 — §10.

| 파일 | 내용 |
|---|---|
| `ksc/static/hn/hn-tokens.css` | 패키지 토큰(수정 없음, 해시를 테스트가 고정) — 바탕·글자·테두리·그림자·상태색·간격·모서리, 라이트/다크 |
| `ksc/static/hn/ksc.css` | KSC 브랜드(Scout 청록·파란색 `--hn-brand*`; 라이트 `#0a6a91`, 다크 `#4cc2e6`, 대비 4.9:1 이상) |
| `ksc/static/app.css` 상단 | 기존 KSC 변수(`--surface`, `--border`, `--text`…)를 `--hn-*`의 **별칭**으로 연결(패키지 INTEGRATION §2). 기존 클래스 이름은 그대로 |
| `ksc/static/app.css` 규칙 | 패널 머리 띠, 배지 4px 모서리+상태 링, 선택 행 막대, 교육 컴포넌트, Scout |

브랜드색과 상태색은 분리: 파란·청록은 행동·링크·활성 표시에만, 정상/주의/위험은 `--hn-ok/-warn/-err`. KSC만의 것(패키지에 없음)은 유지: 남청색 브랜드 레일(두 테마 공통), 5단계 심각도 중 High·Medium 색, 교육 보라(`--learn`), 라이브 민트.
의도적으로 패키지와 다르게 둔 것: 기본 버튼 높이 36px(패키지 32px — 터치·가독성), 기본 버튼은 브랜드색(패키지는 잉크색), 패키지의 `hn-components.css`/게이지/`hn-theme.js` 미사용(KSC 자체 구현이 있어 중복).

## 2. 교육형 컴포넌트 (`ksc/templates/macros.html`)
| 컴포넌트 | 매크로 | 적용 위치 |
|---|---|---|
| PrincipleCard | `principle_card` (기존 학습 패널을 표준화: "교육용 설명 · 내 데이터 아님" 태그, 원리 그림은 기존 `edu_diagram` 라벨 유지) | 원리 패널 17곳 + 분야 11화면 |
| GuidedStepCard | `guided_steps` (발견→체험→이해→숙달, 기존 4단계 문구·흐름 그대로) | Easy Center 머리 |
| SafeLabNotice | `safe_lab_notice` (실제 범위 개수 표시, 범위 비면 "기본 거부" 경고, 범위 보기 링크; 프로젝트 없으면 기존 교육 모드 안내) | 네트워크 탐색·취약점·웹·분야 화면, Easy Center |
| EmptyLearningState | `empty(..., learn=카드)` ("먼저 배우기" 링크는 실제 존재하는 교육 카드로만) | 자산·대시보드·작업 이력·발견 사항·Easy 대상 선택 |
| ToolCapabilityBadge | `capability(mode)` — `tools.json`의 `mode`(run/import/external/learn)를 아이콘+기존 문구로. 외부·학습은 "KSC는 실행하지 않음" 설명 유지 | 도구 카드·상세·대시보드 도구 현황·교육 카드 |
모든 페이지에 억지로 넣지 않았다: 실행 화면이 아닌 보고서·조치는 교육 모드 안내만 유지.

## 3. 화면별 적용
- 전 화면(토큰): 라이트/다크 표면·글자·테두리·그림자·상태색, 카드 머리 띠(머리 행이 있는 카드), 배지 모서리
- 사이드바·로그인·정보·보고서 머리·파비콘: Scout / 대시보드: 토폴로지 KSC 노드 Scout, 도구 현황 배지, 빈 상태
- 프로젝트·범위: 현재 프로젝트 행 선택 표시(`aria-current`+막대), 빈 상태 / 자산·작업 이력: 빈 상태+학습 링크
- Easy Center: 4단계 카드, SafeLabNotice, 타일 11·단계 머리 Scout / 도구 탐험: Scout 히어로, 4종 배지
- 네트워크·취약점·웹·시스템·AD·컨테이너·패킷·무선·위협·포렌식: SafeLabNotice, PrincipleCard / 원리 화면(`/learn/*`): Scout 머리, 시각화 속 Scout

## 4. 기존 UI 대비 개선
- 고양이가 두 종류(남청색 KSC 자체 + 참고 이미지 Scout)로 섞일 위험 제거, 27개 위치를 한 자산·한 매크로로 통일(`SCOUT_IMG` 한 곳을 바꾸면 정식 원본 교체 끝)
- 승인 범위가 실행 화면마다 눈에 보임(범위가 비면 경고), 빈 화면이 "무엇을 할지 + 먼저 배울 것"까지 안내
- 도구 지원 형태가 아이콘+글자로 구분(색만으로 구분하지 않음)
- 라이트/다크가 공통 토큰 한 곳에서 바뀜
- 비교 캡처: `docs/design/before|after|before-empty|after-empty/` (webp 26~29장: ko 다크·라이트 1440, 420px, 영어 다크 Easy, 로그인, `after*`는 AI 탑승 센터 포함). `scripts/design_shots.py`로 재현. 변경 전 = 공개 v1.4.2 UI(공개 master 코드), 변경 후 = AI 통합 main 코드로 촬영하며 호스트의 사설 IP는 가렸다

## 5. 검증 (2026-12-12)
- 자동 테스트: 기존 373개 전부 통과 + 신규 `tests/test_design.py` 4개 → **377 passed**. 기존 테스트 변경: `tests/test_m4.py`의 입력 파일 **경로 1줄**(제품에서 제거된 `logo.svg` → 같은 파일을 옮긴 `tests/fixtures/sample-image.svg`; 단언은 그대로 `image/svg+xml`) — 통과를 위해 단언을 바꾼 것은 없음
- 브라우저(`scripts/ui_check.py` 쪽 점검): 54개 화면 × ko/en × 다크/라이트, 768/420/390px 가로 넘침 없음, 카드 밖 넘침·세로 글자 검사, 콘솔·HTTP 오류 0, 명령 미리보기 == 실행 명령. 30개 화면 이미지 전부 로딩, 레거시 참조 0
- 동선: 키보드 Tab(건너뛰기 링크 → 포커스 링), 테마·언어 전환, 레일 접기 유지, 모바일 메뉴 열기·Esc 닫기, 확인 대화상자
- 대비: 브랜드·교육·심각도 색을 새 바탕에서 계산(다크 6.3:1 이상, 라이트 패널 위 4.66:1 이상)
- 보안 경계: 실행·범위·인증 코드 미변경, 외부 대상 능동 진단 미실행(자체 격리 인스턴스의 127.0.0.1 nmap만)

## 6. 미검증·제한
- `scripts/ui_check.py`의 `ux_flow` 일부(데이터 표 정렬·토스트·네트워크 오류 표시)는 취약점 발견 데이터가 있는 실습 환경(`KSC_LAB_HTTP`)이 필요해 이번에 실행하지 못했다. 이 부분 CSS는 표 머리·배지 색만 토큰으로 바뀌었고 동작 코드는 그대로다. 확인한 부분: 확인 대화상자, 레일, 모바일 메뉴
- 라이트 테마에서 `ok/warn/info` 글자가 **패널 위 4.66:1 이상**이지만 페이지 바탕(`#e9e8ec`)에 직접 놓이면 4.1~4.2:1(패키지 토큰 자체 값). 해당 사례는 찾지 못했으나 전수 점검은 하지 않았다
- 110% 확대, 1366×768·1920×1080 별도 캡처, 실제 Windows/다른 브라우저는 확인하지 않음(Chromium 1440·768·420·390만)
- Scout 자산 출처: `docs/brand/PROVENANCE.md`(1차의 임시 크롭은 후속 정리에서 고해상도 파일로 교체됨 — §8). 인벤토리: `SCOUT_ASSET_INVENTORY.md`

## 7. 남은 디자인 과제
1. 제품 소유자가 확정한 최종 Scout 원본(가능하면 SVG)과 정식 교육용 변형이 따로 있으면 `scout-ksc-master.png` 교체(현재 파일은 사용자가 전달한 고해상도 대체 PNG)
2. README 스크린샷 41장을 새 UI로 다시 촬영(Kali 실환경에서)
3. 카드 머리 띠가 없는 카드(제목이 `h2`인 교육 카드 본문 등)를 `card-head`로 정리
4. 표 선택 행은 현재 프로젝트 행에만 적용 — 향후 상세 패널을 가진 목록이 생기면 같은 규칙 사용

## 8. 후속 정리 (2026-12-12): 고해상도 Scout 교체, "브랜드 캐릭터 vs 기능 아이콘" 분리
- 자산: `HackNyang_KSC_real_REFERENCE.png`(1312×1199 투명 PNG) → `ksc/static/img/scout/scout-ksc-{master,512,128,64,32}.png`. 임시 `scout-temp-*` 3개는 삭제·참조 0(**완전 대체**). 출처·해시: `docs/brand/PROVENANCE.md`
- 규칙: Scout는 브랜드 또는 안내자 역할일 때만. 반복 카드·타일·목록·단계 머리에는 기능 아이콘. 상태는 상태 아이콘. 역할 배지 폐지
- **유지**: 사이드바 브랜드, 로그인, 파비콘, 정보(About), 보고서 머리, 안내 화면 히어로 1개씩(Easy Center·도구 탐험·교육센터·대시보드 시작 카드), 주 빈 상태(프로젝트·자산·작업 이력), 다이어그램의 "KSC" 노드 4곳
- **제거**: **Easy Center 하단 시나리오 카드 11개의 Scout 전부**(분야 아이콘만 남김), 시나리오 단계 머리, 교육 카드 상세 머리, 원리 안내 패널(기능 아이콘 타일), 보조 빈 상태 9곳, 일반 역할 다이어그램 4곳
- Easy Center: 상단 큰 Scout **1개만**(144px, 512px 원본), 카드 영역 이미지 0 — 브라우저(`.scout` 1개, `.easy-grid img` 0)와 `tests/test_design.py`로 확인
- About: 이전 111px 원본을 140px로 늘려 흐렸으나, 지금은 512px 원본을 168px로 표시(3배 과표본)
- 검증: 자동 테스트 377개 통과(Scout 배치 상한 테스트로 교체: `/easy` 1·`/tools` 1·`/learn` 1·교육 카드·실행 화면 0, 카드 영역 Scout 0), 30개 화면 이미지 로딩·옛 고양이·임시 참조 0, 전체 캡처 sweep(ko/en·다크/라이트·768/420)에서 콘솔·HTTP 오류·가로 넘침 0
- 남은 이슈: 래스터 PNG뿐(SVG 없음, 큰 인쇄·초고해상도 확대 한계), 최종 원본 여부 소유자 확인 필요, README 스크린샷 41장은 이전 UI, 아직 1차의 미검증 항목(§6) 유지

## 9. main 통합 (2026-12-12)
- `kali-security-center-ai`의 `main`을 단일 개발 기준선으로 만들었다. AI 개발·디자인 브랜치(`feature/hacknyang-design-system`, AI 커밋 위에 쌓임)에서 임시 브랜치 `integration/ai-design`을 만들고, 공개 master 위에 디자인만 체리픽해 올려 두었던 `main`(`793b78a`: README·스크린샷·STEP 11 기록)을 **병합 커밋으로 합쳤다.** 이력은 재작성하지 않았고 두 브랜치는 보존한다.
- **충돌 해결**: 제품·테스트 코드의 충돌은 없었다(`ksc/`·`tests/`는 디자인 브랜치와 동일). `ksc/app.py`는 AI 세션 객체와 `scope_n`을 모두 유지, `scripts/design_shots.py`는 IP 마스킹 + `/ai` 화면 포함, README·CHANGELOG·PROJECT_STATUS는 두 기록을 합쳐 AI의 실제 상태(당시 기준: 개발 완료·미공개)로 정리, 캡처 이미지는 통합 빌드로 다시 촬영했다. `SHA256SUMS`는 `scripts/make_checksums.sh`로 다시 만들었다.
- **통합 코드 검증**: 자동 테스트 377개 통과(AI 테스트 포함, 비활성화·스킵 없음). 브라우저: 30개 화면 이미지 로딩 문제 0(`<img>` 34, SVG `<image>` 6), AI 탑승 센터 포함 전체 캡처 sweep(ko/en·다크/라이트·1440/420, 프로젝트 있음/없음)에서 콘솔·HTTP 오류와 가로 넘침 0, 키보드 포커스·테마/언어 전환·레일 접기·모바일 메뉴 동작. AI 경계: 로그인 없는 `/ai`는 로그인으로 이동(303), 토큰 없는/잘못된 `/api/mcp`는 401.
- **하지 않은 것**: 실제 AI 세션(구독 사용량 소비)은 시작하지 않았다. AI 세션 동작은 기존 AI 자동 테스트와 이전 실연동 기록(`docs/AI_BOARDING.md`)에 의존한다. STEP 09-A·1.4.2의 보안 검증은 이번 통합 뒤 다시 실행하지 않았다.

## 10. HackNyang KSC Scout UI 개편 (2026-12-15)
화면 계층만 바꿨다. 실행·범위 검증·인증·AI 권한 코드, 포트·데이터 폴더·`run.sh` 옵션은 건드리지 않았다(`ksc/*.py` 변경 0줄).

### 10.1 공통 디자인 체계 패키지
- 출처: `github.com/hacknyang-back/linux-administration-center` 태그 v1.1.0(`ea3142e6`)의 `packages/hacknyang-design-system`. 패키지 `SHA256SUMS` 11개 전부 일치
- **버전 차이**: 패키지 `VERSION`은 1.0.0으로 KSC에 있던 것과 같다(LAC 제품 버전이 1.1.0일 뿐). `hn-tokens.css`의 차이는 주석 한 줄. 최신 쪽(LAC v1.1.0에 실린 파일)으로 맞췄다
- 배치: `ksc/static/hn/`에 패키지 구조 그대로(`css/hn-tokens.css`, `css/hn-components.css`, `css/hn-gauge.css`, `css/hn-fonts.css`, `css/brands/_template.css`·`lac.css`, `js/`, `fonts/README.md`, `VERSION`, `SHA256SUMS`, `README.md`, `INTEGRATION.md`, `LICENSES.md`). 예제 HTML 2개는 넣지 않았다. KSC가 더한 파일은 `css/brands/ksc.css`, `KSC.md`, `LICENSE` 셋뿐이고 테스트가 이를 고정한다
- 화면이 읽는 파일: `css/hn-tokens.css` → `css/brands/ksc.css` → `app.css`(이 순서를 테스트가 확인). 패키지의 컴포넌트 CSS·게이지·테마 JS는 KSC 자체 구현이 있어 읽지 않는다(STEP 11과 같은 결정)
- 글꼴: Pretendard Variable 1.3.9와 JetBrains Mono는 이미 `ksc/static/fonts/`에 있었고 LAC의 파일과 SHA-256이 같다. 루트 `NOTICE`에 적었다

### 10.2 브랜드 색 — Scout 블루
| | 라이트 | 다크 |
|---|---|---|
| `--hn-brand` | `#0b63ce` | `#4da3ff` |
| `--hn-brand-strong` | `#084ead` | `#8cc4ff` |
| `--hn-brand-soft` | `#e4eefc` | `#0d1f38` |
| `--hn-brand-text` | `#0a5cc2` | `#6cb2ff` |

- 기존 KSC 색(남색 레일, 파란 행동색)에서 가져왔다. 이전 브랜드 파일의 청록(`#0a6a91`/`#4cc2e6`, 약 198°)은 제품군의 DAC·TAC 청록과 한눈에 구분되지 않았다
- 제품군 색상(공개 저장소에서 읽은 값): FAC 주황 23° · DFC 호박 40° · PVC 노랑 · LAC 에메랄드 161° · FRC 청록 계열 · DAC 186° · TAC 188° · **KSC 213°** · DBOC 남보라 236° · KAC 보라 260° · MFC 보라 263° · SOC 분홍 326°. 가장 가까운 이웃과 23~25° 떨어져 있다
- 대비: 라이트 브랜드 글자 5.18~6.32:1, 다크 7.81~8.41:1, 기본 버튼 글자 4.5:1 이상(테스트로 고정)
- **알려진 절충**: 213°는 패키지의 정보색 `--hn-info`와 가깝다. 정보 알림은 아이콘과 문구로 구분되고 브랜드색은 행동·링크·활성 표시에만 쓰지만, 색만 보면 비슷하다

### 10.3 바뀐 화면
- 이름: 사이드바 워드마크·로그인·정보·보고서 머리·창 제목을 **HackNyang KSC Scout**로. `/api/version`의 이름, 시작 배너, 보고서 생성기 문자열은 그대로(설치본·연동 호환)
- 브랜드 패널(남색 + Scout 조준경 동심원): Easy Center·도구 탐험·교육센터 머리, 대시보드 시작 안내, 정보, 로그인. 두 테마에서 같은 남색
- 공통 부품: 버튼 34px(작게 28, 크게 42), 입력 34px와 브랜드 초점 링, 선택 띠, 표(옅은 줄·행 강조), 배지 21px, 알림, 카드 머리 띠, 얇은 스크롤 막대, 본문 최대 폭 1520px
- OSINT 카드: 점선 테두리·지구본·"웹 서비스" 상태 / 검증 상태: 신뢰도(테두리형)와 상태(채움형)를 한 쌍으로 / 근거 흐름: 아이콘 마디 타임라인
- HTML 보고서: 요약 표 → 수치 타일, 표는 가로 스크롤 영역, 인쇄 규칙 유지
- Scout 사용 규칙은 그대로(브랜드·안내자 자리만, 화면당 개수 테스트 유지). 교육센터 머리의 Scout 1개는 기존 그대로 브랜드 패널 안으로 옮겼다

### 10.4 검증
- 자동 테스트 468 passed(467 + 1). 바뀐 테스트는 `tests/test_design.py`뿐: 토큰 해시 고정 → 패키지 전체 `SHA256SUMS` 대조, 브랜드 파일 검사 추가, 스타일시트 경로
- 화면 감사(`scripts/ui_audit.py`): 67개 화면 × 12개 조합 = 804회. 변경 전 878건(390px 카드 제목 3px 넘침이 대부분, 보고서 표 넘침) → 변경 후 **0건**(12개 조합 전부, 콘솔·HTTP 오류 0)
- 종단 회귀: `scripts/ui_check.py`를 변경 후 코드의 새 인스턴스에서도 통과(실행 → 조치 → 재검증 → 보고서, 명령 미리보기 == 실행 명령, 콘솔·HTTP 오류 0; Nuclei 단계는 건너뜀)
- 데이터: 변경 전 코드로 `scripts/ui_check.py`를 통과시키며 만든 연습 프로젝트(127.0.0.1의 연습 서버 2개, 작업 19·발견 사항 43, 재검증 1건)를 복사해 전후 양쪽에 같은 데이터로 사용
- 전후 비교: `docs/design/scout-blue/`(화면별로 위 라이트·아래 다크, 왼쪽 변경 전·오른쪽 변경 후, 한국어 1440)

### 10.5 미검증·제한
- 실제 AI 세션은 시작하지 않았다(AI 탑승 센터는 세션 없는 상태만 확인)
- 프로젝트가 없는 빈 인스턴스는 대시보드·프로젝트·취약점·패킷 화면만 눈으로 확인했고 전체 감사 조합은 돌리지 않았다
- Chromium만 확인(Firefox·Safari·실제 휴대폰 미확인). 인쇄(PDF) 결과물은 인쇄 규칙만 유지했고 출력해 보지 않았다
- 보안 검증 도구(Bandit·ZAP 등)는 다시 돌리지 않았다. 앱의 보안 검증 화면은 계속 "검증한 빌드와 다름" 경고를 보여 준다
- 이전 UI의 화면 모음(`docs/design/before|after…`, `docs/ui/`)은 당시 기록으로 그대로 둔다. v1.4.2 시점 증거 화면은 `docs/screenshots/v1.4.2-evidence/`(원본 해시 일치)

