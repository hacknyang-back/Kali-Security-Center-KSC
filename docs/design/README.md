# HackNyang Design System 통합 · Scout 브랜드 통일 (브랜치 `feature/hacknyang-design-system`)

KSC의 진단·교육 기능은 그대로 두고 **화면 계층만** 바꿨다. 백엔드 실행·범위 검증·인증·감사 로그 코드는 변경하지 않았다(`app.py`는 템플릿 전역 2개, 템플릿 변수 1개 `scope_n`(범위 개수 읽기 전용 COUNT), 파비콘 경로만 수정).

## 1. 적용한 공통 디자인 시스템 파일
`hacknyang-design-system-1.0.0.tar.gz` — SHA-256 일치 확인, 패키지 내부 `SHA256SUMS` 전부 일치. 기록: `ksc/static/hn/README.md`.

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
- 비교 캡처: `docs/design/before|after|before-empty|after-empty/` (각 24장 webp: ko 다크·라이트 1440, 420px, 영어 다크 Easy, 로그인). `scripts/design_shots.py`로 재현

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
- Scout 임시 자산: `docs/brand/PROVENANCE.md`. 인벤토리: `SCOUT_ASSET_INVENTORY.md`

## 7. 남은 디자인 과제
1. 정식 Scout 투명 PNG/SVG(고해상도)를 받아 `scout-temp-*` 교체, 가능하면 정식 교육용 변형(돋보기·방패·칠판·터미널) 수령
2. README 스크린샷 41장을 새 UI로 다시 촬영(Kali 실환경에서)
3. 카드 머리 띠가 없는 카드(제목이 `h2`인 교육 카드 본문 등)를 `card-head`로 정리
4. 표 선택 행은 현재 프로젝트 행에만 적용 — 향후 상세 패널을 가진 목록이 생기면 같은 규칙 사용
