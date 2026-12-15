# HackNyang Design System — KSC 적용 기록

이 폴더는 공통 디자인 시스템 패키지(HADS)를 **원본 그대로** 담고, KSC가 소유한 파일은 아래 두 개뿐이다.

| 항목 | 값 |
|---|---|
| 패키지 | `hacknyang-design-system` **1.0.0** (`VERSION`) |
| 출처 | `github.com/hacknyang-back/linux-administration-center` 태그 **v1.1.0** (커밋 `ea3142e6`), `packages/hacknyang-design-system/` |
| 무결성 | 패키지의 `SHA256SUMS`와 이 폴더의 파일이 모두 일치 — `tests/test_design.py`가 매번 확인 |
| 라이선스 | 코드 Apache-2.0(`LICENSE`), 글꼴 SIL OFL 1.1 (`LICENSES.md`, 저장소 루트 `NOTICE`) |

## 폴더 구성
- 패키지 원본(수정 금지): `VERSION`, `SHA256SUMS`, `README.md`, `INTEGRATION.md`, `LICENSES.md`, `css/hn-tokens.css`, `css/hn-components.css`,
  `css/hn-gauge.css`, `css/hn-fonts.css`, `css/brands/_template.css`, `css/brands/lac.css`, `js/hn-gauge.js`, `js/hn-theme.js`, `fonts/README.md`
- 넣지 않은 것: `examples/*.html`(가짜 샘플 숫자가 든 참고 화면 — KSC는 제품 화면에 샘플을 섞지 않는다)
- KSC 소유: `css/brands/ksc.css`(브랜드 색 5칸), `KSC.md`(이 문서), `LICENSE`(LAC 저장소의 Apache-2.0 전문 사본)

## KSC가 실제로 불러오는 파일
1. `css/hn-tokens.css` — 바탕·글자·선·그림자·상태색·간격·모서리·글꼴 이름 (`base.html`, `login.html`, `report.html`)
2. `css/brands/ksc.css` — Scout 블루
3. `/static/app.css` — KSC의 기존 클래스 이름을 `--hn-*` 토큰의 **별칭**으로 연결(패키지 `INTEGRATION.md` §2의 2단계)하고, 컴포넌트 규칙
   (패널 머리 띠, 32px 컨트롤, 4px 칩, 선택 행 막대, 6/10/12px 모서리)을 KSC 클래스로 구현

불러오지 않는 것과 이유: `hn-components.css`(`.hn-*` 전용 셸 — KSC는 자체 셸·서버 렌더 화면이 있어 별칭 방식 사용), `hn-gauge.*`(KSC 시스템 모니터는
자체 구현), `hn-theme.js`(KSC는 테마를 쿠키로 서버에서 렌더), `hn-fonts.css`(같은 글꼴 파일을 `/static/fonts/`에서 직접 선언 — 패키지 `INTEGRATION.md` §3 허용).
글꼴 파일(Pretendard Variable, JetBrains Mono 2종)은 LAC `lac/static/vendor/fonts/`와 SHA-256이 같다.

## 브랜드: Scout 블루
제품군 12개의 색을 놓고 정했다(2026-12-15, 각 저장소의 공개 코드에서 읽은 값).

| 제품 | 색 | 색상각 |
|---|---|---|
| FAC | 주황 `#F08A4B` | 23° |
| DFC | 호박 `#F2B233` | 40° |
| PVC | 노랑(마스코트) | 약 50° |
| LAC | 에메랄드 `#059669` | 161° |
| FRC | 청록(마스코트) | 약 175° |
| DAC | 시안 `#0CBBCE` | 186° |
| TAC | 시안 `#22d3ee` | 188° |
| **KSC** | **Scout 블루 `#0b63ce` / 다크 `#4da3ff`** | **213°** |
| DBOC | 인디고 `#4a52c9` | 236° |
| KAC | 바이올렛 `#6B35D6` | 260° |
| MFC | 보라 `#6d28d9` | 263° |
| SOC | 분홍 `#e6218f` | 326° |

- 이전 값(`#0a6a91` 197° / 다크 `#4cc2e6` 194°)은 DAC·TAC·FRC의 시안 무리와 붙어 있었다. KSC의 기존 색(남청색 레일 218°, Scout 청록-파랑) 계열 안에서
  비어 있는 자리는 시안과 인디고 사이뿐이라 213°로 옮겼다. 남청색 레일은 두 테마 공통으로 유지한다.
- 대비(글자용 `--hn-brand-text`): 라이트 `#0a5cc2` — 페이지 5.18 / 패널 5.87 / 흰색 6.32, 다크 `#6cb2ff` — 패널 8.41 / 컨트롤 바탕 7.81. 주 버튼: 흰 글자 on `#0b63ce` 5.69, 다크는 남색 글자 on `#4da3ff` 7.28.
- 알려진 절충: 정보색 `--hn-info`(221°, "낮음" 심각도)와 색조가 가깝다. 상태는 언제나 점·글자와 함께 표시하고, 브랜드색은 상태를 나타내는 데 쓰지 않는다.

## 업데이트 방법
새 폴더에 패키지를 풀어 `diff -r`로 확인한 뒤 원본 파일만 교체한다(이 폴더의 KSC 소유 파일 3개는 그대로). `SHA256SUMS`가 함께 바뀌므로 테스트가
어긋남을 잡는다. 토큰 이름이 바뀌면(MAJOR) `app.css` 상단의 별칭 블록을 점검한다.
