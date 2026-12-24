# HackNyang Shared Foundation 적용 기록

v1.7.0부터 KSC의 화면 틀은 HackNyang 제품이 함께 쓰는 **HackNyang Shared Foundation(HSF)**이다. 그전에 쓰던 공통 디자인(HADS 1.0.0, 토큰만 사용)은 저장소에서 뺐다.

| 항목 | 값 |
|---|---|
| 공통 틀 | HSF **1.3.0**, `github.com/hacknyang-back/Shared-Foundation-HSF` 태그 `v1.3.0`의 릴리스 묶음 (SHA-256 확인) |
| 위치 | `ksc/static/hn/` — **고치지 않는다.** `hn-foundation.lock.json`에 파일마다 해시가 있고 `tests/test_design.py`가 매번 견준다 |
| 라이선스 | Apache-2.0 (`ksc/static/hn/LICENSE`, 저장소 루트 `NOTICE`) |
| 글꼴 | 넣지 않았다(`--fonts none`). KSC가 이미 같은 글꼴을 `/static/fonts/`에서 준다 |

## 무엇을 공통 틀이 그리나
- **공통**: 메뉴, 위쪽 막대, 밝기와 디자인 고르기, 상태 줄, 패널, 표, 단추, 배지, 대시보드 맨 위의 판정(`HN.verdict`)
- **KSC**: 진단·교육 화면, 심각도와 확인 단계의 색, 명령 미리보기, 토폴로지, 확인 대화상자, 표의 정렬과 찾기

| 파일 | 하는 일 |
|---|---|
| `ksc/templates/_head.html` | 불러오는 순서: `look.js` → `hn-boot.js` → `hn-foundation.css` → `ksc.brand.css` → `app.css`. 본문 끝에서 `hn-foundation.js` → `app.js`. `hn-boot.js`와 `hn-foundation.js`의 `data-hn-*`는 같아야 한다 |
| `ksc/templates/base.html` | 메뉴, 프로젝트, 범위, 로그아웃을 **서버가 HTML로** 그린다(`data-plain`). 스크립트가 없거나 실패해도 이 목록으로 쓸 수 있다 |
| `ksc/static/app.js` `shell()` | 그 목록을 읽어 `HN.createShell`에 넘기고 목록을 치운다. 메뉴의 원본은 지금도 `app.py`의 `NAV` 하나다 |
| `ksc/static/ksc.brand.css` | 브랜드 색 다섯 칸 |
| `ksc/static/app.css` | KSC 변수를 `--hn-*`의 별칭으로 잇고, KSC만의 부품을 그린다 |
| `ksc/static/skins/arena.css`, `dense.css` | 아레나와 한 화면에서 KSC 부품의 모양과 대시보드 배치 |
| `ksc/static/look.js` | 예전에 쿠키로 저장한 밝기와 좁은 메뉴를 한 번 옮겨 온다 |

## 디자인 네 가지
위쪽 막대의 화면 모양 단추에서 고른다. 고르지 않으면 클래식이다. 고른 값은 그 브라우저의 `ksc.design`, `ksc.theme`, `ksc.nav`에 남는다.

| 디자인 | 성격 |
|---|---|
| 클래식 | 기본. 옅은 바탕 위의 카드 |
| 엠버 | 좁은 메뉴와 둥근 판 |
| 아레나 | 깎인 모서리, 큰 숫자, 어두운 지도. 게임 화면처럼 읽힌다 |
| 한 화면 | 1181px 이상에서 대시보드 전체가 창 하나에 들어간다. 긴 목록은 칸 안에서 넘긴다 |

고른 디자인의 CSS만 내려받는다(HSF의 것 다음에 KSC의 것). 규칙은 모두 `:root[data-skin="…"]`로 시작하므로 고르지 않은 사람의 화면은 바뀌지 않는다.

**어느 디자인에서도 지키는 것**: 점검 범위 개수(위쪽 막대), 소유·승인 확인, AI 동의, 실행 중 표시, 중지 단추를 접거나 흐리게 하지 않는다. 판정은 점검한 적이 없는 프로젝트를 "정상"이라고 하지 않는다.

## 속도와 보안
- 화면 파일은 압축해서 준다. **페이지(HTML)는 압축하지 않는다**: CSRF 토큰이 들어 있어 압축하면 길이로 짐작할 수 있다(BREACH)
- CSP는 그대로다. 스크립트와 스타일은 모두 이 서버의 파일이고 인라인 스크립트가 없다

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
- 대비는 HSF의 `tools/check_contrast.py`가 네 디자인의 밝고 어두운 화면에서 모두 통과했다. 시험(`tests/test_design.py`)도 두 틀의 바탕마다 4.5:1을 확인한다.
- 알려진 절충: 정보색 `--hn-info`("낮음" 심각도)와 색조가 가깝다. 상태는 언제나 점·글자와 함께 표시하고, 브랜드색은 상태를 나타내는 데 쓰지 않는다.

## 업데이트 방법
1. HSF의 새 릴리스 묶음을 받아 체크섬을 확인하고 저장소 밖에 푼다
2. `python3 -I <푼 폴더>/tools/vendor.py ksc/static/hn --fonts none`
3. `python3 -I <푼 폴더>/tools/check_contrast.py ksc/static/ksc.brand.css`
4. `tests/test_design.py`의 버전을 고치고 `pytest tests/test_design.py tests/test_ui.py`, `scripts/ui_audit.py`
5. `scripts/make_checksums.sh`로 `SHA256SUMS`를 다시 만든다
