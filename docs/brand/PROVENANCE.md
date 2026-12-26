# Scout 자산 출처 기록 (PROVENANCE)

## 현재 상태 (2026-12-26): 홈페이지 카드의 냥이 그림

| 파일 | 크기 | 용도 | SHA-256 |
|---|---|---|---|
| `docs/brand/scout-card.webp` | 300×300 | 원본. 고치지 않는다 | `2838d3e109f7c2555e4f8d29915e88fa66c93b035e51fd043a18e194b03d6c53` |
| `ksc/static/img/scout/scout-352.png` | 352×352 | 히어로(Easy Center·도구 탐험·교육센터·시작 카드)·정보 화면·로그인·빈 상태·보고서 머리 | `c52af4e068d276785523c5309b4ad581bc17edd1bb8f43a6ec77c61ed3e6847b` |
| `ksc/static/img/scout/scout-176.png` | 176×176 | 사이드바 브랜드, 다이어그램 노드(KSC 스캐너) | `8f725be95bbb83bf84129297d9e5c4e6bc059839e13c837f8c8f7842cc16bd69` |
| `ksc/static/img/scout/scout-32.png` | 32×32 | 브라우저 탭 아이콘(`/favicon.ico`도 같음) | `b00e50f6283e2eaa6417d70dcc697a522f551765a2650b6a5f177f869e1f8dd4` |

- **원본**: HackNyang 홈페이지의 Scout 카드 그림, `https://hacknyang-back.github.io/img/face/scout.webp`(2026-12-26에 받음).
- **만드는 법**: `python3 scripts/brand_crop.py`(Pillow 필요, KSC의 실행에는 필요 없음). 홈페이지와 같은 굵기의 파란 테두리(`#1e9bff`)와 갈색 바깥선을 두른 원. 배경·몸·소품은 카드 그대로이고 다시 그리지 않는다. 32px 탭 아이콘만 머리를 가까이 잡는다(`FACE`).
- **문서의 화면 사진**: `docs/screenshots/`의 `ksc-*`·`scout-*`·`design-*`는 2026-12-26에 **마스코트 자리만** 새 그림으로 바꿔 넣었다(다시 찍은 것이 아니다). 배너는 `scripts/readme_shots.py`의 배너 부분으로 다시 만들었다. 지난 판의 증거 사진(`v1.4.2-evidence/`, `docs/design/`, `docs/ui/`)은 그대로다.
- **남은 한계**: 래스터 그림뿐이고(SVG·교육용 변형 없음) 원본이 300px이라 그보다 크게 쓰면 흐리다.

## 사용 규칙 (브랜드 캐릭터 ≠ 기능 아이콘)
- 제품 대표 마스코트는 Scout 하나. 다른 HackNyang 제품 자산(FAC Aegis 붉은 방패, DAC Dock 파란 큐브, LAC Prompt 초록 터미널)은 쓰지 않는다.
- **Scout는 브랜드 또는 제품 안내자 역할일 때만** 쓴다 — 사이드바·로그인·정보·보고서 머리·파비콘, 안내 화면당 큰 히어로 1개, 페이지의 주 빈 상태, "KSC"라고 표시된 다이어그램 노드. 반복되는 카드·타일·목록·단계 머리에는 쓰지 않는다(그런 곳은 `icon()`/`role_ic()` 기능 아이콘).
- 성공·주의·위험·정보 표시는 캐릭터가 아니라 상태 배지·아이콘(`sev()`/`status()`, 체크 아이콘). 정식 변형이 없으므로 Scout 변형을 만들지 않는다.

## 폐기된 이전 자산
- **로봇 냥이**(`scout-ksc-{master,512,128,64,32}.png`, 2026-12-12~v1.7.0): `HackNyang_KSC_real_REFERENCE.png`(1312×1199, SHA-256 `6cebbb5cd7219082fa78a13f21655d308b89d1dacb80eb5713bcfe937678ae9f`)에서 만든 것. v1.7.1에서 지웠고 git 기록에 남아 있다.
- `logo.svg`와 `nyang-{detect,guard,hack,learn,ok}.svg`(1.4 시기 KSC 자체 남청색 고양이)와 임시 크롭은 제품 화면에서 제거. `logo.svg`는 파일 형식 판별 테스트용으로 `tests/fixtures/sample-image.svg`에 보관(제품 미사용).
