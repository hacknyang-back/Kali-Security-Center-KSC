# Scout 자산 출처 기록 (PROVENANCE)

## 현재 상태 (2026-12-12 후속 정리): 고해상도 파일로 교체 완료

| 파일 | 크기 | 용도 |
|---|---|---|
| `ksc/static/img/scout/scout-ksc-master.png` | 1250×1164 | 기준 사본(여백만 잘라냄, 픽셀 무변경). 앞으로 모든 크기는 이 파일에서 만든다 |
| `scout-ksc-512.png` | 512×477 | 히어로(Easy Center·도구 탐험·교육센터·시작 카드)·정보 화면·로그인·빈 상태 |
| `scout-ksc-128.png` | 128×119 | 사이드바 브랜드, 다이어그램 노드(KSC 스캐너) |
| `scout-ksc-64.png`, `scout-ksc-32.png` | 64/32 정사각 | 파비콘(`/favicon.ico`는 32) |

- **원본**: `/home/kali/ksc-design-input/HackNyang_KSC_real_REFERENCE.png` — 1312×1199, RGBA(투명 배경), SHA-256 `6cebbb5cd7219082fa78a13f21655d308b89d1dacb80eb5713bcfe937678ae9f`. 사용자가 "고해상도 정식 대체용 파일"로 전달한 것이다.
- **가공**: 투명 여백 잘라내기(`master`), 축소(LANCZOS). 색·형태·비율 변경, 다시 그리기, 배경 제거 없음. 외형 확인: 은회색 얼굴, 주황 귀 안쪽, 청록 눈, 오른쪽 청록 조준점.
- **이전 임시 자산(`scout-temp-*`, 111×96 크롭)은 모두 삭제**했고 코드·템플릿·CSS·문서에서 참조가 남아 있지 않다(`tests/test_design.py`가 파일 부재를 확인).
- **남은 한계**: 파일이 래스터 PNG뿐이다(SVG·교육용 변형 없음). 이 파일을 제품 소유자가 확정한 최종 정식 원본으로 확인받았는지는 기록에 없다 — 최종본이 따로 있으면 `scout-ksc-master.png`만 교체하고 나머지 크기를 다시 만들면 된다(코드는 `ksc/app.py`의 `SCOUT_IMG`/`SCOUT_IMG_SM`과 파비콘 경로).

## 사용 규칙 (브랜드 캐릭터 ≠ 기능 아이콘)
- 제품 대표 마스코트는 Scout 하나. 다른 HackNyang 제품 자산(FAC Aegis 붉은 방패, DAC Dock 파란 큐브, LAC Prompt 초록 터미널)은 쓰지 않는다.
- **Scout는 브랜드 또는 제품 안내자 역할일 때만** 쓴다 — 사이드바·로그인·정보·보고서 머리·파비콘, 안내 화면당 큰 히어로 1개, 페이지의 주 빈 상태, "KSC"라고 표시된 다이어그램 노드. 반복되는 카드·타일·목록·단계 머리에는 쓰지 않는다(그런 곳은 `icon()`/`role_ic()` 기능 아이콘).
- 성공·주의·위험·정보 표시는 캐릭터가 아니라 상태 배지·아이콘(`sev()`/`status()`, 체크 아이콘). 정식 변형이 없으므로 Scout 변형을 만들지 않는다.

## 폐기된 이전 자산
`logo.svg`와 `nyang-{detect,guard,hack,learn,ok}.svg`(1.4 시기 KSC 자체 남청색 고양이)와 임시 크롭은 제품 화면에서 제거. `logo.svg`는 파일 형식 판별 테스트용으로 `tests/fixtures/sample-image.svg`에 보관(제품 미사용).
