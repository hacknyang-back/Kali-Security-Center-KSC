# Scout 자산 출처 기록 (PROVENANCE)

## 현재 상태: **임시 자산** — 정식 원본 없음

| 파일 | 크기 | 설명 | 상태 |
|---|---|---|---|
| `ksc/static/img/scout/scout-temp-ref.png` | 111×96 (재샘플 없음) | 참고 이미지에서 Scout 머리+조준점만 잘라 투명 배경 처리 | **임시** |
| `scout-temp-64.png` | 64×55 | 위 파일을 축소 | 임시 |
| `scout-temp-32.png` | 32×32 | 위 파일을 축소(파비콘) | 임시 |

- **원본**: `~/ksc-design-input/HackNyang_Suite_Brand_REFERENCE.png` (2048×1168, SHA-256 `9076cdfd…e8bc`)의 하단 "HackNyang Crew" 띠에 있는 Scout (좌표 596,1016–718,1130). `HackNyang_KSC_REFERENCE.png`(717×487, SHA-256 `0bd9966b…dd`)와 대조해 외형(은회색 얼굴, 주황 귀 안쪽, 청록 눈, 오른쪽 청록 조준점)이 같음을 확인.
- **가공**: 자르기, 흰 배경 제거(가장자리에서 이어진 밝은 픽셀만, 가장자리 0.8px 부드럽게), 축소. 색·형태·비율은 변경하지 않았고 다시 그리거나 재해석하지 않았다.
- **이것은 정식 고해상도 원본이 아니다.** 저해상도 참고 이미지의 일부이며 고해상도(HiDPI) 화면에서 약간 흐릴 수 있다. 정식 투명 PNG/SVG를 받으면 `scout-temp-*`를 교체하고 이 문서의 상태를 "정식"으로 바꾼다 — 코드는 `ksc/app.py`의 `SCOUT_IMG` 한 곳(와 파비콘 경로)만 바꾸면 된다.
- 프로젝트 내 정식 원본 검색 결과: 저장소·`~/ksc-design-input`·홈 디렉터리 어디에도 없음(파일명 `*scout*`, `*hacknyang*`, `*mascot*`, `*nyang*` 검색).

## 사용 규칙
- 제품 대표 마스코트는 Scout 하나. 다른 HackNyang 제품 캐릭터(FAC Aegis 붉은 방패, DAC Dock 파란 큐브, LAC Prompt 초록 터미널)는 사용하지 않는다.
- 역할(탐색·보호·원리·실행)은 Scout 얼굴을 바꾸지 않고 **일반 시스템 아이콘**(돋보기·방패·책·터미널)을 옆에 붙여 표현한다(`macros.html`의 `scout()`). 정식 교육용 변형이 없으므로 새로 만들지 않는다.
- 성공·주의·위험·정보 표시는 Scout가 아니라 상태 배지·아이콘(`sev()`/`status()`)을 쓴다.

## 이전 자산(폐기)
`logo.svg`와 `nyang-{detect,guard,hack,learn,ok}.svg` — 1.4 시기 KSC가 자체 제작한 남청색 고양이. 정식 Scout와 얼굴이 달라 제품 화면에서 제거했다(git 이력에 남음). `logo.svg`는 파일 형식 판별 테스트용 예제 파일로 `tests/fixtures/sample-image.svg`에 이동했다.
