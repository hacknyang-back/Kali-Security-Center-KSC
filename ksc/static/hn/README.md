# HackNyang Design System — KSC 적용 기록

| 항목 | 값 |
|---|---|
| 패키지 | `hacknyang-design-system-1.0.0.tar.gz` (검증: `.sha256` 일치, 패키지 내부 `SHA256SUMS` 전부 일치) |
| 패키지 SHA-256 | `ae1fc4e7db0a53fef42f78642652bbd4db848f858fa8c45f689fedc81d120d93` |
| 라이선스 | 코드 Apache-2.0, 글꼴 SIL OFL 1.1 (패키지 `LICENSES.md`) |

## 이 폴더의 파일
- `hn-tokens.css` — 패키지 `css/hn-tokens.css`를 **수정 없이** 복사 (SHA-256 `569b70c1…6725c`, `tests/test_design.py`가 변경을 감지)
- `ksc.css` — KSC 브랜드 파일(청록·파란색 `--hn-brand*`). 패키지 `brands/_template.css` 형식. 상태색(정상·주의·위험)은 건드리지 않음

## 가져오지 않은 것과 이유
- `hn-components.css`, `hn-gauge.*`, `hn-theme.js`: KSC는 자체 클래스(`.card`, `.btn`, `.badge` …)·서버 렌더 테마(쿠키)·시스템 모니터를 이미 가지고 있어, 패키지 INTEGRATION.md §2의 **별칭 연결 방식**으로 통합했다. 컴포넌트 규칙(패널 머리 띠, 4px 배지, 선택 행 막대, 카드 모서리·그림자)은 `app.css`에 KSC 클래스로 구현.
- 글꼴: 패키지의 Pretendard·JetBrains Mono와 KSC가 이미 번들한 파일의 SHA-256이 동일 → 중복 복사하지 않음.

## 업데이트 방법
새 폴더에 풀어 `diff -r` 확인 후 `hn-tokens.css`만 교체하고 `tests/test_design.py`의 해시를 갱신한다. 토큰 이름이 바뀌면(MAJOR) `app.css` 상단의 별칭 블록을 점검한다.
