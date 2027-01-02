# 스카우트 교실 후보 검증

## 단원별 기록

아래 명령 검산은 기존 기록 110개 중 각 단원에서 이번에 실행한 예제 수입니다. 분모에 의도된 실패와 퀴즈 정답 확인을 포함했습니다. 19단원은 과제 화면과 보고서를 검증합니다. [기존 콘텐츠 연결표](CONTENT_MAPPING.md)에서 88개 카드와 11개 Easy Center 연결을 확인할 수 있습니다.

| 단원 | 학생이 남길 근거 | 실행 일치 | 미설치 | 실행 제외 |
| --- | --- | ---: | ---: | ---: |
| [01. 정보보안이란 무엇인가?](../../ksc/content/academy/ch01.json) | 무결성과 서비스 응답을 각각 관측하고 첫 판정을 기록합니다. | 6 | 0 | 0 |
| [02. 정보보안 기술의 발전](../../ksc/content/academy/ch02.json) | 한 로그에 보이지 않는 사건의 다른 기록을 찾습니다. | 2 | 0 | 0 |
| [03. 자산·위협·취약점·위험](../../ksc/content/academy/ch03.json) | 리스닝 주소와 SSH 설정에서 노출 범위를 읽습니다. | 4 | 0 | 0 |
| [04. 네트워크 보안의 원리](../../ksc/content/academy/ch04.json) | 패킷과 라우팅 출력에서 관측 경계를 찾습니다. | 4 | 0 | 2 |
| [05. 인증과 접근 통제](../../ksc/content/academy/ch05.json) | 기존 자료에서 사용자의 신원과 리소스 권한을 나누어 설명합니다. | 0 | 0 | 4 |
| [06. 암호학과 데이터 보호](../../ksc/content/academy/ch06.json) | 일치 확인, 인코딩, 암호화의 목적을 구별합니다. | 14 | 0 | 0 |
| [07. 보안 점검의 종류와 수행 절차](../../ksc/content/academy/ch07.json) | 허용 범위 밖에 대한 판단을 보류하는 이유를 설명합니다. | 1 | 0 | 1 |
| [08. 자산 탐색과 공격 표면 분석](../../ksc/content/academy/ch08.json) | 기존 포트 관측의 의미와 확인하지 않은 범위를 적습니다. | 0 | 0 | 4 |
| [09. 취약점 분류와 국제 보안 표준](../../ksc/content/academy/ch09.json) | 공개 분류와 실제 자산 위험의 근거를 구분합니다. | 0 | 0 | 1 |
| [10. 보안 검사 기술과 도구 선택](../../ksc/content/academy/ch10.json) | 검사 종류별 입력과 미실시 사유를 적습니다. | 0 | 3 | 3 |
| [11. 보안 검사 결과와 증거의 신뢰성](../../ksc/content/academy/ch11.json) | 동등한 조건과 정상 기능 여부를 확인하고 여섯 상황을 비교합니다. | 1 | 0 | 2 |
| [12. 웹 애플리케이션 보안](../../ksc/content/academy/ch12.json) | 기존 웹 결과의 응답과 나머지 가설을 구별합니다. | 1 | 0 | 14 |
| [13. Linux·Windows 시스템 보안](../../ksc/content/academy/ch13.json) | 파일 권한, 서비스 설정, 로그가 말하는 범위를 비교합니다. | 10 | 0 | 0 |
| [14. Active Directory 보안](../../ksc/content/academy/ch14.json) | 권한 관계가 달라지기 전후를 그래프에서 확인합니다. | 4 | 0 | 0 |
| [15. 컨테이너·클라우드 보안](../../ksc/content/academy/ch15.json) | 격리 관측과 정책 검사 결과를 구별합니다. | 6 | 0 | 4 |
| [16. 패킷 분석과 위협 탐지](../../ksc/content/academy/ch16.json) | 합성 경보와 캡처를 읽고 다음 확인을 고릅니다. | 5 | 1 | 1 |
| [17. OSINT·무선·모바일 보안](../../ksc/content/academy/ch17.json) | 메타데이터가 제거되기 전후의 차이를 설명합니다. | 5 | 0 | 0 |
| [18. 디지털 포렌식](../../ksc/content/academy/ch18.json) | 원본과 사본의 무결성, 파일 종류, 시간을 구분합니다. | 7 | 0 | 0 |
| [19. 종합 프로젝트: 기업 인프라와 자체 개발 소프트웨어 보안 검증](../../ksc/content/academy/ch19.json) | 근거 두 가지와 반대 가설로 판단을 발표합니다. | 0 | 0 | 0 |

## 이전 기록과 이번 관측

- **이전 Academy 기록** · 110개 중 정상 98개, 예상 실패 6개, 정답 2개, 미실시 4개. 이전 전체 pytest 978건과 후속 50건은 당시의 근거입니다. [기존 검증 기록](../../VERIFICATION.md)
- **이번 명령 검산** · Kali VMware의 네트워크 격리 환경에서 정상 64개, 예상 실패 5개, 정답 1개가 일치했습니다. 미설치 4개와 실행 제외 36개는 합격 수에 포함하지 않았습니다. 수정된 SSH 예제 2개와 합성 EVE 가져오기가 실행 항목에 포함됩니다.
- **미설치** · Bandit, Gitleaks, ClamAV, Suricata. 합성 EVE 가져오기는 앱의 파일 해석을 검증합니다.
- **제외** · 능동 스캔·취약점 재현·실환경 시스템 파일을 사용하는 예제와 기존 Trivy 캐시에 의존하는 예제. 이전 자료와 이전 이력은 보존했습니다.

### 실행 제외 항목

- 과거 예제 ID · `04-fw-open`, `04-fw-drop`, `05-nologin`, `05-own`, `05-other`, `05-dac-denied`, `07-scope`, `08-states`, `08-hosts`, `08-inside`, `08-outside`, `09-kb`, `10-sca`, `10-sca-fixed`, `10-config`, `11-ksc`, `11-banner`, `12-sqli-weak`, `12-sqli-fixed`, `12-xss-weak`, `12-xss-fixed`, `12-idor-weak`, `12-idor-fixed`, `12-path-weak`, `12-path-fixed`, `12-csrf-weak`, `12-csrf-fixed`, `12-cookie-weak`, `12-cookie-fixed`, `12-error-weak`, `12-error-fixed`, `15-pod-bad`, `15-pod-ok`, `15-sbom`, `15-trivy`, `16-sweep`.
- 자동 회귀 · `tests/test_academy_lab.py`, `test_cli_process_sees_only_its_own_program_state_and_folder`, `test_10_the_ai_program_does_not_see_its_neighbours`.

## 원문 재대조

- 2027-01-02 · 06단원의 TLS 1.3 참조에서 RFC 9846이 RFC 8446을 대체한다는 내용을 확인했습니다. [RFC Editor](https://www.rfc-editor.org/info/rfc9846/)
- 2027-01-02 · 07·11단원에서 시험 기법의 경계와 완화 권고를 구분하는 설명을 확인했습니다. 정상 응답 문구 일치 요건은 수업에서 사용하는 확인 기준입니다. [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)
- 2027-01-02 · 11단원에서 curl의 응답 코드와 응답 본문을 별개로 확인했습니다. [curl 설명서](https://curl.se/docs/manpage.html#-w)
- 2027-01-02 · 12단원의 상위 웹 위험 분류에서 2025판 항목을 확인했습니다. [OWASP Top 10:2025](https://top10.owasp.org/2025/)
- 2027-01-02 · 16단원 EVE 자료의 공통 필드와 alert 이벤트 구조를 확인했습니다. [Suricata EVE JSON 문서](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html)

- 2027-01-02 · 13단원 실패 횟수 제한에서 NIST의 100회는 해당 조건의 상한이며, 정책은 더 낮은 한도를 정할 수 있음을 확인했습니다. [NIST SP 800-63B-4 §3.2.2](https://pages.nist.gov/800-63-4/sp800-63b.html#rate-limiting-throttling)
- 2027-01-02 · 14단원 NTLM 호환성 범위와 AD에서 Kerberos를 우선하는 설명을 확인했습니다. [Microsoft NTLM 개요](https://learn.microsoft.com/en-us/windows-server/security/kerberos/ntlm-overview)
- 2027-01-02 · 10단원 ClamScan의 시그니처 로딩과 파일 크기 제한을 확인했습니다. 해당 도구의 실제 실행은 미실시 상태입니다. [ClamAV Scanning](https://docs.clamav.net/manual/Usage/Scanning.html#clamscan)

Lynis, Trivy, Suricata, Kismet 카드의 이전 계획 문구를 현재 앱 동작에 맞춰 고쳤습니다. 실제 실행과 가져오기를 분리하고, Kismet의 하드웨어 요건을 Linux Wi-Fi 환경으로 제한했습니다. [Lynis](https://cisofy.com/documentation/lynis/) · [Trivy](https://trivy.dev/docs/latest/target/container_image/) · [Kismet](https://www.kismetwireless.net/docs/readme/datasources/wifi-linux/)

이 재대조는 위 항목에 한정됩니다. 이전에 확인한 문서는 [교육 콘텐츠 검증 기록](EDUCATION_VERIFICATION.md)에서 확인할 수 있습니다.

## 브라우저

- Kali VMware 일반 사용자, 네트워크 격리, Chromium 156. 한국어 1366×768 및 영어 1920×1080에서 01–19단원을 이동하고 저장했습니다. 11단원 오답 후 재도전, 예측 초안 새로고침, 강의 보기, 19단원 보고서 재열람을 확인했습니다. 심각 콘솔 오류 0건.
- 학생 보고서 PDF 두 개를 확인했습니다. 각각 A4 한 페이지입니다. 물리 프린터나 프로젝터는 시험하지 않았습니다.
- 11단원의 정상 기능 확인은 Kali curl 실제 요청과 비식별 스캐너 결과를 함께 쓴 시험입니다. 스캐너 결과 파일은 합성입니다. HTTP 503과 HTTP 200 오류 문구는 판정을 유보했고, 사전 문구가 일치한 HTTP 200에서만 같은 조건의 재검증이 가능했습니다.

## 같은 VM의 기동 및 자료 이전 비교

일반 사용자와 동일한 Python 환경으로 v1.7.2, Academy 시작점, 교실 후보를 번갈아 세 번 실행했습니다. 로그인 이후의 HTTP 응답을 측정했습니다. 설치 또는 브라우저 조작 가능 시각과는 별도의 표입니다. 시간은 ms이고 표본 3회의 p95는 최댓값과 같습니다.

| 기준 | 기동 중앙값 / 최대 | 첫 화면 중앙값 / 최대 | 결과 목록 중앙값 / 최대 | 결과 상세 중앙값 / 최대 | 보고서 목록 중앙값 / 최대 | RSS 중앙값 MiB / FD 중앙값 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| v1.7.2 | 907.7 / 1077.6 | 2051.9 / 2137.3 | 17.2 / 22.7 | 45.5 / 51.3 | 13.4 / 20.0 | 105.1 / 14 |
| Academy 시작점 | 1011.7 / 1053.1 | 2053.6 / 2087.5 | 15.0 / 34.1 | 40.1 / 79.9 | 16.3 / 17.5 | 105.2 / 14 |
| 교실 후보 | 892.6 / 1096.1 | 2055.7 / 2072.6 | 13.9 / 20.3 | 52.2 / 67.5 | 14.6 / 15.9 | 105.7 / 14 |

v1.7.2가 만든 합성 자료의 프로젝트, 작업, 발견, 발견 이력, 첨부, 범위 각 1건을 행 값과 관계까지 비교했습니다. 첨부 파일은 SQLite 기록의 SHA-256과 일치했습니다. 데이터 사본에는 그 사본의 첨부 경로를 사용했습니다.

교실 후보의 과정 목록, 11단원, 19단원 응답 표본은 각각 11.4/10.2/11.1 ms, 106.4/81.7/83.3 ms, 13.9/9.6/12.6 ms입니다. 브라우저 메모리, 대량 자료 부하, 네트워크 지연이 반영되지 않은 소표본입니다.

## 재현 명령

Firefox ESR에서도 01단원, 11단원 강의 보기, 19단원 저장과 보고서 열기를 확인했습니다. WebKit, 전체 디자인 화면 감사, 확대 및 실물 인쇄는 별도 범위입니다.

루프백 전용 환경에서 Selenium과 시스템 Chromium 및 ChromeDriver로 반복 시험을 실행합니다. 비교 대상 작업은 비식별 합성 데이터입니다.

```bash
SCOUT_DURATION=3600 SCOUT_CYCLES=100 bwrap --unshare-net --dev-bind / / -- python3 scripts/classroom_check.py
```

정식 발행 판정에는 연속 수업 실측 결과, 전체 화면 감사 결과, 독립 보안 검토, 발행본 재다운로드 검증이 남아 있습니다.

## 저장과 복구 추가 확인

- 100회 점검은 256.86초에 도달했습니다. 매 회 합성 결과 두 개를 비교하고 11단원과 작업을 왕복한 뒤 학생 보고서를 저장하고 열었습니다. 100회 시점에 기존 작업 2개와 학습 기록 2개가 남았고 중복 추가가 없었습니다. 60분 판정은 별도로 기록합니다.
- 시험용 비호환 DB를 새 디렉터리에 두었을 때 앱이 시작을 거절했습니다. SQLite 백업을 다른 깨끗한 경로에 복원하여 이전 세션이 끝났는지 확인했습니다. 다시 로그인해 저장한 19단원 보고서를 열고 정상 종료했습니다.
- 공개 후보 소스 `84e3b14543074f63db22820d7560591c68f10774`를 GitHub에서 새로 내려받아 압축을 푼 뒤 608개 파일의 SHA-256을 대조했습니다. 압축본 SHA-256은 `83280ef302228bc43418f9fbcca9e04a4abe568a01af3b8cd6d233b743abf7ee`입니다. 이 기록은 태그와 Release 배포의 검증 수치에 포함하지 않습니다.
