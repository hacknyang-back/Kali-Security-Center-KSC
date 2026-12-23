# DEV_LOG

## 2026-12-05 세션 1
- 환경 확인: Kali 2026.4, Python 3.14, Node 24, sudo 비밀번호 필요, nmap/nuclei/nikto/whatweb/sslscan/tshark/exiftool 설치됨, lynis/trivy/checkov 미설치.
- 스택: FastAPI+Jinja2+vanilla JS+SQLite. 이유: 빌드 단계 없음, 오프라인, 단일 VM, 유지보수 용이.
- 권한 분리: root 브로커를 만들지 않음. Kali nmap 바이너리의 기존 cap_net_raw를 감지해 사용.
- 디자인: UI/UX Pro Max 추천(App shell, 다크 네이비, dense) + 브랜드 색(#83b6ed, #57dfa4). 외부 폰트 없음(오프라인).
- 교육 콘텐츠를 M3 이전에 일부 선행: Nmap 결과의 포트가 바로 학습 카드로 연결되도록.

## 2026-12-23 — v1.6.0 릴리스
- 개선 브랜치(`improvement/hkc-20261222`)를 처음부터 다시 검토해 `main`에 합침. 검토는 개발에 참여하지 않은 AI가 갈래별로 했고, 나온 것은 고치기 전 코드에서 실패하는 시험부터 쓴 뒤 고침.
- 결정: 재검증은 "새 명령이 이전 명령만큼 볼 수 있을 때만". Nikto에 Host 헤더를 고정하면 자기 Host 헤더를 보내는 점검이 가려지므로, 고정하지 않은 실행과는 비교하지 않음(HTTP도).
- 결정: Nikto 2.6.1에서 자기 요청 헤더가 있는 점검은 `Host`가 두 개 나감(실측 24개). 번호 목록을 `webtools.Nikto.TWO_HOSTS`에 두고 자동 재검증에서 뺌. Nikto가 바뀌면 `databases/db_tests`의 마지막 칸(머리글)이 빈 칸이 아닌 점검을 다시 확인.
- 결정: 데이터 폴더는 본인 전용(umask 077, 700). 도구가 만드는 파일도 같다.
- 도구가 없던 컨테이너에서 Nikto 2.6.1과 Nuclei 공식 템플릿은 NixOS 바이너리 캐시에서 받아 확인함.
