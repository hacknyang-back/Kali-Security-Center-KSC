<div align="center">

**KSC 공식 저장소, 최신 정식 버전 v1.5.0**<br>
<sub>이전 버전: v1.4.2 (AI 이전, 비공개 저장소 `kali-security-center`)</sub>

<img src="docs/screenshots/scout-banner.webp" alt="HackNyang KSC Scout — Kali Security Center" width="100%">

# HackNyang KSC Scout

**Kali Security Center** · 마스코트 **Scout** · Kali Linux 보안 진단 및 실습 교육 플랫폼<br>
<sub>Run real security tools on authorized targets, and learn what they do.</sub>

![Kali Linux](https://img.shields.io/badge/Kali_Linux-557C94?logo=kalilinux&logoColor=white)
![Python](https://img.shields.io/badge/Python-FastAPI-3776AB?logo=python&logoColor=white)
![Web UI](https://img.shields.io/badge/UI-Web-2ea44f)
![Port 8001](https://img.shields.io/badge/Port-8001-blue)
![Language](https://img.shields.io/badge/%ED%95%9C%EA%B5%AD%EC%96%B4-English-8957e5)
![Education](https://img.shields.io/badge/%EC%8B%A4%EC%8A%B5%C2%B7%EA%B5%90%EC%9C%A1-HackNyang-f59e0b)
![Version](https://img.shields.io/badge/version-v1.5.0-2ea44f)
![Previous version](https://img.shields.io/badge/previous-v1.4.2-8b949e)

[빠른 시작](#빠른-시작) · [핵심 기능](#핵심-기능) · [화면 둘러보기](#화면-둘러보기) · [Easy Center](#easy-center--안내를-따라-하는-실습) · [승인 범위](#프로젝트승인-범위-기반-보안-구조) · [Security & Trust](#security-assurance--trust-center) · [AI 탑승](#ai-agent-boarding) · [개발 진행도](#개발-진행도) · [설치](#빠른-시작) · [문서](#문서)

</div>

---

**HackNyang KSC Scout**(Kali Security Center, 마스코트 Scout)는 **허가된 대상**을 점검하고, 결과의 의미와 조치 방법까지 익히는 로컬 웹 콘솔입니다. 실행 전에 실제 명령어와 옵션 설명을 보여 주고, 발견 사항을 조치·재검증·보고서로 이어 줍니다. KSC 자체가 하나의 살아 있는 정보보안 교재를 목표로 합니다.

> **이 저장소(`kali-security-center-ai`)는 KSC의 공식 저장소이고, 최신 정식 버전은 v1.5.0입니다.** 이전 버전 v1.4.2(AI 이전)는 별도 저장소 `kali-security-center`에 있습니다. v1.5.0에는 v1.4.2의 모든 기능에 **AI Agent Boarding**, HackNyang Design System 1.0.0, 고해상도 Scout, 재검증 결함 수정 · OSINT 웹 서비스 8종 · 검증 상태 라벨·검사 범위 · 근거 흐름 · Scout 블루 UI 개편이 함께 들어 있습니다. **이 버전의 보안 검증은 일부만 했습니다** — [검증 범위](#이번-버전의-검증-범위-v150-2026-12-16)와 NOT TESTED 항목을 먼저 확인하세요.

> **개발 중인 개선 (2026-12-22, 릴리스 전)** · 브랜치 `improvement/hkc-20261222`에서 제외 대상·프로젝트 격리·안정성·결과 정확성을 개선했습니다. 자동 테스트 **655개 통과, 기존 실패 4개**(VM 환경 때문), 독립 검토 4회에서 나온 필수 수정은 모두 반영했습니다. **실제 Kali 도구로는 아직 검증하지 않았으므로(NOT TESTED)** 정식 버전은 그대로 v1.5.0입니다. → [진행 중인 개선](#진행-중인-개선-2026-12-22-릴리스-전) · [개선 결과](docs/verification/IMPROVEMENT_2026-12-22.md)

<a href="docs/screenshots/ksc-dashboard.webp"><img src="docs/screenshots/ksc-dashboard.webp" alt="KSC 대시보드 — Kali 시스템 상태와 Scout 시작 안내" width="100%"></a>

<sub>Kali Linux에서 실행한 최신 대시보드(프로젝트가 없는 빈 상태 그대로). 호스트의 사설 IP는 가렸습니다.</sub>

## 핵심 기능

| | 기능 | 할 수 있는 일 |
| --- | --- | --- |
| 🧭 | **Easy Center** | 11개 시나리오, 48단계의 안내형 실습. 진행 상황은 프로젝트별로 저장됩니다. |
| 🛡️ | **진단 → 조치 → 보고** | 범위 검증, 명령어 미리보기, 발견 사항 정리, 재검증, HTML·Markdown·JSON·CSV 보고서 |
| 📚 | **Learning Center** | 학습 카드 88종, 퀴즈, 단계별 그림, CVE·CWE·CVSS·OWASP 지식 DB |
| 🧰 | **Tool Discovery** | 도구 96개 검색·필터, 10쌍 비교, 설치 상태 감지. OSINT 웹 서비스 8종(urlscan.io·Netlas·Epieos·WhatsMyName·Forensically·Blacklight·GrayHatWarfare·Overpass Turbo)은 **링크와 학습 자료만** 제공하며 KSC가 실행하거나 조회하지 않습니다 |
| 🔁 | **재검증 신뢰성 · 근거 흐름** | 끝까지 성공했고 원래 탐지 범위를 포함하는 재검사만 "재검증: 재현 안 됨"으로 바꿉니다. 실패·범위가 다른 재검사는 "판단 보류"로 남깁니다. 발견 사항마다 탐지 신뢰도와 상태를 따로 표시하고, 근거 흐름(대상 → 최초 탐지 작업·명령 → 기록된 근거 → 상태 변경 → 재검사)은 저장된 기록만 보여 줍니다. 대시보드·보고서에는 실행 기록으로 만든 검사 범위(coverage)가 들어갑니다 |
| 🤖 | **AI 탑승 센터** | 이 컴퓨터에 설치·로그인된 Claude Code 또는 Codex를 분석가로 태웁니다. AI는 실제 관측 데이터를 읽고 진단을 **제안**만 하며, 실행은 사람이 승인할 때만 일어납니다. AI 세션이 없으면 사용자 모드로 기존과 똑같이 동작합니다. |
| 🎨 | **통일된 교육형 UI** | HackNyang Design System 1.0.0(LAC v1.1.0 패키지를 원본 그대로 배치) 기반 라이트·다크 테마, 제품군 안에서 KSC를 구분하는 **Scout 블루**, 한국어·English, 원리 카드·단계 안내·안전 실습 안내·도구 지원 형태 배지 |
| 🔍 | **Security & Trust** | 이 프로그램 자체의 보안 검사 결과·수정 이력·미검증 항목을 앱 안에서 확인(관리 → 보안 검증) |

## 화면 둘러보기

> **촬영 환경** · 이미지는 이 저장소의 현재 코드(Scout 블루 UI)를 Kali Linux에서 실행해 촬영했습니다(1440×900, `scripts/readme_shots.py`). 데이터가 있는 화면은 `127.0.0.1`만 범위로 둔 연습 프로젝트에서 로컬 연습 서버 두 개(127.0.0.1:8099, 8443)에 실제로 실행한 결과와 저장소의 테스트용 샘플 파일을 가져온 결과입니다. "프로젝트 없음" 화면은 빈 인스턴스에서 찍었습니다. 호스트의 사설 IP는 가렸습니다. 이미지를 누르면 크게 볼 수 있습니다.

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-easy-center.webp"><img src="docs/screenshots/ksc-easy-center.webp" alt="Easy Center" width="100%"></a><br><b>Easy Center</b><br><sub>상단의 Scout 안내자와 분야별 학습 카드</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-projects.webp"><img src="docs/screenshots/ksc-projects.webp" alt="프로젝트·범위" width="100%"></a><br><b>프로젝트·승인 범위</b><br><sub>범위가 있어야 실행됩니다 · 기본 거부</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-network-discovery.webp"><img src="docs/screenshots/ksc-network-discovery.webp" alt="네트워크 탐색" width="100%"></a><br><b>네트워크 탐색</b><br><sub>도구 지원 형태 배지 · 승인 범위 안내 · 원리 카드</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-vulnerabilities.webp"><img src="docs/screenshots/ksc-vulnerabilities.webp" alt="취약점 진단" width="100%"></a><br><b>취약점 진단</b><br><sub>승인 범위 안내 · 발견 사항 목록(탐지 신뢰도와 상태를 따로 표시)</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-learning-center.webp"><img src="docs/screenshots/ksc-learning-center.webp" alt="교육센터" width="100%"></a><br><b>교육센터</b><br><sub>원리 · 도구 · 취약점 카드</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-about.webp"><img src="docs/screenshots/ksc-about.webp" alt="정보" width="100%"></a><br><b>정보 · Scout 브랜드 화면</b><br><sub>Dark · <a href="docs/screenshots/ksc-about-light.webp">Light</a></sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-ai-center.webp"><img src="docs/screenshots/ksc-ai-center.webp" alt="AI 탑승 센터" width="100%"></a><br><b>AI 탑승 센터</b><br><sub>사용자 모드 · AI 모드 · 설치·로그인 상태 감지</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-dashboard-project.webp"><img src="docs/screenshots/ksc-dashboard-project.webp" alt="대시보드(프로젝트)" width="100%"></a><br><b>대시보드 · 프로젝트</b><br><sub>127.0.0.1 연습 프로젝트의 실제 실행·가져오기 결과</sub></td>
</tr>
</table>

더 많은 화면 — Light·English 변형, 작업 이력·감사, 자산, 보안 검증, OSINT 카드, 근거 흐름, 분야별 결과 가져오기 — 은 **[스크린샷 갤러리](docs/SCREENSHOTS.md)** 에 있습니다. 전부 현재 UI로 다시 찍었습니다(2026-12-15). v1.4.2 시점의 이전 UI 증거 화면은 갤러리 맨 아래에 원래 그림 그대로 따로 구분해 두었습니다.

## Easy Center · 안내를 따라 하는 실습

**"버튼 하나로 시작하는 보안 실습."** 분야를 고르면 Scout가 단계마다 안내합니다. **11개 시나리오 · 48단계**이고 진행 상황은 프로젝트별로 저장됩니다.

- **발견 → 체험 → 이해 → 숙달** 순서로 새 도구와 기술을 만나고, 실행 결과와 원리를 연결합니다.
- 실제 Kali 도구를 실행하는 단계는 **승인된 프로젝트 범위 안에서만** 동작합니다. 범위가 없으면 실행 대신 범위 등록을 안내합니다.
- 화면 위 "교육용 개념도·실제 데이터 아님"과 "실제 데이터" 표시로 **교육용 설명과 내 데이터를 구분**합니다.
- 도구 배지는 지원 형태를 있는 그대로 표시합니다 — *KSC 직접 실습 · 결과 가져오기 · 외부 프로그램 · 학습*. 지원하지 않는 기능을 지원하는 것처럼 보이지 않습니다.

<sub>**디자인 규칙** — Scout는 브랜드와 제품 안내자 역할에만 씁니다(사이드바·정보·화면당 안내 1개·주 빈 상태). 반복되는 카드·목록에는 기능 아이콘을, 성공·주의·위험은 상태 배지를 씁니다. → [디자인 시스템·Scout 통합](docs/design/README.md)</sub>

## 프로젝트·승인 범위 기반 보안 구조

```text
프로젝트 ─ 승인 범위(IP·CIDR·도메인, 기본 거부)
   │
   ├─ 화면에서 실행 요청 ─ 범위 검증(미리보기) ─ 실행 직전 재검증(DNS 재해석) ─ 작업 엔진 ─ 감사 로그·작업 이력
   └─ 결과 가져오기 ─ 해시 기록 ─ 증거 보관 ─ 파서 ─ 자산·발견 사항
```

- 진단은 **프로젝트에 등록한 범위 안의 대상에만** 실행됩니다. 범위 밖 대상은 실행 전에 서버가 거부하고, 호스트명은 검증한 IP로 도구에 전달합니다.
- 도구 옵션은 도구별 허용 목록에서만 고를 수 있고 자유 입력 옵션은 없습니다. 명령은 셸 없이 인자 배열로 실행하며, 화면에 보이는 명령어가 실제 실행되는 명령과 같습니다.
- **AI의 제안도 같은 문을 지납니다.** 승인된 제안은 화면의 '실행' 버튼과 같은 경로(`launch.submit()`)로 범위 검증과 실행 직전 재검증을 다시 거칩니다. AI는 직접 실행할 수 없습니다.
- 모든 결과는 프로젝트별로 분리되고, 실행은 작업 이력과 감사 로그에 남습니다. 대시보드·보고서에는 실제 데이터만 표시하며 교육용 샘플은 SAMPLE 표시와 함께 별도로 다룹니다.

## 96개 도구 카탈로그

<a href="docs/screenshots/ksc-tool-discovery.webp"><img src="docs/screenshots/ksc-tool-discovery.webp" alt="도구 탐험의 활용 방식과 필터" width="100%"></a>

**활용 방식**은 KSC가 도구와 연동하는 방법이며, 모든 도구를 KSC에서 실행하는 것은 아닙니다.

| 활용 방식 | 수량 | KSC에서 할 수 있는 일 |
| --- | ---: | --- |
| 직접 실습 (Run) | 13 | Nmap, curl, sslscan 등 등록된 연동을 화면에서 사용합니다. 도구 설치, 기능별 권한, 프로젝트 범위 등 화면의 실행 조건이 적용됩니다. |
| 결과 가져오기 (Import) | 8 | 지원하는 결과 파일을 업로드하고 형식별로 파싱·분석합니다. |
| 외부 프로그램 (External) | 52 | 도구의 용도, 요구 환경, 설치 정보 또는 공식 문서를 확인합니다. 실행은 외부 환경에서 이루어집니다. |
| 학습 (Learn) | 23 | 도구의 역할, 활용 사례, 관련 학습 자료를 확인합니다. |

**OSINT(공개정보) 웹 서비스 8종**은 외부 프로그램에 들어 있습니다: urlscan.io, Netlas, Epieos, WhatsMyName, Forensically, Blacklight, GrayHatWarfare, Overpass Turbo. 도구 탐험에서 `osint` 또는 `오신트`로 검색합니다. KSC는 이 서비스들을 실행하거나 데이터를 보내지 않고, 사용 순서·결과 읽는 법·주의할 점을 담은 학습 카드와 링크만 제공합니다. 외부 사실의 확인 날짜와 미확인 항목은 [콘텐츠 검증 기록](docs/CONTENT_VERIFICATION.md)에 있습니다.

## 실습 흐름

```mermaid
flowchart LR
    A[프로젝트 만들기] --> B[점검 범위 등록]
    B --> C[명령어·옵션 확인]
    C --> D[실행 / 결과 가져오기]
    D --> E[발견 사항 해석]
    E --> F[조치]
    F --> G[재검증]
    G --> H[보고서]
    E -.-> L[학습 카드]
```

1. 처음이라면 **Easy Center**에서 주제를 고릅니다.
2. **프로젝트·범위**에 본인 소유이거나 허가받은 대상을 등록합니다.
3. 점검 화면에서 명령어를 읽고 실행합니다.
4. 발견 사항의 근거와 학습 카드를 확인합니다.
5. 대상을 고치고 발견 사항을 **조치 기록(재검증 전)**으로 바꾼 뒤, 같은 도구로 같은 범위를 다시 점검합니다. 검사가 끝까지 진행됐는데 탐지되지 않으면 **재검증: 재현 안 됨**으로 바뀝니다. 그다음 보고서를 만듭니다.

## 빠른 시작

**필요한 것:** Kali Linux, 일반 사용자 계정(root 불가), `git`, Python 3(`venv` 포함), 설치 때의 인터넷 연결

### 1. 설치하고 실행

```bash
git clone https://github.com/hacknyang-back/kali-security-center-ai.git   # KSC 공식 저장소 (AI 탑승 포함, 최신 정식 버전 v1.5.0)
cd kali-security-center-ai
./install.sh
KSC_PORT=8001 ./run.sh
```

브라우저에서 **http://127.0.0.1:8001** 을 엽니다.

- `install.sh`는 프로젝트 안의 `.venv`에만 설치하며 `sudo`를 쓰지 않습니다.
- `KSC_PORT`를 빼고 `./run.sh`만 실행하면 **8000**번부터 사용합니다. `VERSION`이 `-dev`로 끝나는 개발 빌드만 **8010**번 포트와 별도 데이터 폴더(`~/.local/share/ksc-dev`)를 기본값으로 씁니다. 정식 버전(v1.5.0)은 8000번과 `~/.local/share/ksc`를 씁니다.
- **AI 탑승을 쓰려면**(선택) `bubblewrap`(`sudo apt install bubblewrap`), 커널 6.12 이상, 그리고 로그인된 Claude Code 또는 Codex CLI가 필요합니다. 없으면 AI 세션만 시작되지 않고 나머지는 그대로 동작합니다. 의존성 `mcp`가 늘었으므로 기존 설치는 `./install.sh`를 다시 실행하세요.
- 포트가 사용 중이면 다음 빈 포트를 고릅니다. 터미널에 출력된 주소로 접속하세요.
- 개별 보안 도구는 [선택 도구 안내](docs/USER_ACTIONS.md)를 참고해 설치합니다.

### 2. 최초 로그인

1. 처음 실행한 터미널에서 `First run. Login: admin / ...` 줄을 확인합니다. **이 비밀번호는 한 번만 표시됩니다.**
2. 사용자 `admin`과 그 비밀번호로 로그인합니다.
3. 안내에 따라 새 비밀번호로 바꿉니다.

### 3. 종료와 재실행

| 하고 싶은 일 | 명령 (저장소 폴더에서) |
| --- | --- |
| 종료 | 실행 중인 터미널에서 `Ctrl+C`, 또는 다른 터미널에서 `./run.sh --stop`. **터미널 창을 닫거나 SSH가 끊겨도 KSC와 진행 중인 진단이 함께 끝납니다**(`nohup ./run.sh &`로 띄우면 계속 돕니다) |
| 다시 실행 | `KSC_PORT=8001 ./run.sh` |
| 재시작 | `KSC_PORT=8001 ./run.sh --restart` |
| 비밀번호 재설정 | `./run.sh --reset-password` |

비밀번호를 재설정하면 기존 로그인이 만료되고 새 일회용 비밀번호가 출력됩니다. 프로젝트 데이터는 `~/.local/share/ksc`에 남습니다. 실행할 때 `KSC_DATA`를 지정했다면 같은 값을 지정해 재설정하세요.

### 4. 다른 PC에서 접속하기 (필요할 때만)

**권장: SSH 터널.** KSC를 외부에 열지 않습니다. Kali에 SSH 서버가 켜져 있어야 합니다. 접속하는 PC에서 실행한 뒤 `http://127.0.0.1:8001`을 엽니다.

```bash
ssh -L 8001:127.0.0.1:8001 사용자@KALI_IP
```

**격리된 실습망에서만:** 모든 인터페이스에 열고 `http://KALI_IP:8001`로 접속합니다. KSC는 HTTPS를 제공하지 않으므로 비밀번호가 평문으로 전송됩니다.

```bash
KSC_BIND=0.0.0.0 KSC_PORT=8001 ./run.sh
```

문제가 생기면 [문제 해결](TROUBLESHOOTING.md)을 확인하세요.

## 주의사항

- **본인이 소유했거나 명시적으로 허가받은 대상만** 점검하세요. 허가 없는 스캔은 법적 책임이 따를 수 있습니다.
- 범위(Scope)는 기본 거부이지만, 등록한 대상을 점검할 권한이 있는지는 사용자가 확인해야 합니다.
- 스캐너 결과는 의심 항목을 포함합니다. 근거를 확인한 뒤 판단하세요.
- 교육 모드의 **SAMPLE** 결과는 내장 예시이며 DB·대시보드·보고서에 저장되지 않습니다.

## 아키텍처와 보안 설계

```text
브라우저 (Jinja2 UI)
  └─ FastAPI · 인증 / CSRF
       ├─ 범위 검증 → 명령 미리보기 → 실행 직전 재검증 → 작업 엔진
       └─ 지원 파일 업로드 → 해시 기록 → 증거 보관
                                    │
                            형식별 파서 · 정규화
                                    │
              SQLite → 자산 · 서비스 · 발견 사항 · 보고서
```

- **실행 경계** 기본 바인딩은 `127.0.0.1`이며 KSC 웹 프로세스는 일반 사용자 권한으로 실행됩니다. 대상은 기본 거부 방식으로 검사하며, 허용 목록에서 구성한 인자 배열(argv)을 셸 없이 전달합니다.
- **작업 제어** 타임아웃, 취소, 동시 실행 제한, 출력 크기 상한을 적용하고 작업 이력과 원본 출력을 남깁니다.
- **인증과 증거** 관리자 비밀번호의 scrypt 해시, 세션 쿠키, CSRF 검증, 로그인 실패 제한(IP당 1분 5회, 메모리 기반)을 적용합니다. 업로드 파일은 읽기 전용으로 보관하고 SHA-256으로 무결성을 다시 확인할 수 있습니다.

## Security Assurance & Trust Center

### 검증 결과 (v1.4.2)

v1.4.2는 AI 기능을 붙이기 전, 단독으로 동작하는 Scout의 **안정 기준선**입니다. 아래 수치는 저장소의 검증 보고서에 기록된 **v1.4.2 시점의 실측값**입니다. AI 탑승 기능의 보안·회귀 검증(STEP 09-A)은 별도 기록입니다 → [AI 보안 검증 기록](docs/AI_SECURITY_REPORT.md).

> **평가 범위 구분.**
> - 이 절의 보안 검증(Bandit · ZAP · ClamAV · TShark 등 17개 항목)은 **v1.4.2에 대해 수행한 것**입니다.
> - AI 탑승의 보안·회귀 검증(STEP 09-A)은 **AI 개발 커밋 시점의 코드**에 대해 수행한 것입니다([기록](docs/AI_SECURITY_REPORT.md)).
> - 그 뒤의 **디자인 시스템·Scout 통합(STEP 11)은 새로 검증하지 않았고** 앞의 두 검증을 다시 실행하지도 않았습니다. 앱의 보안 검증 화면이 "검증한 빌드와 소스가 다름" 경고를 표시하는 이유입니다.
> - 그 통합(STEP 11) 시점에 새로 수행한 것은 **자동 테스트 377개 통과**(기존 진단·교육·보안 테스트와 AI 테스트 전체 + 디자인 4)와 브라우저 점검(콘솔·HTTP 오류, 이미지 로딩, 라이트·다크, 한국어·English, 모바일 폭, AI 화면 포함)입니다. STEP 11이 서버 Python 코드에서 바꾼 것은 `ksc/app.py` 8줄(이미지 경로, 읽기 전용 범위 개수 조회, 파비콘 경로)뿐이며 범위 검증·실행·인증·감사 코드는 바꾸지 않았습니다. → [디자인 문서](docs/design/README.md)
> - **2026-12-15 변경(재검증 규칙·OSINT 학습 자료·근거 흐름)은 진단 판단 코드를 바꿨습니다.** 그런데도 그 직후에는 위 보안 검증 도구(Bandit · pip-audit · ZAP 등)를 다시 실행하지 않았고, 한 것은 자동 테스트와 브라우저 점검, push 대상 커밋의 Gitleaks 검사뿐이었습니다. v1.5.0 릴리스 점검(2026-12-16)에서 Bandit · pip-audit · ZAP(로그인 전만)을 다시 실행했습니다(아래 검증 범위). → [변경 이력](CHANGELOG.md)
> - **같은 날의 UI 개편(STEP 11-B)은 화면 계층(CSS·템플릿)만 바꿨고** 서버 Python 코드는 한 줄도 바꾸지 않았습니다. 새로 수행한 것은 자동 테스트 468개와 화면 감사(67개 화면 × 1440·768·390 × 라이트·다크 × 한국어·English)이며, Bandit · pip-audit · ZAP은 그때는 다시 실행하지 않았고, v1.5.0 릴리스 점검에서 실행했습니다.

### 이번 버전의 검증 범위 (v1.5.0, 2026-12-16)

아래는 **v1.5.0 릴리스 점검에서 실제로 실행한 것과 하지 않은 것**입니다. 위 v1.4.2 표의 PASS를 이 버전의 결과로 읽지 마세요. 점검 대상은 릴리스 직전의 코드(`d16656c` + 개발자용 스크립트 수정 1건 `c6d3065`)이며, 이후 버전 변경·문서·체크섬 커밋은 코드를 바꾸지 않았습니다(앱 화면 문자열 `ksc/locales/*.json`·`ksc/content/trust.json`의 상태 문구만 바뀜).

| 항목 | 결과 | 비고 |
| --- | --- | --- |
| 자동 테스트 (`pytest`) | **468 passed** | 비활성화·건너뜀 없음 |
| 화면 감사 (`scripts/ui_audit.py`) | **0건** | 67개 화면 × 1440·768·390 × 라이트·다크 × 한국어·English = 804회 방문(2026-12-15, 같은 UI 코드). 콘솔·HTTP 오류·가로 넘침·카드 밖 넘침·세로 글자 검사. 이 릴리스의 문구 변경 뒤에는 다시 돌리지 않았습니다 |
| 종단 회귀 (`scripts/ui_check.py`) | 통과(2026-12-15) | 로컬 실습 서버 2개에 실제 실행 → 조치 → 재검증 → 보고서. Nuclei 단계는 건너뜀(이 Kali에 템플릿 없음). 이번 릴리스에서 이 스크립트의 셸 호출을 없앴지만 그 뒤에는 다시 돌리지 않았습니다 |
| 업그레이드 | 통과 | v1.4.2 코드가 만든 데이터 폴더(프로젝트 1개)를 v1.5.0 코드로 열어 로그인·10개 화면 200·AI 테이블 자동 생성·콘솔/HTTP 오류 0 확인 |
| 정적 분석 (Bandit 1.9.4, `-r ksc scripts`) | **높음 0 · 보통 17 · 낮음 55 (72건)** | 점검 중 높음 1건(B605, `scripts/ui_check.py`의 셸 호출)이 나와 멈추고 보고한 뒤 셸 없는 호출로 고쳤고 다시 돌려 0건이 됨. `ksc/` 안은 높음 0 · 보통 17(AI 빌드 검증 기준 `8d2627e`와 같은 규칙·같은 파일·같은 개수). 보통 17건을 이번에 개별 재검토하지는 않았음 |
| 의존성 취약점 (pip-audit 2.10.1) | **PASS · 0건** | `requirements.txt` 39개 패키지, 설치된 `.venv` 41개 패키지 모두 알려진 취약점 0 |
| 비밀정보 노출 (Gitleaks 8.26.0, Kali 패키지 `8.26.0-1+b1`) | **PASS · 0건** | push 대상 커밋만 검사, 결과 값은 가림(`--redact`). 텍스트 기록만 검사하며 이미지 안의 글자는 검사하지 않음 |
| 동적 분석 (OWASP ZAP 2.17.0) | **로그인 전 일부만 · 높음 0** | 로그인 화면에서 시작한 스파이더(URL 11개)와 패시브 검사만 실행(힙 384 MB, 메모리 감시). 경고 5건: 보통 4(CSP `style-src unsafe-inline` 2, Anti-CSRF 토큰 없음 2) · 정보 1. 로그인 후 검사와 액티브 스캔은 **NOT TESTED** |
| 그 밖의 v1.4.2 검증(ClamAV · TShark/strace · 무결성 등) | **NOT TESTED** | 이 버전에 대해 다시 실행하지 않음 |

- ZAP 경고의 판단: CSP `style-src 'unsafe-inline'`은 화면의 인라인 스타일 때문이고(v1.4.2 보고서에서 알려진 항목), Anti-CSRF 토큰 경고는 로그인 폼에서 나왔습니다. 로그인 폼은 토큰 대신 출처 확인으로 막으며 교차 출처 POST가 403이 되는 것을 v1.4.2에서 확인했습니다. 이번에 이 두 판단을 다시 실측하지는 않았습니다.
- 서버 코드 변경: 재검증 규칙·작업 결과 표시·발견 사항 화면(Python)은 2026-12-15의 변경으로 바뀌었고, UI 개편은 Python을 바꾸지 않았습니다. 실행 경로·범위 검증·인증·AI 권한 코드는 이번 릴리스 작업에서 건드리지 않았습니다.
- 앱의 관리 → 보안 검증 화면은 이 빌드가 검증한 빌드(`8d2627e`)와 다르다는 경고를 계속 표시합니다. 그 경고가 맞습니다.
- 한 사람이 쓰는 로컬 설치(기본 `127.0.0.1`)만 가정합니다. 이 버전을 외부에 열거나 여러 사용자 서비스로 쓰는 것은 검증하지 않았습니다.

**기능 검증** (v1.4.2 시점, [docs/verification/](docs/verification/FUNCTIONAL_AUDIT.md))
- 기능 70개를 실제 도구와 로컬 실습 대상(127.0.0.1)으로 검증하고 원본 출력과 화면·DB를 대조했습니다. 결함 12건(High 1 · Medium 6 · Low 5)을 수정하고 재검증했습니다.
- Nmap, 웹 점검(curl), SSLScan, WhatWeb을 실제로 실행해 결과 저장까지 확인했습니다.
- 자동 테스트 276개 통과(기능 회귀 + 전 경로 인증·CSRF·입력 검증 + Security & Trust).

**보안 검증** ([공개 보고서](docs/SECURITY_AND_TRUST.md) · [상세 기록](docs/SECURITY_ASSURANCE_REPORT.md))

<a href="docs/screenshots/ksc-trust.webp"><img src="docs/screenshots/ksc-trust.webp" alt="보안 검증 · Security & Trust 화면" width="100%"></a>

<sub>앱의 관리 → 보안 검증 화면. 실행 중인 빌드가 검증한 빌드와 다르면 경고가 표시되며, 이 스크린샷의 빨간 경고가 그 예입니다. v1.4.2 이후의 변경(AI 탑승, UI 변경 STEP 11)으로 빌드가 검증 당시(2026-12-11, 기준 커밋 `8d2627e`)와 달라졌다는 뜻입니다. v1.5.0 릴리스 점검에서 일부 도구(Bandit · pip-audit · ZAP 로그인 전)만 다시 실행했고, 이 화면의 기록은 갱신하지 않았습니다.</sub>

| 분야 | 도구 | 결과 |
| --- | --- | --- |
| 정적 분석 (SAST) | Bandit 1.9.4 | PASS · 경고 59건 모두 실제 경로 확인, 실제 취약점 0 |
| 의존성 취약점 (SCA) | pip-audit 2.10.1 | PASS · 알려진 취약점 0 |
| 비밀정보 노출 | Gitleaks 8.30.1 | PASS · 0건 |
| 동적 분석 (DAST) | OWASP ZAP 2.17.0 | PASS · 높음 0, 실제 문제 2건 수정 — **하위 검사 일부 BLOCKED**(아래) |
| 악성코드 | ClamAV 1.4.7 | PASS · 290개 파일 감염 0 |
| 외부 통신 | TShark 4.6.10 + strace | PASS · KSC 연결은 127.0.0.1뿐 |
| 프로세스·파일 행위 | strace 7.3 | PASS · 셸 실행 없음, 쓰기는 데이터 폴더만 |
| 무결성 | sha256sum | PASS · 검증 시점 287개 파일 불일치 0 |
| 입력 검증 · 접근 통제 | pytest 9.2.0, curl | PASS · 로그인 없는 접근·CSRF·교차 출처 요청 모두 거부 |

- 전체 17개 항목(공통 10 + 제품 특화 7) 중 16개 실행: **PASS 14 · ACCEPTED RISK 2 · NOT TESTED 1 · FAIL 0**. 실행하지 않은 항목은 통과로 세지 않습니다.
- 보안 결함 4건 수정·재검사: 업로드 이름으로 모든 프로젝트의 증거가 삭제될 수 있던 문제(Medium), 사이트 밖 리다이렉트, 로그인 전 응답의 보안 헤더 누락, CSP 지시자 누락(Low).

**검증된 배포 범위:** 한 사람이 쓰는 로컬 설치(기본 `127.0.0.1` 바인딩). 여러 사용자 서비스나 운영망 대상 용도는 검증하지 않았습니다.

### 알려진 제한 사항

아래 위험은 제거된 것이 아니라 남아 있는 것입니다. 수용 여부는 사용 환경에 맞게 판단하세요.

- **로그인 시도 제한이 약함** — IP당 1분 5회 실패 제한은 있지만 메모리에만 기록되어 재시작하면 초기화되고, 계정 잠금은 없습니다.
- **LAN 공개 시 평문 HTTP** — `KSC_BIND=0.0.0.0`이면 비밀번호가 암호화되지 않고 전송됩니다. SSH 터널을 권장합니다.
- **CSP 인라인 스타일 허용** — 스크립트는 인라인을 허용하지 않습니다.
- **SHA256SUMS 미서명** — 손상은 찾지만 저장소 자체를 바꿀 수 있는 공격자의 변조는 막지 못합니다.
- **강제 종료 시 도구 프로세스 잔류 가능** — SIGKILL·전원 차단 시 실행 중이던 외부 도구가 남을 수 있습니다(다음 시작 때 작업은 '중단됨' 표시).
- **데이터베이스·증거 파일 미암호화** — 홈 디렉터리 권한에 의존합니다.
- **원격 실습 VM 대상 진단 미검증** — 모든 실측은 같은 PC의 실습 대상으로 했습니다.
- **메모리 부족(1.9GB VM)으로 완료하지 못한 검사** — 수정 후 로그인 전 ZAP 전체 재스캔, ZAP DOM XSS 규칙, 전체 브라우저 회귀(영어·390px·콘솔 오류). 해당 분야가 PASS여도 이 하위 검사는 완료되지 않았습니다.
- **v1.5.0에서 알려진 제한 (2026-12-16)**
  - **이전 버전에서 "재검증 완료"가 된 항목은 잘못 표시됐을 수 있습니다.** 실패했거나 범위가 다른 재검사도 재검증 완료로 바꾸던 결함(D1·D2)을 고쳤지만 이미 저장된 상태·이벤트는 고치지 않았습니다. 중요한 항목은 다시 검사하세요.
  - OpenVAS · Trivy · Checkov · PingCastle · airodump-ng · 가져온 Lynis 보고서는 검사 범위를 알 수 없어 **자동 재검증을 하지 않습니다**(상태는 직접 바꿀 수 있습니다).
  - OSINT 웹 서비스 8종은 링크와 학습 자료뿐입니다. Epieos의 무료·유료 범위와 운영자, WhatsMyName의 운영자 표기·이용 조건은 자동 확인이 막혀 **사람이 브라우저로 확인해야 합니다**(docs/CONTENT_VERIFICATION.md §7).
  - 이 Kali에는 Nuclei 템플릿이 없어 Nuclei 검사가 "실패"로 끝납니다. 성공한 Nuclei 재검사 흐름은 실물로 확인하지 못했습니다.
  - UI는 Chromium(1440·768·390)에서만 확인했습니다. 다른 브라우저·실제 휴대폰, HTML 보고서의 실제 인쇄(PDF) 결과, 프로젝트가 없는 빈 인스턴스의 전체 감사 조합, 실제 AI 세션은 확인하지 않았습니다.
  - 브랜드색(Scout 블루, 색상 213°)은 정보색과 가깝습니다. 정보 알림은 아이콘과 문구로 구분되지만 색만 보면 비슷합니다.
  - 이 버전의 ClamAV · TShark/strace · 무결성 재검증 결과는 **없습니다**(NOT TESTED). ZAP은 로그인 전 화면의 스파이더·패시브 검사만 했고, 로그인 후 검사와 액티브 스캔은 하지 않았습니다(NOT TESTED).
  - 앱의 보안 검증 화면은 기준 커밋 `8d2627e`(2026-12-11)의 기록입니다. 이 화면의 Bandit 70건·ZAP 등은 그 시점 값이고, 이번 릴리스 점검 결과는 이 README의 검증 범위 표에 있습니다.
- 일부 결과 가져오기(OpenVAS·PingCastle·Suricata·airodump)는 공개 형식 예시 데이터로만 검증했습니다. 대상 환경은 Kali Linux이며, 예를 들어 Ubuntu 22.04의 curl 7.81 실물에서는 확인하지 않았습니다.

## AI Agent Boarding

Claude Code 또는 Codex를 Scout에 **분석가**로 태웁니다. v1.5.0에 포함된 기능이며, 이전 버전 v1.4.2에는 없습니다. 사이드바의 **AI 탑승 센터**에서 사용합니다.

```text
AI 탑승 센터 ─ 세션 시작(프로젝트 고정)
   Claude Code / Codex CLI (OS 격리: bubblewrap + Landlock) ── 세션 토큰 ──► /api/mcp (ksc-mcp)
                                                                 ├─ 읽기 도구 8개 (자산·발견 사항·작업…)
                                                                 └─ 진단 제안 1개 → 승인 대기
사람이 승인 ──► 화면의 '실행'과 같은 경로: 범위 검증 → 허용 옵션 → argv → 실행 직전 재검증
```

- **AI는 관측과 제안만 합니다.** 직접 실행, 범위·설정·계정·감사 기록 변경, 다른 프로젝트 조회, 증거 파일 내용 열람은 할 수 없고, 제안은 고정된 진단 5종에 한정됩니다. 모든 실행은 사람이 승인합니다.
- KSC는 AI 계정 정보를 저장하지 않습니다. 이 컴퓨터의 CLI에 사용자가 로그인한 상태를 확인해 씁니다(개인 구독 사용량이 소비됩니다).
- 세션 토큰은 세션마다 새로 만들고 DB에는 해시만 저장하며, 관리자 쿠키로는 MCP에, MCP 토큰으로는 다른 API에 들어갈 수 없습니다. 제어 회수·AI 중지·실험 중지와 활동 기록, 실험 기록(JSON)을 제공합니다.
- 설계 상세와 한계: [AI 탑승 문서](docs/AI_BOARDING.md) · 보안·회귀 검증: [AI 보안 검증 기록](docs/AI_SECURITY_REPORT.md) · 로컬 보존 기록: [로컬 연구 릴리스](docs/LOCAL_RELEASE.md)

**상태 — v1.5.0에 포함된 기능입니다. 아래 제한을 함께 읽으세요.**
- 개발·검증 완료: STEP 07(AI Agent Boarding), STEP 09-A(AI 단독 보안·회귀 검증, AI 개발 커밋 시점의 코드 기준). STEP 10-A는 개인 연구용 로컬 버전(태그 `v1.5.0-local.1`·`local.2`)의 보존입니다.
- AI 제공사의 이용 조건상 배포 적합성이 확인되지 않아 **AI 통합 공개 릴리스(STEP 10)는 보류**했습니다. 여러 사람이 쓰는 배포에는 각자의 정식 자격 증명이 필요합니다.
- 실제 AI 세션 검증은 이 컴퓨터의 CLI 버전에 한정됩니다(Claude Code는 검증하지 않은 버전이면 화면에 표시). CLI가 바뀌면 격리 확인을 다시 해야 합니다.

## 개발 진행도

| STEP | 개발 단계 | 상태 |
| --- | --- | --- |
| 01 | Core Product Development | Completed |
| 02 | Development Environment | Completed |
| 03 | Enterprise UI/UX Redesign | Completed |
| 04 | Deep Functional Audit & Remediation | Completed |
| 05 | Security Assurance & Trust Center | Completed |
| 06 | Stable Baseline Release (v1.4.2) | Completed |
| 07 | AI Agent Boarding | Completed (v1.5.0에 포함) |
| 09-A | Standalone AI Security & Regression | Completed (v1.5.0에 포함, AI 개발 커밋 시점 코드 기준 검증) |
| 08 | Red Team / Blue Team Integration Validation | Postponed (두 제품을 단독으로 충분히 사용한 뒤 시작) |
| 09 | Final Security & Regression (통합 이후) | Planned |
| 10-A | Local AI Research Release | 개인 연구용 로컬 버전 (태그 `v1.5.0-local.1`·`local.2`) |
| 10 | AI-Integrated Public Release | On hold (AI 제공사 이용 조건 검토 후) |
| **11** | **HackNyang Design System & Scout Branding** | **Completed** — Design System 1.0.0 통합 · 고해상도 Scout 교체 · 브랜드 캐릭터와 기능 아이콘 분리(반복 마스코트 제거) · 교육형 UI 컴포넌트 5종 · AI 통합 후 자동 테스트 377개 통과 |
| **11-A** | **재검증 신뢰성 · OSINT 8종 · 검증 상태 표현 · 근거 흐름** | **Completed** (2026-12-15) — 실패·범위가 다른 재검사가 "재검증 완료"가 되던 결함(D1·D2) 수정 · OSINT 웹 서비스 8종(도구 88 → 96) · 신뢰도·상태 라벨과 검사 범위(coverage) · 근거 흐름 · 자동 테스트 467개 통과, 보안 검증 도구 재실행 NOT TESTED ([기록](CHANGELOG.md)) |
| **11-B** | **HackNyang KSC Scout UI 개편** | **Completed** (2026-12-15) — 제품군 공통 디자인 체계 패키지(LAC v1.1.0, Design System 1.0.0)를 원본 그대로 배치 · 브랜드 색 Scout 블루 · 전체 화면 정돈 · 67개 화면 × 12개 조합 감사 0건 · 자동 테스트 468개 · 스크린샷 전체 재촬영 ([기록](docs/design/README.md)) |
| **12** | **KSC v1.5.0 정식 릴리스** | **Completed** (2026-12-16) — 버전 `1.5.0`, 태그 `v1.5.0`, GitHub Release. 릴리스 점검: Bandit 높음 0 · pip-audit 0 · ZAP 로그인 전 높음 0 · 자동 테스트 468개 · 화면 감사 0건 |
| **13** | **HKC 기반 개선 — 범위·격리·안정성·결과 정확성** | **In progress** (2026-12-22) — 개선 브랜치 `improvement/hkc-20261222`에 반영, **정식 릴리스 아님**. 자동 테스트 655개 통과·기존 실패 4개 · 독립 검토 4회 · **실제 Kali 검증 NOT TESTED** ([아래 정리](#진행-중인-개선-2026-12-22-릴리스-전) · [기록](docs/verification/IMPROVEMENT_2026-12-22.md)) |

<sub>번호는 개발 이력 그대로이며 순서가 연속적이지 않습니다. STEP 11과 11-B는 UI만 바꿨고 진단 실행·범위·인증 로직은 바꾸지 않았습니다. 11-A는 재검증·결과 표시 로직을 바꿨습니다. 이 저장소의 main이 이후 개발의 단일 기준선입니다.</sub>

### 진행 중인 개선 (2026-12-22, 릴리스 전)

| 구분 | 정식 버전 | 개선 브랜치 |
| --- | --- | --- |
| 위치 | `main` · 태그 `v1.5.0` | `improvement/hkc-20261222` |
| 상태 | 최신 정식 버전 (2026-12-16) | 개발 중. main 병합·새 버전·태그·릴리스는 Kali 검증 뒤에 결정 |
| 자동 테스트 | 468개 통과 (Kali) | 655개 통과 · 4개 실패 · 1개 건너뜀 (nmap 없는 VM, 커널 6.8) |
| 실제 Kali 도구 검증 | 위의 [v1.5.0 검증 범위](#이번-버전의-검증-범위-v150-2026-12-16) | **NOT TESTED** (진단 도구를 대역으로 바꿔 확인) |

**개선 내용**
- **제외 대상**: 이름이 풀리지 않는 제외는 등록을 거절하고, 주소가 바뀐 제외 대상도 계속 제외합니다. WhatWeb·Nuclei·Nikto는 확인된 IP로 접속합니다.
- **프로젝트 격리**: 다른 탭에서 프로젝트를 바꾼 뒤의 실행·가져오기는 거절합니다. 지운 프로젝트·작업의 번호는 다시 쓰지 않습니다.
- **안정성**: 터미널 창을 닫으면 진단 도구도 끝납니다. 디스크가 가득 차도 작업이 "실행 중"으로 남지 않습니다.
- **결과 정확성**: 다른 도구의 파일은 "탐지 없음"이 아니라 실패로 기록합니다. 요청이 많이 실패한 재검사는 "재검증"의 근거로 쓰지 않습니다.
- **화면**: 깨진 기록이 있어도 화면이 열리고, "미해결"을 모든 화면에서 같은 기준으로 셉니다.
- **AI 탑승**: 승인한 제안은 화면에 보인 명령과 같을 때만 실행합니다.

**검증 결과**
- **자동 테스트**: 개선 전 같은 VM에서 463개 통과·4개 실패였고, 지금은 655개 통과·같은 4개 실패입니다. 4개는 nmap이 없거나 커널이 낮은 VM 환경 때문이며, Kali에서 통과하는지는 아직 확인하지 않았습니다.
- **화면 감사**: 67개 화면 × 12개 조합에서 오류·넘침 0건(미리 넣은 자료).
- **독립 검토 4회**(개발에 쓴 것과 별개의 AI 검토): 앞의 세 번에서 나온 필수 수정 9건을 모두 고쳤고, 마지막(세 번째 검토 뒤의 수정만 확인)에서는 필수 수정이 없었습니다.

**실제 Kali에서 남은 검증 (NOT TESTED)**
- 바뀐 WhatWeb·Nuclei·Nikto 명령의 실제 동작, Nuclei 실패율 기준(잠정 10%)
- 제외한 장비로 패킷이 가지 않는지, 진단 중에 창을 닫거나 `--stop`했을 때 도구가 남지 않는지
- 각 도구의 실제 결과 파일 가져오기, 실제 AI 세션, 이전 버전 데이터 폴더 열기
- 보안 점검 도구(Bandit · pip-audit · ZAP)도 이 브랜치에서 다시 실행하지 않았습니다.

13개 항목의 방법과 합격 기준, 달라진 동작과 한계는 [개선 결과 문서](docs/verification/IMPROVEMENT_2026-12-22.md)에 있습니다.

- **STEP 08 계획:** HackNyang FAC Aegis(방화벽)와 연동한 Red Team / Blue Team 통합 검증.
- 모든 AI 진단과 통합 실증은 **허가된 격리 실습 환경**과 **등록된 진단 범위** 안에서만 수행합니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [아키텍처](ARCHITECTURE.md) | 모듈, 실행 흐름, 카탈로그와 시나리오 구조 |
| [프로젝트 상태](PROJECT_STATUS.md) · [변경 이력](CHANGELOG.md) | 버전별 구현 현황과 남은 과제 |
| [검증 기록](VERIFICATION.md) · [콘텐츠 검증](docs/CONTENT_VERIFICATION.md) | 자동 테스트, 브라우저 점검, 도구 출력 및 교육 자료 검증 |
| [보안 검증 현황 (Security & Trust)](docs/SECURITY_AND_TRUST.md) | 이 프로그램 자체의 보안 검사 결과·수정 이력·미검증 항목. 앱의 관리 → 보안 검증 화면과 같은 기록 |
| [개선 결과 (2026-12-22)](docs/verification/IMPROVEMENT_2026-12-22.md) | 개선 브랜치의 변경·시험·독립 검토·달라진 동작·한계와 Kali에서 확인할 13개 항목 |
| [선택 도구 안내](docs/USER_ACTIONS.md) · [문제 해결](TROUBLESHOOTING.md) | 실습 환경 준비, 선택 의존성, 설치·로그인 문제 |
| [AI 탑승](docs/AI_BOARDING.md) · [AI 보안 검증 기록](docs/AI_SECURITY_REPORT.md) | AI Agent Boarding 설계·격리·한계(STEP 07), 보안·회귀 검증과 고친 문제·미검증 항목(STEP 09-A) |
| [로컬 연구 릴리스](docs/LOCAL_RELEASE.md) · [사용 경험과 개선 요구](docs/USER_FEEDBACK.md) | 로컬 보존 버전(`v1.5.0-local.2`)의 설치본 확인, 사용 기록과 개선 후보 |
| [스크린샷 갤러리](docs/SCREENSHOTS.md) | 현재 UI로 찍은 제품 화면 전체(2026-12-15 재촬영)와, 별도 구분한 v1.4.2 시점 증거 화면(`docs/screenshots/v1.4.2-evidence/`, 이전 UI 원본) |
| [디자인 시스템·Scout 통합](docs/design/README.md) · [Scout 자산 출처](docs/brand/PROVENANCE.md) · [냥이 자산 인벤토리](docs/design/SCOUT_ASSET_INVENTORY.md) | HackNyang Design System 1.0.0 적용 범위, Scout 자산 출처·사용 규칙, 변경 전후 캡처 |
| [요구사항](docs/REQUIREMENTS.md) | 제품 요구와 개발 목표 |

## 버전 및 릴리스

- **최신 정식 버전: v1.5.0** (2026-12-16). 이 저장소(`kali-security-center-ai`)의 `main`과 태그 `v1.5.0`, GitHub Release "HackNyang KSC Scout v1.5.0"입니다.
- **개발 중: 개선 브랜치 `improvement/hkc-20261222`** (2026-12-22). 정식 버전이 아니며 `VERSION`과 `SHA256SUMS`는 v1.5.0 그대로입니다. 병합과 릴리스는 Kali 검증 뒤에 정합니다.
- **이전 버전: v1.4.2** (Stable Baseline, 2026-12-10, AI 이전). `kali-security-center` 저장소의 릴리스·태그이며 변경하지 않았습니다. 그 저장소의 README에는 이 저장소로 옮겼다는 안내만 추가했습니다.
- **v1.5.0의 구성**: v1.4.2 + AI Agent Boarding(STEP 07·09-A) + Design System·Scout(STEP 11) + 재검증 신뢰성·OSINT 학습 자료·근거 흐름(STEP 11-A) + Scout 블루 UI 개편(STEP 11-B, 2026-12-15). `main`은 이후 개발의 단일 기준선이며 `VERSION`이 `-dev`로 끝나면 개발 빌드입니다.
- 로컬 보존 태그 `v1.5.0-local.1`·`v1.5.0-local.2`(STEP 10-A, 개인 연구용)는 그대로입니다. `local.1`은 알려진 보안 문제(SEC-20·SEC-21)가 있어 AI 탑승에는 쓰지 않습니다.
- 변경 내용은 [CHANGELOG](CHANGELOG.md), 개발 이력 브랜치 `feature/ai-agent-boarding`·`feature/hacknyang-design-system`은 보존합니다.

<div align="center">
  <sub>Product design by HackNyang · Kali Linux 및 OffSec과 독립적으로 개발된 프로젝트</sub>
</div>
