# HackNyang KSC · Scout · 스카우트

**19단원에서 보안 진단 결과를 비교하고 근거가 담긴 학생 보고서를 만듭니다.**

[다운로드 v1.8.0](https://github.com/hacknyang-back/Kali-Security-Center-KSC/releases/tag/v1.8.0)　·　Kali Linux　·　[English](README.en.md)

**빠른 시작**　태그 압축을 새 폴더에 풀고 일반 사용자로 ./install.sh와 ./run.sh를 실행한 뒤 교육 과정을 엽니다.

저장된 수업 예제를 열어 결과가 다른 이유를 설명하고, 조치 뒤 정상 기능이 유지되는지 기록하세요.

<p align="center"><img src="docs/screenshots/ksc-academy.webp" width="620" alt="HackNyang KSC · Scout · 스카우트 — 19단원에서 보안 진단 결과를 비교하고 근거가 담긴 학생 보고서를 만듭니다."></p>

<details>
<summary><strong>설치 파일과 SHA-256</strong></summary>

#### [v1.8.0](https://github.com/hacknyang-back/Kali-Security-Center-KSC/releases/tag/v1.8.0)

GitHub 자동 생성 소스입니다. 아래 값은 릴리스 작성자가 다시 받았을 때 기록한 SHA-256입니다.

- [tar.gz](https://github.com/hacknyang-back/Kali-Security-Center-KSC/archive/refs/tags/v1.8.0.tar.gz)  
  SHA-256 `4cf3782e4d7bc6c1c0f2f32cff2c902fac4aba7b47abf4337e2602cc1d09854f`

- [ZIP](https://github.com/hacknyang-back/Kali-Security-Center-KSC/archive/refs/tags/v1.8.0.zip)  
  SHA-256 `f951fd62700c7dff67027b9b502dc39cbebfdd20704080866f856795659641eb`

</details>

<details>
<summary><strong>검증 결과와 한계 · 개발 기록</strong></summary>

Kali VM에서 자동 시험 978건과 Chromium 수업 965회를 확인했습니다. 실습 서버 시험 15건은 제외됐고 실물 인쇄와 프로젝터는 미검증입니다.

[설치·사용](https://github.com/hacknyang-back/Kali-Security-Center-KSC/blob/aeb01f833a0e03b09dd9b15fb3f3be88734d24c1/README.md) · [검증](https://github.com/hacknyang-back/Kali-Security-Center-KSC/blob/aeb01f833a0e03b09dd9b15fb3f3be88734d24c1/VERIFICATION.md) · [개발 기록](https://github.com/hacknyang-back/Kali-Security-Center-KSC/blob/aeb01f833a0e03b09dd9b15fb3f3be88734d24c1/CHANGELOG.md) · [계획·남은 검증](https://github.com/hacknyang-back/Kali-Security-Center-KSC/blob/aeb01f833a0e03b09dd9b15fb3f3be88734d24c1/docs/TO_VERIFY.md)

</details>

---

> **상세 사용법과 개발 기록**

<div align="center">

**KSC 공식 저장소, v1.8.0 · 정보보안 교육 과정**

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
![Version](https://img.shields.io/badge/version-v1.8.0-2ea44f)

[빠른 시작](#빠른-시작) · [핵심 기능](#핵심-기능) · [화면 둘러보기](#화면-둘러보기) · [Easy Center](#easy-center--안내를-따라-하는-실습) · [승인 범위](#프로젝트승인-범위-기반-보안-구조) · [Security & Trust](#security-assurance--trust-center) · [AI 탑승](#ai-agent-boarding) · [개발 진행도](#개발-진행도) · [설치](#빠른-시작) · [문서](#문서)

</div>

---

**HackNyang KSC Scout**(Kali Security Center, 마스코트 Scout)는 **허가된 대상**을 점검하고, 결과의 의미와 조치 방법까지 익히는 로컬 웹 콘솔입니다. 실행 전에 실제 명령어와 옵션 설명을 보여 주고, 발견 사항을 조치·재검증·보고서로 이어 줍니다. KSC 자체가 하나의 살아 있는 정보보안 교재를 목표로 합니다.

> **v1.8.0 · 정보보안 교육 과정** · 19단원을 따라 결과의 의미와 한계를 비교하고, 정상 기능을 다시 확인한 뒤 학생 보고서를 작성합니다. [설치](#빠른-시작) · [검증 범위와 미실시 항목](docs/education/SCOUT_CLASSROOM_VERIFICATION.md) · [공개 릴리스](https://github.com/hacknyang-back/Kali-Security-Center-KSC/releases/latest)

<a href="docs/screenshots/ksc-dashboard.webp"><img src="docs/screenshots/ksc-dashboard.webp" alt="KSC 대시보드 — Kali 시스템 상태와 Scout 시작 안내" width="100%"></a>

<sub>v1.7.0 대시보드(프로젝트가 없는 빈 상태 그대로, 시험 컴퓨터는 Ubuntu 24.04). 컴퓨터 이름과 사설 IP는 가렸습니다.</sub>

## 핵심 기능

| | 기능 | 할 수 있는 일 |
| --- | --- | --- |
| 🧭 | **Easy Center** | 11개 시나리오, 48단계의 안내형 실습. 진행 상황은 프로젝트별로 저장됩니다. |
| 🛡️ | **진단 → 조치 → 보고** | 범위 검증, 명령어 미리보기, 발견 사항 정리, 재검증, HTML·Markdown·JSON·CSV 보고서 |
| 📚 | **Learning Center** | 학습 카드 88종, 퀴즈, 단계별 그림, CVE·CWE·CVSS·OWASP 지식 DB |
| 🧰 | **Tool Discovery** | 도구 96개 검색·필터, 10쌍 비교, 설치 상태 감지. OSINT 웹 서비스 8종(urlscan.io·Netlas·Epieos·WhatsMyName·Forensically·Blacklight·GrayHatWarfare·Overpass Turbo)은 **링크와 학습 자료만** 제공하며 KSC가 실행하거나 조회하지 않습니다 |
| 🔁 | **재검증 신뢰성 · 근거 흐름** | 끝까지 성공했고 원래 탐지 범위를 포함하는 재검사만 "재검증: 재현 안 됨"으로 바꿉니다. 실패·범위가 다른 재검사는 "판단 보류"로 남깁니다. 발견 사항마다 탐지 신뢰도와 상태를 따로 표시하고, 근거 흐름(대상 → 최초 탐지 작업·명령 → 기록된 근거 → 상태 변경 → 재검사)은 저장된 기록만 보여 줍니다. 대시보드·보고서에는 실행 기록으로 만든 검사 범위(coverage)가 들어갑니다 |
| 🤖 | **AI 탑승 센터** | 이 컴퓨터에 설치·로그인된 Claude Code 또는 Codex를 분석가로 태웁니다. AI는 실제 관측 데이터를 읽고 진단을 **제안**만 하며, 실행은 사람이 승인할 때만 일어납니다. AI 세션이 없으면 사용자 모드로 기존과 똑같이 동작합니다. |
| 🎨 | **골라 쓰는 화면** | HackNyang 공통 틀(HSF 1.3.0)의 디자인 네 가지(클래식 · 엠버 · 아레나 · 한 화면)와 라이트·다크, 제품군 안에서 KSC를 구분하는 **Scout 블루**, 한국어·English, 원리 카드·단계 안내·안전 실습 안내·도구 지원 형태 배지 |
| 🔍 | **Security & Trust** | 이 프로그램 자체의 보안 검사 결과·수정 이력·미검증 항목을 앱 안에서 확인(관리 → 보안 검증) |

## 디자인 네 가지

| 클래식 (기본) | 엠버 |
| --- | --- |
| ![클래식 대시보드](docs/screenshots/design-classic.webp) | ![엠버 대시보드](docs/screenshots/design-ember.webp) |
| **아레나**: 게임 화면 같은 판과 큰 숫자 | **한 화면**: 스크롤 없이 모든 상태를 한 장에 |
| ![아레나 대시보드](docs/screenshots/design-arena.webp) | ![한 화면 대시보드](docs/screenshots/design-dense.webp) |

<sub>그림의 자산과 발견 사항은 화면을 보여 주려고 넣은 예시이고, 실제로 점검한 결과가 아닙니다. 구조: [공통 틀 적용 기록](docs/design/HSF.md)</sub>

## 화면 둘러보기

> **촬영 환경** · v1.7.0의 클래식 디자인을 **Ubuntu 24.04 시험 컴퓨터**에서 찍었습니다(1440×900, `scripts/readme_shots.py`). Kali가 아니라서 도구 설치 표시가 Kali와 다릅니다. 프로젝트, 자산, 발견 사항은 화면을 보이려고 넣은 **예시 데이터**(문서용 주소 `192.0.2.0/24`, `198.51.100.0/24`)이고 어떤 대상도 점검하지 않았습니다. 다른 화면은 [스크린샷 갤러리](docs/SCREENSHOTS.md)에 있습니다. 마스코트 자리만 2026-12-26에 새 그림으로 바꿔 넣었습니다.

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
<td width="50%" valign="top"><a href="docs/screenshots/ksc-dashboard-project.webp"><img src="docs/screenshots/ksc-dashboard-project.webp" alt="대시보드(프로젝트)" width="100%"></a><br><b>대시보드 · 프로젝트</b><br><sub>예시 데이터를 넣은 프로젝트. 맨 위 판정이 범위, 위험, 덜 끝난 검사를 알립니다</sub></td>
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

## Academy 수업

정보보안 교육 과정에서 19단원을 이어서 학습하고, 11단원에서 검사 조건과 정상 기능을 대조할 수 있습니다. 19단원의 저장 기록은 A4 인쇄 화면에서 다시 열 수 있습니다. [강사용 가이드](docs/education/INSTRUCTOR_GUIDE.md) · [학생용 양식](docs/education/STUDENT_WORKSHEET.md)

## 빠른 시작

**필요한 것:** Kali Linux, 일반 사용자 계정(root 불가), `git`, Python 3(`venv` 포함), 설치 때의 인터넷 연결

### 1. 설치하고 실행

```bash
git clone https://github.com/hacknyang-back/Kali-Security-Center-KSC.git
cd Kali-Security-Center-KSC
./install.sh
KSC_PORT=8001 ./run.sh
```

브라우저에서 **http://127.0.0.1:8001** 을 엽니다.

- `install.sh`는 프로젝트 안의 `.venv`에만 설치하며 `sudo`를 쓰지 않습니다.
- `KSC_PORT`를 빼고 `./run.sh`만 실행하면 **8000**번부터 사용합니다. `VERSION`이 `-dev`로 끝나는 개발 빌드만 **8010**번 포트와 별도 데이터 폴더(`~/.local/share/ksc-dev`)를 기본값으로 씁니다. 정식 버전은 8000번과 `~/.local/share/ksc`를 씁니다.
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
| 새 버전으로 올리기 | `git fetch --tags && git checkout v1.8.0`, `./install.sh`, 그다음 재시작. 데이터는 그대로 남습니다 |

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
- **인증과 증거** 관리자 비밀번호의 scrypt 해시, 세션 쿠키, CSRF 검증, 로그인 실패 제한(컴퓨터당 1분 5회, 메모리 기반)을 적용합니다. 업로드 파일은 읽기 전용으로 보관하고 SHA-256으로 무결성을 다시 확인할 수 있습니다.

## Security Assurance & Trust Center

### 검증 결과 (v1.4.2)

v1.4.2는 AI 기능을 붙이기 전, 단독으로 동작하는 Scout의 **안정 기준선**입니다. 아래 수치는 저장소의 검증 보고서에 기록된 **v1.4.2 시점의 실측값**입니다. AI 탑승 기능의 보안·회귀 검증(STEP 09-A)은 별도 기록입니다 → [AI 보안 검증 기록](docs/AI_SECURITY_REPORT.md).

> **평가 범위 구분.**
> - 이 절의 보안 검증(Bandit · ZAP · ClamAV · TShark 등 17개 항목)은 **v1.4.2에 대해 수행한 것**입니다.
> - AI 탑승의 보안·회귀 검증(STEP 09-A)은 **AI 개발 커밋 시점의 코드**에 대해 수행한 것입니다([기록](docs/AI_SECURITY_REPORT.md)).
> - 그 뒤의 **디자인 시스템·Scout 통합(STEP 11)은 새로 검증하지 않았고** 앞의 두 검증을 다시 실행하지도 않았습니다. 앱의 보안 검증 화면이 "검증한 빌드와 소스가 다름" 경고를 표시하는 이유입니다.
> - 그 통합(STEP 11) 시점에 새로 수행한 것은 **자동 테스트 377개 통과**(기존 진단·교육·보안 테스트와 AI 테스트 전체 + 디자인 4)와 브라우저 점검(콘솔·HTTP 오류, 이미지 로딩, 라이트·다크, 한국어·English, 모바일 폭, AI 화면 포함)입니다. STEP 11이 서버 Python 코드에서 바꾼 것은 `ksc/app.py` 8줄(이미지 경로, 읽기 전용 범위 개수 조회, 파비콘 경로)뿐이며 범위 검증·실행·인증·감사 코드는 바꾸지 않았습니다. → [디자인 문서](docs/design/README.md)
> - **2026-12-15 변경(재검증 규칙·OSINT 학습 자료·근거 흐름)은 진단 판단 코드를 바꿨습니다.** 그런데도 그 직후에는 위 보안 검증 도구(Bandit · pip-audit · ZAP 등)를 다시 실행하지 않았고, 한 것은 자동 테스트와 브라우저 점검, push 대상 커밋의 Gitleaks 검사뿐이었습니다. v1.5.0 릴리스 점검(2026-12-16)에서 Bandit · pip-audit · ZAP(로그인 전만)을 다시 실행했습니다([변경 이력](CHANGELOG.md)).
> - **같은 날의 UI 개편(STEP 11-B)은 화면 계층(CSS·템플릿)만 바꿨고** 서버 Python 코드는 한 줄도 바꾸지 않았습니다. 새로 수행한 것은 자동 테스트 468개와 화면 감사(67개 화면 × 1440·768·390 × 라이트·다크 × 한국어·English)이며, Bandit · pip-audit · ZAP은 그때는 다시 실행하지 않았고, v1.5.0 릴리스 점검에서 실행했습니다.

### 검증 범위 (v1.7.2, 2026-12-26)

**Ubuntu 24.04 컨테이너(커널 6.18)이고 Kali가 아닙니다.** 하나씩의 방법과 결과는 [검증 기록](VERIFICATION.md)의 1.7.2 절에 있습니다.

| 항목 | 결과 |
| --- | --- |
| 저장소 전체 보안 점검 | 후보 141개를 확인해 원인별로 **약점 43개를 고침** ([점검 기록](docs/security/2026-12-26-full-review.md)) |
| 자동 테스트 (`pytest`) | **909개 통과**, 실패 · 건너뜀 0. 새 시험 90개 가운데 78개는 v1.7.1에서 실패하고, 나머지는 되던 것을 지키는 시험 |
| 실제 도구 | Nmap · 웹 점검 · sslscan · Nikto · Nuclei(4분 50초) · dumpcap → TShark, 결과 파일 가져오기 9종. 찾은 문제를 고치고 재검증하는 흐름까지 |
| 화면 감사 | 2,490회(83개 화면 × 30개 조합), 콘솔 · HTTP 오류 0. 글자가 칸을 넘는 곳 3군데를 고치고 다시 확인 |
| 업그레이드 | v1.7.1 코드가 만든 데이터 폴더를 열어 기록 수가 같고 48개 화면이 모두 열림 |
| 실제 Kali, 실제 AI 세션, Chromium 외 브라우저, ZAP · pip-audit | **NOT TESTED** ([사람이 확인할 것](docs/TO_VERIFY.md)) |

### v1.7.0의 검증 범위 (2026-12-25)

자동 테스트는 **818개 통과, 1개 실패, 건너뜀 0**입니다. 실패한 1개는 AI 탑승의 격리 시험으로, 커널 6.12 이상이 필요한데 시험 컴퓨터가 6.8이라서이고 v1.6.1도 같은 곳에서 똑같이 실패합니다. 새로 설치, v1.6.1 데이터의 복사본으로 올리기, 네 디자인에서 동의 확인 · 실행 중 표시 · 중지 단추를 누르는 것까지 **Ubuntu 22.04**에서 확인했습니다. **실제 Kali, 실제 AI 세션, Chromium 외 브라우저는 아직 확인하지 않았습니다.** [검증 기록](VERIFICATION.md) · [사람이 확인할 것](docs/TO_VERIFY.md)

### v1.6.1의 검증 범위 (2026-12-23)

아래는 **v1.6.1에서 실제로 실행한 것과 하지 않은 것**입니다. 위 v1.4.2 표의 PASS를 이 버전의 결과로 읽지 마세요. 확인한 곳은 **Ubuntu 24.04 컨테이너(커널 6.18)이고 Kali가 아닙니다.** 이전 버전의 점검 결과는 [검증 기록](VERIFICATION.md)과 [변경 이력](CHANGELOG.md)에 있습니다.

| 항목 | 결과 | 비고 |
| --- | --- | --- |
| 전체 코드 보안 점검 | **진짜 약점 24개를 찾아 모두 고침** | Cloudflare 보안 점검 스킬 + 코드에서 재확인. 높음 0 · 중간 4 · 낮음 20 ([점검 기록](docs/security/2026-12-23-cloudflare-security-audit.md)) |
| 자동 테스트 (`pytest`) | **812개 통과** | 실패·건너뜀 없음. 새 시험 100개를 v1.6.0에서 돌리면 79개가 실패하고, 21개는 원래 되던 것을 지키는 시험 |
| 실제 도구 실행 | 확인 | Nmap 7.94 · Nuclei 3.11.1(공식 템플릿 10.5.4) · Nikto 2.6.1 · WhatWeb 0.5.5 · sslscan · curl · dumpcap → TShark를 같은 컴퓨터의 연습 서버에 실행. Nmap이 제외한 서버로 따라가지 않는 것은 그 서버의 접속 기록으로 확인 |
| 화면 감사 | **1,236회 방문, 오류 0** | 1440 · 768 · 390 × 라이트 · 다크 × 한국어 · English. 콘솔 · HTTP 오류 · 넘침 |
| 설치와 업그레이드 | 통과 | 새로 설치, v1.6.0 데이터 폴더로 올리기 |
| 정적 분석 (Bandit) · 의존성 (pip-audit) · 비밀정보 (Gitleaks) | **높음 0 · 0건 · 0건** | 보통 27 · 낮음 55. 비밀정보로 표시된 4건은 디자인 파일의 해시와 시험에 쓴 공개 예제 토큰(오탐) |
| 실제 Kali, 실제 AI 세션, Chromium 외 브라우저, ZAP · ClamAV · 외부 통신 관찰 | **NOT TESTED** | [사람이 확인할 것](docs/TO_VERIFY.md) |

- 앱의 관리 → 보안 검증 화면은 2026-12-11 빌드(`8d2627e`)의 기록이라 이 빌드와 다르다는 경고를 계속 표시합니다. 그 경고가 맞습니다.
- 한 사람이 쓰는 로컬 설치(기본 `127.0.0.1`)만 가정합니다. 외부에 열거나 여러 사용자 서비스로 쓰는 것은 검증하지 않았습니다.

**기능 검증** (v1.4.2 시점, [docs/verification/](docs/verification/FUNCTIONAL_AUDIT.md))
- 기능 70개를 실제 도구와 로컬 실습 대상(127.0.0.1)으로 검증하고 원본 출력과 화면·DB를 대조했습니다. 결함 12건(High 1 · Medium 6 · Low 5)을 수정하고 재검증했습니다.
- Nmap, 웹 점검(curl), SSLScan, WhatWeb을 실제로 실행해 결과 저장까지 확인했습니다.
- 자동 테스트 276개 통과(기능 회귀 + 전 경로 인증·CSRF·입력 검증 + Security & Trust).

**보안 검증** ([공개 보고서](docs/SECURITY_AND_TRUST.md) · [상세 기록](docs/SECURITY_ASSURANCE_REPORT.md))

<a href="docs/screenshots/ksc-trust.webp"><img src="docs/screenshots/ksc-trust.webp" alt="보안 검증 · Security & Trust 화면" width="100%"></a>

<sub>앱의 관리 → 보안 검증 화면. 실행 중인 빌드가 검증한 빌드와 다르면 경고가 표시되며, 이 스크린샷의 빨간 경고가 그 예입니다. v1.4.2 이후의 변경(AI 탑승, UI 변경 STEP 11)으로 빌드가 검증 당시(2026-12-11, 기준 커밋 `8d2627e`)와 달라졌다는 뜻입니다. 이후 버전의 점검 결과는 이 README의 검증 범위 표에 있으며, 이 화면의 기록은 갱신하지 않았습니다.</sub>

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

- **로그인 시도 제한이 약함** — 컴퓨터당 1분 5회 실패 제한은 있지만 메모리에만 기록되어 재시작하면 초기화되고, 계정 잠금은 없습니다.
- **LAN 공개 시 평문 HTTP** — `KSC_BIND=0.0.0.0`이면 비밀번호가 암호화되지 않고 전송됩니다. SSH 터널을 권장합니다.
- **CSP 인라인 스타일 허용** — 스크립트는 인라인을 허용하지 않습니다.
- **SHA256SUMS 미서명** — 손상은 찾지만 저장소 자체를 바꿀 수 있는 공격자의 변조는 막지 못합니다.
- **강제 종료 시 도구 프로세스 잔류 가능** — 서버가 SIGKILL로 죽으면 실행 중이던 외부 도구가 KSC를 다시 시작할 때까지 계속 돌 수 있습니다. 다시 시작하면 남은 도구를 끝내고 작업을 '중단됨'으로 표시합니다(1.7.2부터).
- **데이터베이스·증거 파일 미암호화** — 홈 디렉터리 권한에 의존합니다.
- **원격 실습 VM 대상 진단 미검증** — 모든 실측은 같은 PC의 실습 대상으로 했습니다.
- **메모리 부족(1.9GB VM)으로 완료하지 못한 검사** — 수정 후 로그인 전 ZAP 전체 재스캔, ZAP DOM XSS 규칙, 전체 브라우저 회귀(영어·390px·콘솔 오류). 해당 분야가 PASS여도 이 하위 검사는 완료되지 않았습니다.
- **v1.6.1에서 알려진 제한 (2026-12-23)** — 전체 목록과 피하는 방법은 [사람이 확인할 것 §6](docs/TO_VERIFY.md#6-알려진-한계)
  - **v1.4.2 이전에 "재검증 완료"가 된 항목은 잘못 표시됐을 수 있습니다.** 판단 결함은 v1.5.0에서 고쳤지만 이미 저장된 상태는 고치지 않았습니다. 중요한 항목은 다시 검사하세요.
  - v1.5.0에서 Nuclei로 찾은 것과 이름 주소에서 Nikto로 찾은 것은 자동으로 재검증되지 않습니다. OpenVAS · Trivy · Checkov · PingCastle · airodump-ng · 가져온 Lynis 보고서도 검사 범위를 알 수 없어 마찬가지입니다(상태는 직접 바꿀 수 있습니다).
  - HTTPS에서 이름으로 사이트를 고르는 서버는 WhatWeb · Nikto에 기본 사이트로 답할 수 있습니다.
  - 서버가 모든 요청에 오류 페이지로 답하면 고치지 않은 문제도 '재검증: 재현 안 됨'이 될 수 있습니다. 재진단 전에 사이트가 정상인지 확인하세요.
  - UI는 Chromium에서만 확인했습니다. OSINT 웹 서비스 8종은 링크와 학습 자료뿐입니다.
  - 브랜드색(Scout 블루)은 정보색과 가깝습니다. 정보 알림은 아이콘과 문구로 구분됩니다.
- 일부 결과 가져오기(OpenVAS·PingCastle·Suricata·airodump)는 공개 형식 예시 데이터로만 검증했습니다. 대상 환경은 Kali Linux이며, 예를 들어 Ubuntu 22.04의 curl 7.81 실물에서는 확인하지 않았습니다.

## AI Agent Boarding

Claude Code 또는 Codex를 Scout에 **분석가**로 태웁니다. v1.5.0부터 들어 있습니다. 사이드바의 **AI 탑승 센터**에서 사용합니다.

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

**상태 — 아래 제한을 함께 읽으세요.**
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
| **13** | **KSC v1.6.0 정식 릴리스 — 범위·격리·안정성·결과 정확성** | **Completed** (2026-12-23) — 자동 테스트 712개 통과 · 독립 검토 반영 · 실제 도구 확인(컨테이너) · **실제 Kali 확인은 [남아 있음](docs/TO_VERIFY.md)** ([기록](docs/verification/IMPROVEMENT_2026-12-22.md)) |
| **14** | **KSC v1.6.1 정식 릴리스 — 보안 점검과 약점 24개 수정** | **Completed** (2026-12-23) — 전체 코드 점검(중간 4 · 낮음 20) · 기능 결함 1개 · 자동 테스트 812개 통과 · **실제 Kali 확인은 [남아 있음](docs/TO_VERIFY.md)** ([점검 기록](docs/security/2026-12-23-cloudflare-security-audit.md)) |
| **15** | **KSC v1.7.0 — 공통 틀(HSF 1.3.0)과 디자인 네 가지** | **Completed** (2026-12-25) — 화면만 변경 · **실제 Kali 확인은 [남아 있음](docs/TO_VERIFY.md)** ([기록](docs/design/HSF.md)) |
| **16** | **라이선스(Apache-2.0), 개발 기록과 발행 문** | **Completed** (2026-12-25) — 실행 파일은 그대로, v1.7.1에 함께 나감 ([개발 기록](DEV_LOG.md)) |
| **17** | **KSC v1.7.1 — 마스코트 Scout 교체** | **Completed** (2026-12-26) — 그림과 경로만 변경 · 자동 테스트 819개 통과(Kali) · **실제 Kali에서 도구로 점검하는 확인은 [남아 있음](docs/TO_VERIFY.md)** ([기록](VERIFICATION.md))
| **18** | **KSC v1.7.2 — 저장소 전체 보안 점검과 약점 43개 수정** | **Completed** (2026-12-27) — 결과가 확인한 만큼만 말하게 함 · 밖으로 나가는 글 · 점검 범위 · 큰 결과와 나쁜 파일 · 로그인과 AI 상자 · **실제 Kali 확인은 [남아 있음](docs/TO_VERIFY.md)** ([점검 기록](docs/security/2026-12-26-full-review.md)) |

<sub>번호는 개발 이력 그대로이며 순서가 연속적이지 않습니다. STEP 11과 11-B는 UI만 바꿨고 진단 실행·범위·인증 로직은 바꾸지 않았습니다. 11-A는 재검증·결과 표시 로직을 바꿨습니다. 이 저장소의 main이 이후 개발의 단일 기준선입니다.</sub>

### v1.7.2에서 달라진 것

저장소 전체를 다시 점검하고 약점 43개를 고쳤습니다. 하나씩 무엇이 문제였고 왜 생겼고 어떻게 고쳤는지는 **[점검 기록](docs/security/2026-12-26-full-review.md)** 에 있습니다. 배우는 자료로 읽어도 좋습니다.

- **결과가 확인한 만큼만 말합니다**: 아무도 답하지 않은 점검은 "완료"가 아니라 "응답한 장비 없음"이고, 답이 없는 포트는 "닫힘"이 아니라 "필터링됨"입니다. 여러 도구가 찾은 문제는 그 도구가 모두 다시 봐야 고친 것으로 셉니다.
- **허락한 곳에만 접속합니다**: 점검 대상이 인증서나 응답에 적어 주는 주소로 갈 수 있는 Nuclei 템플릿을 뺍니다. 못된 연습 서버로 재 보니 v1.7.1은 허락받지 않은 서버에 6번 접속했고 이제는 0번입니다.
- **큰 결과와 나쁜 파일을 견딥니다**: 가져온 파일은 상한이 있는 별도 프로세스에서 읽습니다. 발견 사항과 장비가 20,000개여도 화면이 1초 안에 열립니다.
- **밖으로 나가는 글이 줄었습니다**: AI로 보내는 글과 보고서에서 비밀 값과 개인 정보를 더 걸러 냅니다.
- **서버를 켤 때마다 다시 로그인합니다.**

### v1.7.1에서 달라진 것

마스코트 Scout의 그림만 바꿨습니다. 옛 로봇 냥이 대신 HackNyang 홈페이지의 Scout 카드 그림(둥근 파란 테두리)을 메뉴, 로그인, 안내 화면, 정보 화면, 다이어그램의 KSC 노드, 브라우저 탭 아이콘에 씁니다. 진단 도구, 명령, 범위 검증, 로그인, 데이터는 바뀌지 않았습니다. 그림의 출처와 SHA-256은 [PROVENANCE](docs/brand/PROVENANCE.md)에 있고, 문서의 화면 사진은 다시 찍지 않고 마스코트 자리만 바꿔 넣었습니다.

### v1.7.0에서 달라진 것

메뉴, 위쪽 막대, 표, 단추를 HackNyang 제품이 함께 쓰는 공통 틀(HSF 1.3.0)로 옮겼습니다. 진단 도구, 명령, 범위 검증, 로그인, 데이터는 바뀌지 않았습니다.

- **디자인 네 가지**: 위쪽 막대의 화면 모양 단추에서 고릅니다. 고르지 않으면 클래식입니다.
- **범위가 늘 보입니다**: 고른 프로젝트의 승인된 범위 개수가 모든 화면의 위쪽 막대에 있습니다. 범위가 없으면 경고색입니다.
- **판정 한 줄**: 대시보드 맨 위에서 범위, 미해결 긴급·높음, 덜 끝난 검사, 실행 중인 작업을 한 문장으로 알려 줍니다. 점검한 적이 없으면 "정상"이라고 하지 않습니다.
- **이어받는 것**: 쓰던 밝기와 접은 메뉴는 처음 열 때 한 번 옮겨 옵니다.

### v1.6.1에서 달라진 것

보안 점검 스킬로 코드 전체를 점검하고 약점 24개를 고쳤습니다. 하나씩 무엇이 문제였고 왜 생겼고 어떻게 고쳤는지는 **[점검 기록](docs/security/2026-12-23-cloudflare-security-audit.md)** 에 있습니다. 배우는 자료로 읽어도 좋습니다.

- **점검 범위**: Nmap의 버전 확인과 스크립트가 제외한 서버로 따라가지 않습니다. 이름 하나에 서버가 여러 대면 같은 서버를 다시 점검했을 때만 재검증으로 셉니다.
- **나쁜 서버와 나쁜 파일**: 대상이 끝없이 긴 답을 보내거나 아주 큰 결과 파일을 가져와도 KSC와 이 컴퓨터가 멈추지 않습니다.
- **로그인과 접속**: 시도 제한을 피해 갈 수 없고, 비밀번호를 바꾸면 복사된 쿠키는 쓸 수 없습니다. 다른 이름으로 들어온 요청(DNS 재바인딩)을 거절합니다.
- **AI 탑승**: 읽고 있던 제안의 자리가 바뀌지 않고, 가져온 파일의 글이 확인 없이 AI로 가지 않습니다.
- **결과 정확성**: 정상 인증서에 "TLS 인증서 검증 실패"가 붙지 않습니다. 이전 버전의 이 결과는 다시 확인하세요.

업그레이드할 때 볼 것은 [변경 이력](CHANGELOG.md)의 "업그레이드"에 있습니다.

- **STEP 08 계획:** HackNyang FAC Aegis(방화벽)와 연동한 Red Team / Blue Team 통합 검증.
- 모든 AI 진단과 통합 실증은 **허가된 격리 실습 환경**과 **등록된 진단 범위** 안에서만 수행합니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [아키텍처](ARCHITECTURE.md) | 모듈, 실행 흐름, 카탈로그와 시나리오 구조 |
| [프로젝트 상태](PROJECT_STATUS.md) · [변경 이력](CHANGELOG.md) | 버전별 구현 현황과 남은 과제 |
| [검증 기록](VERIFICATION.md) · [콘텐츠 검증](docs/CONTENT_VERIFICATION.md) | 자동 테스트, 브라우저 점검, 도구 출력 및 교육 자료 검증 |
| [보안 검증 현황 (Security & Trust)](docs/SECURITY_AND_TRUST.md) | 이 프로그램 자체의 보안 검사 결과·수정 이력·미검증 항목. 앱의 관리 → 보안 검증 화면과 같은 기록 |
| [**보안 점검 기록 (2026-12-26)**](docs/security/2026-12-26-full-review.md) | 저장소 전체 점검, 약점 43개. "못 봤다"와 "없다"를 구별하기, 상한은 언제 걸어야 하나 |
| [**보안 점검 기록 (2026-12-23)**](docs/security/2026-12-23-cloudflare-security-audit.md) | 약점 24개: 무엇이 문제였고, 왜 생겼고, 어떻게 고쳤나 |
| [**공통 틀 적용 기록**](docs/design/HSF.md) | HSF 1.3.0: 무엇을 공통 틀이 그리고 무엇을 KSC가 그리나, 디자인 네 가지, 업데이트 방법 |
| [**사람이 확인할 것**](docs/TO_VERIFY.md) | v1.7.2에서 아직 확인하지 않은 것, Kali에서 확인할 방법과 합격 기준, 알려진 한계 |
| [v1.6.0 개선 결과](docs/verification/IMPROVEMENT_2026-12-22.md) | 변경·시험·독립 검토·달라진 동작 |
| [선택 도구 안내](docs/USER_ACTIONS.md) · [문제 해결](TROUBLESHOOTING.md) | 실습 환경 준비, 선택 의존성, 설치·로그인 문제 |
| [AI 탑승](docs/AI_BOARDING.md) · [AI 보안 검증 기록](docs/AI_SECURITY_REPORT.md) | AI Agent Boarding 설계·격리·한계(STEP 07), 보안·회귀 검증과 고친 문제·미검증 항목(STEP 09-A) |
| [로컬 연구 릴리스](docs/LOCAL_RELEASE.md) · [사용 경험과 개선 요구](docs/USER_FEEDBACK.md) | 로컬 보존 버전(`v1.5.0-local.2`)의 설치본 확인, 사용 기록과 개선 후보 |
| [스크린샷 갤러리](docs/SCREENSHOTS.md) | 제품 화면 24장(v1.7.0, 2026-12-24)과 이전 UI로 남은 화면(v1.5.0), 그리고, 별도 구분한 v1.4.2 시점 증거 화면(`docs/screenshots/v1.4.2-evidence/`, 이전 UI 원본) |
| [디자인 시스템·Scout 통합](docs/design/README.md) · [Scout 자산 출처](docs/brand/PROVENANCE.md) · [냥이 자산 인벤토리](docs/design/SCOUT_ASSET_INVENTORY.md) | HackNyang Design System 1.0.0 적용 범위, Scout 자산 출처·사용 규칙, 변경 전후 캡처 |
| [요구사항](docs/REQUIREMENTS.md) | 제품 요구와 개발 목표 |

## 버전 및 릴리스

- **최신 정식 버전: v1.7.2** (2026-12-27). 이 저장소의 `main`, 태그 `v1.7.2`, GitHub Release "HackNyang KSC Scout v1.7.2"입니다.
- 지난 버전: v1.7.1 (2026-12-26, 태그 `v1.7.1`) — 마스코트 Scout 교체. v1.7.0 (2026-12-25, 태그 `v1.7.0`) — 공통 틀(HSF 1.3.0)과 디자인 네 가지. v1.6.1 (2026-12-23, 태그 `v1.6.1`) — 보안 점검에서 찾은 약점 24개 수정. v1.6.0 (2026-12-23, 태그 `v1.6.0`) — 제외 대상, 프로젝트 격리, 안정성, 결과 정확성. v1.5.0 (2026-12-16, 태그 `v1.5.0`) — AI Agent Boarding, Design System·Scout, 재검증 신뢰성·OSINT 학습 자료·근거 흐름, Scout 블루 UI가 처음 들어간 버전입니다.
- `main`은 개발의 단일 기준선이며 `VERSION`이 `-dev`로 끝나면 개발 빌드입니다.
- 로컬 보존 태그 `v1.5.0-local.1`·`v1.5.0-local.2`(STEP 10-A, 개인 연구용)는 그대로입니다. `local.1`은 알려진 보안 문제(SEC-20·SEC-21)가 있어 AI 탑승에는 쓰지 않습니다.
- 변경 내용은 [CHANGELOG](CHANGELOG.md), 개발 이력 브랜치 `feature/ai-agent-boarding`·`feature/hacknyang-design-system`은 보존합니다.

## 라이선스

[Apache License 2.0](LICENSE)입니다. 누구나 무료로 쓰고, 고치고, 나눠 줄 수 있습니다. 나눠 줄 때는 `LICENSE`와 [NOTICE](NOTICE)를 함께 넣고, 고친 파일에는 고쳤다고 적어 주세요. 들어 있는 글꼴, 아이콘, 공통 틀은 자기 라이선스를 그대로 따릅니다([NOTICE](NOTICE)). HackNyang 이름과 고양이 그림은 이 라이선스에 들어 있지 않습니다([이름과 그림](BRAND.md)).

<div align="center">
  <sub>Product design by HackNyang · Kali Linux 및 OffSec과 독립적으로 개발된 프로젝트</sub>
</div>
