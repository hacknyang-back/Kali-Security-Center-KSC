<div align="center">

<img src="docs/screenshots/banner.webp" alt="HackNyang KSC — Kali Security Center" width="100%">

# HackNyang KSC

**Kali Security Center** · 마스코트 **Scout** · Kali Linux 보안 진단 및 실습 교육 플랫폼<br>
<sub>Run real security tools on authorized targets, and learn what they do.</sub>

![Kali Linux](https://img.shields.io/badge/Kali_Linux-557C94?logo=kalilinux&logoColor=white)
![Python](https://img.shields.io/badge/Python-FastAPI-3776AB?logo=python&logoColor=white)
![Web UI](https://img.shields.io/badge/UI-Web-2ea44f)
![Port 8001](https://img.shields.io/badge/Port-8001-blue)
![Language](https://img.shields.io/badge/%ED%95%9C%EA%B5%AD%EC%96%B4-English-8957e5)
![Education](https://img.shields.io/badge/%EC%8B%A4%EC%8A%B5%C2%B7%EA%B5%90%EC%9C%A1-HackNyang-f59e0b)
![Version](https://img.shields.io/badge/version-1.4.2-555)

[빠른 시작](#빠른-시작) · [핵심 기능](#핵심-기능) · [화면 둘러보기](#화면-둘러보기) · [Easy Center](#easy-center--안내를-따라-하는-실습) · [승인 범위](#프로젝트승인-범위-기반-보안-구조) · [Security & Trust](#security-assurance--trust-center) · [AI 개발 상태](#ai-기능의-별도-개발-상태) · [개발 진행도](#개발-진행도) · [설치](#빠른-시작) · [문서](#문서)

</div>

---

**HackNyang KSC**(Kali Security Center, 마스코트 Scout)는 **허가된 대상**을 점검하고, 결과의 의미와 조치 방법까지 익히는 로컬 웹 콘솔입니다. 실행 전에 실제 명령어와 옵션 설명을 보여 주고, 발견 사항을 조치·재검증·보고서로 이어 줍니다. KSC 자체가 하나의 살아 있는 정보보안 교재를 목표로 합니다.

<a href="docs/screenshots/ksc-dashboard.webp"><img src="docs/screenshots/ksc-dashboard.webp" alt="KSC 대시보드 — Kali 시스템 상태와 Scout 시작 안내" width="100%"></a>

<sub>Kali Linux에서 실행한 최신 대시보드(프로젝트가 없는 빈 상태 그대로). 호스트의 사설 IP는 가렸습니다.</sub>

## 핵심 기능

| | 기능 | 할 수 있는 일 |
| --- | --- | --- |
| 🧭 | **Easy Center** | 11개 시나리오, 48단계의 안내형 실습. 진행 상황은 프로젝트별로 저장됩니다. |
| 🛡️ | **진단 → 조치 → 보고** | 범위 검증, 명령어 미리보기, 발견 사항 정리, 재검증, HTML·Markdown·JSON·CSV 보고서 |
| 📚 | **Learning Center** | 학습 카드 80종, 퀴즈, 단계별 그림, CVE·CWE·CVSS·OWASP 지식 DB |
| 🧰 | **Tool Discovery** | 도구 88개 검색·필터, 10쌍 비교, 설치 상태 감지 |
| 🎨 | **통일된 교육형 UI** | HackNyang Design System 1.0.0 기반 라이트·다크 테마, 한국어·English, 원리 카드·단계 안내·안전 실습 안내·도구 지원 형태 배지 |
| 🔍 | **Security & Trust** | 이 프로그램 자체의 보안 검사 결과·수정 이력·미검증 항목을 앱 안에서 확인(관리 → 보안 검증) |

## 화면 둘러보기

> **촬영 환경** · 최신 이미지는 이 저장소의 현재 코드를 Kali Linux에서 실행해 촬영했습니다(1440×900). 프로젝트는 `127.0.0.1`만 범위로 둔 연습 프로젝트 하나이고 스캔은 그 대상에 한 번 실행한 것이 전부입니다. 데이터가 없는 화면은 빈 상태 그대로입니다. 이미지를 누르면 크게 볼 수 있습니다.

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-easy-center.webp"><img src="docs/screenshots/ksc-easy-center.webp" alt="Easy Center" width="100%"></a><br><b>Easy Center</b><br><sub>상단의 Scout 안내자와 분야별 학습 카드</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-projects.webp"><img src="docs/screenshots/ksc-projects.webp" alt="프로젝트·범위" width="100%"></a><br><b>프로젝트·승인 범위</b><br><sub>범위가 있어야 실행됩니다 · 기본 거부</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-network-discovery.webp"><img src="docs/screenshots/ksc-network-discovery.webp" alt="네트워크 탐색" width="100%"></a><br><b>네트워크 탐색</b><br><sub>도구 지원 형태 배지 · 승인 범위 안내 · 원리 카드</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-vulnerabilities.webp"><img src="docs/screenshots/ksc-vulnerabilities.webp" alt="취약점 진단" width="100%"></a><br><b>취약점 진단</b><br><sub>결과가 없으면 없는 그대로(빈 상태)</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-learning-center.webp"><img src="docs/screenshots/ksc-learning-center.webp" alt="교육센터" width="100%"></a><br><b>교육센터</b><br><sub>원리 · 도구 · 취약점 카드</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/ksc-about.webp"><img src="docs/screenshots/ksc-about.webp" alt="정보" width="100%"></a><br><b>정보 · Scout 브랜드 화면</b><br><sub>Dark · <a href="docs/screenshots/ksc-about-light.webp">Light</a></sub></td>
</tr>
</table>

더 많은 화면 — Light·English 변형, 작업 이력·감사, 자산, 보안 검증, **그리고 v1.4.2 시점에 찍은 41장의 기능 증거 화면** — 은 **[스크린샷 갤러리](docs/SCREENSHOTS.md)** 에 있습니다. 이전 41장은 그 뒤 디자인 통합으로 모양이 바뀐 화면이 많아 갤러리에서만 보여 줍니다(삭제하지 않았습니다).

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
- 모든 결과는 프로젝트별로 분리되고, 실행은 작업 이력과 감사 로그에 남습니다. 대시보드·보고서에는 실제 데이터만 표시하며 교육용 샘플은 SAMPLE 표시와 함께 별도로 다룹니다.

## 88개 도구 카탈로그

<a href="docs/screenshots/ksc-tool-discovery.webp"><img src="docs/screenshots/ksc-tool-discovery.webp" alt="도구 탐험의 활용 방식과 필터" width="100%"></a>

**활용 방식**은 KSC가 도구와 연동하는 방법이며, 모든 도구를 KSC에서 실행하는 것은 아닙니다.

| 활용 방식 | 수량 | KSC에서 할 수 있는 일 |
| --- | ---: | --- |
| 직접 실습 (Run) | 13 | Nmap, curl, sslscan 등 등록된 연동을 화면에서 사용합니다. 도구 설치, 기능별 권한, 프로젝트 범위 등 화면의 실행 조건이 적용됩니다. |
| 결과 가져오기 (Import) | 8 | 지원하는 결과 파일을 업로드하고 형식별로 파싱·분석합니다. |
| 외부 프로그램 (External) | 44 | 도구의 용도, 요구 환경, 설치 정보 또는 공식 문서를 확인합니다. 실행은 외부 환경에서 이루어집니다. |
| 학습 (Learn) | 23 | 도구의 역할, 활용 사례, 관련 학습 자료를 확인합니다. |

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
5. 대상을 고친 뒤 다시 점검해 **재검증 완료**를 확인하고 보고서를 만듭니다.

## 빠른 시작

**필요한 것:** Kali Linux, 일반 사용자 계정(root 불가), `git`, Python 3(`venv` 포함), 설치 때의 인터넷 연결

### 1. 설치하고 실행

```bash
git clone https://github.com/hacknyang-back/kali-security-center.git
cd kali-security-center
./install.sh
KSC_PORT=8001 ./run.sh
```

브라우저에서 **http://127.0.0.1:8001** 을 엽니다.

- `install.sh`는 프로젝트 안의 `.venv`에만 설치하며 `sudo`를 쓰지 않습니다.
- `KSC_PORT`를 빼고 `./run.sh`만 실행하면 **8000**번부터 사용합니다.
- 포트가 사용 중이면 다음 빈 포트를 고릅니다. 터미널에 출력된 주소로 접속하세요.
- 개별 보안 도구는 [선택 도구 안내](docs/USER_ACTIONS.md)를 참고해 설치합니다.

### 2. 최초 로그인

1. 처음 실행한 터미널에서 `First run. Login: admin / ...` 줄을 확인합니다. **이 비밀번호는 한 번만 표시됩니다.**
2. 사용자 `admin`과 그 비밀번호로 로그인합니다.
3. 안내에 따라 새 비밀번호로 바꿉니다.

### 3. 종료와 재실행

| 하고 싶은 일 | 명령 (저장소 폴더에서) |
| --- | --- |
| 종료 | 실행 중인 터미널에서 `Ctrl+C`, 또는 다른 터미널에서 `./run.sh --stop` |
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

v1.4.2는 AI 기능을 붙이기 전, 단독으로 동작하는 Scout의 **안정 기준선**입니다. 아래 수치는 저장소의 검증 보고서에 기록된 **v1.4.2 시점의 실측값**입니다.

> **평가 범위 구분.** 이 절의 보안 검증(Bandit · ZAP · ClamAV · TShark 등 17개 항목)은 **v1.4.2에 대해 수행한 것**이며, 이후의 **디자인 시스템·Scout 통합은 새로 검증하지 않았습니다.** 디자인 통합에 대해 새로 수행한 것은 자동 테스트 280개(기존 276 + 디자인 4)와 브라우저 점검(콘솔·HTTP 오류, 이미지 로딩, 라이트·다크, 한국어·English, 모바일 폭)뿐이며, 범위 검증·실행·인증·감사 코드는 변경하지 않았습니다(서버 Python 코드의 변경은 `ksc/app.py` 8줄 — 이미지 경로, 읽기 전용 범위 개수 조회, 파비콘 경로). 자세한 기록은 [디자인 문서](docs/design/README.md).

**기능 검증** ([docs/verification/](docs/verification/FUNCTIONAL_AUDIT.md))
- 기능 70개를 실제 도구와 로컬 실습 대상(127.0.0.1)으로 검증하고 원본 출력과 화면·DB를 대조했습니다. 결함 12건(High 1 · Medium 6 · Low 5)을 수정하고 재검증했습니다.
- Nmap, 웹 점검(curl), SSLScan, WhatWeb을 실제로 실행해 결과 저장까지 확인했습니다.
- 자동 테스트 276개 통과(기능 회귀 + 전 경로 인증·CSRF·입력 검증 + Security & Trust).

**보안 검증** ([공개 보고서](docs/SECURITY_AND_TRUST.md) · [상세 기록](docs/SECURITY_ASSURANCE_REPORT.md))

<a href="docs/screenshots/ksc-trust.webp"><img src="docs/screenshots/ksc-trust.webp" alt="보안 검증 · Security & Trust 화면" width="100%"></a>

<sub>앱의 관리 → 보안 검증 화면. 실행 중인 빌드가 검증한 빌드와 다르면 경고가 표시되며, 이 스크린샷의 빨간 경고가 그 예입니다. v1.4.2 이후 UI 변경(STEP 11)로 빌드가 검증 당시와 달라졌고 **보안 검증을 다시 하지 않았다**는 뜻입니다.</sub>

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
- 일부 결과 가져오기(OpenVAS·PingCastle·Suricata·airodump)는 공개 형식 예시 데이터로만 검증했습니다. 대상 환경은 Kali Linux이며, 예를 들어 Ubuntu 22.04의 curl 7.81 실물에서는 확인하지 않았습니다.

## AI 기능의 별도 개발 상태

**현재 이 브랜치(main)와 공개 릴리스 v1.4.2에는 AI 기능이 없습니다.** AI 에이전트 연동(Claude Code·Codex)은 별도의 비공개 개발 브랜치에서 개발·검증 중이며, 공개 승인이 나지 않았습니다.

- 개발이 끝난 부분: STEP 07(AI Agent Boarding), STEP 09-A(AI 단독 보안·회귀 검증), STEP 10-A(로컬 전용 연구 버전). 모두 **미공개**입니다.
- AI 제공사의 이용 조건상 배포 적합성이 확인되지 않아 **공개 통합(STEP 10)은 보류**했습니다.
- 설계 원칙: AI는 관측과 제안만 하고, 모든 실행은 사람이 승인하며 기존 범위 검증·작업 엔진을 그대로 거칩니다.
- 관련 문서는 비공개 개발 브랜치에만 있으며 이 저장소에는 포함되어 있지 않습니다.

## 개발 진행도

| STEP | 개발 단계 | 상태 |
| --- | --- | --- |
| 01 | Core Product Development | Completed |
| 02 | Development Environment | Completed |
| 03 | Enterprise UI/UX Redesign | Completed |
| 04 | Deep Functional Audit & Remediation | Completed |
| 05 | Security Assurance & Trust Center | Completed |
| 06 | Stable Baseline Release (v1.4.2) | Completed |
| 07 | AI Agent Boarding | 개발 완료, **미공개** (별도 비공개 브랜치) |
| 09-A | Standalone AI Security & Regression | 개발 검증 완료, **미공개** (별도 비공개 브랜치) |
| 08 | Red Team / Blue Team Integration Validation | Postponed (두 제품을 단독으로 충분히 사용한 뒤 시작) |
| 09 | Final Security & Regression (통합 이후) | Planned |
| 10-A | Local AI Research Release | 로컬 전용, **미공개** |
| 10 | AI-Integrated Public Release | On hold (AI 제공사 이용 조건 검토 후) |
| **11** | **HackNyang Design System & Scout Branding** | **Completed** — Design System 1.0.0 통합 · 고해상도 Scout 교체 · 브랜드 캐릭터와 기능 아이콘 분리(반복 마스코트 제거) · 교육형 UI 컴포넌트 5종 · 자동 테스트 280개 통과(미공개 AI 개발 브랜치 포함 시 377개) |

<sub>번호는 개발 이력 그대로이며 순서가 연속적이지 않습니다. STEP 11은 UI만 바꿨고 진단 실행·범위·인증 로직은 바꾸지 않았습니다.</sub>

- **STEP 08 계획:** HackNyang FAC Aegis(방화벽)와 연동한 Red Team / Blue Team 통합 검증.
- 모든 AI 진단과 통합 실증은 **허가된 격리 실습 환경**과 **등록된 진단 범위** 안에서만 수행합니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [아키텍처](ARCHITECTURE.md) | 모듈, 실행 흐름, 카탈로그와 시나리오 구조 |
| [프로젝트 상태](PROJECT_STATUS.md) · [변경 이력](CHANGELOG.md) | 버전별 구현 현황과 남은 과제 |
| [검증 기록](VERIFICATION.md) · [콘텐츠 검증](docs/CONTENT_VERIFICATION.md) | 자동 테스트, 브라우저 점검, 도구 출력 및 교육 자료 검증 |
| [보안 검증 현황 (Security & Trust)](docs/SECURITY_AND_TRUST.md) | 이 프로그램 자체의 보안 검사 결과·수정 이력·미검증 항목. 앱의 관리 → 보안 검증 화면과 같은 기록 |
| [선택 도구 안내](docs/USER_ACTIONS.md) · [문제 해결](TROUBLESHOOTING.md) | 실습 환경 준비, 선택 의존성, 설치·로그인 문제 |
| [스크린샷 갤러리](docs/SCREENSHOTS.md) | 최신 제품 화면과 v1.4.2 시점의 증거 화면 41장 |
| [디자인 시스템·Scout 통합](docs/design/README.md) · [Scout 자산 출처](docs/brand/PROVENANCE.md) · [냥이 자산 인벤토리](docs/design/SCOUT_ASSET_INVENTORY.md) | HackNyang Design System 1.0.0 적용 범위, Scout 자산 출처·사용 규칙, 변경 전후 캡처 |
| [요구사항](docs/REQUIREMENTS.md) | 제품 요구와 개발 목표 |

## 버전 및 릴리스

- **공개 릴리스: [v1.4.2](../../releases/tag/v1.4.2)** (Stable Baseline, 2026-12-10). 이 릴리스와 태그는 변경하지 않았습니다.
- main에는 v1.4.2 이후의 **UI 변경(디자인 시스템·Scout, STEP 11)** 이 반영되어 있습니다. 새 태그·릴리스는 만들지 않았고 `VERSION`은 `1.4.2` 그대로입니다. 변경 내용은 [CHANGELOG](CHANGELOG.md)의 *Unreleased*에 있습니다.

<div align="center">
  <sub>Product design by HackNyang · Kali Linux 및 OffSec과 독립적으로 개발된 프로젝트</sub>
</div>
