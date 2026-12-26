# 스크린샷 갤러리

두 시기의 그림이 있습니다(모두 1440×900, `scripts/readme_shots.py`).

> 2026-12-26: 마스코트가 바뀌어 `ksc-*`·`scout-*`·`design-*`의 **마스코트 자리만** 새 그림으로 바꿔 넣었습니다. 다시 찍은 것이 아니고 나머지는 아래 날짜에 찍은 그대로입니다. `v1.4.2-evidence/`는 손대지 않았습니다.

- **`ksc-*` 24장은 v1.7.0**(공통 틀 HSF 1.3.0, 클래식 디자인)을 2026-12-24에 Ubuntu 24.04 시험 컴퓨터에서 찍었습니다. 프로젝트와 발견 사항은 화면을 보이려고 넣은 **예시 데이터**(문서용 주소)이고 어떤 대상도 점검하지 않았습니다. Kali가 아니라서 도구 설치 표시가 다릅니다.
- **`scout-*`는 v1.5.0**(이전 틀)을 2026-12-15에 Kali Linux에서 찍은 것입니다. 실제 실행 결과가 필요한 화면이라 Kali에서 다시 찍을 때까지 그대로 둡니다. 아래 설명은 이 그림들의 것입니다.
- 디자인 네 가지의 대시보드: [클래식](screenshots/design-classic.webp) · [엠버](screenshots/design-ember.webp) · [아레나](screenshots/design-arena.webp) · [한 화면](screenshots/design-dense.webp)

- **`scout-*` 촬영 환경**: 이 저장소의 `main` 코드(촬영 당시 `1.5.0-dev`, 현재 v1.5.0)를 Kali Linux에서 실행한 로컬 인스턴스 두 개. 하나는 `127.0.0.1`만 범위로 둔 연습 프로젝트(로컬 연습 서버 `127.0.0.1:8099`·`:8443`에 nmap·웹 점검·sslscan·WhatWeb·Nikto·dumpcap을 실제로 실행하고, 저장소의 테스트용 샘플 파일을 가져옴), 다른 하나는 프로젝트가 없는 빈 인스턴스입니다.
- `scout-*`에는 화면을 꾸미기 위해 넣은 데이터가 없습니다. 가져오기 화면의 숫자는 샘플 파일의 내용이고, 교육 샘플에는 SAMPLE 표시가 있습니다.
- 호스트의 사설 IP는 가렸습니다. 이미지를 누르면 크게 볼 수 있습니다.
- **v1.4.2 시점의 이전 UI 화면**은 [맨 아래 별도 구역](#v142-시점-증거-이전-ui)에 원래 그림 그대로 있습니다(`docs/screenshots/v1.4.2-evidence/`). 현재 UI 화면은 `ksc-*`·`scout-*` 파일이라 이름이 겹치지 않습니다.

## 제품 화면

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-dashboard.webp"><img src="screenshots/ksc-dashboard.webp" alt="대시보드 · 프로젝트 없음" width="100%"></a><br><b>대시보드 · 프로젝트 없음</b><br><sub>Kali 시스템 상태와 Scout의 시작 안내. 데이터가 없으면 빈 상태 그대로 보여 줍니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-dashboard-project.webp"><img src="screenshots/ksc-dashboard-project.webp" alt="대시보드 · 프로젝트" width="100%"></a><br><b>대시보드 · 프로젝트</b><br><sub>예시 데이터를 넣은 프로젝트.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-easy-center.webp"><img src="screenshots/ksc-easy-center.webp" alt="Easy Center" width="100%"></a><br><b>Easy Center</b><br><sub>상단 Scout 안내자 1개와 분야별 카드(기능 아이콘).</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-easy-scenario.webp"><img src="screenshots/ksc-easy-scenario.webp" alt="시나리오 단계" width="100%"></a><br><b>시나리오 단계</b><br><sub>네트워크 탐험 1단계.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-projects.webp"><img src="screenshots/ksc-projects.webp" alt="프로젝트·범위" width="100%"></a><br><b>프로젝트·범위</b><br><sub>예시 프로젝트와 승인된 범위, 제외 항목.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-projects-empty.webp"><img src="screenshots/ksc-projects-empty.webp" alt="프로젝트 없음" width="100%"></a><br><b>프로젝트 없음</b><br><sub>빈 상태의 Scout 안내.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-network-discovery.webp"><img src="screenshots/ksc-network-discovery.webp" alt="네트워크 탐색" width="100%"></a><br><b>네트워크 탐색</b><br><sub>도구 활용 방식 배지, 승인 범위 안내, 원리 카드.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-vulnerabilities.webp"><img src="screenshots/ksc-vulnerabilities.webp" alt="취약점 진단" width="100%"></a><br><b>취약점 진단</b><br><sub>승인 범위 안내와 발견 사항 목록. 탐지 신뢰도(테두리)와 상태(채움)를 따로 표시합니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-osint.webp"><img src="screenshots/ksc-osint.webp" alt="OSINT 웹 서비스 8종" width="100%"></a><br><b>OSINT 웹 서비스 8종</b><br><sub>KSC는 실행하지 않고 링크와 학습 자료만 제공합니다(점선 카드 · 웹 서비스 표시).</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-evidence-trail.webp"><img src="screenshots/ksc-evidence-trail.webp" alt="근거 흐름" width="100%"></a><br><b>근거 흐름</b><br><sub>대상 → 최초 탐지 작업 → 기록된 근거 → 상태 변경 → 재검사. 저장된 연결만 보여 줍니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-principle-card.webp"><img src="screenshots/ksc-principle-card.webp" alt="학습 카드" width="100%"></a><br><b>학습 카드</b><br><sub>"이 프로젝트에서 발견된 위치"는 이 프로젝트의 자산에서 옵니다(그림은 예시 데이터).</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-learning-center.webp"><img src="screenshots/ksc-learning-center.webp" alt="교육센터" width="100%"></a><br><b>교육센터</b><br><sub>개념·포트·도구·취약점 카드.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-tool-discovery.webp"><img src="screenshots/ksc-tool-discovery.webp" alt="도구 탐험" width="100%"></a><br><b>도구 탐험</b><br><sub>도구 96개, 활용 방식 4종, 설치 상태.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-assets.webp"><img src="screenshots/ksc-assets.webp" alt="자산" width="100%"></a><br><b>자산</b><br><sub>탐색으로 발견한 호스트와 서비스.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-jobs-audit.webp"><img src="screenshots/ksc-jobs-audit.webp" alt="작업 이력·감사" width="100%"></a><br><b>작업 이력·감사</b><br><sub>실행한 명령과 결과가 모두 남습니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-trust.webp"><img src="screenshots/ksc-trust.webp" alt="보안 검증" width="100%"></a><br><b>보안 검증</b><br><sub>이 프로그램 자체의 보안 검사 기록.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-ai-center.webp"><img src="screenshots/ksc-ai-center.webp" alt="AI 탑승 센터" width="100%"></a><br><b>AI 탑승 센터</b><br><sub>이 컴퓨터의 Claude Code·Codex 설치·로그인 상태를 감지합니다. AI 세션은 시작하지 않은 상태입니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-about.webp"><img src="screenshots/ksc-about.webp" alt="정보" width="100%"></a><br><b>정보</b><br><sub>Scout 브랜드 화면.</sub></td>
</tr>
</table>

## 시작하기

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-login.webp"><img src="screenshots/scout-login.webp" alt="로그인" width="100%"></a><br><b>로그인</b><br><sub>최초 비밀번호는 터미널에 한 번만 표시됩니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-project-scope.webp"><img src="screenshots/scout-project-scope.webp" alt="프로젝트와 점검 범위 · Light" width="100%"></a><br><b>프로젝트와 점검 범위 · Light</b><br><sub>등록한 범위 밖의 대상은 실행되지 않습니다.</sub></td>
</tr>
</table>

## Easy Center · 안내를 따라 하는 실습

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-kali-easy-center.webp"><img src="screenshots/scout-kali-easy-center.webp" alt="시나리오 선택" width="100%"></a><br><b>시나리오 선택</b><br><sub>분야를 고르면 단계별로 안내합니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-easy-network.webp"><img src="screenshots/scout-easy-network.webp" alt="네트워크 탐험" width="100%"></a><br><b>네트워크 탐험</b><br><sub>실제로 실행할 명령어를 확인하고 버튼으로 실행합니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-easy-crypto.webp"><img src="screenshots/scout-easy-crypto.webp" alt="해시와 Salt" width="100%"></a><br><b>해시와 Salt</b><br><sub>직접 입력하고 계산해 봅니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-easy-container.webp"><img src="screenshots/scout-easy-container.webp" alt="컨테이너 격리" width="100%"></a><br><b>컨테이너 격리</b><br><sub>그림으로 위험한 설정을 이해합니다.</sub></td>
</tr>
</table>

## 도구 실행과 결과 분석

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-web-preview.webp"><img src="screenshots/scout-web-preview.webp" alt="① 실행 전 확인" width="100%"></a><br><b>① 실행 전 확인</b><br><sub>실제로 실행할 명령어와 옵션의 뜻.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-job-result.webp"><img src="screenshots/scout-job-result.webp" alt="② 실행 기록" width="100%"></a><br><b>② 실행 기록</b><br><sub>명령어, 인자 배열, 원본 출력.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-web-results.webp"><img src="screenshots/scout-web-results.webp" alt="③ 결과 해석" width="100%"></a><br><b>③ 결과 해석</b><br><sub>없는 보안 헤더와 쿠키 속성.</sub></td>
<td width="50%"></td>
</tr>
</table>

## 발견 사항 → 조치 → 재검증 → 보고

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-findings.webp"><img src="screenshots/scout-findings.webp" alt="발견 사항 목록" width="100%"></a><br><b>발견 사항 목록</b><br><sub>위험도·상태·탐지 도구별 필터.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-finding-detail.webp"><img src="screenshots/scout-finding-detail.webp" alt="근거와 해설" width="100%"></a><br><b>근거와 해설</b><br><sub>확인된 사실과 분석을 구분합니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-remediation.webp"><img src="screenshots/scout-remediation.webp" alt="조치 보드" width="100%"></a><br><b>조치 보드</b><br><sub>조치가 필요한 항목을 한눈에.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-reverified.webp"><img src="screenshots/scout-reverified.webp" alt="재검증: 재현 안 됨" width="100%"></a><br><b>재검증: 재현 안 됨</b><br><sub>같은 도구로 같은 범위를 다시 점검해 확인한 결과.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-reports.webp"><img src="screenshots/scout-reports.webp" alt="보고서 내보내기" width="100%"></a><br><b>보고서 내보내기</b><br><sub>HTML·Markdown·JSON·CSV.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-report-html.webp"><img src="screenshots/scout-report-html.webp" alt="HTML 보고서" width="100%"></a><br><b>HTML 보고서</b><br><sub>브라우저 인쇄로 PDF 저장.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-dashboard-project.webp"><img src="screenshots/scout-dashboard-project.webp" alt="프로젝트 현황" width="100%"></a><br><b>프로젝트 현황</b><br><sub>위험도 분포와 스캐너 관점 토폴로지.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-kali-security-assessment.webp"><img src="screenshots/scout-kali-security-assessment.webp" alt="교육 모드" width="100%"></a><br><b>교육 모드</b><br><sub>프로젝트가 없어도 화면과 설명을 둘러봅니다.</sub></td>
</tr>
</table>

## 분야별 결과 가져오기

외부에서 만든 결과 파일을 올리면 형식에 맞게 분석합니다. 아래는 저장소의 테스트용 샘플 파일(`tests/fixtures/import/`)을 가져온 화면입니다.

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-import-openvas.webp"><img src="screenshots/scout-import-openvas.webp" alt="취약점 · OpenVAS" width="100%"></a><br><b>취약점 · OpenVAS</b><br><sub>XML 보고서.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-import-pingcastle.webp"><img src="screenshots/scout-import-pingcastle.webp" alt="Active Directory · PingCastle" width="100%"></a><br><b>Active Directory · PingCastle</b><br><sub>위험 점수.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-import-suricata.webp"><img src="screenshots/scout-import-suricata.webp" alt="위협 탐지 · Suricata" width="100%"></a><br><b>위협 탐지 · Suricata</b><br><sub>eve.json 경보.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-import-trivy.webp"><img src="screenshots/scout-import-trivy.webp" alt="컨테이너 · Trivy" width="100%"></a><br><b>컨테이너 · Trivy</b><br><sub>이미지 점검 결과.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-import-checkov.webp"><img src="screenshots/scout-import-checkov.webp" alt="IaC · Checkov" width="100%"></a><br><b>IaC · Checkov</b><br><sub>JSON 결과.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-import-lynis.webp"><img src="screenshots/scout-import-lynis.webp" alt="시스템 보안 · Lynis" width="100%"></a><br><b>시스템 보안 · Lynis</b><br><sub>하드닝 지수.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-import-airodump.webp"><img src="screenshots/scout-import-airodump.webp" alt="무선 · airodump-ng" width="100%"></a><br><b>무선 · airodump-ng</b><br><sub>CSV의 암호화 방식.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-edu-sample.webp"><img src="screenshots/scout-edu-sample.webp" alt="패킷 분석 교육 샘플" width="100%"></a><br><b>패킷 분석 교육 샘플</b><br><sub>SAMPLE 표시가 있는 내장 예시(프로젝트 없음).</sub></td>
</tr>
</table>

## 학습과 지식

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-learn-center.webp"><img src="screenshots/scout-learn-center.webp" alt="교육센터 카드" width="100%"></a><br><b>교육센터 카드</b><br><sub>개념·포트·도구·취약점 카드.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-kali-learning.webp"><img src="screenshots/scout-kali-learning.webp" alt="TLS 핸드셰이크" width="100%"></a><br><b>TLS 핸드셰이크</b><br><sub>단계별 시각화.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-learn-dns.webp"><img src="screenshots/scout-learn-dns.webp" alt="DNS 이름 해석" width="100%"></a><br><b>DNS 이름 해석</b><br><sub>재생·이전·다음으로 따라가기.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-learn-port.webp"><img src="screenshots/scout-learn-port.webp" alt="포트 카드" width="100%"></a><br><b>포트 카드</b><br><sub>위험, 권장 설정, 결과 해석.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-crypto-hash.webp"><img src="screenshots/scout-crypto-hash.webp" alt="해시 실습" width="100%"></a><br><b>해시 실습</b><br><sub>비밀번호 저장 방식 이해.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-crypto-cert.webp"><img src="screenshots/scout-crypto-cert.webp" alt="인증서 해석" width="100%"></a><br><b>인증서 해석</b><br><sub>openssl 결과와 같은 명령어.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-kb.webp"><img src="screenshots/scout-kb.webp" alt="취약점 지식 DB" width="100%"></a><br><b>취약점 지식 DB</b><br><sub>CWE·OWASP·KISA 분류.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-tool-compare.webp"><img src="screenshots/scout-tool-compare.webp" alt="도구 비교" width="100%"></a><br><b>도구 비교</b><br><sub>목적과 활용 방식의 차이.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-kali-dashboard.webp"><img src="screenshots/scout-kali-dashboard.webp" alt="Kali 시스템 모니터" width="100%"></a><br><b>Kali 시스템 모니터</b><br><sub>CPU·메모리·디스크·네트워크 실시간 상태.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-kali-tool-discovery.webp"><img src="screenshots/scout-kali-tool-discovery.webp" alt="도구 카드" width="100%"></a><br><b>도구 카드</b><br><sub>설치 상태와 활용 방식.</sub></td>
</tr>
</table>

## 한국어 / English · Dark / Light

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-dashboard-light.webp"><img src="screenshots/ksc-dashboard-light.webp" alt="대시보드 · Light" width="100%"></a><br><b>대시보드 · Light</b><br><sub>프로젝트 없음.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-easy-center-light.webp"><img src="screenshots/ksc-easy-center-light.webp" alt="Easy Center · Light" width="100%"></a><br><b>Easy Center · Light</b><br><sub>한국어.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-easy-center-en.webp"><img src="screenshots/ksc-easy-center-en.webp" alt="Easy Center · English" width="100%"></a><br><b>Easy Center · English</b><br><sub>Dark.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-ai-center-light.webp"><img src="screenshots/ksc-ai-center-light.webp" alt="AI 탑승 센터 · Light" width="100%"></a><br><b>AI 탑승 센터 · Light</b><br><sub>한국어.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/ksc-ai-center-en.webp"><img src="screenshots/ksc-ai-center-en.webp" alt="AI Boarding · English" width="100%"></a><br><b>AI Boarding · English</b><br><sub>Dark.</sub></td>
<td width="50%" valign="top"><a href="screenshots/ksc-about-light.webp"><img src="screenshots/ksc-about-light.webp" alt="정보 · Light" width="100%"></a><br><b>정보 · Light</b><br><sub>브랜드 패널은 두 테마에서 같은 남색입니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-light-ko.webp"><img src="screenshots/scout-light-ko.webp" alt="한국어 · Light" width="100%"></a><br><b>한국어 · Light</b><br><sub>TLS와 인증서.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-en-dark.webp"><img src="screenshots/scout-en-dark.webp" alt="English · Dark" width="100%"></a><br><b>English · Dark</b><br><sub>Easy Center.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-light-findings.webp"><img src="screenshots/scout-light-findings.webp" alt="한국어 · Light" width="100%"></a><br><b>한국어 · Light</b><br><sub>조치·재검증.</sub></td>
<td width="50%" valign="top"><a href="screenshots/scout-en-learn.webp"><img src="screenshots/scout-en-learn.webp" alt="English · Dark" width="100%"></a><br><b>English · Dark</b><br><sub>Port card.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/scout-trust.webp"><img src="screenshots/scout-trust.webp" alt="보안 검증 · Light" width="100%"></a><br><b>보안 검증 · Light</b><br><sub>Security & Trust.</sub></td>
<td width="50%"></td>
</tr>
</table>

---

## v1.4.2 시점 증거 (이전 UI)

**현재 UI가 아닙니다.** v1.4.2 릴리스(2026-12-10)를 만들 때 쓴 기능·검증 증거 화면을 git 이력에서 **원래 그림 그대로** 복원한 것입니다(`docs/screenshots/v1.4.2-evidence/`, 41개 파일 모두 이력의 원본과 해시 일치). 모양(사이드바 로고, 마스코트, 카드·배지·색)은 현재 UI와 다르고, 같은 장면의 새 화면은 위쪽 갤러리의 `scout-*` 파일입니다.

- 촬영 시점: 39장은 2026-12-07(README 재설계 커밋 `b98df85`), `trust`는 2026-12-10(1.4.2 커밋 `996bbb5`). 복원 원본은 UI 개편 직전 커밋 `4edf9b7`의 파일입니다.
- 이전 갤러리는 이 묶음을 "41장"이라 불렀지만 표에는 37장만 있었습니다. 나머지 4개는 아래 "README에서 쓰던 그 밖의 이전 이미지"에 있고, 그중 `banner`는 v1.4.2 증거가 아닙니다.

> **촬영 환경** · 파일 이름이 `kali-`로 시작하는 화면은 Kali Linux에서 촬영했습니다. 나머지는 임시 데이터를 사용한 Ubuntu 테스트 환경에서 로컬 연습 서버와 저장소의 테스트용 샘플 파일로 촬영했으므로, 도구 버전·설치 표시는 Kali와 다를 수 있습니다. 이미지를 누르면 크게 볼 수 있습니다.

### 시작하기

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/login.webp"><img src="screenshots/v1.4.2-evidence/login.webp" alt="로그인" width="100%"></a><br><b>로그인</b><br><sub>최초 비밀번호는 터미널에 한 번만 표시됩니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/project-scope.webp"><img src="screenshots/v1.4.2-evidence/project-scope.webp" alt="프로젝트와 점검 범위" width="100%"></a><br><b>프로젝트와 점검 범위</b><br><sub>등록한 범위 밖의 대상은 실행되지 않습니다.</sub></td>
</tr>
</table>

### Easy Center · 안내를 따라 하는 실습

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/kali-easy-center.webp"><img src="screenshots/v1.4.2-evidence/kali-easy-center.webp" alt="시나리오 선택" width="100%"></a><br><b>시나리오 선택</b><br><sub>분야를 고르면 단계별로 안내합니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/easy-network.webp"><img src="screenshots/v1.4.2-evidence/easy-network.webp" alt="네트워크 탐험" width="100%"></a><br><b>네트워크 탐험</b><br><sub>실습망 선택부터 시작합니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/easy-crypto.webp"><img src="screenshots/v1.4.2-evidence/easy-crypto.webp" alt="해시와 Salt" width="100%"></a><br><b>해시와 Salt</b><br><sub>직접 입력하고 계산해 봅니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/easy-container.webp"><img src="screenshots/v1.4.2-evidence/easy-container.webp" alt="컨테이너 격리" width="100%"></a><br><b>컨테이너 격리</b><br><sub>그림으로 위험한 설정을 이해합니다.</sub></td>
</tr>
</table>

### 도구 실행과 결과 분석

<table>
<tr>
<td width="38%" valign="top"><a href="screenshots/v1.4.2-evidence/web-preview.webp"><img src="screenshots/v1.4.2-evidence/web-preview.webp" alt="실행 전 명령어와 옵션 설명" width="100%"></a><br><b>① 실행 전 확인</b><br><sub>실제로 실행할 명령어와 옵션의 뜻</sub></td>
<td width="62%" valign="top"><a href="screenshots/v1.4.2-evidence/job-result.webp"><img src="screenshots/v1.4.2-evidence/job-result.webp" alt="작업 실행 결과" width="100%"></a><br><b>② 실행 기록</b><br><sub>명령어, 인자 배열, 원본 출력</sub><br><br><a href="screenshots/v1.4.2-evidence/web-results.webp"><img src="screenshots/v1.4.2-evidence/web-results.webp" alt="응답 헤더와 쿠키 속성 분석" width="100%"></a><br><b>③ 결과 해석</b><br><sub>없는 보안 헤더와 쿠키 속성</sub></td>
</tr>
</table>

### 발견 사항 → 조치 → 재검증 → 보고

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/findings.webp"><img src="screenshots/v1.4.2-evidence/findings.webp" alt="발견 사항 목록" width="100%"></a><br><b>발견 사항 목록</b><br><sub>위험도·상태·탐지 도구별 필터</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/finding-detail.webp"><img src="screenshots/v1.4.2-evidence/finding-detail.webp" alt="근거와 해설" width="100%"></a><br><b>근거와 해설</b><br><sub>확인된 사실과 분석을 구분합니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/remediation.webp"><img src="screenshots/v1.4.2-evidence/remediation.webp" alt="조치 보드" width="100%"></a><br><b>조치 보드</b><br><sub>조치가 필요한 항목을 한눈에</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/reverified.webp"><img src="screenshots/v1.4.2-evidence/reverified.webp" alt="재검증 완료" width="100%"></a><br><b>재검증 완료</b><br><sub>같은 도구로 다시 점검해 해결을 확인</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/reports.webp"><img src="screenshots/v1.4.2-evidence/reports.webp" alt="보고서 내보내기" width="100%"></a><br><b>보고서 내보내기</b><br><sub>HTML·Markdown·JSON·CSV</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/report-html.webp"><img src="screenshots/v1.4.2-evidence/report-html.webp" alt="HTML 보고서" width="100%"></a><br><b>HTML 보고서</b><br><sub>브라우저 인쇄로 PDF 저장</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/dashboard-project.webp"><img src="screenshots/v1.4.2-evidence/dashboard-project.webp" alt="프로젝트 현황" width="100%"></a><br><b>프로젝트 현황</b><br><sub>위험도 분포와 스캐너 관점 토폴로지</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/kali-security-assessment.webp"><img src="screenshots/v1.4.2-evidence/kali-security-assessment.webp" alt="교육 모드" width="100%"></a><br><b>교육 모드</b><br><sub>프로젝트가 없어도 화면과 설명을 둘러봅니다.</sub></td>
</tr>
</table>

### 분야별 결과 가져오기

외부에서 만든 결과 파일을 올리면 형식에 맞게 분석합니다. 아래는 저장소의 테스트용 샘플 파일을 가져온 화면입니다.

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/import-openvas.webp"><img src="screenshots/v1.4.2-evidence/import-openvas.webp" alt="취약점 · OpenVAS" width="100%"></a><br><b>취약점 · OpenVAS</b><br><sub>XML 보고서</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/import-pingcastle.webp"><img src="screenshots/v1.4.2-evidence/import-pingcastle.webp" alt="Active Directory · PingCastle" width="100%"></a><br><b>Active Directory · PingCastle</b><br><sub>위험 점수</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/import-suricata.webp"><img src="screenshots/v1.4.2-evidence/import-suricata.webp" alt="위협 탐지 · Suricata" width="100%"></a><br><b>위협 탐지 · Suricata</b><br><sub>eve.json 경보</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/import-trivy.webp"><img src="screenshots/v1.4.2-evidence/import-trivy.webp" alt="컨테이너 · Trivy" width="100%"></a><br><b>컨테이너 · Trivy</b><br><sub>이미지 점검 결과</sub></td>
</tr>
</table>

<details>
<summary><b>더 보기</b> · Checkov, Lynis, 무선, 패킷 샘플</summary>
<br>

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/import-checkov.webp"><img src="screenshots/v1.4.2-evidence/import-checkov.webp" alt="IaC · Checkov" width="100%"></a><br><b>IaC · Checkov</b><br><sub>JSON 결과</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/import-lynis.webp"><img src="screenshots/v1.4.2-evidence/import-lynis.webp" alt="시스템 보안 · Lynis" width="100%"></a><br><b>시스템 보안 · Lynis</b><br><sub>하드닝 지수</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/import-airodump.webp"><img src="screenshots/v1.4.2-evidence/import-airodump.webp" alt="무선 · airodump-ng" width="100%"></a><br><b>무선 · airodump-ng</b><br><sub>CSV의 암호화 방식</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/edu-sample.webp"><img src="screenshots/v1.4.2-evidence/edu-sample.webp" alt="패킷 분석 교육 샘플" width="100%"></a><br><b>패킷 분석 교육 샘플</b><br><sub>SAMPLE 표시가 있는 내장 예시</sub></td>
</tr>
</table>

</details>

### 학습과 지식

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/learn-center.webp"><img src="screenshots/v1.4.2-evidence/learn-center.webp" alt="교육센터" width="100%"></a><br><b>교육센터</b><br><sub>개념·포트·도구·취약점 카드</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/kali-learning.webp"><img src="screenshots/v1.4.2-evidence/kali-learning.webp" alt="TLS 핸드셰이크" width="100%"></a><br><b>TLS 핸드셰이크</b><br><sub>단계별 시각화</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/learn-dns.webp"><img src="screenshots/v1.4.2-evidence/learn-dns.webp" alt="DNS 이름 해석" width="100%"></a><br><b>DNS 이름 해석</b><br><sub>재생·이전·다음으로 따라가기</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/learn-port.webp"><img src="screenshots/v1.4.2-evidence/learn-port.webp" alt="포트 카드" width="100%"></a><br><b>포트 카드</b><br><sub>위험, 권장 설정, 결과 해석</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/crypto-hash.webp"><img src="screenshots/v1.4.2-evidence/crypto-hash.webp" alt="해시 실습" width="100%"></a><br><b>해시 실습</b><br><sub>비밀번호 저장 방식 이해</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/crypto-cert.webp"><img src="screenshots/v1.4.2-evidence/crypto-cert.webp" alt="인증서 해석" width="100%"></a><br><b>인증서 해석</b><br><sub>openssl 결과와 같은 명령어</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/kb.webp"><img src="screenshots/v1.4.2-evidence/kb.webp" alt="취약점 지식 DB" width="100%"></a><br><b>취약점 지식 DB</b><br><sub>CWE·OWASP·KISA 분류</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/tool-compare.webp"><img src="screenshots/v1.4.2-evidence/tool-compare.webp" alt="도구 비교" width="100%"></a><br><b>도구 비교</b><br><sub>목적과 활용 방식의 차이</sub></td>
</tr>
</table>

### 한국어 / English · Dark / Light

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/light-ko.webp"><img src="screenshots/v1.4.2-evidence/light-ko.webp" alt="한국어 · Light" width="100%"></a><br><b>한국어 · Light</b><br><sub>TLS와 인증서</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/en-dark.webp"><img src="screenshots/v1.4.2-evidence/en-dark.webp" alt="English · Dark" width="100%"></a><br><b>English · Dark</b><br><sub>Easy Center</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/light-findings.webp"><img src="screenshots/v1.4.2-evidence/light-findings.webp" alt="한국어 · Light" width="100%"></a><br><b>한국어 · Light</b><br><sub>조치·재검증</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/en-learn.webp"><img src="screenshots/v1.4.2-evidence/en-learn.webp" alt="English · Dark" width="100%"></a><br><b>English · Dark</b><br><sub>Port card</sub></td>
</tr>
</table>

### README에서 쓰던 그 밖의 이전 이미지

<table>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/kali-dashboard.webp"><img src="screenshots/v1.4.2-evidence/kali-dashboard.webp" alt="Kali Linux에서 실행한 KSC 대시보드" width="100%"></a><br><b>Kali 대시보드</b><br><sub>2026-12-07 · Kali Linux에서 촬영.</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/kali-tool-discovery.webp"><img src="screenshots/v1.4.2-evidence/kali-tool-discovery.webp" alt="도구센터의 활용 방식과 필터" width="100%"></a><br><b>도구센터</b><br><sub>2026-12-07 · 활용 방식과 필터.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/trust.webp"><img src="screenshots/v1.4.2-evidence/trust.webp" alt="보안 검증 · Security & Trust 화면" width="100%"></a><br><b>보안 검증 · Security &amp; Trust</b><br><sub>2026-12-10 · 1.4.2 커밋 시점. 빨간 경고는 실행 중인 빌드가 검증한 빌드와 달랐기 때문입니다.</sub></td>
<td width="50%" valign="top"><a href="screenshots/v1.4.2-evidence/banner.webp"><img src="screenshots/v1.4.2-evidence/banner.webp" alt="이전 README 배너" width="100%"></a><br><b>이전 README 배너</b><br><sub>v1.4.2 증거가 아님 — 2026-12-12 통합 시점(당시 `1.5.0-dev`)의 배너로, 새 배너는 <a href="screenshots/scout-banner.webp">scout-banner.webp</a>.</sub></td>
</tr>
</table>
