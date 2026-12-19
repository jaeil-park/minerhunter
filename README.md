# MinerHunter

**Windows PC 의 채굴 악성코드·자동 실행 위장을 찾는 읽기 전용 점검 도구** — 서버 없이 내 PC 에서 판정하고,
원하면 Claude API 나 로컬 LLM(Ollama 등)으로 해설까지 받습니다.

[English](#english) · [규칙 기여하기](CONTRIBUTING.md) · [infralog 웹 점검](https://infralog.kr/tools/)

[![build](https://github.com/jaeil-park/minerhunter/actions/workflows/build.yml/badge.svg)](https://github.com/jaeil-park/minerhunter/actions/workflows/build.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/jaeil-park/minerhunter/badge)](https://scorecard.dev/viewer/?uri=github.com/jaeil-park/minerhunter)
[![CodeQL](https://github.com/jaeil-park/minerhunter/actions/workflows/codeql.yml/badge.svg)](https://github.com/jaeil-park/minerhunter/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17440/badge)](https://www.bestpractices.dev/projects/17440)

```
MinerHunter.bat 더블클릭
  └ 수집 (collector.ps1, 읽기 전용) ─ JSON
      └ 판정 (analyzer.ps1 + 공개 규칙 rules/) ─ HTML 리포트 (내 문서\MinerHunter)
          └ (선택) AI 해설: Claude API / Ollama / LM Studio
```

실제 감염 사례(XMRig CPU + Zano GPU 채굴기, `\Microsoft\Windows\Google\` 위장 예약 작업, PowerShell 을 `KB*.exe` 로
복사한 실행 파일, Defender 예외 추가)를 분석하며 만든 도구입니다. 특정 샘플의 해시가 아니라 **행위 패턴**으로 같은 유형을 찾습니다.

## 빠른 시작 (개인용)

1. [Releases](../../releases) 에서 `MinerHunter.bat` 받기
2. 더블클릭 → 관리자 권한 허용
3. 브라우저에 리포트가 열립니다. 끝에 AI 해설을 받을지 묻습니다 (`[1] Claude API` / `[2] 로컬 LLM` / Enter 건너뛰기)

![정상 PC 점검 리포트 예시 (PC 이름 가림)](docs/screenshots/report-ko.png)

수집에 1~3분 걸리고, 그동안 창이 비어 있을 수 있습니다. 결과는 `내 문서\MinerHunter\report_*.html`, `findings_*.json` 에 남습니다. 인터넷 연결이 필요 없습니다 (Claude API 를 고른 경우만 제외).

## 세 가지 사용 방식

| 방식 | 판정 위치 | 인터넷 | 쓰는 파일 |
|---|---|---|---|
| **로컬 (기본)** | 내 PC, 공개 규칙 25개 | 불필요 | `MinerHunter.bat` |
| **로컬 + AI 해설** | 내 PC + Claude API 또는 로컬 LLM | Claude 만 필요 | `MinerHunter.bat` → 1 또는 2 |
| **infralog 웹 점검** | infralog 서버 (비공개 고급 엔진) | 필요 | `MinerHunter-Collector.bat` |

직접 실행 (관리자 PowerShell):

```powershell
# 1) 수집
powershell -ExecutionPolicy Bypass -File .\collector.ps1 -OutFile .\collect.json
# 2) 로컬 판정 (rules.json 은 python tools\compile_rules.py 로 만들거나 Release 에서 받기)
powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -InputFile .\collect.json
# 3) AI 해설 — Claude API (키는 저장하지 않음)
$env:ANTHROPIC_API_KEY = 'sk-ant-...'
powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -InputFile .\collect.json -AI claude
# 3') AI 해설 — 완전 로컬 (Ollama)
powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -InputFile .\collect.json -AI ollama -Model qwen2.5:7b
# 3'') OpenAI 호환 로컬 서버 (LM Studio, vLLM)
powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -InputFile .\collect.json -AI openai -Endpoint http://localhost:1234 -Model my-model
```

Windows 가 아니어도 수집 JSON 을 판정할 수 있습니다: `python engine/mh_engine.py collect.json`

## AI 에 무엇을 보내나요

AI 해설을 고르면 **보내기 전에** 보낼 내용을 `ai_payload_*.json` 으로 저장하고 동의를 묻습니다.

- 보내는 것: OS·모델, 판정 결과(규칙별 근거 최대 5건), 서명 없는 프로세스·예약 작업·자동 시작 서비스·Run 키·Defender 예외 (각 최대 25건, 명령줄 300자)
- 가리는 것: 사용자 폴더 이름 → `<USER>`, PC 이름 → `<PC>`
- 보내지 않는 것: 파일 목록 전체, DNS·연결 기록 전체, 시작프로그램 스크립트 내용
- Ollama·LM Studio 를 고르면 이 PC 밖으로 아무것도 나가지 않습니다

## 공개 규칙

[`rules/`](rules) 의 YAML 25개 — 프로세스·예약 작업·Run 키·WMI·IFEO·Winlogon·Defender 예외·hosts·DNS·드라이버·서비스.
규칙마다 MITRE ATT&CK ID, 한국어·영어 설명과 조치, **잡아야 할 예와 잡으면 안 되는 예(테스트)** 가 들어 있습니다.

| ID | 심각도 | 내용 |
|---|---|---|
| MH-PROC-001 | critical | 채굴기 실행 인자 (stratum, --donate-level …) |
| MH-PROC-002 | critical | System32 밖에서 실행되는 svchost·lsass 등 |
| MH-FILE-001 | critical | 다른 이름으로 복사된 cmd·PowerShell (해시 일치) |
| MH-FILE-003~005 | critical/high/medium | 시스템 파일명을 쓴 파일 (실행 연결, 서명, 원본 해시로 단계 판정) |
| MH-AUTO-004 | critical | Winlogon Shell·Userinit 변조 |
| MH-TASK-001~004 | high/medium | Windows 폴더 위장 작업, 숨긴 PowerShell, 비정품 인증 도구 |
| MH-DEF-001~003 | high/medium | 위험한 Defender 예외, 실시간 보호 꺼짐 |
| MH-NET-001~003 | high/medium | 채굴 풀 DNS·포트, 보안 사이트 차단 hosts |
| … | | 전체 목록은 `rules/` |

infralog 웹 점검의 고급 판정(가중치·조합 규칙)은 우회 방지를 위해 공개하지 않습니다. 공개 규칙은 널리 알려진 패턴만 다룹니다.

## 믿을 수 있나요

PC 정보를 읽는 프로그램은 믿을 수 있어야 합니다.

- **PC 를 바꾸지 않습니다.** CI 가 매번 [`verify.py`](verify.py) 로 수집기·판정기에서 프로세스 종료·레지스트리/서비스/예약작업/Defender
  변경·파일 삭제·원격 코드 실행 명령을 찾고, 아래 용도 외에 하나라도 있으면 빌드를 실패시킵니다.
- **받은 파일이 이 소스와 같은지** Release 의 `SHA256SUMS.txt` 로 확인할 수 있습니다 (`Get-FileHash .\MinerHunter.bat`).
- bat 은 앞 10여 줄(관리자 권한 재실행)만 배치 명령이고 나머지는 `.ps1` 원문입니다. 메모장으로 열어 볼 수 있습니다.

| 파일 | 허용된 동작 | 용도 |
|---|---|---|
| collector.ps1 | 파일 쓰기 1 · 서버 전송 1 · 자기 임시 파일 삭제 1 · 브라우저 열기 1 · scriptblock 1 | 수집 JSON 저장, `-Upload` 시 전송, Defender 조회 실패를 따로 잡는 래퍼 |
| analyzer.ps1 | 파일 쓰기 1 · 폴더 만들기 1 · Add-Type 1 · HTTP 요청 1 · 브라우저 열기 1 | 리포트 저장, 큰 JSON 읽기(.NET 기본 라이브러리), AI 해설(동의 시) |

주장마다 직접 확인하는 방법은 [근거 자료 모음(docs/EVIDENCE.md)](docs/EVIDENCE.md)에 있습니다.

## 무엇을 읽나요 (collector.ps1)

| 항목 | 내용 |
|---|---|
| 시스템 | Windows 버전, 제조사·모델, 메모리, 마지막 부팅, 메모리 커밋·CPU 사용률 |
| 이벤트 기록 | 최근 30일 메모리 고갈(2004), 오류 팝업, 서비스 시작 실패(7000) |
| 프로세스·서비스·드라이버 | 이름·경로·명령줄·부모·상태, 서비스 DLL |
| 예약 작업·자동 실행 | 작업 명령, Run/RunOnce, 시작프로그램(200KB 미만 스크립트 내용), WMI 구독, IFEO, Winlogon |
| Defender | 실시간 보호, 검사 예외, 설치된 백신, 최근 탐지 10건 |
| 파일 목록 | ProgramData·공용·AppData(Roaming, Temp) 일부 깊이의 **이름·크기·만든 시각**. cmd·powershell 과 크기가 같은 exe 만 해시 |
| 네트워크 | DNS 캐시, TCP 연결, hosts |
| 서명 | 위 실행 파일의 디지털 서명 상태 |

계정 비밀번호, 브라우저 기록·쿠키, 문서·사진 내용은 읽지 않습니다.

## 개발

```bash
pip install pyyaml
python verify.py            # 읽기 전용 검사
python tools/test_rules.py  # 규칙 검사 + 규칙별 테스트 + 시나리오 테스트
python build.py             # dist/MinerHunter.bat, MinerHunter-Collector.bat, rules.json, SHA256SUMS.txt
```

요구 사항: Windows 10·11, Windows PowerShell 5.1(기본 내장), 관리자 권한.

## 라이선스

MIT — [LICENSE](LICENSE). 문의: jaeilpark82@gmail.com (해우소 · [infralog.kr](https://infralog.kr))

---

## English

**MinerHunter is a read-only triage tool for Windows that finds cryptominers and the persistence tricks they use** —
scheduled tasks hidden under `\Microsoft\Windows\`, renamed copies of PowerShell, Defender exclusions, WMI subscriptions,
IFEO and Winlogon hijacks. It runs fully offline with an open YAML rule set, and can optionally ask Claude (Anthropic API)
or a local LLM (Ollama, LM Studio, vLLM) to explain the findings.

- **Download** `MinerHunter.bat` from Releases and double-click it (admin). An HTML report opens; you can then request an AI explanation.
- **Offline by default.** Only the Claude option sends data out, and only after you review the saved payload (user and host names redacted).
- **Provably read-only.** CI rejects any build where `collector.ps1` or `analyzer.ps1` contains system-changing commands beyond a short, documented allowlist ([`verify.py`](verify.py)).
- **Reproducible.** Release binaries are built by GitHub Actions; compare with `SHA256SUMS.txt`.
- **Cross-platform rule engine.** `python engine/mh_engine.py collect.json` analyzes a collection on Linux/macOS; CI checks the Python and PowerShell engines agree.

```powershell
powershell -ExecutionPolicy Bypass -File .\collector.ps1 -OutFile .\collect.json
powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -InputFile .\collect.json -Lang en
powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -InputFile .\collect.json -Lang en -AI ollama -Model qwen2.5:7b
```

**Contributing rules** is the easiest way to help: one YAML file with a match condition plus positive/negative test records.
See [CONTRIBUTING.md](CONTRIBUTING.md). False-positive reports are just as valuable.
