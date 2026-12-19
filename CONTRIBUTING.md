# 기여하기 / Contributing

가장 쉬운 기여는 **규칙 하나 추가**와 **오탐 제보**입니다. Windows 가 없어도 됩니다.
The easiest contributions are **adding a rule** and **reporting a false positive**. No Windows needed.

## 규칙 추가 (5분)

1. `rules/<분류>/<이름>.yml` 파일을 만듭니다 (분류: `process`, `persistence`, `defense-evasion`, `network`, `system`)
2. 아래 형식으로 작성합니다
3. `pip install pyyaml && python tools/test_rules.py` 가 통과하면 PR 을 보내 주세요

```yaml
id: MH-TASK-005                 # MH-<분류>-<번호>, 기존과 겹치지 않게
severity: high                  # critical | high | medium | info
source: tasks                   # 아래 '레코드 종류' 중 하나
attack: [T1053.005]             # MITRE ATT&CK ID (없으면 [])
title:
  ko: 한국어 제목
  en: English title
description:
  ko: 무엇을 발견했고 왜 위험한지
  en: What was found and why it matters
recommendation:
  ko: 사용자가 할 일 (되돌릴 수 있는 조치부터)
  en: What the user should do (reversible steps first)
match:                          # all / any / none 으로 조건을 묶는다
  all:
    - field: command
      regex: 'something\.exe'   # 대소문자 무시
    - field: signature
      not_regex: '^Valid$'
evidence: [full_name, command]  # 리포트에 보여 줄 필드
tests:                          # 둘 다 1개 이상 필수
  positive:                     # 반드시 잡아야 하는 레코드
    - {full_name: '\Evil', command: 'C:\ProgramData\x\something.exe', signature: NotSigned}
  negative:                     # 잡으면 안 되는 정상 레코드 (오탐 방지)
    - {full_name: '\Good', command: 'C:\Program Files\Vendor\something.exe', signature: Valid}
```

### 조건 연산자

| 연산자 | 뜻 |
|---|---|
| `regex` / `not_regex` | 정규식 일치 / 불일치 (대소문자 무시, Python·.NET 공통 문법만) |
| `equals` | 같음 (대소문자 무시, `true`/`false` 도 가능) |
| `in` | 목록 중 하나 |
| `empty` | `true` 면 비어 있음, `false` 면 값 있음 |
| `gt` `gte` `lt` `lte` | 숫자 비교 |

### 레코드 종류 (source) 와 필드

| source | 필드 |
|---|---|
| processes | name, path, cmdline, parent_name, signature |
| services | name, display_name, state, start_mode, path_name, exe, signature |
| service_dlls | name, service_dll |
| drivers | name, path_name |
| tasks | task_path, task_name, full_name, author, state, execute, arguments, command, signature |
| run_keys | key, name, value |
| startup_files | dir, name, full_name, extension, content |
| wmi_consumers | kind, name, command |
| ifeo | name, debugger |
| winlogon | shell, userinit |
| defender_exclusions | kind (process·path·extension), value |
| defender_status | status_available, real_time_protection_enabled, third_party_av_active, windefend_status, query_error |
| files | full_name, name, extension, length, sha256, shell_copy_of, signature, signer, system_name, matches_system_original, microsoft_signed, referenced_by, auto_run |
| dns | entry, data |
| tcp | remote_address, remote_port, process_name, process_path |
| hosts | line, ip, host |
| system | commit_ratio, cpu_pct, current_build, os_caption |

`signature` 는 Authenticode 상태(`Valid`, `NotSigned`, `HashMismatch` …), `shell_copy_of` 는 해시가 cmd.exe·powershell.exe 와
같을 때 그 이름입니다.

### 좋은 규칙의 기준

- **오탐이 적을 것** — 정상 프로그램(OneDrive, Teams, 게임 런처, 개발 도구)을 `negative` 에 넣어 보세요
- **하나의 행위만** — 여러 패턴은 규칙을 나누는 편이 리포트가 명확합니다
- **특정 샘플의 해시·지갑 주소·C2 주소 대신 행위** — 해시는 바로 바뀝니다
- 실제 사례가 있으면 `references:` 에 공개 분석 글 주소를 넣어 주세요 (IOC 는 `hxxp`, `[.]` 로 무력화)

## 오탐 제보

정상 프로그램이 걸렸다면 [Issue](../../issues/new?template=false_positive.yml) 로 알려 주세요.
규칙 ID, 걸린 항목(리포트의 근거 표), 그 프로그램이 무엇인지만 있으면 됩니다. 수집 JSON 전체는 올리지 마세요 (개인 정보가 들어 있습니다).

## 버그 제보

오탐이 아닌 버그(실행 오류, 리포트가 깨짐, 문서 오류 등)도 [Issue](../../issues/new) 로 알려 주세요.
Windows 버전, 실행한 파일(`MinerHunter.bat` 등)과 버전, 화면에 나온 오류 문구를 적어 주시면 됩니다.
보안 취약점은 공개 이슈 대신 [SECURITY.md](SECURITY.md) 의 비공개 경로를 써 주세요.

## 코드 수정

`collector.ps1`·`analyzer.ps1` 을 고칠 때는

- PC 를 바꾸는 명령을 넣지 마세요 — `python verify.py` 가 막습니다
- Windows PowerShell **5.1** 문법만 쓰세요 (`?.`, `??`, 삼항 연산자 금지)
- 판정 로직을 바꾸면 `engine/mh_engine.py` 도 똑같이 바꾸세요 — CI 가 두 엔진의 결과를 비교합니다

## 테스트 정책

- **새 기능·버그 수정에는 그것을 검증하는 테스트를 함께 넣습니다.** 새 규칙은 `positive`·`negative` 를 각 1개 이상,
  오탐 수정은 그 실제 값을 `negative` 로, 엔진 변경은 `tests/fixtures/` 의 시나리오나 기대 결과를 갱신합니다.
- 테스트 없는 기능 PR 은 테스트가 추가될 때까지 병합하지 않습니다.
- 모든 PR 은 CI(`rules`·`build`)를 통과해야 병합됩니다 — 브랜치 보호로 강제됩니다.

## English summary

Add `rules/<category>/<name>.yml` following the template above, include at least one `positive` and one `negative`
test record, and run `python tools/test_rules.py`. Keep rules behaviour-based (no sample hashes), low on false
positives, and use regex syntax common to Python and .NET. Code changes must keep `python verify.py` green, stay
PowerShell 5.1-compatible, and mirror any engine change in both `analyzer.ps1` and `engine/mh_engine.py`.

**Test policy:** new functionality and bug fixes must come with tests that exercise them (rule `positive`/`negative`
records, the false-positive value as a `negative` record, or updated `tests/fixtures/` for engine changes). Feature PRs
without tests are not merged, and every PR must pass the `rules` and `build` checks (enforced by branch protection).

**Bugs:** report them as [GitHub issues](../../issues/new) with your Windows version, the file and version you ran and
the error text. Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Release-by-release changes are listed in [CHANGELOG.md](CHANGELOG.md).
