# Evidence pack

> 한국어 요약: MinerHunter 가 주장하는 것(읽기 전용·재현 가능한 빌드·품질·실사용 검증·보안 운영)마다
> 근거와 **누구나 직접 확인하는 방법**을 모아 둔 문서입니다. 숫자는 날짜를 함께 적고, 바뀌면 갱신합니다.

Each claim below links to something you can check yourself. Dates are when the evidence was last verified.

## 1. The collector and analyzer do not change the PC

| Evidence | How to check |
|---|---|
| `verify.py` scans `collector.ps1` and `analyzer.ps1` for every command that writes files, deletes, changes settings, runs code or talks to the network, and fails unless each hit is on a documented allowlist (collector 5, analyzer 5). It runs on every push and PR. | `python verify.py` locally, or the **rules** job in [Actions → build](https://github.com/jaeil-park/minerhunter/actions/workflows/build.yml) |
| The allowlist is short and printed with a reason for each entry. Collector: write the JSON result; only with `-Upload`: send it, delete its own temp file, open the report URL; plus a scriptblock wrapper for one Defender query. Analyzer: write the report files, create the report folder, open the report, one `Add-Type`, one HTTP request only for an AI explanation the user opted into. | Same job log |

## 2. Release files are what CI built from this source

| Evidence | How to check |
|---|---|
| Every release carries `SHA256SUMS.txt`. Building the v2.0.0 tag locally with `python build.py` gave the same `MinerHunter.bat` SHA-256 as the release (`bd2142d0…`, verified 2026-12-03) — the build is deterministic. | `git checkout v2.0.0 && python build.py`, then compare with the release's `SHA256SUMS.txt` |
| `MinerHunter-Collector.bat` used by the infralog web check is byte-identical from v1.1.1 to v2.0.0 (`997f491b…`). | Compare `SHA256SUMS.txt` of both releases |
| Since v2.0.1 the release job checks `SHA256SUMS.txt` against the build artifact and attaches a signed SLSA build provenance (`minerhunter.intoto.jsonl`). All five release files verify against `build.yml` at the release tag, and a copy with one byte appended is rejected (verified 2026-12-03). v2.0.1 files are byte-identical to v2.0.0. | `gh attestation verify MinerHunter.bat -R jaeil-park/minerhunter` |

## 3. Rule quality

| Evidence | How to check |
|---|---|
| 22 public YAML rules, each mapped to MITRE ATT&CK and each with positive **and** negative test cases; two end-to-end fixtures (infected PC, clean PC) with expected verdicts. | `python tools/test_rules.py` |
| Two independent engines — the PowerShell 5.1 analyzer users run and the Python reference engine — must produce the same verdict for every rule test and fixture. CI runs the PowerShell side on a real Windows runner. | **build** job → "Analyzer self-test on PS 5.1 (must match Python engine)" |

## 4. Tested on real machines, false positives fixed in the open

| Evidence | How to check |
|---|---|
| CI collects and analyzes a clean GitHub Windows runner on every run. It reports the runner's own configuration (whole-drive Defender exclusions, real-time protection off) — correct detections, documented rather than suppressed. | [PR #1 comment](https://github.com/jaeil-park/minerhunter/pull/1#issuecomment-7376683760), build job log |
| The first real-PC test (Windows 10 22H2) flagged a genuine, signed `conhost.exe` as a fake system process because its path was recorded as `\\?\C:\Windows\system32\…`. The rule was fixed and that exact value added as a negative test before the release; the same data then judged **clean** on both engines. | Commit `bbea7d8` in [PR #1](https://github.com/jaeil-park/minerhunter/pull/1), `rules/process/system-binary-wrong-path.yml` |

## 5. Security practices

| Practice | Where |
|---|---|
| Private vulnerability reporting enabled; scope documented | [SECURITY.md](../SECURITY.md) |
| OpenSSF Best Practices badge — **passing** (self-certified, every criterion answered with a link) | [bestpractices.dev/projects/17440](https://www.bestpractices.dev/projects/17440) |
| OpenSSF Scorecard on every push to `main` (results also in Code Scanning) | README badge, [scorecard.yml](../.github/workflows/scorecard.yml) |
| CodeQL for the Python engine/tools and the workflows | [codeql.yml](../.github/workflows/codeql.yml) |
| Workflows read-only by default; write access only in the tag-only release job | [build.yml](../.github/workflows/build.yml) |
| Every action pinned to a commit SHA; CI Python dependencies pinned by hash; Dependabot keeps both current | workflows, `requirements-ci.txt`, [dependabot.yml](../.github/dependabot.yml) |
| `main` requires the `rules` and `build` checks | Branch protection |
| Server-side scoring weights are not in this repository — public rules cover well-known techniques only | [SECURITY.md](../SECURITY.md) |

## 6. Community

| Evidence | Where |
|---|---|
| Contribution guide with a rule template, operators and per-source field table | [CONTRIBUTING.md](../CONTRIBUTING.md) |
| Starter issues sized for a first contribution (rules, false-positive tests, docs, engine) | [good first issue](https://github.com/jaeil-park/minerhunter/labels/good%20first%20issue) |
| Monthly downloads, stars and external contributors | [metrics.md](metrics.md) |
