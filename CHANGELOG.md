# Changelog

릴리스마다 바뀐 점을 적습니다. 형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따르고,
버전은 [Semantic Versioning](https://semver.org/lang/ko/)을 씁니다.

## [Unreleased]

### Fixed
- 알약 백업 폴더(`ProgramData\ESTsoft\ALYac\sysbackup`)의 `winlogon.exe` 원본 복사본을
  시스템 파일명 위장으로 오탐하던 문제. 시스템 파일명을 쓴 파일은 원본 해시와 Microsoft 서명,
  실행과 자동 실행 연결 여부를 함께 보고 MH-FILE-003(critical), MH-FILE-004(high),
  MH-FILE-005(medium, 확인 필요)로 나눠 판정한다. 파일명과 경로만으로는 감염 확정으로 보지 않는다

### Changed
- 수집기 v1.2.0: 시스템 파일명을 쓴 파일의 해시와 서명, 서명자를 수집하고 원본 해시 목록을 넓힘
- 판정기 v2.1.0, 공개 규칙 25개

## [2.0.1] — 2026-12-03

배포 파일(`MinerHunter.bat`·`MinerHunter-Collector.bat`·`rules.json`·`*.ps1`)은 v2.0.0 과 **바이트 단위로 같습니다.**

### Added
- 릴리스에 빌드 출처 증명(SLSA provenance, `minerhunter.intoto.jsonl`) 첨부 —
  `gh attestation verify MinerHunter.bat -R jaeil-park/minerhunter` 로 확인
- CodeQL 정적 분석 (Python 엔진·도구, 워크플로)
- [docs/EVIDENCE.md](docs/EVIDENCE.md) — 주장별 근거와 직접 확인 방법

### Changed
- CI 권한 최소화: 기본 읽기 전용, 쓰기는 태그 때만 도는 release 잡에만
- 모든 GitHub Actions 를 커밋 SHA 로 고정, CI 의 Python 의존성은 해시 고정
- release 잡이 빌드 산출물을 `SHA256SUMS.txt` 와 대조한 뒤에만 Release 생성

## [2.0.0] — 2026-12-03

### Added
- 로컬 판정기 `analyzer.ps1` + HTML 리포트 — 서버 없이 내 PC 에서 판정
- 공개 규칙 22개 (`rules/*.yml`, MITRE ATT&CK 매핑, 규칙마다 positive/negative 테스트)
- 선택형 AI 해설: Claude API / Ollama / OpenAI 호환 로컬 서버 (전송 전 저장·동의, 사용자·PC 이름 가림)
- Python 참조 엔진 `engine/mh_engine.py` — CI 에서 PowerShell 5.1 엔진과 결과 비교
- `MinerHunter.bat` (수집 → 판정 → 리포트 한 번에)
- 기여 구조: CONTRIBUTING, 이슈 양식, SECURITY, 행동강령, OpenSSF Scorecard

### Changed
- `verify.py` 가 판정기까지 읽기 전용 검사

### Fixed
- `\\?\` 긴 경로로 기록된 정상 `conhost.exe` 를 가짜 시스템 프로세스로 오탐하던 문제 (MH-PROC-002, 실 PC 테스트에서 발견)
- Windows 콘솔(cp1252/cp949)에서 Python 엔진이 한글 출력 중 멈추던 문제

`MinerHunter-Collector.bat` 은 v1.1.1 과 바이트 단위로 같습니다 (infralog 웹 점검 영향 없음).

## [1.1.1]

### Fixed
- 타사 백신 사용으로 Defender 조회가 실패해도 끝까지 수집

## [1.1.0]

- 첫 공개 수집기 (infralog 웹 점검용)

[2.0.1]: https://github.com/jaeil-park/minerhunter/releases/tag/v2.0.1
[2.0.0]: https://github.com/jaeil-park/minerhunter/releases/tag/v2.0.0
[1.1.1]: https://github.com/jaeil-park/minerhunter/releases/tag/v1.1.1
[1.1.0]: https://github.com/jaeil-park/minerhunter/releases/tag/v1.1.0
