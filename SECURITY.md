# Security Policy / 보안 정책

## 제보 방법 / How to report

공개 이슈에 올리지 말고 아래 중 하나로 알려 주세요. Please do **not** open a public issue.

1. GitHub **Private vulnerability reporting** — 이 저장소의 *Security → Report a vulnerability*
2. 이메일 / Email: jaeilpark82@gmail.com

받은 뒤 7일 안에 답하고, 고친 버전을 릴리스할 때 제보자를 (원하면) 함께 적습니다.
We aim to reply within 7 days and credit reporters in the release notes if they wish.

## 범위 / Scope

| 대상 | 예 |
|---|---|
| 수집기·판정기가 PC 를 바꾸는 경로 | `collector.ps1`·`analyzer.ps1`·`.bat` 이 `verify.py` 허용 목록 밖의 파일 쓰기·삭제·설정 변경·코드 실행을 하게 만드는 입력 |
| 규칙 우회 | 공개 규칙이 널리 쓰이는 채굴 악성코드 기법을 놓치게 만드는 방법 (새 기법 제안은 `rule-idea` 이슈로도 환영) |
| 개인정보 노출 | 리포트·AI 해설 전송 내용에 사용자 이름·PC 이름 등이 가림 처리 없이 남는 경우 |
| 릴리스 무결성 | Release 파일과 `SHA256SUMS.txt`·Actions 빌드 결과가 다른 경우 |

범위 밖: 판정 서버(infralog.kr) 자체의 문제는 위 이메일로 따로 알려 주세요. 오탐(정상 프로그램이 잡힘)은 보안 문제가 아니므로 `false-positive` 이슈 양식을 써 주세요.

## 지원 버전 / Supported versions

최신 릴리스만 수정합니다. Only the latest release receives fixes.
