# 월간 지표 / Monthly metrics

Claude for Open Source 등 지원서의 근거 자료. 매월 1일 한 줄씩 추가합니다.
외부 기여자는 저장소 소유자와 봇을 뺀 수입니다.

| 날짜 | 릴리스 | Release 다운로드 누적 (전체 자산) | 스타 | 포크 | 외부 기여자 | 비고 |
|---|---|---|---|---|---|---|
| 2026-12-03 | v2.0.0 | 5 (v1.1.0 3 · v1.1.1 2 · v2.0.0 0) | 0 | 0 | 0 | 기준점. v2.0.0 공개 당일, good first issue 8개 등록 |

집계 명령:

```bash
R=jaeil-park/minerhunter
gh api repos/$R --jq '[.stargazers_count, .forks_count]'
gh api repos/$R/releases --jq '[.[].assets[].download_count] | add'
gh api repos/$R/contributors --paginate --jq '.[].login'   # 소유자·봇 제외하고 셈
```
