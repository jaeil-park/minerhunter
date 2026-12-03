## 무엇을 바꾸나요 / What does this change?

<!-- 규칙 추가·오탐 수정·엔진·문서 중 무엇인지, 관련 이슈 번호 -->

## 체크리스트 / Checklist

- [ ] `python tools/test_rules.py` 통과 / passes
- [ ] 새 규칙·수정 규칙에 **negative 테스트**(정상 PC 에서 잡히면 안 되는 예)를 넣었다
- [ ] 테스트·예시의 IOC 는 무력화했다 (실제 지갑 주소·접속 가능한 풀 주소·PC 이름·내부 IP 없음)
- [ ] PowerShell 을 고쳤다면 Windows PowerShell **5.1** 문법만 썼다 (`?.`, `??`, `&&` 금지)
- [ ] `python verify.py` 통과 — 시스템을 바꾸는 명령을 새로 넣지 않았다
