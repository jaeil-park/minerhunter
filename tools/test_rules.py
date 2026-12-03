"""규칙 컴파일 + 전체 시나리오 테스트 (Python 엔진)

    python tools/test_rules.py

tests/fixtures/<이름>.json 을 판정해 <이름>.expected.json 의 verdict·규칙 목록과 정확히 같은지 본다.
같은 fixture 를 CI 의 Windows 단계에서 analyzer.ps1 -SelfTest 로도 돌려 두 엔진이 같은 결과를 내는지 확인한다.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tools"))
import compile_rules  # noqa: E402
from mh_engine import analyze  # noqa: E402


def main() -> int:
    if compile_rules.main() != 0:
        return 1
    rules = json.loads(compile_rules.OUT.read_text(encoding="utf-8"))["rules"]
    failed = 0
    fixtures = sorted((ROOT / "tests" / "fixtures").glob("*.expected.json"))
    for exp_path in fixtures:
        name = exp_path.name.replace(".expected.json", "")
        doc = json.loads((exp_path.parent / f"{name}.json").read_text(encoding="utf-8-sig"))
        exp = json.loads(exp_path.read_text(encoding="utf-8"))
        res = analyze(doc, rules)
        got = sorted(f["id"] for f in res["findings"])
        want = sorted(exp["rules"])
        ok = got == want and res["verdict"] == exp["verdict"]
        failed += not ok
        print(f"{'통과' if ok else '실패'}  {name}: {res['verdict']} / {len(got)}개 규칙")
        if not ok:
            print(f"   빠짐: {sorted(set(want) - set(got))}  더 잡힘: {sorted(set(got) - set(want))}  "
                  f"verdict 기대 {exp['verdict']}")
    if not fixtures:
        print("fixture 가 없습니다")
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
