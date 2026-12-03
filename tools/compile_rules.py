"""rules/**/*.yml → dist/rules.json  (검사 + 규칙별 내장 테스트 실행)

    python tools/compile_rules.py

규칙마다 다음을 확인한다. 하나라도 어긋나면 실패한다.
  - 필수 항목(id·severity·source·title·description·recommendation·match·tests)과 형식
  - id 중복, source·필드 이름이 엔진이 만드는 레코드에 실제로 있는지
  - 정규식이 Python 에서 컴파일되는지 (.NET 과 공통 문법만 쓴다 — 아래 DOTNET_ONLY 참고)
  - tests.positive 는 모두 잡고, tests.negative 는 하나도 잡지 않는지
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
from mh_engine import SEVERITY_ORDER, SOURCE_FIELDS, eval_cond  # noqa: E402

RULES_DIR = ROOT / "rules"
OUT = ROOT / "dist" / "rules.json"
SCHEMA = "minerhunter.rules/1"
ID_RX = re.compile(r"^MH-[A-Z]{2,5}-\d{3}$")
ATTACK_RX = re.compile(r"^T\d{4}(\.\d{3})?$")
OPS = {"regex", "not_regex", "equals", "in", "empty", "gt", "gte", "lt", "lte"}
# Python 과 .NET 에서 다르게 동작하는 문법 — 규칙에서는 쓰지 않는다
DOTNET_ONLY = [r"\(\?<\w+>", r"\\A|\\Z|\\z", r"\(\?\#"]


def check_cond(c, fields: list[str], where: str, errs: list[str]) -> None:
    if not isinstance(c, dict):
        errs.append(f"{where}: 조건은 객체여야 합니다")
        return
    for key in ("all", "any", "none"):
        if key in c:
            if len(c) != 1 or not isinstance(c[key], list) or not c[key]:
                errs.append(f"{where}: '{key}' 는 단독으로, 비어 있지 않은 목록이어야 합니다")
                return
            for i, sub in enumerate(c[key]):
                check_cond(sub, fields, f"{where}.{key}[{i}]", errs)
            return
    if "field" not in c:
        errs.append(f"{where}: field 가 없습니다")
        return
    if c["field"] not in fields:
        errs.append(f"{where}: '{c['field']}' 는 이 source 에 없는 필드입니다 (가능: {', '.join(fields)})")
    ops = set(c) - {"field"}
    if len(ops) != 1 or not ops <= OPS:
        errs.append(f"{where}: 연산자는 {sorted(OPS)} 중 정확히 하나여야 합니다")
        return
    op = ops.pop()
    if op in ("regex", "not_regex"):
        p = c[op]
        try:
            re.compile(p, re.IGNORECASE)
        except re.error as e:
            errs.append(f"{where}: 정규식 오류 {e}")
        for bad in DOTNET_ONLY:
            if re.search(bad, p):
                errs.append(f"{where}: Python/.NET 공통이 아닌 정규식 문법 ({bad})")
    if op == "in" and not isinstance(c[op], list):
        errs.append(f"{where}: in 은 목록이어야 합니다")


def load(path: Path, seen: set[str], errs: list[str]) -> dict | None:
    rel = path.relative_to(ROOT).as_posix()
    try:
        r = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        errs.append(f"{rel}: YAML 오류 {e}")
        return None
    for k in ("id", "severity", "source", "title", "description", "recommendation", "match", "tests"):
        if k not in r:
            errs.append(f"{rel}: '{k}' 항목이 없습니다")
    if errs and any(e.startswith(rel) for e in errs):
        return None
    if not ID_RX.match(str(r["id"])):
        errs.append(f"{rel}: id 형식은 MH-ABC-001 입니다")
    if r["id"] in seen:
        errs.append(f"{rel}: id {r['id']} 중복")
    seen.add(r["id"])
    if r["severity"] not in SEVERITY_ORDER:
        errs.append(f"{rel}: severity 는 {SEVERITY_ORDER} 중 하나")
    for k in ("title", "description", "recommendation"):
        if not isinstance(r[k], dict) or not r[k].get("ko") or not r[k].get("en"):
            errs.append(f"{rel}: {k} 는 ko·en 둘 다 있어야 합니다")
    for t in r.get("attack") or []:
        if not ATTACK_RX.match(str(t)):
            errs.append(f"{rel}: ATT&CK ID 형식 오류 {t}")
    fields = SOURCE_FIELDS.get(r["source"])
    if fields is None:
        errs.append(f"{rel}: 알 수 없는 source '{r['source']}' (가능: {', '.join(SOURCE_FIELDS)})")
        return None
    check_cond(r["match"], fields, f"{rel}: match", errs)
    for f in r.get("evidence") or []:
        if f not in fields:
            errs.append(f"{rel}: evidence 필드 '{f}' 가 source 에 없습니다")
    tests = r["tests"] or {}
    if not tests.get("positive") or not tests.get("negative"):
        errs.append(f"{rel}: tests.positive·tests.negative 를 1개 이상씩 넣어 주세요")
        return None
    if any(e.startswith(rel) for e in errs):
        return None
    for i, rec in enumerate(tests["positive"]):
        if not eval_cond(r["match"], rec):
            errs.append(f"{rel}: tests.positive[{i}] 를 잡지 못했습니다 → {rec}")
    for i, rec in enumerate(tests["negative"]):
        if eval_cond(r["match"], rec):
            errs.append(f"{rel}: tests.negative[{i}] 를 잘못 잡았습니다 → {rec}")
    r["file"] = rel
    return r


def compile_rules() -> tuple[list[dict], list[str]]:
    errs: list[str] = []
    seen: set[str] = set()
    rules = [r for p in sorted(RULES_DIR.rglob("*.yml")) if (r := load(p, seen, errs))]
    rules.sort(key=lambda r: r["id"])
    return rules, errs


def main() -> int:
    rules, errs = compile_rules()
    if errs:
        print("규칙 검사 실패:\n  " + "\n  ".join(errs))
        return 1
    OUT.parent.mkdir(exist_ok=True)
    doc = {"schema": SCHEMA, "count": len(rules), "rules": rules}
    OUT.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8", newline="\n")
    by = {s: sum(r["severity"] == s for r in rules) for s in SEVERITY_ORDER}
    print(f"규칙 {len(rules)}개 통과 → {OUT.relative_to(ROOT).as_posix()}  "
          + " / ".join(f"{k} {v}" for k, v in by.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
