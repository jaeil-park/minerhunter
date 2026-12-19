"""MinerHunter 공개 판정 엔진 — Python 참조 구현 (표준 라이브러리만 사용).

analyzer.ps1 (Windows 사용자용) 과 같은 규칙·같은 레코드 정의를 쓴다. CI 는 두 구현이 같은 fixture 에서
같은 규칙을 잡는지 비교한다. 규칙 기여자는 Windows 없이도 이 엔진으로 규칙을 시험할 수 있다.

    python engine/mh_engine.py collect.json            # 사람이 읽는 요약
    python engine/mh_engine.py collect.json --json     # 판정 결과 JSON
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = ROOT / "dist" / "rules.json"

# 규칙이 쓸 수 있는 source 와 필드 — analyzer.ps1 의 Build-Records 와 반드시 같게 유지한다
SOURCE_FIELDS = {
    "processes": ["name", "path", "cmdline", "parent_name", "signature"],
    "services": ["name", "display_name", "state", "start_mode", "path_name", "exe", "signature"],
    "service_dlls": ["name", "service_dll"],
    "drivers": ["name", "path_name"],
    "tasks": ["task_path", "task_name", "full_name", "author", "state", "execute", "arguments", "command", "signature"],
    "run_keys": ["key", "name", "value"],
    "startup_files": ["dir", "name", "full_name", "extension", "content"],
    "wmi_consumers": ["kind", "name", "command"],
    "ifeo": ["name", "debugger"],
    "winlogon": ["shell", "userinit"],
    "defender_exclusions": ["kind", "value"],
    "defender_status": ["status_available", "real_time_protection_enabled", "third_party_av_active",
                        "windefend_status", "query_error"],
    "files": ["full_name", "name", "extension", "length", "sha256", "shell_copy_of",
              "signature", "signer", "system_name", "matches_system_original",
              "microsoft_signed", "referenced_by", "auto_run"],
    "dns": ["entry", "data"],
    "tcp": ["remote_address", "remote_port", "process_name", "process_path"],
    "hosts": ["line", "ip", "host"],
    "system": ["commit_ratio", "cpu_pct", "current_build", "os_caption"],
}

SEVERITY_ORDER = ["critical", "high", "medium", "info"]
SEVERITY_SCORE = {"critical": 40, "high": 15, "medium": 5, "info": 0}
MAX_ITEMS = 20


SYSTEM_BINARY_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "wininit.exe",
    "winlogon.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe",
    "explorer.exe", "cmd.exe", "powershell.exe", "rundll32.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "regsvr32.exe",
}
_SYSTEM_PATH_RX = re.compile(r"^[A-Z]:\\Windows\\(System32|SysWOW64|WinSxS)\\", re.IGNORECASE)


def is_system_name(name: str, path: str) -> bool:
    """시스템 파일명을 쓰면서 시스템 폴더 밖에 있는 파일인가.

    백신 백업 폴더의 원본 복사본도 여기에 걸린다. 그 자체로는 감염이 아니므로
    해시와 서명, 실행 연결 여부를 규칙 쪽에서 함께 본다 (MH-FILE-003~005).
    """
    if name.lower() not in SYSTEM_BINARY_NAMES:
        return False
    p = re.sub(r"^(\\\\\?\\|\\\?\?\\)", "", path)
    if _SYSTEM_PATH_RX.match(p):
        return False
    if name.lower() == "explorer.exe" and re.match(r"^[A-Z]:\\Windows\\explorer\.exe$", p, re.IGNORECASE):
        return False
    return True

# ---------------------------------------------------------------- 레코드 만들기
def _s(v: Any) -> str:
    return "" if v is None else str(v)


def expand_env(text: str, env: dict) -> str:
    low = {k.lower(): v for k, v in env.items()}
    return re.sub(r"%([^%]+)%", lambda m: low.get(m.group(1).lower(), m.group(0)), text)


def get_exe_path(cmd: str, env: dict) -> str:
    """collector.ps1 의 Get-ExePath 와 같은 규칙으로 명령줄에서 실행 파일 경로를 뽑는다."""
    if not cmd:
        return ""
    c = expand_env(cmd.strip(), env)
    c = re.sub(r"^\\\\\?\\", "", c)
    c = re.sub(r"^\\\?\?\\", "", c)
    if c.startswith('"'):
        e = c.find('"', 1)
        if e > 1:
            return c[1:e]
    m = re.match(r"(?i)^(.+?\.(exe|com|bat|cmd|vbs|js|ps1|dll|scr))(\s|,|$)", c)
    if m:
        return m.group(1)
    return re.split(r"\s+", c)[0]


def third_party_av_active(av_products: Iterable[dict]) -> bool:
    for p in av_products or []:
        name = _s(p.get("display_name"))
        if re.search(r"(?i)Windows Defender|Microsoft Defender", name):
            continue
        state = format(int(p.get("product_state") or 0), "x").rjust(6, "0")
        if state[2:4] in ("10", "11"):
            return True
    return False


def build_records(doc: dict) -> dict[str, list[dict]]:
    env = doc.get("env") or {}
    sigs = {k.lower(): v for k, v in (doc.get("signatures") or {}).items()}

    def sig(path: str) -> str:
        return _s((sigs.get(path.lower()) or {}).get("status")) if path else ""

    def signer(path: str) -> str:
        return _s((sigs.get(path.lower()) or {}).get("signer")) if path else ""

    procs = doc.get("processes") or []
    by_pid = {p.get("pid"): p for p in procs}
    rec: dict[str, list[dict]] = {}

    rec["processes"] = [{
        "name": _s(p.get("name")), "path": _s(p.get("path")), "cmdline": _s(p.get("cmdline")),
        "parent_name": _s((by_pid.get(p.get("ppid")) or {}).get("name")), "signature": sig(_s(p.get("path"))),
    } for p in procs]

    rec["services"] = []
    for s in doc.get("services") or []:
        exe = get_exe_path(_s(s.get("path_name")), env)
        rec["services"].append({
            "name": _s(s.get("name")), "display_name": _s(s.get("display_name")), "state": _s(s.get("state")),
            "start_mode": _s(s.get("start_mode")), "path_name": _s(s.get("path_name")), "exe": exe, "signature": sig(exe),
        })
    rec["service_dlls"] = [{"name": _s(d.get("name")), "service_dll": _s(d.get("service_dll"))}
                           for d in doc.get("service_dlls") or []]
    rec["drivers"] = [{"name": _s(d.get("name")), "path_name": _s(d.get("path_name"))} for d in doc.get("drivers") or []]

    rec["tasks"] = []
    for t in doc.get("tasks") or []:
        for a in t.get("actions") or []:
            exe = get_exe_path(_s(a.get("execute")), env)
            rec["tasks"].append({
                "task_path": _s(t.get("path")), "task_name": _s(t.get("name")),
                "full_name": _s(t.get("path")) + _s(t.get("name")), "author": _s(t.get("author")), "state": _s(t.get("state")),
                "execute": _s(a.get("execute")), "arguments": _s(a.get("arguments")),
                "command": (_s(a.get("execute")) + " " + _s(a.get("arguments"))).strip(), "signature": sig(exe),
            })

    rec["run_keys"] = [{"key": _s(k.get("key")), "name": _s(v.get("name")), "value": _s(v.get("value"))}
                       for k in doc.get("run_keys") or [] for v in k.get("values") or []]
    rec["startup_files"] = [{"dir": _s(d.get("dir")), "name": _s(f.get("name")), "full_name": _s(f.get("full_name")),
                             "extension": _s(f.get("extension")), "content": _s(f.get("content"))}
                            for d in doc.get("startup") or [] for f in d.get("files") or []]

    wmi = doc.get("wmi") or {}
    rec["wmi_consumers"] = (
        [{"kind": "CommandLine", "name": _s(c.get("name")),
          "command": (_s(c.get("executable_path")) + " " + _s(c.get("command_line_template"))).strip()}
         for c in wmi.get("command_line_consumers") or []]
        + [{"kind": "ActiveScript", "name": _s(c.get("name")), "command": _s(c.get("script_text"))}
           for c in wmi.get("script_consumers") or []])
    rec["ifeo"] = [{"name": _s(i.get("name")), "debugger": _s(i.get("debugger"))} for i in doc.get("ifeo") or []]
    wl = doc.get("winlogon") or {}
    rec["winlogon"] = [{"shell": _s(wl.get("shell")), "userinit": _s(wl.get("userinit"))}] if wl else []

    d = doc.get("defender") or {}
    rec["defender_exclusions"] = (
        [{"kind": "process", "value": _s(v)} for v in d.get("exclusion_process") or []]
        + [{"kind": "path", "value": _s(v)} for v in d.get("exclusion_path") or []]
        + [{"kind": "extension", "value": _s(v)} for v in d.get("exclusion_extension") or []])
    st = d.get("status") or {}
    wd = d.get("windefend_service") or {}
    rec["defender_status"] = [{
        "status_available": bool(st), "real_time_protection_enabled": bool(st.get("real_time_protection_enabled")),
        "third_party_av_active": third_party_av_active(d.get("av_products")),
        "windefend_status": _s(wd.get("status")), "query_error": bool(d.get("query_errors")),
    }]

    # 어떤 파일이 실행 중이거나 자동 실행에 걸려 있는지 (시스템 파일명 위장 판정의 핵심 근거)
    referenced: dict[str, list[str]] = {}
    auto_run: set[str] = set()

    def mark(path: str, source: str, counts_as_auto_run: bool = True) -> None:
        if path:
            lst = referenced.setdefault(path.lower(), [])
            if source not in lst:
                lst.append(source)
            if counts_as_auto_run:
                auto_run.add(path.lower())

    proc_covered = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe",
                    "wininit.exe", "winlogon.exe", "spoolsv.exe", "taskhostw.exe",
                    "dllhost.exe", "conhost.exe"}  # MH-PROC-002 가 이미 잡는 이름
    for p in procs:
        # MH-PROC-002 가 이미 잡는 이름의 실행은 근거에는 남기되 자동 실행으로는 세지 않는다 (중복 방지)
        mark(_s(p.get("path")), "process", _s(p.get("name")).lower() not in proc_covered)
    for s in rec["services"]:
        mark(s["exe"], "service")
    for t in rec["tasks"]:
        mark(get_exe_path(t["execute"], env), "task")
    for k in rec["run_keys"]:
        mark(get_exe_path(k["value"], env), "run_key")
    for s in rec["startup_files"]:
        mark(s["full_name"], "startup")
    wmi_doc = doc.get("wmi") or {}
    for c in wmi_doc.get("command_line_consumers") or []:
        mark(get_exe_path(_s(c.get("executable_path")) or _s(c.get("command_line_template")), env), "wmi")
    for i in rec["ifeo"]:
        mark(get_exe_path(i["debugger"], env), "ifeo")
    for w in rec["winlogon"]:
        for part in (w["shell"] + "," + w["userinit"]).split(","):
            mark(get_exe_path(part.strip(), env), "winlogon")

    files = doc.get("files") or {}
    refs = files.get("ref_files") or []
    ref_by_hash = {_s(r.get("sha256")).upper(): r for r in refs if r.get("sha256")}
    ref_paths = {_s(r.get("path")).lower() for r in refs}
    ref_hashes_by_name: dict[str, set[str]] = {}
    for r in refs:
        if r.get("sha256"):
            ref_hashes_by_name.setdefault(_s(r.get("name")).lower(), set()).add(_s(r.get("sha256")).upper())
    hashes = {k.lower(): _s(v).upper() for k, v in (files.get("hashes") or {}).items()}
    rec["files"] = []
    for root in files.get("roots") or []:
        for f in root.get("files") or []:
            fn = _s(f.get("full_name"))
            name = _s(f.get("name"))
            h = hashes.get(fn.lower(), "")
            ref = ref_by_hash.get(h) if h else None
            status = sig(fn)
            sgn = signer(fn)
            rec["files"].append({
                "full_name": fn, "name": name, "extension": _s(f.get("extension")),
                "length": int(f.get("length") or 0), "sha256": h,
                "shell_copy_of": _s(ref.get("name")) if ref and fn.lower() not in ref_paths
                and _s(ref.get("name")).lower() in ("cmd.exe", "powershell.exe") else "",
                "signature": status, "signer": sgn,
                "system_name": is_system_name(name, fn),
                "matches_system_original": bool(h) and h in ref_hashes_by_name.get(name.lower(), set()),
                "microsoft_signed": status == "Valid" and "microsoft" in sgn.lower(),
                "referenced_by": ",".join(referenced.get(fn.lower(), [])),
                "auto_run": fn.lower() in auto_run,
            })

    net = doc.get("network") or {}
    rec["dns"] = [{"entry": _s(x.get("entry")), "data": _s(x.get("data"))} for x in net.get("dns_cache") or []]
    rec["tcp"] = [{
        "remote_address": _s(x.get("remote_address")), "remote_port": int(x.get("remote_port") or 0),
        "process_name": _s((by_pid.get(x.get("pid")) or {}).get("name")),
        "process_path": _s((by_pid.get(x.get("pid")) or {}).get("path")),
    } for x in net.get("tcp_established") or []]
    rec["hosts"] = []
    for line in net.get("hosts_lines") or []:
        ln = _s(line).lstrip("﻿").strip()
        m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*)\s+(\S+)", ln)
        if m:
            rec["hosts"].append({"line": ln, "ip": m.group(1), "host": m.group(2)})

    sysd = doc.get("system") or {}
    cnt = sysd.get("counters") or {}
    ratio = 0.0
    if cnt.get("commit_limit"):
        ratio = round(float(cnt.get("committed_bytes") or 0) / float(cnt["commit_limit"]), 4)
    rec["system"] = [{"commit_ratio": ratio, "cpu_pct": round(float(cnt.get("cpu_pct") or 0), 2),
                      "current_build": _s(sysd.get("current_build")), "os_caption": _s(sysd.get("os_caption"))}]
    return rec


# ---------------------------------------------------------------- 조건 평가
_rx_cache: dict[str, re.Pattern] = {}


def _rx(p: str) -> re.Pattern:
    if p not in _rx_cache:
        _rx_cache[p] = re.compile(p, re.IGNORECASE)
    return _rx_cache[p]


def _text(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return "" if v is None else str(v)


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def eval_cond(cond: dict, r: dict) -> bool:
    if "all" in cond:
        return all(eval_cond(c, r) for c in cond["all"])
    if "any" in cond:
        return any(eval_cond(c, r) for c in cond["any"])
    if "none" in cond:
        return not any(eval_cond(c, r) for c in cond["none"])
    v = r.get(cond["field"])
    t = _text(v)
    if "regex" in cond:
        return bool(t) and _rx(cond["regex"]).search(t) is not None
    if "not_regex" in cond:
        return not (bool(t) and _rx(cond["not_regex"]).search(t) is not None)
    if "equals" in cond:
        return t.lower() == _text(cond["equals"]).lower()
    if "in" in cond:
        return t.lower() in [_text(x).lower() for x in cond["in"]]
    if "empty" in cond:
        return (t == "") == bool(cond["empty"])
    for op, fn in (("gt", lambda a, b: a > b), ("gte", lambda a, b: a >= b),
                   ("lt", lambda a, b: a < b), ("lte", lambda a, b: a <= b)):
        if op in cond:
            n = _num(v)
            return n is not None and fn(n, float(cond[op]))
    raise ValueError(f"알 수 없는 조건: {cond}")


# ---------------------------------------------------------------- 판정
def analyze(doc: dict, rules: list[dict]) -> dict:
    records = build_records(doc)
    findings = []
    for rule in rules:
        hits = [r for r in records.get(rule["source"], []) if eval_cond(rule["match"], r)]
        if not hits:
            continue
        fields = rule.get("evidence") or []
        items = [{k: r.get(k) for k in fields} if fields else r for r in hits[:MAX_ITEMS]]
        findings.append({"id": rule["id"], "severity": rule["severity"], "title": rule["title"],
                         "attack": rule.get("attack") or [], "count": len(hits), "items": items})
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), f["id"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    score = min(100, sum(SEVERITY_SCORE[f["severity"]] for f in findings))
    verdict = "infected" if counts["critical"] else "suspicious" if counts["high"] else "clean"
    return {"verdict": verdict, "score": score, "counts": counts, "findings": findings}


def load_rules(path: Path = DEFAULT_RULES) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))["rules"]


def main(argv: list[str]) -> int:
    # Windows 콘솔·CI 러너는 cp1252/cp949 라 한글 출력에서 UnicodeEncodeError 가 난다
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if not argv:
        print(__doc__)
        return 2
    doc = json.loads(Path(argv[0]).read_text(encoding="utf-8-sig"))
    rules_path = Path(os.environ.get("MH_RULES", DEFAULT_RULES))
    res = analyze(doc, load_rules(rules_path))
    if "--json" in argv:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    c = res["counts"]
    print(f"판정: {res['verdict']}  점수 {res['score']}  "
          f"(CRITICAL {c['critical']} / HIGH {c['high']} / MEDIUM {c['medium']} / INFO {c['info']})")
    for f in res["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['id']} {f['title']['ko']} ({f['count']}건)")
        for item in f["items"][:3]:
            print("      - " + json.dumps(item, ensure_ascii=False)[:300])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
