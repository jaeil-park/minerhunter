"""소스 → 배포 파일 (dist/)

    python build.py

  dist/rules.json                 rules/**/*.yml 을 검사·테스트해 합친 공개 규칙
  dist/MinerHunter.bat            개인용 — 수집 → 로컬 판정 → HTML 리포트 → (선택) AI 해설. 서버 불필요
  dist/MinerHunter-Collector.bat  infralog 웹 점검용 — 수집 후 서버로 업로드 (v1 과 같은 동작)
  dist/SHA256SUMS.txt             위 파일과 collector.ps1·analyzer.ps1 의 SHA256

bat 은 앞부분(관리자 권한 재실행)만 배치 명령이고, 표식(#PS...) 뒤는 .ps1 본문 그대로다.
PowerShell 이 자기 파일을 읽어 표식 뒤를 실행한다. 메모장으로 열어 전체 내용을 확인할 수 있다.
GitHub Actions Release 의 SHA256SUMS.txt 와 비교하면 받은 파일이 이 소스로 만든 것인지 확인할 수 있다.
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
sys.path.insert(0, str(ROOT / "tools"))

ELEVATE = r"""@echo off
setlocal
chcp 65001 >nul
title {title}
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "MH_SELF=%~f0"
"""

COLLECTOR_HEAD = ELEVATE.format(title="MinerHunter Collector - infralog") + r"""powershell -NoProfile -ExecutionPolicy Bypass -Command "$s = Get-Content -LiteralPath $env:MH_SELF -Raw -Encoding UTF8; $m = '#' + 'PSSTART'; $i = $s.LastIndexOf($m); & ([scriptblock]::Create($s.Substring($i))) -Upload"
pause
exit /b

#PSSTART
"""

LOCAL_HEAD = ELEVATE.format(title="MinerHunter - local scan") + r"""echo MinerHunter: 이 PC 를 읽기 전용으로 점검하는 중입니다. 1~3분 걸리고, 끝날 때까지 화면이 비어 있을 수 있습니다...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s = Get-Content -LiteralPath $env:MH_SELF -Raw -Encoding UTF8; $a = $s.LastIndexOf('#' + 'PSCOLLECT'); $b = $s.LastIndexOf('#' + 'PSANALYZE'); $t = Join-Path $env:TEMP ('minerhunter_collect_' + (Get-Date).ToString('yyyyMMdd_HHmmss') + '.json'); & ([scriptblock]::Create($s.Substring($a, $b - $a))) -OutFile $t; & ([scriptblock]::Create($s.Substring($b))) -InputFile $t -Interactive"
pause
exit /b

#PSCOLLECT
"""

RULES_LINE = re.compile(r"^\$EmbeddedRules = \$null .*$", re.MULTILINE)


def ps_body(path: Path) -> str:
    body = path.read_text(encoding="utf-8-sig")
    # [scriptblock]::Create 안에서는 #requires 를 쓸 수 없다
    return "\n".join(line for line in body.splitlines() if not line.lower().startswith("#requires"))


def to_bat(text: str) -> bytes:
    # cmd.exe 는 BOM 없는 UTF-8 + CRLF 여야 앞부분을 바르게 읽는다
    return (text + "\n").replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def build_collector_bat() -> bytes:
    return to_bat(COLLECTOR_HEAD + ps_body(ROOT / "collector.ps1"))


def build_local_bat(rules_json: str) -> bytes:
    analyzer = ps_body(ROOT / "analyzer.ps1")
    if len(RULES_LINE.findall(analyzer)) != 1:
        raise SystemExit("analyzer.ps1 에서 $EmbeddedRules 줄을 찾지 못했습니다")
    if "\n'@" in rules_json:
        raise SystemExit("rules.json 에 here-string 종료 표식이 들어 있습니다")
    analyzer = RULES_LINE.sub(lambda _: "$EmbeddedRules = @'\n" + rules_json + "\n'@", analyzer)
    return to_bat(LOCAL_HEAD + ps_body(ROOT / "collector.ps1") + "\n#PSANALYZE\n" + analyzer)


def main() -> int:
    import compile_rules
    if compile_rules.main() != 0:
        return 1
    DIST.mkdir(exist_ok=True)
    rules_json = compile_rules.OUT.read_text(encoding="utf-8")
    outputs = {
        "MinerHunter.bat": build_local_bat(rules_json),
        "MinerHunter-Collector.bat": build_collector_bat(),
    }
    for name, data in outputs.items():
        (DIST / name).write_bytes(data)
    files = {**outputs,
             "rules.json": rules_json.encode("utf-8"),
             "collector.ps1": (ROOT / "collector.ps1").read_bytes(),
             "analyzer.ps1": (ROOT / "analyzer.ps1").read_bytes()}
    sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items())
    (DIST / "SHA256SUMS.txt").write_text(sums, encoding="utf-8", newline="\n")
    sys.stdout.write(sums)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
