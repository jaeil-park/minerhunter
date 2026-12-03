"""수집기·판정기가 PC 를 바꾸지 않는지 기계적으로 확인한다 (CI 와 로컬에서 실행).

collector.ps1·analyzer.ps1 에서 시스템을 바꾸는 명령(프로세스 종료, 레지스트리·서비스·예약작업·Defender 변경,
파일 삭제, 원격 코드 실행, 네트워크 전송 등)을 찾는다. 파일별 ALLOWED 의 용도 외에 하나라도 있으면 실패한다.

    python verify.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

FORBIDDEN = [
    "Stop-Process", "Stop-Service", "Set-Service", "Remove-Service", "New-Service",
    "Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "Rename-ItemProperty", "New-Item", "Move-Item",
    "Copy-Item", "Rename-Item", "Remove-Item", "Clear-Content", "Set-Content", "Add-Content", "Out-File",
    "Register-ScheduledTask", "Unregister-ScheduledTask", "Set-ScheduledTask", "Disable-ScheduledTask",
    "Set-MpPreference", "Add-MpPreference", "Remove-MpPreference", "Remove-CimInstance", "Set-CimInstance",
    "Invoke-CimMethod", "Remove-WmiObject", "Invoke-WmiMethod", "Invoke-Expression", "iex", "Start-Process",
    "reg", "sc", "schtasks", "netsh", "takeown", "icacls", "bcdedit", "vssadmin", "Restart-Computer",
    "Stop-Computer", "WriteAllText", "WriteAllBytes", "DownloadString", "DownloadFile", "Invoke-WebRequest",
    "Invoke-RestMethod", "Invoke-Item", "HttpWebRequest", "WebClient", "HttpClient", "CreateDirectory",
    "Delete", "Kill", "scriptblock", "Add-Type",
]

# 파일별 허용: 정확히 이 줄 패턴에서, 정해진 횟수만
TARGETS = {
    "collector.ps1": {
        "WriteAllText": (r"\[IO\.File\]::WriteAllText\(\$OutFile, \$json,", 1, "수집 결과 JSON 을 -OutFile 에 저장"),
        "Invoke-RestMethod": (r"Invoke-RestMethod -Uri \(\$Server\.TrimEnd\('/'\) \+ '/v1/tools/scans'\)", 1,
                              "-Upload 일 때 결과를 서버로 전송"),
        "Remove-Item": (r"if \(-not \$keepFile\) \{ Remove-Item -LiteralPath \$OutFile -Force \}", 1,
                        "업로드 후 자기가 만든 임시 결과 파일 삭제"),
        "Start-Process": (r"^Start-Process \$result\.url$", 1, "업로드 후 리포트 주소를 브라우저로 열기"),
        "scriptblock": (r"^function Invoke-Mp\(\[string\]\$name, \[scriptblock\]\$query\) \{$", 1,
                        "Defender 조회 실패를 따로 잡는 래퍼 (매개변수 형식일 뿐 문자열을 코드로 바꾸지 않음)"),
    },
    "analyzer.ps1": {
        "WriteAllText": (r"^\[IO\.File\]::WriteAllText\(\$Path, \$Text, \(New-Object Text\.UTF8Encoding\(\$false\)\)\)$", 1,
                         "Save-Text: 리포트(html·json)·AI 전송 내용을 내 문서\\MinerHunter 에 저장"),
        "CreateDirectory": (r"^\[void\]\[IO\.Directory\]::CreateDirectory\(\$OutDir\)$", 1, "리포트 폴더 만들기"),
        "Start-Process": (r"^Start-Process -FilePath \$Path$", 1, "Open-Report: 저장한 리포트를 브라우저로 열기"),
        "Add-Type": (r"^Add-Type -AssemblyName System\.Web\.Extensions$", 1, "큰 JSON 을 빠르게 읽는 .NET 기본 라이브러리 불러오기"),
        "HttpWebRequest": (r"^\$req = \[Net\.HttpWebRequest\]::Create\(\$Uri\)$", 1,
                           "Invoke-AiHttp: -AI 를 고르고 동의했을 때만 AI 해설 요청"),
    },
}


def code_lines(src: Path) -> list[tuple[int, str]]:
    """주석(# 한 줄, <# #> 블록)과 here-string 프롬프트를 제외한 코드 줄."""
    out: list[tuple[int, str]] = []
    in_block = in_here = False
    for i, line in enumerate(src.read_text(encoding="utf-8-sig").splitlines(), 1):
        s = line.strip()
        if in_here:                       # @' ... '@ 안은 AI 에게 보내는 글이지 실행 코드가 아니다
            if line.startswith("'@") or line.startswith('"@'):
                in_here = False
            continue
        if s.startswith("<#"):
            in_block = True
        if in_block:
            if "#>" in s:
                in_block = False
            continue
        if s.startswith("#"):
            continue
        if s.endswith("@'"):
            in_here = True
        out.append((i, line))
    return out


def check(name: str, allowed: dict) -> list[str]:
    src = ROOT / name
    code = code_lines(src)
    errors: list[str] = []
    used = {k: 0 for k in allowed}
    for word in FORBIDDEN:
        pat = re.compile(rf"(?<![\w-]){re.escape(word)}(?![\w-])", re.IGNORECASE)
        for i, line in code:
            if not pat.search(line):
                continue
            allow = allowed.get(word)
            if allow and re.search(allow[0], line.strip()):
                used[word] += 1
                continue
            errors.append(f"{name}:{i}: '{word}' — {line.strip()[:120]}")
    for word, (_, n, why) in allowed.items():
        if used[word] > n:
            errors.append(f"{name}: '{word}' 허용 {n}회({why})를 넘었습니다: {used[word]}회")
    if not errors:
        print(f"읽기 전용 검사 통과 — {name}: 시스템을 바꾸는 명령 없음. 허용된 예외:")
        for word, (_, n, why) in allowed.items():
            print(f"  {word} ×{used[word]}: {why}")
    return errors


def main() -> int:
    errors: list[str] = []
    for name, allowed in TARGETS.items():
        errors += check(name, allowed)
    if errors:
        print("읽기 전용 검사 실패:\n" + "\n".join(errors))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
