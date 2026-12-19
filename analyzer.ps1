#requires -Version 5.1
<#
  MinerHunter Analyzer v2.1.0  —  로컬 판정기 (서버 불필요)

  collector.ps1 이 만든 수집 JSON 에 공개 규칙(rules/*.yml → rules.json)을 적용해
  HTML 리포트와 판정 JSON 을 내 문서\MinerHunter 에 저장한다. PC 를 바꾸는 명령은 없다.

  선택: -AI claude | ollama | openai
    판정 결과와 서명 없는 실행 항목 목록(사용자 이름·PC 이름은 가림)을 AI 에 보내 해설을 받아
    리포트에 붙인다. 보내기 전에 보낼 내용을 파일로 저장하고 동의를 묻는다 (-Yes 로 생략).
      claude : Anthropic API (환경변수 ANTHROPIC_API_KEY 또는 -ApiKey, 키는 저장하지 않는다)
      ollama : 로컬 Ollama (기본 http://localhost:11434) — 인터넷으로 아무것도 나가지 않는다
      openai : OpenAI 호환 로컬 서버 (LM Studio·vLLM 등, 기본 http://localhost:1234)

  예)
    powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -InputFile .\collect.json
    powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -InputFile .\collect.json -AI ollama -Model qwen2.5:7b
    powershell -ExecutionPolicy Bypass -File .\analyzer.ps1 -SelfTest -FixtureDir .\tests\fixtures
#>
param(
    [string]$InputFile, [string]$RulesFile, [string]$OutDir,
    [ValidateSet('ko', 'en')][string]$Lang = 'ko',
    [ValidateSet('none', 'claude', 'ollama', 'openai')][string]$AI = 'none',
    [string]$Model, [string]$Endpoint, [string]$ApiKey,
    [switch]$Yes, [switch]$Interactive, [switch]$NoOpen,
    [switch]$SelfTest, [string]$FixtureDir
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
$AnalyzerVersion = '2.1.0'
$EmbeddedRules = $null   # @@EMBEDDED_RULES@@  (build.py 가 MinerHunter.bat 을 만들 때 rules.json 으로 바꾼다)

$SevOrder = @{ critical = 0; high = 1; medium = 2; info = 3 }
$SevScore = @{ critical = 40; high = 15; medium = 5; info = 0 }
$UserPathRx = '\\(ProgramData|AppData|Temp|Users\\Public|Windows\\Tasks|Windows\\Temp)\\'

# ======================================================================= 공통
function S($v) { if ($null -eq $v) { return '' } return [string]$v }
function Get-Text($v) {
    if ($null -eq $v) { return '' }
    if ($v -is [bool]) { if ($v) { return 'true' } return 'false' }
    return [string]$v
}
# null 을 걸러 낸 항목만 내보낸다 (@($null) 이 1개짜리 배열이 되는 것 방지)
function Items($v) { foreach ($x in @($v)) { if ($null -ne $x) { $x } } }
function Get-Keys($o) {
    if ($null -eq $o) { return }
    if ($o -is [System.Collections.IDictionary]) { foreach ($k in $o.get_Keys()) { [string]$k } }
    else { foreach ($p in $o.PSObject.Properties) { $p.Name } }
}
function ConvertTo-Map($o) {
    $h = New-Object System.Collections.Hashtable ([StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $o) { return $h }
    if ($o -is [System.Collections.IDictionary]) { foreach ($k in $o.get_Keys()) { $h[[string]$k] = $o[$k] } }
    else { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}
function Get-Field($r, [string]$name) {
    if ($r -is [System.Collections.IDictionary]) { try { return $r[$name] } catch { return $null } }
    return $r.$name
}
function Read-JsonFile([string]$path) {
    $text = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
    try {
        # 수십 MB 수집 파일은 JavaScriptSerializer 가 ConvertFrom-Json 보다 훨씬 빠르다
        Add-Type -AssemblyName System.Web.Extensions
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $ser.MaxJsonLength = [int]::MaxValue
        $ser.RecursionLimit = 256
        return $ser.DeserializeObject($text)
    } catch {
        return (ConvertFrom-Json $text)
    }
}
function Save-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}
function Open-Report([string]$Path) {
    Start-Process -FilePath $Path
}

# ======================================================================= 규칙
function Get-Rules {
    if ($EmbeddedRules) { $json = $EmbeddedRules }
    else {
        $p = $RulesFile
        if (-not $p -and $PSScriptRoot) {
            foreach ($c in @((Join-Path $PSScriptRoot 'rules.json'), (Join-Path $PSScriptRoot 'dist\rules.json'))) {
                if (Test-Path -LiteralPath $c) { $p = $c; break }
            }
        }
        if (-not $p) { throw 'rules.json 을 찾지 못했습니다. 먼저 python tools/compile_rules.py 를 실행하세요.' }
        $json = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)
    }
    return @((ConvertFrom-Json $json).rules)
}

# ======================================================================= 레코드 (engine/mh_engine.py 의 build_records 와 같게 유지)
function Expand-DocEnv([string]$t, $envMap) {
    $out = New-Object Text.StringBuilder
    $last = 0
    foreach ($m in [regex]::Matches($t, '%([^%]+)%')) {
        [void]$out.Append($t.Substring($last, $m.Index - $last))
        $k = $m.Groups[1].Value
        if ($envMap.ContainsKey($k)) { [void]$out.Append([string]$envMap[$k]) } else { [void]$out.Append($m.Value) }
        $last = $m.Index + $m.Length
    }
    [void]$out.Append($t.Substring($last))
    return $out.ToString()
}
function Get-Sig($sigs, [string]$p) {
    if (-not $p) { return '' }
    $x = $sigs[$p]
    if ($null -ne $x) { return (S (Get-Field $x 'status')) }
    return ''
}
function Get-Signer($sigs, [string]$p) {
    if (-not $p) { return '' }
    $x = $sigs[$p]
    if ($null -ne $x) { return (S (Get-Field $x 'signer')) }
    return ''
}
$SystemBinaryNames = @('svchost.exe', 'lsass.exe', 'csrss.exe', 'services.exe', 'smss.exe', 'wininit.exe',
    'winlogon.exe', 'spoolsv.exe', 'taskhostw.exe', 'dllhost.exe', 'conhost.exe',
    'explorer.exe', 'cmd.exe', 'powershell.exe', 'rundll32.exe', 'wscript.exe',
    'cscript.exe', 'mshta.exe', 'regsvr32.exe')
function Test-SystemName([string]$name, [string]$path) {
    # 시스템 파일명을 쓰면서 시스템 폴더 밖에 있는 파일인가. 백신 백업 복사본도 여기에 걸리며,
    # 그 자체로는 감염이 아니다 (MH-FILE-003~005 가 해시와 서명, 실행 연결을 함께 본다)
    if ($SystemBinaryNames -notcontains $name.ToLowerInvariant()) { return $false }
    $p = $path -replace '^\\\\\?\\', '' -replace '^\\\?\?\\', ''
    if ($p -match '(?i)^[A-Z]:\\Windows\\(System32|SysWOW64|WinSxS)\\') { return $false }
    if ($name -ieq 'explorer.exe' -and $p -match '(?i)^[A-Z]:\\Windows\\explorer\.exe$') { return $false }
    return $true
}
function Get-ExePath([string]$cmd, $envMap) {
    if (-not $cmd) { return '' }
    $c = (Expand-DocEnv $cmd.Trim() $envMap) -replace '^\\\\\?\\', '' -replace '^\\\?\?\\', ''
    if ($c.StartsWith('"')) { $e = $c.IndexOf('"', 1); if ($e -gt 1) { return $c.Substring(1, $e - 1) } }
    $m = [regex]::Match($c, '(?i)^(.+?\.(exe|com|bat|cmd|vbs|js|ps1|dll|scr))(\s|,|$)')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($c -split '\s+')[0]
}
function Test-ThirdPartyAv($products) {
    foreach ($p in (Items $products)) {
        if ((S (Get-Field $p 'display_name')) -match '(?i)Windows Defender|Microsoft Defender') { continue }
        $st = 0; [void][int64]::TryParse((S (Get-Field $p 'product_state')), [ref]$st)
        $hex = [Convert]::ToString([int64]$st, 16).PadLeft(6, '0')
        if (@('10', '11') -contains $hex.Substring(2, 2)) { return $true }
    }
    return $false
}

function Build-Records($doc) {
    $envMap = ConvertTo-Map $doc.env
    $sigs = ConvertTo-Map $doc.signatures
    $byPid = @{}
    foreach ($p in (Items $doc.processes)) { $byPid[[int](Get-Field $p 'pid')] = $p }
    $rec = @{}

    $rec.processes = @(foreach ($p in (Items $doc.processes)) {
        $parent = $byPid[[int](Get-Field $p 'ppid')]
        [ordered]@{ name = S $p.name; path = S $p.path; cmdline = S $p.cmdline
                    parent_name = $(if ($null -ne $parent) { S $parent.name } else { '' }); signature = Get-Sig $sigs (S $p.path) }
    })
    $rec.services = @(foreach ($s in (Items $doc.services)) {
        $exe = Get-ExePath (S $s.path_name) $envMap
        [ordered]@{ name = S $s.name; display_name = S $s.display_name; state = S $s.state; start_mode = S $s.start_mode
                    path_name = S $s.path_name; exe = $exe; signature = Get-Sig $sigs $exe }
    })
    $rec.service_dlls = @(foreach ($d in (Items $doc.service_dlls)) { [ordered]@{ name = S $d.name; service_dll = S $d.service_dll } })
    $rec.drivers = @(foreach ($d in (Items $doc.drivers)) { [ordered]@{ name = S $d.name; path_name = S $d.path_name } })
    $rec.tasks = @(foreach ($t in (Items $doc.tasks)) {
        foreach ($a in (Items $t.actions)) {
            $exe = Get-ExePath (S $a.execute) $envMap
            [ordered]@{ task_path = S $t.path; task_name = S $t.name; full_name = (S $t.path) + (S $t.name); author = S $t.author
                        state = S $t.state; execute = S $a.execute; arguments = S $a.arguments
                        command = ((S $a.execute) + ' ' + (S $a.arguments)).Trim(); signature = Get-Sig $sigs $exe }
        }
    })
    $rec.run_keys = @(foreach ($k in (Items $doc.run_keys)) { foreach ($v in (Items $k.values)) {
        [ordered]@{ key = S $k.key; name = S $v.name; value = S $v.value } } })
    $rec.startup_files = @(foreach ($d in (Items $doc.startup)) { foreach ($f in (Items $d.files)) {
        [ordered]@{ dir = S $d.dir; name = S $f.name; full_name = S $f.full_name; extension = S $f.extension; content = S $f.content } } })
    $rec.wmi_consumers = @(
        foreach ($c in (Items $doc.wmi.command_line_consumers)) {
            [ordered]@{ kind = 'CommandLine'; name = S $c.name; command = ((S $c.executable_path) + ' ' + (S $c.command_line_template)).Trim() } }
        foreach ($c in (Items $doc.wmi.script_consumers)) { [ordered]@{ kind = 'ActiveScript'; name = S $c.name; command = S $c.script_text } })
    $rec.ifeo = @(foreach ($i in (Items $doc.ifeo)) { [ordered]@{ name = S $i.name; debugger = S $i.debugger } })
    $wl = $doc.winlogon
    $rec.winlogon = @(if ($null -ne $wl -and @(Get-Keys $wl).Count) { [ordered]@{ shell = S $wl.shell; userinit = S $wl.userinit } })

    $d = $doc.defender
    $rec.defender_exclusions = @(
        foreach ($v in (Items $d.exclusion_process)) { [ordered]@{ kind = 'process'; value = S $v } }
        foreach ($v in (Items $d.exclusion_path)) { [ordered]@{ kind = 'path'; value = S $v } }
        foreach ($v in (Items $d.exclusion_extension)) { [ordered]@{ kind = 'extension'; value = S $v } })
    $st = $d.status
    $rec.defender_status = @([ordered]@{
        status_available = [bool]($null -ne $st -and @(Get-Keys $st).Count)
        real_time_protection_enabled = [bool]($null -ne $st -and $st.real_time_protection_enabled)
        third_party_av_active = [bool](Test-ThirdPartyAv $d.av_products)
        windefend_status = S $d.windefend_service.status
        query_error = [bool](@(Get-Keys $d.query_errors).Count)
    })

    # 어떤 파일이 실행 중이거나 자동 실행에 걸려 있는지 (시스템 파일명 위장 판정의 핵심 근거)
    $referenced = @{}; $autoRun = @{}
    function Mark-Ref([string]$path, [string]$source, [bool]$countsAsAutoRun = $true) {
        if (-not $path) { return }
        $k = $path.ToLowerInvariant()
        if (-not $referenced.ContainsKey($k)) { $referenced[$k] = New-Object System.Collections.ArrayList }
        if (-not $referenced[$k].Contains($source)) { [void]$referenced[$k].Add($source) }
        if ($countsAsAutoRun) { $autoRun[$k] = $true }
    }
    $procCovered = @('svchost.exe', 'lsass.exe', 'csrss.exe', 'services.exe', 'smss.exe',
        'wininit.exe', 'winlogon.exe', 'spoolsv.exe', 'taskhostw.exe', 'dllhost.exe', 'conhost.exe')
    foreach ($p in (Items $doc.processes)) {
        Mark-Ref (S $p.path) 'process' ($procCovered -notcontains (S $p.name).ToLowerInvariant())
    }
    foreach ($s in @($rec.services)) { Mark-Ref (S $s.exe) 'service' }
    foreach ($t in @($rec.tasks)) { Mark-Ref (Get-ExePath (S $t.execute) $envMap) 'task' }
    foreach ($k in @($rec.run_keys)) { Mark-Ref (Get-ExePath (S $k.value) $envMap) 'run_key' }
    foreach ($s in @($rec.startup_files)) { Mark-Ref (S $s.full_name) 'startup' }
    foreach ($c in (Items $doc.wmi.command_line_consumers)) {
        $cmd = S $c.executable_path; if (-not $cmd) { $cmd = S $c.command_line_template }
        Mark-Ref (Get-ExePath $cmd $envMap) 'wmi'
    }
    foreach ($i in @($rec.ifeo)) { Mark-Ref (Get-ExePath (S $i.debugger) $envMap) 'ifeo' }
    foreach ($w in @($rec.winlogon)) {
        foreach ($part in (((S $w.shell) + ',' + (S $w.userinit)) -split ',')) {
            Mark-Ref (Get-ExePath $part.Trim() $envMap) 'winlogon'
        }
    }

    $refByHash = @{}; $refPaths = @{}; $refHashesByName = @{}
    foreach ($r in (Items $doc.files.ref_files)) {
        if (S $r.sha256) {
            $refByHash[(S $r.sha256).ToUpperInvariant()] = $r
            $nk = (S $r.name).ToLowerInvariant()
            if (-not $refHashesByName.ContainsKey($nk)) { $refHashesByName[$nk] = @{} }
            $refHashesByName[$nk][(S $r.sha256).ToUpperInvariant()] = $true
        }
        $refPaths[(S $r.path).ToLowerInvariant()] = $true
    }
    $hashes = ConvertTo-Map $doc.files.hashes
    $rec.files = @(foreach ($root in (Items $doc.files.roots)) { foreach ($f in (Items $root.files)) {
        $fn = S $f.full_name; $name = S $f.name
        $h = ''; if ($hashes.ContainsKey($fn)) { $h = (S $hashes[$fn]).ToUpperInvariant() }
        $ref = $null; if ($h) { $ref = $refByHash[$h] }
        $copyOf = ''; if ($null -ne $ref -and -not $refPaths.ContainsKey($fn.ToLowerInvariant()) -and @('cmd.exe', 'powershell.exe') -contains (S $ref.name).ToLowerInvariant()) { $copyOf = S $ref.name }
        $len = [int64]0; [void][int64]::TryParse((S $f.length), [ref]$len)
        $status = Get-Sig $sigs $fn; $sgn = Get-Signer $sigs $fn
        $matchesOriginal = [bool]($h -and $refHashesByName.ContainsKey($name.ToLowerInvariant()) -and $refHashesByName[$name.ToLowerInvariant()].ContainsKey($h))
        $refBy = ''; if ($referenced.ContainsKey($fn.ToLowerInvariant())) { $refBy = ($referenced[$fn.ToLowerInvariant()] -join ',') }
        [ordered]@{ full_name = $fn; name = $name; extension = S $f.extension; length = $len; sha256 = $h; shell_copy_of = $copyOf
                    signature = $status; signer = $sgn; system_name = [bool](Test-SystemName $name $fn)
                    matches_system_original = $matchesOriginal
                    microsoft_signed = [bool]($status -eq 'Valid' -and $sgn -match '(?i)microsoft')
                    referenced_by = $refBy; auto_run = [bool]$autoRun.ContainsKey($fn.ToLowerInvariant()) }
    } })

    $net = $doc.network
    $rec.dns = @(foreach ($x in (Items $net.dns_cache)) { [ordered]@{ entry = S $x.entry; data = S $x.data } })
    $rec.tcp = @(foreach ($x in (Items $net.tcp_established)) {
        $p = $byPid[[int](Get-Field $x 'pid')]
        [ordered]@{ remote_address = S $x.remote_address; remote_port = [int](Get-Field $x 'remote_port')
                    process_name = $(if ($null -ne $p) { S $p.name } else { '' }); process_path = $(if ($null -ne $p) { S $p.path } else { '' }) }
    })
    $rec.hosts = @(foreach ($line in (Items $net.hosts_lines)) {
        $ln = ((S $line) -replace '^﻿', '').Trim()
        $m = [regex]::Match($ln, '^(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*)\s+(\S+)')
        if ($m.Success) { [ordered]@{ line = $ln; ip = $m.Groups[1].Value; host = $m.Groups[2].Value } }
    })

    $cnt = $doc.system.counters
    $ratio = 0.0
    if ($null -ne $cnt -and [double](Get-Field $cnt 'commit_limit')) {
        $ratio = [math]::Round([double](Get-Field $cnt 'committed_bytes') / [double](Get-Field $cnt 'commit_limit'), 4)
    }
    $cpu = 0.0; if ($null -ne $cnt) { $cpu = [math]::Round([double](Get-Field $cnt 'cpu_pct'), 2) }
    $rec.system = @([ordered]@{ commit_ratio = $ratio; cpu_pct = $cpu; current_build = S $doc.system.current_build; os_caption = S $doc.system.os_caption })
    return $rec
}

# ======================================================================= 조건 평가 (engine/mh_engine.py 의 eval_cond 와 같게 유지)
$script:RxCache = New-Object 'System.Collections.Generic.Dictionary[string,regex]'
function Test-Rx([string]$text, [string]$pattern) {
    if (-not $text) { return $false }
    $rx = $null
    if (-not $script:RxCache.TryGetValue($pattern, [ref]$rx)) {
        $rx = New-Object regex($pattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $script:RxCache[$pattern] = $rx
    }
    return $rx.IsMatch($text)
}
function Test-Cond($c, $r) {
    $ops = @(Get-Keys $c)
    if ($ops -contains 'all')  { foreach ($x in @($c.all))  { if (-not (Test-Cond $x $r)) { return $false } }; return $true }
    if ($ops -contains 'any')  { foreach ($x in @($c.any))  { if (Test-Cond $x $r) { return $true } }; return $false }
    if ($ops -contains 'none') { foreach ($x in @($c.none)) { if (Test-Cond $x $r) { return $false } }; return $true }
    $v = Get-Field $r ([string]$c.field)
    $t = Get-Text $v
    if ($ops -contains 'regex')     { return [bool]($t -and (Test-Rx $t ([string]$c.regex))) }
    if ($ops -contains 'not_regex') { return -not ($t -and (Test-Rx $t ([string]$c.not_regex))) }
    if ($ops -contains 'equals')    { return ($t.ToLowerInvariant() -ceq (Get-Text $c.equals).ToLowerInvariant()) }
    if ($ops -contains 'in') {
        foreach ($x in @($c.'in')) { if ($t.ToLowerInvariant() -ceq (Get-Text $x).ToLowerInvariant()) { return $true } }
        return $false
    }
    if ($ops -contains 'empty') { return (($t -eq '') -eq [bool]$c.empty) }
    foreach ($op in 'gt', 'gte', 'lt', 'lte') {
        if ($ops -notcontains $op) { continue }
        $n = 0.0
        if (-not [double]::TryParse($t, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return $false }
        $lim = [double]$c.$op
        switch ($op) { 'gt' { return $n -gt $lim } 'gte' { return $n -ge $lim } 'lt' { return $n -lt $lim } 'lte' { return $n -le $lim } }
    }
    throw "알 수 없는 조건: $(ConvertTo-Json $c -Compress)"
}

# ======================================================================= 판정
function Invoke-Analyze($doc, $rules) {
    $rec = Build-Records $doc
    $found = @(foreach ($rule in $rules) {
        $hits = @(foreach ($r in @($rec[[string]$rule.source])) { if ($null -ne $r -and (Test-Cond $rule.match $r)) { $r } })
        if (-not $hits.Count) { continue }
        $fields = @($rule.evidence | Where-Object { $_ })
        $items = @(foreach ($h in ($hits | Select-Object -First 20)) {
            if ($fields.Count) { $o = [ordered]@{}; foreach ($f in $fields) { $o[$f] = $h[$f] }; $o } else { $h }
        })
        [ordered]@{ id = [string]$rule.id; severity = [string]$rule.severity; title = $rule.title; description = $rule.description
                    recommendation = $rule.recommendation; attack = @($rule.attack | Where-Object { $_ }); count = $hits.Count; items = $items }
    })
    $found = @($found | Sort-Object @{ e = { $SevOrder[$_.severity] } }, @{ e = { $_.id } })
    $counts = [ordered]@{ critical = 0; high = 0; medium = 0; info = 0 }
    $score = 0
    foreach ($f in $found) { $counts[$f.severity]++; $score += $SevScore[$f.severity] }
    $verdict = 'clean'; if ($counts.critical) { $verdict = 'infected' } elseif ($counts.high) { $verdict = 'suspicious' }
    return [ordered]@{ verdict = $verdict; score = [math]::Min(100, $score); counts = $counts; findings = $found; records = $rec }
}

# ======================================================================= 자체 시험 (CI)
if ($SelfTest) {
    $rules = Get-Rules
    $fail = 0
    foreach ($rule in $rules) {
        foreach ($p in (Items $rule.tests.positive)) { if (-not (Test-Cond $rule.match $p)) { $fail++; Write-Host "FAIL $($rule.id) positive: $(ConvertTo-Json $p -Compress)" } }
        foreach ($n in (Items $rule.tests.negative)) { if (Test-Cond $rule.match $n) { $fail++; Write-Host "FAIL $($rule.id) negative: $(ConvertTo-Json $n -Compress)" } }
    }
    Write-Host "rule tests: $($rules.Count) rules, $fail failures"
    if ($FixtureDir) {
        foreach ($e in (Get-ChildItem -LiteralPath $FixtureDir -Filter '*.expected.json')) {
            $name = $e.Name -replace '\.expected\.json$', ''
            $exp = ConvertFrom-Json ([IO.File]::ReadAllText($e.FullName, [Text.Encoding]::UTF8))
            $res = Invoke-Analyze (Read-JsonFile (Join-Path $e.DirectoryName "$name.json")) $rules
            $got = (@($res.findings | ForEach-Object { $_.id }) | Sort-Object) -join ','
            $want = (@($exp.rules) | Sort-Object) -join ','
            if ($got -ne $want -or $res.verdict -ne $exp.verdict) {
                $fail++; Write-Host "FAIL fixture $name : verdict=$($res.verdict) got=[$got] want=[$want]"
            } else { Write-Host "ok   fixture $name : $($res.verdict), $(@($res.findings).Count) rules" }
        }
    }
    if ($fail) { exit 1 }
    return
}

# ======================================================================= 리포트
$UiText = @{
    ko = @{ title = 'MinerHunter 점검 리포트'; infected = '감염 확정'; suspicious = '감염 의심'; clean = '이상 징후 없음'; score = '위험 점수'
            pc = '점검 대상'; collected = '수집 시각'; findings = '발견 항목'; none = '공개 규칙에 걸린 항목이 없습니다.'
            what = '설명'; todo = '조치'; evidence = '근거'; more = '건 중 20건만 표시'; ai = 'AI 해설'
            note = '이 리포트는 공개 규칙(rules/)으로 만든 1차 점검 결과입니다. 판정이 애매하면 원본 수집 파일과 함께 전문가에게 확인을 받으세요.' }
    en = @{ title = 'MinerHunter Scan Report'; infected = 'Infected'; suspicious = 'Suspicious'; clean = 'No issues found'; score = 'Risk score'
            pc = 'Host'; collected = 'Collected'; findings = 'Findings'; none = 'No public rule matched.'
            what = 'What'; todo = 'What to do'; evidence = 'Evidence'; more = 'matches, first 20 shown'; ai = 'AI analysis'
            note = 'This report is a first-pass result from the public rule set (rules/). If unsure, ask an expert with the raw collection file.' }
}
function Esc([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }
function Get-Loc($o) { $v = Get-Field $o $Lang; if (-not $v) { $v = Get-Field $o 'en' }; return (S $v) }

function New-ReportHtml($doc, $res, [string]$aiText, [string]$aiLabel) {
    $t = $UiText[$Lang]
    $vColor = @{ infected = '#c62828'; suspicious = '#ef6c00'; clean = '#2e7d32' }[$res.verdict]
    $sColor = @{ critical = '#c62828'; high = '#ef6c00'; medium = '#f9a825'; info = '#607d8b' }
    $sb = New-Object Text.StringBuilder
    $sys = $doc.system
    [void]$sb.Append(@"
<!DOCTYPE html><html lang="$Lang"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>$(Esc $t.title)</title><style>
body{font-family:'Malgun Gothic','Segoe UI',sans-serif;margin:0;background:#f4f6f8;color:#1c2430}
.wrap{max-width:980px;margin:0 auto;padding:24px}
.hero{background:#fff;border-radius:14px;padding:22px 26px;box-shadow:0 1px 3px rgba(0,0,0,.08);border-top:6px solid $vColor}
.verdict{font-size:28px;font-weight:700;color:$vColor}.meta{color:#5a6573;font-size:13px;margin-top:6px}
.pills{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}.pill{padding:4px 12px;border-radius:999px;color:#fff;font-size:13px;font-weight:600}
.card{background:#fff;border-radius:12px;padding:18px 22px;margin-top:14px;box-shadow:0 1px 3px rgba(0,0,0,.08);border-left:5px solid #ccc}
.card h3{margin:0 0 6px;font-size:17px}.rid{font-family:Consolas,monospace;color:#5a6573;font-size:12px}
.lbl{font-weight:700;font-size:13px;margin-top:10px;color:#37474f}p{margin:4px 0;line-height:1.55;font-size:14px}
table{border-collapse:collapse;width:100%;margin-top:6px;font-size:12px}td,th{border:1px solid #e1e5ea;padding:5px 7px;text-align:left;vertical-align:top;word-break:break-all}
th{background:#f0f3f6}.att a{font-size:12px;margin-right:8px;color:#1565c0}
.ai{white-space:pre-wrap;font-size:14px;line-height:1.6}.foot{color:#7a8592;font-size:12px;margin:22px 0}
</style></head><body><div class="wrap"><div class="hero">
<div class="verdict">$(Esc $t[$res.verdict])</div>
<div class="meta">$(Esc $t.score) $($res.score)/100 · $(Esc $t.pc): $(Esc (S $doc.computer)) · $(Esc (S $sys.os_caption)) $(Esc (S $sys.display_version)) ($(Esc (S $sys.current_build))) · $(Esc (S $sys.manufacturer)) $(Esc (S $sys.model)) · $(Esc $t.collected): $(Esc (S $doc.collected_at))</div>
<div class="pills">
"@)
    foreach ($s in 'critical', 'high', 'medium', 'info') {
        [void]$sb.Append("<span class=`"pill`" style=`"background:$($sColor[$s])`">$($s.ToUpper()) $($res.counts[$s])</span>")
    }
    [void]$sb.Append('</div></div>')
    if ($aiText) {
        [void]$sb.Append("<div class=`"card`" style=`"border-left-color:#5e35b1`"><h3>$(Esc $t.ai) <span class=`"rid`">$(Esc $aiLabel)</span></h3><div class=`"ai`">$(Esc $aiText)</div></div>")
    }
    [void]$sb.Append("<h2 style=`"margin-top:26px`">$(Esc $t.findings)</h2>")
    if (-not @($res.findings).Count) { [void]$sb.Append("<div class=`"card`">$(Esc $t.none)</div>") }
    foreach ($f in $res.findings) {
        [void]$sb.Append("<div class=`"card`" style=`"border-left-color:$($sColor[$f.severity])`">")
        [void]$sb.Append("<h3>$(Esc (Get-Loc $f.title))</h3><div class=`"rid`">$($f.severity.ToUpper()) · $(Esc $f.id) · $($f.count)</div>")
        if (@($f.attack).Count) {
            [void]$sb.Append('<div class="att">')
            foreach ($a in $f.attack) { $u = 'https://attack.mitre.org/techniques/' + ($a -replace '\.', '/') + '/'; [void]$sb.Append("<a href=`"$u`" target=`"_blank`">$(Esc $a)</a>") }
            [void]$sb.Append('</div>')
        }
        [void]$sb.Append("<div class=`"lbl`">$(Esc $t.what)</div><p>$(Esc (Get-Loc $f.description))</p>")
        [void]$sb.Append("<div class=`"lbl`">$(Esc $t.todo)</div><p>$(Esc (Get-Loc $f.recommendation))</p>")
        $items = @($f.items)
        if ($items.Count) {
            $cols = @($items[0].get_Keys())
            [void]$sb.Append("<div class=`"lbl`">$(Esc $t.evidence)</div><table><tr>")
            foreach ($c in $cols) { [void]$sb.Append("<th>$(Esc $c)</th>") }
            [void]$sb.Append('</tr>')
            foreach ($it in $items) {
                [void]$sb.Append('<tr>')
                foreach ($c in $cols) { $v = Get-Text $it[$c]; if ($v.Length -gt 600) { $v = $v.Substring(0, 600) + '…' }; [void]$sb.Append("<td>$(Esc $v)</td>") }
                [void]$sb.Append('</tr>')
            }
            [void]$sb.Append('</table>')
            if ($f.count -gt 20) { [void]$sb.Append("<p class=`"rid`">$($f.count) $(Esc $t.more)</p>") }
        }
        [void]$sb.Append('</div>')
    }
    [void]$sb.Append("<div class=`"foot`">$(Esc $t.note)<br>MinerHunter Analyzer $AnalyzerVersion · rules $(@($script:Rules).Count) · collector $(Esc (S $doc.collector_version)) · https://github.com/jaeil-park/minerhunter</div></div></body></html>")
    return $sb.ToString()
}

# ======================================================================= AI 해설
function Protect-Payload([string]$json, $doc) {
    $names = @((Items $doc.user_dirs) | ForEach-Object { S $_.name }) + @(S $doc.env.USERNAME) | Where-Object { $_ } | Sort-Object -Unique
    foreach ($n in $names) { $json = [regex]::Replace($json, '(?i)(\\\\Users\\\\)' + [regex]::Escape($n) + '(?=\\\\|")', '$1<USER>') }
    $pc = S $doc.computer
    if ($pc.Length -ge 3) { $json = [regex]::Replace($json, '(?i)\b' + [regex]::Escape($pc) + '\b', '<PC>') }
    return $json
}
function Limit([string]$s, [int]$n = 300) { if ($s.Length -gt $n) { return $s.Substring(0, $n) + '…' } return $s }

function New-AiPayload($doc, $res) {
    $rec = $res.records
    $notWin = '(?i)^[A-Z]:\\Windows\\'
    $payload = [ordered]@{
        tool = "MinerHunter Analyzer $AnalyzerVersion (public rules)"
        pc = [ordered]@{ os = S $doc.system.os_caption; version = S $doc.system.display_version; build = S $doc.system.current_build
                         model = ((S $doc.system.manufacturer) + ' ' + (S $doc.system.model)).Trim(); is_admin = [bool]$doc.is_admin
                         commit_ratio = $rec.system[0].commit_ratio; cpu_pct = $rec.system[0].cpu_pct }
        verdict = $res.verdict; score = $res.score; counts = $res.counts
        findings = @(foreach ($f in $res.findings) {
            [ordered]@{ id = $f.id; severity = $f.severity; title = S $f.title.en; count = $f.count
                        items = @(foreach ($it in ($f.items | Select-Object -First 5)) { $o = [ordered]@{}; foreach ($k in $it.get_Keys()) { $o[$k] = Limit (Get-Text $it[$k]) }; $o }) } })
        context = [ordered]@{
            unsigned_processes = @($rec.processes | Where-Object { $_.path -and $_.signature -ne 'Valid' -and $_.path -notmatch $notWin } | Select-Object -First 25 |
                ForEach-Object { [ordered]@{ name = $_.name; path = $_.path; parent = $_.parent_name; signature = $_.signature; cmdline = Limit $_.cmdline } })
            unsigned_tasks = @($rec.tasks | Where-Object { $_.signature -ne 'Valid' -and $_.command -and $_.command -notmatch '(?i)%(windir|SystemRoot)%|^[A-Z]:\\Windows\\' } | Select-Object -First 25 |
                ForEach-Object { [ordered]@{ task = $_.full_name; command = Limit $_.command; signature = $_.signature } })
            autostart_services = @($rec.services | Where-Object { $_.start_mode -match '^Auto' -and $_.signature -ne 'Valid' -and $_.exe -notmatch $notWin } | Select-Object -First 25 |
                ForEach-Object { [ordered]@{ name = $_.name; path = Limit $_.path_name; signature = $_.signature } })
            run_keys = @($rec.run_keys | Select-Object -First 25 | ForEach-Object { [ordered]@{ name = $_.name; value = Limit $_.value } })
            defender_exclusions = @($rec.defender_exclusions | ForEach-Object { [ordered]@{ kind = $_.kind; value = $_.value } })
            defender = $rec.defender_status[0]
        }
    }
    return (Protect-Payload (ConvertTo-Json $payload -Depth 8) $doc)
}

function Invoke-AiHttp([string]$Uri, [hashtable]$Headers, [string]$Body) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $req = [Net.HttpWebRequest]::Create($Uri)
    $req.Method = 'POST'; $req.ContentType = 'application/json; charset=utf-8'; $req.Timeout = 300000; $req.ReadWriteTimeout = 300000
    foreach ($k in $Headers.Keys) { $req.Headers[$k] = $Headers[$k] }
    $bytes = [Text.Encoding]::UTF8.GetBytes($Body)
    $out = $req.GetRequestStream(); $out.Write($bytes, 0, $bytes.Length); $out.Close()
    $isErr = $false
    try { $resp = $req.GetResponse() }
    catch {
        $ex = $_.Exception
        while ($ex -and -not ($ex -is [Net.WebException])) { $ex = $ex.InnerException }
        if (-not $ex -or -not $ex.Response) { throw }
        $resp = $ex.Response; $isErr = $true
    }
    $sr = New-Object IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)
    $text = $sr.ReadToEnd(); $sr.Close(); $code = [int]$resp.StatusCode; $resp.Close()
    if ($isErr) { throw "HTTP $code : $(Limit $text 500)" }
    return $text
}

function Get-AiAnalysis([string]$provider, [string]$payloadJson) {
    $sys = if ($Lang -eq 'ko') {
        @'
너는 Windows 사고 대응(침해 분석) 전문가다. 아래 JSON 은 MinerHunter 가 공개 규칙으로 PC 를 점검한 결과와, 서명되지 않은 자동 실행·프로세스 목록이다.
다음 순서로 한국어 마크다운으로 답하라 (600단어 이내).
1. 종합 판정 (감염 / 의심 / 정상) 과 핵심 근거 2~4개
2. 오탐일 가능성이 있는 항목과 그 이유
3. 조치 순서 — 되돌릴 수 있는 조치(격리·비활성화)부터, 삭제·재설치 같은 되돌리기 어려운 조치는 백업 후에만
4. 추가로 확인할 것 (구체적인 PowerShell 조회 명령 1~3개, 읽기 전용만)
JSON 에 없는 사실을 지어내지 말고, 확실하지 않으면 확실하지 않다고 써라. <USER>·<PC> 는 가려진 이름이다.
'@
    } else {
        @'
You are a Windows incident-response analyst. The JSON below is a MinerHunter public-rule scan of a PC plus unsigned autostart/process entries.
Answer in Markdown (max 600 words): 1) overall verdict (infected / suspicious / clean) with 2-4 key reasons 2) likely false positives and why
3) remediation order — reversible steps (quarantine, disable) first, destructive steps only after backup 4) what to check next (1-3 read-only PowerShell queries).
Do not invent facts not in the JSON; say when unsure. <USER> and <PC> are redacted names.
'@
    }
    switch ($provider) {
        'claude' {
            $key = $ApiKey; if (-not $key) { $key = $env:ANTHROPIC_API_KEY }
            if (-not $key -and $Interactive) {
                $sec = Read-Host 'Anthropic API 키를 입력하세요 (화면에 보이지 않고, 저장하지 않습니다)' -AsSecureString
                $key = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
            }
            if (-not $key) { throw 'ANTHROPIC_API_KEY 환경변수나 -ApiKey 가 필요합니다.' }
            $ep = $Endpoint; if (-not $ep) { $ep = 'https://api.anthropic.com' }
            $m = $Model; if (-not $m) { $m = 'claude-sonnet-5-5' }
            $body = ConvertTo-Json -Depth 6 ([ordered]@{ model = $m; max_tokens = 2000; system = $sys; messages = @([ordered]@{ role = 'user'; content = $payloadJson }) })
            $r = ConvertFrom-Json (Invoke-AiHttp ($ep.TrimEnd('/') + '/v1/messages') @{ 'x-api-key' = $key; 'anthropic-version' = '2023-06-01' } $body)
            return @{ text = (@($r.content | Where-Object { $_.type -eq 'text' } | ForEach-Object { $_.text }) -join "`n"); label = "Claude API · $m" }
        }
        'ollama' {
            $ep = $Endpoint; if (-not $ep) { $ep = 'http://localhost:11434' }
            $m = $Model; if (-not $m) { $m = 'qwen2.5:7b' }
            $body = ConvertTo-Json -Depth 6 ([ordered]@{ model = $m; stream = $false
                messages = @([ordered]@{ role = 'system'; content = $sys }, [ordered]@{ role = 'user'; content = $payloadJson }) })
            $r = ConvertFrom-Json (Invoke-AiHttp ($ep.TrimEnd('/') + '/api/chat') @{} $body)
            return @{ text = S $r.message.content; label = "Ollama (local) · $m" }
        }
        'openai' {
            $ep = $Endpoint; if (-not $ep) { $ep = 'http://localhost:1234' }
            $m = $Model; if (-not $m) { $m = 'local-model' }
            $hdr = @{}; if ($ApiKey) { $hdr['Authorization'] = "Bearer $ApiKey" }
            $body = ConvertTo-Json -Depth 6 ([ordered]@{ model = $m
                messages = @([ordered]@{ role = 'system'; content = $sys }, [ordered]@{ role = 'user'; content = $payloadJson }) })
            $r = ConvertFrom-Json (Invoke-AiHttp ($ep.TrimEnd('/') + '/v1/chat/completions') $hdr $body)
            return @{ text = S (@($r.choices)[0].message.content); label = "OpenAI-compatible (local) · $m" }
        }
    }
}

# ======================================================================= 실행
if (-not $InputFile) { throw '-InputFile <수집 JSON> 이 필요합니다.' }
$script:Rules = Get-Rules
$doc = Read-JsonFile $InputFile
Write-Host "판정 중... (공개 규칙 $(@($script:Rules).Count)개)"
$res = Invoke-Analyze $doc $script:Rules

if (-not $OutDir) { $OutDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'MinerHunter' }
[void][IO.Directory]::CreateDirectory($OutDir)
$stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
$htmlPath = Join-Path $OutDir "report_$stamp.html"
$jsonPath = Join-Path $OutDir "findings_$stamp.json"

$t = $UiText[$Lang]
$c = $res.counts
$color = @{ infected = 'Red'; suspicious = 'Yellow'; clean = 'Green' }[$res.verdict]
Write-Host ''
Write-Host ("판정: {0}   점수 {1}/100   (CRITICAL {2} / HIGH {3} / MEDIUM {4} / INFO {5})" -f $t[$res.verdict], $res.score, $c.critical, $c.high, $c.medium, $c.info) -ForegroundColor $color
foreach ($f in $res.findings) { Write-Host ("  [{0,-8}] {1}  {2} ({3})" -f $f.severity.ToUpper(), $f.id, (Get-Loc $f.title), $f.count) }

$export = [ordered]@{ analyzer_version = $AnalyzerVersion; verdict = $res.verdict; score = $res.score; counts = $res.counts; findings = $res.findings }
Save-Text $jsonPath (ConvertTo-Json $export -Depth 8)
Save-Text $htmlPath (New-ReportHtml $doc $res $null $null)
Write-Host "리포트: $htmlPath"
if (-not $NoOpen) { Open-Report $htmlPath }

$provider = $AI
if ($provider -eq 'none' -and $Interactive) {
    Write-Host ''
    Write-Host 'AI 해설을 받을까요?  [1] Claude API   [2] 로컬 LLM (Ollama)   [Enter] 끝내기' -ForegroundColor Cyan
    switch ((Read-Host).Trim()) {
        '1' { $provider = 'claude' }
        '2' { $provider = 'ollama'; if (-not $Model) { $mm = (Read-Host 'Ollama 모델 이름 (Enter = qwen2.5:7b)').Trim(); if ($mm) { $Model = $mm } } }
    }
}
if ($provider -ne 'none') {
    $payload = New-AiPayload $doc $res
    $payloadPath = Join-Path $OutDir "ai_payload_$stamp.json"
    Save-Text $payloadPath $payload
    $dest = @{ claude = 'Anthropic API (인터넷)'; ollama = '로컬 Ollama (이 PC 안)'; openai = 'OpenAI 호환 로컬 서버' }[$provider]
    Write-Host ''
    Write-Host "AI 로 보낼 내용: $payloadPath ($([int]($payload.Length / 1KB)) KB, 사용자·PC 이름 가림) → $dest"
    $go = $Yes
    if (-not $go) { $go = ((Read-Host '보낼까요? (Y/N)').Trim() -match '^(y|yes|예|ㅛ)$') }
    if ($go) {
        try {
            Write-Host 'AI 해설을 받는 중... (최대 몇 분 걸릴 수 있습니다)'
            $ai = Get-AiAnalysis $provider $payload
            Save-Text $htmlPath (New-ReportHtml $doc $res $ai.text $ai.label)
            Write-Host "AI 해설을 리포트에 붙였습니다: $htmlPath" -ForegroundColor Green
            if (-not $NoOpen) { Open-Report $htmlPath }
        } catch {
            Write-Host "AI 해설 실패: $($_.Exception.Message)" -ForegroundColor Red
            Write-Host '규칙 기반 리포트는 그대로 저장되어 있습니다.'
        }
    }
}
