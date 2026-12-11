#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '需要管理员权限，请从独立的管理员 PowerShell 运行。' -ForegroundColor Red
    exit 2
}

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'p1-common.ps1')
. (Join-Path $PSScriptRoot 'p1b-ssh.ps1')
. (Join-Path $PSScriptRoot 'p1b-summary.ps1')
. (Join-Path $PSScriptRoot 'p1b-remote.ps1')

function Find-Python3 {
    foreach ($name in @('py.exe', 'python.exe')) {
        $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $command) { continue }
        $prefix = @()
        if ($name -eq 'py.exe') { $prefix = @('-3') }
        $resolved = & $command.Path @prefix -c 'import json,sys; assert sys.version_info >= (3, 8); print(json.dumps(sys.executable))'
        if ($LASTEXITCODE -eq 0 -and $resolved) { return ConvertFrom-Json -InputObject $resolved }
    }
    throw '找不到 Python 3.8 或以上版本'
}

function Start-Logged([string]$exe, [string[]]$arguments, [string]$log) {
    $process = Start-Process -FilePath $exe -ArgumentList (Join-Args $arguments) -PassThru -NoNewWindow `
        -RedirectStandardOutput "$log.out.txt" -RedirectStandardError "$log.err.txt"
    $null = $process.Handle
    return $process
}

function Wait-Checked([Diagnostics.Process]$process, [int]$seconds, [string]$name) {
    if (-not $process.WaitForExit($seconds * 1000)) { throw "$name $seconds 秒内没有退出" }
    if ($process.ExitCode -ne 0) { throw "$name 失败（退出码 $($process.ExitCode)）" }
}

function Wait-UntilUtc([long]$utcMs) {
    do {
        $remaining = $utcMs - [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        if ($remaining -gt 0) { Start-Sleep -Milliseconds ([int][Math]::Min(1000, $remaining)) }
    } while ($remaining -gt 0)
}

function Run-Burst($step, [string]$truth, [string]$dir, [string]$runId) {
    $common = @('--dir', $truth, '--scenario', 'tcp4', '--tag', $step.Tag, '--linger-ms', '0',
        '--target', $remote.Target, '--run-id', $runId)
    $tracked = $noise = $null
    try {
        $noise = Start-Logged $sender (@('--role', 'noise', '--bytes', '65536', '--duration-ms', '2000') + $common) (Join-Path $dir "$($step.Tag)-noise")
        $tracked = Start-Logged $sender (@('--role', 'tracked', '--bytes', [string]$step.Bytes, '--duration-ms', '500') + $common) (Join-Path $dir "$($step.Tag)-tracked")
        Wait-Checked $tracked 30 '被跟踪发送方'
        Wait-Checked $noise 30 '无关发送方'
        foreach ($process in @($tracked, $noise)) {
            Rename-Item -LiteralPath (Join-Path $truth "truth-$($process.Id).json") -NewName "truth-$($step.Tag)-$($process.Id).json"
        }
    }
    finally {
        foreach ($process in @($tracked, $noise)) {
            if ($process -and -not $process.HasExited) { $process.Kill() }
        }
    }
}

function Run-DetectPhase([string]$phase, [array]$steps) {
    $dir = Join-Path $out $phase
    $truth = Join-Path $dir 'truth'
    $col = Join-Path $dir 'collector'
    $alertDir = Join-Path $dir 'alerts'
    New-Item -ItemType Directory -Force -Path $truth, $col, $alertDir | Out-Null
    $runId = [Guid]::NewGuid().ToString('N')
    Set-Content -LiteralPath (Join-Path $truth 'phase-run-id.txt') -Value $runId -Encoding ASCII
    $expected = @(
        foreach ($step in $steps) {
            foreach ($role in @('tracked', 'noise')) { @{ role = $role; scenario = 'tcp4'; tag = $step.Tag } }
        }
    )
    ConvertTo-Json -InputObject $expected | Set-Content -LiteralPath (Join-Path $truth 'expected.json') -Encoding UTF8
    $targets = @()
    if ($phase -eq 'allowed') {
        $targets = @(@{ category = 'approved_relay'; tools = @('*'); cidr = "$($remote.IP)/32"; source = '受控验收目标';
            first_seen = $null; last_seen = $null; confirmed_at = [DateTimeOffset]::UtcNow.ToString('o'); expires_at = $null })
    }
    $targetPath = Join-Path $dir 'targets.json'
    ConvertTo-Json -InputObject $targets | Set-Content -LiteralPath $targetPath -Encoding UTF8
    $rulePath = Join-Path $dir 'rules.json'
    @{ dns_retention_minutes = 30; r2_window_bytes = 1MB; r3_minutes = 10; r3_bytes = 3MB } |
        ConvertTo-Json | Set-Content -LiteralPath $rulePath -Encoding UTF8

    $cp = $monitor = $null
    $stop = Join-Path $col 'control\stop'
    try {
        Reset-P1bReceiver $remote
        $cp = Start-Logged $collector @('--mode', 'etw', '--out', $col, '--window', '10', '--flush-grace', '2',
            '--no-file', '--track-cmd', '--role tracked', '--record-untracked',
            '--proxies', (Join-Path $root 'config\proxies.json')) (Join-Path $dir 'collector')
        Wait-File (Join-Path $col 'ready') 60 $cp
        $monitorArgs = @((Join-Path $root 'rules\monitor.py'), '--collector-out', $col,
            '--targets', $targetPath, '--config', $rulePath, '--out', $alertDir)
        $monitor = Start-Logged $python $monitorArgs (Join-Path $dir 'monitor')
        Wait-File (Join-Path $alertDir 'alerts-summary.json') 10 $monitor

        $earliest = 0L
        foreach ($step in $steps) {
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            $start = $now - ($now % 10000) + 1000
            if ($start -lt $now) { $start += 10000 }
            $start = [Math]::Max($start, $earliest)
            Wait-UntilUtc $start
            if ($cp.HasExited -or $monitor.HasExited) { throw '发送前采集器或规则端已退出' }
            Write-Host "== $phase/$($step.Tag) 发送 $($step.Bytes) 字节"
            Run-Burst $step $truth $dir $runId
            $sendEndUtc = [DateTimeOffset]::UtcNow
            $earliest = $start + 20000  # two bursts have a complete idle window between them
        }
        Wait-UntilUtc ($start - ($start % 10000) + 15000)
        Stop-PhaseProcess $cp $stop 60 '采集器'
        Wait-Checked $monitor 20 '规则端'
        Save-P1bRemoteSummary $remote $truth $runId $sendEndUtc
    }
    finally {
        if ($cp -and -not $cp.HasExited) {
            try { Stop-PhaseProcess $cp $stop 60 '采集器' } catch { Write-Warning $_.Exception.Message }
        }
        if ($monitor -and -not $monitor.HasExited -and -not $monitor.WaitForExit(5000)) { $monitor.Kill() }
    }

    & $compare --phase "etw=$dir" --out $dir --target $remote.Target --proxies (Join-Path $root 'config\proxies.json')
    if ($LASTEXITCODE -ne 0) { throw "三方比对未通过（退出码 $LASTEXITCODE）" }
}

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss-fff')
$out = Join-Path $root "out\p1b-detect-$stamp"
New-Item -ItemType Directory -Path $out | Out-Null
$python = $null
try {
    $python = Find-Python3
    $cache = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else {
        Join-Path ([Environment]::GetFolderPath('UserProfile')) '.nuget\packages'
    }
    & dotnet build (Join-Path $root 'AiUploadMonitor.sln') -c Release --nologo -v q "-p:RestoreSources=$cache" -p:NuGetAudit=false
    if ($LASTEXITCODE -ne 0) { throw 'Release 编译失败，请核对本地 NuGet 缓存' }

    $collector = Join-Path $root 'src\Collector\bin\Release\net10.0\Collector.exe'
    $sender = Join-Path $root 'tools\TestSender\bin\Release\net10.0\TestSender.exe'
    $compare = Join-Path $root 'tools\Compare\bin\Release\net10.0\Compare.exe'
    $remote = Open-P1bRemote (Join-Path $root 'config\p1b-target.local.json') 'C:\Windows\System32\OpenSSH\ssh.exe'
    $phases = [ordered]@{
        allowed = @(@{ Tag = 'small'; Bytes = 64KB }, @{ Tag = 'below'; Bytes = 1MB }, @{ Tag = 'above'; Bytes = (7 * 1MB / 2) })
        unclassified = @(@{ Tag = 'small'; Bytes = 64KB }, @{ Tag = 'above'; Bytes = 2MB })
    }
    foreach ($phase in $phases.Keys) {
        try { Run-DetectPhase $phase $phases[$phase] }
        catch {
            Set-Content -LiteralPath (Join-Path $out "$phase-error.txt") -Value $_.Exception.Message -Encoding UTF8
            Write-Warning "$phase 运行失败 $($_.Exception.Message)"
        }
    }
}
catch {
    Set-Content -LiteralPath (Join-Path $out 'run-error.txt') -Value $_.Exception.Message -Encoding UTF8
    Write-Warning $_.Exception.Message
}

$report = Join-Path $out 'p1b-detect-report.md'
if ($python) {
    & $python (Join-Path $root 'rules\verify_p1b.py') $out
    $result = $LASTEXITCODE
    if (Test-Path -LiteralPath $report -PathType Leaf) { Write-Host "验收报告 $report"; exit $result }
}
'# P1b 检测验收', '', '**总判定未通过**', '', '未生成验收明细，请查看运行日志。' |
    Set-Content -LiteralPath $report -Encoding UTF8
Write-Host "验收报告 $report"
exit 4
