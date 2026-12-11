#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$targetFile = Join-Path $root 'config\p1b-target.local.json'
if (-not (Test-Path -LiteralPath $targetFile -PathType Leaf)) {
    Write-Host "缺少 $targetFile。请按 docs/AI_SETUP.md 配置已部署的受控非回环接收端。" -ForegroundColor Red
    exit 2
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '请从独立的管理员 PowerShell 运行。' -ForegroundColor Red
    exit 2
}

. (Join-Path $PSScriptRoot 'p1-common.ps1')
. (Join-Path $PSScriptRoot 'p1b-ssh.ps1')
. (Join-Path $PSScriptRoot 'p1b-summary.ps1')
. (Join-Path $PSScriptRoot 'p1b-remote.ps1')

function Start-Logged([string]$exe, [string[]]$arguments, [string]$log) {
    $options = @{
        FilePath = $exe; ArgumentList = (Join-Args $arguments); PassThru = $true; WindowStyle = 'Hidden'
        RedirectStandardOutput = "$log.out.txt"; RedirectStandardError = "$log.err.txt"
    }
    $process = Start-Process @options
    $null = $process.Handle
    return $process
}

function Wait-Checked([Diagnostics.Process]$process, [int]$seconds, [string]$name) {
    if (-not $process.WaitForExit($seconds * 1000)) { throw "$name $seconds 秒内没有退出" }
    if ($process.ExitCode -ne 0) { throw "$name 失败（退出码 $($process.ExitCode)）" }
}

function New-P2aTarget([string]$ip) {
    @{
        category = 'approved_relay'; tools = @('*'); cidr = "$ip/32"; source = 'P2a 受控接收端'
        first_seen = $null; last_seen = $null; confirmed_at = $null; expires_at = $null
    }
}

function Invoke-Sender([string]$tag, [string]$name, [string]$scenario, [bool]$sends) {
    $arguments = @('--role', 'tracked', '--dir', $truth, '--scenario', $scenario, '--tag', $tag)
    if ($scenario.StartsWith('file-')) { $arguments += @('--file-path', $fixture) }
    if ($sends) {
        $arguments += @('--target', $remote.Target, '--run-id', $runId, '--bytes', '4096',
            '--duration-ms', '500', '--linger-ms', '0')
    }
    $process = Start-Logged $sender $arguments (Join-Path $out "$tag-$name")
    try {
        Wait-Checked $process 30 "$tag/$name"
        Rename-Item -LiteralPath (Join-Path $truth "truth-$($process.Id).json") -NewName "truth-$tag-$($process.Id).json"
        return $process.Id
    }
    finally {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
}

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss-fff')
$out = Join-Path $root "out\p2a-$stamp"
$truth = Join-Path $out 'truth'
$col = Join-Path $out 'collector'
$alertDir = Join-Path $out 'alerts'
New-Item -ItemType Directory -Path $out | Out-Null
New-Item -ItemType Directory -Path $truth, $col, $alertDir | Out-Null
$report = Join-Path $out 'p2a-report.md'
$runId = [Guid]::NewGuid().ToString('N')
$collector = $monitor = $python = $null
$pythonArgs = @('-B')
try {
    $launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($launcher) { $pythonArgs = @('-3', '-B') }
    else { $launcher = Get-Command python.exe -CommandType Application | Select-Object -First 1 }
    & $launcher.Path @pythonArgs -c 'import sys; assert sys.version_info >= (3, 8)'
    if ($LASTEXITCODE -ne 0) { throw '需要 Python 3.8 或以上版本' }
    $python = $launcher.Path

    $rulePath = Join-Path $root 'config\rules.json'
    $settings = Get-Content -LiteralPath $rulePath -Encoding UTF8 -Raw | ConvertFrom-Json
    $association = if ($null -eq $settings.r5_seconds) { 60 } else { $settings.r5_seconds }
    if ($association -le 0) { throw 'r5_seconds 必须为正数' }
    $idle = [int][Math]::Ceiling($association) + 1
    $ruleSnapshot = Join-Path $out 'rules.json'
    Copy-Item -LiteralPath $rulePath -Destination $ruleSnapshot
    $cache = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else {
        Join-Path ([Environment]::GetFolderPath('UserProfile')) '.nuget\packages'
    }
    & dotnet build (Join-Path $root 'AiUploadMonitor.sln') -c Release --nologo -v q "-p:RestoreSources=$cache" -p:NuGetAudit=false
    if ($LASTEXITCODE -ne 0) { throw 'Release 编译失败，请核对本地 NuGet 缓存' }
    $sender = Join-Path $root 'tools\TestSender\bin\Release\net10.0\TestSender.exe'
    $collectorExe = Join-Path $root 'src\Collector\bin\Release\net10.0\Collector.exe'
    $fixture = Join-Path $out '.env'
    "FAKE_TOKEN=synthetic-$([Guid]::NewGuid().ToString('N'))" | Set-Content -LiteralPath $fixture -Encoding ASCII
    $remote = Open-P1bRemote $targetFile 'C:\Windows\System32\OpenSSH\ssh.exe'
    $targets = @(New-P2aTarget $remote.IP)
    $targetPath = Join-Path $out 'targets.json'
    ConvertTo-Json -InputObject $targets | Set-Content -LiteralPath $targetPath -Encoding UTF8

    $collector = Start-Logged $collectorExe @('--mode', 'etw', '--out', $col, '--window', '2', '--flush-grace', '0',
        '--track-cmd', '--role tracked', '--metadata-only', '--no-proxy',
        '--proxies', (Join-Path $root 'config\proxies.json')) (Join-Path $out 'collector')
    Wait-File (Join-Path $col 'ready') 60 $collector
    $monitor = Start-Logged $python ($pythonArgs + @((Join-Path $root 'rules\monitor.py'), '--collector-out', $col,
        '--targets', $targetPath, '--config', $ruleSnapshot, '--out', $alertDir)) (Join-Path $out 'monitor')
    Wait-File (Join-Path $alertDir 'alerts-summary.json') 10 $monitor

    $steps = @(
        @{ id = '01-open-only'; operation = 'file-open'; sends = $false; separate = $false }
        @{ id = '02-read-only'; operation = 'file-read'; sends = $false; separate = $false }
        @{ id = '03-other-process'; operation = 'file-read'; sends = $true; separate = $true }
        @{ id = '04-same-process'; operation = 'file-read,tcp4'; sends = $true; separate = $false }
    )
    $manifest = Join-Path $out 'scenarios.json'
    $completed = @()
    foreach ($step in $steps) {
        if ($completed.Count) { Start-Sleep -Seconds $idle }
        if ($collector.HasExited -or $monitor.HasExited) { throw '场景开始前，采集器或规则端已退出' }
        $step.start_utc = [DateTimeOffset]::UtcNow.ToString('o')
        Write-Host "== $($step.id)"
        $step.reader_pid = Invoke-Sender $step.id 'reader' $step.operation ($step.sends -and -not $step.separate)
        $step.sender_pid = if ($step.separate) { Invoke-Sender $step.id 'sender' 'tcp4' $true }
                          elseif ($step.sends) { $step.reader_pid }
        $sendEnd = [DateTimeOffset]::UtcNow
        $step.end_utc = $sendEnd.ToString('o')
        $completed += $step
        ConvertTo-Json -InputObject $completed | Set-Content -LiteralPath $manifest -Encoding UTF8
    }
    Start-Sleep -Seconds 5
    Stop-PhaseProcess $collector (Join-Path $col 'control\stop') 60 '采集器'
    Wait-Checked $monitor 20 '规则端'
    Save-P1bRemoteSummary $remote $truth $runId $sendEnd
}
catch {
    Set-Content -LiteralPath (Join-Path $out 'run-error.txt') -Value $_.Exception.Message -Encoding UTF8
    Write-Warning $_.Exception.Message
}
finally {
    if ($collector -and -not $collector.HasExited) {
        try { Stop-PhaseProcess $collector (Join-Path $col 'control\stop') 60 '采集器' }
        catch { Write-Warning $_.Exception.Message }
    }
    if ($monitor -and -not $monitor.HasExited -and -not $monitor.WaitForExit(5000)) { $monitor.Kill() }
}

if ($python) {
    & $python @pythonArgs (Join-Path $root 'rules\verify_p2a.py') $out
    $result = $LASTEXITCODE
    if (Test-Path -LiteralPath $report -PathType Leaf) { Write-Host "验收报告 $report"; exit $result }
}
'# P2a 文件关联验收', '', '**总判定未通过**', '', '未生成验收明细，请查看运行日志。' |
    Set-Content -LiteralPath $report -Encoding UTF8
Write-Host "验收报告 $report"
exit 4
