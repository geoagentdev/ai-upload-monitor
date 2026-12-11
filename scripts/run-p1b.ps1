#requires -Version 5.1
param(
    [ValidateRange(1, 192000)][long]$Bytes = 128000,
    [int]$Window = 10
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '需要管理员权限，请从独立的管理员 PowerShell 运行。' -ForegroundColor Red
    exit 2
}

$root = Split-Path -Parent $PSScriptRoot
$targetFile = Join-Path $root 'config\p1b-target.local.json'
$ssh = 'C:\Windows\System32\OpenSSH\ssh.exe'

. (Join-Path $PSScriptRoot 'p1-common.ps1')
. (Join-Path $PSScriptRoot 'p1b-ssh.ps1')
. (Join-Path $PSScriptRoot 'p1b-summary.ps1')

. (Join-Path $PSScriptRoot 'p1b-remote.ps1')

function Reset-RemoteReceiver { Reset-P1bReceiver $remote }

function Save-RemoteSummary([string]$truth, [string]$runId, [DateTimeOffset]$sendEndUtc) {
    Save-P1bRemoteSummary $remote $truth $runId $sendEndUtc
}

try {
    $remote = Open-P1bRemote $targetFile $ssh
    $remoteTarget = $remote.Target
    Write-Host "== 远端接收端在跑，目标 $remoteTarget"
}
catch {
    Write-Host "远端接收端检查失败：$($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$out = Join-Path $root "out\p1b-$stamp"
New-Item -ItemType Directory -Force -Path $out | Out-Null
Write-Host '== 编译（Release）'
& dotnet build (Join-Path $root 'AiUploadMonitor.sln') -c Release --nologo -v q
if ($LASTEXITCODE -ne 0) { Write-Host '编译失败' -ForegroundColor Red; exit 1 }

$collector = Join-Path $root 'src\Collector\bin\Release\net10.0\Collector.exe'
$sender = Join-Path $root 'tools\TestSender\bin\Release\net10.0\TestSender.exe'
$compare = Join-Path $root 'tools\Compare\bin\Release\net10.0\Compare.exe'
$config = Join-Path $root 'config\tools.json'
$proxies = Join-Path $root 'config\proxies.json'
foreach ($f in @($collector, $sender, $compare, $proxies)) {
    if (-not (Test-Path -LiteralPath $f)) { Write-Host "找不到 $f" -ForegroundColor Red; exit 1 }
}

$failed = $false
$runId = [Guid]::NewGuid().ToString('N')
foreach ($mode in @('etw', 'estats')) {
    try { Run-Phase $mode $remoteTarget "$runId-$mode" }
    catch {
        $phaseTruth = Join-Path (Join-Path $out $mode) 'truth'
        New-Item -ItemType Directory -Force -Path $phaseTruth | Out-Null
        Set-Content -LiteralPath (Join-Path $phaseTruth 'phase-error.txt') -Value $_.Exception.Message -Encoding UTF8
        Write-Host "阶段 $mode 出错：$($_.Exception.Message)" -ForegroundColor Red
        $failed = $true
    }
}

Write-Host '== 比对'
& $compare --phase "etw=$(Join-Path $out 'etw')" --phase "estats=$(Join-Path $out 'estats')" --out $out --target $remoteTarget --proxies $proxies
if ($failed -or $LASTEXITCODE -ne 0) { exit 4 }
exit 0
