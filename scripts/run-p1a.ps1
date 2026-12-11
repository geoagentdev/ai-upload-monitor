#requires -Version 5.1
<#
.SYNOPSIS
  P1a 一键验收：在本机制造受控流量，核对采集器记录的"进程 × 目标 × 字节"是否准确。

.DESCRIPTION
  必须在"以管理员身份运行"的 PowerShell 里执行（ETW 内核会话和 EStats 都要管理员）。
  所有测试流量只走本机回环地址（127.0.0.1 / ::1），不发往外部网络。
  依次跑两轮：
    1. etw    主模式：tcp4、tcp6、udp4、udp6、短命子进程、DNS、文件读写，外加同时运行的无关进程；
              再人为暂停采集一次，检验"采集中断"能被标出来。
    2. estats 降级模式：同样的 TCP 场景，只看 TCP。
  最后用比对程序生成 out\p1a-<时间>\p1a-report.md。

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\run-p1a.ps1
#>
param(
    [long]$Bytes = 5000000,
    [int]$Window = 10
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '需要管理员权限：请右键 PowerShell，选"以管理员身份运行"，再执行本脚本。' -ForegroundColor Red
    exit 2
}

$root = Split-Path -Parent $PSScriptRoot
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$out = Join-Path $root "out\p1a-$stamp"
New-Item -ItemType Directory -Force -Path $out | Out-Null

Write-Host "== 编译（Release）"
& dotnet build (Join-Path $root 'AiUploadMonitor.sln') -c Release --nologo -v q
if ($LASTEXITCODE -ne 0) { Write-Host '编译失败' -ForegroundColor Red; exit 1 }

$collector = Join-Path $root 'src\Collector\bin\Release\net10.0\Collector.exe'
$sender    = Join-Path $root 'tools\TestSender\bin\Release\net10.0\TestSender.exe'
$compare   = Join-Path $root 'tools\Compare\bin\Release\net10.0\Compare.exe'
$config    = Join-Path $root 'config\tools.json'
$proxies   = Join-Path $root 'config\proxies.json'
foreach ($f in @($collector, $sender, $compare, $proxies)) {
    if (-not (Test-Path $f)) { Write-Host "找不到 $f" -ForegroundColor Red; exit 1 }
}

. (Join-Path $PSScriptRoot 'p1-common.ps1')

$failed = $false
foreach ($m in @('etw', 'estats')) {
    try { Run-Phase $m }
    catch {
        $phaseTruth = Join-Path (Join-Path $out $m) 'truth'
        New-Item -ItemType Directory -Force -Path $phaseTruth | Out-Null
        Set-Content -LiteralPath (Join-Path $phaseTruth 'phase-error.txt') -Value $_.Exception.Message -Encoding UTF8
        Write-Host "阶段 $m 出错：$($_.Exception.Message)" -ForegroundColor Red
        Write-Host "   日志见 $(Join-Path $out $m)" -ForegroundColor Red
        $failed = $true
    }
}

Write-Host "== 比对"
& $compare --phase "etw=$(Join-Path $out 'etw')" --phase "estats=$(Join-Path $out 'estats')" --out $out --proxies $proxies
$cmpCode = $LASTEXITCODE

Write-Host ""
Write-Host "报告：$(Join-Path $out 'p1a-report.md')" -ForegroundColor Cyan
if ($failed -or $cmpCode -ne 0) { exit 4 }
exit 0
