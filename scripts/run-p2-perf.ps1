#requires -Version 5.1
param([ValidateRange(1, 86400)][int]$DurationSec = 60)

$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Run from a dedicated Administrator PowerShell.' -ErrorAction Continue
    exit 2
}
. (Join-Path $PSScriptRoot 'p1-common.ps1')

function Start-Logged([string]$exe, [string[]]$arguments, [string]$log) {
    $options = @{
        FilePath = $exe; ArgumentList = (Join-Args $arguments); PassThru = $true; WindowStyle = 'Hidden'
        RedirectStandardOutput = "$log.out.txt"; RedirectStandardError = "$log.err.txt"
    }
    $process = Start-Process @options
    $null = $process.Handle
    return $process
}

function Wait-WebPort([string]$log, [Diagnostics.Process]$process) {
    $timeout = [Diagnostics.Stopwatch]::StartNew()
    while ($timeout.Elapsed.TotalSeconds -lt 20) {
        if ($process.HasExited) { throw "Web exited with code $($process.ExitCode). See $log." }
        if (Test-Path -LiteralPath $log) {
            $line = Get-Content -LiteralPath $log -TotalCount 1
            if ($line -match '^http://127\.0\.0\.1:(\d+)/$') { return [int]$Matches[1] }
        }
        Start-Sleep -Milliseconds 100
    }
    throw "Timed out waiting for the web server URL in $log."
}

function Get-PerfSample($processes, [Diagnostics.Stopwatch]$clock) {
    $elapsed = $clock.Elapsed.TotalSeconds
    $values = @{}
    foreach ($name in $processes.Keys) {
        $process = $processes[$name]
        $process.Refresh()
        if ($process.HasExited) { throw "$name exited during sampling (code $($process.ExitCode))." }
        $values[$name] = @{
            cpu_seconds = $process.TotalProcessorTime.TotalSeconds
            working_set_bytes = $process.WorkingSet64
            private_bytes = $process.PrivateMemorySize64
        }
    }
    return @{ elapsed_seconds = $elapsed; processes = $values }
}

function Close-PerfProcess([Diagnostics.Process]$process, [string]$name, [int]$timeout, [string]$signal) {
    if (-not $process) { return }
    try {
        if ($signal) { Stop-PhaseProcess $process $signal $timeout $name }
        elseif ($timeout -gt 0) {
            if (-not $process.WaitForExit($timeout * 1000)) { throw "$name did not finish within $timeout seconds." }
            if ($process.ExitCode -ne 0) { throw "$name exited with code $($process.ExitCode)." }
        }
    }
    catch { $runErrors.Add($_.Exception.Message) }
    finally {
        try {
            if (-not $process.HasExited) {
                $process.Kill()
                if (-not $process.WaitForExit(5000)) { throw "Could not stop $name within 5 seconds." }
            }
        }
        catch { $runErrors.Add($_.Exception.Message) }
        $process.Dispose()
    }
}

$root = Split-Path -Parent $PSScriptRoot
$config = Join-Path $root 'config'
$rules = Join-Path $root 'rules'
$runId = [Guid]::NewGuid().ToString('N')
$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$out = Join-Path $root "out\p2e-perf-$stamp-$runId"
$col = Join-Path $out 'collector'
$alerts = Join-Path $out 'alerts'
$db = Join-Path $out 'monitor.db'
$loadTag = "load-work-$runId"
$work = Join-Path $out $loadTag
$loadStop = Join-Path $out 'load-stop'
$samplesPath = Join-Path $out 'perf-samples.json'
$reportPath = Join-Path $out 'perf-report.md'
$summaryPath = Join-Path $out 'perf-summary.json'
$runErrors = New-Object 'System.Collections.Generic.List[string]'
$samples = New-Object 'System.Collections.Generic.List[object]'
$collector = $monitor = $web = $load = $python = $null
$logicalCpus = 0
$workCreated = $false
$null = New-Item -ItemType Directory -Path (Join-Path $root 'out') -Force
$null = New-Item -ItemType Directory -Path $out

try {
    $null = New-Item -ItemType Directory -Path $col, $alerts, $work
    $workCreated = $true
    $launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $probeArgs = @()
    if ($launcher) { $probeArgs = @('-3') }
    else { $launcher = Get-Command python.exe -CommandType Application | Select-Object -First 1 }
    $probeCode = @'
import ctypes, json, sys
assert sys.version_info >= (3, 8)
count = ctypes.windll.kernel32.GetActiveProcessorCount(ctypes.c_ushort(0xffff))
print(json.dumps(dict(executable=sys.executable, logical_cpu_count=count)))
'@
    $probe = & $launcher.Path @probeArgs -I -S -c $probeCode
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.8 or newer is required.' }
    # Start the interpreter directly so the PID and counters belong to monitor.py or web.py.
    $runtime = ConvertFrom-Json -InputObject ($probe -join '')
    $python = $runtime.executable
    $logicalCpus = $runtime.logical_cpu_count
    if ($logicalCpus -lt 1) { throw 'Could not read the host logical CPU count.' }

    $cache = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else {
        Join-Path ([Environment]::GetFolderPath('UserProfile')) '.nuget\packages'
    }
    $oldTelemetry = $env:DOTNET_CLI_TELEMETRY_OPTOUT
    $oldWorkloadCheck = $env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE
    try {
        $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
        $env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
        & dotnet build (Join-Path $root 'src\Collector\Collector.csproj') -c Release --nologo -v q -m:1 `
            "-p:RestoreSources=$cache" -p:NuGetAudit=false
        if ($LASTEXITCODE -ne 0) { throw 'Release build failed. Check the local NuGet package cache.' }
    }
    finally {
        $env:DOTNET_CLI_TELEMETRY_OPTOUT = $oldTelemetry
        $env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = $oldWorkloadCheck
    }

    $collectorExe = Join-Path $root 'src\Collector\bin\Release\net10.0\Collector.exe'
    $collector = Start-Logged $collectorExe @('--mode', 'etw', '--out', $col, '--window', '2', '--flush-grace', '0',
        '--track-cmd', $loadTag, '--metadata-only', '--no-proxy', '--netguard', (Join-Path $config 'netguard.json'),
        '--proxies', (Join-Path $config 'proxies.json')) (Join-Path $out 'collector')
    Wait-File (Join-Path $col 'ready') 60 $collector

    $monitor = Start-Logged $python @('-B', '-u', (Join-Path $rules 'monitor.py'), '--follow', '--db', $db,
        '--collector-out', $col, '--targets', (Join-Path $config 'targets.json'),
        '--config', (Join-Path $config 'rules.json'), '--out', $alerts) (Join-Path $out 'monitor')
    Wait-File $db 20 $monitor
    $web = Start-Logged $python @('-B', '-u', (Join-Path $rules 'web.py'), '--db', $db,
        '--host', '127.0.0.1', '--port', '0') (Join-Path $out 'web')
    $webPort = Wait-WebPort (Join-Path $out 'web.out.txt') $web
    Start-Sleep -Seconds 5

    $measured = [ordered]@{ collector = $collector; monitor = $monitor; web = $web }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $samples.Add((Get-PerfSample $measured $clock))
    $load = Start-Logged $python @('-I', '-S', '-B', (Join-Path $rules 'perf_load.py'), '--duration', "$DurationSec",
        '--work-dir', $work, '--web-port', "$webPort", '--stop-file', $loadStop) (Join-Path $out 'load')
    $nextSample = 1.0
    while ($true) {
        $waitMs = [int][Math]::Max(0, [Math]::Ceiling(($nextSample - $clock.Elapsed.TotalSeconds) * 1000))
        $finished = $load.WaitForExit($waitMs)
        $samples.Add((Get-PerfSample $measured $clock))
        if ($finished) { break }
        if ($clock.Elapsed.TotalSeconds -gt ($DurationSec + 15)) { throw 'IDE load exceeded its time limit.' }
        $nextSample = [Math]::Max($nextSample + 1, [Math]::Floor($clock.Elapsed.TotalSeconds) + 1)
    }
    if ($load.ExitCode -ne 0) { throw "IDE load failed (code $($load.ExitCode)). See load.err.txt." }
}
catch { $runErrors.Add($_.Exception.Message) }
finally {
    if ($load -and -not $load.HasExited) { Close-PerfProcess $load 'IDE load' 10 $loadStop }
    elseif ($load) { $load.Dispose() }
    Close-PerfProcess $collector 'Collector' 45 (Join-Path $col 'control\stop')
    # Monitor follows Collector's done marker and drains pending SQLite writes before it exits.
    Close-PerfProcess $monitor 'Monitor' 20
    Close-PerfProcess $web 'Web' 0
    if ($workCreated) {
        try {
            $directory = Get-Item -LiteralPath $work -ErrorAction Stop
            $outDirectory = (Resolve-Path -LiteralPath $out).Path
            if ($directory.Parent.FullName -ne $outDirectory -or $directory.Name -ne $loadTag -or
                ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Unexpected workload directory: $work"
            }
            Remove-Item -LiteralPath $directory.FullName -Recurse -Force
        }
        catch { $runErrors.Add($_.Exception.Message) }
    }
}

@{ logical_cpu_count = $logicalCpus; samples = $samples.ToArray(); run_errors = $runErrors.ToArray() } |
    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $samplesPath -Encoding UTF8
if (-not $python) {
    $runErrors | ForEach-Object { Write-Error $_ -ErrorAction Continue }
    Write-Host "Run details: $samplesPath"
    exit 2
}
& $python -B (Join-Path $rules 'perf_report.py') --samples $samplesPath --health (Join-Path $col 'health.jsonl') `
    --markdown $reportPath --json $summaryPath
$reportExitCode = $LASTEXITCODE
Write-Host "Performance report: $reportPath"
exit $reportExitCode
