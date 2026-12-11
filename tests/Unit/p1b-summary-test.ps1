$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'p1b-summary.ps1')
. (Join-Path $PSScriptRoot 'p1b-ssh.ps1')
. (Join-Path $PSScriptRoot 'p1-common.ps1')

$sendEnd = [DateTimeOffset]::Parse('2026-12-03T00:00:00Z')
$tcpKey = 'run-estats/tracked/42/tcp4/main'
$udpKey = 'run-estats/noise/99/udp4/main'
$requiredKeys = @($tcpKey, $udpKey)
function Snapshot($seq, $generated, $tcp, $udp, $other) {
    $counts = @{ 'run-etw/tracked/42/tcp4/main' = @{ bytes_received = $other } }
    if ($null -ne $tcp) { $counts[$tcpKey] = @{ bytes_received = $tcp } }
    if ($null -ne $udp) { $counts[$udpKey] = @{ bytes_received = $udp } }
    $raw = @{
        seq = $seq
        generated_utc = $generated.ToString('o')
        counts = $counts
    } | ConvertTo-Json -Depth 4 -Compress
    [pscustomobject]@{ Raw = $raw; Summary = ConvertFrom-Json $raw }
}

$new = $sendEnd.AddSeconds(1)
$snapshots = [Collections.Queue]::new()
$snapshots.Enqueue((Snapshot 1 $sendEnd 4 7 0))
$snapshots.Enqueue((Snapshot 2 $new 4 7 0))
$snapshots.Enqueue((Snapshot 2 $new 4 7 0))
$snapshots.Enqueue((Snapshot 4 $new 4 7 0))
$snapshots.Enqueue((Snapshot 5 $new 5 6 0))
$snapshots.Enqueue((Snapshot 6 $new 5 6 120))
$result = Wait-P1bSummary { param($remaining) $snapshots.Dequeue() } 'run-estats' $sendEnd $requiredKeys 5000
if (-not $result.Stable -or (ConvertFrom-Json $result.Raw).seq -ne 6 -or $snapshots.Count -ne 0) {
    throw 'Accepted an old, repeated, nonconsecutive, or changing snapshot.'
}

$last = Snapshot 7 $sendEnd 4 7 0
$result = Wait-P1bSummary { param($remaining) $last } 'run-estats' $sendEnd $requiredKeys 450
if ($result.Stable -or $result.Raw -cne $last.Raw) {
    throw 'Timeout did not preserve the last available snapshot.'
}

$truth = Join-Path $PSScriptRoot ([Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $truth | Out-Null
try {
    $fakeSsh = Join-Path $truth 'fake-ssh.ps1'
    @'
param($mode)
if ($mode -eq 'hang') {
    Start-Sleep -Seconds 60
}
[Console]::Error.WriteLine('simulated SSH error')
exit 17
'@ | Set-Content -LiteralPath $fakeSsh -Encoding UTF8
    $fakeArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $fakeSsh)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $failure = try { Invoke-P1bSsh "$PSHOME\powershell.exe" ($fakeArgs + 'hang') 2000 'reset' }
        catch { $_.Exception }
    if ($failure -isnot [TimeoutException] -or $failure.Message -notlike '*reset SSH*2000*' -or
        $timer.ElapsedMilliseconds -gt 5000) {
        throw "SSH did not report a bounded reset timeout: $failure"
    }
    $fakePid = $failure.Data['ProcessId']
    if ($fakePid -isnot [int] -or $fakePid -le 0) { throw 'SSH timeout did not identify the started process.' }
    $fakeProcess = Get-Process -Id $fakePid -ErrorAction SilentlyContinue
    if ($fakeProcess -and -not $fakeProcess.WaitForExit(1000)) { throw 'Timed-out SSH process survived.' }

    $failure = try { Invoke-P1bSsh "$PSHOME\powershell.exe" ($fakeArgs + 'error') 5000 'startup' }
        catch { $_.Exception.Message }
    if ($failure -notlike '*startup SSH*17*simulated SSH error*') {
        throw "SSH did not report the command failure: $failure"
    }

    @{
        sends = @(
            @{ key = $tcpKey; tag = 'main' }
            @{ key = $udpKey; tag = 'main' }
            @{ key = 'run-estats/tracked/42/tcp4/gap'; tag = 'gap' }
        )
        skipped = @(@{ key = 'run-estats/tracked/42/tcp6/main'; scenario = 'tcp6' })
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $truth 'truth-42.json') -Encoding UTF8
    $snapshots.Clear()
    $snapshots.Enqueue($null)
    $snapshots.Enqueue((Snapshot 10 $new $null $null 0))
    $snapshots.Enqueue((Snapshot 11 $new $null $null 0))
    $snapshots.Enqueue((Snapshot 12 $new 4 $null 0))
    $snapshots.Enqueue((Snapshot 13 $new 4 $null 0))
    $snapshots.Enqueue([TimeoutException]::new('simulated SSH timeout'))
    $snapshots.Enqueue((Snapshot 14 $new 4 7 0))
    $snapshots.Enqueue((Snapshot 15 $new 4 7 0))
    $read = {
        param($remaining)
        $next = $snapshots.Dequeue()
        if ($next -is [Exception]) { throw $next }
        $next
    }
    $summaryFile = Join-Path $truth 'summary.json'
    $unstableFile = Join-Path $truth 'summary-unstable'
    Save-P1bSummary $read $truth 'run-estats' $sendEnd 5000
    if ((Get-Content -Raw -LiteralPath $summaryFile | ConvertFrom-Json).seq -ne 15 -or (Test-Path $unstableFile)) {
        throw 'Polling stopped before all required keys appeared and stabilized.'
    }

    $last = Snapshot 20 $new 4 $null 0
    $snapshots.Enqueue($last)
    $snapshots.Enqueue((Snapshot 21 $new 4 $null 0))
    $snapshots.Enqueue([Exception]::new('simulated SSH exit failure'))
    Save-P1bSummary $read $truth 'run-estats' $sendEnd 950
    if ((Get-Content -Raw -LiteralPath $summaryFile | ConvertFrom-Json).seq -ne 21 -or -not (Test-Path $unstableFile)) {
        throw 'Total UDP loss and subsequent read failures did not preserve the latest incomplete snapshot.'
    }

    Remove-Item -LiteralPath $summaryFile, $unstableFile
    $failure = try { Save-P1bSummary { throw 'simulated SSH failure' } $truth 'run-estats' $sendEnd 450 }
        catch { $_.Exception.Message }
    if ($failure -cne '未能读取接收汇总' -or (Test-Path $summaryFile) -or -not (Test-Path $unstableFile)) {
        throw "Missing snapshots did not produce the expected phase error: $failure"
    }

    $snapshots.Enqueue((Snapshot 30 $new 4 7 0))
    $snapshots.Enqueue((Snapshot 31 $new 4 7 0))
    $result = Wait-P1bSummary $read 'run-estats' $sendEnd @() 650
    if ($result.Stable -or $null -eq $result.Raw) { throw 'An empty required-key set was considered stable.' }
}
finally {
    Remove-Item -LiteralPath (Join-Path $truth 'fake-ssh.ps1'),
        (Join-Path $truth 'truth-42.json'), (Join-Path $truth 'summary.json'),
        (Join-Path $truth 'summary-unstable') -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $truth
}
