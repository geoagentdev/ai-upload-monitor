function Get-P1bRequiredKeys([string]$truth) {
    # Skipped scenarios are recorded separately from sends. Gap sends live in truth/gap.
    foreach ($file in Get-ChildItem -LiteralPath $truth -Filter 'truth-*.json' -File) {
        $record = Get-Content -LiteralPath $file.FullName -Encoding UTF8 -Raw | ConvertFrom-Json
        foreach ($send in $record.sends) {
            if ($send.tag -cne 'gap' -and $send.key) { $send.key }
        }
    }
}

function Wait-P1bSummary(
    [scriptblock]$readSummary,
    [string]$runId,
    [DateTimeOffset]$sendEndUtc,
    [string[]]$requiredKeys,
    [int]$timeoutMs = 30000
) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $latest = $null
    $previousSeq = 0L
    $previousCounts = $null
    $prefix = "$runId/"

    while (($remaining = $timeoutMs - [int]$timer.ElapsedMilliseconds) -gt 0) {
        try { $snapshot = & $readSummary $remaining }
        catch { $snapshot = $null }
        if ($null -eq $snapshot) {
            $remaining = $timeoutMs - [int]$timer.ElapsedMilliseconds
            if ($remaining -gt 0) { Start-Sleep -Milliseconds ([Math]::Min(200, $remaining)) }
            continue
        }
        $latest = $snapshot.Raw
        $seq = 0L
        $generatedUtc = [DateTimeOffset]::MinValue
        $timestamp = $snapshot.Summary.generated_utc
        $hasTimestamp = if ($timestamp -is [DateTime]) {
            $generatedUtc = [DateTimeOffset]$timestamp
            $true
        }
        else {
            [DateTimeOffset]::TryParse([string]$timestamp, [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$generatedUtc)
        }
        if ($timer.ElapsedMilliseconds -lt $timeoutMs -and $hasTimestamp -and $generatedUtc -gt $sendEndUtc -and
            [long]::TryParse([string]$snapshot.Summary.seq, [ref]$seq) -and $seq -gt 0 -and $seq -ne $previousSeq) {
            $counts = [Collections.Generic.Dictionary[string, long]]::new([StringComparer]::Ordinal)
            foreach ($property in $snapshot.Summary.counts.PSObject.Properties) {
                if ($property.Name.StartsWith($prefix, [StringComparison]::Ordinal)) {
                    $counts.Add($property.Name, [long]$property.Value.bytes_received)
                }
            }
            if ($requiredKeys.Count -gt 0 -and $counts.Count -gt 0 -and $null -ne $previousCounts -and
                $seq -eq ($previousSeq + 1) -and $counts.Count -eq $previousCounts.Count) {
                $unchanged = $true
                foreach ($key in $counts.Keys) {
                    if (-not $previousCounts.ContainsKey($key) -or $previousCounts[$key] -ne $counts[$key]) {
                        $unchanged = $false
                        break
                    }
                }
                if ($unchanged) {
                    foreach ($key in $requiredKeys) {
                        if (-not $counts.ContainsKey($key)) {
                            $unchanged = $false
                            break
                        }
                    }
                }
                if ($unchanged) { return [pscustomobject]@{ Raw = $latest; Stable = $true } }
            }
            $previousSeq = $seq
            $previousCounts = $counts
        }
        $remaining = $timeoutMs - [int]$timer.ElapsedMilliseconds
        if ($remaining -gt 0) { Start-Sleep -Milliseconds ([Math]::Min(200, $remaining)) }
    }
    [pscustomobject]@{ Raw = $latest; Stable = $false }
}

function Save-P1bSummary(
    [scriptblock]$readSummary,
    [string]$truth,
    [string]$runId,
    [DateTimeOffset]$sendEndUtc,
    [int]$timeoutMs = 30000
) {
    $requiredKeys = @(Get-P1bRequiredKeys $truth)
    $result = Wait-P1bSummary $readSummary $runId $sendEndUtc $requiredKeys $timeoutMs
    if (-not $result.Stable) {
        New-Item -ItemType File -Force -Path (Join-Path $truth 'summary-unstable') | Out-Null
        Write-Warning '接收汇总未稳定'
    }
    if ($null -eq $result.Raw) { throw '未能读取接收汇总' }
    Set-Content -LiteralPath (Join-Path $truth 'summary.json') -Value $result.Raw -Encoding UTF8
}
