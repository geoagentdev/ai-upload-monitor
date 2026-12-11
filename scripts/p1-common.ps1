function Wait-File([string]$path, [int]$timeoutSec, [System.Diagnostics.Process]$proc) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while (-not (Test-Path $path)) {
        if ($proc -and $proc.HasExited) { throw "进程已退出（退出码 $($proc.ExitCode)），没等到 $path" }
        if ((Get-Date) -gt $deadline) { throw "等待超时：$path" }
        Start-Sleep -Milliseconds 200
    }
}

# 参数里带空格或双引号时，Start-Process 需要整串自己拼好
function Join-Args([string[]]$list) {
    ($list | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
}

function Stop-PhaseProcess([System.Diagnostics.Process]$proc, [string]$signal, [int]$timeoutSec, [string]$name) {
    if (-not $proc.HasExited) {
        New-Item -ItemType File -Force -Path $signal | Out-Null
        if (-not $proc.WaitForExit($timeoutSec * 1000)) {
            $proc.Kill()
            throw "$name $timeoutSec 秒内没有停止"
        }
    }
    if ($proc.ExitCode -ne 0) { throw "$name 失败（退出码 $($proc.ExitCode)）" }
}

function Run-Phase([string]$mode, [string]$remoteTarget, [string]$phaseRunId) {
    Write-Host "== 阶段：$mode"
    $dir = Join-Path $out $mode
    $truth = Join-Path $dir 'truth'
    $col = Join-Path $dir 'collector'
    New-Item -ItemType Directory -Force -Path $truth, $col | Out-Null

    $scen = if ($mode -eq 'etw') { 'tcp4', 'tcp6', 'udp4', 'udp6', 'child', 'dns', 'file' } else { 'tcp4', 'tcp6', 'child' }
    $targetArgs = @()
    $childArgs = @()
    $gapBytes = 1000000
    if ($remoteTarget) {
        $scen = @($scen | Where-Object { $_ -notin @('tcp6', 'udp6') })
        $targetArgs = @('--target', $remoteTarget, '--run-id', $phaseRunId)
        Set-Content -LiteralPath (Join-Path $truth 'phase-run-id.txt') -Value $phaseRunId -Encoding ASCII
        $childArgs = @('--child-bytes', '64000')
        $gapBytes = 64000
    }
    $noiseScen = @('tcp4', 'udp4')
    $gapScen = 'tcp4'
    $expected = @(
        foreach ($s in $noiseScen) { @{ role = 'noise'; scenario = $s; tag = 'main' } }
        foreach ($s in $scen) {
            if ($s -eq 'child') { @{ role = 'child'; scenario = 'tcp4'; tag = 'child' } }
            else { @{ role = 'tracked'; scenario = $s; tag = 'main' } }
        }
        if ($mode -eq 'etw') { @{ role = 'tracked'; scenario = $gapScen; tag = 'gap' } }
    )
    ConvertTo-Json -InputObject $expected | Set-Content -LiteralPath (Join-Path $truth 'expected.json') -Encoding UTF8

    $stopCollector = Join-Path $col 'control\stop'
    $stopReceiver = Join-Path $truth 'receiver-stop'
    $cp = $recv = $noise = $null
    try {
        # 1. 接收端（不在跟踪范围内）
        if ($remoteTarget) {
            Reset-RemoteReceiver
        }
        else {
            $recv = Start-Process -FilePath $sender -ArgumentList (Join-Args @('--role', 'receiver', '--dir', $truth)) `
                -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $dir 'receiver.out.txt') -RedirectStandardError (Join-Path $dir 'receiver.err.txt')
            # PowerShell 5.1 要先读取 Handle，确保进程退出后仍能取到 ExitCode。
            $null = $recv.Handle
            Wait-File (Join-Path $truth 'receiver-ports.json') 30 $recv
        }

        # 2. 采集器：按命令行里的 "--role tracked" 识别被测发送方，子进程沿父子链自动跟踪
        $colArgs = @('--mode', $mode, '--out', $col, '--window', "$Window", '--config', $config, '--proxies', $proxies,
            '--track-cmd', '--role tracked', '--record-untracked')
        $cp = Start-Process -FilePath $collector -ArgumentList (Join-Args $colArgs) `
            -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $dir 'collector.out.txt') -RedirectStandardError (Join-Path $dir 'collector.err.txt')
        $null = $cp.Handle
        Wait-File (Join-Path $col 'ready') 60 $cp

        # 3. 无关进程与被测进程同时发送
        $noiseArgs = @('--role', 'noise', '--dir', $truth, '--scenario', ($noiseScen -join ','), '--bytes', "$Bytes", '--tag', 'main') + $targetArgs
        $noise = Start-Process -FilePath $sender -ArgumentList (Join-Args $noiseArgs) -PassThru -NoNewWindow `
            -RedirectStandardOutput (Join-Path $dir 'noise.out.txt') -RedirectStandardError (Join-Path $dir 'noise.err.txt')
        $null = $noise.Handle
        & $sender --role tracked --dir $truth --scenario ($scen -join ',') --bytes $Bytes --tag main @targetArgs @childArgs
        if ($LASTEXITCODE -ne 0) { throw "被测发送方失败（退出码 $LASTEXITCODE）" }
        $noise.WaitForExit()
        if ($noise.ExitCode -ne 0) { throw "无关发送方失败（退出码 $($noise.ExitCode)）" }
        if ($remoteTarget) { $sendEndUtc = [DateTimeOffset]::UtcNow }

        # 4. 暂停发送单独存放，跳过记录也能按目录确定标签。
        if ($mode -eq 'etw') {
            $gapTruth = Join-Path $truth 'gap'
            New-Item -ItemType Directory -Force -Path $gapTruth | Out-Null
            if (-not $remoteTarget) {
                Copy-Item -LiteralPath (Join-Path $truth 'receiver-ports.json') -Destination $gapTruth
            }
            $pause = Join-Path $col 'control\pause'
            New-Item -ItemType File -Force -Path $pause | Out-Null
            try {
                Wait-File (Join-Path $col 'paused') 30 $cp
                & $sender --role tracked --dir $gapTruth --scenario $gapScen --bytes $gapBytes --tag gap @targetArgs
                if ($LASTEXITCODE -ne 0) { throw "中断发送方失败（退出码 $LASTEXITCODE）" }
                if ($remoteTarget) { $sendEndUtc = [DateTimeOffset]::UtcNow }
            }
            finally { Remove-Item -LiteralPath $pause }
            Wait-File (Join-Path $col 'resumed') 30 $cp
        }

        # 5. 等一个多窗口，让最后的数据落进已结束的窗口，再按顺序停止。
        Start-Sleep -Seconds ($Window + 2)
        Stop-PhaseProcess $cp $stopCollector 60 '采集器'
        if ($remoteTarget) {
            Save-RemoteSummary $truth $phaseRunId $sendEndUtc
        }
        else { Stop-PhaseProcess $recv $stopReceiver 30 '接收端' }
        Write-Host "   采集器退出码 $($cp.ExitCode)，输出在 $col"
    }
    finally {
        if ($noise -and -not $noise.HasExited) {
            try { $noise.Kill() } catch { Write-Warning $_.Exception.Message }
        }
        if ($cp -and -not $cp.HasExited) {
            try { Stop-PhaseProcess $cp $stopCollector 60 '采集器' } catch { Write-Warning $_.Exception.Message }
        }
        if ($recv -and -not $recv.HasExited) {
            try { Stop-PhaseProcess $recv $stopReceiver 30 '接收端' } catch { Write-Warning $_.Exception.Message }
        }
    }
}

