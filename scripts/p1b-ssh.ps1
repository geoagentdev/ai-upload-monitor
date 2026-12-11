function Invoke-P1bSsh(
    [string]$executable,
    [string[]]$arguments,
    [int]$timeoutMs,
    [string]$operation
) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $executable
    $info.Arguments = Join-Args $arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    $proc = [Diagnostics.Process]::Start($info)
    try {
        $timeout = [TimeoutException]::new("$operation SSH 超时（限时 $timeoutMs 毫秒）")
        $timeout.Data['ProcessId'] = $proc.Id
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit([Math]::Max(0, $timeoutMs - [int]$timer.ElapsedMilliseconds))) {
            try { $proc.Kill() }
            catch { if (-not $proc.HasExited) { throw } }
            throw $timeout
        }
        $remaining = [Math]::Max(0, $timeoutMs - [int]$timer.ElapsedMilliseconds)
        if (-not [Threading.Tasks.Task]::WaitAll(@($stdout, $stderr), $remaining)) { throw $timeout }
        if ($proc.ExitCode -ne 0) {
            throw "$operation SSH 失败（退出码 $($proc.ExitCode)）：$($stderr.Result.Trim())"
        }
        $stdout.Result
    }
    finally { $proc.Dispose() }
}
