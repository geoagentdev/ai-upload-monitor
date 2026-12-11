function Open-P1bRemote([string]$targetFile, [string]$ssh) {
    if (-not (Test-Path -LiteralPath $targetFile -PathType Leaf)) { throw "找不到配置 $targetFile，见 docs/AI_SETUP.md" }
    if (-not (Test-Path -LiteralPath $ssh -PathType Leaf)) { throw "找不到 Windows OpenSSH $ssh" }
    $targetConfig = Get-Content -LiteralPath $targetFile -Encoding UTF8 -Raw | ConvertFrom-Json
    $port = 0
    if (-not [int]::TryParse([string]$targetConfig.port, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
        throw '配置 port 必须为 1 到 65535 的整数'
    }
    if ($targetConfig.host -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$' -or $targetConfig.sshUser -notmatch '^[A-Za-z_][A-Za-z0-9_.-]*$') {
        throw '配置需要有效的 IPv4 地址或主机名，以及 SSH 用户名'
    }
    if (-not $targetConfig.sshKey -or -not (Test-Path -LiteralPath $targetConfig.sshKey -PathType Leaf)) { throw '配置 sshKey 必须指向已存在的私钥文件' }
    if ($targetConfig.remoteDir -notmatch '^/[^\x00-\x1f\x7f"\\]*$') { throw '配置 remoteDir 必须为远端绝对路径，且不能含控制字符、双引号或反斜杠' }
    $ipv4 = [Net.Dns]::GetHostAddresses($targetConfig.host) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
    if (-not $ipv4 -or [Net.IPAddress]::IsLoopback($ipv4)) { throw 'P1b 实测配置需要非回环 IPv4 目标' }
    $sshKey = (Resolve-Path -LiteralPath $targetConfig.sshKey).ProviderPath
    $quotedDir = "'" + $targetConfig.remoteDir.Replace("'", "'\''") + "'"
    $remote = [pscustomobject]@{
        IP = [string]$ipv4
        Port = $port
        Target = "${ipv4}:$port"
        Ssh = $ssh
        Destination = "$($targetConfig.sshUser)@$ipv4"
        SshArgs = @('-4', '-n', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=10',
            '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2', '-i', $sshKey)
        Prefix = "set -eu`n{ systemctl is-active --quiet p1b-recv.service || systemctl --user is-active --quiet p1b-recv.service; } || { echo 'p1b-recv.service is not running' >&2; exit 1; }`ncd -- $quotedDir`n"
    }
    $null = Read-P1bRemoteSummary $remote '' 35000 '启动检查'
    return $remote
}

function Read-P1bRemoteSummary($remote, [string]$command, [int]$timeoutMs, [string]$operation) {
    $arguments = $remote.SshArgs + @($remote.Destination, "$($remote.Prefix)$command`ncat -- summary.json")
    $raw = Invoke-P1bSsh $remote.Ssh $arguments $timeoutMs $operation
    $summary = ConvertFrom-Json -InputObject $raw
    if ($summary.port -ne $remote.Port -or $null -eq $summary.counts) {
        throw "远端 summary.json 缺少接收计数，或监听端口与配置 $($remote.Port) 不符"
    }
    [pscustomobject]@{ Raw = $raw; Summary = $summary }
}

function Reset-P1bReceiver($remote) {
    $resetCommand = @'
touch -- reset
n=0
while [ -e reset ]; do
    if [ $n -ge 20 ]; then echo 'Timed out waiting for p1b-recv to process reset' >&2; exit 1; fi
    sleep 1
    n=$((n + 1))
done
'@
    $null = Read-P1bRemoteSummary $remote ($resetCommand -replace '\r', '') 35000 '重置接收端'
}

function Save-P1bRemoteSummary($remote, [string]$truth, [string]$runId, [DateTimeOffset]$sendEndUtc) {
    Save-P1bSummary {
        param($remaining)
        Read-P1bRemoteSummary $remote '' ([Math]::Min(10000, $remaining)) '读取接收汇总'
    } $truth $runId $sendEndUtc
}
