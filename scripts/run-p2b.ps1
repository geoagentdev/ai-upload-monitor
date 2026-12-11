#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '请从独立的管理员 PowerShell 运行。' -ForegroundColor Red
    exit 2
}

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'p1-common.ps1')
. (Join-Path $PSScriptRoot 'p1b-ssh.ps1')
. (Join-Path $PSScriptRoot 'p1b-remote.ps1')

function Get-TestRules {
    Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
        ([string]$_.Name).StartsWith('AIUM-P2B-TEST-', [StringComparison]::OrdinalIgnoreCase) -or
        ([string]$_.DisplayName).StartsWith('AIUM-P2B-TEST-', [StringComparison]::OrdinalIgnoreCase)
    }
}

function Clear-TestRules {
    Get-TestRules | Remove-NetFirewallRule
    if (@(Get-TestRules).Count -ne 0) { throw '仍有 AIUM-P2B-TEST- 规则残留' }
}

function Read-ProxyServer {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Internet Settings')
    if (-not $key) { return [pscustomobject]@{ Kind = $null; Value = $null } }
    try {
        $value = $key.GetValue('ProxyServer', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = if ($null -ne $value) { $key.GetValueKind('ProxyServer') }
        [pscustomobject]@{ Kind = $kind; Value = $value }
    }
    finally { $key.Dispose() }
}

function Start-Logged([string]$exe, [string[]]$arguments, [string]$log) {
    $process = Start-Process -FilePath $exe -ArgumentList (Join-Args $arguments) -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput "$log.out.txt" -RedirectStandardError "$log.err.txt"
    $null = $process.Handle
    return $process
}

function Read-Rows([string]$path, [string]$pattern = '.') {
    Get-Content -Encoding UTF8 -LiteralPath $path | Where-Object { $_ -match $pattern } | ForEach-Object { ConvertFrom-Json $_ }
}

function Invoke-P2bSender([string]$scenario, [string]$role, [string[]]$extra = @()) {
    $tag = if ($role -eq 'tracked') { $trackedTag } else { "p2b-noise-$runId" }
    $arguments = @('--role', $role, '--tag', $tag, '--dir', $out, '--scenario', $scenario) + $extra
    $process = Start-Logged $sender $arguments (Join-Path $out "$role-$scenario")
    try {
        if (-not $process.WaitForExit(45000)) { throw "$role/$scenario 超时" }
        if ($process.ExitCode -ne 0) { throw "$role/$scenario 退出码 $($process.ExitCode)，见运行日志" }
        Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $out "netguard-$($process.Id).json") | ConvertFrom-Json
    }
    finally {
        try {
            if (-not $process.HasExited) {
                & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /PID $process.Id /T /F | Out-Null
                if (-not $process.WaitForExit(5000)) { throw "$role/$scenario 的测试进程未停止" }
            }
        } finally { $process.Dispose() }
    }
}

function Check-RuleState([string]$name, [string]$operation) {
    $rules = @(Get-TestRules | Where-Object DisplayName -CEQ $name)
    if ($operation -eq 'delete') {
        if ($rules.Count) { throw "$name 删除后仍存在" }
    } elseif ($rules.Count -ne 1 -or [string]$rules[0].Enabled -ne 'False' -or
        ($operation -eq 'modify' -and $rules[0].Description -ne 'AIUM-P2B modified')) {
        throw "$name 的禁用状态或描述不符合预期"
    }
}

function Get-PhysicalAddress([string]$destination, [string[]]$tunAddresses) {
    $choices = foreach ($adapter in (Get-NetAdapter -Physical | Where-Object Status -EQ 'Up')) {
        $pair = @(Find-NetRoute -RemoteIPAddress $destination -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue)
        $local = $pair | Where-Object {
            $_.CimClass.CimClassName -eq 'MSFT_NetIPAddress' -and $_.AddressState -eq 'Preferred' -and
                -not $_.SkipAsSource -and $_.IPAddress -notin $tunAddresses -and $_.IPAddress -notlike '169.254.*'
        } | Select-Object -First 1
        $route = $pair | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' } | Select-Object -First 1
        if ($local -and $route -and $route.InterfaceIndex -eq $adapter.ifIndex) {
            $ipInterface = Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $adapter.ifIndex
            [pscustomobject]@{ Address = $local.IPAddress; Index = $adapter.ifIndex;
                PrefixLength = [int]($route.DestinationPrefix.Split('/')[1]);
                Metric = $route.RouteMetric + $ipInterface.InterfaceMetric }
        }
    }
    $best = $choices | Sort-Object -Property @{Expression = 'PrefixLength'; Descending = $true}, Metric, Index |
        Select-Object -First 1
    if (-not $best) { throw "未找到可到达受控 IPv4 接收端 $destination 的活动物理网卡路由" }
    return $best.Address
}

function Has-TimelyAlert($alert) {
    return $null -ne $alert.latency_ms -and $alert.latency_ms -ge 0 -and $alert.latency_ms -le 10000
}

$runId = [Guid]::NewGuid().ToString('N')
$trackedTag = "p2b-track-$runId"
$out = Join-Path $root ("out\p2b-{0}" -f (Get-Date).ToString('yyyyMMdd-HHmmss-fff'))
$col = Join-Path $out 'collector'
$alertDir = Join-Path $out 'alerts'
$null = New-Item -ItemType Directory -Path $out, $col, $alertDir
$report = Join-Path $out 'p2b-report.md'
$lines = [Collections.Generic.List[string]]::new()
$errors = [Collections.Generic.List[string]]::new()
$steps = [Collections.Generic.List[object]]::new()
$collector = $monitor = $proxyStart = $network = $remote = $physical = $state = $null
$proxyRead = $false
try {
    Clear-TestRules
    $proxyStart = Read-ProxyServer
    $proxyRead = $true
    $cache = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else {
        Join-Path ([Environment]::GetFolderPath('UserProfile')) '.nuget\packages'
    }
    & dotnet build (Join-Path $root 'AiUploadMonitor.sln') -c Release --nologo -v q "-p:RestoreSources=$cache" -p:NuGetAudit=false
    if ($LASTEXITCODE -ne 0) { throw 'Release 编译失败，请检查缓存' }
    $sender = Join-Path $root 'tools\TestSender\bin\Release\net10.0\TestSender.exe'
    $collectorExe = Join-Path $root 'src\Collector\bin\Release\net10.0\Collector.exe'
    $launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($launcher) { $pythonArgs = @('-3', '-B') }
    else {
        $launcher = Get-Command python.exe -CommandType Application | Select-Object -First 1
        $pythonArgs = @('-B')
    }
    & $launcher.Path @pythonArgs -c 'import sys; assert sys.version_info >= (3, 8)'
    if ($LASTEXITCODE -ne 0) { throw '需要 Python 3.8 或以上版本' }
    $collector = Start-Logged $collectorExe @('--mode', 'etw', '--out', $col, '--window', '2', '--flush-grace', '0',
        '--track-cmd', $trackedTag, '--metadata-only', '--no-proxy') (Join-Path $out 'collector')
    Wait-File (Join-Path $col 'ready') 60 $collector
    $monitor = Start-Logged $launcher.Path ($pythonArgs + @((Join-Path $root 'rules\monitor.py'),
        '--collector-out', $col, '--targets', (Join-Path $root 'config\targets.json'),
        '--config', (Join-Path $root 'config\rules.json'), '--out', $alertDir)) (Join-Path $out 'monitor')
    Wait-File (Join-Path $alertDir 'alerts-summary.json') 10 $monitor

    foreach ($group in @('tracked-netsh', 'tracked-powershell', 'noise-netsh')) {
        $role, $method = $group.Split('-')
        $name = "AIUM-P2B-TEST-$([Guid]::NewGuid().ToString('N'))"
        foreach ($operation in @('add', 'modify', 'delete')) {
            $truth = Invoke-P2bSender "netguard-$method-$operation" $role @('--rule-name', $name)
            $steps.Add([pscustomobject]@{ Role = $role; Method = $method; Operation = $operation; Name = $name; Truth = $truth })
            Check-RuleState $name $operation
        }
    }
    if ($proxyStart.Value -is [string]) {
        $truth = Invoke-P2bSender 'netguard-proxy' 'tracked'
        $steps.Add([pscustomobject]@{ Role = 'tracked'; Method = 'proxy'; Operation = 'set'; Truth = $truth })
    } else { $errors.Add('场景 3 缺少可原样写回的 ProxyServer 字符串') }

    $eventPath = Join-Path $col 'events.jsonl'
    $stateRow = Get-Content -LiteralPath $eventPath -Encoding UTF8 |
        Where-Object { $_ -match '"type":"netguard_proxy_state".*}\s*$' } |
        Select-Object -Last 1 | ForEach-Object { ConvertFrom-Json $_ }
    if (-not $stateRow) { throw '采集器未提供代理状态，无法核实场景 5 的前置条件' }
    $state = $stateRow.proxy_state
    $tunIpv4 = @($state.tun_addresses | Where-Object { $_ -and $_ -notlike '*:*' })
    if (-not $tunIpv4.Count -and -not $state.loopback_endpoints.Count) {
        $lines.Add('- 场景 5 跳过。没有检测到启用的 TUN 或系统回环代理。')
    } else {
        $remote = Open-P1bRemote (Join-Path $root 'config\p1b-target.local.json') (Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe')
        $physical = Get-PhysicalAddress ($remote.Target.Split(':')[0]) $state.tun_addresses
        $extra = @('--target', $remote.Target, '--run-id', $runId, '--physical-address', $physical, '--duration-ms', '0', '--linger-ms', '0')
        if (-not $tunIpv4.Count) { $extra += @('--loopback-proxy', $state.loopback_endpoints[0]) }
        $network = Invoke-P2bSender 'netguard-network' 'tracked' $extra
    }
    Start-Sleep -Seconds 9
}
catch { $errors.Add($_.Exception.Message) }
finally {
    try {
        if ($collector) { Stop-PhaseProcess $collector (Join-Path $col 'control\stop') 45 '采集器' }
    } catch { $errors.Add($_.Exception.Message) }
    try {
        if ($monitor -and -not $monitor.WaitForExit(12000)) {
            $monitor.Kill()
            throw '规则端没有完成收尾'
        }
        if ($monitor -and $monitor.ExitCode -ne 0) { throw "规则端退出码 $($monitor.ExitCode)" }
    } catch { $errors.Add($_.Exception.Message) }
    try {
        Clear-TestRules
        $lines.Add('- 清理后同前缀防火墙规则数为 0。')
    } catch { $errors.Add($_.Exception.Message) }
    try {
        if ($proxyRead) {
            $proxyEnd = Read-ProxyServer
            if ($proxyEnd.Kind -ne $proxyStart.Kind -or
                (ConvertTo-Json -InputObject $proxyEnd.Value -Compress) -cne (ConvertTo-Json -InputObject $proxyStart.Value -Compress)) {
                throw 'ProxyServer 结束值或类型与开始时不同'
            }
            $lines.Add('- ProxyServer 的值和类型与开始时一致。')
        }
    } catch { $errors.Add($_.Exception.Message) }
}

try {
    if (-not $collector -or -not $monitor) { throw '采集器或规则端未启动，无法核对证据' }
    $events = @(Read-Rows (Join-Path $col 'events.jsonl') '"type":"(?:process_start|process_snapshot|netguard_\w+|net)"')
    $alerts = @(Read-Rows (Join-Path $alertDir 'alerts.jsonl'))
    $r6 = @($alerts | ForEach-Object { if ($_.rule -eq 'R6') { $_ } elseif ($_.rule -eq 'R6+R7') { $_.details.R6 } })
    $r7 = @($alerts | ForEach-Object { if ($_.rule -eq 'R7') { $_ } elseif ($_.rule -eq 'R6+R7') { $_.details.R7 } })
    $r8 = @($alerts | Where-Object rule -EQ 'R8')
    $processIds = [Collections.Generic.HashSet[int]]::new()
    foreach ($step in $steps) {
        $truth = $step.Truth
        if ($step.Role -eq 'tracked') {
            $null = $processIds.Add($truth.process_id)
            if ($truth.child_pid) { $null = $processIds.Add($truth.child_pid) }
        }
        if ($step.Method -eq 'proxy') {
            $evidence = @($events | Where-Object { $_.type -eq 'netguard_proxy' -and $_.pid -eq $truth.process_id -and
                $_.netguard.setting -eq 'HKCU\ProxyServer' -and $_.netguard.after -ceq $proxyStart.Value })
        } else {
            $evidence = @($events | Where-Object { $_.type -eq 'netguard_firewall' -and
                $_.netguard.rule_name -eq $step.Name -and $_.netguard.operation -eq $step.Operation })
        }
        if ($step.Role -eq 'noise') {
            if ($evidence.Count -or @($r6 | Where-Object { $_.configuration.rule_name -eq $step.Name -or
                $_.pid -eq $truth.child_pid -or $_.pid -eq $truth.process_id }).Count) {
                $errors.Add("无关进程 $($step.Operation) 出现落盘或 R6")
            }
            $lines.Add("- 无关进程 $($step.Operation)，配置事件数 $($evidence.Count)。")
            continue
        }
        $expectedPid = if ($truth.child_pid) { $truth.child_pid } else { $truth.process_id }
        $matched = @($evidence | Where-Object { $_.pid -eq $expectedPid -and $_.netguard.attribution -eq '跟踪进程' })
        $correlated = @($r6 | Where-Object { $_.pid -eq $expectedPid -and $_.priority -eq '高' -and
            $_.source -in @('netguard_firewall', 'netguard_proxy') -and
            $_.event_utc -in @($matched | ForEach-Object utc) -and (Has-TimelyAlert $_) })
        if (-not $matched.Count -or -not $correlated.Count) { $errors.Add("$($step.Method)/$($step.Operation) 缺归属或及时的配置 R6") }
        $lines.Add("- $($step.Method) $($step.Operation)，PID $expectedPid，改动证据 $($matched.Count)，及时 R6 $($correlated.Count)。")
    }
    if ($network) {
        $null = $processIds.Add($network.process_id)
        $via, $bound = $network.sends
        $normalEvents = @($events | Where-Object { $_.type -eq 'net' -and $_.direction -eq 'send' -and
            $_.pid -eq $network.process_id -and $_.local -like "*:$($via.local_port)" })
        $normalProxy = @($normalEvents | Where-Object {
            $_.remote -in $state.loopback_endpoints -or
            (($_.local -replace ':\d+$', '').Trim('[', ']')) -in $state.tun_addresses
        })
        $directAlerts = @($r7 | Where-Object { $_.pid -eq $network.process_id })
        if (-not $normalProxy.Count -or $bound.local_addr -ne $physical -or $directAlerts.Count -ne 1 -or
            $directAlerts[0].local -ne "${physical}:$($bound.local_port)" -or
            $directAlerts[0].remote -ne $remote.Target -or -not (Has-TimelyAlert $directAlerts[0])) {
            $errors.Add('场景 5 缺少正常代理发送证据，或绑定物理网卡后的 R7 不符合预期')
        }
        $received = (Read-P1bRemoteSummary $remote '' 10000 'P2b 读取场景接收计数').Summary.counts
        foreach ($send in $network.sends) {
            $count = $received.PSObject.Properties[$send.key].Value
            if ($null -eq $count -or $count.bytes_received -ne $send.bytes_sent) {
                $errors.Add("场景 5 接收端字节与 $($send.scenario) 发送真值不符")
            }
        }
        $lines.Add("- 场景 5 正常代理发送行 $($normalProxy.Count)，R7 $($directAlerts.Count)，绑定源 IPv4 $physical。")
    }
    $instances = @($events | Where-Object { $_.type -eq 'process_start' -and $_.tracked } | Group-Object proc)
    foreach ($expectedPid in $processIds) {
        if (-not @($instances | Where-Object { $_.Group[0].pid -eq $expectedPid }).Count) { $errors.Add("缺少测试进程 PID $expectedPid 的启动记录") }
    }
    foreach ($instance in $instances) {
        $record = @($r8 | Where-Object proc -EQ $instance.Name)
        $confirmed = @($events | Where-Object { $_.proc -eq $instance.Name -and $_.elevated -eq $true -and
            $_.type -in @('process_start', 'process_snapshot') })
        if (-not $confirmed.Count -or $record.Count -ne 1 -or -not (Has-TimelyAlert $record[0])) {
            $errors.Add("进程实例 $($instance.Name) 缺少提升状态或唯一及时 R8")
        }
    }
    $lines.Add("- 跟踪进程实例 $($instances.Count)，R8 $($r8.Count)。")
    $health = @(Read-Rows (Join-Path $col 'health.jsonl'))
    $suppressed = ($health | Measure-Object -Property netguard_suppressed -Sum -ErrorAction SilentlyContinue).Sum
    if ($suppressed -lt 3) { $errors.Add('未在健康计数中确认至少三条隐私过滤记录') }
    $lines.Add("- 网络防护明细隐私过滤计数 $suppressed。")
    if (@($health | Where-Object { $_.collector_gap -or $_.etw_events_lost -gt 0 -or
        $_.etw_buffers_lost -gt 0 -or $_.queue_dropped -gt 0 -or $_.netguard_status }).Count) {
        $errors.Add('采集存在缺口、丢失或数据源异常，见 health.jsonl')
    }
} catch { $errors.Add($_.Exception.Message) }

$verdict = if ($errors.Count) { '未通过' } else { '通过' }
@('# P2b 网络防护检测验收', '', "**总判定 $verdict**", '') + $lines.ToArray() +
    @($errors | ForEach-Object { "- 失败：$_" }) | Set-Content -Encoding UTF8 -LiteralPath $report
Write-Host "验收报告 $report"
if ($errors.Count) { exit 4 }
exit 0
