#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('tools', 'smoke')] [string]$Mode = 'tools',
    [ValidateRange(1, 2147483647)] [int]$SmokeMinutes = 60,
    [string[]]$Tools = @('claude,codex,agy,kimi,vscode'),
    [switch]$NoProxy,
    [ValidateRange(1, 2147483647)] [int]$ProxyPollMilliseconds = 1000
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'p1-common.ps1')
$window = 10
$grace = 2

function UtcNow { [DateTimeOffset]::UtcNow.ToString('o') }

function Find-Application([string]$name) {
    Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
}

function Find-RealPython {
    foreach ($name in @('py.exe', 'python.exe')) {
        $command = Find-Application $name
        if (-not $command) { continue }
        $prefix = @()
        if ($name -eq 'py.exe') { $prefix = @('-3') }
        $resolved = & $command.Path @prefix -c 'import json,sys; assert sys.version_info >= (3, 10); print(json.dumps(sys.executable))' 2>$null
        if ($LASTEXITCODE -eq 0 -and $resolved) { return ConvertFrom-Json -InputObject $resolved }
    }
}

function Stop-RealProcess($proc) {
    try {
        if (-not $proc.HasExited) {
            $proc.Kill()
            return $proc.WaitForExit(5000)
        }
        return $true
    }
    catch {
        # 进程可能在 HasExited 检查与 Kill 之间自行退出。
        try { return $proc.HasExited }
        catch { return $false }
    }
}

function Start-QuietProcess([string]$exe, [string[]]$arguments, [string]$directory) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $exe
    $info.Arguments = Join-Args $arguments
    $info.WorkingDirectory = $directory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($info)
    try {
        $null = $proc.Handle
        $proc.StandardInput.Close()
        # 持续排空输出，工具的回复、诊断和环境信息均不落盘。
        $null = $proc.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
        $null = $proc.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        return $proc
    }
    catch {
        if ($proc) { $null = Stop-RealProcess $proc }
        throw
    }
}

function New-ToolJob {
    if (-not ('P1bToolJob' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class P1bToolJob : IDisposable {
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes {
        public int Size;
        public IntPtr Descriptor;
        public int Inherit;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo {
        public int Size;
        public IntPtr Reserved, Desktop, Title;
        public int X, Y, Width, Height, Columns, Rows, Fill, Flags;
        public short ShowWindow, ReservedSize;
        public IntPtr ReservedData, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo {
        public IntPtr Process, Thread;
        public int Pid, Tid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimitInformation {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters {
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
        public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimitInformation {
        public BasicLimitInformation BasicLimitInformation;
        public IoCounters IoInfo;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int kind,
                                                      ref ExtendedLimitInformation data, int length);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(IntPtr job, uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(IntPtr job, int kind, IntPtr data, int length, out int written);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFile(string name, uint access, int share, ref SecurityAttributes security,
                                           int disposition, int flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcess(string exe, StringBuilder command, IntPtr processSecurity,
                                             IntPtr threadSecurity, bool inherit, uint flags, IntPtr environment,
                                             string directory, ref StartupInfo startup, out ProcessInfo process);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    private IntPtr job;
    private Task<string[]> stderrTail;

    public P1bToolJob() {
        const int JobObjectExtendedLimitInformation = 9;
        const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) throw new Win32Exception();
        var limits = new ExtendedLimitInformation();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref limits,
                                     Marshal.SizeOf(typeof(ExtendedLimitInformation)))) {
            var error = new Win32Exception();
            Dispose();
            throw error;
        }
    }

    public void Terminate() {
        if (!TerminateJobObject(job, 1)) throw new Win32Exception();
    }

    public Process Start(string exe, string arguments, string directory) {
        const uint CreateSuspended = 0x00000004, CreateNoWindow = 0x08000000;
        const int UseStdHandles = 0x00000100;
        var security = new SecurityAttributes { Size = Marshal.SizeOf(typeof(SecurityAttributes)), Inherit = 1 };
        IntPtr nul = CreateFile("NUL", 0xC0000000, 3, ref security, 3, 0, IntPtr.Zero);
        if (nul == new IntPtr(-1)) throw new Win32Exception();

        AnonymousPipeServerStream stderr = null;
        try {
            stderr = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
            var startup = new StartupInfo {
                Size = Marshal.SizeOf(typeof(StartupInfo)), Flags = UseStdHandles,
                Input = nul, Output = nul, Error = stderr.ClientSafePipeHandle.DangerousGetHandle()
            };
            var command = new StringBuilder("\"" + exe + "\" " + arguments);
            ProcessInfo child;
            if (!CreateProcess(exe, command, IntPtr.Zero, IntPtr.Zero, true, CreateSuspended | CreateNoWindow,
                               IntPtr.Zero, directory, ref startup, out child)) throw new Win32Exception();

            Process process = null;
            try {
                stderr.DisposeLocalCopyOfClientHandle();
                // Join before the first instruction runs. Windows retains descendants even after their parents exit.
                if (!AssignProcessToJobObject(job, child.Process)) throw new Win32Exception();
                process = Process.GetProcessById(child.Pid);
                IntPtr pinned = process.Handle;
                var reader = stderr;
                stderrTail = Task.Factory.StartNew(() => ReadStderrTail(reader), CancellationToken.None,
                                                  TaskCreationOptions.LongRunning, TaskScheduler.Default);
                stderr = null; // The reader task owns the pipe from here.
                if (ResumeThread(child.Thread) == uint.MaxValue) throw new Win32Exception();
                return process;
            } catch {
                TerminateProcess(child.Process, 1);
                if (process != null) process.Dispose();
                throw;
            } finally {
                CloseHandle(child.Thread);
                CloseHandle(child.Process);
            }
        } finally {
            if (stderr != null) stderr.Dispose();
            CloseHandle(nul);
        }
    }

    private static string[] ReadStderrTail(Stream stream) {
        const int MaxLines = 20, MaxChars = 300;
        var tail = new Queue<string>(MaxLines);
        var line = new StringBuilder(MaxChars);
        var buffer = new char[4096];
        bool previousCr = false;
        using (stream)
        using (var reader = new StreamReader(stream, Encoding.UTF8)) {
            int count;
            while ((count = reader.Read(buffer, 0, buffer.Length)) > 0) {
                for (int i = 0; i < count; i++) {
                    char next = buffer[i];
                    if (next == '\r' || (next == '\n' && !previousCr)) {
                        if (tail.Count == MaxLines) tail.Dequeue();
                        tail.Enqueue(line.ToString());
                        line.Clear();
                    } else if (next != '\n' && line.Length < MaxChars) {
                        line.Append(next);
                    }
                    previousCr = next == '\r';
                }
            }
        }
        if (line.Length > 0) {
            if (tail.Count == MaxLines) tail.Dequeue();
            tail.Enqueue(line.ToString());
        }
        return tail.ToArray();
    }

    public void SaveStderrTail(string path) {
        if (stderrTail == null) return;
        if (!stderrTail.Wait(5000)) throw new TimeoutException();
        File.WriteAllLines(path, stderrTail.Result, new UTF8Encoding(false));
    }

    public int[] Members() {
        const int BasicProcessIdList = 3, MoreData = 234;
        for (int capacity = 16; ; capacity *= 2) {
            int size = 8 + capacity * IntPtr.Size;
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try {
                int written;
                if (QueryInformationJobObject(job, BasicProcessIdList, buffer, size, out written)) {
                    var pids = new int[Marshal.ReadInt32(buffer, 4)];
                    for (int i = 0; i < pids.Length; i++)
                        pids[i] = Marshal.ReadIntPtr(buffer, 8 + i * IntPtr.Size).ToInt32();
                    return pids;
                }
                int error = Marshal.GetLastWin32Error();
                if (error != MoreData) throw new Win32Exception(error);
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    public bool HasActiveProcesses() {
        const int BasicAccountingInformation = 1, AccountingSize = 48, ActiveProcessesOffset = 40;
        IntPtr buffer = Marshal.AllocHGlobal(AccountingSize);
        try {
            int written;
            if (!QueryInformationJobObject(job, BasicAccountingInformation, buffer, AccountingSize, out written))
                throw new Win32Exception();
            return Marshal.ReadInt32(buffer, ActiveProcessesOffset) != 0;
        } finally {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public bool Contains(Process process) {
        bool member;
        if (!IsProcessInJob(process.Handle, job, out member)) throw new Win32Exception();
        return member;
    }

    public void Dispose() {
        if (job != IntPtr.Zero) CloseHandle(job);
        job = IntPtr.Zero;
    }
}
'@
    }
    New-Object P1bToolJob
}

function Stop-ToolTree($job, $proc, $segment, [int]$waitMs = 5000) {
    if ($proc) { $null = Stop-RealProcess $proc }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($job.HasActiveProcesses() -and $clock.ElapsedMilliseconds -lt $waitMs) {
        Start-Sleep -Milliseconds 100
    }
    $clock.Restart()
    do {
        if (-not $job.HasActiveProcesses()) { return $true }
        foreach ($member in $job.Members()) {
            $child = $null
            try {
                $child = [Diagnostics.Process]::GetProcessById($member)
                # Verify membership on the open handle before acting on a PID from a snapshot.
                if ($child.HasExited -or -not $job.Contains($child)) { continue }
                $exe = $child.ProcessName
                $child.Kill()
                if (-not $proc -or $member -ne $proc.Id) {
                    $segment.forced_descendants += @{ pid = $member; exe = $exe }
                }
            }
            catch {
                # The job's active count is authoritative even when exited PIDs still have open handles.
            }
            finally {
                if ($child) { $child.Dispose() }
            }
        }
        Start-Sleep -Milliseconds 100
    } while ($clock.ElapsedMilliseconds -lt 5000)
    return -not $job.HasActiveProcesses()
}

function Add-ToolJobMembers($job, $members, $proc) {
    foreach ($member in $job.Members()) {
        if ($members.ContainsKey($member) -or ($proc -and $member -eq $proc.Id)) { continue }
        $child = $null
        try {
            $child = [Diagnostics.Process]::GetProcessById($member)
            if ($job.Contains($child) -and -not $child.HasExited) {
                $members[$member] = $child
                $child = $null
            }
        }
        catch { }
        finally { if ($child) { $child.Dispose() } }
    }
}

function Stop-ToolJobFallback($job, $proc, $segment) {
    $members = @{}
    $stopped = $null
    try {
        # Hold verified member handles so a later PID reuse cannot be mistaken for a survivor.
        try { Add-ToolJobMembers $job $members $proc }
        catch { }
        foreach ($child in $members.Values) {
            try {
                if ($child.Id -notin $segment.forced_descendants.pid) {
                    $segment.forced_descendants += @{ pid = $child.Id; exe = $child.ProcessName }
                }
            }
            catch { }
        }
        try { $job.Terminate() }
        catch { $segment.reason += "；整组终止调用异常（$($_.Exception.GetType().Name)）" }
        try {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            while ($job.HasActiveProcesses() -and $clock.ElapsedMilliseconds -lt 5000) {
                Start-Sleep -Milliseconds 100
            }
            if (-not $job.HasActiveProcesses()) { $stopped = $true }
        }
        catch { }
        if (-not $stopped) {
            try { Add-ToolJobMembers $job $members $proc }
            catch { }
        }
    }
    finally { $job.Dispose() }

    # Closing the last Job handle requests termination again. Only a verified
    # member still alive after that can block the next segment.
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $check = @($members.Values)
    if ($proc) { $check += $proc }
    foreach ($child in $check) {
        try {
            if (-not $stopped -and -not $child.WaitForExit([Math]::Max(0, 5000 - $clock.ElapsedMilliseconds))) {
                $stopped = $false
            }
        }
        catch { }
        finally { if ($child -ne $proc) { $child.Dispose() } }
    }
    return $stopped
}

function Add-ArtifactFailure([string]$step, [string]$reason) {
    $message = "$step 失败（$reason）"
    $run.artifact_errors += $message
    Write-Warning $message
}

function Save-Run([string]$step) {
    try {
        ConvertTo-Json -InputObject $run -Depth 8 | Set-Content -LiteralPath (Join-Path $out 'run.json') -Encoding UTF8
        return $true
    }
    catch {
        Add-ArtifactFailure "Save-Run $step" $_.Exception.GetType().Name
        return $false
    }
}

function Find-ToolProgram([string]$id) {
    if ($id -eq 'codex' -and $env:LOCALAPPDATA) {
        $desktopBin = Join-Path $env:LOCALAPPDATA 'OpenAI\Codex\bin'
        $versions = Get-ChildItem -LiteralPath $desktopBin -Directory -ErrorAction SilentlyContinue |
            Sort-Object -Property @{ Expression = 'LastWriteTimeUtc'; Descending = $true }, Name
        foreach ($version in $versions) {
            $binary = Join-Path $version.FullName 'codex.exe'
            if (Test-Path -LiteralPath $binary -PathType Leaf) { return @{ Exe = $binary; Prefix = @() } }
        }
    }

    $native = Find-Application "$id.exe"
    if ($native) { return @{ Exe = $native.Path; Prefix = @() } }

    # 当前机器的 npm 命令是 shim。直接启动实际被 tools.json 识别的 EXE，记录它的 PID。
    $shim = Find-Application "$id.cmd"
    if (-not $shim) { return }
    $shimDir = Split-Path -Parent $shim.Path
    if ($id -eq 'claude') {
        $entry = Join-Path $shimDir 'node_modules\@anthropic-ai\claude-code\cli.js'
        $node = Join-Path $shimDir 'node.exe'
        if (-not (Test-Path -LiteralPath $node -PathType Leaf)) { $node = (Find-Application 'node.exe').Path }
        if ($node -and (Test-Path -LiteralPath $entry -PathType Leaf)) { return @{ Exe = $node; Prefix = @($entry) } }
    }
    elseif ($id -eq 'codex') {
        $architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
        if ($architecture -notin @('x64', 'arm64')) { return }
        $triple = if ($architecture -eq 'x64') { 'x86_64-pc-windows-msvc' } else { 'aarch64-pc-windows-msvc' }
        $pkg = Join-Path $shimDir 'node_modules\@openai\codex'
        foreach ($vendor in @("$pkg\node_modules\@openai\codex-win32-$architecture\vendor",
                              "$shimDir\node_modules\@openai\codex-win32-$architecture\vendor", "$pkg\vendor")) {
            $binary = Join-Path $vendor "$triple\bin\codex.exe"
            if (Test-Path -LiteralPath $binary -PathType Leaf) { return @{ Exe = $binary; Prefix = @() } }
        }
    }
}

function Invoke-ToolSection($segment) {
    $segment.start_utc = UtcNow
    $proc = $job = $null
    try {
        if ($segment.kind -eq 'gui') {
            $gui = if ($segment.id -eq 'vscode') { 'VS Code 某 AI 插件' } else { $segment.tool }
            $entry = Read-Host "现在请在 $gui 里发一条简短消息，完成后按回车，输入 s 回车跳过"
            if ($entry -eq 's') { $segment.status = 'skipped'; $segment.reason = '用户跳过'; return }
            $segment.status = 'ran'
            return
        }

        $program = Find-ToolProgram $segment.id
        if (-not $program) {
            $segment.status = 'not_run'
            $segment.reason = '找不到命令或受支持的本机安装入口'
            return
        }
        $segment.status = 'failed'
        $prompt = '只回复 OK'
        $arguments = if ($segment.id -eq 'codex') { @('exec', '--skip-git-repo-check', $prompt) } else { @('-p', $prompt) }
        $directory = Join-Path $out "cli-$($segment.id)"
        New-Item -ItemType Directory -Path $directory | Out-Null
        $job = New-ToolJob
        $proc = $job.Start($program.Exe, (Join-Args ($program.Prefix + $arguments)), $directory)
        $launchHandles.Add($proc)
        $launch = @{ pid = $proc.Id; create_utc = $null; exe = [IO.Path]::GetFileName($program.Exe) }
        $segment.launched = @($launch)
        $launch.create_utc = $proc.StartTime.ToUniversalTime().ToString('o')
        $null = Save-Run '记录实启进程'
        if (-not $proc.WaitForExit(180000)) { $segment.reason = '工具等待超过 180 秒'; return }
        $segment.exit_code = $proc.ExitCode
        if ($segment.exit_code -ne 0) { $segment.reason = "工具退出码 $($segment.exit_code)"; return }
        $segment.status = 'ran'
    }
    catch {
        $segment.status = 'failed'
        $segment.reason = "工具段执行异常（$($_.Exception.GetType().Name)）"
    }
    finally {
        if ($job) {
            $cleanupReason = '工具进程树收尾超时'
            try {
                $segment.tree_stopped = Stop-ToolTree $job $proc $segment
            }
            catch {
                $cleanupReason = "工具进程树检查异常（$($_.Exception.GetType().Name)）"
            }
            if ($segment.tree_stopped) {
                $job.Dispose()
            }
            else {
                $segment.status = 'failed'
                $segment.reason = (@($segment.reason, "$cleanupReason，已启用 Job 整组终止兜底") |
                    Where-Object { $_ }) -join '；'
                $segment.tree_stopped = Stop-ToolJobFallback $job $proc $segment
                if ($segment.tree_stopped -eq $false) {
                    $segment.reason += '；整组终止及关闭 Job 后仍确认有进程存活'
                }
                elseif ($null -eq $segment.tree_stopped) {
                    $segment.reason += '；未能确认 Job 已清空'
                }
            }
        }
        $segment.end_utc = UtcNow
        if ($segment.status -in @('ran', 'failed')) {
            Start-Sleep -Seconds $grace
            $segment.measure_end_utc = UtcNow
        }
        if ($job) {
            try { $job.SaveStderrTail((Join-Path $directory 'stderr-tail.txt')) }
            catch { Add-ArtifactFailure "保存 $($segment.id) stderr-tail.txt" $_.Exception.GetType().Name }
        }
        $null = Save-Run '记录工具段结束'
    }
}

function Start-RealCollector([string]$source) {
    $directory = Join-Path $out $source
    $state = $run.collectors[$source]
    try {
        $arguments = @('--mode', $source, '--out', $directory, '--window', "$window", '--flush-grace', "$grace",
                       '--config', (Join-Path $root 'config\tools.json'), '--no-file', '--metadata-only',
                       '--proxies', (Join-Path $root 'config\proxies.json'))
        if ($source -eq 'etw' -and -not $NoProxy) {
            $arguments += @('--proxy', '--proxy-poll-ms', "$ProxyPollMilliseconds")
        }
        else { $arguments += '--no-proxy' }
        $collectors[$source] = Start-QuietProcess $collectorExe $arguments $root
        Wait-File (Join-Path $directory 'ready') 60 $collectors[$source]
        $state.status = '已启动'
    }
    catch {
        $state.status = '启动失败'
        $proc = $collectors[$source]
        $state.reason = if ($proc -and $proc.HasExited) { "采集器退出码 $($proc.ExitCode)" } else { '未等到采集器就绪' }
        Write-Warning "$source $($state.reason)"
    }
}

function Measure-RealSmoke {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $baseline = @{}
    foreach ($source in $collectors.Keys) {
        $proc = $collectors[$source]
        if ($proc -and -not $proc.HasExited) {
            try { $baseline[$source] = @{ seconds = $clock.Elapsed.TotalSeconds; cpu = $proc.TotalProcessorTime.TotalSeconds } }
            catch { Write-Warning "$source 无法读取初始 CPU 计数" }
        }
    }
    for ($minute = 1L; $minute -le $SmokeMinutes; $minute++) {
        $due = 60 * $minute
        while ($clock.Elapsed.TotalSeconds -lt $due) {
            if ($collectors.etw.HasExited) { throw 'ETW 提前退出' }
            Start-Sleep -Milliseconds 500
        }
        # 先把键拷成数组再遍历：循环体里会改写 $baseline[$source]，直接遍历 .Keys 在 PowerShell 5.1 会抛 InvalidOperationException
        foreach ($source in @($baseline.Keys)) {
            $proc = $collectors[$source]
            try {
                $proc.Refresh()
                if ($proc.HasExited) { continue }
                $now = $clock.Elapsed.TotalSeconds
                $cpu = $proc.TotalProcessorTime.TotalSeconds
                $prior = $baseline[$source]
                $sample = @{ mode = $source; utc = UtcNow; working_set_bytes = $proc.WorkingSet64
                    cpu_percent = [Math]::Round(100 * ($cpu - $prior.cpu) / (($now - $prior.seconds) * [Environment]::ProcessorCount), 4) }
                $baseline[$source] = @{ seconds = $now; cpu = $cpu }
                ConvertTo-Json -InputObject $sample -Compress | Add-Content -LiteralPath (Join-Path $out 'resources.jsonl') -Encoding UTF8
            }
            catch { Write-Warning "$source 本分钟资源采样失败" }
        }
    }
}

$names = [ordered]@{ claude = 'Claude Code'; codex = 'Codex CLI'; agy = 'Antigravity agy';
    kimi = 'Kimi 桌面版'; vscode = 'VS Code（宿主）' }
$selected = @($Tools | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Select-Object -Unique)
if ($Mode -eq 'tools' -and (-not $selected -or @($selected | Where-Object { -not $names.Contains($_) }).Count)) {
    throw 'Tools 只接受 claude,codex,agy,kimi,vscode'
}

$out = Join-Path $root ('out\p1b-real-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '-' + $PID)
New-Item -ItemType Directory -Path $out -Force | Out-Null
$run = @{ mode = $Mode.ToLowerInvariant(); smoke_minutes = $SmokeMinutes; window_seconds = $window; segments = @();
    capture_start_utc = $null; capture_end_utc = $null; reason = $null; local_ips = @(); collectors = [ordered]@{};
    artifact_errors = @() }
$collectors = [ordered]@{ etw = $null; estats = $null }
# 保留实启进程句柄直至采集器刷完最后一窗，防止首尾整窗或 EStats 后续轮询遇到 PID 复用。
$launchHandles = New-Object 'System.Collections.Generic.List[System.Diagnostics.Process]'
foreach ($source in $collectors.Keys) { $run.collectors[$source] = @{ status = '未启动'; alive_at_stop = $false } }
if ($Mode -eq 'tools') {
    $run.segments = @(foreach ($id in $selected) {
        @{ id = $id; tool = $names[$id]; kind = $(if ($id -in @('kimi', 'vscode')) { 'gui' } else { 'cli' });
            status = 'failed'; reason = '尚未执行'; exit_code = $null
            launched = @(); forced_descendants = @(); tree_stopped = $null }
    })
}

$monitor = $python = $null
try {
    $python = Find-RealPython
    if (-not $python) { $run.reason = '找不到 Python 3.10 或以上版本'; throw $run.reason }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $run.reason = '请从独立的管理员 PowerShell 运行'; throw $run.reason
    }
    $collectorExe = Join-Path $root 'src\Collector\bin\Release\net10.0\Collector.exe'
    if (-not (Test-Path -LiteralPath $collectorExe -PathType Leaf)) {
        $run.reason = '找不到 Release 采集器，请先按 README 编译'; throw $run.reason
    }

    $run.local_ips = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object {
        $_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() }
    } | Select-Object -Unique)
    $null = Save-Run '记录运行配置'
    Start-RealCollector 'etw'
    if ($run.collectors.etw.status -ne '已启动') {
        $run.reason = if ($collectors.etw -and $collectors.etw.HasExited -and $collectors.etw.ExitCode -eq 1) {
            '采集器拒绝启动参数，请核对 Release 是否支持 --metadata-only'
        } else { 'ETW 未就绪' }
        throw $run.reason
    }
    Start-RealCollector 'estats'
    $monitor = Start-QuietProcess $python @((Join-Path $root 'rules\monitor.py'),
        '--collector-out', (Join-Path $out 'etw'), '--out', (Join-Path $out 'alerts'),
        '--targets', (Join-Path $root 'config\targets.json'), '--config', (Join-Path $root 'config\rules.json')) $root
    Wait-File (Join-Path $out 'alerts\alerts-summary.json') 20 $monitor

    Write-Host "本次输出 $out"
    $run.capture_start_utc = UtcNow
    $null = Save-Run '记录采集开始'
    if ($Mode -eq 'tools') {
        $first = $true
        foreach ($segment in $run.segments) {
            if (-not $first) {
                $timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                $windowMs = 1000 * $window
                # 至少留一个和前后两段的计入窗口均无交叠的完整窗口。
                Start-Sleep -Milliseconds ([int](2 * $windowMs - ($timestamp % $windowMs)))
            }
            $first = $false
            $segment.reason = $null
            if ($collectors.etw.HasExited) { $segment.reason = 'ETW 已退出'; continue }
            Write-Host "开始 $($segment.tool)"
            Invoke-ToolSection $segment
            if ($segment.tree_stopped -eq $false) {
                $run.reason = "已确认 $($segment.tool) 段的进程树经整组终止及关闭 Job 后仍有存活成员，终止后续工具段"
                throw $run.reason
            }
        }
    }
    else {
        Write-Host "开始 $SmokeMinutes 分钟冒烟，期间照常使用电脑。"
        Measure-RealSmoke
    }
    $run.capture_end_utc = UtcNow
}
catch {
    if (-not $run.reason) { $run.reason = "运行中止（$($_.Exception.GetType().Name)）" }
    Write-Warning $run.reason
}
finally {
    if ($run.capture_start_utc -and -not $run.capture_end_utc) { $run.capture_end_utc = UtcNow }
    # 同时发停止信号，再分别等待退出，缩短两采集器截止时间的偏差。
    foreach ($source in $collectors.Keys) {
        $proc = $collectors[$source]
        if (-not $proc) { continue }
        $state = $run.collectors[$source]
        try {
            $state.alive_at_stop = -not $proc.HasExited
            if ($state.alive_at_stop) {
                $signal = Join-Path $out "$source\control\stop"
                New-Item -ItemType File -Force -Path $signal | Out-Null
            }
        }
        catch { $state.reason = '发送停止信号失败' }
    }
    foreach ($source in $collectors.Keys) {
        $proc = $collectors[$source]
        if (-not $proc) { continue }
        $state = $run.collectors[$source]
        try {
            if (-not $proc.WaitForExit(60000)) {
                if (-not $state.reason) { $state.reason = '采集器停止超时' }
                if (-not (Stop-RealProcess $proc)) { Write-Warning "$source 无法停止进程" }
            }
            if ($proc.HasExited) { $state.exit_code = $proc.ExitCode }
        }
        catch {
            if (-not $state.reason) { $state.reason = '采集器停止或读取退出状态时发生异常' }
            if (-not (Stop-RealProcess $proc)) { Write-Warning "$source 无法停止进程" }
        }
        finally {
            try { $proc.Dispose() }
            catch { Write-Warning "$source 无法释放进程资源" }
        }
    }
    if ($monitor) {
        try {
            if (-not $monitor.WaitForExit(20000)) {
                $run.reason = '规则端未在 20 秒内完成收尾'
                if (-not (Stop-RealProcess $monitor)) { Write-Warning '规则端无法停止进程' }
            }
            elseif ($monitor.ExitCode -ne 0) { $run.reason = "规则端退出码 $($monitor.ExitCode)" }
        }
        catch {
            $run.reason = '规则端等待退出或读取退出状态时发生异常'
            if (-not (Stop-RealProcess $monitor)) { Write-Warning '规则端无法停止进程' }
        }
        finally {
            try { $monitor.Dispose() }
            catch { Write-Warning '规则端无法释放进程资源' }
        }
    }
    foreach ($launchHandle in $launchHandles) {
        try { $launchHandle.Dispose() }
        catch { Write-Warning '实启进程句柄释放失败' }
    }
    $saved = Save-Run '记录运行结束'
    $report = Join-Path $out 'p1b-real-report.md'
    $summary = Join-Path $out 'p1b-real-summary.json'
    $exitCode = 4
    $generated = $false
    $fallbackReportWritten = $false
    if ($python) {
        try {
            & $python (Join-Path $root 'rules\report_real.py') $out
            # Python 用 1 表示验收未通过，仍可生成完整报告。
            if ($LASTEXITCODE -in @(0, 1) -and (Test-Path -LiteralPath $report -PathType Leaf) -and
                (Test-Path -LiteralPath $summary -PathType Leaf)) {
                $exitCode = $LASTEXITCODE
                $generated = $true
            }
            else { Add-ArtifactFailure 'Python 报告生成' "退出码 $LASTEXITCODE，或缺少报告产物" }
        }
        catch {
            Add-ArtifactFailure 'Python 报告生成' $_.Exception.GetType().Name
        }
    }
    else { Add-ArtifactFailure 'Python 报告生成' '未找到可用的 Python' }
    if (-not $saved -or -not $generated) {
        $exitCode = 4
        $reasons = @(@($run.reason) + $run.artifact_errors | Where-Object { $_ })
        try {
            @('# P1b 本机实测', '', '**未通过**', '') + $reasons |
                Set-Content -LiteralPath $report -Encoding UTF8
            $fallbackReportWritten = $true
        }
        catch { Add-ArtifactFailure '兜底报告 Markdown' $_.Exception.GetType().Name }
        try {
            @{ mode = $Mode; verdict = '未通过'; reason = $run.reason; artifact_errors = $run.artifact_errors } |
                ConvertTo-Json | Set-Content -LiteralPath $summary -Encoding UTF8
        }
        catch {
            Add-ArtifactFailure '兜底报告 JSON' $_.Exception.GetType().Name
            if ($fallbackReportWritten) {
                try { Add-Content -LiteralPath $report -Value $run.artifact_errors[-1] -Encoding UTF8 }
                catch { Add-ArtifactFailure '补记 Markdown 失败原因' $_.Exception.GetType().Name }
            }
        }
    }
    if (($saved -and $generated) -or $fallbackReportWritten) { Write-Host "验收报告 $report" }
}
exit $exitCode
