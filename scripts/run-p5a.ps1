#requires -Version 5.1
param(
    [Parameter(Mandatory = $true)][System.Net.IPAddress]$TargetIp,
    [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$TargetPort,
    [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$ProtectedPid
)

$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from a separate elevated PowerShell.'
}
if ($TargetIp.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
    [Net.IPAddress]::IsLoopback($TargetIp) -or $TargetIp.Equals([Net.IPAddress]::Any)) {
    throw 'Specify the non-loopback IPv4 address of your controlled TCP receiver.'
}

$root = Split-Path -Parent $PSScriptRoot
$runId = [Guid]::NewGuid().ToString('N')
$group = "AiUploadMonitor-Block-Test-$runId"
$prefix = "AIUM-BLOCK-TEST-$runId-"
$outDir = Join-Path $root "out\p5a-$runId"
$null = New-Item -ItemType Directory -Path $outDir
$sender = Join-Path $outDir 'P5aSender.exe'
$snapshot = {
    Get-NetFirewallRule -PolicyStore PersistentStore |
        Where-Object { $_.Group -cne $group -or -not $_.Name.StartsWith($prefix, [StringComparison]::Ordinal) } |
        Sort-Object Name | Select-Object Name, DisplayName, Group, Enabled, Profile, Direction, Action, Description |
        ConvertTo-Json -Compress -Depth 4
}
$before = & $snapshot

try {
    Add-Type -OutputType ConsoleApplication -OutputAssembly $sender -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;

public static class P5aSender
{
    public static int Main(string[] args)
    {
        using (var client = new TcpClient(AddressFamily.InterNetwork))
        {
            try
            {
                var pending = client.BeginConnect(IPAddress.Parse(args[0]), int.Parse(args[1]), null, null);
                using (var wait = pending.AsyncWaitHandle)
                {
                    if (!wait.WaitOne(3000)) return 11;
                    client.EndConnect(pending);
                }
                return 0;
            }
            catch (SocketException) { return 11; }
        }
    }
}
'@

    $python = @'
import subprocess
import sys
from pathlib import Path
from time import monotonic, sleep

sys.path[:0] = [str(Path.cwd() / "rules"), str(Path.cwd() / "rules" / "tests")]
from blocker import Blocker, PowerShellBackend, Protection, pid_program
from storage import BlockJournal
from test_p5a import real_proxy_check

sender, ip, port, pid, group, prefix, output = sys.argv[1:]
output = Path(output)
db = output / "monitor.db"
protected = pid_program(int(pid))
protection = Protection(programs=[protected])
journal = BlockJournal(db)

class TestBackend(PowerShellBackend):
    fail_second = False
    calls = 0

    def install(self, rule):
        super().install(rule)
        self.calls += 1
        if self.fail_second and self.calls == 2:
            raise OSError("synthetic failure after the second rule is created")

backend = TestBackend(group=group, prefix=prefix)

def probe(expected):
    result = subprocess.run([sender, ip, port], check=False, timeout=8).returncode
    if result != expected:
        raise RuntimeError(f"controlled connection result {result}, expected {expected}")

def verify(condition, message):
    if not condition:
        raise RuntimeError(message)

request = (sender, ip, ())
probe(0)
with Blocker(backend, protection, log=journal.record, group=group, prefix=prefix) as blocker:
    try:
        blocker.install([(protected, ip, ())])
    except ValueError as exc:
        verify("\u4e3b\u4f1a\u8bdd" in str(exc) or "\u7a0b\u5e8f\u8def\u5f8f" in str(exc), "unexpected protection rejection")
    else:
        raise RuntimeError("protected program was accepted")
    verify(not backend.names(), "protection test created a rule")
    verify(pid_program(int(pid)) == protected, "protected process changed during test")

    blocker.install([request])
    probe(11)
    verify(blocker.rollback_all() == 1 and not backend.names(), "rollback did not clear the group")
    probe(0)

    backend.calls, backend.fail_second = 0, True
    try:
        blocker.install([request, request])
    except OSError as exc:
        verify("synthetic failure" in str(exc), "unexpected installation failure")
    else:
        raise RuntimeError("failed batch unexpectedly succeeded")
    verify(not backend.names(), "partial batch left a rule")
    probe(0)

    backend.fail_second = False
    blocker.install([request], ttl=25)
    deadline = monotonic() + 55
    while backend.names() and monotonic() < deadline:
        sleep(1)
    verify(not backend.names(), "TTL did not clear the group")
    probe(0)
    blocker.install([request])

verify(not backend.names(), "context exit left a rule")
probe(0)
real_proxy_check(output, db)
verify(pid_program(int(pid)) == protected, "protected process exited or changed")
'@
    $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($python))
    $pythonArgs = @('-3', '-B', '-c', "exec(__import__('base64').b64decode('$payload'))",
        $sender, $TargetIp.IPAddressToString, $TargetPort, $ProtectedPid, $group, $prefix, $outDir)
    Push-Location -LiteralPath $root
    try {
        & py.exe @pythonArgs
        if ($LASTEXITCODE -ne 0) { throw "P5a acceptance failed (exit $LASTEXITCODE)." }
    }
    finally { Pop-Location }
}
finally {
    $owned = {
        Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
            $_.Group -ceq $group -and $_.Name.StartsWith($prefix, [StringComparison]::Ordinal)
        }
    }
    $remaining = @(& $owned)
    if ($remaining.Count) { $remaining | Remove-NetFirewallRule }
    if (@(& $owned).Count) { throw 'P5a test rules remain.' }
    if ($before -cne (& $snapshot)) { throw 'The snapshot of pre-existing firewall rules changed.' }
}
Write-Host "P5A_OK $outDir"
