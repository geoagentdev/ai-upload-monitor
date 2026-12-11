#requires -Version 5.1
param(
    [Parameter(Mandatory = $true)][System.Net.IPAddress]$TargetIp,
    [Parameter(Mandatory = $true)][ValidateRange(1, 65535)][int]$TargetPort,
    [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$ProtectedPid,
    [string]$WfpBlockerPath
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use elevated Windows PowerShell 5.1 to compile P5bSender.exe.'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from a separate elevated Windows PowerShell.'
}
if ($TargetIp.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
    [Net.IPAddress]::IsLoopback($TargetIp) -or
    $TargetIp.Equals([Net.IPAddress]::Any) -or
    $TargetIp.GetAddressBytes()[0] -ge 224) {
    throw 'Specify the non-loopback unicast IPv4 address of your controlled TCP receiver.'
}

$root = Split-Path -Parent $PSScriptRoot
if (-not $WfpBlockerPath) {
    $WfpBlockerPath = Join-Path $root 'src\WfpBlocker\bin\Release\net10.0\WfpBlocker.exe'
}
$WfpBlockerPath = (Resolve-Path -LiteralPath $WfpBlockerPath).ProviderPath
$outDir = Join-Path $root ('out\p5b-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $outDir
$sender = Join-Path $outDir 'P5bSender.exe'

Add-Type -OutputType ConsoleApplication -OutputAssembly $sender -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;

public static class P5bSender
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

$subcategory = '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}'
$policyRows = @(& "$env:SystemRoot\System32\auditpol.exe" /get $subcategory /r)
$policyStatus = 'unknown'
if ($LASTEXITCODE -eq 0 -and $policyRows.Count -eq 2 -and $policyRows[1] -match ',\s*"?([0-3])"?\s*$') {
    if ([int]$Matches[1] -band 2) { $policyStatus = 'enabled' }
    else { $policyStatus = 'disabled' }
}
$policyRows | Set-Content -LiteralPath (Join-Path $outDir 'audit-policy.csv') -Encoding UTF8

$python = @'
import json
import subprocess
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, sleep

sys.path.insert(0, str(Path.cwd() / "rules"))
from blocker import Blocker, Protection, WfpBackend, pid_program
from storage import BlockJournal, StorageReader

helper, sender, ip, port, pid, policy, output = sys.argv[1:]
output = Path(output)
pid, port = int(pid), int(port)
protected = pid_program(pid)
journal = BlockJournal(output / "monitor.db")

def verify(ok, message):
    if not ok:
        raise RuntimeError(message)

def probe(expected):
    code = subprocess.run([sender, ip, str(port)], timeout=8).returncode
    verify(code == expected, f"Controlled connection returned {code}, expected {expected}")

def filters():
    result = subprocess.run([helper, "list"], capture_output=True, encoding="utf-8", timeout=15)
    reply = json.loads(result.stdout)
    verify(result.returncode == 0 and reply["ok"], f"Could not enumerate WFP filters: {reply}")
    return {row["filter_key"]: row["filter_id"] for row in reply["filters"]}

class BatchTrial(WfpBackend):
    fail_second = False

    def install_batch(self, rules):
        if self.fail_second:
            missing = output / "P5bMissing.exe"
            verify(len(rules) == 2 and not missing.exists(), "Invalid transaction test inputs")
            rules = [rules[0], replace(rules[1], program=str(missing))]
        return super().install_batch(rules)

before = filters()
probe(0)
since = datetime.now(timezone.utc)
backend = BatchTrial(helper)
protection = Protection(programs=[protected], pids=[pid])
request = (sender, ip, ())
with Blocker(backend, protection, log=journal.record) as controller:
    def install(ttl=60):
        rule, = controller.install([request], ttl=ttl, remote_ports=[port], protocol=6)
        verify(len(controller.wfp_filters[rule.name]) == 2, "Expected IPv4 and mapped IPv6 filters")
        return rule

    install()
    probe(11)
    verify(controller.rollback_all() == 1 and filters() == before, "Revoke left WFP filters")
    probe(0)
    print("BLOCK_AND_REVOKE_OK")

    second = install()
    probe(11)
    process = backend.process
    verify(process is not None and process.poll() is None, "Dynamic manager exited before Kill")
    process.kill()
    process.wait(timeout=5)
    probe(0)  # First attempt after process exit, with no reconnection retry.
    verify(filters() == before, "Dynamic WFP filters survived Kill")
    controller.expire_due()
    verify(second.name not in controller.active, "Controller kept rules from the dead session")
    print("KILL_RECOVERY_OK")

    try:
        controller.install([(protected, ip, ())], remote_ports=[port], protocol=6)
    except ValueError as exc:
        verify("\u53d7\u4fdd\u62a4" in str(exc), "Unexpected protection rejection")
    else:
        raise RuntimeError("Protected program was accepted")
    verify(filters() == before and backend.process is None, "Protection test started WFP or left filters")
    print("MAIN_SESSION_PROTECTION_OK")

    backend.fail_second = True
    try:
        controller.install([request, request], remote_ports=[port], protocol=6)
    except OSError as exc:
        verify("Filter 3/4" in str(exc) and "P5bMissing.exe" in str(exc), f"Unexpected batch failure: {exc}")
    else:
        raise RuntimeError("Expected the second logical rule to fail inside the WFP transaction")
    finally:
        backend.fail_second = False
    verify(filters() == before and not backend.names(), "Failed native transaction left WFP filters")
    probe(0)
    print("TRANSACTION_ROLLBACK_OK")

    expiring = install(ttl=8)
    probe(11)
    deadline = monotonic() + 15
    while backend.names() and monotonic() < deadline:
        sleep(0.25)
    controller.expire_due()
    verify(expiring.name not in backend.names() and filters() == before, "TTL left WFP filters")
    probe(0)
    print("TTL_OK")

    rows = StorageReader(journal.path).block_logs(limit=1000)
    known = {}
    for row in rows:  # Newest first. Prefer removal records with a closed time window.
        for item in json.loads(row["wfp_filters_json"] or "[]"):
            known.setdefault(item["filter_key"], item)
    status = {"failure_auditing": policy, "status": "no_match", "matches": []}
    deadline = monotonic() + (8 if policy == "enabled" else 0)
    try:
        while True:
            reply = backend.audit(list(known.values()), since)
            status.update(scanned=reply["scanned"], matches=reply["matches"])
            if status["matches"]:
                status["status"] = "matched"
                controller.collect_audit()
                break
            if monotonic() >= deadline:
                break
            sleep(0.5)
    except OSError as exc:
        status.update(status="unavailable", error=str(exc))
    (output / "audit-5157.json").write_text(json.dumps(status, indent=2), encoding="utf-8")
    verify(policy != "enabled" or status["status"] == "matched", "5157 auditing enabled but no match was verified")
    print(f"5157 {status['status']} (failure auditing: {policy})")

verify(pid_program(pid) == protected, "Protected process exited or changed during acceptance")
verify(filters() == before, "WFP filter inventory changed after the dynamic session closed")
'@

$payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($python))
$pythonArgs = @('-3', '-B', '-c', "exec(__import__('base64').b64decode('$payload'))",
    $WfpBlockerPath, $sender, $TargetIp.IPAddressToString, $TargetPort, $ProtectedPid, $policyStatus, $outDir)
Push-Location -LiteralPath $root
try {
    & py.exe @pythonArgs
    if ($LASTEXITCODE -ne 0) { throw "P5b acceptance failed (exit $LASTEXITCODE). Evidence: $outDir" }
}
finally { Pop-Location }
Write-Host "P5B_OK $outDir"
