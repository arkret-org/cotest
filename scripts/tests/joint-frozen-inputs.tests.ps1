$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../lib/build-freshness.ps1')
. (Join-Path $PSScriptRoot '../lib/joint-frozen-inputs.ps1')
. (Join-Path $PSScriptRoot '../lib/joint-service-launch.ps1')

$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path (Join-Path $PSScriptRoot '../run-joint-e2e.ps1')), [ref]$null, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
foreach ($name in 'Open-ExclusiveRunnerLock', 'Wait-HttpReady', 'Test-JointLoopbackUrl') {
    $definition = $ast.Find({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    Invoke-Expression $definition.Extent.Text
}
function Assert-Rejected([scriptblock]$Action, [string]$Reason) {
    try { & $Action } catch {
        if ($_.Exception.Message -notmatch $Reason) { throw }
        return
    }
    throw "Missing rejection: $Reason"
}
$base = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../artifacts/runner-self-test'))
$root = Join-Path $base ([guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
$handles = [Collections.Generic.List[IDisposable]]::new()
try {
    $lock = Join-Path $root 'runner.lock'
    (Open-ExclusiveRunnerLock $lock).Dispose()
    foreach ($i in 1..2) { $handles.Add([IO.File]::Open($lock, 'Open', 'Read', 'Read')) }
    Assert-Rejected { Open-ExclusiveRunnerLock $lock } 'another joint-e2e runner'
    $script:simulateBusyPorts = $true
    function Test-TcpPortExcluded($Port) { return $script:simulateBusyPorts -and $Port -lt 20100 }
    function Test-TcpPortBindable($Port) {
        if (Test-TcpPortExcluded $Port) { throw 'Probed an excluded port' }
        return -not $script:simulateBusyPorts -or $Port -ge 20105
    }
    $busy = Open-JointPortBlock $root 20000 20255
    if ($busy.Start -ne 20128) { throw 'Port lease must skip blocks with insufficient usable ports' }
    $busy.Handle.Dispose()
    $script:simulateBusyPorts = $false
    $first = Open-JointPortBlock $root 20000 20255
    $handles.Add($first.Handle)
    $second = Open-JointPortBlock $root 20000 20255
    $handles.Add($second.Handle)
    if ($first.End -ge $second.Start) { throw 'Overlapping TCP leases' }
    Assert-Rejected { Open-JointPortBlock $root 20000 20255 } 'No free'
    $first.Handle.Dispose()
    $next = Open-JointPortBlock $root 20000 20255
    $handles.Add($next.Handle)
    if ($first.Start -ne $next.Start) { throw 'Port block was not released' }

    $snapshot = [pscustomobject]@{ Unknown = @(); States = @([pscustomobject]@{
        RepositoryRoot = $root; Head = 'a'; SourceSha256 = 'source'; DirtySha256 = 'dirty'
    }) }
    $web = Join-Path $root 'bundle'
    $null = New-Item -ItemType Directory -Path $web
    $index = Join-Path $web 'index.html'
    $binary = Join-Path $root 'tool'
    $tests = Join-Path $root 'tests.json'
    $manifest = Join-Path $root 'joint-inputs.json'
    foreach ($file in $binary, $index, $tests) { Set-Content -LiteralPath $file -Value 'original' }
    $binaries = [ordered]@{ tool = $binary }
    $bundles = [ordered]@{ web = @{ArtifactRoot = $web; ArtifactPath = $index} }
    function Read-FixtureIdentity { Get-JointFrozenIdentity $snapshot $binaries $bundles $root }
    $digest = Confirm-JointFrozenIdentity $manifest (Read-FixtureIdentity) -Publish
    if ($digest -cne (Get-JointFrozenHash $manifest)) { throw 'Frozen hash mismatch' }
    foreach ($file in $binary, $index, $tests) {
        Set-Content -LiteralPath $file -Value 'changed'
        Assert-Rejected { Confirm-JointFrozenIdentity $manifest (Read-FixtureIdentity) } 'contents changed'
        Set-Content -LiteralPath $file -Value 'original'
    }
    $snapshot.States[0].DirtySha256 = 'other'
    Assert-Rejected { Confirm-JointFrozenIdentity $manifest (Read-FixtureIdentity) } 'contents changed'
    $snapshot.Unknown = @('unknown')
    Assert-Rejected { Read-FixtureIdentity } 'Incomplete'

    $service = [pscustomobject]@{ Kind = 'process'; Name = 'probe'; Process = [pscustomobject]@{HasExited = $false}; Stderr = $binary }
    function Invoke-WebRequest {
        $script:requests++
        if ($script:requests -eq 1) { throw 'transient 404' }
        return [pscustomobject]@{ StatusCode = 200 }
    }
    $script:requests = 0
    Wait-HttpReady 'http://localhost/health' 5 $service
    if ($script:requests -ne 2) { throw 'Transient recovery was not exercised' }
    Add-Content -LiteralPath $binary -Value "thread 'worker' panicked at fixture.rs:1"
    Assert-Rejected { Wait-HttpReady 'http://localhost/health' 5 $service } 'panicked before readiness.*:2'
    $service.Process.HasExited = $true
    Assert-Rejected { Wait-HttpReady 'http://localhost/health' 5 $service } 'exited before readiness'
    if ($script:requests -ne 2) { throw 'Terminal failures continued polling' }
    Write-Host 'PASS frozen input integrity, reader locks, TCP isolation and readiness failures'
} finally {
    foreach ($handle in $handles) { $handle.Dispose() }
}
