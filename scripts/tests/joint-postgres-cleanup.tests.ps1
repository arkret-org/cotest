$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../lib/joint-native-postgres.ps1')

# Exercise the actual child process boundary without a cluster or credentials.
$tool = (Get-Process -Id $PID).Path
function Invoke-CleanupFixture([string]$Command, [int]$Timeout = 30000) {
    Invoke-JointPostgresCleanupTool -Tool $tool -Arguments @('-NoProfile', '-NonInteractive', '-Command', $Command) -TimeoutMilliseconds $Timeout
}
$output = Invoke-CleanupFixture '[Console]::Out.Write("a" * 131072); [Console]::Error.Write("b" * 131072)'
if ($null -ne $output) { throw 'Cleanup leaked child output' }
try {
    Invoke-CleanupFixture '[Console]::Error.Write("private-diagnostic"); exit 9'
    throw 'Non-zero exit passed cleanup'
} catch {
    if ($_.Exception.Message -cne 'PostgreSQL cleanup tool failed') { throw }
}
try {
    Invoke-CleanupFixture 'Start-Sleep -Seconds 30' 100
    throw 'Stalled child passed cleanup'
} catch [TimeoutException] {}

# A failed DROP retains ownership for cleanup. A successful one is idempotent.
$name = 'native-postgres:cotest_fixture'
$record = [pscustomobject]@{ Active=$true; Database='cotest_fixture'; Psql='psql'; AdminUrl='fixture' }
$script:jointNativePostgresDatabases.Add($name, $record)
$script:attempts = 0
function Invoke-JointPostgresCleanupTool($Tool, $Arguments, $TimeoutMilliseconds) {
    if ($Tool -ne 'psql' -or $Arguments[-1] -cne 'DROP DATABASE "cotest_fixture" WITH (FORCE)' -or $TimeoutMilliseconds -le 0) {
        throw 'Unexpected cleanup command'
    }
    if (++$script:attempts -eq 1) { throw [TimeoutException]::new() }
}
try {
    Remove-JointNativePostgresDatabase $name
    throw 'Failed DROP passed cleanup'
} catch [TimeoutException] {}
if (-not $record.Active) { throw 'Lost ownership after failed DROP' }
Remove-JointNativePostgresDatabase $name
Remove-JointNativePostgresDatabase $name
if ($record.Active -or $script:attempts -ne 2) { throw 'Repeated DROP for removed database' }
Write-Host 'PASS bounded PostgreSQL cleanup and retained ownership'
