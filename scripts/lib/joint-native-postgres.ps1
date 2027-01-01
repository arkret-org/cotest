# A run owns database names, never the caller's PostgreSQL cluster or service.
$script:jointNativePostgresDatabases = @{}

function Invoke-JointPostgresSql {
    param([string]$Psql, [string]$Url, [string]$Sql)
    $output = Invoke-NativeCapture -FilePath $Psql -Arguments @('--dbname', $Url, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-c', $Sql)
    if ($LASTEXITCODE -ne 0) { throw "Native PostgreSQL command failed: $($output -join "`n")" }
    return $output
}

function Assert-JointPostgresCapacity {
    param([string]$AdminUrl, [string]$ToolsDirectory, [int]$Instances, [bool]$NativeApi)
    $psql = if ($ToolsDirectory) { Join-Path $ToolsDirectory $(if ($IsWindows) { 'psql.exe' } else { 'psql' }) } else { (Get-Command psql -ErrorAction Stop).Source }
    # Count idle sessions too. Do not rely on the runner's superuser privileges.
    $sql = @'
SELECT current_setting('max_connections')::int
     - current_setting('superuser_reserved_connections')::int
     - coalesce(current_setting('reserved_connections', true)::int, 0)
     - count(*)
FROM pg_stat_activity
WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()
'@
    $available = [int]::Parse(((Invoke-JointPostgresSql $psql $AdminUrl $sql) -join '').Trim())
    # Allow three extra Coland/Coauth pairs for isolated API cases, plus
    # short-lived administrative, migration and white-box clients.
    $isolated = if ($NativeApi) { 6 } else { 0 }
    $required = 4 * ($Instances + $isolated) + 8
    Write-Host "Joint PostgreSQL connection budget: $required required, $available free ordinary slots"
    if ($available -lt $required) {
        throw "Insufficient PostgreSQL capacity for joint-full ($available free, $required required). Run fewer concurrent stacks or use a dedicated test cluster."
    }
}

function New-JointNativePostgresDatabase {
    param([string]$AdminUrl, [string]$ToolsDirectory, [string]$NamePrefix, [Parameter(Mandatory=$true)][string]$ExpectedDataDirectory)
    $admin = [Uri]$AdminUrl
    if ($admin.Scheme -notin @('postgres', 'postgresql') -or $admin.AbsolutePath.Trim('/') -notin @('postgres', 'template1')) {
        throw 'Native PostgreSQL requires an explicit administrative database URL'
    }
    $suffix = if ($IsWindows) { '.exe' } else { '' }
    $psql = if ($ToolsDirectory) { Join-Path $ToolsDirectory "psql$suffix" } else { (Get-Command psql -ErrorAction Stop).Source }
    $dump = if ($ToolsDirectory) { Join-Path $ToolsDirectory "pg_dump$suffix" } else { (Get-Command pg_dump -ErrorAction Stop).Source }
    foreach ($tool in @($psql, $dump)) { if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw "Missing PostgreSQL tool: $tool" } }
    $actualDirectory = ((Invoke-JointPostgresSql $psql $AdminUrl 'SHOW data_directory') -join '').Trim().Replace('\','/').TrimEnd('/')
    $expectedDirectory = $ExpectedDataDirectory.Trim().Replace('\','/').TrimEnd('/')
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if (-not [string]::Equals($actualDirectory,$expectedDirectory,$comparison)) { throw 'Native PostgreSQL data directory does not match the explicitly approved cluster' }
    $prefix = ($NamePrefix.ToLowerInvariant() -replace '[^a-z0-9_]', '_')
    if ($prefix.Length -gt 30) { $prefix = $prefix.Substring(0,30) }
    $database = 'cotest_' + $prefix + '_' + [Guid]::NewGuid().ToString('N').Substring(0,16)
    if ($database -notmatch '^cotest_[a-z0-9_]{1,55}$') { throw 'Invalid generated isolated database name' }
    $handle = "native-postgres:$database"
    $url = [UriBuilder]::new($AdminUrl)
    $url.Path = $database
    $url.Fragment = ''
    $url.Query = ($url.Query.TrimStart('?') + '&connect_timeout=5').TrimStart('&')
    $adminConnection = [UriBuilder]::new($AdminUrl)
    $adminConnection.Query = ($adminConnection.Query.TrimStart('?') + '&connect_timeout=5').TrimStart('&')
    $record = [pscustomobject]@{
        Database = $database; AdminUrl = $adminConnection.Uri.AbsoluteUri; Url = $url.Uri.AbsoluteUri
        Psql = $psql; PgDump = $dump; Active = $false
    }
    Invoke-JointPostgresSql $psql $record.AdminUrl "CREATE DATABASE `"$database`"" | Out-Null
    $record.Active = $true
    $script:jointNativePostgresDatabases.Add($handle, $record)
    try {
        $actual = (Invoke-JointPostgresSql $psql $record.Url 'SELECT current_database()') -join ''
        if ($actual.Trim() -cne $database) { throw 'Native PostgreSQL connected to another database' }
    } catch {
        Remove-JointNativePostgresDatabase $handle
        throw
    }
    return [pscustomobject]@{ ContainerName=$handle; Runtime='native'; DatabaseName=$database; HostPort=$admin.Port; Url=$record.Url }
}

function Test-JointNativePostgresHandle {
    param([string]$Name)
    if ($script:jointNativePostgresDatabases.ContainsKey($Name)) { return $true }
    if ($Name.StartsWith('native-postgres:',[StringComparison]::Ordinal)) { throw 'Unknown native PostgreSQL ownership handle' }
    return $false
}

# Cleanup commands have no useful stdout. Drain both pipes without retaining
# connection diagnostics or allowing a child process to block the runner.
function Invoke-JointPostgresCleanupTool {
    param([string]$Tool, [string[]]$Arguments, [int]$TimeoutMilliseconds)
    $start = [Diagnostics.ProcessStartInfo]::new($Tool)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'PostgreSQL cleanup tool could not start' }
        $stdout = $process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
        $stderr = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        if (-not $process.WaitForExit($TimeoutMilliseconds)) {
            $process.Kill($true)
            $null = $process.WaitForExit(10000)
            throw [TimeoutException]::new('PostgreSQL cleanup timed out')
        }
        if ($process.ExitCode -ne 0 -or -not $stdout.Wait(5000) -or -not $stderr.Wait(5000)) {
            throw 'PostgreSQL cleanup tool failed'
        }
    } finally {
        $process.Dispose()
    }
}

function Remove-JointNativePostgresDatabase {
    param([string]$Name)
    if (-not (Test-JointNativePostgresHandle $Name)) { throw 'Not a native PostgreSQL ownership handle' }
    $record = $script:jointNativePostgresDatabases[$Name]
    if (-not $record.Active) { return }
    # Only a successful CREATE from this run can populate this ownership table.
    Invoke-JointPostgresCleanupTool -Tool $record.Psql -TimeoutMilliseconds 60000 -Arguments @(
        '--dbname', $record.AdminUrl, '-X', '--no-password', '-v', 'ON_ERROR_STOP=1',
        '-c', "DROP DATABASE `"$($record.Database)`" WITH (FORCE)"
    )
    $record.Active = $false
}

function Export-JointNativePostgresDump {
    param([string]$Name, [string]$OutputPath)
    if (-not (Test-JointNativePostgresHandle $Name)) { throw 'Not a native PostgreSQL ownership handle' }
    $record = $script:jointNativePostgresDatabases[$Name]
    if (-not $record.Active) { Write-Warning 'Native PostgreSQL database was removed before its durable-store scan'; return $null }
    $parent = Split-Path -Parent $OutputPath
    if ($parent) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    try {
        Invoke-JointPostgresCleanupTool -Tool $record.PgDump -TimeoutMilliseconds 300000 -Arguments @(
            '--dbname', $record.Url, '--no-password', '--column-inserts', '--no-owner', '--no-privileges', '--file', $OutputPath
        )
        if (-not (Test-Path -LiteralPath $OutputPath -PathType Leaf) -or (Get-Item -LiteralPath $OutputPath).Length -eq 0) {
            throw 'missing or incomplete durable store'
        }
        return $OutputPath
    } catch [TimeoutException] {
        Write-Warning "Native PostgreSQL dump timed out for $Name"
        return $null
    } catch {
        # Never echo process arguments or PostgreSQL diagnostics with connection secrets.
        Write-Warning "Native PostgreSQL dump failed for $Name; durable-store scan is incomplete"
        return $null
    }
}
