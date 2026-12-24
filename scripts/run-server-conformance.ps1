[CmdletBinding()]
param(
    [ValidateSet("process", "docker")]
    [string]$Runtime = "process",
    [string]$SutManifest,
    [string]$SutImage = "cotest-coland:latest",
    [string]$OutputRoot,
    [string]$CargoTestPackage,
    [string]$CargoTestTarget,
    [string]$CargoTestFilter,
    [ValidateSet("all", "fast-smoke", "compose", "release-gate", "services-live", "full-nightly", "inkson-client-live", "joint", "multi-server")]
    [string]$Profile = "all",
    [string]$ProfileConfigPath,
    [switch]$PlanOnly,
    [switch]$ValidateProfile,
    [string[]]$RequiredCoverageProfiles = @(),
    [string]$CoverageBaselinePath,
    [ValidateSet("promised", "verified")]
    [string]$CoverageMode = "verified",
    [switch]$FailOnCoverageRegression,
    [switch]$AllowSecretLeaks,
    [switch]$BuildImage,
    [string[]]$DockerCacheFrom = @(),
    [string]$DockerCacheTo,
    [switch]$DockerPull,
    [switch]$DockerNoCache,
    [switch]$SkipJointSmokeGate,
    # Forward the selected native topology to the mandatory joint child.
    [ValidateSet("localhost")]
    [string]$DnsSuffix = "localhost",
    [string]$PostgresAdminUrl,
    [string]$PostgresToolsDirectory,
    [string]$PostgresDataDirectory,
    # How many timestamped run directories to keep under <OutputRoot>/runs.
    # 0 disables pruning.
    [int]$KeepRuns = 20
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

. (Join-Path $PSScriptRoot "lib\artifacts.ps1")
. (Join-Path $PSScriptRoot "lib\conformance-prerequisites.ps1")

function Repair-ProcessPathEnvironment {
    # PATH is case-sensitive on Unix. Only Windows child-process setup needs
    # duplicate PATH/Path normalization; renaming it on Unix hides cargo.
    if (-not $IsWindows) {
        return
    }
    $pathValue = [Environment]::GetEnvironmentVariable("Path", "Process")
    if (-not $pathValue) {
        $pathValue = [Environment]::GetEnvironmentVariable("PATH", "Process")
    }
    if (-not $pathValue) {
        return
    }

    # Some Windows sandbox launchers inject both PATH and Path. PowerShell's
    # process environment is case-sensitive enough to preserve both, while
    # Start-Process builds a case-insensitive dictionary and then fails with
    # "Item has already been added". Collapse the process-local environment
    # to the canonical Windows Path spelling before any child process starts.
    [Environment]::SetEnvironmentVariable("PATH", $null, "Process")
    [Environment]::SetEnvironmentVariable("Path", $pathValue, "Process")
}

Repair-ProcessPathEnvironment

function Add-RawLogLine {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowNull()][string]$Value = ""
    )

    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        try {
            Add-Content -LiteralPath $Path -Value $Value -Encoding UTF8
            return
        }
        catch [System.IO.IOException] {
            Start-Sleep -Milliseconds (50 * ($attempt + 1))
        }
    }
    Add-Content -LiteralPath $Path -Value $Value -Encoding UTF8
}

function Test-DockerImagePresent {
    param([Parameter(Mandatory = $true)][string]$ImageTag)

    & docker image inspect $ImageTag *> $null
    return $LASTEXITCODE -eq 0
}

function Get-FreeTcpPort {
    $listener = [System.Net.Sockets.TcpListener]::new(
        [System.Net.IPAddress]::Loopback,
        0
    )
    $listener.Start()
    try {
        return ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    }
    finally {
        $listener.Stop()
    }
}

# coland's `TestDatabase::lease()` reads `COLAND_TEST_DATABASE_URL`, then
# `DATABASE_URL`. It never reads `COTEST_COLAND_DATABASE_URL`, which only names
# the store the harness hands to a spawned SUT. Tests that link the storage
# adapter in-process therefore saw no database at all and panicked with
# "no test database is configured", so a clean shell could not reach a green
# `-Profile all` run without an undocumented variable set by hand.
#
# Leases are taken as sibling `<database>_slotNN` databases created through the
# configured URL, so pointing them at the conformance store cannot touch the
# database the SUT itself migrates.
#
# Returns the value to publish, or $null when the caller already aimed the
# suite somewhere and that choice must win.
function Resolve-ColandTestDatabaseUrl {
    param(
        [AllowNull()][string]$ConformanceDatabaseUrl,
        [AllowNull()][string]$ExistingColandTestDatabaseUrl,
        [AllowNull()][string]$ExistingDatabaseUrl
    )

    if (-not [string]::IsNullOrWhiteSpace($ExistingColandTestDatabaseUrl)) {
        return $null
    }
    if (-not [string]::IsNullOrWhiteSpace($ExistingDatabaseUrl)) {
        return $null
    }
    if ([string]::IsNullOrWhiteSpace($ConformanceDatabaseUrl)) {
        return $null
    }
    return $ConformanceDatabaseUrl
}

function Start-CotestTestPostgres {
    param(
        [string]$Image = "postgres:16-alpine",
        [int]$TimeoutSeconds = 120
    )

    $null = Get-Command docker -ErrorAction Stop
    $port = Get-FreeTcpPort
    $containerName = "cotest-conformance-$PID-pg"
    $runOutput = @(
        & docker run --rm -d --name $containerName `
            --shm-size 1g `
            -e "POSTGRES_USER=arkret" `
            -e "POSTGRES_PASSWORD=arkret" `
            -e "POSTGRES_DB=arkret" `
            -p "127.0.0.1:$port`:5432" `
            $Image postgres -c max_locks_per_transaction=1024 2>&1
    )
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to start conformance PostgreSQL container: $($runOutput -join [Environment]::NewLine)"
    }

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $lastError = "container did not report ready"
    while ((Get-Date) -lt $deadline) {
        $readyOutput = @(
            & docker exec $containerName pg_isready -U arkret -d arkret 2>&1
        )
        if ($LASTEXITCODE -eq 0) {
            $tcp = [System.Net.Sockets.TcpClient]::new()
            try {
                $connect = $tcp.ConnectAsync("127.0.0.1", $port)
                if ($connect.Wait(1000) -and $tcp.Connected) {
                    return [pscustomobject]@{
                        ContainerName = $containerName
                        Url = "postgresql://arkret:arkret@127.0.0.1:$port/arkret"
                    }
                }
            }
            catch {
                $lastError = $_.Exception.Message
            }
            finally {
                $tcp.Dispose()
            }
        }
        else {
            $lastError = $readyOutput -join [Environment]::NewLine
        }
        Start-Sleep -Milliseconds 500
    }

    & docker rm -f $containerName 2>$null | Out-Null
    throw "Timed out waiting for conformance PostgreSQL container $containerName. Last error: $lastError"
}

function Stop-CotestTestPostgres {
    param([Parameter(Mandatory = $true)][string]$ContainerName)
    & docker rm -f $ContainerName 2>$null | Out-Null
}

function Invoke-JointSmokeGate {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [Parameter(Mandatory = $true)][string]$RunDir,
        [Parameter(Mandatory = $true)][string]$RawLog,
        [string]$OutputName = "joint-smoke",
        [ValidateSet("joint-smoke", "joint-full")][string]$RunProfile = "joint-smoke",
        [string]$PlaywrightProject = "chromium",
        [bool]$StartCoauth = $true,
        [ValidateRange(1, 32)][int]$ServerCount = 1,
        [bool]$StartMocks = $false,
        [bool]$StartSavfox = $false,
        [string]$DnsSuffix = "localhost",
        [string]$PostgresAdminUrl,
        [string]$PostgresToolsDirectory,
        [string]$PostgresDataDirectory,
        [string]$Grep,
        [ValidateSet("process", "docker")][string]$ColandRuntime = "process",
        [string]$ColandImage = "cotest-coland:latest",
        [bool]$BuildColandImage = $false,
        [string[]]$DockerCacheFrom = @(),
        [string]$DockerCacheTo,
        [bool]$DockerPull = $false,
        [bool]$DockerNoCache = $false
    )

    $jointScript = Join-Path $RepoRoot "scripts\run-joint-e2e.ps1"
    # Joint outputs land directly inside this cotest run's directory;
    # -JointDir keeps the child from nesting its own runs/latest tree there.
    $jointOutputRoot = Join-Path $RunDir $OutputName
    $psExe = (Get-Process -Id $PID).Path
    $args = @(
        "-NoProfile",
        "-File", $jointScript,
        "-JointDir", $jointOutputRoot
    )
    if ($StartCoauth) {
        $args += "-StartCoauth"
    }
    $args += @("-ServerCount", "$ServerCount")
    if ($StartMocks) {
        $args += "-StartMocks"
    }
    if ($StartSavfox) {
        $args += "-StartSavfox"
    }
    if ($ColandRuntime -eq "docker") {
        $args += @("-ColandRuntime", "docker", "-ColandImage", $ColandImage)
        if ($BuildColandImage) {
            $args += "-BuildColandImage"
        }
        if ($DockerCacheFrom.Count -gt 0) {
            $args += "-DockerCacheFrom"
            $args += $DockerCacheFrom
        }
        if ($DockerCacheTo) {
            $args += @("-DockerCacheTo", $DockerCacheTo)
        }
        if ($DockerPull) {
            $args += "-DockerPull"
        }
        if ($DockerNoCache) {
            $args += "-DockerNoCache"
        }
    }
    $args += @(
        "-RunProfile", $RunProfile,
        "-PlaywrightProject", $PlaywrightProject
    )
    $args += @("-DnsSuffix", $DnsSuffix)
    if ($PostgresAdminUrl) {
        $args += @("-PostgresAdminUrl", $PostgresAdminUrl)
        if ($PostgresToolsDirectory) {
            $args += @("-PostgresToolsDirectory", $PostgresToolsDirectory)
        }
        if ($PostgresDataDirectory) {
            $args += @("-PostgresDataDirectory", $PostgresDataDirectory)
        }
    }
    if ($Grep) {
        $args += @("-Grep", $Grep)
    }
    Add-RawLogLine -Path $RawLog -Value ""
    Add-RawLogLine -Path $RawLog -Value "=== $OutputName $RunProfile ==="
    $startedAt = Get-Date
    $childLabel = ($OutputName -replace '[^A-Za-z0-9_.-]', '_')
    $childStdout = Join-Path $RunDir "$childLabel.stdout.log"
    $childStderr = Join-Path $RunDir "$childLabel.stderr.log"
    $nativeJointArguments = (($args | ForEach-Object {
                ConvertTo-NativeCommandLineArgument -Argument $_
            }) -join ' ')
    $process = Start-Process `
        -FilePath $psExe `
        -ArgumentList $nativeJointArguments `
        -NoNewWindow `
        -Wait `
        -PassThru `
        -RedirectStandardOutput $childStdout `
        -RedirectStandardError $childStderr
    $exitCode = $process.ExitCode
    foreach ($path in @($childStdout, $childStderr)) {
        if (Test-Path $path) {
            foreach ($line in Get-Content -LiteralPath $path) {
                Add-RawLogLine -Path $RawLog -Value $line
            }
        }
    }
    $finishedAt = Get-Date

    $summaryJson = $null
    $summaryMd = $null
    $summaryCandidate = Join-Path $jointOutputRoot "summary.json"
    if (Test-Path $summaryCandidate) {
        $summaryJson = $summaryCandidate
        $summaryMd = Join-Path $jointOutputRoot "summary.md"
    }

    [pscustomobject]@{
        generated_at     = $finishedAt.ToString("o")
        started_at       = $startedAt.ToString("o")
        status           = if ($exitCode -eq 0) { "passed" } else { "failed" }
        exit_code        = $exitCode
        output_root      = $jointOutputRoot
        summary_json     = $summaryJson
        summary_markdown = $summaryMd
    }
}

function Get-CiProfileConfig {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [AllowNull()][string]$ConfigPath
    )

    $resolvedConfigPath = if ($ConfigPath) { $ConfigPath } else { Join-Path $RepoRoot "config\ci-profiles.json" }
    if (-not (Test-Path -LiteralPath $resolvedConfigPath)) {
        throw "CI profile config not found: $resolvedConfigPath"
    }
    return Get-Content -LiteralPath $resolvedConfigPath -Raw | ConvertFrom-Json
}

function Get-CiProfile {
    param(
        [Parameter(Mandatory = $true)]$Config,
        [Parameter(Mandatory = $true)][string]$ProfileId
    )

    $profile = @($Config.profiles | Where-Object { $_.profile_id -eq $ProfileId }) | Select-Object -First 1
    if (-not $profile) {
        throw "Unknown CI profile '$ProfileId'"
    }
    return $profile
}

function Get-ActiveQuarantineEntries {
    param(
        [Parameter(Mandatory = $true)]$Config,
        [string[]]$ExcludedLabels = @()
    )

    $entries = @()
    foreach ($entry in @($Config.quarantined_tests)) {
        $labels = @($entry.labels)
        if ($labels.Count -eq 0 -and $entry.label) {
            $labels = @($entry.label)
        }
        $matchesExcludedLabel = $false
        foreach ($label in $labels) {
            if ($ExcludedLabels -contains $label) {
                $matchesExcludedLabel = $true
                break
            }
        }
        if ($matchesExcludedLabel) {
            $entries += $entry
        }
    }
    return $entries
}

function Get-ProfileCargoTests {
    param([Parameter(Mandatory = $true)]$Profile)

    if ($Profile.PSObject.Properties.Name -notcontains "cargo_tests") {
        return @()
    }
    return @($Profile.cargo_tests)
}

function Get-CargoMetadataTestTargets {
    param([Parameter(Mandatory = $true)][string]$RepoRoot)
    Push-Location $RepoRoot
    try {
        $metadataOutput = & cargo metadata --locked --no-deps --format-version 1
        if ($LASTEXITCODE -ne 0) { throw "cargo metadata failed with exit code $LASTEXITCODE" }
    } finally { Pop-Location }
    $metadata = ($metadataOutput -join [Environment]::NewLine) | ConvertFrom-Json
    $targets = @(
        foreach ($package in @($metadata.packages | Where-Object { $_.name -in @("cotest", "cotest-inkson-client-tests", "cotest-push-rule-core-runner") })) {
            foreach ($target in @($package.targets | Where-Object { $_.kind -contains "test" })) {
                [pscustomobject]@{ package = [string]$package.name; target = [string]$target.name }
            }
        }
    )
    foreach ($required in @("cotest", "cotest-inkson-client-tests", "cotest-push-rule-core-runner")) {
        if (@($targets | Where-Object { $_.package -eq $required }).Count -eq 0) {
            throw "Required test package '$required' is absent or has no integration targets"
        }
    }
    foreach ($expected in @("account_blocklist_production_live", "calendar_rsvp_convergence", "conformance_vectors", "invite_frozen_prestate_live", "kanban_identity_boundary", "productivity_contracts", "snapshot_head_disclosure", "websocket_live")) {
        if (@($targets | Where-Object { $_.package -eq "cotest-inkson-client-tests" -and $_.target -eq $expected }).Count -ne 1) { throw "Required client test target missing: $expected" }
    }
    return @($targets | Sort-Object package, target -Unique)
}

# Cargo discovers `.cargo/config.toml` by walking up from the *current*
# directory, not from `--manifest-path`, and `build.target-dir` there decides
# where artifacts land. Running from outside the manifest's own tree would
# therefore report a target directory the build never uses, so pin the location
# for the duration of the query.
function Get-CargoTargetDirectory {
    param([Parameter(Mandatory = $true)][string]$ManifestPath)

    $manifestDirectory = Split-Path -Parent ([System.IO.Path]::GetFullPath($ManifestPath))
    Push-Location -LiteralPath $manifestDirectory
    try {
        $metadataOutput = & cargo metadata --locked --no-deps --format-version 1 --manifest-path $ManifestPath
        $metadataExitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    if ($metadataExitCode -ne 0) {
        throw "cargo metadata failed for $ManifestPath with exit code $metadataExitCode"
    }
    $metadata = ($metadataOutput -join [Environment]::NewLine) | ConvertFrom-Json
    if (-not $metadata.target_directory) {
        throw "cargo metadata did not return a target directory for $ManifestPath"
    }
    return [System.IO.Path]::GetFullPath([string]$metadata.target_directory)
}

function Assert-CargoTestConfiguration {
    param(
        [Parameter(Mandatory = $true)]$Config,
        [Parameter(Mandatory = $true)][object[]]$KnownTargets
    )

    $knownTargetSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($target in $KnownTargets) {
        $null = $knownTargetSet.Add("$($target.package)`0$($target.target)")
    }

    $profileIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($profile in @($Config.profiles)) {
        if (-not $profile.profile_id -or -not $profileIds.Add([string]$profile.profile_id)) {
            throw "CI profile ids must be non-empty and unique"
        }
        if ($profile.PSObject.Properties.Name -contains "cargo_filters") {
            throw "CI profile '$($profile.profile_id)' uses removed cargo_filters; migrate it to cargo_tests"
        }

        $tests = @(Get-ProfileCargoTests -Profile $profile)
        if ([bool]$profile.include_all_tests) {
            if ($tests.Count -gt 0) {
                throw "CI profile '$($profile.profile_id)' cannot combine include_all_tests with cargo_tests"
            }
            continue
        }
        if ($tests.Count -eq 0) {
            throw "CI profile '$($profile.profile_id)' must declare at least one cargo_tests entry"
        }

        $selectionKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($test in $tests) {
            $package = if ($test.PSObject.Properties.Name -contains "package") { [string]$test.package } else { "cotest" }
            $target = [string]$test.target
            $filter = [string]$test.filter
            if ([string]::IsNullOrWhiteSpace($target) -or [string]::IsNullOrWhiteSpace($filter)) {
                throw "CI profile '$($profile.profile_id)' cargo_tests entries require non-empty target and filter"
            }
            if (-not $knownTargetSet.Contains("$package`0$target")) {
                throw "CI profile '$($profile.profile_id)' references unknown cargo test target '$target'"
            }
            $key = "$package`0$target`0$filter"
            if (-not $selectionKeys.Add($key)) {
                throw "CI profile '$($profile.profile_id)' contains duplicate cargo test selection '$target::$filter'"
            }
        }
    }

    $quarantineKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in @($Config.quarantined_tests)) {
        $package = if ($entry.PSObject.Properties.Name -contains "package") { [string]$entry.package } else { "cotest" }
        $target = [string]$entry.test_target
        $filter = [string]$entry.test_filter
        if ([string]::IsNullOrWhiteSpace($target) -or [string]::IsNullOrWhiteSpace($filter)) {
            throw "Quarantined tests require non-empty test_target and test_filter"
        }
        if (-not $knownTargetSet.Contains("$package`0$target")) {
            throw "Quarantined test references unknown cargo test target '$target'"
        }
        $key = "$package`0$target`0$filter"
        if (-not $quarantineKeys.Add($key)) {
            throw "Duplicate quarantined test selection '$target::$filter'"
        }
    }
}

function Get-CargoTestInvocations {
    param(
        [Parameter(Mandatory = $true)]$Profile,
        [Parameter(Mandatory = $true)]$QuarantineEntries,
        [Parameter(Mandatory = $true)][object[]]$KnownTargets,
        [AllowNull()][string]$CargoTestPackage,
        [AllowNull()][string]$CargoTestTarget,
        [AllowNull()][string]$CargoTestFilter
    )
    $packages = @("cotest", "cotest-inkson-client-tests", "cotest-push-rule-core-runner")
    if ($CargoTestPackage -and $CargoTestPackage -notin $packages) { throw "Unknown cargo test package '$CargoTestPackage'" }
    if ($CargoTestTarget) {
        $matches = @($KnownTargets | Where-Object { $_.target -eq $CargoTestTarget -and (-not $CargoTestPackage -or $_.package -eq $CargoTestPackage) })
        if ($matches.Count -ne 1) { throw "Cargo test target '$CargoTestTarget' has $($matches.Count) package matches; select -CargoTestPackage explicitly" }
        $CargoTestPackage = $matches[0].package
    }
    if ($CargoTestPackage) { $packages = @($CargoTestPackage) }
    $invocations = New-Object System.Collections.Generic.List[object]
    if ($CargoTestPackage -or $CargoTestTarget -or $CargoTestFilter -or $Profile.include_all_tests) {
        foreach ($package in $packages) {
            $mode = if ($CargoTestTarget -and $CargoTestFilter) { "target-filter" } elseif ($CargoTestTarget) { "target-all" } elseif ($CargoTestFilter) { "broad-scan" } else { "all-tests" }
            $skips = @($QuarantineEntries | Where-Object { -not ($_.PSObject.Properties.Name -contains "package") -and $package -eq "cotest" -or ($_.PSObject.Properties.Name -contains "package") -and $_.package -eq $package } | ForEach-Object { $_.test_filter })
            $invocations.Add([pscustomobject]@{
                package = $package; label = "$package/$mode/$CargoTestTarget/$CargoTestFilter";
                target = if ($CargoTestTarget) { $CargoTestTarget } else { $null };
                filter = if ($CargoTestFilter) { $CargoTestFilter } else { $null };
                skips = $skips; include_ignored = $false; selection_mode = $mode
            })
        }
        return $invocations.ToArray()
    }
    $quarantinedKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $QuarantineEntries) {
        $package = if ($entry.PSObject.Properties.Name -contains "package") { [string]$entry.package } else { "cotest" }
        $null = $quarantinedKeys.Add("$package`0$($entry.test_target)`0$($entry.test_filter)")
    }
    foreach ($test in @(Get-ProfileCargoTests -Profile $Profile)) {
        $package = if ($test.PSObject.Properties.Name -contains "package") { [string]$test.package } else { "cotest" }
        $target = [string]$test.target; $filter = [string]$test.filter
        if ($quarantinedKeys.Contains("$package`0$target`0$filter")) { continue }
        $invocations.Add([pscustomobject]@{
            package = $package; label = "${package}/${target}::$filter"; target = $target; filter = $filter;
            skips = @(); include_ignored = if ($test.PSObject.Properties.Name -contains "include_ignored") { [bool]$test.include_ignored } else { $false };
            selection_mode = "target-filter"
        })
    }
    if ($invocations.Count -eq 0) { throw "CI profile '$($Profile.profile_id)' did not produce any cargo test invocations" }
    return $invocations.ToArray()
}

function New-CargoTestArgs {
    param(
        [Parameter(Mandatory = $true)][string]$Package,
        [Parameter(Mandatory = $true)][string]$SelectionMode,
        [AllowNull()][string]$Target,
        [AllowNull()][string]$Filter,
        [string[]]$Skips = @(),
        [switch]$IncludeIgnored
    )

    $args = @("test", "--locked", "-p", $Package)
    switch ($SelectionMode) {
        "all-tests" { $args += "--tests" }
        "broad-scan" { $args += "--tests" }
        "target-all" { $args += @("--test", $Target) }
        "target-filter" { $args += @("--test", $Target) }
        default { throw "Unknown cargo test selection mode '$SelectionMode'" }
    }
    $args += "--no-fail-fast"
    if ($Filter) {
        $args += $Filter
    }
    $args += @("--", "--nocapture")
    if ($IncludeIgnored) {
        $args += "--ignored"
    }
    if ($SelectionMode -eq "target-filter") {
        $args += "--exact"
    }
    foreach ($skip in $Skips) {
        if ($skip) {
            $args += @("--skip", $skip)
        }
    }
    return $args
}

function Add-CargoTestArgsToInvocations {
    param([Parameter(Mandatory = $true)]$Invocations)

    foreach ($invocation in @($Invocations)) {
        $cargoArgs = @(
            New-CargoTestArgs `
                -Package $invocation.package `
                -SelectionMode $invocation.selection_mode `
                -Target $invocation.target `
                -Filter $invocation.filter `
                -Skips @($invocation.skips) `
                -IncludeIgnored:([bool]$invocation.include_ignored)
        )
        $invocation | Add-Member -NotePropertyName cargo_args -NotePropertyValue $cargoArgs
    }
    return @($Invocations)
}

function Test-CargoProfileSelection {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [Parameter(Mandatory = $true)]$Invocations
    )

    $targetFilters = @($Invocations | Where-Object { $_.selection_mode -eq "target-filter" })
    if ($targetFilters.Count -eq 0) {
        return [pscustomobject]@{
            status            = "passed"
            validated_targets = @()
            validated_tests   = 0
        }
    }

    $validatedTests = 0
    $validatedTargets = New-Object System.Collections.Generic.List[string]
    foreach ($targetGroup in @($targetFilters | Group-Object package, target)) {
        $package = [string]$targetGroup.Group[0].package
        $target = [string]$targetGroup.Group[0].target
        Push-Location $RepoRoot
        try {
            $listOutput = @(& cargo test --locked -p $package --test $target -- --list 2>&1)
            $listExitCode = $LASTEXITCODE
        }
        finally {
            Pop-Location
        }
        if ($listExitCode -ne 0) {
            throw "Failed to list cargo test target '$target' (exit code $listExitCode):`n$($listOutput -join [Environment]::NewLine)"
        }

        $listedTests = @(
            $listOutput |
                ForEach-Object { [string]$_ } |
                Where-Object { $_ -match '^(?<name>.+): test$' } |
                ForEach-Object { $Matches.name }
        )
        foreach ($invocation in @($targetGroup.Group)) {
            $matches = @($listedTests | Where-Object { $_ -eq $invocation.filter -or $_.EndsWith("::$($invocation.filter)", [System.StringComparison]::Ordinal) })
            if ($matches.Count -ne 1) {
                throw "Cargo test selection '$target::$($invocation.filter)' matched $($matches.Count) listed tests; expected exactly one"
            }
            $validatedTests++
        }
        $validatedTargets.Add("$package/$target")
    }

    return [pscustomobject]@{
        status            = "passed"
        validated_targets = $validatedTargets.ToArray()
        validated_tests   = $validatedTests
    }
}

function ConvertTo-NativeCommandLineArgument {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Argument)

    if ($Argument.Length -gt 0 -and $Argument -notmatch '[\s"]') {
        return $Argument
    }

    # Follow CommandLineToArgvW quoting: double backslashes before a quote and
    # before the closing quote, then escape the embedded quote itself.
    $quoted = [regex]::Replace($Argument, '(\\*)"', '$1$1\"')
    $quoted = [regex]::Replace($quoted, '(\\+)$', '$1$1')
    return '"' + $quoted + '"'
}

function Invoke-CargoTestInvocation {
    param(
        [Parameter(Mandatory = $true)][string[]]$CargoArgs,
        [Parameter(Mandatory = $true)][string]$RawLog,
        [Parameter(Mandatory = $true)][string]$Label,
        [switch]$AllowEmpty
    )

    $header = "=== cotest invocation: $Label ==="
    Add-RawLogLine -Path $RawLog -Value $header
    Write-Host $header
    Write-Host ("Running cargo {0}" -f ($CargoArgs -join " "))

    $process = $null
    try {
        $cargo = (Get-Command cargo -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        $python = Resolve-ConformancePython -ExplicitPath $env:COTEST_PYTHON_BIN
        $nativeWrapper = Join-Path $PSScriptRoot "run-native-rust-tests.py"
        if (-not (Test-Path -LiteralPath $nativeWrapper -PathType Leaf)) {
            throw "Native Rust TLS wrapper is missing: $nativeWrapper"
        }
        # One wrapper per invocation owns its CA and Cargo native-child scope.
        # Never export a runner to the mandatory joint child: its isolated
        # migration cases create their own native scopes and reject overrides.
        $logStem = ($Label -replace '[^A-Za-z0-9_.-]', '_')
        $logRoot = Split-Path -Parent $RawLog
        $nativeReportPath = Join-Path $logRoot "$logStem.$([guid]::NewGuid().ToString('N')).libtest.json"
        $nativeCommandArguments = @("-B", $nativeWrapper, "--libtest-report", $nativeReportPath, $cargo) + $CargoArgs
        $nativeArguments = (($nativeCommandArguments | ForEach-Object {
                    ConvertTo-NativeCommandLineArgument -Argument $_
                }) -join ' ')
        $stdoutPath = Join-Path $logRoot "$logStem.cargo.stdout.log"
        $stderrPath = Join-Path $logRoot "$logStem.cargo.stderr.log"

        # Redirect the native wrapper and Cargo output to files instead of
        # anonymous pipes. On Windows, a test-launched service can retain an
        # inherited pipe handle after Cargo exits. File-backed output preserves
        # the complete report and the wrapper's real child exit without waiting
        # for a descendant to close an inherited anonymous-pipe handle.
        $process = Start-Process `
            -FilePath $python `
            -ArgumentList $nativeArguments `
            -WorkingDirectory (Join-Path $PSScriptRoot "..") `
            -NoNewWindow `
            -PassThru `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath
        $process.WaitForExit()
        $invocationExitCode = $process.ExitCode
        $stdout = if (Test-Path -LiteralPath $stdoutPath) {
            Get-Content -LiteralPath $stdoutPath -Raw
        } else {
            ""
        }
        $stderr = if (Test-Path -LiteralPath $stderrPath) {
            Get-Content -LiteralPath $stderrPath -Raw
        } else {
            ""
        }

        foreach ($content in @($stderr, $stdout)) {
            foreach ($line in @($content -split '\r?\n')) {
                Add-RawLogLine -Path $RawLog -Value $line
                Write-Host $line
            }
        }
        if (-not (Test-Path -LiteralPath $nativeReportPath -PathType Leaf)) {
            Add-RawLogLine -Path $RawLog -Value "Native libtest report is missing: $Label"
            return $(if ($invocationExitCode -ne 0) { [int]$invocationExitCode } else { 1 })
        }
        $nativeReport = Get-Content -LiteralPath $nativeReportPath -Raw | ConvertFrom-Json -ErrorAction Stop
        if ($nativeReport.cargo_exit_code -ne $invocationExitCode) {
            throw "Native libtest report exit differs from Cargo: $Label"
        }
        $nativeJson = $nativeReport | ConvertTo-Json -Depth 20 -Compress
        Add-RawLogLine -Path $RawLog -Value "=== cotest native results: $nativeJson ==="
        if ($invocationExitCode -eq 0 -and -not $AllowEmpty) {
            $executed = 0
            foreach ($match in [regex]::Matches($stdout, 'test result:.*? (\d+) passed; (\d+) failed;')) { $executed += [int]$match.Groups[1].Value + [int]$match.Groups[2].Value }
            if ($executed -eq 0) { Add-RawLogLine -Path $RawLog -Value "EMPTY SELECTION: $Label executed no tests"; return 1 }
        }
        return [int]$invocationExitCode
    }
    finally {
        if ($null -ne $process) {
            $process.Dispose()
        }
    }
}

. (Join-Path $PSScriptRoot "lib/conformance-results.ps1")

function Get-RepoGitRevision {
    param([Parameter(Mandatory = $true)][string]$RepoPath)

    if (-not (Test-Path (Join-Path $RepoPath ".git"))) {
        return $null
    }

    $resolvedRepoPath = (Resolve-Path $RepoPath).Path
    $previousErrorAction = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $revision = (& git -c "safe.directory=$resolvedRepoPath" -C $resolvedRepoPath rev-parse HEAD 2>$null)
        if ($LASTEXITCODE -ne 0) {
            return $null
        }
        return $revision.Trim()
    }
    catch {
        return $null
    }
    finally {
        $ErrorActionPreference = $previousErrorAction
    }
}

function Get-DirectoryFingerprint {
    param([Parameter(Mandatory = $true)][string]$RootPath)

    if (-not (Test-Path $RootPath)) {
        return $null
    }

    $items = Get-ChildItem -Path $RootPath -Recurse -File | Sort-Object FullName
    $builder = New-Object System.Text.StringBuilder
    foreach ($item in $items) {
        $hash = Get-Sha256FileHex -Path $item.FullName
        [void]$builder.AppendLine("$($item.FullName)|$hash")
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($builder.ToString())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash($bytes)
    }
    finally {
        $sha.Dispose()
    }
    return "sha256:{0}" -f ([System.BitConverter]::ToString($digest).Replace("-", "").ToLowerInvariant())
}

function Get-Sha256FileHex {
    param([Parameter(Mandatory = $true)][string]$Path)

    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $digest = $sha.ComputeHash($stream)
        return [System.BitConverter]::ToString($digest).Replace("-", "").ToLowerInvariant()
    }
    finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Get-SutMetadata {
    param(
        [Parameter(Mandatory = $true)][string]$Runtime,
        [Parameter(Mandatory = $true)][string]$SutManifest,
        [Parameter(Mandatory = $true)][string]$SutImage
    )

    if ($Runtime -eq "process") {
        $sutRepo = Split-Path -Parent $SutManifest
        return [pscustomobject]@{
            runtime      = "process"
            manifest     = $SutManifest
            repo_root    = $sutRepo
            git_revision = Get-RepoGitRevision -RepoPath $sutRepo
        }
    }

    $imageId = $null
    & docker image inspect $SutImage --format "{{.Id}}" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $imageId = (& docker image inspect $SutImage --format "{{.Id}}" 2>$null).Trim()
    }
    $workspaceRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
    $localColandRoot = Join-Path $workspaceRoot "coland"
    return [pscustomobject]@{
        runtime           = "docker"
        image             = $SutImage
        image_id          = $imageId
        local_repo_root   = $localColandRoot
        local_git_revision = Get-RepoGitRevision -RepoPath $localColandRoot
    }
}

function Get-SpecMetadata {
    param([Parameter(Mandatory = $true)][string]$RepoRoot)

    $workspaceRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
    $specRoot = Join-Path $workspaceRoot "arkret"
    $artifactRoot = Join-Path $specRoot "spec\v1\artifacts"
    $fixtureRoot = Join-Path $artifactRoot "fixtures"
    return [pscustomobject]@{
        spec_root            = $specRoot
        git_revision         = Get-RepoGitRevision -RepoPath $specRoot
        artifact_root        = $artifactRoot
        fixture_root         = $fixtureRoot
        artifact_fingerprint = Get-DirectoryFingerprint -RootPath $artifactRoot
    }
}

. (Join-Path $PSScriptRoot "lib/conformance-coverage.ps1")

function Get-RequiredTestStatuses {
    param(
        [Parameter(Mandatory = $true)]$Tests,
        [string[]]$RequiredTests = @()
    )

    $statuses = New-Object System.Collections.Generic.List[object]
    foreach ($name in $RequiredTests) {
        $matches = @($Tests | Where-Object { $_.name -eq $name })
        $status = "missing"
        if (@($matches | Where-Object { $_.status -eq "passed" }).Count -gt 0) {
            $status = "passed"
        } elseif (@($matches | Where-Object { $_.status -eq "failed" }).Count -gt 0) {
            $status = "failed"
        } elseif (@($matches | Where-Object { $_.status -eq "ignored" }).Count -gt 0) {
            $status = "ignored"
        }
        $statuses.Add([pscustomobject]@{
                name   = $name
                status = $status
            })
    }
    return @($statuses.ToArray())
}

function New-ReleaseGateCheck {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)]$Tests,
        [string[]]$RequiredTests = @(),
        [bool]$AdditionalGatePassed = $true,
        [AllowNull()][string]$AdditionalGateReason
    )

    $testStatuses = @(Get-RequiredTestStatuses -Tests $Tests -RequiredTests $RequiredTests)
    $missingOrFailed = @($testStatuses | Where-Object { $_.status -ne "passed" })
    $status = if ($missingOrFailed.Count -eq 0 -and $AdditionalGatePassed) { "passed" } else { "failed" }
    $reason = if ($status -eq "passed") {
        $null
    } elseif ($missingOrFailed.Count -gt 0) {
        "required_tests_not_passed"
    } else {
        $AdditionalGateReason
    }

    [pscustomobject]@{
        id             = $Id
        description    = $Description
        status         = $status
        reason         = $reason
        required_tests = $testStatuses
    }
}

function New-ReleaseGate {
    param(
        [Parameter(Mandatory = $true)][string]$Profile,
        [Parameter(Mandatory = $true)]$Tests,
        [Parameter(Mandatory = $true)]$CoverageGate,
        [Parameter(Mandatory = $true)]$SecretScan,
        [Parameter(Mandatory = $true)]$SpecSyncGate,
        [AllowNull()]$JointSmokeGate
    )

    if ($Profile -ne "release-gate") {
        return [pscustomobject]@{
            generated_at = (Get-Date).ToString("o")
            profile      = $Profile
            status       = "not_evaluated"
            checks       = @()
        }
    }

    $checks = New-Object System.Collections.Generic.List[object]
    $checks.Add((New-ReleaseGateCheck `
                -Id "profile_conformance" `
                -Description "Core fixture conformance, spec sync, and coverage-regression gate." `
                -Tests $Tests `
                -RequiredTests @(
                    "event_envelope_fixture_suite_matches_reference_semantics",
                    "capability_facet_suite_matches_reference_semantics",
                    "authority_commit_independent_streams_vector_executes",
                    "sync_fixture_suite_matches_reference_semantics"
                ) `
                -AdditionalGatePassed ($CoverageGate.status -ne "failed" -and $SpecSyncGate.status -eq "passed") `
                -AdditionalGateReason "coverage_or_spec_sync_failed"))
    $checks.Add((New-ReleaseGateCheck `
                -Id "privacy_boundary" `
                -Description "Privacy fixture boundary checks, including ciphertext-only forwarding and plaintext denial." `
                -Tests $Tests `
                -RequiredTests @("privacy_security_fixture_suite_matches_reference_semantics")))
    $checks.Add((New-ReleaseGateCheck `
                -Id "anti_enumeration" `
                -Description "Indistinguishable missing/private lookup behavior from the privacy fixture suite." `
                -Tests $Tests `
                -RequiredTests @("privacy_security_fixture_suite_matches_reference_semantics")))
    $checks.Add((New-ReleaseGateCheck `
                -Id "push_wakeup" `
                -Description "Blind wakeup minimization and live push rejection/privacy edges." `
                -Tests $Tests `
                -RequiredTests @(
                    "privacy_security_fixture_suite_matches_reference_semantics",
                    "push_and_moderation_edges_are_enforced"
                )))
    $checks.Add((New-ReleaseGateCheck `
                -Id "key_backup_surface" `
                -Description "Key backup CRUD stays coherent with the protocol surface." `
                -Tests $Tests `
                -RequiredTests @("events_keys_device_blob_push_and_moderation_surfaces_work")))
    $checks.Add((New-ReleaseGateCheck `
                -Id "device_session_revoke" `
                -Description "Logout revokes the bound session/device path and rejects further bearer use." `
                -Tests $Tests `
                -RequiredTests @("account_auth_and_session_edges_are_enforced")))
    $checks.Add((New-ReleaseGateCheck `
                -Id "federation_replay" `
                -Description "Current-auth federation replay and exact signed snapshots with redaction/withheld continuity across real Stations." `
                -Tests $Tests `
                -RequiredTests @(
                    "canonical_federation_cases_use_real_ingress_and_current_origin_binding",
                    "three_station_stream_history_survives_unrelated_scope_loss_and_cold_restart"
                )))
    $checks.Add((New-ReleaseGateCheck `
                -Id "session_grant_bridge" `
                -Description "coauth-style introspection backs coland session grant presentation and push registration." `
                -Tests $Tests `
                -RequiredTests @("session_grant_presentation_uses_configured_coauth_introspection")))
    $checks.Add((New-ReleaseGateCheck `
                -Id "secret_redaction" `
                -Description "Run logs, transcripts, and service logs do not contain unredacted secret-shaped fields." `
                -Tests $Tests `
                -RequiredTests @() `
                -AdditionalGatePassed ($SecretScan.status -eq "passed") `
                -AdditionalGateReason "secret_scan_failed"))
    $jointSmokeStatus = if ($JointSmokeGate) { $JointSmokeGate.status } else { "skipped" }
    $checks.Add((New-ReleaseGateCheck `
                -Id "joint_smoke" `
                -Description "Live coland + inkson + coauth browser smoke and every migrated native API case complete before release." `
                -Tests $Tests `
                -RequiredTests @() `
                -AdditionalGatePassed ($jointSmokeStatus -eq "passed" -or ($Profile -ne "release-gate" -and $jointSmokeStatus -eq "skipped")) `
                -AdditionalGateReason "joint_smoke_failed"))

    $failedChecks = @($checks | Where-Object { $_.status -ne "passed" })
    [pscustomobject]@{
        generated_at = (Get-Date).ToString("o")
        profile      = $Profile
        status       = if ($failedChecks.Count -eq 0) { "passed" } else { "failed" }
        joint_smoke  = $JointSmokeGate
        checks       = @($checks.ToArray())
    }
}

function New-ReleaseGateMarkdown {
    param([Parameter(Mandatory = $true)]$Gate)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# release gate")
    $lines.Add("")
    $lines.Add("- status: $($Gate.status)")
    $lines.Add("- profile: $($Gate.profile)")
    $lines.Add("- generated_at: $($Gate.generated_at)")
    if ($Gate.PSObject.Properties.Name -contains "joint_smoke" -and $Gate.joint_smoke) {
        $lines.Add("- joint_smoke: $($Gate.joint_smoke.status) ($($Gate.joint_smoke.summary_markdown))")
    }
    $lines.Add("")
    $lines.Add("| Check | Status | Reason | Required tests |")
    $lines.Add("| --- | --- | --- | --- |")
    foreach ($check in $Gate.checks) {
        $required = @($check.required_tests | ForEach-Object { "$($_.name):$($_.status)" })
        $requiredText = if ($required.Count -gt 0) { $required -join "<br>" } else { "-" }
        $reason = if ($check.reason) { $check.reason } else { "-" }
        $lines.Add("| $($check.id) | $($check.status) | $reason | $requiredText |")
    }
    return ($lines -join [Environment]::NewLine)
}

function New-JointSmokeGateMarkdown {
    param([Parameter(Mandatory = $true)]$Gate)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# joint smoke gate")
    $lines.Add("")
    $lines.Add("- status: $($Gate.status)")
    $lines.Add("- generated_at: $($Gate.generated_at)")
    $lines.Add("- started_at: $($Gate.started_at)")
    $lines.Add("- exit_code: $($Gate.exit_code)")
    $lines.Add("- output_root: $($Gate.output_root)")
    $lines.Add("- summary_json: $($Gate.summary_json)")
    $lines.Add("- summary_markdown: $($Gate.summary_markdown)")
    return ($lines -join [Environment]::NewLine)
}

# ConvertTo-SecretPreview / Find-SecretLeaks live in a dot-sourced library so
# the synthetic-secret regression test (scripts/tests/secret-scan.tests.ps1)
# exercises the exact production patterns and redactions.
. (Join-Path $PSScriptRoot "lib\secret-scan.ps1")

function New-SecretScanMarkdown {
    param([Parameter(Mandatory = $true)]$SecretScan)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# secret scan")
    $lines.Add("")
    $lines.Add("- status: $($SecretScan.status)")
    $lines.Add("- self_test: $($SecretScan.self_test)")
    $lines.Add("- scanned_files: $($SecretScan.scanned_files)")
    $lines.Add("- findings: $($SecretScan.counts.findings)")
    $lines.Add("- failing: $($SecretScan.counts.failing)")
    $lines.Add("- allowed_by_artifact_class: $($SecretScan.counts.allowed_by_artifact_class)")
    $lines.Add("- recovery_private_material: $($SecretScan.counts.recovery_private_material)")
    $lines.Add("- credential_exposure: $($SecretScan.counts.credential_exposure)")
    $lines.Add("- redacted_files: $(@($SecretScan.redaction.redacted_files).Count)")
    if (@($SecretScan.redaction.not_redacted).Count -gt 0) {
        $lines.Add("- NOT redacted (archive members, drop the archive): $(@($SecretScan.redaction.not_redacted) -join ', ')")
    }
    $lines.Add("")
    if ($SecretScan.counts.findings -eq 0) {
        $lines.Add("No unredacted secret-shaped fields were found in logs or transcripts.")
        return ($lines -join [Environment]::NewLine)
    }
    $lines.Add("Findings are listed with the verdict that follows from the category and the")
    $lines.Add("class of the artifact they came from; only ``fail`` rows gate the run.")
    $lines.Add("")
    $lines.Add("| File | Line | Pattern | Category | Artifact class | Verdict | Preview |")
    $lines.Add("| --- | --- | --- | --- | --- | --- | --- |")
    foreach ($leak in $SecretScan.leaks) {
        $preview = ($leak.preview -replace '\|', '\|')
        $lines.Add("| $($leak.path) | $($leak.line) | $($leak.pattern) | $($leak.category) | $($leak.artifact_class) | $($leak.verdict) | `$preview` |")
    }
    return ($lines -join [Environment]::NewLine)
}

function New-CiProfileMarkdown {
    param([Parameter(Mandatory = $true)]$ProfileReport)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# CI profile")
    $lines.Add("")
    $lines.Add("- profile: $($ProfileReport.profile_id)")
    $lines.Add("- cargo_test_package: $($ProfileReport.cargo_test_package)")
    $lines.Add("- cargo_test_target: $($ProfileReport.cargo_test_target)")
    $lines.Add("- cargo_test_filter: $($ProfileReport.cargo_test_filter)")
    $lines.Add("- invocations: $($ProfileReport.invocations.Count)")
    $lines.Add("")
    $lines.Add("| Package | Label | Mode | Target | Filter | Cargo args | Skips |")
    $lines.Add("| --- | --- | --- | --- | --- | --- |")
    foreach ($invocation in $ProfileReport.invocations) {
        $skips = if ($invocation.skips.Count -gt 0) { $invocation.skips -join ", " } else { "-" }
        $target = if ($invocation.target) { $invocation.target } else { "-" }
        $filter = if ($invocation.filter) { $invocation.filter } else { "-" }
        $cargoArgs = @($invocation.cargo_args) -join " "
        $lines.Add("| $($invocation.package) | $($invocation.label) | $($invocation.selection_mode) | $target | $filter | ``$cargoArgs`` | $skips |")
    }
    if ($ProfileReport.quarantined_tests.Count -gt 0) {
        $lines.Add("")
        $lines.Add("## Quarantined")
        $lines.Add("")
        $lines.Add("| Test target | Test filter | Labels | Reason |")
        $lines.Add("| --- | --- | --- | --- |")
        foreach ($entry in $ProfileReport.quarantined_tests) {
            $labels = @($entry.labels) -join ", "
            $lines.Add("| $($entry.test_target) | $($entry.test_filter) | $labels | $($entry.reason) |")
        }
    }
    return ($lines -join [Environment]::NewLine)
}

. (Join-Path $PSScriptRoot "lib/conformance-registry.ps1")

. (Join-Path $PSScriptRoot "lib/conformance-spec.ps1")

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $SutManifest) {
    $SutManifest = Join-Path ((Resolve-Path (Join-Path $repoRoot "..")).Path) "coland\Cargo.toml"
}
if (-not $OutputRoot) {
    $OutputRoot = Join-Path $repoRoot "artifacts"
}

$delegatedProfile = $Profile -in @("joint", "multi-server")
if ($delegatedProfile -and ($PlanOnly -or $ValidateProfile)) {
    throw "Profile '$Profile' delegates to the Playwright runner and does not have a Cargo test plan"
}

if (-not $delegatedProfile) {
    $ciConfig = Get-CiProfileConfig -RepoRoot $repoRoot -ConfigPath $ProfileConfigPath
    $knownCargoTestTargets = @(Get-CargoMetadataTestTargets -RepoRoot $repoRoot)
    Assert-CargoTestConfiguration -Config $ciConfig -KnownTargets $knownCargoTestTargets
    $ciProfile = Get-CiProfile -Config $ciConfig -ProfileId $Profile

    if ($CargoTestTarget -and @($knownCargoTestTargets | Where-Object { $_.target -eq $CargoTestTarget }).Count -eq 0) {
        throw "Unknown cargo test target '$CargoTestTarget'"
    }

    $quarantineEntries = @(Get-ActiveQuarantineEntries -Config $ciConfig -ExcludedLabels @($ciProfile.excluded_quarantine_labels))
    $invocations = @(
        Get-CargoTestInvocations `
            -Profile $ciProfile `
            -QuarantineEntries $quarantineEntries `
            -KnownTargets $knownCargoTestTargets `
            -CargoTestPackage $CargoTestPackage `
            -CargoTestTarget $CargoTestTarget `
            -CargoTestFilter $CargoTestFilter
    )
    $invocations = @(Add-CargoTestArgsToInvocations -Invocations $invocations)

    if (@($invocations | Where-Object { $_.selection_mode -eq "broad-scan" }).Count -gt 0) {
        Write-Warning "-CargoTestFilter without -CargoTestTarget scans every integration test target; add -CargoTestTarget to use target-aware scheduling"
    }

    if ($PlanOnly -or $ValidateProfile) {
        $selectionValidation = if ($ValidateProfile) {
            Test-CargoProfileSelection -RepoRoot $repoRoot -Invocations $invocations
        } else {
            [pscustomobject]@{
                status            = "not-requested"
                validated_targets = @()
                validated_tests   = 0
            }
        }
        [pscustomobject]@{
            profile_id          = $Profile
            cargo_test_package  = if ($CargoTestPackage) { $CargoTestPackage } else { $null }
            cargo_test_target   = if ($CargoTestTarget) { $CargoTestTarget } else { $null }
            cargo_test_filter   = if ($CargoTestFilter) { $CargoTestFilter } else { $null }
            known_target_count  = $knownCargoTestTargets.Count
            validation          = $selectionValidation
            invocations         = $invocations
        } | ConvertTo-Json -Depth 10
        exit 0
    }
}

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$cotestRunLabel = $Profile
if ($CargoTestPackage -or $CargoTestTarget -or $CargoTestFilter) {
    $cotestRunLabel += "-selection"
}
$runDir = New-ArtifactRunDirectory `
    -OutputRoot $OutputRoot `
    -Family "server-conformance" `
    -Label $cotestRunLabel `
    -Timestamp $timestamp
$serviceLogDir = Join-Path $runDir "services"
Remove-StaleArtifactRuns -OutputRoot $OutputRoot -Family "server-conformance" -KeepRuns $KeepRuns
$null = New-Item -ItemType Directory -Force -Path $serviceLogDir

$rawLog = Join-Path $runDir "raw.log"
$summaryJson = Join-Path $runDir "summary.json"
$summaryMd = Join-Path $runDir "summary.md"
$summaryHtml = Join-Path $runDir "summary.html"
$junitXml = Join-Path $runDir "junit.xml"
$metadataJson = Join-Path $runDir "metadata.json"
$coverageJson = Join-Path $runDir "coverage-matrix.json"
$coverageMd = Join-Path $runDir "coverage-matrix.md"
$coverageGateJson = Join-Path $runDir "coverage-gate.json"
$coverageGateMd = Join-Path $runDir "coverage-gate.md"
$jointSmokeGateJson = Join-Path $runDir "joint-smoke-gate.json"
$jointSmokeGateMd = Join-Path $runDir "joint-smoke-gate.md"
$releaseGateJson = Join-Path $runDir "release-gate.json"
$releaseGateMd = Join-Path $runDir "release-gate.md"
$gapsJson = Join-Path $runDir "unresolved-gaps.json"
$gapsMd = Join-Path $runDir "unresolved-gaps.md"
$ciProfileJson = Join-Path $runDir "ci-profile.json"
$ciProfileMd = Join-Path $runDir "ci-profile.md"
$secretScanJson = Join-Path $runDir "secret-scan.json"
$secretScanMd = Join-Path $runDir "secret-scan.md"
$transcriptNdjson = Join-Path $runDir "transcript.ndjson"
"" | Set-Content -Path $transcriptNdjson -Encoding UTF8
"" | Set-Content -Path $rawLog -Encoding UTF8

if ($Profile -eq "joint") {
    $jointRun = Invoke-JointSmokeGate `
        -RepoRoot $repoRoot `
        -RunDir $runDir `
        -RawLog $rawLog `
        -DnsSuffix $DnsSuffix `
        -PostgresAdminUrl $PostgresAdminUrl `
        -PostgresToolsDirectory $PostgresToolsDirectory `
        -PostgresDataDirectory $PostgresDataDirectory `
        -StartMocks $true `
        -StartSavfox $true `
        -OutputName "joint" `
        -RunProfile "joint-smoke" `
        -PlaywrightProject "joint-inkson" `
        -StartCoauth $true `
        -ColandRuntime $Runtime `
        -ColandImage $SutImage `
        -BuildColandImage ([bool]$BuildImage) `
        -DockerCacheFrom $DockerCacheFrom `
        -DockerCacheTo $DockerCacheTo `
        -DockerPull ([bool]$DockerPull) `
        -DockerNoCache ([bool]$DockerNoCache)

    $summary = [pscustomobject]@{

        suite_kind             = "joint-e2e"
        suite_name             = "Arkret Joint Product E2E"
        generated_at           = (Get-Date).ToString("o")
        profile                = $Profile
        status                 = $jointRun.status
        exit_code              = $jointRun.exit_code
        joint_summary_json     = $jointRun.summary_json
        joint_summary_markdown = $jointRun.summary_markdown
        output_root            = $jointRun.output_root
        raw_log                = $rawLog
    }
    $summary | ConvertTo-Json -Depth 8 | Set-Content -Path $summaryJson -Encoding UTF8
    @(
        "# Arkret Joint Product E2E profile",
        "",
        "- status: $($summary.status)",
        "- exit_code: $($summary.exit_code)",
        "- joint_summary_json: $($summary.joint_summary_json)",
        "- joint_summary_markdown: $($summary.joint_summary_markdown)",
        "- output_root: $($summary.output_root)",
        "- raw_log: $($summary.raw_log)"
    ) | Set-Content -Path $summaryMd -Encoding UTF8
    Publish-ArtifactMirror `
        -SourceDirectory $jointRun.output_root `
        -OutputRoot $OutputRoot `
        -Channel "joint-e2e"
    Write-Host ""
    Write-Host "Arkret Joint Product E2E profile complete:"
    Write-Host "  status   : $($summary.status)"
    Write-Host "  summary  : $summaryMd"
    Write-Host "  joint    : $($summary.joint_summary_markdown)"
    exit ([int]$jointRun.exit_code)
}

if ($Profile -eq "multi-server") {
    $profileServerCount = 3
    $multiRun = Invoke-JointSmokeGate `
        -RepoRoot $repoRoot `
        -RunDir $runDir `
        -RawLog $rawLog `
        -DnsSuffix $DnsSuffix `
        -PostgresAdminUrl $PostgresAdminUrl `
        -PostgresToolsDirectory $PostgresToolsDirectory `
        -PostgresDataDirectory $PostgresDataDirectory `
        -OutputName "multi-server" `
        -RunProfile "joint-full" `
        -PlaywrightProject "chromium" `
        -StartCoauth $true `
        -ServerCount $profileServerCount `
        -StartMocks $false `
        -Grep "@three-server-p0" `
        -ColandRuntime $Runtime `
        -ColandImage $SutImage `
        -BuildColandImage ([bool]$BuildImage) `
        -DockerCacheFrom $DockerCacheFrom `
        -DockerCacheTo $DockerCacheTo `
        -DockerPull ([bool]$DockerPull) `
        -DockerNoCache ([bool]$DockerNoCache)

    $summary = [pscustomobject]@{

        suite_kind             = "joint-e2e"
        suite_name             = "Arkret Joint Product E2E"
        generated_at           = (Get-Date).ToString("o")
        profile                = $Profile
        status                 = $multiRun.status
        exit_code              = $multiRun.exit_code
        joint_summary_json     = $multiRun.summary_json
        joint_summary_markdown = $multiRun.summary_markdown
        output_root            = $multiRun.output_root
        raw_log                = $rawLog
    }
    $summary | ConvertTo-Json -Depth 8 | Set-Content -Path $summaryJson -Encoding UTF8
    @(
        "# Arkret Joint Product E2E multi-server profile",
        "",
        "- status: $($summary.status)",
        "- exit_code: $($summary.exit_code)",
        "- joint_summary_json: $($summary.joint_summary_json)",
        "- joint_summary_markdown: $($summary.joint_summary_markdown)",
        "- output_root: $($summary.output_root)",
        "- raw_log: $($summary.raw_log)"
    ) | Set-Content -Path $summaryMd -Encoding UTF8
    Write-Host ""
    Write-Host "Arkret Joint Product E2E multi-server profile complete:"
    Write-Host "  status   : $($summary.status)"
    Write-Host "  summary  : $summaryMd"
    Write-Host "  joint    : $($summary.joint_summary_markdown)"
    exit ([int]$multiRun.exit_code)
}

$runnerOnly = $invocations.Count -gt 0 -and @($invocations | Where-Object { $_.package -ne 'cotest-push-rule-core-runner' }).Count -eq 0
if (-not $runnerOnly -and $Runtime -eq "docker" -and ($BuildImage -or -not (Test-DockerImagePresent -ImageTag $SutImage))) {
    $buildParams = @{ ImageTag = $SutImage }
    if ($DockerCacheFrom.Count -gt 0) {
        $buildParams.CacheFrom = $DockerCacheFrom
    }
    if ($DockerCacheTo) {
        $buildParams.CacheTo = $DockerCacheTo
    }
    if ($DockerPull) {
        $buildParams.Pull = $true
    }
    if ($DockerNoCache) {
        $buildParams.NoCache = $true
    }
    & (Join-Path $PSScriptRoot "build-coland-image.ps1") @buildParams
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to build Docker image $SutImage"
    }
}

# Process-mode scenarios prefer a pre-built sibling binary so the test
# process never deadlocks by invoking `cargo run` while Cargo already holds
# cotest's workspace lock.  Merely finding that binary is not sufficient:
# it may embed an older SDK/spec snapshot and then reject envelopes authored
# by the current cotest build.  Build the selected SUT once, before starting
# any Cargo test invocation, so both sides are compiled from the same checkout.
# An explicit COLAND_BIN remains an intentional immutable-binary override.
$processColandBin = $null
if (-not $runnerOnly -and $Runtime -eq "process" -and -not $env:COLAND_BIN) {
    Add-RawLogLine -Path $rawLog -Value "=== prepare process SUT ==="
    $buildOutput = @(
        # `conformance-harness` is off in coland's default (production) build;
        # this suite drives `/_arkret/_conformance/*`, so ask for it explicitly.
        & cargo build --manifest-path $SutManifest -p coland --bin coland --features conformance-harness 2>&1
    )
    $buildExitCode = $LASTEXITCODE
    foreach ($line in $buildOutput) {
        $text = [string]$line
        Write-Host $text
        Add-RawLogLine -Path $rawLog -Value $text
    }
    if ($buildExitCode -ne 0) {
        throw "Failed to build process SUT from $SutManifest (exit code $buildExitCode)"
    }
    $colandTargetDirectory = Get-CargoTargetDirectory -ManifestPath $SutManifest
    $colandBinaryName = if ($IsWindows) { "coland.exe" } else { "coland" }
    $processColandBin = Join-Path $colandTargetDirectory "debug\$colandBinaryName"
    if (-not (Test-Path $processColandBin)) {
        throw "Process SUT build succeeded but the Cargo target binary is missing: $processColandBin"
    }
    Add-RawLogLine -Path $rawLog -Value "process SUT binary: $processColandBin"
}

# The services-live lane spawns real coauth and flagon processes alongside
# coland, so their binaries must be built from the current checkouts for the
# same reason the SUT is: a stale sibling binary embeds an older SDK/spec
# snapshot and then rejects envelopes the current cotest authors. An explicit
# COAUTH_BIN / FLAGON_BIN stays an intentional immutable-binary override.
$clientLiveProfile = $Profile -eq "inkson-client-live"
$nativeRequirements = Get-ConformanceNativeRequirements -Profile $Profile -Package $CargoTestPackage -Target $CargoTestTarget
$servicesLiveBinaries = @{}
if ($nativeRequirements.Services -and -not $delegatedProfile -and -not $PlanOnly -and -not $ValidateProfile) {
    $workspaceRoot = (Resolve-Path (Join-Path $repoRoot "..")).Path
    # `BinTarget` is the Cargo bin target, which is not always the service name:
    # flagon's server crate is `server`, so it builds and installs as
    # `server.exe`. The Rust helper looks up `FLAGON_BIN` before falling back to
    # `flagon.exe` in the Cargo target directory, a file a normal build never
    # produces, so exporting the real path here is what makes the sibling
    # checkout usable. Resolve that directory through `cargo metadata` rather
    # than assuming `<repo>/target`: the workspace `.cargo/config.toml` may
    # point `build.target-dir` at one shared tree.
    foreach ($sibling in @(
            [pscustomobject]@{ Service = "coauth"; BinEnv = "COAUTH_BIN"; BinTarget = "coauth" },
            [pscustomobject]@{ Service = "flagon"; BinEnv = "FLAGON_BIN"; BinTarget = "server" }
        )) {
        if ([Environment]::GetEnvironmentVariable($sibling.BinEnv)) {
            Add-RawLogLine -Path $rawLog -Value "$($sibling.Service) binary: $($sibling.BinEnv) override"
            continue
        }
        $manifest = Join-Path $workspaceRoot "$($sibling.Service)\Cargo.toml"
        if (-not (Test-Path $manifest)) {
            throw "Profile $Profile needs the sibling $($sibling.Service) checkout at $manifest, or an explicit $($sibling.BinEnv)"
        }
        Add-RawLogLine -Path $rawLog -Value "=== prepare $($sibling.Service) ==="
        if ($sibling.Service -eq 'flagon') {
            $preparedDirectory = @(& (Join-Path $PSScriptRoot 'prepare-cargo-artifact.ps1') -ManifestPath $manifest -PackageName server -BinaryName server -RepositoryRoots @((Join-Path $workspaceRoot 'arkret-rust-sdk')))
            if ($preparedDirectory.Count -ne 1) { throw 'Expected one prepared Directory executable' }
            $servicesLiveBinaries[$sibling.BinEnv] = $preparedDirectory[0].ArtifactPath
            continue
        }
        $buildArgs = @('build', '--locked', '--manifest-path', $manifest, '--bin', $sibling.BinTarget)
        if ($sibling.Service -eq 'coauth') { $buildArgs += @('--features', 'cedar') }
        $buildOutput = @(& cargo @buildArgs 2>&1)
        $buildExitCode = $LASTEXITCODE
        foreach ($line in $buildOutput) {
            $text = [string]$line
            Write-Host $text
            Add-RawLogLine -Path $rawLog -Value $text
        }
        if ($buildExitCode -ne 0) {
            throw "Failed to build $($sibling.Service) bin '$($sibling.BinTarget)' from $manifest (exit code $buildExitCode)"
        }
        $siblingTargetDirectory = Get-CargoTargetDirectory -ManifestPath $manifest
        $siblingBinaryName = if ($IsWindows) { "$($sibling.BinTarget).exe" } else { $sibling.BinTarget }
        $siblingBinary = Join-Path $siblingTargetDirectory "debug\$siblingBinaryName"
        if (-not (Test-Path $siblingBinary)) {
            throw "$($sibling.Service) build succeeded but the Cargo target binary is missing: $siblingBinary"
        }
        $servicesLiveBinaries[$sibling.BinEnv] = $siblingBinary
        Add-RawLogLine -Path $rawLog -Value "$($sibling.Service) binary: $siblingBinary"
    }
}

$originalEnv = @()
foreach ($name in "COTEST_SUT_MODE", "COTEST_SUT_MANIFEST", "COTEST_SUT_IMAGE", "COTEST_ARTIFACT_DIR", "COTEST_SERVICE_LOG_DIR", "COTEST_TRANSCRIPT_PATH", "COLAND_BIN", "COAUTH_BIN", "FLAGON_BIN", "FLAGON_DATABASE_URL", "FLAGON_METRICS_BIND", "COTEST_COLAND_DATABASE_URL", "COTEST_COAUTH_DATABASE_URL", "COTEST_COAUTH_ROUTE_DATABASE_URL", "COTEST_FLAGON_DATABASE_URL", "DATABASE_URL", "COTEST_REQUIRE_LIVE_SERVICES", "COLAND_TEST_DATABASE_URL", "COTEST_SDK_ARTIFACT_MANIFEST", "COTEST_SAVFOX_BINDING_WORKER", "COTEST_SAVFOX_GATEWAY", "COTEST_SAVFOX_MLS_GATEWAY_HOST", "COTEST_PYTHON_BIN", "COTEST_BROWSER_DNS_SUFFIX", "COTEST_WIRE_BIN", "COTEST_PROVISION_BIN", "INKSON_WIRE_BIN") {
    $originalEnv += [pscustomobject]@{
        Name   = $name
        Exists = Test-Path "Env:$name"
        Value  = [Environment]::GetEnvironmentVariable($name)
    }
}

$startedAt = Get-Date
$effectiveRequiredCoverageProfiles = @(Get-EffectiveRequiredCoverageProfiles -Profile $ciProfile -Overrides $RequiredCoverageProfiles)
$profileReport = [pscustomobject]@{
    profile_id                 = $Profile
    cargo_test_package         = if ($CargoTestPackage) { $CargoTestPackage } else { $null }
    cargo_test_target          = if ($CargoTestTarget) { $CargoTestTarget } else { $null }
    cargo_test_filter          = if ($CargoTestFilter) { $CargoTestFilter } else { $null }
    required_coverage_profiles = $effectiveRequiredCoverageProfiles
    invocations                = $invocations
    quarantined_tests          = $quarantineEntries
}
$exitCode = 1
$testPostgres = $null
$serviceDatabases = @()
$conformancePython = $null

try {
    $env:COTEST_SUT_MODE = $Runtime
    $env:COTEST_ARTIFACT_DIR = $runDir
    $env:COTEST_SERVICE_LOG_DIR = $serviceLogDir
    $env:COTEST_TRANSCRIPT_PATH = $transcriptNdjson
    if ($Runtime -eq "docker") {
        Remove-Item Env:COTEST_SUT_MANIFEST -ErrorAction SilentlyContinue
        $env:COTEST_SUT_IMAGE = $SutImage
    } else {
        $env:COTEST_SUT_MANIFEST = $SutManifest
        Remove-Item Env:COTEST_SUT_IMAGE -ErrorAction SilentlyContinue
        if ($processColandBin) {
            $env:COLAND_BIN = $processColandBin
        }
    }

    if ($nativeRequirements.Services -and -not $env:COTEST_COLAND_DATABASE_URL) {
        Add-RawLogLine -Path $rawLog -Value "=== prepare conformance test PostgreSQL ==="
        if ($PostgresAdminUrl) {
            $nativeDatabase = New-NativeConformanceDatabase -AdminUrl $PostgresAdminUrl -ExpectedDataDirectory $PostgresDataDirectory -OutputDirectory $runDir -PostgresToolsDirectory $PostgresToolsDirectory
            $serviceDatabases += $nativeDatabase
            $env:COTEST_COLAND_DATABASE_URL = $nativeDatabase.Url
        } else {
            $testPostgres = Start-CotestTestPostgres
            $env:COTEST_COLAND_DATABASE_URL = $testPostgres.Url
            Add-RawLogLine -Path $rawLog -Value "conformance test PostgreSQL: $($testPostgres.ContainerName)"
        }
    }

    if ($clientLiveProfile) {
        $env:COTEST_REQUIRE_LIVE_SERVICES = "1"
        Add-RawLogLine -Path $rawLog -Value "inkson-client-live: original production client prerequisites required (fail-closed)"
    }
    if ($nativeRequirements.Services) {
        foreach ($binEnv in $servicesLiveBinaries.Keys) {
            [Environment]::SetEnvironmentVariable($binEnv, $servicesLiveBinaries[$binEnv])
        }
        # Every COTEST_*_DATABASE_URL is consumed as an ADMIN url: the Rust
        # bootstrap creates one freshly named database per spawn, so coland and
        # coauth pointing at the same server still get isolated stores. Flagon
        # reads DATABASE_URL directly, matching the joint bootstrap's contract.
        if (-not $env:COTEST_COAUTH_DATABASE_URL -and $env:COTEST_COLAND_DATABASE_URL) {
            $env:COTEST_COAUTH_DATABASE_URL = $env:COTEST_COLAND_DATABASE_URL
        }
        # Declare the live stack present. Without this the selected scenarios
        # soft-skip on a missing binary, database or Docker daemon and the lane
        # reports a green run in which no service was ever started.
        $env:COTEST_REQUIRE_LIVE_SERVICES = "1"
        Add-RawLogLine -Path $rawLog -Value "${Profile}: live prerequisites declared present (fail-closed)"
    }

    $colandTestDatabaseUrl = Resolve-ColandTestDatabaseUrl `
        -ConformanceDatabaseUrl $env:COTEST_COLAND_DATABASE_URL `
        -ExistingColandTestDatabaseUrl $env:COLAND_TEST_DATABASE_URL `
        -ExistingDatabaseUrl $env:DATABASE_URL
    if ($colandTestDatabaseUrl) {
        # The URL carries credentials; the raw log is scanned for those, so
        # record only that in-process leases were pointed at the same store.
        $env:COLAND_TEST_DATABASE_URL = $colandTestDatabaseUrl
        Add-RawLogLine -Path $rawLog -Value "in-process storage leases: conformance PostgreSQL"
    }

    if ($nativeRequirements.Services) {
        $python = Resolve-ConformancePython -ExplicitPath $env:COTEST_PYTHON_BIN
        $conformancePython = Initialize-ConformancePython -Python $python -SpecRoot (Join-Path $repoRoot '../arkret') -OutputDirectory $runDir
        $env:COTEST_PYTHON_BIN = $conformancePython
        if ($nativeRequirements.StorageLocks) {
            Assert-ConformanceDatabaseCapacity -AdminUrl $env:COTEST_COLAND_DATABASE_URL -PostgresToolsDirectory $PostgresToolsDirectory
        }
        if (-not $env:COTEST_FLAGON_DATABASE_URL) {
            $env:COTEST_FLAGON_DATABASE_URL = $env:COTEST_COLAND_DATABASE_URL
        }
        if (-not $env:FLAGON_DATABASE_URL) {
            $directory = New-ConformanceServiceDatabase -AdminUrl $env:COTEST_COLAND_DATABASE_URL -Service directory -OutputDirectory $runDir -PostgresToolsDirectory $PostgresToolsDirectory
            $serviceDatabases += $directory
            $env:FLAGON_DATABASE_URL = $directory.Url
        }
        if (-not $env:FLAGON_METRICS_BIND) { $env:FLAGON_METRICS_BIND = '127.0.0.1:0' }
        if ($nativeRequirements.RouteEvidence -and -not $env:COTEST_COAUTH_ROUTE_DATABASE_URL) {
            $route = New-ConformanceServiceDatabase -AdminUrl $env:COTEST_COAUTH_DATABASE_URL -Service coauth -OutputDirectory $runDir -PostgresToolsDirectory $PostgresToolsDirectory -Migration (Join-Path $repoRoot '../coauth/crates/storage-postgres/migrations/00000000000000_initial/up.sql')
            $serviceDatabases += $route
            $env:COTEST_COAUTH_ROUTE_DATABASE_URL = $route.Url
        }
        if ($nativeRequirements.Media) {
            foreach ($name in @('COLAND_TEST_SFU_PYTHON', 'COLAND_TEST_LIVEKIT_BIN')) {
                $path = [Environment]::GetEnvironmentVariable($name)
                if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
                    throw "Native media prerequisite $name is missing; prepare the actual RTC runtime before executing the suite"
                }
            }
            & $env:COLAND_TEST_SFU_PYTHON -I -c 'from livekit import rtc; assert rtc.Room and rtc.AudioSource and rtc.VideoSource'
            if ($LASTEXITCODE -ne 0) { throw 'Native media RTC interpreter is unusable' }
        }
        if ($nativeRequirements.Sdk -or $nativeRequirements.Binding) {
            $prepared = Join-Path $runDir 'native-prerequisites'
            $prepareArgs = @((Join-Path $PSScriptRoot 'prepare-native-conformance.py'), '--repo', $repoRoot, '--output', $prepared)
            if ($nativeRequirements.Sdk) { $prepareArgs += '--sdk' }
            if ($nativeRequirements.Binding) { $prepareArgs += '--binding' }
            if ($nativeRequirements.Gateway) { $prepareArgs += '--gateway' }
            & $env:COTEST_PYTHON_BIN @prepareArgs
            if ($LASTEXITCODE -ne 0) { throw 'Native conformance artifact preparation failed' }
            $preparedEnvironment = Get-Content -Raw (Join-Path $prepared 'environment.json') | ConvertFrom-Json -AsHashtable
            foreach ($name in $preparedEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $preparedEnvironment[$name]) }
        }
        if ($nativeRequirements.Browser) {
            $tools = Join-Path $runDir 'browser-tools.env'
            $browserPreparation = Join-Path $runDir 'browser-preparation'
            & (Join-Path $PSScriptRoot 'run-joint-e2e.ps1') -PreflightOnly -NativeToolsEnvironmentFile $tools -JointDir $browserPreparation `
                -ColandBin $env:COLAND_BIN -StartCoauth -CoauthBin $env:COAUTH_BIN -StartMockEmail -DnsSuffix $DnsSuffix `
                -RunProfile joint-full -PlaywrightProject joint-inkson -Grep '@agent-provision-(recovery-prerequisite|durable-recovery)' `
                -RequireScenario 'joint/agent-provision-recovery-prerequisite' -ForbidSkippedTests `
                -PostgresAdminUrl $PostgresAdminUrl -PostgresToolsDirectory $PostgresToolsDirectory -PostgresDataDirectory $PostgresDataDirectory
            if ($LASTEXITCODE -ne 0) { throw 'Native provision browser preparation failed' }
            foreach ($line in Get-Content -LiteralPath $tools) {
                $entry = $line.Split('=', 2)
                if ($entry.Count -ne 2 -or $entry[0] -notin @('COTEST_WIRE_BIN', 'COTEST_PROVISION_BIN', 'INKSON_WIRE_BIN')) { throw 'Unexpected native browser tool export' }
                [Environment]::SetEnvironmentVariable($entry[0], $entry[1])
            }
            $env:COTEST_BROWSER_DNS_SUFFIX = $DnsSuffix
        }
    }

    $exitCode = 0
    foreach ($invocation in $invocations) {
        $invocationExitCode = Invoke-CargoTestInvocation -CargoArgs @($invocation.cargo_args) -RawLog $rawLog -Label $invocation.label -AllowEmpty:($invocation.selection_mode -eq "broad-scan")
        if ($invocationExitCode -ne 0 -and $exitCode -eq 0) {
            $exitCode = $invocationExitCode
        }
    }
}
finally {
    # Child databases use the run-owned conformance database as their admin URL.
    # Remove those children before closing that final administrative connection.
    for ($index = $serviceDatabases.Count - 1; $index -ge 0; $index--) {
        Remove-ConformanceServiceDatabase $serviceDatabases[$index]
    }
    if ($testPostgres) {
        Stop-CotestTestPostgres -ContainerName $testPostgres.ContainerName
    }
    foreach ($entry in $originalEnv) {
        if ($entry.Exists) {
            [Environment]::SetEnvironmentVariable($entry.Name, $entry.Value)
        } else {
            Remove-Item "Env:$($entry.Name)" -ErrorAction SilentlyContinue
        }
    }
}

$finishedAt = Get-Date
$parsedLog = Parse-CotestLog -LogPath $rawLog
$tests = @($parsedLog.tests)
# The `test result:` footers are the count truth source; per-test lines supply
# names. Publishing counts derived only from per-test lines is exactly how a
# reason-carrying `ignored` line went missing, so a mismatch fails the run
# rather than shipping a partial list.
$passed = $parsedLog.footer_totals.passed
$failed = $parsedLog.footer_totals.failed
$ignored = $parsedLog.footer_totals.ignored
$reportIntegrity = $parsedLog.integrity
if ($passed + $failed -eq 0) { $exitCode = 1; Write-Host "EMPTY SELECTION: no selected tests executed" }
if ($reportIntegrity -ne "passed") {
    Write-Host "report_integrity=failed: test log framing or per-test counts ($($parsedLog.per_test.passed)/$($parsedLog.per_test.failed)/$($parsedLog.per_test.ignored)) do not reconcile with Cargo footers ($passed/$failed/$ignored)"
    $exitCode = 1
}
$coverage = Get-CoverageMatrix -RepoRoot $repoRoot
$e2eCoverage = [pscustomobject]@{
    status          = "not_collected"
    promised_count  = $null
    verified_count  = $null
    verified_ratio  = $null
}
$resolvedCoverageBaseline = $CoverageBaselinePath
if (-not $resolvedCoverageBaseline) {
    $candidateBaseline = Join-Path $OutputRoot "latest\server-conformance\coverage-matrix.json"
    if (Test-Path $candidateBaseline) {
        $resolvedCoverageBaseline = $candidateBaseline
    }
}
$coverageGate = Compare-CoverageToBaseline -CurrentCoverage $coverage -BaselinePath $resolvedCoverageBaseline -RequiredProfiles $effectiveRequiredCoverageProfiles -E2eCoverage $e2eCoverage -CoverageMode $CoverageMode
if ($FailOnCoverageRegression -and $coverageGate.status -eq "failed") {
    $exitCode = 1
}
$unresolved = Get-UnresolvedTodoItems -TodoPath (Join-Path $repoRoot "_todos.md")
$specArtifactsRoot = Join-Path $repoRoot ".." | Join-Path -ChildPath "arkret" | Join-Path -ChildPath "spec\v1\artifacts"
if (-not (Test-Path $specArtifactsRoot)) {
    $specArtifactsRoot = $null
}
$registryGaps = @()
if ($specArtifactsRoot -and (Test-Path (Join-Path $repoRoot "config/coverage-profiles.json"))) {
    $registryGaps = @(Get-RegistryCoverageGaps -SpecArtifactsRoot $specArtifactsRoot -CoverageProfilesPath (Join-Path $repoRoot "config/coverage-profiles.json"))
}

# Spec artifact sync gate
$specRoot = Join-Path $repoRoot ".." | Join-Path -ChildPath "arkret"
$specSyncResult = Test-SpecArtifactSync -SpecRoot $specRoot -PythonExe $conformancePython
$sutDescribeAlignment = [pscustomobject]@{
    status               = "skipped"
    reason               = if ($runnerOnly) { "pure runner has no SUT" } else { "no SUT base URL configured" }
    server_describe      = $false
    integration_describe = $false
    drifts               = @()
}
# SUT describe alignment only when running against a live SUT with base URL
if (-not $runnerOnly -and $env:COTEST_SUT_BASE_URL) {
    $sutDescribeAlignment = Get-SutDescribeAlignment -SpecArtifactsRoot $specArtifactsRoot -SutBaseUrl $env:COTEST_SUT_BASE_URL
}
$specSyncGate = [pscustomobject]@{
    generated_at       = $finishedAt.ToString("o")
    artifact_pipeline  = $specSyncResult
    sut_describe       = $sutDescribeAlignment
    status             = if ($specSyncResult.status -eq "failed" -or $sutDescribeAlignment.status -eq "drift_detected") { "failed" } else { "passed" }
}
if ($specSyncGate.status -eq "failed") {
    $exitCode = 1
}

$sutMetadata = if ($runnerOnly) {
    [pscustomobject]@{ runtime = 'none' }
} else {
    Get-SutMetadata -Runtime $Runtime -SutManifest $SutManifest -SutImage $SutImage
}
$specMetadata = Get-SpecMetadata -RepoRoot $repoRoot
$metadata = [pscustomobject]@{

    suite_kind    = "server-conformance"
    suite_name    = "Arkret Server Conformance"
    generated_at = $finishedAt.ToString("o")
    sut          = $sutMetadata
    spec         = $specMetadata
    sync_gate    = $specSyncGate
}
$jointSmokeGate = [pscustomobject]@{
    generated_at     = (Get-Date).ToString("o")
    started_at       = $null
    status           = "skipped"
    exit_code        = $null
    output_root      = $null
    summary_json     = $null
    summary_markdown = $null
}
if ($Profile -eq "release-gate" -and -not $SkipJointSmokeGate) {
    $jointSmokeGate = Invoke-JointSmokeGate `
        -RepoRoot $repoRoot `
        -RunDir $runDir `
        -RawLog $rawLog `
        -DnsSuffix $DnsSuffix `
        -PostgresAdminUrl $PostgresAdminUrl `
        -PostgresToolsDirectory $PostgresToolsDirectory `
        -PostgresDataDirectory $PostgresDataDirectory `
        -StartMocks $true `
        -StartSavfox $true `
        -ColandRuntime $Runtime `
        -ColandImage $SutImage `
        -BuildColandImage $false `
        -DockerCacheFrom $DockerCacheFrom `
        -DockerCacheTo $DockerCacheTo `
        -DockerPull ([bool]$DockerPull) `
        -DockerNoCache ([bool]$DockerNoCache)
    if ($jointSmokeGate.status -eq "failed") {
        $exitCode = 1
    }
}
# Every root declares what kind of artifact it is. These roots are all
# log/telemetry, where a credential is as much a leak as a seed. A durable
# protocol store (a PostgreSQL dump, a typed export) would be declared
# `durable_protocol_store` so the signed authorization evidence the spec
# requires the server to persist does not drown the real findings; private
# material still fails there.
$scanRootDescriptors = @(
    [pscustomobject]@{ path = $rawLog; artifact_class = "log_or_telemetry" },
    [pscustomobject]@{ path = $transcriptNdjson; artifact_class = "log_or_telemetry" },
    [pscustomobject]@{ path = $serviceLogDir; artifact_class = "log_or_telemetry" }
)
$scanRootDescriptors += @(Get-NativeInvocationScanRoots -RunDirectory $runDir)
$scanRoots = @($scanRootDescriptors | ForEach-Object { $_.path })
$scanFiles = 0
foreach ($root in $scanRoots) {
    if (-not $root -or -not (Test-Path $root)) {
        continue
    }
    if ((Get-Item $root).PSIsContainer) {
        $scanFiles += @(Get-ChildItem -Path $root -Recurse -File).Count
    } else {
        $scanFiles += 1
    }
}
# Run the synthetic-secret regression first: it proves the detector patterns
# and their redactions have not drifted apart before any real log is scanned.
$secretScanSelfTest = Join-Path $PSScriptRoot "tests\secret-scan.tests.ps1"
$psHostExe = (Get-Process -Id $PID).Path
& $psHostExe -NoProfile -ExecutionPolicy Bypass -File $secretScanSelfTest | Out-Null
$secretScanSelfTestStatus = if ($LASTEXITCODE -eq 0) { "passed" } else { "failed" }
$secretLeaks = @(Find-SecretLeaks -ScanRoots $scanRootDescriptors)
$secretScanCounts = Get-SecretScanSummary -Leaks $secretLeaks
# Redact AFTER scanning. secret-scan.json keeps the path, line, pattern and
# category of every finding as evidence; the artifact that gets copied into the
# stable latest channel no longer carries the plaintext.
$secretRedaction = Protect-SecretBearingArtifacts -Leaks $secretLeaks
$secretScan = [pscustomobject]@{
    generated_at  = $finishedAt.ToString("o")
    status        = if ($secretScanSelfTestStatus -eq "passed" -and $secretScanCounts.failing -eq 0) { "passed" } else { "failed" }
    self_test     = $secretScanSelfTestStatus
    scanned_roots = $scanRootDescriptors
    scanned_files = $scanFiles
    counts        = $secretScanCounts
    redaction     = $secretRedaction
    leaks         = $secretLeaks
}
if ($secretScanSelfTestStatus -ne "passed" -or (-not $AllowSecretLeaks -and $secretScanCounts.failing -gt 0)) {
    $exitCode = 1
}
$releaseGate = New-ReleaseGate `
    -Profile $Profile `
    -Tests $tests `
    -CoverageGate $coverageGate `
    -SecretScan $secretScan `
    -SpecSyncGate $specSyncGate `
    -JointSmokeGate $jointSmokeGate
if ($Profile -eq "release-gate" -and $releaseGate.status -eq "failed") {
    $exitCode = 1
}

$summary = [pscustomobject]@{

    suite_kind           = "server-conformance"
    suite_name           = "Arkret Server Conformance"
    status               = if ($exitCode -eq 0) { "success" } else { "failure" }
    profile              = $Profile
    runtime              = $Runtime
    sut                  = if ($runnerOnly) { "none" } elseif ($Runtime -eq "docker") { "image:$SutImage" } else { "manifest:$SutManifest" }
    coverage_mode        = $CoverageMode
    e2e_coverage_status  = $e2eCoverage.status
    e2e_coverage_promised_count = $e2eCoverage.promised_count
    e2e_coverage_verified_count = $e2eCoverage.verified_count
    e2e_coverage_verified_ratio = $e2eCoverage.verified_ratio
    started_at           = $startedAt.ToString("o")
    finished_at          = $finishedAt.ToString("o")
    duration_seconds     = [Math]::Round(($finishedAt - $startedAt).TotalSeconds, 2)
    exit_code            = $exitCode
    passed               = $passed
    failed               = $failed
    ignored              = $ignored
    report_integrity     = $reportIntegrity
    per_test_counts      = $parsedLog.per_test
    footer_counts        = $parsedLog.footers
    raw_log              = $rawLog
    transcript_path      = $transcriptNdjson
    junit_xml            = $junitXml
    html_report          = $summaryHtml
    metadata_path        = $metadataJson
    coverage_matrix_path = $coverageJson
    coverage_gate_path   = $coverageGateJson
    coverage_gate_status = $coverageGate.status
    coverage_gate_verified_only_pass = $coverageGate.verified_only_pass
    joint_smoke_gate_path = $jointSmokeGateJson
    joint_smoke_status    = $jointSmokeGate.status
    release_gate_path    = $releaseGateJson
    release_gate_status  = $releaseGate.status
    unresolved_gaps_path = $gapsJson
    ci_profile_path      = $ciProfileJson
    secret_scan_path     = $secretScanJson
    secret_scan_status   = $secretScan.status
    service_log_dir      = $serviceLogDir
    tests                = $tests
}

$summary | ConvertTo-Json -Depth 8 | Set-Content -Path $summaryJson -Encoding UTF8
$metadata | ConvertTo-Json -Depth 8 | Set-Content -Path $metadataJson -Encoding UTF8
$coverage | ConvertTo-Json -Depth 8 | Set-Content -Path $coverageJson -Encoding UTF8
$coverageGate | ConvertTo-Json -Depth 8 | Set-Content -Path $coverageGateJson -Encoding UTF8
$jointSmokeGate | ConvertTo-Json -Depth 8 | Set-Content -Path $jointSmokeGateJson -Encoding UTF8
$releaseGate | ConvertTo-Json -Depth 8 | Set-Content -Path $releaseGateJson -Encoding UTF8
ConvertTo-Json -InputObject @($unresolved) -Depth 6 | Set-Content -Path $gapsJson -Encoding UTF8
ConvertTo-Json -InputObject @($registryGaps) -Depth 6 | Set-Content -Path (Join-Path $runDir "registry-gaps.json") -Encoding UTF8
$profileReport | ConvertTo-Json -Depth 8 | Set-Content -Path $ciProfileJson -Encoding UTF8
$secretScan | ConvertTo-Json -Depth 8 | Set-Content -Path $secretScanJson -Encoding UTF8

$specSyncGateJson = Join-Path $runDir "spec-sync-gate.json"
$specSyncGateMd = Join-Path $runDir "spec-sync-gate.md"
$specSyncGate | ConvertTo-Json -Depth 8 | Set-Content -Path $specSyncGateJson -Encoding UTF8
$specSyncGateMarkdown = New-SpecSyncGateMarkdown -ArtifactSync $specSyncResult -DescribeAlignment $sutDescribeAlignment
$specSyncGateMarkdown | Set-Content -Path $specSyncGateMd -Encoding UTF8

$markdown = New-SummaryMarkdown -Summary $summary -Tests $tests
$markdown | Set-Content -Path $summaryMd -Encoding UTF8

$html = New-SummaryHtml -Summary $summary -Tests $tests
$html | Set-Content -Path $summaryHtml -Encoding UTF8

$xml = New-JUnitXml -Summary $summary -Tests $tests
$xml | Set-Content -Path $junitXml -Encoding UTF8

$coverageMarkdown = New-CoverageMarkdown -Coverage $coverage
$coverageMarkdown | Set-Content -Path $coverageMd -Encoding UTF8

$coverageGateMarkdown = New-CoverageGateMarkdown -Gate $coverageGate
$coverageGateMarkdown | Set-Content -Path $coverageGateMd -Encoding UTF8

$jointSmokeGateMarkdown = New-JointSmokeGateMarkdown -Gate $jointSmokeGate
$jointSmokeGateMarkdown | Set-Content -Path $jointSmokeGateMd -Encoding UTF8

$releaseGateMarkdown = New-ReleaseGateMarkdown -Gate $releaseGate
$releaseGateMarkdown | Set-Content -Path $releaseGateMd -Encoding UTF8

$gapsMarkdown = New-UnresolvedMarkdown -Items $unresolved
if ($registryGaps.Count -gt 0) {
    $registryGapMarkdown = New-RegistryGapMarkdown -Gaps $registryGaps
    $gapsMarkdown = $gapsMarkdown + [Environment]::NewLine + $registryGapMarkdown
}
$gapsMarkdown | Set-Content -Path $gapsMd -Encoding UTF8

$ciProfileMarkdown = New-CiProfileMarkdown -ProfileReport $profileReport
$ciProfileMarkdown | Set-Content -Path $ciProfileMd -Encoding UTF8

$secretScanMarkdown = New-SecretScanMarkdown -SecretScan $secretScan
$secretScanMarkdown | Set-Content -Path $secretScanMd -Encoding UTF8

$isFullServerConformanceRun = Test-IsCompleteServerConformanceRun `
    -ProfileIncludesAllTests ([bool]$ciProfile.include_all_tests) `
    -CargoTestTarget $CargoTestTarget `
    -CargoTestFilter $CargoTestFilter
$isFullServerConformanceRun = $isFullServerConformanceRun -and -not $CargoTestPackage
if ($isFullServerConformanceRun) {
    Publish-ArtifactMirror -SourceDirectory $runDir -OutputRoot $OutputRoot -Channel "server-conformance"
}

Write-Host ""
Write-Host "Arkret Server Conformance Summary"
Write-Host "  status   : $($summary.status)"
Write-Host "  profile  : $($summary.profile)"
Write-Host "  runtime  : $($summary.runtime)"
Write-Host "  sut      : $($summary.sut)"
Write-Host "  passed   : $($summary.passed)"
Write-Host "  failed   : $($summary.failed)"
Write-Host "  ignored  : $($summary.ignored)"
Write-Host "  log      : $rawLog"
Write-Host "  transcript : $transcriptNdjson"
Write-Host "  report   : $summaryMd"
Write-Host "  junit    : $junitXml"
Write-Host "  html     : $summaryHtml"
Write-Host "  coverage : $coverageMd"
Write-Host "  gate     : $coverageGateMd"
Write-Host "  joint    : $jointSmokeGateMd"
Write-Host "  release  : $releaseGateMd"
Write-Host "  gaps     : $gapsMd"
Write-Host "  ci       : $ciProfileMd"
Write-Host "  secrets  : $secretScanMd"
Write-Host "  sync     : $specSyncGateMd"
Write-Host "  services : $serviceLogDir"

exit $exitCode
