function Get-JointSavfoxBundle {
    param([Parameter(Mandatory)][string]$Root)
    # The executable has its own SHA-256. Bind its separately published Glory
    # directory to the same stamp, without writing metadata into served assets.
    @{
        ArtifactRoot = Join-Path $Root "crates/server/static"
        BundleEntry = "index.html"
        RequiredArtifactPaths = @("index.html", "assets/main.css", "assets/sapid.css",
            "wasm/savfox_ui.js", "wasm/savfox_ui_bg.wasm")
    }
}

function Get-JointBuildCapacity {
    param([double]$TotalGiB, [double]$AvailableGiB, [int]$Processors)
    # Allow for firmware-reserved RAM on nominal 24 and 32 GiB hosts.
    if ($TotalGiB -ge 31 -and $Processors -ge 8 -and $AvailableGiB -ge 16) { return 3 }
    if ($TotalGiB -ge 23 -and $Processors -ge 4 -and $AvailableGiB -ge 12) { return 2 }
    return 1
}

function Get-JointBuildResources {
    $total = [GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes
    $available = 0
    try {
        if ($IsWindows) {
            $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            $available = $os.FreePhysicalMemory * 1KB
        } elseif ($IsLinux) {
            $line = Select-String -Path /proc/meminfo -Pattern '^MemAvailable:\s+(\d+)' -ErrorAction Stop
            $available = [long]$line.Matches[0].Groups[1].Value * 1KB
            $group = '/sys/fs/cgroup'
            if (Test-Path "$group/memory.max") {
                $max = Get-Content "$group/memory.max" -ErrorAction Stop
                if ($max -ne 'max') {
                    $used = [long](Get-Content "$group/memory.current" -ErrorAction Stop)
                    $available = [Math]::Min([long]$available, [long]$max - $used)
                }
            }
        } elseif ($IsMacOS) {
            $stats = vm_stat
            if ($LASTEXITCODE -ne 0 -or $stats[0] -notmatch 'page size of (\d+) bytes') { throw 'vm_stat unavailable' }
            $pageSize = [long]$Matches[1]
            foreach ($line in $stats) {
                if ($line -match '^Pages (free|inactive):\s+(\d+)') { $available += $pageSize * [long]$Matches[2] }
            }
        }
    } catch {
        Write-Verbose "Cannot read available memory: $_"
        $available = 0
    }
    @{ TotalGiB = $total / 1GB; AvailableGiB = $available / 1GB; Processors = [Environment]::ProcessorCount }
}

function Wait-JointBuildSlot {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.List[object]]$Active,
        [string]$Target, [string]$Workspace, [int]$Limit, [switch]$Drain
    )
    $failure = $null
    $nextProbe = [DateTime]::MinValue
    $capacity = $Limit
    $lastReported = 0
    while ($true) {
        foreach ($build in $Active.ToArray()) {
            if (-not $build.Process.HasExited) { continue }
            $build.Process.WaitForExit()
            $build.Process.Refresh()
            $null = $Active.Remove($build)
            if ($build.Process.ExitCode -ne 0 -and -not $failure) {
                $failure = "preparing $($build.Name) failed (exit=$($build.Process.ExitCode)); see $($build.Log)"
            }
        }
        if (-not $Drain) {
            if ($failure) { throw $failure }
            if (-not ($Active | Where-Object {
                $_.Target -eq $Target -or $_.Workspace -eq $Workspace
            })) {
                if ($Limit -eq 0 -and [DateTime]::UtcNow -ge $nextProbe) {
                    $resources = Get-JointBuildResources
                    $capacity = Get-JointBuildCapacity @resources
                    $nextProbe = [DateTime]::UtcNow.AddSeconds(2)
                    if ($lastReported -ne $capacity) {
                        Write-Host ("Auto preparation: limit={0}, active={1}, CPUs={2}, RAM={3:N1} GiB, available={4:N1} GiB" -f
                            $capacity, $Active.Count, $resources.Processors, $resources.TotalGiB, $resources.AvailableGiB)
                        $lastReported = $capacity
                    }
                }
                if ($Active.Count -lt $capacity) { return }
            }
        }
        if (-not $Active.Count) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($failure) { throw $failure }
}

function Complete-JointPreparation {
    param($Tasks, $Timings, [string]$RunDirectory)
    foreach ($task in $Tasks) {
        $duration = [Math]::Round(($task.Service.Process.ExitTime - $task.Service.Started).TotalSeconds, 3)
        $exitCode = $task.Service.Process.ExitCode
        $artifactExists = Test-Path -LiteralPath $task.Artifact -PathType Leaf
        # Static HTML retains its source mtime. Check the generated WASM for
        # a browser build, while the stamp below binds every required member.
        $updatedArtifact = if ($task.PSObject.Properties["UpdatedArtifact"]) { $task.UpdatedArtifact } else { $task.Artifact }
        $artifactUpdated = (Test-Path -LiteralPath $updatedArtifact -PathType Leaf) -and `
            (Get-Item -LiteralPath $updatedArtifact -Force).LastWriteTimeUtc -ge $task.Service.Started.ToUniversalTime().AddSeconds(-2)
        if (($null -ne $exitCode -and $exitCode -ne 0) -or -not $artifactExists) {
            throw "preparing $($task.Name) failed (exit=$exitCode, artifact_updated=$artifactUpdated); see $($task.Service.Stdout) and $($task.Service.Stderr)"
        }
        $status = "built"
        if (-not $artifactUpdated) {
            if (-not $task.AllowUnchangedArtifact) {
                throw "preparing $($task.Name) failed (exit=$exitCode, artifact_updated=False); see $($task.Service.Stdout) and $($task.Service.Stderr)"
            }
            # Cargo may verify unchanged executable bytes without relinking.
            # The content-bound stamp below records this actual successful
            # build; preserve the executable's natural filesystem timestamp.
            $status = "verified-cargo-cache-hit"
        }
        $artifactRoot = if ($task.PSObject.Properties["ArtifactRoot"]) { $task.ArtifactRoot } else { $null }
        $repositoryStates = @(Get-ArtifactBuildRepositoryStates -ArtifactPath $task.Artifact -RepositoryRoots $task.RepositoryRoots -ArtifactRoot $artifactRoot)
        Assert-BuildInputStatesUnchanged -Before $task.BuildInputsBefore -After $repositoryStates -DiagnosticPath (Join-Path $RunDirectory ("preflight-build-input-mismatch-" + $task.Name + ".json"))
        $requiredArtifactPaths = if ($task.PSObject.Properties["RequiredArtifactPaths"]) { $task.RequiredArtifactPaths } else { @() }
        $entry = if ($task.PSObject.Properties["BundleEntry"]) { $task.BundleEntry }
        Write-ArtifactBuildStamp -ArtifactPath $task.Artifact -RepositoryStates $repositoryStates -ArtifactRoot $artifactRoot -RequiredArtifactPaths $requiredArtifactPaths -BundleEntry $entry | Out-Null
        $Timings.Add([pscustomobject]@{ name = $task.Name; status = $status; duration_seconds = $duration; detail = $task.Artifact })
    }
}
