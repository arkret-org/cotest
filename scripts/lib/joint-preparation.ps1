function Get-JointSavfoxBundle {
    param([Parameter(Mandatory)][string]$Root)
    # The executable has its own SHA-256. Bind its separately published Glory
    # directory to the same stamp, without writing metadata into served assets.
    @{
        ArtifactRoot = Join-Path $Root "crates/gateway-server/static"
        BundleEntry = "index.html"
        RequiredArtifactPaths = @("index.html", "assets/main.css", "assets/sapid.css",
            "wasm/savfox_gateway_glory.js", "wasm/savfox_gateway_glory_bg.wasm")
    }
}

function Wait-JointBuildSlot {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.List[object]]$Active,
        [string]$Target, [string]$Workspace, [int]$Limit, [switch]$Drain
    )
    $failure = $null
    while ($Active.Count) {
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
            if ($Active.Count -lt $Limit -and -not ($Active | Where-Object {
                $_.Target -eq $Target -or $_.Workspace -eq $Workspace
            })) { return }
        }
        if ($Active.Count) { Start-Sleep -Milliseconds 100 }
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
