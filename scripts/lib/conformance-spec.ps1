function Resolve-PythonExe {
    foreach ($name in @("python", "python3", "py")) {
        $command = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) {
            return $command.Source
        }
    }

    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($root in @($env:LOCALAPPDATA, [Environment]::GetFolderPath("LocalApplicationData"), $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($root -and -not $roots.Contains($root)) {
            $roots.Add($root)
        }
    }

    $candidates = New-Object System.Collections.Generic.List[object]
    foreach ($root in $roots) {
        foreach ($pythonRoot in @(
                (Join-Path $root "Programs\Python"),
                (Join-Path $root "Python")
            )) {
            if (-not (Test-Path $pythonRoot)) {
                continue
            }
            foreach ($exe in @(Get-ChildItem -Path $pythonRoot -Recurse -Filter "python.exe" -ErrorAction SilentlyContinue)) {
                $candidates.Add($exe)
            }
        }
    }

    if ($candidates.Count -eq 0) {
        return $null
    }

    return ($candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
}

function Test-SpecArtifactSync {
    param(
        [Parameter(Mandatory = $true)][string]$SpecRoot,
        [AllowNull()][string]$PythonExe
    )

    $pipelineScript = Join-Path (Join-Path $SpecRoot "tools") "artifact_pipeline.py"
    if (-not (Test-Path $pipelineScript)) {
        return [pscustomobject]@{
            status = "skipped"
            reason = "artifact_pipeline.py not found"
            errors = @()
        }
    }

    if (-not $PythonExe -and $env:COTEST_PYTHON_EXE) {
        $PythonExe = $env:COTEST_PYTHON_EXE
    }
    if (-not $PythonExe) {
        $PythonExe = Resolve-PythonExe
    }
    if (-not $PythonExe) {
        return [pscustomobject]@{
            status = "skipped"
            reason = "python executable not found"
            errors = @()
            output = @()
        }
    }

    # `artifact_pipeline.py check` reports lint failures on stderr. Merging that
    # stderr into the output stream with `2>&1` while $ErrorActionPreference is
    # "Stop" promotes every stderr line to a terminating NativeCommandError,
    # which would abort report generation before the summary is written. A
    # failing lint is an expected, gracefully-degraded outcome (status =
    # "failed"), so relax the error action for just this native call and rely on
    # $LASTEXITCODE to classify the result.
    $previousErrorAction = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $PythonExe $pipelineScript check 2>&1
    }
    finally {
        $ErrorActionPreference = $previousErrorAction
    }
    $exitCode = $LASTEXITCODE
    $output = @($output | ForEach-Object { [string]$_ })
    $errors = @($output | Where-Object { $_ -match "^(ERROR|FAIL|DRIFT)" })

    [pscustomobject]@{
        status   = if ($exitCode -eq 0) { "passed" } else { "failed" }
        exit_code = $exitCode
        errors   = $errors
        output   = @($output)
    }
}

function Get-SutDescribeAlignment {
    param(
        [Parameter(Mandatory = $true)][string]$SpecArtifactsRoot,
        [string]$SutBaseUrl
    )

    if (-not $SutBaseUrl) {
        return [pscustomobject]@{
            status = "skipped"
            reason = "no SUT base URL"
            drifts = @()
        }
    }

    $drifts = New-Object System.Collections.Generic.List[object]

    # Check server describe endpoint
    $serverDescribe = $null
    try {
        $response = Invoke-RestMethod -Uri "$SutBaseUrl/server/describe" -Method Get -TimeoutSec 10 -ErrorAction Stop
        $serverDescribe = $response
    } catch {
        $drifts.Add([pscustomobject]@{
            endpoint = "/server/describe"
            issue    = "unreachable"
            detail   = $_.Exception.Message
        })
    }

    # Check integration describe endpoint
    $integrationDescribe = $null
    try {
        $response = Invoke-RestMethod -Uri "$SutBaseUrl/integration/describe" -Method Get -TimeoutSec 10 -ErrorAction Stop
        $integrationDescribe = $response
    } catch {
        $drifts.Add([pscustomobject]@{
            endpoint = "/integration/describe"
            issue    = "unreachable"
            detail   = $_.Exception.Message
        })
    }

    # Validate against spec registries if endpoints responded
    if ($serverDescribe) {
        $eventKindsPath = Join-Path $SpecArtifactsRoot "registry" "event-kind-registry.json"
        if (Test-Path $eventKindsPath) {
            $specRegistry = Get-Content $eventKindsPath -Raw | ConvertFrom-Json
            $specKinds = @($specRegistry.event_kinds | ForEach-Object { $_.kind })
            $sutKinds = @()
            if ($serverDescribe.supported_event_kinds) {
                $sutKinds = @($serverDescribe.supported_event_kinds)
            }
            $missing = @($specKinds | Where-Object { $_ -notin $sutKinds })
            if ($missing.Count -gt 0) {
                $drifts.Add([pscustomobject]@{
                    endpoint = "/server/describe"
                    issue    = "missing_event_kinds"
                    detail   = "$($missing.Count) spec event kinds not in SUT: $($missing[0..4] -join ', ')..."
                })
            }
        }
    }

    [pscustomobject]@{
        status             = if ($drifts.Count -eq 0) { "aligned" } else { "drift_detected" }
        server_describe    = $serverDescribe -ne $null
        integration_describe = $integrationDescribe -ne $null
        drifts             = $drifts.ToArray()
    }
}

function New-SpecSyncGateMarkdown {
    param(
        [Parameter(Mandatory = $true)]$ArtifactSync,
        [Parameter(Mandatory = $true)]$DescribeAlignment
    )

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("## Spec Artifact Sync Gate")
    $lines.Add("")

    # Artifact pipeline check
    $lines.Add("### Artifact Pipeline")
    $lines.Add("")
    $lines.Add("- status: $($ArtifactSync.status)")
    if (($ArtifactSync.PSObject.Properties.Name -contains "reason") -and $ArtifactSync.reason) {
        $lines.Add("- reason: $($ArtifactSync.reason)")
    }
    if ($ArtifactSync.errors.Count -gt 0) {
        $lines.Add("")
        $lines.Add("**Errors:**")
        foreach ($err in $ArtifactSync.errors) {
            $lines.Add("- $err")
        }
    }
    $lines.Add("")

    # SUT describe alignment
    $lines.Add("### SUT Describe Alignment")
    $lines.Add("")
    $lines.Add("- status: $($DescribeAlignment.status)")
    $lines.Add("- server_describe: $($DescribeAlignment.server_describe)")
    $lines.Add("- integration_describe: $($DescribeAlignment.integration_describe)")
    if ($DescribeAlignment.drifts.Count -gt 0) {
        $lines.Add("")
        $lines.Add("| Endpoint | Issue | Detail |")
        $lines.Add("| --- | --- | --- |")
        foreach ($drift in $DescribeAlignment.drifts) {
            $detail = ($drift.detail -replace '\|', '\|')
            if ($detail.Length -gt 120) {
                $detail = $detail.Substring(0, 120) + "..."
            }
            $lines.Add("| $($drift.endpoint) | $($drift.issue) | $detail |")
        }
    }
    $lines.Add("")

    return ($lines -join [Environment]::NewLine)
}
