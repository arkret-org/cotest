function Get-CoverageMatrix {
    param([Parameter(Mandatory = $true)][string]$RepoRoot)

    $configPath = Join-Path $RepoRoot "config\coverage-profiles.json"
    $config = Get-Content $configPath -Raw | ConvertFrom-Json
    $profiles = foreach ($profile in $config.profiles) {
        $implemented = @($profile.requirements | Where-Object { $_.status -eq "implemented" }).Count
        $partial = @($profile.requirements | Where-Object { $_.status -eq "partial" }).Count
        $pending = @($profile.requirements | Where-Object { $_.status -eq "pending" }).Count
        $skipped = @($profile.requirements | Where-Object { $_.status -eq "skipped" }).Count
        $failed = @($profile.requirements | Where-Object { $_.status -eq "failed" }).Count
        [pscustomobject]@{
            profile_id      = $profile.profile_id
            spec_ref        = $profile.spec_ref
            summary_status  = $profile.summary_status
            implemented     = $implemented
            partial         = $partial
            pending         = $pending
            skipped         = $skipped
            failed          = $failed
            requirements    = $profile.requirements
        }
    }

    [pscustomobject]@{
        generated_at = (Get-Date).ToString("o")
        profiles     = $profiles
    }
}

function New-CoverageMarkdown {
    param([Parameter(Mandatory = $true)]$Coverage)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# coverage matrix")
    $lines.Add("")
    $lines.Add("| Profile | Status | Implemented | Partial | Pending | Skipped | Failed |")
    $lines.Add("| --- | --- | --- | --- | --- | --- | --- | --- |")
    foreach ($profile in $Coverage.profiles) {
        $lines.Add("| $($profile.profile_id) | $($profile.summary_status) | $($profile.implemented) | $($profile.partial) | $($profile.pending) | $($profile.skipped) | $($profile.failed) |")
    }
    $lines.Add("")
    foreach ($profile in $Coverage.profiles) {
        $lines.Add("## $($profile.profile_id)")
        $lines.Add("")
        $lines.Add("| Requirement | Status | Sources |")
        $lines.Add("| --- | --- | --- |")
        foreach ($requirement in $profile.requirements) {
            $sources = if ($requirement.sources.Count -gt 0) { ($requirement.sources -join ", ") } else { "-" }
            $lines.Add("| $($requirement.name) | $($requirement.status) | $sources |")
        }
        $lines.Add("")
    }
    return ($lines -join [Environment]::NewLine)
}

function Get-EffectiveRequiredCoverageProfiles {
    param(
        [Parameter(Mandatory = $true)]$Profile,
        [string[]]$Overrides = @()
    )

    if ($Overrides.Count -gt 0) {
        return $Overrides
    }
    return @($Profile.required_coverage_profiles)
}

function Get-CoverageStatusRank {
    param([AllowNull()][string]$Status)

    switch ($Status) {
        "implemented" { return 3 }
        "partial" { return 2 }
        "skipped" { return 1 }
        "pending" { return 1 }
        "failed" { return 0 }
        default { return 0 }
    }
}

function Compare-CoverageToBaseline {
    param(
        [Parameter(Mandatory = $true)]$CurrentCoverage,
        [AllowNull()][string]$BaselinePath,
        [string[]]$RequiredProfiles = @(),
        [AllowNull()]$E2eCoverage,
        [ValidateSet("promised", "verified")]
        [string]$CoverageMode = "verified"
    )

    $regressions = New-Object System.Collections.Generic.List[object]
    $promisedCount = $null
    $verifiedCount = $null
    $verifiedRatio = $null
    if ($E2eCoverage -and $E2eCoverage.status -eq "available") {
        $promisedCount = $E2eCoverage.promised_count
        $verifiedCount = $E2eCoverage.verified_count
        $verifiedRatio = $E2eCoverage.verified_ratio
    }
    $coverageCountForGate = if ($CoverageMode -eq "verified") { $verifiedCount } else { $promisedCount }
    if ($null -ne $coverageCountForGate -and [int]$coverageCountForGate -le 0) {
        $regressions.Add([pscustomobject]@{
                profile_id      = "e2e"
                requirement     = "$CoverageMode coverage count"
                baseline_status = ">0"
                current_status  = "$coverageCountForGate"
            })
    }
    $verifiedOnlyPass = $true
    if ($null -ne $verifiedCount -and [int]$verifiedCount -le 0) {
        $verifiedOnlyPass = $false
    }
    $profileFilter = @($RequiredProfiles)
    if ($profileFilter.Count -eq 0) {
        $profileFilter = @($CurrentCoverage.profiles | ForEach-Object { $_.profile_id })
    }
    foreach ($currentProfile in @($CurrentCoverage.profiles)) {
        if ($profileFilter -notcontains $currentProfile.profile_id) {
            continue
        }
        foreach ($currentRequirement in @($currentProfile.requirements)) {
            if ($currentRequirement.status -eq "failed") {
                $regressions.Add([pscustomobject]@{
                        profile_id      = $currentProfile.profile_id
                        requirement     = $currentRequirement.name
                        baseline_status = "declared"
                        current_status  = "failed"
                    })
            }
        }
    }

    if (-not $BaselinePath -or -not (Test-Path $BaselinePath)) {
        return [pscustomobject]@{
            status            = if ($regressions.Count -gt 0) { "failed" } else { "skipped" }
            baseline_path     = $BaselinePath
            required_profiles = $profileFilter
            coverage_mode     = $CoverageMode
            promised_count    = $promisedCount
            verified_count    = $verifiedCount
            verified_ratio    = $verifiedRatio
            verified_only_pass = $verifiedOnlyPass
            regressions       = $regressions
            reason            = if ($regressions.Count -gt 0) { "current_requirement_failed" } else { "baseline_not_found" }
        }
    }

    $baseline = Get-Content $BaselinePath -Raw | ConvertFrom-Json

    foreach ($currentProfile in @($CurrentCoverage.profiles)) {
        if ($profileFilter -notcontains $currentProfile.profile_id) {
            continue
        }
        $baselineProfile = @($baseline.profiles | Where-Object { $_.profile_id -eq $currentProfile.profile_id }) | Select-Object -First 1
        if (-not $baselineProfile) {
            continue
        }
        foreach ($currentRequirement in @($currentProfile.requirements)) {
            $baselineRequirement = @($baselineProfile.requirements | Where-Object { $_.name -eq $currentRequirement.name }) | Select-Object -First 1
            if (-not $baselineRequirement) {
                continue
            }
            $currentRank = Get-CoverageStatusRank -Status $currentRequirement.status
            $baselineRank = Get-CoverageStatusRank -Status $baselineRequirement.status
            if ($currentRank -lt $baselineRank) {
                $regressions.Add([pscustomobject]@{
                        profile_id      = $currentProfile.profile_id
                        requirement     = $currentRequirement.name
                        baseline_status = $baselineRequirement.status
                        current_status  = $currentRequirement.status
                    })
            }
        }
    }

    return [pscustomobject]@{
        status            = if ($regressions.Count -gt 0) { "failed" } else { "passed" }
        baseline_path     = $BaselinePath
        required_profiles = $profileFilter
        coverage_mode     = $CoverageMode
        promised_count    = $promisedCount
        verified_count    = $verifiedCount
        verified_ratio    = $verifiedRatio
        verified_only_pass = $verifiedOnlyPass
        regressions       = $regressions
        reason            = $null
    }
}

function New-CoverageGateMarkdown {
    param([Parameter(Mandatory = $true)]$Gate)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# coverage gate")
    $lines.Add("")
    $lines.Add("- status: $($Gate.status)")
    if ($Gate.PSObject.Properties.Name -contains "coverage_mode") {
        $lines.Add("- coverage_mode: $($Gate.coverage_mode)")
    }
    if ($Gate.PSObject.Properties.Name -contains "promised_count") {
        $ratio = if ($null -ne $Gate.verified_ratio) { "{0:P1}" -f [double]$Gate.verified_ratio } else { "n/a" }
        $lines.Add("- promised: $($Gate.promised_count)")
        $lines.Add("- verified: $($Gate.verified_count) ($ratio)")
        $lines.Add("- verified_only_pass: $($Gate.verified_only_pass)")
    }
    if ($Gate.baseline_path) {
        $lines.Add("- baseline: $($Gate.baseline_path)")
    }
    if ($Gate.required_profiles.Count -gt 0) {
        $lines.Add("- required_profiles: $($Gate.required_profiles -join ', ')")
    }
    if ($Gate.reason) {
        $lines.Add("- reason: $($Gate.reason)")
    }
    $lines.Add("")
    if ($Gate.regressions.Count -eq 0) {
        $lines.Add("No coverage regressions detected.")
        return ($lines -join [Environment]::NewLine)
    }

    $lines.Add("| Profile | Requirement | Baseline | Current |")
    $lines.Add("| --- | --- | --- | --- |")
    foreach ($regression in $Gate.regressions) {
        $lines.Add("| $($regression.profile_id) | $($regression.requirement) | $($regression.baseline_status) | $($regression.current_status) |")
    }
    return ($lines -join [Environment]::NewLine)
}
