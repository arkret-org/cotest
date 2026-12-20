function Parse-CotestLog {
    <#
    .SYNOPSIS
    Parse a raw Cargo test log into per-test records plus per-invocation footer
    counts, then reconcile the two.

    .DESCRIPTION
    libtest prints an ignored test either as `test <name> ... ignored` or as
    `test <name> ... ignored, <reason>`. A regex anchored on `ignored$` silently
    drops every reason-carrying line, which is how a 27-ignored run reported 5.

    The `test result:` footer is the count truth source; the per-test lines
    supply names and detail. Both are parsed, and the caller MUST treat a
    mismatch as a report-integrity failure rather than publishing a partial
    list. `invocation` distinguishes same-named tests across binaries.
    #>
    param([Parameter(Mandatory = $true)][string]$LogPath)

    $tests = New-Object System.Collections.Generic.List[object]
    $footers = New-Object System.Collections.Generic.List[object]
    $invocation = "unknown"
    $package = "unknown"
    $selection = "unknown"
    $pendingTest = $null
    $splitResultConsumed = $false
    $framingFailed = $false

    $lines = @(Get-Content -LiteralPath $LogPath)
    $nativeReports = @{}
    $section = -1
    foreach ($line in $lines) {
        if ($line -match '^=== cotest invocation: cotest(?:-inkson-client-tests)?/.+ ===$') {
            $section++
        } elseif ($line -cmatch '^=== cotest native results: (?<payload>.+) ===$') {
            if ($section -lt 0 -or $nativeReports.ContainsKey($section)) {
                throw 'Native libtest report has no unique Cargo invocation'
            }
            $report = $Matches.payload | ConvertFrom-Json -ErrorAction Stop
            if ($report.schema_version -ne 1 -or $null -eq $report.cargo_exit_code -or
                'invocations' -notin $report.PSObject.Properties.Name) {
                throw 'Invalid native libtest report schema'
            }
            $nativeReports[$section] = $report
        }
    }
    $section = -1
    $useNativeResults = $false
    foreach ($line in $lines) {
        # Cargo can force SGR styling even on redirected output.
        $line = [regex]::Replace($line, '\x1B\[[0-9;:]*m', '')
        if ($line -match '^=== cotest invocation: (?<selection>(?<package>cotest(?:-inkson-client-tests)?)/.+) ===$') {
            if ($null -ne $pendingTest) { $framingFailed = $true; $pendingTest = $null }
            $splitResultConsumed = $false
            $package = $Matches.package
            $selection = $Matches.selection
            $section++
            $useNativeResults = $nativeReports.ContainsKey($section)
            if ($useNativeResults) {
                foreach ($nativeInvocation in $nativeReports[$section].invocations) {
                    if (-not $nativeInvocation.binary -or $null -eq $nativeInvocation.exit_code -or
                        'tests' -notin $nativeInvocation.PSObject.Properties.Name) {
                        throw 'Native libtest binary identity or results are missing'
                    }
                    foreach ($test in $nativeInvocation.tests) {
                        if (-not $test.name -or $test.status -cnotin @('passed', 'failed', 'ignored')) {
                            throw 'Invalid native libtest result'
                        }
                        $tests.Add([pscustomobject]@{
                            name = $test.name
                            status = $test.status
                            reason = if ('reason' -in $test.PSObject.Properties.Name) { $test.reason } else { $null }
                            invocation = $nativeInvocation.binary
                            package = $package
                            selection = $selection
                        })
                    }
                }
            }
            continue
        }
        if ($line -cmatch '^\s*Running (?<target>.+)$') {
            if ($null -ne $pendingTest) { $framingFailed = $true; $pendingTest = $null }
            $splitResultConsumed = $false
            $invocation = $Matches.target.Trim()
            continue
        }
        if ($line -cmatch '^\s*Doc-tests (?<target>.+)$') {
            if ($null -ne $pendingTest) { $framingFailed = $true; $pendingTest = $null }
            $splitResultConsumed = $false
            $invocation = "doc-tests " + $Matches.target.Trim()
            continue
        }
        if ($useNativeResults -and $line -notmatch '^test result: ') {
            continue
        }
        $wasSplitResult = $false
        if ($line -cmatch '^(ok|FAILED|ignored)(?:, .*)?$') {
            if ($null -ne $pendingTest) {
                # Serial nocapture emits its name before arbitrary diagnostics,
                # then writes the result on a separate line.
                $line = "test $pendingTest ... $line"
                $pendingTest = $null
                $wasSplitResult = $true
            } elseif ($splitResultConsumed) {
                # Two result-shaped lines are ambiguous, never a guessed pass.
                $framingFailed = $true
                continue
            }
        }
        if ($line -match '^test (?<name>.+?) \.\.\. (?<status>ok|FAILED|ignored)(?:, (?<reason>.*))?$') {
            if ($null -ne $pendingTest) { $framingFailed = $true; $pendingTest = $null }
            $splitResultConsumed = $wasSplitResult
            $status = switch ($Matches.status) {
                "ok" { "passed" }
                "FAILED" { "failed" }
                "ignored" { "ignored" }
            }
            $tests.Add([pscustomobject]@{
                    name       = $Matches.name
                    status     = $status
                    reason     = if ($Matches.ContainsKey("reason") -and $Matches.reason) { $Matches.reason } else { $null }
                    invocation = $invocation
                    package = $package
                    selection = $selection
                })
            continue
        }
        if ($line -match '^test (?<name>.+?) \.\.\.(?: .*)?$') {
            if ($null -ne $pendingTest) { $framingFailed = $true }
            $pendingTest = $Matches.name
            $splitResultConsumed = $false
            continue
        }
        if ($line -match '^test result: \w+\. (?<passed>\d+) passed; (?<failed>\d+) failed; (?<ignored>\d+) ignored') {
            if ($null -ne $pendingTest) { $framingFailed = $true; $pendingTest = $null }
            $splitResultConsumed = $false
            $footers.Add([pscustomobject]@{
                    invocation = $invocation
                    package = $package
                    selection = $selection
                    passed     = [int]$Matches.passed
                    failed     = [int]$Matches.failed
                    ignored    = [int]$Matches.ignored
                })
        }
    }

    $perTest = [pscustomobject]@{
        passed  = @($tests | Where-Object { $_.status -eq "passed" }).Count
        failed  = @($tests | Where-Object { $_.status -eq "failed" }).Count
        ignored = @($tests | Where-Object { $_.status -eq "ignored" }).Count
    }
    $footerTotals = [pscustomobject]@{
        passed  = 0
        failed  = 0
        ignored = 0
    }
    foreach ($footer in $footers) {
        $footerTotals.passed += $footer.passed
        $footerTotals.failed += $footer.failed
        $footerTotals.ignored += $footer.ignored
    }
    $integrity = if (
        -not $framingFailed -and $null -eq $pendingTest -and
        $perTest.passed -eq $footerTotals.passed -and
        $perTest.failed -eq $footerTotals.failed -and
        $perTest.ignored -eq $footerTotals.ignored
    ) { "passed" } else { "failed" }

    # Publish plain arrays, not the List[object] accumulators. PowerShell 7.6.5
    # throws `Argument types do not match` on the `@(...)` array subexpression
    # when the operand is a System.Collections.Generic.List[object], so a caller
    # writing the idiomatic `@($parsedLog.tests)` would abort the whole report
    # after every test had already run.
    return [pscustomobject]@{
        tests         = $tests.ToArray()
        footers       = $footers.ToArray()
        per_test      = $perTest
        footer_totals = $footerTotals
        integrity     = $integrity
    }
}

function ConvertTo-XmlSafe {
    param([AllowNull()][string]$Value)

    return [System.Security.SecurityElement]::Escape($Value)
}

function ConvertTo-HtmlSafe {
    param([AllowNull()][string]$Value)

    return [System.Net.WebUtility]::HtmlEncode($Value)
}

function New-SummaryMarkdown {
    param(
        [Parameter(Mandatory = $true)]$Summary,
        [Parameter(Mandatory = $true)]$Tests
    )

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# Arkret Server Conformance summary")
    $lines.Add("")
    if ($Summary.PSObject.Properties.Name -contains "e2e_coverage_status") {
        $ratio = if ($null -ne $Summary.e2e_coverage_verified_ratio) { "{0:P1}" -f [double]$Summary.e2e_coverage_verified_ratio } else { "n/a" }
        $lines.Add("Promised: $($Summary.e2e_coverage_promised_count) / Verified: $($Summary.e2e_coverage_verified_count) ($ratio)")
        $lines.Add("")
        $lines.Add("| Coverage mode | Promised | Verified | Verified ratio | Verified-only pass |")
        $lines.Add("|---|---:|---:|---:|---|")
        $lines.Add("| $($Summary.coverage_mode) | $($Summary.e2e_coverage_promised_count) | $($Summary.e2e_coverage_verified_count) | $ratio | $($Summary.coverage_gate_verified_only_pass) |")
        $lines.Add("")
    }
    if (($Summary.PSObject.Properties.Name -contains "journey_coverage_rows") -and $Summary.journey_coverage_rows.Count -gt 0) {
        $lines.Add("## Journey Coverage")
        $lines.Add("")
        $lines.Add("| Journey | Live verified | Promised | Domain-fallback promised | Rust-scenario promised | Blocking |")
        $lines.Add("|---|---:|---:|---:|---:|---:|")
        foreach ($journey in $Summary.journey_coverage_rows) {
            $fallbackPromised = if ($journey.PSObject.Properties.Name -contains "domain_fallback_promised") { $journey.domain_fallback_promised } else { "n/a" }
            $rustScenarioPromised = if ($journey.PSObject.Properties.Name -contains "rust_scenario_promised") { $journey.rust_scenario_promised } else { "n/a" }
            $liveVerified = if ($journey.PSObject.Properties.Name -contains "live_verified") { $journey.live_verified } else { $journey.verified }
            $lines.Add("| $($journey.id) | $liveVerified | $($journey.promised) | $fallbackPromised | $rustScenarioPromised | $($journey.blocking) |")
        }
        $lines.Add("")
    }
    $lines.Add("- status: $($Summary.status)")
    $lines.Add("- profile: $($Summary.profile)")
    $lines.Add("- runtime: $($Summary.runtime)")
    $lines.Add("- sut: $($Summary.sut)")
    $lines.Add("- started_at: $($Summary.started_at)")
    $lines.Add("- finished_at: $($Summary.finished_at)")
    $lines.Add("- duration_seconds: $($Summary.duration_seconds)")
    $lines.Add("- exit_code: $($Summary.exit_code)")
    $lines.Add("- passed: $($Summary.passed)")
    $lines.Add("- failed: $($Summary.failed)")
    $lines.Add("- ignored: $($Summary.ignored)")
    $lines.Add("- raw_log: $($Summary.raw_log)")
    $lines.Add("- transcript: $($Summary.transcript_path)")
    $lines.Add("- junit_xml: $($Summary.junit_xml)")
    $lines.Add("- html_report: $($Summary.html_report)")
    $lines.Add("- metadata: $($Summary.metadata_path)")
    $lines.Add("- coverage_matrix: $($Summary.coverage_matrix_path)")
    if ($Summary.PSObject.Properties.Name -contains "journey_coverage_path") {
        $lines.Add("- journey_coverage: $($Summary.journey_coverage_path) ($($Summary.journey_coverage_status))")
    }
    if ($Summary.PSObject.Properties.Name -contains "fixme_debt_path") {
        $lines.Add("- fixme_debt: $($Summary.fixme_debt_path) ($($Summary.fixme_debt_status))")
    }
    $lines.Add("- coverage_gate: $($Summary.coverage_gate_path) ($($Summary.coverage_gate_status))")
    $lines.Add("- joint_smoke_gate: $($Summary.joint_smoke_gate_path) ($($Summary.joint_smoke_status))")
    $lines.Add("- release_gate: $($Summary.release_gate_path) ($($Summary.release_gate_status))")
    $lines.Add("- unresolved_gaps: $($Summary.unresolved_gaps_path)")
    $lines.Add("- ci_profile: $($Summary.ci_profile_path)")
    $lines.Add("- secret_scan: $($Summary.secret_scan_path) ($($Summary.secret_scan_status))")
    $lines.Add("")

    $failed = @($Tests | Where-Object { $_.status -eq "failed" })
    if ($failed.Count -gt 0) {
        $lines.Add("## Failed tests")
        $lines.Add("")
        foreach ($test in $failed) {
            $lines.Add("- $($test.name)")
        }
        $lines.Add("")
    }

    $lines.Add("## Tests")
    $lines.Add("")
    $lines.Add("| Status | Test |")
    $lines.Add("| --- | --- |")
    foreach ($test in $Tests) {
        $lines.Add("| $($test.status) | $($test.name) |")
    }

    return ($lines -join [Environment]::NewLine)
}

function New-SummaryHtml {
    param(
        [Parameter(Mandatory = $true)]$Summary,
        [Parameter(Mandatory = $true)]$Tests
    )

    $rows = foreach ($test in $Tests) {
        $statusClass = switch ($test.status) {
            "passed" { "passed" }
            "failed" { "failed" }
            default { "ignored" }
        }
        "<tr class='$statusClass'><td>$(ConvertTo-HtmlSafe $test.status)</td><td>$(ConvertTo-HtmlSafe $test.name)</td></tr>"
    }

    @"
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Arkret Server Conformance summary</title>
  <style>
    body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; background: #f5f7fb; color: #172033; }
    .card { background: white; border-radius: 12px; padding: 20px; box-shadow: 0 6px 24px rgba(23,32,51,0.08); margin-bottom: 20px; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #dbe2f0; }
    th { background: #eef3fb; }
    .passed td:first-child { color: #0a7a2f; font-weight: 600; }
    .failed td:first-child { color: #b42318; font-weight: 600; }
    .ignored td:first-child { color: #6b7280; font-weight: 600; }
    .metrics { display: grid; grid-template-columns: repeat(3, minmax(140px, 1fr)); gap: 12px; }
    .metric { background: #eef3fb; border-radius: 10px; padding: 12px; }
    .metric strong { display: block; font-size: 20px; margin-top: 6px; }
    code { background: #eef3fb; padding: 2px 6px; border-radius: 6px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Arkret Server Conformance summary</h1>
    <p>Status: <strong>$(ConvertTo-HtmlSafe $Summary.status)</strong></p>
    <p>Profile: <code>$(ConvertTo-HtmlSafe $Summary.profile)</code></p>
    <p>Runtime: <code>$(ConvertTo-HtmlSafe $Summary.runtime)</code></p>
    <p>SUT: <code>$(ConvertTo-HtmlSafe $Summary.sut)</code></p>
    <div class="metrics">
      <div class="metric">Passed<strong>$($Summary.passed)</strong></div>
      <div class="metric">Failed<strong>$($Summary.failed)</strong></div>
      <div class="metric">Ignored<strong>$($Summary.ignored)</strong></div>
    </div>
  </div>
  <div class="card">
    <h2>Artifacts</h2>
    <p>raw log: <code>$(ConvertTo-HtmlSafe $Summary.raw_log)</code></p>
    <p>transcript: <code>$(ConvertTo-HtmlSafe $Summary.transcript_path)</code></p>
    <p>junit xml: <code>$(ConvertTo-HtmlSafe $Summary.junit_xml)</code></p>
    <p>coverage matrix: <code>$(ConvertTo-HtmlSafe $Summary.coverage_matrix_path)</code></p>
    <p>coverage gate: <code>$(ConvertTo-HtmlSafe $Summary.coverage_gate_path)</code> ($(ConvertTo-HtmlSafe $Summary.coverage_gate_status))</p>
    <p>joint smoke gate: <code>$(ConvertTo-HtmlSafe $Summary.joint_smoke_gate_path)</code> ($(ConvertTo-HtmlSafe $Summary.joint_smoke_status))</p>
    <p>release gate: <code>$(ConvertTo-HtmlSafe $Summary.release_gate_path)</code> ($(ConvertTo-HtmlSafe $Summary.release_gate_status))</p>
    <p>unresolved gaps: <code>$(ConvertTo-HtmlSafe $Summary.unresolved_gaps_path)</code></p>
    <p>ci profile: <code>$(ConvertTo-HtmlSafe $Summary.ci_profile_path)</code></p>
    <p>secret scan: <code>$(ConvertTo-HtmlSafe $Summary.secret_scan_path)</code> ($(ConvertTo-HtmlSafe $Summary.secret_scan_status))</p>
  </div>
  <div class="card">
    <h2>Tests</h2>
    <table>
      <thead><tr><th>Status</th><th>Test</th></tr></thead>
      <tbody>
        $($rows -join [Environment]::NewLine)
      </tbody>
    </table>
  </div>
</body>
</html>
"@
}

function New-JUnitXml {
    param(
        [Parameter(Mandatory = $true)]$Summary,
        [Parameter(Mandatory = $true)]$Tests
    )

    $testCases = foreach ($test in $Tests) {
        $name = ConvertTo-XmlSafe $test.name
        switch ($test.status) {
            "failed" {
                "<testcase classname='server-conformance' name='$name'><failure message='test failed'>See raw log: $([System.Security.SecurityElement]::Escape($Summary.raw_log))</failure></testcase>"
            }
            "ignored" {
                "<testcase classname='server-conformance' name='$name'><skipped /></testcase>"
            }
            default {
                "<testcase classname='server-conformance' name='$name' />"
            }
        }
    }

    @"
<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="Arkret Server Conformance" tests="$($Tests.Count)" failures="$($Summary.failed)" skipped="$($Summary.ignored)" time="$($Summary.duration_seconds)">
    <properties>
      <property name="suite_kind" value="server-conformance" />
      <property name="profile" value="$([System.Security.SecurityElement]::Escape($Summary.profile))" />
    </properties>
    $($testCases -join [Environment]::NewLine)
  </testsuite>
</testsuites>
"@
}
