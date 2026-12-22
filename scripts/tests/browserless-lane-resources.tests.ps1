# Verify project resources and the current Playwright selection.
# Requires only `e2e/node_modules` -- no services, no browsers, no sibling
# repositories.

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$e2eRoot = Join-Path $repoRoot "e2e"
$runnerText = Get-Content -LiteralPath (Join-Path $repoRoot "scripts\run-joint-e2e.ps1") -Raw
$playwrightCli = Join-Path $e2eRoot "node_modules\playwright\cli.js"
if (-not (Test-Path -LiteralPath $playwrightCli -PathType Leaf)) {
    throw "Playwright CLI is not installed: $playwrightCli (run 'npm install' in e2e/)"
}

# The setup project. It is never selected directly; the browser lanes pull it in
# through `dependencies`, which is what makes its presence in a collection the
# signal this gate reads.
$setupProject = "inkson-build-id"

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Get-RunnerProjectList {
    param([Parameter(Mandatory = $true)][string]$Variable)

    $pattern = '\$script:' + $Variable + '\s*=\s*@\(([^)]*)\)'
    $match = [regex]::Match($runnerText, $pattern)
    Assert-True $match.Success "run-joint-e2e.ps1 no longer declares `$script:$Variable"
    return @([regex]::Matches($match.Groups[1].Value, '"([^"]+)"') |
        ForEach-Object { $_.Groups[1].Value })
}

function Invoke-PlaywrightList {
    param(
        [Parameter(Mandatory = $true)][string]$Project,
        [string]$Grep
    )

    $arguments = @($playwrightCli, "test", "--config", "playwright.config.ts", "--project=$Project", "--list")
    if ($Grep) { $arguments += @("--grep", $Grep) }
    Push-Location $e2eRoot
    try {
        $output = @(& node @arguments 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw "Playwright listing for project '$Project' failed:`n$($output -join [Environment]::NewLine)"
        }
    }
    finally {
        Pop-Location
    }

    $text = ($output -join "`n")
    $total = [regex]::Match($text, 'Total:\s+(\d+)\s+tests?\s+in\s+(\d+)\s+files?')
    Assert-True $total.Success "Playwright listing for '$Project' printed no total:`n$text"
    return [pscustomobject]@{
        project = $Project
        text    = $text
        tests   = [int]$total.Groups[1].Value
        files   = [int]$total.Groups[2].Value
        setup   = @([regex]::Matches($text, [regex]::Escape("[$setupProject]"))).Count
    }
}

# --- 1. The runner and the Playwright config must describe the same projects ---

# `@()` at the call site: a single-element list returned from a function
# unrolls to a scalar, and the emptiness check below needs an array.
$browserProjects = @(Get-RunnerProjectList -Variable "BrowserPlaywrightProjects")
$browserlessProjects = @(Get-RunnerProjectList -Variable "BrowserlessPlaywrightProjects")
Assert-True ($browserlessProjects.Count -gt 0) "the runner declares no browserless project"
Assert-True ($browserProjects -notcontains $setupProject) "the setup project must not be listed as a selectable browser project"
Assert-True ($browserlessProjects -notcontains $setupProject) "the setup project must not be listed as a browserless project"

# `config.projects` in the JSON report is the resolved project list, so a
# project added to playwright.config.ts and not to the runner's two lists is
# caught here rather than by a run that guesses at its resources.
Push-Location $e2eRoot
try {
    $reportJson = & node $playwrightCli test --config playwright.config.ts --project=$($browserlessProjects[0]) --list --reporter=json 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "Playwright JSON listing failed for project '$($browserlessProjects[0])'"
    }
}
finally {
    Pop-Location
}
$configuredProjects = @((($reportJson -join "`n") | ConvertFrom-Json).config.projects | ForEach-Object { $_.name })
$standalone = @(Get-RunnerProjectList -Variable "StandaloneBrowserProjects")
$known = @($browserProjects + $browserlessProjects + $standalone + $setupProject)
$unknown = @($configuredProjects | Where-Object { $_ -notin $known })
Assert-True ($unknown.Count -eq 0) (
    "playwright.config.ts declares project(s) the runner cannot classify: $($unknown -join ', '). " +
    "Add them to `$script:BrowserPlaywrightProjects or `$script:BrowserlessPlaywrightProjects in run-joint-e2e.ps1.")
$missing = @($known | Where-Object { $_ -notin $configuredProjects })
Assert-True ($missing.Count -eq 0) (
    "run-joint-e2e.ps1 names project(s) playwright.config.ts does not define: $($missing -join ', ')")

# --- 2. Browserless projects prepare no browser resources -------------------

foreach ($project in ($browserlessProjects + $standalone)) {
    $listing = Invoke-PlaywrightList -Project $project
    Assert-True ($listing.setup -eq 0) (
        "project '$project' collects the $setupProject setup project, so it prepares an Inkson bundle " +
        "despite having no Inkson dependency.")
    Assert-True ($listing.tests -gt 0) "project '$project' collects no tests; an empty lane reports green having tested nothing"
}

# The same assertion the other way round, so the check above cannot pass because
# collection stopped reporting the setup project at all.
foreach ($project in $browserProjects) {
    $listing = Invoke-PlaywrightList -Project $project
    Assert-True ($listing.setup -ge 1) (
        "browser project '$project' no longer collects the $setupProject setup project; " +
        "its build-id gate is not running.")
}

# Verify what Playwright actually collects. Native jobs have their own runner.
$ui = Get-Content -LiteralPath (Join-Path $PSScriptRoot "fixtures/ui-smoke-selection.json") -Raw | ConvertFrom-Json
$api = Get-Content -LiteralPath (Join-Path $repoRoot "config/api-test-selection.json") -Raw | ConvertFrom-Json
$lanes = @(
    @{ project = "chrome"; grep = $null; required = @() },
    @{ project = "chromium"; grep = $null; required = @() },
    @{ project = $ui.project; grep = $ui.selector; required = $ui.required_files },
    @{ project = "joint-inkson"; grep = $null; required = @() },
    @{ project = "joint-api"; grep = $null; required = @($api.specialized_api_lanes | ForEach-Object { $_ -replace '^cotest/e2e/tests/', '' }) }
)
foreach ($lane in $lanes) {
    $listing = Invoke-PlaywrightList -Project $lane.project -Grep $lane.grep
    Assert-True ($listing.tests -gt 0 -and $listing.files -gt 0) "$($lane.project) selected no tests"
    $normalized = $listing.text.Replace('\', '/')
    foreach ($file in $lane.required) {
        Assert-True ($normalized.Contains(" › ${file}:")) "$($lane.project) missing $file"
    }
    Write-Host "$($lane.project) collected $($listing.tests) tests in $($listing.files) files"
}

Write-Host "browserless-lane-resources.tests.ps1: PASS"
