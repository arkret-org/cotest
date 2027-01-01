param(
    [Parameter(Mandatory = $true)][string]$WorkspaceRoot,
    [Parameter(Mandatory = $true)][string]$RunDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'build-freshness.ps1')
. (Join-Path $PSScriptRoot 'joint-frozen-inputs.ps1')

$freeze = Get-Content -Raw -LiteralPath (Join-Path $RunDirectory 'source-freeze.json') | ConvertFrom-Json
$expected = @('cotest', 'coland', 'coauth', 'arkret', 'arkret-rust-sdk', 'garth', 'chime', 'bridges', 'inkson', 'floria', 'flagon', 'savfox')
if ($freeze.recorded_repositories -ne $expected.Count -or $freeze.inputs.Count -ne $expected.Count -or
    (Compare-Object $expected @($freeze.inputs.repository) -CaseSensitive)) {
    throw 'Joint source inventory is incomplete or unexpected'
}
$states = [System.Collections.Generic.List[object]]::new()
foreach ($entry in $freeze.inputs) {
    $repository = if ($entry.repository -eq 'savfox') {
        Join-Path (Split-Path -Parent $WorkspaceRoot) 'savfox-ai/savfox'
    } else {
        Join-Path $WorkspaceRoot $entry.repository
    }
    if ((Invoke-BuildInputGit -RepositoryRoot $repository -Arguments @('rev-parse', '--show-prefix')).Trim()) {
        throw "Joint input is missing its own checkout for $($entry.repository)"
    }
    $state = Get-RepositoryBuildInputState -RepositoryRoot $repository -BinaryPath (Join-Path $RunDirectory 'source-freeze-anchor') -ArtifactRoot $RunDirectory
    if ((Get-BuildInputDigest -Value $state.RepositoryRoot) -cne $entry.source_id -or
        $state.Head -cne $entry.head -or $state.SourceSha256 -cne $entry.source_sha256 -or
        $state.DirtySha256 -cne $entry.dirty_sha256 -or $state.BuildInputCount -ne $entry.input_count) {
        throw "Joint inputs differ from current checkout for $($entry.repository)"
    }
    $states.Add($state)
}
$manifest = Join-Path $RunDirectory 'build-evidence/joint-inputs.json'
if (Test-Path -LiteralPath $manifest) {
    $bundle = Get-Content -Raw -LiteralPath $manifest | ConvertFrom-Json
    $snapshot = [pscustomobject]@{ Unknown = @(); States = @($states.ToArray()) }
    if ((Get-JointFrozenSourceDigest $snapshot) -cne $bundle.sources_sha256) {
        throw 'Joint bundle sources differ from the verified inputs'
    }
}
