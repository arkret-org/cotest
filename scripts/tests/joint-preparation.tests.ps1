$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../lib/build-freshness.ps1')
. (Join-Path $PSScriptRoot '../lib/joint-preparation.ps1')
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '../run-joint-e2e.ps1'), [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0] }
$parameter = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'PreparationConcurrency' }
if ($parameter.DefaultValue.Value -ne 0) { throw 'Preparation concurrency must default to automatic' }
foreach ($case in @(
    # Total GiB, available GiB, logical processors, expected slots.
    (16, 15, 16, 1), (23.8, 20, 16, 2), (31.8, 16, 8, 3),
    (64, 15, 16, 2), (64, 11, 16, 1), (64, 0, 16, 1),
    (64, 40, 2, 1), (64, 40, 6, 2), (80, 47, 28, 3)
)) {
    if ((Get-JointBuildCapacity $case[0] $case[1] $case[2]) -ne $case[3]) {
        throw "Unexpected build capacity for $case"
    }
}
foreach ($name in 'Start-ManagedCommand','Get-ArtifactFreshness') {
    $definition = $ast.Find({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    Invoke-Expression $definition.Extent.Text
}
$parent = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../artifacts/joint-preparation'))
$dir = Join-Path $parent ([guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $dir -Force
$activeBuilds = [Collections.Generic.List[object]]::new()
$PreparationConcurrency = 2
try {
    $bundle = Get-JointSavfoxBundle $dir
    if ($bundle.ArtifactRoot -ne (Join-Path $dir 'crates/server/static') -or
        'wasm/savfox_ui.js' -cnotin $bundle.RequiredArtifactPaths -or
        'wasm/savfox_ui_bg.wasm' -cnotin $bundle.RequiredArtifactPaths) {
        throw 'The build stamp must cover the published Savfox UI bundle'
    }
    foreach ($file in $bundle.RequiredArtifactPaths) {
        $path = Join-Path $bundle.ArtifactRoot $file
        $null = New-Item -ItemType File -Path $path -Force
        Set-Content $path 'original'
    }
    $binary = Join-Path $dir 'savfox'
    Set-Content $binary 'binary'
    $state = [pscustomobject]@{
        RepositoryRoot=$dir; Head='abc'; SourceSha256='a'*64; DirtySha256='b'*64
        RequiredTimeUtc=[DateTime]::UtcNow; BinaryTimeUtc=[DateTime]::UtcNow; RepositoryName='fixture'; RequiredBy='fixture'
    }
    function Get-ArtifactBuildRepositoryStates { $state }
    function Test-FixtureFreshness { (Get-ArtifactFreshness -ArtifactPath $binary -RepositoryRoots @($dir) @bundle).Fresh }
    if (Test-FixtureFreshness) { throw 'An unstamped binary must miss' }
    Write-ArtifactBuildStamp -ArtifactPath $binary -RepositoryStates @($state) @bundle | Out-Null
    if (-not (Test-FixtureFreshness)) { throw 'Identical Savfox inputs and output should hit' }
    $state.SourceSha256 = 'c'*64
    if (Test-FixtureFreshness) { throw 'Changed source passed' }
    $state.SourceSha256 = 'a'*64
    foreach ($path in @($binary, (Join-Path $bundle.ArtifactRoot 'assets/main.css'))) {
        $before = Get-Content $path -Raw
        Set-Content $path 'modified'
        if (Test-FixtureFreshness) { throw 'Changed artifact passed' }
        Set-Content $path $before -NoNewline
    }
    Remove-Item -LiteralPath (Join-Path $bundle.ArtifactRoot 'wasm/savfox_ui_bg.wasm')
    if (Test-FixtureFreshness) { throw 'Missing WASM passed' }

    $work = Join-Path $dir 'other'
    $null = New-Item -ItemType Directory $work
    $first = Start-ManagedCommand prepare-first 'Start-Sleep -Milliseconds 700' $dir $dir -PreparationTarget A
    $second = Start-ManagedCommand prepare-second 'Start-Sleep -Milliseconds 700' $work $dir -PreparationTarget B
    if ($activeBuilds.Count -ne 2) { throw 'Independent builds must overlap' }
    $third = Start-ManagedCommand prepare-third 'exit 0' $work $dir -PreparationTarget A
    if (-not $first.Process.HasExited -or -not $second.Process.HasExited) { throw 'Shared target or workspace raced' }
    Wait-JointBuildSlot -Active $activeBuilds -Drain
    & {
        # Keep two jobs active across probes, independent of child startup speed.
        $busy = [Collections.Generic.List[object]]::new()
        foreach ($key in 'A','B') {
            $busy.Add([pscustomobject]@{ Target=$key; Workspace=$key; Process=@{ HasExited=$false } })
        }
        $memory = [Collections.Generic.Queue[int]]::new()
        foreach ($sample in 8, 14, 24) { $memory.Enqueue($sample) }
        function Get-JointBuildResources {
            @{ TotalGiB = 32; AvailableGiB = $memory.Dequeue(); Processors = 8 }
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        function Start-Sleep([int]$Milliseconds) {
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Timed out waiting for automatic admission' }
            Microsoft.PowerShell.Utility\Start-Sleep -Milliseconds $Milliseconds
        }
        Wait-JointBuildSlot -Active $busy -Target C -Workspace C -Limit 0
        if ($memory.Count -or $busy.Count -ne 2) { throw 'Expected to admit a third job only after memory recovered' }
        # An explicit override must not query the exhausted resource fixture.
        Wait-JointBuildSlot -Active $busy -Target C -Workspace C -Limit 3
    }
    $PreparationConcurrency = 1
    $bad = Start-ManagedCommand prepare-bad 'exit 17' $work $dir -PreparationTarget B
    $rejected = $false
    try { Wait-JointBuildSlot -Active $activeBuilds -Drain }
    catch { $rejected = $_.Exception.Message.Contains('prepare-bad failed (exit=17)') }
    if (-not $rejected -or $activeBuilds.Count) { throw 'Missing failure or leaked build' }
    Write-Host 'PASS joint preparation and Savfox cache integrity'
} finally {
    Wait-JointBuildSlot -Active $activeBuilds -Drain
    if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($dir)) -ne $parent) { throw 'Unexpected cleanup path' }
    Remove-Item -LiteralPath $dir -Force -Recurse
}
