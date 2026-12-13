param(
    [Parameter(Mandatory=$true)][string]$Workspace,
    [Parameter(Mandatory=$true)][string]$PreparationRoot,
    [Parameter(Mandatory=$true)][string]$WasmTestVersion
)
$ErrorActionPreference = 'Stop'
$Workspace = (Resolve-Path -LiteralPath $Workspace).Path
$PreparationRoot = [IO.Path]::GetFullPath($PreparationRoot)
$ownedRoot = [IO.Path]::GetFullPath((Join-Path $Workspace 'cotest/artifacts')) + [IO.Path]::DirectorySeparatorChar
if (!$PreparationRoot.StartsWith($ownedRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Preparation must belong to Cotest artifacts' }
if (Test-Path -LiteralPath $PreparationRoot) { throw 'Preparation root must be fresh' }
function Assert-PhysicalDDrivePath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ([IO.Path]::GetPathRoot($full) -ne 'D:\') {
        throw "Arkret local path must be on D: $full"
    }
    $cursor = [IO.DirectoryInfo]::new($full)
    while ($null -ne $cursor) {
        $item = Get-Item -LiteralPath $cursor.FullName -Force -ErrorAction SilentlyContinue
        if ($null -ne $item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Arkret path contains a link: $($cursor.FullName)"
        }
        $cursor = $cursor.Parent
    }
    return $full
}

Set-Location -LiteralPath $Workspace
$PreparationRoot = Assert-PhysicalDDrivePath $PreparationRoot
$env:CARGO_BUILD_JOBS = '1'
New-Item -ItemType Directory -Path $PreparationRoot | Out-Null
$scripts = Join-Path $Workspace 'cotest/scripts/rfc9420-kat'
$graph = Join-Path $PreparationRoot 'sdk-dependency-graph.json'
Set-Location -LiteralPath (Join-Path $Workspace 'cotest')
cargo metadata --locked --format-version 1 --filter-platform x86_64-pc-windows-msvc > $graph
if ($LASTEXITCODE) { throw 'SDK dependency metadata failed' }
Set-Location -LiteralPath $Workspace
python -B "$scripts/fetch-corpus.py" $Workspace "$PreparationRoot/corpus"
if ($LASTEXITCODE) { throw 'Fixed corpus acquisition failed' }
$fixture = Get-Content 'arkret/spec/v1/artifacts/fixtures/mls-rfc9420-kat-fixture.json' -Raw | ConvertFrom-Json
$adapter = Join-Path $PreparationRoot 'adapter'
python -B "$scripts/prepare-adapter.py" $Workspace $graph "$PreparationRoot/corpus/$($fixture.corpus.commit)" $adapter --wasm-test-version $WasmTestVersion
if ($LASTEXITCODE) { throw 'Native adapter preparation failed' }
$sdkGraph = Get-Content $graph -Raw | ConvertFrom-Json
$package = @($sdkGraph.packages | Where-Object name -EQ openmls)
if ($package.Count -ne 1) { throw 'SDK must resolve one OpenMLS package' }
$features = @((@($sdkGraph.resolve.nodes | Where-Object id -EQ $package[0].id))[0].features)
$metadataFeatures = @($features | ForEach-Object { "openmls/$_" }) -join ','
$metadataFeatureArgs = @()
$featureArgs = @()
if ($features.Count) { $metadataFeatureArgs = @('--features', $metadataFeatures); $featureArgs = @('--features', ($features -join ',')) }
Set-Location -LiteralPath "$adapter/source/openmls"
# The isolated test workspace has additional dev dependencies. Resolve them
# against the SDK seed, then keep the resulting lock immutable for the build.
cargo metadata @metadataFeatureArgs --format-version 1 --filter-platform x86_64-pc-windows-msvc > "$adapter/dependency-graph.json" 2> "$adapter/resolve.log"
if ($LASTEXITCODE) { throw 'Native test dependency resolution failed' }
Set-Location -LiteralPath $Workspace
python -B "$scripts/verify-component-inputs.py" $Workspace $graph $adapter
if ($LASTEXITCODE) { throw 'Native production component binding failed' }
rustc -vV > "$adapter/toolchain.txt"
Set-Location -LiteralPath "$adapter/source/openmls"
cargo metadata --locked @metadataFeatureArgs --format-version 1 --no-deps > "$adapter/build-metadata.json"
if ($LASTEXITCODE) { throw 'Native target metadata failed' }
cargo test --locked -j 1 -p openmls @featureArgs --lib arkret_fixed_corpus --no-run --message-format=json > "$adapter/build-messages.ndjson" 2> "$adapter/build.log"
if ($LASTEXITCODE) { throw 'Native KAT component compilation failed' }
Set-Location -LiteralPath $Workspace
python -B "$scripts/verify-component-inputs.py" $Workspace $graph $adapter --output "$adapter/verified-component-inputs-after-build.json"
if ($LASTEXITCODE) { throw 'Post-build source binding failed' }
python -B "$scripts/freeze-native-artifact.py" $Workspace $adapter
if ($LASTEXITCODE) { throw 'Native artifact preservation failed' }
python -B "$scripts/archive-native-source.py" $Workspace $graph $adapter
if ($LASTEXITCODE) { throw 'Native source preservation failed' }
Write-Output "COTEST_RFC9420_ADAPTER=$adapter"
Write-Output 'Native KAT build is ready; no vector execution credit was granted.'
