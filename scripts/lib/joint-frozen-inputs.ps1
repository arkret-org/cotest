# Frozen readers share the build lock, but reserve distinct port blocks across
# plans. An ordinary runner retains exclusive access to the same lock file.
function Open-JointPortBlock {
    param([string]$Root, [int]$Start, [int]$End)
    for ($first = $Start; $first + 127 -le $End; $first += 128) {
        try {
            $handle = [IO.File]::Open((Join-Path $Root "ports-$first.lock"),
                [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        } catch [IO.IOException] {
            if (($_.Exception.HResult -band 0xffff) -notin @(11, 32, 33, 35)) { throw }
            continue
        }
        # Leave room for the managed three-Station stack including metrics and
        # mocks. Get-FreeTcpPort still checks each port again at allocation.
        $required = 24
        $available = 0
        try {
            for ($port = $first; $port -lt $first + 128; $port++) {
                if ((Test-TcpPortExcluded $port) -or -not (Test-TcpPortBindable $port)) { continue }
                if (++$available -ge $required) {
                    return [pscustomobject]@{ Start = $first; End = $first + 127; Handle = $handle }
                }
            }
        } finally {
            if ($available -lt $required) { $handle.Dispose() }
        }
    }
    throw 'No free joint runner TCP port block'
}

function Get-JointFrozenHash {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}

function Get-JointFrozenSourceDigest {
    param($Snapshot)
    if ($Snapshot.Unknown.Count -or -not $Snapshot.States.Count) { throw 'Incomplete frozen source identity' }
    $sources = @(foreach ($state in $Snapshot.States | Sort-Object RepositoryRoot) {
        @(($state.RepositoryRoot, $state.Head, $state.SourceSha256, $state.DirtySha256) -join '|')
    })
    return Get-BuildInputDigest ($sources -join "`n")
}

function Get-JointFrozenIdentity {
    param($Snapshot, [System.Collections.IDictionary]$Binaries, [System.Collections.IDictionary]$Bundles,
          [string]$TestsPath)
    $sourceDigest = Get-JointFrozenSourceDigest $Snapshot
    $files = [ordered]@{}
    foreach ($key in $Binaries.Keys) { $files[$key] = Get-JointFrozenHash $Binaries[$key] }
    foreach ($key in $Bundles.Keys) {
        $bundle = $Bundles[$key]
        $files[$key] = (Get-ArtifactContentIdentity @bundle).Sha256
    }
    return [ordered]@{
        sources_sha256 = $sourceDigest
        artifacts = $files
        tests_sha256 = Get-JointFrozenHash (Join-Path $TestsPath 'tests.json')
    }
}

function Confirm-JointFrozenIdentity {
    param([string]$Path, $Identity, [switch]$Publish)
    $json = ConvertTo-Json -InputObject $Identity -Depth 5 -Compress
    if ($Publish) {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes($json)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
    }
    if ([IO.File]::ReadAllText($Path) -cne $json) { throw 'Frozen joint sources, test catalog or artifact contents changed' }
    return Get-BuildInputDigest $json
}
