function Get-UnresolvedTodoItems {
    param([Parameter(Mandatory = $true)][string]$TodoPath)

    $items = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $TodoPath)) {
        return @()
    }

    $currentSection = "root"
    foreach ($line in Get-Content -LiteralPath $TodoPath) {
        if ($line -match '^##\s+(?<section>.+)$') {
            $currentSection = $Matches.section.Trim()
            continue
        }
        if ($line -match '^\s*-\s+\[\s\]\s+(?<item>.+)$') {
            $items.Add([pscustomobject]@{
                    section = $currentSection
                    item    = $Matches.item.Trim()
                })
        }
    }
    return @($items.ToArray())
}

function New-UnresolvedMarkdown {
    param([AllowNull()]$Items)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# unresolved spec gaps and pending work")
    $lines.Add("")
    if ($null -eq $Items) {
        $Items = @()
    }
    if ($Items.Count -eq 0) {
        $lines.Add("All tracked tasks are complete.")
        return ($lines -join [Environment]::NewLine)
    }

    $grouped = $Items | Group-Object section
    foreach ($group in $grouped) {
        $lines.Add("## $($group.Name)")
        $lines.Add("")
        foreach ($item in $group.Group) {
            $lines.Add("- $($item.item)")
        }
        $lines.Add("")
    }
    return ($lines -join [Environment]::NewLine)
}

function Get-RegistryCoverageGaps {
    param(
        [Parameter(Mandatory = $true)][string]$SpecArtifactsRoot,
        [Parameter(Mandatory = $true)][string]$CoverageProfilesPath
    )

    $gaps = New-Object System.Collections.Generic.List[object]

    # Load coverage profiles to know what tests exist
    $coverageProfiles = @{}
    if (Test-Path $CoverageProfilesPath) {
        $cpJson = Get-Content $CoverageProfilesPath -Raw | ConvertFrom-Json
        foreach ($profile in $cpJson.profiles) {
            foreach ($req in $profile.requirements) {
                foreach ($src in $req.sources) {
                    $coverageProfiles[$src] = $true
                }
            }
        }
    }

    # Event kind registry gaps
    $eventKindPath = Join-Path $SpecArtifactsRoot "registry/event-kind-registry.json"
    if (Test-Path $eventKindPath) {
        $registry = Get-Content $eventKindPath -Raw | ConvertFrom-Json
        $activeKinds = @()
        foreach ($ek in $registry.event_kinds) {
            if ($ek.status -eq "active") {
                $activeKinds += $ek.event_kind
            }
        }
        # Check which event kinds are referenced in conformance tests
        $coveredKinds = @{}
        $conformanceDir = Join-Path $repoRoot "src/conformance"
        if (Test-Path $conformanceDir) {
            $sourceFiles = Get-ChildItem -Path $conformanceDir -Filter "*.rs" -Recurse
            foreach ($file in $sourceFiles) {
                $content = Get-Content $file.FullName -Raw
                foreach ($kind in $activeKinds) {
                    if ($content -match [regex]::Escape($kind)) {
                        $coveredKinds[$kind] = $true
                    }
                }
            }
        }
        $scenarioDir = Join-Path $repoRoot "src/scenarios"
        if (Test-Path $scenarioDir) {
            $sourceFiles = Get-ChildItem -Path $scenarioDir -Filter "*.rs" -Recurse
            foreach ($file in $sourceFiles) {
                $content = Get-Content $file.FullName -Raw
                foreach ($kind in $activeKinds) {
                    if ($content -match [regex]::Escape($kind)) {
                        $coveredKinds[$kind] = $true
                    }
                }
            }
        }
        foreach ($kind in $activeKinds) {
            if (-not $coveredKinds.ContainsKey($kind)) {
                $gaps.Add([pscustomobject]@{
                    category = "event_kind"
                    id       = $kind
                    status   = "uncovered"
                })
            }
        }
    }

    # Schema registry gaps
    $schemaPath = Join-Path $SpecArtifactsRoot "registry/schema-registry.json"
    if (Test-Path $schemaPath) {
        $registry = Get-Content $schemaPath -Raw | ConvertFrom-Json
        $coveredSchemas = @{}
        $conformanceDir = Join-Path $repoRoot "src/conformance"
        if (Test-Path $conformanceDir) {
            $sourceFiles = Get-ChildItem -Path $conformanceDir -Filter "*.rs" -Recurse
            foreach ($file in $sourceFiles) {
                $content = Get-Content $file.FullName -Raw
                foreach ($schema in $registry.schemas) {
                    if ($content -match [regex]::Escape($schema.schema_id)) {
                        $coveredSchemas[$schema.schema_id] = $true
                    }
                }
            }
        }
        foreach ($schema in $registry.schemas) {
            if (-not $coveredSchemas.ContainsKey($schema.schema_id)) {
                $gaps.Add([pscustomobject]@{
                    category = "schema"
                    id       = $schema.schema_id
                    status   = "uncovered"
                })
            }
        }
    }

    # Operation registry gaps
    $operationPath = Join-Path $SpecArtifactsRoot "registry/operation-registry.json"
    if (Test-Path $operationPath) {
        $registry = Get-Content $operationPath -Raw | ConvertFrom-Json
        $coveredOps = @{}
        $sourceDirs = @(
            (Join-Path $repoRoot "src/conformance"),
            (Join-Path $repoRoot "src/scenarios"),
            (Join-Path $repoRoot "src/harness")
        )
        foreach ($dir in $sourceDirs) {
            if (Test-Path $dir -PathType Leaf) {
                $content = Get-Content $dir -Raw
                foreach ($op in $registry.operations) {
                    if ($content -match [regex]::Escape($op.operation_id)) {
                        $coveredOps[$op.operation_id] = $true
                    }
                }
            } elseif (Test-Path $dir) {
                $sourceFiles = Get-ChildItem -Path $dir -Filter "*.rs" -Recurse
                foreach ($file in $sourceFiles) {
                    $content = Get-Content $file.FullName -Raw
                    foreach ($op in $registry.operations) {
                        if ($content -match [regex]::Escape($op.operation_id)) {
                            $coveredOps[$op.operation_id] = $true
                        }
                    }
                }
            }
        }
        foreach ($op in $registry.operations) {
            if (-not $coveredOps.ContainsKey($op.operation_id)) {
                $gaps.Add([pscustomobject]@{
                    category = "operation"
                    id       = $op.operation_id
                    status   = "uncovered"
                })
            }
        }
    }

    return $gaps
}

function New-RegistryGapMarkdown {
    param([Parameter(Mandatory = $true)]$Gaps)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("## Registry Coverage Gaps")
    $lines.Add("")
    if ($Gaps.Count -eq 0) {
        $lines.Add("All registered items are referenced in at least one test or scenario.")
        $lines.Add("")
        return ($lines -join [Environment]::NewLine)
    }

    $grouped = $Gaps | Group-Object category
    foreach ($group in $grouped) {
        $lines.Add("### Uncovered $($group.Name)s ($($group.Count))")
        $lines.Add("")
        foreach ($item in $group.Group) {
            $lines.Add("- ``$($item.id)``")
        }
        $lines.Add("")
    }
    return ($lines -join [Environment]::NewLine)
}
