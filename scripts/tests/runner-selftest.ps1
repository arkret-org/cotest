function Invoke-RunnerSelfTest {
    $repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
    $tempBase = [System.IO.Path]::GetFullPath((Join-Path $repositoryRoot "artifacts/runner-self-test"))
    $tempRoot = Join-Path $tempBase ([guid]::NewGuid().ToString("N"))
    $null = New-Item -ItemType Directory -Path $tempRoot -Force
    $binaryPath = Join-Path $tempRoot "fixture.exe"
    $null = New-Item -ItemType File -Path $binaryPath -Force
    $runningProcess = $null
    $firstRunnerLock = $null

    try {
        # A real, isolated Git input keeps unrelated working-tree edits out of
        # this fixture while exercising the production stamp and dirty checks.
        $fixtureRoot = Join-Path $tempRoot 'source'
        $null = New-Item -ItemType Directory -Path $fixtureRoot
        $null = Invoke-BuildInputGit -RepositoryRoot $fixtureRoot -Arguments @('init', '--quiet')
        Set-Content -LiteralPath (Join-Path $fixtureRoot 'Cargo.toml') -Value @(
            '[workspace]', '[package]', 'name = "runner_fixture"', 'version = "0.1.0"', 'edition = "2024"',
            '[lib]', 'path = "input.rs"')
        Set-Content -LiteralPath (Join-Path $fixtureRoot 'input.rs') -Value '// fixture'
        $null = Invoke-BuildInputNative -FilePath (Get-Command cargo).Source -WorkingDirectory $fixtureRoot -Arguments @(
            'generate-lockfile', '--offline')
        $null = Invoke-BuildInputGit -RepositoryRoot $fixtureRoot -Arguments @('add','input.rs','Cargo.toml','Cargo.lock')
        $null = Invoke-BuildInputGit -RepositoryRoot $fixtureRoot -Arguments @(
            '-c','user.name=Cotest','-c','user.email=fixture@example.invalid','commit','--no-gpg-sign','-qm','fixture')
        $runnerLockPath = Join-Path $tempRoot "joint-e2e-run.lock"
        $firstRunnerLock = Open-ExclusiveRunnerLock -Path $runnerLockPath
        $secondRunnerRejected = $false
        try {
            $secondRunnerLock = Open-ExclusiveRunnerLock -Path $runnerLockPath
            $secondRunnerLock.Dispose()
        }
        catch {
            $secondRunnerRejected =
                $_.Exception.Message -like "another joint-e2e runner owns*"
        }
        if (-not $secondRunnerRejected) {
            throw "runner lock self-test allowed a second workspace owner"
        }

        $tlsAssets = New-JointTlsAssets `
            -Directory (Join-Path $tempRoot "tls") `
            -DnsNames @("self-test.localhost") `
            -RunLabel "self-test"
        if (-not (Test-Path -LiteralPath $tlsAssets.CaPemPath -PathType Leaf) -or
            -not (Test-Path -LiteralPath $tlsAssets.ServerPemPath -PathType Leaf) -or
            -not $tlsAssets.ServerSpkiSha256) {
            throw "joint TLS asset self-test did not mint a CA and server certificate"
        }

        (Get-Item -LiteralPath $binaryPath).LastWriteTimeUtc = [DateTime]::UtcNow.AddYears(-10)
        $staleResults = New-Object System.Collections.Generic.List[object]
        Add-BinaryFreshnessPreflight `
            -Results $staleResults `
            -Name "fixture freshness" `
            -BinaryPath $binaryPath `
            -RepositoryRoots @($fixtureRoot)
        if ($staleResults.Count -ne 1 -or $staleResults[0].status -ne "fail") {
            throw "stale binary self-test did not fail"
        }

        (Get-Item -LiteralPath $binaryPath).LastWriteTimeUtc = [DateTime]::UtcNow.AddDays(1)
        $freshRepositoryStates = @(Get-ArtifactBuildRepositoryStates -ArtifactPath $binaryPath -RepositoryRoots @($fixtureRoot))
        Write-ArtifactBuildStamp `
            -ArtifactPath $binaryPath `
            -RepositoryStates $freshRepositoryStates | Out-Null
        $freshResults = New-Object System.Collections.Generic.List[object]
        Add-BinaryFreshnessPreflight `
            -Results $freshResults `
            -Name "fixture freshness" `
            -BinaryPath $binaryPath `
            -RepositoryRoots @($fixtureRoot)
        if ($freshResults.Count -ne 1 -or $freshResults[0].status -ne "pass") {
            throw "fresh binary self-test did not pass: $($freshResults | ConvertTo-Json -Compress)"
        }

        Set-Content -LiteralPath (Join-Path $fixtureRoot 'input.rs') -Value '// changed'
        if ((Get-ArtifactFreshness -ArtifactPath $binaryPath -RepositoryRoots @($fixtureRoot)).Fresh) {
            throw "Changed source passed the runner freshness check"
        }
        $selfTestStartArguments = @{
            FilePath = (Get-Process -Id $PID).Path
            ArgumentList = @('-NoProfile', '-Command', 'exit 23')
            PassThru = $true
        }
        if ($IsWindows) { $selfTestStartArguments.WindowStyle = 'Hidden' }
        $exitedProcess = Start-Process @selfTestStartArguments
        $exitedProcess.WaitForExit()
        $exitedService = [pscustomobject]@{
            Kind = "process"
            Name = "self-test-exited"
            Process = $exitedProcess
            Stdout = Join-Path $tempRoot "exited.stdout.log"
            Stderr = Join-Path $tempRoot "exited.stderr.log"
        }
        $failures = @(Get-ManagedServiceFailures -Services @($exitedService))
        if ($failures.Count -ne 1 -or $failures[0].exit_code -ne 23) {
            throw "managed service exit self-test did not preserve exit code 23"
        }

        $selfTestShell = Quote-PsLiteral ((Get-Process -Id $PID).Path)
        $nativeFailureCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('exit 29'))
        $wrappedFailure = Start-ManagedCommand `
            -Name "self-test-native-failure" `
            -Command "& $selfTestShell -NoProfile -EncodedCommand $nativeFailureCommand" `
            -WorkingDirectory $tempRoot `
            -LogDirectory $tempRoot
        $preparedFailureMessage = $null
        try {
            Start-ManagedCommand `
                -Name "prepare-self-test-failure" `
                -Command "Start-Sleep -Milliseconds 30; exit 31" `
                -WorkingDirectory $tempRoot `
                -LogDirectory $tempRoot | Out-Null
        } catch {
            $preparedFailureMessage = $_.Exception.Message
        }
        if (-not $preparedFailureMessage -or $preparedFailureMessage -notmatch 'prepare-self-test-failure failed \(exit=31\)') {
            throw "preparation failure did not stop before the next workspace or lost its exit code"
        }
        $wrappedFailure.Process.WaitForExit()
        $wrappedFailure.Process.Refresh()
        if ($wrappedFailure.Process.ExitCode -ne 29) {
            throw "managed command wrapper lost native exit code 29"
        }

        $failureJson = Join-Path $tempRoot "managed-service-failures.json"
        $failureMarkdown = Join-Path $tempRoot "managed-service-failures.md"
        Write-ManagedServiceFailureReport `
            -Failures $failures `
            -JsonPath $failureJson `
            -MarkdownPath $failureMarkdown
        $reported = @(Get-Content -Raw -LiteralPath $failureJson | ConvertFrom-Json)
        if ($reported.Count -ne 1 -or $reported[0].name -ne "self-test-exited" -or
            $reported[0].exit_code -ne 23) {
            throw "managed service failure report self-test failed"
        }

        $selfTestStartArguments.ArgumentList = @('-NoProfile', '-Command', 'Start-Sleep -Seconds 30')
        $runningProcess = Start-Process @selfTestStartArguments
        $runningService = [pscustomobject]@{
            Kind = "process"
            Name = "self-test-running"
            Process = $runningProcess
            Stdout = Join-Path $tempRoot "running.stdout.log"
            Stderr = Join-Path $tempRoot "running.stderr.log"
        }
        if (@(Get-ManagedServiceFailures -Services @($runningService)).Count -ne 0) {
            throw "running managed service was incorrectly classified as failed"
        }
        "thread 'tokio-rt-worker' panicked at fixture.rs:1:1:" |
            Set-Content -LiteralPath $runningService.Stderr -Encoding UTF8
        $panicFailures = @(Get-ManagedServiceFailures -Services @($runningService))
        if ($panicFailures.Count -ne 1 -or
            $panicFailures[0].detail -notmatch "runtime panic") {
            throw "managed service runtime panic self-test was not classified as failed"
        }
        "thread 'tokio-runtime-worker' has overflowed its stack`nerror: process exited with 0xc00000fd, STATUS_STACK_OVERFLOW" |
            Set-Content -LiteralPath $runningService.Stderr -Encoding UTF8
        $stackFailures = @(Get-ManagedServiceFailures -Services @($runningService))
        if ($stackFailures.Count -ne 1 -or
            $stackFailures[0].detail -notmatch "overflowed its stack") {
            throw "managed service stack overflow self-test was not classified as failed"
        }

        $eventPlaneGate = Join-Path $PSScriptRoot "event-plane-classification.tests.ps1"
        $gateWorkspaceRoot = Resolve-Path (Join-Path $PSScriptRoot "../../..")
        & (Get-Process -Id $PID).Path `
            -NoProfile `
            -ExecutionPolicy Bypass `
            -File $eventPlaneGate `
            -WorkspaceRoot $gateWorkspaceRoot
        if ($LASTEXITCODE -ne 0) {
            throw "Event plane classification gate failed"
        }

        Write-Host "Joint E2E runner self-test passed."
    }
    finally {
        if ($firstRunnerLock) {
            $firstRunnerLock.Dispose()
        }
        if ($runningProcess -and -not $runningProcess.HasExited) {
            Stop-Process -Id $runningProcess.Id -Force -ErrorAction SilentlyContinue
            $runningProcess.WaitForExit()
        }
        $resolvedTempRoot = [System.IO.Path]::GetFullPath($tempRoot)
        if ([IO.Path]::GetDirectoryName($resolvedTempRoot) -eq $tempBase) {
            Remove-Item -LiteralPath $resolvedTempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
