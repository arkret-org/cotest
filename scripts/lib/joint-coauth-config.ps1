function New-CoauthJointConfig {
    param(
        [Parameter(Mandatory = $true)][string]$CoauthBinary,
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [Parameter(Mandatory = $true)][string]$JointDir,
        [Parameter(Mandatory = $true)][string]$PostgresUrl,
        [Parameter(Mandatory = $true)][string]$CoauthBaseUrl,
        [Parameter(Mandatory = $true)][string]$CoauthBind,
        [Parameter(Mandatory = $true)][string]$CedarPolicyFile,
        # Absent for a browserless lane: with no Inkson served there is no
        # callback origin to register, and `patch-coauth-config.py` keeps the
        # loopback callbacks the non-browser flows use.
        [string]$InksonBaseUrl,
        [string]$InksonServer2BaseUrl,
        [string[]]$InksonBaseUrls = @(),
        [Parameter(Mandatory = $true)][string]$OAuthClientId,
        [Parameter(Mandatory = $true)][object[]]$StationChannelBindings,
        [string]$OwningStation = "server1",
        [Parameter(Mandatory = $true)][string]$EmbeddedWebvhRegistrationBearer,
        [string]$MockEmailBaseUrl
    )

    $rawConfig = Join-Path $JointDir "coauth.raw.yaml"
    [void](New-Item -ItemType Directory -Force -Path $JointDir)
    $configPath = Join-Path $JointDir "coauth.yaml"
    $generateLog = Join-Path $JointDir "coauth-config-generate.log"
    $generateOutput = & $CoauthBinary config generate --dev 2>"$generateLog"
    if ($LASTEXITCODE -ne 0) {
        throw "coauth config generate failed; see $generateLog"
    }
    $generateOutput | Set-Content -Path $rawConfig -Encoding UTF8

    # coauth keeps runtime key material in an encrypted-file KeyStore whose
    # master key is a separate file the server never creates (coauth 492d8ba1).
    # Both live under this run's own directory so a run never shares custody
    # state with the developer's `coauth/.local` or with another server.
    $keystorePath = Join-Path $JointDir "keystore\coauth.v1"
    $masterKeyFile = Join-Path $JointDir "secrets\coauth-keystore-master-key"
    $storageRoot = Join-Path $JointDir "media"
    [void](New-Item -ItemType Directory -Force -Path (Split-Path -Parent $keystorePath))
    [void](New-Item -ItemType Directory -Force -Path (Split-Path -Parent $masterKeyFile))
    [void](New-Item -ItemType Directory -Force -Path $storageRoot)
    if (-not $IsWindows) {
        foreach ($privateRoot in @((Split-Path -Parent $keystorePath), (Split-Path -Parent $masterKeyFile))) {
            [IO.File]::SetUnixFileMode($privateRoot, [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite -bor [IO.UnixFileMode]::UserExecute)
        }
    }
    if (-not (Test-Path -LiteralPath $masterKeyFile)) {
        $masterKeyBytes = [byte[]]::new(32)
        [System.Security.Cryptography.RandomNumberGenerator]::Fill($masterKeyBytes)
        # No trailing newline: coauth trims, but keep the file byte-exact.
        [System.IO.File]::WriteAllText($masterKeyFile, [Convert]::ToBase64String($masterKeyBytes))
    }
    if (-not $IsWindows) {
        [IO.File]::SetUnixFileMode($masterKeyFile, [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite)
    }

    $python = Get-PythonExecutable
    $patcher = Join-Path $RepoRoot "scripts\patch-coauth-config.py"
    $patchArgs = @(
        $patcher,
        $rawConfig,
        $configPath,
        "--postgres-url", $PostgresUrl,
        "--coauth-base-url", $CoauthBaseUrl,
        "--coauth-bind", $CoauthBind,
        "--cedar-policy-file", $CedarPolicyFile,
        "--keystore-path", $keystorePath,
        "--keystore-master-key-file", $masterKeyFile,
        "--storage-root", $storageRoot,
        "--oauth-client-id", $OAuthClientId,
        "--owning-station", $OwningStation,
        "--embedded-webvh-registration-bearer", $EmbeddedWebvhRegistrationBearer
    )
    if ($MockEmailBaseUrl) {
        $patchArgs += @("--mock-email-base-url", $MockEmailBaseUrl)
    }
    # Filter before counting: a browserless lane passes an empty
    # `-InksonBaseUrls`, which PowerShell delivers as `$null` rather than an
    # empty array, so `@($null).Count` is 1 and the loop below would emit a
    # `--inkson-base-url` flag with no value.
    $explicitInksonUrls = @($InksonBaseUrls | Where-Object { $_ })
    $resolvedInksonUrls = @(if ($explicitInksonUrls.Count -gt 0) { $explicitInksonUrls } else { @($InksonBaseUrl, $InksonServer2BaseUrl) | Where-Object { $_ } })
    foreach ($url in $resolvedInksonUrls) {
        $patchArgs += @("--inkson-base-url", $url)
    }
    foreach ($station in $StationChannelBindings) {
        $patchArgs += @(
            "--station",
            [string]$station.Name,
            [string]$station.Endpoint,
            [string]$station.InternalAuthoritySharedSecret
        )
    }
    if ((Split-Path -Leaf $python) -ieq "py.exe") {
        $patchArgs = @("-3") + $patchArgs
    }
    $patchOutput = & $python @patchArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        $patchOutput | Set-Content -Path (Join-Path $JointDir "coauth-config-patch.log") -Encoding UTF8
        throw "coauth config patch failed"
    }

    return (Resolve-Path $configPath).Path
}

function Invoke-CoauthMigrations {
    param(
        [Parameter(Mandatory = $true)][string]$CoauthBinary,
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [Parameter(Mandatory = $true)][string]$LogDirectory,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds
    )

    $migrateLog = Join-Path $LogDirectory "coauth-migrate.log"
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $attempt = 0
    $attemptLogs = [System.Collections.Generic.List[string]]::new()
    while ($true) {
        $attempt++
        $migrateOutput = & $CoauthBinary database migrate -c $ConfigPath --no-env-overrides 2>&1
        $exitCode = $LASTEXITCODE
        $attemptLogs.Add("attempt $attempt (exit $exitCode)")
        foreach ($line in $migrateOutput) {
            $attemptLogs.Add([string]$line)
        }
        if ($exitCode -eq 0) {
            $attemptLogs | Set-Content -Path $migrateLog -Encoding UTF8
            return
        }

        $failureText = $migrateOutput -join "`n"
        $transientConnectionFailure = $failureText -match "(?i)(connection (closed|refused|timed out)|could not connect to server|error communicating with the server|server closed the connection unexpectedly|the database system is starting up)"
        if (-not $transientConnectionFailure -or (Get-Date) -ge $deadline) {
            $attemptLogs | Set-Content -Path $migrateLog -Encoding UTF8
            throw "coauth database migrate failed after $attempt attempt(s); see $migrateLog"
        }
        Start-Sleep -Milliseconds 500
    }
}

function Assert-CoauthDpopGrantSeamReady {
    param([Parameter(Mandatory = $true)][string]$BaseUrl)

    $url = "$($BaseUrl.TrimEnd('/'))/_coauth/account/test/debug/issue-dpop-grant"
    try {
        # An empty object is intentionally invalid. Any non-404 HTTP response
        # proves the debug-only route is registered; the joint tests create the
        # valid account/device-bound request later.
        $requestOptions = @{}
        if (([System.Uri]$url).Scheme -eq "https" -and $env:COTEST_RUN_SCOPED_CA_PEM) {
            $requestOptions.SkipCertificateCheck = $true
        }
        Invoke-WebRequest `
            -Uri $url `
            -NoProxy:(Test-JointLoopbackUrl -Url $url) `
            -Method Post `
            -ContentType "application/json" `
            -Body "{}" `
            -UseBasicParsing `
            -TimeoutSec 5 `
            -ErrorAction Stop `
            @requestOptions | Out-Null
    } catch {
        $response = $_.Exception.Response
        if ($response -and [int]$response.StatusCode -ne 404) {
            return
        }
        throw "Coauth DPoP grant seam is unavailable at $url. Joint-full requires a debug coauth binary built with the cotest endpoint; release binaries return 404."
    }
}
