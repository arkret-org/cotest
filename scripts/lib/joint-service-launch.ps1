function Start-ManagedSavfoxGateway {
    param(
        [Parameter(Mandatory = $true)][psobject]$Probe,
        [Parameter(Mandatory = $true)][string]$Binary,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string]$LogDirectory,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds,
        [Parameter(Mandatory = $true)][System.Collections.IList]$ManagedServices,
        [string]$TrustedCaFile,
        [string]$DnsSuffix,
        [string]$NativeOwnerHome,
        [string]$StationUrl,
        [string]$AccountAuthorityUrl
    )

    $caPrefix = if ($TrustedCaFile) {
        "`$env:SSL_CERT_FILE={0}; " -f (Quote-PsLiteral $TrustedCaFile)
    } else {
        ""
    }
    $noProxyPrefix = if ($DnsSuffix) {
        $loopbackNoProxy = "localhost,127.0.0.1,::1,.$DnsSuffix"
        $gatewayNoProxy = (@($env:NO_PROXY, $env:no_proxy, $loopbackNoProxy) |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                Select-Object -Unique) -join ","
        "`$env:NO_PROXY={0}; `$env:no_proxy={0}; " -f (Quote-PsLiteral $gatewayNoProxy)
    } else {
        ""
    }
    $nativeOwnerPrefix = if ($NativeOwnerHome) {
        "`$env:SAVFOX_ARKRET_NATIVE_OWNER_HOME={0}; " -f (Quote-PsLiteral $NativeOwnerHome)
    } else {
        "Remove-Item Env:SAVFOX_ARKRET_NATIVE_OWNER_HOME -ErrorAction SilentlyContinue; "
    }
    $stationPrefix = if ($TrustedCaFile -and $StationUrl -and $AccountAuthorityUrl) {
        "`$env:COTEST_SAVFOX_STATION_URL={0}; `$env:COTEST_SAVFOX_ACCOUNT_AUTHORITY_URL={1}; " -f (Quote-PsLiteral $StationUrl), (Quote-PsLiteral $AccountAuthorityUrl)
    } else {
        "Remove-Item Env:COTEST_SAVFOX_STATION_URL,Env:COTEST_SAVFOX_ACCOUNT_AUTHORITY_URL -ErrorAction SilentlyContinue; "
    }
    $command = $caPrefix + $noProxyPrefix + $nativeOwnerPrefix + $stationPrefix + ((
            "`$env:SAVFOX_HOME={0}; `$env:RUST_LOG='info'; & {1} gateway --host 127.0.0.1 --port {2} --token {3}"
        ) -f (Quote-PsLiteral $Probe.Home), (Quote-PsLiteral $Binary), $Probe.Port, (Quote-PsLiteral $Probe.Token))
    $service = Start-ManagedCommand `
        -Name $Probe.Name `
        -Command $command `
        -WorkingDirectory $WorkingDirectory `
        -LogDirectory $LogDirectory
    $ManagedServices.Add($service) | Out-Null
    $Probe.Services.Add($service)
    Wait-HttpReady -Url "$($Probe.BaseUrl.TrimEnd('/'))/health" -TimeoutSeconds $TimeoutSeconds
    $service
}

function Start-ManagedDockerColand {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Image,
        [Parameter(Mandatory = $true)][int]$HostPort,
        [Parameter(Mandatory = $true)][int]$ContainerPort,
        [Parameter(Mandatory = $true)][string]$ObjectsRoot,
        [Parameter(Mandatory = $true)][string]$StateRoot,
        [Parameter(Mandatory = $true)][string]$LogDirectory,
        [Parameter(Mandatory = $true)]$Environment
    )

    $null = New-Item -ItemType Directory -Force -Path $ObjectsRoot
    $null = New-Item -ItemType Directory -Force -Path $StateRoot
    if (-not $IsWindows) {
        [IO.File]::SetUnixFileMode($StateRoot, [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite -bor [IO.UnixFileMode]::UserExecute)
    }
    $null = New-Item -ItemType Directory -Force -Path $LogDirectory

    $safeName = ($Name.ToLowerInvariant() -replace '[^a-z0-9_.-]', '-')
    $containerName = "cotest-joint-$safeName-$PID-$([Guid]::NewGuid().ToString('n').Substring(0, 8))"
    $stdout = Join-Path $LogDirectory "$Name.stdout.log"
    $stderr = Join-Path $LogDirectory "$Name.stderr.log"
    $commandLog = Join-Path $LogDirectory "$Name.command.txt"

    $identityArguments = @(Get-ManagedDockerIdentityArguments -LinuxHost $IsLinux -Image $Image -MountDirectories @($ObjectsRoot, $StateRoot, $LogDirectory))

    $managedProxyNetwork = $null
    if ($jointTlsAssets -and $IsLinux) {
        # Read only topology fields; do not copy container config/environment.
        $networkFormat = '{"Name":{{json .Name}},"Id":{{json .Id}},"Driver":{{json .Driver}},"Scope":{{json .Scope}},"Internal":{{json .Internal}},"IPAM":{{json .IPAM}}}'
        $networkRaw = Invoke-NativeCapture -FilePath 'docker' -Arguments @('network', 'inspect', 'bridge', '--format', $networkFormat)
        if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect the managed TLS default bridge' }
        $managedProxyNetwork = ($networkRaw | Out-String) | ConvertFrom-Json -AsHashtable
        $proxyPeer = Resolve-ManagedColandTlsProxyPeer -ManagedHttps $true -Runtime docker -LinuxHost $IsLinux -Network $managedProxyNetwork
        $ownedEnvironment = [ordered]@{}
        foreach ($entry in $Environment.GetEnumerator()) { $ownedEnvironment[$entry.Key] = $entry.Value }
        $ownedEnvironment.COLAND_TLS_TERMINATION_PROXY_IPS = $proxyPeer
        $Environment = $ownedEnvironment
    }

    $runArgs = @(
        "run",
        "-d",
        "--name", $containerName,
        "--label", "cotest.runner=joint-e2e",
        "--add-host", "host.docker.internal:host-gateway",
        "-p", ("127.0.0.1:{0}:{1}" -f $HostPort, $ContainerPort),
        "-v", ("{0}:/tmp/coland-blobs" -f $ObjectsRoot),
        "-v", ("{0}:/tmp/coland-state" -f $StateRoot),
        "-v", ("{0}:/cotest-logs" -f $LogDirectory)
    )
    $runArgs += $identityArguments
    if ($jointTlsAssets) {
        $gateway = Get-ContainerHostGatewayIpv4
        if (-not $gateway) { throw "Cannot resolve the managed TLS container gateway" }
        foreach ($hostName in $jointTlsHostNames) {
            $runArgs += @("--add-host", "${hostName}:$gateway")
        }
        $runArgs += @(
            "-v", ("{0}:/cotest-ca/ca.pem:ro" -f $jointTlsAssets.CaPemPath),
            "-e", "SSL_CERT_FILE=/cotest-ca/ca.pem"
        )
    }
    if ($jointTlsAssets -and -not $IsLinux) {
        Write-Host 'Managed Docker WSS proxy trust is unchanged on this platform; no unverified proxy IP is trusted'
    }
    foreach ($key in $Environment.Keys) {
        $value = [string]$Environment[$key]
        $runArgs += @("-e", "$key=$value")
    }
    $runArgs += @($Image, "--bind", ("0.0.0.0:{0}" -f $ContainerPort))

    ("docker " + ($runArgs -join " ")) | Set-Content -Path $commandLog -Encoding UTF8
    $runOutput = Invoke-NativeCapture -FilePath "docker" -Arguments $runArgs
    $runOutput | Set-Content -Path $stdout -Encoding UTF8
    "" | Set-Content -Path $stderr -Encoding UTF8
    if ($LASTEXITCODE -ne 0) {
        throw "docker run failed for $Name; see $stdout"
    }

    if ($null -ne $managedProxyNetwork) {
        try {
            $containerFormat = '{"networks":{{json .NetworkSettings.Networks}},"mode":{{json .HostConfig.NetworkMode}},"ports":{{json .HostConfig.PortBindings}}}'
            $containerRaw = Invoke-NativeCapture -FilePath 'docker' -Arguments @('inspect', '--format', $containerFormat, $containerName)
            if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect the owned managed TLS container topology' }
            $containerTopology = ($containerRaw | Out-String) | ConvertFrom-Json -AsHashtable
            Assert-ManagedColandTlsProxyContainer -Network $managedProxyNetwork -Container $containerTopology `
                -ExpectedPeer $proxyPeer -HostPort $HostPort -ContainerPort $ContainerPort
        } catch {
            # Not yet returned to the managed-service registry: clean only this owned container.
            & docker rm -f $containerName 2>$null | Out-Null
            throw 'Owned Coland TLS proxy topology verification failed'
        }
    }

    [pscustomobject]@{
        Kind = "docker"
        Name = $Name
        ContainerName = $containerName
        Stdout = $stdout
        Stderr = $stderr
        CommandLog = $commandLog
    }
}

function Get-ManagedServiceRuntimePanic {
    param([Parameter(Mandatory = $true)]$Service)

    $panicPattern = "(?i)(thread\s+['""][^'""]+['""]\s+panicked\s+at|panicked with message|fatal runtime error|overflowed its stack|stack overflow|STATUS_STACK_OVERFLOW|0xc00000fd)"
    foreach ($property in @("Stderr", "Stdout")) {
        if (-not ($Service.PSObject.Properties.Name -contains $property)) {
            continue
        }
        $path = [string]$Service.$property
        if (-not $path -or -not (Test-Path -LiteralPath $path)) {
            continue
        }
        $match = Select-String `
            -LiteralPath $path `
            -Pattern $panicPattern `
            -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($match) {
            $line = $match.Line.Trim()
            if ($line.Length -gt 280) {
                $line = $line.Substring(0, 280) + "..."
            }
            return [pscustomobject]@{
                path = $path
                line_number = $match.LineNumber
                line = $line
            }
        }
    }
    return $null
}

function Wait-LogContains {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$Pattern,
        [string[]]$FailPattern = @(),
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $Path) {
            $content = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
            if ($content) {
                foreach ($candidate in $FailPattern) {
                    if ($content.Contains($candidate)) {
                        throw "Log $Path contains failure pattern '$candidate'"
                    }
                }
                foreach ($candidate in $Pattern) {
                    if ($content.Contains($candidate)) {
                        return
                    }
                }
            }
        }
        Start-Sleep -Milliseconds 500
    }
    throw "Timed out waiting for any log pattern '$($Pattern -join "', '")' in $Path"
}

function Wait-DioxusAppReady {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][int]$TimeoutSeconds
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $lastError = $null
    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -Uri $Url -NoProxy:(Test-JointLoopbackUrl -Url $Url) -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
            if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 300) {
                if (-not (Test-DioxusBuildPlaceholder -Content $response.Content)) {
                    return
                }
                $lastError = "Dioxus build placeholder still served"
            } else {
                $lastError = "HTTP $($response.StatusCode)"
            }
        } catch {
            $lastError = $_.Exception.Message
        }
        Start-Sleep -Milliseconds 1000
    }
    throw "Timed out waiting for Dioxus app at $Url. Last error: $lastError"
}
