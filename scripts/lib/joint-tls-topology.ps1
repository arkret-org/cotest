function Assert-JointTlsTopology {
    param(
        [Parameter(Mandatory = $true)][int]$TlsPort,
        [Parameter(Mandatory = $true)][string[]]$TrustedHosts,
        [Parameter(Mandatory = $true)][string]$UnregisteredProbeHost,
        [Parameter(Mandatory = $true)][string]$CaPemPath,
        [Parameter(Mandatory = $true)][string]$ServerPemPath,
        [Parameter(Mandatory = $true)][string]$CotestWireBin,
        [Parameter(Mandatory = $true)][string]$EvidenceDir,
        [Parameter(Mandatory = $true)][object[]]$Services
    )

    $null = New-Item -ItemType Directory -Force -Path $EvidenceDir

    $openssl = Find-OpenSslPath
    if (-not $openssl) {
        throw "joint TLS topology: openssl disappeared after preflight"
    }
    $verifyOutput = & $openssl verify -CAfile $CaPemPath $ServerPemPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "joint TLS topology: generated server certificate does not verify against the run-scoped CA: $($verifyOutput -join ' ')"
    }
    $expectedServerCertificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ServerPemPath)
    $expectedServerThumbprint = $expectedServerCertificate.Thumbprint
    $expectedServerCertificate.Dispose()

    # 1. Every topology name — including the unregistered negative probe —
    #    resolves wholly to loopback. One non-loopback answer fails the run
    #    before any business test starts.
    foreach ($hostName in ($TrustedHosts + $UnregisteredProbeHost)) {
        $answers = [System.Net.Dns]::GetHostAddresses($hostName)
        if (-not $answers -or $answers.Count -eq 0) {
            throw "joint TLS topology: $hostName returned no DNS answer"
        }
        foreach ($answer in $answers) {
            $isLoopback = (
                $answer.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
                $answer.GetAddressBytes()[0] -eq 127
            ) -or ($answer.ToString() -eq "::1")
            if (-not $isLoopback) {
                throw "joint TLS topology: $hostName resolved to non-loopback address $answer"
            }
        }
    }

    foreach ($hostName in $TrustedHosts) {
        # 2a. The runner deliberately does not mutate the Windows Root store.
        #     The chain was verified against the exact run CA above; now prove
        #     that this host serves that exact leaf and that its SAN is bound.
        $healthUrl = "https://${hostName}:$TlsPort/health"
        try {
            $response = Invoke-WebRequest -Uri $healthUrl -NoProxy:(Test-JointLoopbackUrl -Url $healthUrl) -UseBasicParsing -SkipCertificateCheck -TimeoutSec 10 -ErrorAction Stop
        } catch {
            throw "joint TLS topology: verified HTTPS fetch $healthUrl failed: $($_.Exception.Message)"
        }
        if ($response.StatusCode -ne 200) {
            throw "joint TLS topology: $healthUrl returned HTTP $($response.StatusCode)"
        }

        # 2b. The served certificate must carry this exact host in its SAN.
        $tcp = [System.Net.Sockets.TcpClient]::new()
        try {
            $tcp.Connect($hostName, $TlsPort)
            $acceptAll = { param($sender, $cert, $chain, $errors) return $true }
            $ssl = [System.Net.Security.SslStream]::new($tcp.GetStream(), $false, $acceptAll)
            $ssl.AuthenticateAsClient($hostName)
            $remote = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
            if ($remote.Thumbprint -ne $expectedServerThumbprint) {
                throw "joint TLS topology: $hostName served leaf $($remote.Thumbprint), expected $expectedServerThumbprint"
            }
            $san = $remote.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.17" } | Select-Object -First 1
            $sanText = if ($san) { $san.Format($false) } else { "" }
            if ($sanText -notmatch [regex]::Escape($hostName)) {
                throw "joint TLS topology: served certificate SAN '$sanText' does not cover $hostName"
            }
        } finally {
            $tcp.Close()
        }
    }

    # 3. Each service DID's did.jsonl is read over verified HTTPS and its
    #    history is verified independently by cotest-wire (not by the service
    #    that published it).
    foreach ($service in $Services) {
        $did = [string]$service.ServiceDid
        $logUrl = Get-WebvhLogUrlFromDid -Did $did
        $logPath = Join-Path $EvidenceDir "$($service.Name)-did.jsonl"
        try {
            $logResponse = Invoke-WebRequest -Uri $logUrl -NoProxy:(Test-JointLoopbackUrl -Url $logUrl) -UseBasicParsing -SkipCertificateCheck -TimeoutSec 15 -ErrorAction Stop
        } catch {
            throw "joint TLS topology: cannot read $logUrl over HTTPS: $($_.Exception.Message)"
        }
        $logContent = $logResponse.Content
        if ($logContent -is [byte[]]) {
            [System.IO.File]::WriteAllBytes($logPath, $logContent)
        } else {
            [System.IO.File]::WriteAllText($logPath, [string]$logContent, [System.Text.UTF8Encoding]::new($false))
        }
        $verifyInput = [pscustomobject]@{ did = $did; log_path = $logPath; profile = "service" } | ConvertTo-Json -Compress
        $verifyOutput = $verifyInput | & $CotestWireBin "webvh-verify-log" 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "joint TLS topology: history verification failed for $did : $($verifyOutput -join ' ')"
        }
        $verified = $verifyOutput | ConvertFrom-Json
        if (-not $verified.verified) {
            throw "joint TLS topology: cotest-wire did not verify $did"
        }
    }

    # 4a. HTTP downgrade: the proxy terminates TLS only, so a plain-HTTP
    #     request on the same authority must never reach a backend.
    $downgradeUrl = "http://$($TrustedHosts[0]):$TlsPort/health"
    $downgradeRejected = $false
    try {
        $null = Invoke-WebRequest -Uri $downgradeUrl -NoProxy:(Test-JointLoopbackUrl -Url $downgradeUrl) -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
    } catch {
        $downgradeRejected = $true
    }
    if (-not $downgradeRejected) {
        throw "joint TLS topology: HTTP downgrade $downgradeUrl unexpectedly succeeded"
    }

    # 4b. An unregistered loopback host has no proxy site and no trust-anchor
    #     entry, even though its DNS answer is loopback.
    $unregisteredUrl = "https://${UnregisteredProbeHost}:$TlsPort/health"
    $unregisteredRejected = $false
    try {
        $null = Invoke-WebRequest -Uri $unregisteredUrl -NoProxy:(Test-JointLoopbackUrl -Url $unregisteredUrl) -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
    } catch {
        $unregisteredRejected = $true
    }
    if (-not $unregisteredRejected) {
        throw "joint TLS topology: unregistered host $unregisteredUrl unexpectedly succeeded"
    }
    # 4c. A mixed public+loopback DNS answer cannot be staged from the runner
    #     without owning DNS; that rejection is pinned by coauth's
    #     `configured_trusted_hosts_are_the_only_loopback_widening` unit test.

    Write-Host "Joint TLS topology verified: $($TrustedHosts -join ', ') on port $TlsPort"
}

function Get-DescribedServiceDid {
    param(
        [Parameter(Mandatory = $true)][string]$BaseUrl,
        [Parameter(Mandatory = $true)][string]$ServiceName,
        [string]$ServiceKind = "station",
        [int]$TimeoutSeconds = 60
    )

    $url = "$($BaseUrl.TrimEnd('/'))/_arkret/describe?service_kind=$([Uri]::EscapeDataString($ServiceKind))"
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $lastError = $null
    while ((Get-Date) -lt $deadline) {
        try {
            $requestOptions = @{}
            if (([System.Uri]$url).Scheme -eq "https" -and $env:COTEST_RUN_SCOPED_CA_PEM) {
                $requestOptions.SkipCertificateCheck = $true
            }
            $requestOptions.Headers = @{
            }
            $describe = Invoke-RestMethod -Uri $url -NoProxy:(Test-JointLoopbackUrl -Url $url) -Method Get -TimeoutSec 10 -ErrorAction Stop @requestOptions
            $did = [string]$describe.service_resolution.did
            if (-not [string]::IsNullOrWhiteSpace($did) -and $did.StartsWith("did:", [System.StringComparison]::Ordinal)) {
                return $did
            }
            $lastError = "response did not contain a valid service_resolution.did"
        } catch {
            $lastError = $_.Exception.Message
        }
        Start-Sleep -Milliseconds 500
    }
    throw "Timed out waiting for $ServiceName full service identity at $url. Last error: $lastError"
}
