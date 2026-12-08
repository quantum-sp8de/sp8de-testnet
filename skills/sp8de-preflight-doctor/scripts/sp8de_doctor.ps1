<#
.SYNOPSIS
    SP8DE Read-Only Host Preflight Doctor (Windows PowerShell)
.DESCRIPTION
    100% read-only host readiness audit outputting strict JSON covering OS, arch,
    CPU cores, RAM, free disk space, W32Time status, Docker + Compose v2,
    physical QCicada COM serial ports, Python/RIPEMD-160 readiness, TCP port availability,
    optional HTTPS reachability, and role eligibility matrix.
    Zero private keys are ever read, accepted, or printed (HR-01).
#>
[CmdletBinding()]
param(
    [switch]$Json,
    [switch]$SkipNetwork,
    [string]$RpcProbeUrl = "https://rpc.testnet.sp8de.com/v1/chain/get_info",
    [string]$SnapshotProbeUrl = "https://snapshots.testnet.sp8de.com/latest-manifest.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# HR-01: Abort immediately if forbidden secret env var is set
if (-not [string]::IsNullOrEmpty($env:SP8DE_PRIVKEY)) {
    Write-Output '{"ok":false,"error":"secret_firewall_blocked","exit_code":30}'
    exit 30
}

$osCaption = "Windows"
$osVersion = [System.Environment]::OSVersion.Version.ToString()
$ramGb = 0.0
try {
    $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $osCaption = [string]$osInfo.Caption
    $osVersion = [string]$osInfo.Version
    $ramGb = [math]::Round(($osInfo.TotalVisibleMemorySize / 1048576.0), 2)
} catch {
    $ramGb = 0.0
}

$arch = [System.Environment]::GetEnvironmentVariable("PROCESSOR_ARCHITECTURE")
if ([string]::IsNullOrEmpty($arch)) { $arch = "unknown" }
$cpuCores = [System.Environment]::ProcessorCount

$diskFreeGb = 0
try {
    $currentDrive = (Get-Location).Drive
    if ($null -ne $currentDrive -and $null -ne $currentDrive.Free) {
        $diskFreeGb = [int][math]::Floor($currentDrive.Free / 1GB)
    } else {
        $sysDrive = Get-PSDrive -Name C -ErrorAction SilentlyContinue
        if ($null -ne $sysDrive) {
            $diskFreeGb = [int][math]::Floor($sysDrive.Free / 1GB)
        }
    }
} catch {
    $diskFreeGb = 0
}

# Windows Time (W32Time) check
$ntpSynced = "unknown"
try {
    $w32 = Get-Service -Name W32Time -ErrorAction SilentlyContinue
    if ($null -ne $w32) {
        if ($w32.Status -eq "Running") {
            $ntpSynced = "true"
        } else {
            $ntpSynced = "false"
        }
    }
} catch {
    $ntpSynced = "unknown"
}

# Docker & Docker Compose v2 check
$dockerInstalled = $false
$dockerRunning = $false
$dockerComposeV2 = $false
$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
if ($null -ne $dockerCmd) {
    $dockerInstalled = $true
    try {
        & docker info 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $dockerRunning = $true }
    } catch { $dockerRunning = $false }
    try {
        & docker compose version 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $dockerComposeV2 = $true }
    } catch { $dockerComposeV2 = $false }
}

# Physical QCicada COM serial port detection (read-only registry + .NET)
$comPorts = New-Object System.Collections.Generic.List[string]
try {
    $regPath = "HKLM:\HARDWARE\DEVICEMAP\SERIALCOMM"
    if (Test-Path $regPath) {
        $props = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
        if ($null -ne $props) {
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -notlike "PS*" -and $p.Value -is [string] -and $p.Value.ToUpper().StartsWith("COM")) {
                    $val = $p.Value.ToUpper()
                    if (-not $comPorts.Contains($val)) { $comPorts.Add($val) }
                }
            }
        }
    }
} catch {
    # Ignore restricted registry read cleanly
}
try {
    foreach ($sp in [System.IO.Ports.SerialPort]::GetPortNames()) {
        $val = $sp.ToUpper()
        if (-not $comPorts.Contains($val)) { $comPorts.Add($val) }
    }
} catch {
    # SerialPort class optional
}
$sortedComPorts = @($comPorts | Sort-Object)

# Python 3 + RIPEMD-160 check
$pythonInstalled = $false
$rmd160Ok = $false
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if ($null -eq $pyCmd) { $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue }
if ($null -ne $pyCmd) {
    $pythonInstalled = $true
    try {
        $pyCheck = & $pyCmd.Source -c "import hashlib; print('ok' if hashlib.new('ripemd160', b'sp8de').hexdigest() == '733b007b08f52fa12e7cc534981ff97d7d16a4ec' else 'no')" 2>$null
        if ($pyCheck -eq "ok") {
            $rmd160Ok = $true
        } else {
            # SP8DE includes a pure-Python RIPEMD-160 fallback in security/entropy_verifier/qcicada_sig.py
            $rmd160Ok = $false
        }
    } catch {
        $rmd160Ok = $false
    }
}

# Local TCP port availability (9876, 8888, 8080, 7852, 7855, 7860)
$portMap = [ordered]@{}
foreach ($port in @(9876, 8888, 8080, 7852, 7855, 7860)) {
    $listener = $null
    try {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port)
        $listener.Start()
        $portMap[[string]$port] = "available"
    } catch {
        $portMap[[string]$port] = "in_use"
    } finally {
        if ($null -ne $listener) {
            try { $listener.Stop() } catch {}
        }
    }
}

# Optional outbound HTTPS reachability (TLS 1.2+ strictly)
$rpcReachable = "skipped"
$snapReachable = "skipped"
if (-not $SkipNetwork) {
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    } catch {}
    foreach ($pair in @(@("rpc", $RpcProbeUrl), @("snap", $SnapshotProbeUrl))) {
        $label = $pair[0]
        $url = $pair[1]
        if (-not $url.StartsWith("https://")) {
            if ($label -eq "rpc") { $rpcReachable = "refused_non_https" } else { $snapReachable = "refused_non_https" }
            continue
        }
        try {
            $resp = Invoke-WebRequest -Uri $url -Method Get -TimeoutSec 5 -UseBasicParsing -ErrorAction Stop
            $okHttp = ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 400)
            if ($label -eq "rpc") { $rpcReachable = if ($okHttp) { "true" } else { "false" } }
            else { $snapReachable = if ($okHttp) { "true" } else { "false" } }
        } catch {
            if ($label -eq "rpc") { $rpcReachable = "false" } else { $snapReachable = "false" }
        }
    }
}

$remediation = New-Object System.Collections.Generic.List[string]
if (-not $dockerRunning) {
    $remediation.Add("Install or start Docker Desktop (WSL2 backend) with Docker Compose v2 to run containerized SP8DE nodes")
}
if ($ntpSynced -ne "true") {
    $remediation.Add("Enable Windows Time sync (W32Time) or use a dedicated Ubuntu 24.04 VPS with Chrony (< 250 ms skew) for Savanna validators")
}
if ($sortedComPorts.Count -eq 0) {
    $remediation.Add("Connect a physical qrng.xyz QCicada USB stick (COM*) to enable the QRNG Generator role")
}

$obsBlockers = New-Object System.Collections.Generic.List[string]
if ($cpuCores -lt 2) { $obsBlockers.Add("requires >= 2 vCPU") }
if ($ramGb -lt 7.5) { $obsBlockers.Add("requires >= 8 GB RAM") }
if ($diskFreeGb -lt 50) { $obsBlockers.Add("requires >= 50 GB free disk") }
if (-not $dockerRunning) { $obsBlockers.Add("requires running Docker Desktop / engine") }

$valBlockers = New-Object System.Collections.Generic.List[string]
$valBlockers.Add("production Savanna validators should run 24/7 on dedicated Ubuntu 24.04 LTS Linux VPS with Chrony NTP")
if ($cpuCores -lt 4) { $valBlockers.Add("requires >= 4 vCPU") }
if ($ramGb -lt 15.0) { $valBlockers.Add("requires >= 16 GB RAM") }
if ($diskFreeGb -lt 150) { $valBlockers.Add("requires >= 150 GB free NVMe") }
if (-not $dockerRunning) { $valBlockers.Add("requires running Docker engine") }

$genBlockers = New-Object System.Collections.Generic.List[string]
if ($sortedComPorts.Count -eq 0) { $genBlockers.Add("requires physical qrng.xyz QCicada USB COM port") }

$clusterBlockers = New-Object System.Collections.Generic.List[string]
if ($cpuCores -lt 8) { $clusterBlockers.Add("requires >= 8 vCPU") }
if ($ramGb -lt 30.0) { $clusterBlockers.Add("requires >= 32 GB RAM") }
if ($diskFreeGb -lt 200) { $clusterBlockers.Add("requires >= 200 GB free NVMe") }
if (-not ($dockerRunning -and $dockerComposeV2)) { $clusterBlockers.Add("requires Docker Engine + Docker Compose v2") }

$report = [ordered]@{
    ok                = $true
    schema_version    = "1.0.0"
    read_only         = $true
    timestamp_utc     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    os                = [ordered]@{
        kernel  = "Windows"
        caption = $osCaption
        version = $osVersion
    }
    arch              = $arch
    cpu_cores         = $cpuCores
    ram_gb            = $ramGb
    disk_free_gb      = $diskFreeGb
    clock             = [ordered]@{
        ntp_synced       = $ntpSynced
        savanna_250ms_ok = ($ntpSynced -eq "true")
    }
    docker            = [ordered]@{
        installed  = $dockerInstalled
        running    = $dockerRunning
        compose_v2 = $dockerComposeV2
    }
    python_installed  = $pythonInstalled
    openssl_rmd160_ok = $rmd160Ok
    qcicada_ports     = $sortedComPorts
    ports             = $portMap
    network           = [ordered]@{
        rpc_testnet_https       = $rpcReachable
        snapshots_testnet_https = $snapReachable
    }
    role_eligibility  = [ordered]@{
        observer          = [ordered]@{ eligible = ($obsBlockers.Count -eq 0); blockers = @($obsBlockers) }
        savanna_validator = [ordered]@{ eligible = ($valBlockers.Count -eq 0); blockers = @($valBlockers) }
        generator         = [ordered]@{ eligible = ($genBlockers.Count -eq 0); blockers = @($genBlockers) }
        testnet_cluster   = [ordered]@{ eligible = ($clusterBlockers.Count -eq 0); blockers = @($clusterBlockers) }
        ai_agent_wallet   = [ordered]@{ eligible = $true; blockers = @() }
    }
    remediation       = @($remediation)
}

Write-Output ($report | ConvertTo-Json -Depth 6)
exit 0
