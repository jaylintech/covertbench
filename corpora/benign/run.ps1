param(
    [string]$Run = "benign-corpus-v1",
    [string]$Browsers = "firefox,chromium",
    [int]$Rounds = 2,
    [double]$DwellSec = 2.0,
    [int]$MaxSites = 0,
    [string]$PlaywrightImage = "covertbench-playwright",
    [string]$ZeekImage = "covertbench-zeek"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$CorporaDir = Join-Path $RepoRoot "corpora\benign"
$CapDir = Join-Path $RepoRoot "captures\$Run"
$LogsDir = Join-Path $CapDir "logs"

New-Item -ItemType Directory -Force -Path $CapDir, $LogsDir | Out-Null

$browserName = "covertbench-benign-$Run"
$capName = "covertbench-benign-cap-$Run"

function Invoke-Checked {
    param([string]$File, [string[]]$ArgList)
    & $File @ArgList
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed ($LASTEXITCODE): $File $($ArgList -join ' ')"
    }
}

function Remove-DockerQuiet {
    param([string[]]$ArgList)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & docker @ArgList *> $null
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Test-DockerImage {
    param([string]$ImageName)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & docker image inspect $ImageName *> $null
        return ($LASTEXITCODE -eq 0)
    } finally {
        $ErrorActionPreference = $prev
    }
}

try {
    Remove-DockerQuiet @("rm", "-f", $capName, $browserName)

    if (-not (Test-DockerImage $PlaywrightImage)) {
        Write-Host "Building $PlaywrightImage..."
        Invoke-Checked "docker" @("build", "-f", (Join-Path $CorporaDir "Dockerfile.playwright"), "-t", $PlaywrightImage, $CorporaDir)
    }

    Write-Host "Starting ephemeral Playwright container ($PlaywrightImage)..."
    Invoke-Checked "docker" @(
        "run", "-d",
        "--name", $browserName,
        "--ipc=host",
        "-v", "${CorporaDir}:/corpora:ro",
        "-v", "${CapDir}:/cap",
        $PlaywrightImage,
        "sleep", "infinity"
    )

    Write-Host "Starting ephemeral tcpdump sidecar on container network (tcp/udp port 443)..."
    Invoke-Checked "docker" @(
        "run", "-d",
        "--name", $capName,
        "--network", "container:$browserName",
        "--cap-add", "NET_RAW",
        "--cap-add", "NET_ADMIN",
        "-v", "${CapDir}:/cap",
        $ZeekImage,
        "tcpdump", "-i", "eth0", "-s", "0", "--immediate-mode", "-U", "-w", "/cap/traffic.pcap", "tcp port 443 or udp port 443"
    )

    Start-Sleep -Seconds 2

    Write-Host "Running browse.py (browsers=$Browsers, rounds=$Rounds, dwell=${DwellSec}s, max_sites=$MaxSites)..."
    Invoke-Checked "docker" @(
        "exec", $browserName,
        "python3", "/corpora/browse.py",
        "--sites", "/corpora/sites.txt",
        "--browsers", $Browsers,
        "--rounds", "$Rounds",
        "--dwell-sec", "$DwellSec",
        "--max-sites", "$MaxSites",
        "--manifest", "/cap/corpus-manifest.json"
    )

    Start-Sleep -Seconds 2
    Remove-DockerQuiet @("stop", "-s", "INT", $capName)
} finally {
    Remove-DockerQuiet @("rm", "-f", $capName, $browserName)
}

Write-Host "Running offline Zeek + JA4..."
Invoke-Checked "powershell" @(
    "-ExecutionPolicy", "Bypass",
    "-File", (Join-Path $RepoRoot "scripts\lab.ps1"),
    "zeek-run",
    "-Pcap", "captures/$Run/traffic.pcap",
    "-OutDir", "captures/$Run/logs"
)

$probeExe = Join-Path $RepoRoot "bin\probe.exe"
if (-not (Test-Path $probeExe)) {
    Invoke-Checked "powershell" @("-ExecutionPolicy", "Bypass", "-File", (Join-Path $RepoRoot "scripts\lab.ps1"), "build")
}

Write-Host "Extracting FlowFeatures JSON (TLS records, UDP datagrams, IPD entropy)..."
Invoke-Checked $probeExe @(
    "-logs", $LogsDir,
    "-pcap", (Join-Path $CapDir "traffic.pcap"),
    "-out", (Join-Path $CapDir "features.json")
)

Write-Host "Done: captures/$Run/traffic.pcap and captures/$Run/features.json"
