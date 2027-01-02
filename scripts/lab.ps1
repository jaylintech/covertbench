param(
    [Parameter(Position = 0, Mandatory = $true)]
    [ValidateSet("build", "test", "zeek-build", "zeek-run", "capture-docker")]
    [string]$Action,

    [string]$Pcap = "captures/run01/traffic.pcap",
    [string]$OutDir = "captures/run01/logs",
    [ValidateSet("ch-tls", "ch-utls", "ch-quic")]
    [string]$Channel = "ch-tls",
    [ValidateSet("firefox", "firefox120", "chrome", "randomized")]
    [string]$Profile = "firefox",
    [ValidateSet("exfil", "beacon")]
    [string]$Mode = "exfil",
    [string]$Run = "run01",
    [int64]$Bytes = 5242880,
    [int]$Count = 30,
    [string]$Interval = "2s",
    [int]$Flows = 1,
    [string[]]$ExtraServerArgs = @(),
    [string[]]$ExtraClientArgs = @()
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ZeekImage = "covertbench-zeek"

function Invoke-Checked {
    param([string]$File, [string[]]$ArgList)
    & $File @ArgList
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed ($LASTEXITCODE): $File $($ArgList -join ' ')"
    }
}

function Convert-ToContainerRelPath {
    param([string]$PathInput)
    $full = $PathInput
    if (-not [System.IO.Path]::IsPathRooted($full)) {
        $full = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot $full))
    } else {
        $full = [System.IO.Path]::GetFullPath($full)
    }
    $rootPrefix = $RepoRoot.TrimEnd("\", "/") + [System.IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Path '$PathInput' must reside inside repository '$RepoRoot'"
    }
    $rel = $full.Substring($rootPrefix.Length)
    return ($rel -replace "\\", "/")
}

Push-Location $RepoRoot
try {
    switch ($Action) {
        "build" {
            New-Item -ItemType Directory -Force -Path (Join-Path $RepoRoot "bin") | Out-Null
            Invoke-Checked "go" @("build", "-o", "bin/ch-tls.exe", "./cmd/ch-tls")
            Invoke-Checked "go" @("build", "-o", "bin/ch-utls.exe", "./cmd/ch-utls")
            Invoke-Checked "go" @("build", "-o", "bin/ch-quic.exe", "./cmd/ch-quic")
            Invoke-Checked "go" @("build", "-o", "bin/probe.exe", "./cmd/probe")
            Invoke-Checked "go" @("build", "-o", "bin/bench.exe", "./cmd/bench")
            Write-Host "Built bin/ch-tls.exe, bin/ch-utls.exe, bin/ch-quic.exe, bin/probe.exe, bin/bench.exe"
        }

        "test" {
            Invoke-Checked "go" @("vet", "./...")
            $gcc = Get-Command gcc -ErrorAction SilentlyContinue
            if ($gcc) {
                $prevCGO = $env:CGO_ENABLED
                try {
                    $env:CGO_ENABLED = "1"
                    Invoke-Checked "go" @("test", "-race", "./...")
                } finally {
                    $env:CGO_ENABLED = $prevCGO
                }
            } else {
                Write-Warning "gcc not found in PATH; running 'go test ./...' without -race (use Linux 'make test' for race detector)."
                Invoke-Checked "go" @("test", "./...")
            }
        }

        "zeek-build" {
            Invoke-Checked "docker" @("build", "-f", "Dockerfile.zeek", "-t", $ZeekImage, ".")
        }

        "zeek-run" {
            $pcapRel = Convert-ToContainerRelPath $Pcap
            $outRel = Convert-ToContainerRelPath $OutDir
            New-Item -ItemType Directory -Force -Path (Join-Path $RepoRoot ($outRel -replace "/", [System.IO.Path]::DirectorySeparatorChar)) | Out-Null

            Invoke-Checked "docker" @(
                "run", "--rm",
                "-v", "${RepoRoot}:/work",
                "-w", "/work",
                $ZeekImage,
                "zeek", "-C", "-r", "/work/$pcapRel",
                "LogAscii::use_json=T",
                "Log::default_logdir=/work/$outRel",
                "packages"
            )
        }

        "capture-docker" {
            if ($Flows -lt 1) {
                throw "-Flows must be >= 1, got $Flows"
            }
            $binDir = Join-Path $RepoRoot "bin"
            $allCapsDir = Join-Path $RepoRoot "captures"
            $capDir = Join-Path $allCapsDir $Run
            New-Item -ItemType Directory -Force -Path $binDir, $capDir | Out-Null

            $linuxBin = "bin/$Channel-linux"
            $dockerArch = "amd64"
            $prevEAPArch = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $rawArch = (& docker info --format '{{.Architecture}}' 2>$null | Out-String).Trim()
                if ($LASTEXITCODE -eq 0 -and $rawArch -match "arm64|aarch64") {
                    $dockerArch = "arm64"
                }
            } finally {
                $ErrorActionPreference = $prevEAPArch
            }
            $prevGOOS = $env:GOOS
            $prevGOARCH = $env:GOARCH
            $prevCGO = $env:CGO_ENABLED
            try {
                $env:GOOS = "linux"
                $env:GOARCH = $dockerArch
                $env:CGO_ENABLED = "0"
                Invoke-Checked "go" @("build", "-o", $linuxBin, "./cmd/$Channel")
            } finally {
                $env:GOOS = $prevGOOS
                $env:GOARCH = $prevGOARCH
                $env:CGO_ENABLED = $prevCGO
            }

            $netName = "covertbench-lab"
            $srvName = "covertbench-srv-$Run"
            $capName = "covertbench-cap-$Run"

            function Remove-DockerQuiet {
                param([string[]]$ArgList)
                $prevEAP = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    & docker @ArgList *> $null
                } finally {
                    $ErrorActionPreference = $prevEAP
                }
            }

            try {
                Remove-DockerQuiet @("network", "rm", $netName)
                Invoke-Checked "docker" @("network", "create", "--driver", "bridge", "--internal", $netName)

                $srvArgs = @(
                    "run", "-d",
                    "--name", $srvName,
                    "--network", $netName,
                    "--network-alias", "covert-srv",
                    "-v", "${binDir}:/bin-host:ro",
                    $ZeekImage,
                    "sh", "-c", '$@; rc=$?; sleep 2; exit $rc', "_",
                    "/bin-host/$Channel-linux",
                    "-role", "server",
                    "-addr", "0.0.0.0:443",
                    "-mode", $Mode
                )
                if ($Flows -eq 1) {
                    $srvArgs += "-once"
                }
                if ($ExtraServerArgs.Count -gt 0) {
                    $srvArgs += $ExtraServerArgs
                }
                Invoke-Checked "docker" $srvArgs

                $bpf = if ($Channel -eq "ch-quic") { "udp port 443" } else { "tcp port 443" }
                Invoke-Checked "docker" @(
                    "run", "-d",
                    "--name", $capName,
                    "--network", "container:$srvName",
                    "--cap-add", "NET_RAW",
                    "--cap-add", "NET_ADMIN",
                    "-v", "${capDir}:/cap",
                    $ZeekImage,
                    "tcpdump", "-i", "eth0", "-s", "0", "--immediate-mode", "-U", "-w", "/cap/traffic.pcap", $bpf
                )

                Start-Sleep -Seconds 1

                for ($flowIdx = 1; $flowIdx -le $Flows; $flowIdx++) {
                    $manifestTarget = if ($Flows -eq 1) { "/cap/manifest.json" } else { "/cap/manifest-$flowIdx.json" }
                    $cliArgs = @(
                        "run", "--rm",
                        "--network", $netName,
                        "-v", "${binDir}:/bin-host:ro",
                        "-v", "${allCapsDir}:/captures-ro:ro",
                        "-v", "${capDir}:/cap",
                        $ZeekImage,
                        "/bin-host/$Channel-linux",
                        "-role", "client",
                        "-addr", "covert-srv:443",
                        "-mode", $Mode,
                        "-bytes", "$Bytes",
                        "-count", "$Count",
                        "-interval", $Interval,
                        "-manifest", $manifestTarget
                    )
                    if ($Channel -eq "ch-utls") {
                        $cliArgs += @("-profile", $Profile)
                    }
                    if ($ExtraClientArgs.Count -gt 0) {
                        $cliArgs += $ExtraClientArgs
                    }
                    Invoke-Checked "docker" $cliArgs
                }

                Start-Sleep -Seconds 1
                Remove-DockerQuiet @("stop", "-s", "INT", $capName)
            } finally {
                Remove-DockerQuiet @("rm", "-f", $capName)
                Remove-DockerQuiet @("rm", "-f", $srvName)
                Remove-DockerQuiet @("network", "rm", $netName)
            }

            Write-Host "Captured $capDir\traffic.pcap and $capDir\manifest.json"
        }
    }
} finally {
    Pop-Location
}
