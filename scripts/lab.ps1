param(
    [Parameter(Position = 0, Mandatory = $true)]
    [ValidateSet("build", "test", "zeek-build", "zeek-run", "capture-docker")]
    [string]$Action,

    [string]$Pcap = "captures/run01/traffic.pcap",
    [string]$OutDir = "captures/run01/logs",
    [ValidateSet("exfil", "beacon")]
    [string]$Mode = "exfil",
    [string]$Run = "run01",
    [int64]$Bytes = 5242880,
    [int]$Count = 30,
    [string]$Interval = "2s"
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
            Invoke-Checked "go" @("build", "-o", "bin/probe.exe", "./cmd/probe")
            Invoke-Checked "go" @("build", "-o", "bin/bench.exe", "./cmd/bench")
            Write-Host "Built bin/ch-tls.exe, bin/probe.exe, bin/bench.exe"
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
            $binDir = Join-Path $RepoRoot "bin"
            $capDir = Join-Path $RepoRoot ("captures" + [System.IO.Path]::DirectorySeparatorChar + $Run)
            New-Item -ItemType Directory -Force -Path $binDir, $capDir | Out-Null

            $prevGOOS = $env:GOOS
            $prevGOARCH = $env:GOARCH
            $prevCGO = $env:CGO_ENABLED
            try {
                $env:GOOS = "linux"
                $env:GOARCH = "amd64"
                $env:CGO_ENABLED = "0"
                Invoke-Checked "go" @("build", "-o", "bin/ch-tls-linux", "./cmd/ch-tls")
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

                Invoke-Checked "docker" @(
                    "run", "-d",
                    "--name", $srvName,
                    "--network", $netName,
                    "--network-alias", "covert-srv",
                    "-v", "${binDir}:/bin-host:ro",
                    $ZeekImage,
                    "/bin-host/ch-tls-linux",
                    "-role", "server",
                    "-addr", "0.0.0.0:443",
                    "-mode", $Mode,
                    "-once"
                )

                Invoke-Checked "docker" @(
                    "run", "-d",
                    "--name", $capName,
                    "--network", "container:$srvName",
                    "--cap-add", "NET_RAW",
                    "--cap-add", "NET_ADMIN",
                    "-v", "${capDir}:/cap",
                    $ZeekImage,
                    "tcpdump", "-i", "eth0", "-s", "0", "-U", "-w", "/cap/traffic.pcap", "tcp port 443"
                )

                Start-Sleep -Seconds 1

                Invoke-Checked "docker" @(
                    "run", "--rm",
                    "--network", $netName,
                    "-v", "${binDir}:/bin-host:ro",
                    "-v", "${capDir}:/cap",
                    $ZeekImage,
                    "/bin-host/ch-tls-linux",
                    "-role", "client",
                    "-addr", "covert-srv:443",
                    "-mode", $Mode,
                    "-bytes", "$Bytes",
                    "-count", "$Count",
                    "-interval", $Interval,
                    "-manifest", "/cap/manifest.json"
                )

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
