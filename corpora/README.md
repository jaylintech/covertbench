# Reproducible Corpora Harnesses (`corpora/`)

Scripts in this directory regenerate **self-generated benign** and **air-gapped C2 baseline** `.pcap` and `FlowFeatures` JSON datasets under `captures/` (which stays gitignored). No raw captures, hostnames from private networks, or C2 binaries are committed to Git.

## 1. Benign Browser Corpus (`corpora/benign/`)

Drives real headless **Firefox** and **Chromium** inside an ephemeral Playwright container (`corpora/benign/Dockerfile.playwright`, pinned to `mcr.microsoft.com/playwright/python:v1.66.1-noble`) against a curated public site list (`corpora/benign/sites.txt`), while a `covertbench-zeek` `tcpdump` sidecar captures `tcp port 443 or udp port 443` directly on the container's network namespace (zero host OS noise, zero Wi-Fi drops).

Running `>= 2` rounds on a persistent browser context lets Round 1 discover `Alt-Svc: h3` and TLS 1.3 session tickets so Round 2 naturally exercises HTTP/3 (QUIC) and session resumption.

### Run
- **Windows (PowerShell):**
  ```powershell
  .\corpora\benign\run.ps1 -Run benign-corpus-v1 -Browsers "firefox,chromium" -Rounds 2 -DwellSec 1.5
  ```
- **Linux / macOS:**
  ```bash
  RUN=benign-corpus-v1 BROWSERS=firefox,chromium ROUNDS=2 DWELL_SEC=1.5 make corpus-benign
  ```

Outputs: `captures/<RUN>/traffic.pcap`, `captures/<RUN>/corpus-manifest.json`, `captures/<RUN>/logs/`, and `captures/<RUN>/features.json`.

---

## 2. Air-Gapped Sliver C2 Baseline (`corpora/sliver/`)

Compiles and detonates an unmodified open-source **Sliver (`v1.7.9`)** Linux beacon (`https` or `mtls` over TCP/443) inside an **air-gapped Docker `--internal` network** with zero external internet routing.

### Safety invariants
- `sliver-server unpack --force` runs at image build time (`corpora/sliver/Dockerfile.sliver`), so runtime compilation needs no internet access.
- The compiled implant binary lives strictly inside a disposable Docker volume (`covertbench-sliver-bin-<RUN>`) that is destroyed on exit—no C2 binary ever touches the host filesystem.
- Only `traffic.pcap`, `sliver-manifest.json`, Zeek `logs/`, and `features.json` are written to `captures/<RUN>/`.

### Run
- **Windows (PowerShell):**
  ```powershell
  .\corpora\sliver\run.ps1 -Run sliver-https-v1 -Transport https -Seconds 5 -Jitter 20 -DurationSec 120
  ```
- **Linux / macOS:**
  ```bash
  RUN=sliver-https-v1 TRANSPORT=https SECONDS_INTERVAL=5 JITTER=20 DURATION_SEC=120 make corpus-sliver
  ```
