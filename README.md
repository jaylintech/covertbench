# covertbench (Sprints 1–10)

A zero-ops, offline benchmarking suite for covert network channels, empirical traffic shaping, and passive encrypted-traffic detection. All components communicate exclusively via `.pcap` files and frozen `v1.0` JSON schemas (`internal/schema`).

## Lab & Defensive Research Scope

All channel implementations and capture harnesses in this repository are built strictly for **offline, isolated-lab measurement and defensive detection engineering**. Automated runs bind exclusively to local loopback (`127.0.0.1`), isolated Linux network namespaces (`10.99.0.0/24` `veth`), or air-gapped Docker `--internal` networks. No raw packet captures or production traffic are committed to Git.

## Published Write-Ups

- **Part 1 (TCP/TLS 1.3):** [Measuring the Stealth vs. Throughput Trade-Off in Encrypted Covert Channels](https://notes.jaylin.tech/pages/measuring-stealth-vs-throughput-encrypted-covert-channels)
- **Part 2 (QUIC/HTTP/3):** [Covert Channels Over QUIC: Why TCP Traffic Shaping Backfires on HTTP/3](https://notes.jaylin.tech/pages/covert-channels-over-quic-why-tcp-shaping-backfires)
- **Part 3 (Methodology):** [Why ROC AUC and Raw Entropy Mislead Covert-Channel Benchmarks](https://notes.jaylin.tech/pages/why-roc-auc-and-raw-entropy-mislead-covert-channel-benchmarks)

## Components

- **`cmd/ch-tls`**: Naive TLS 1.3 covert channel (`crypto/tls`, auto-generated in-memory ECDSA P-256 certificate) supporting `exfil` and `beacon` modes.
- **`cmd/ch-utls`**: Handshake-mimicking TLS 1.3 covert channel (`refraction-networking/utls >= v1.8.2`) supporting `firefox`, `firefox120`, `chrome`, and `randomized` profiles, single-write framing, and optional `-shaper empirical`.
- **`cmd/ch-quic`**: QUIC/HTTP3-ALPN (`h3`) covert channel (`github.com/quic-go/quic-go`) over UDP/443 supporting `exfil` and `beacon` modes with single-write framing and optional `-shaper empirical` (including downstream chaff and burst-idle shaping).
- **`internal/shape`**: Empirical traffic-shaping middleware (`ShapedTransport`) wrapping any `channel.Transport` to fragment, chaff-pad, and delay packets using record lengths (TCP) or UDP datagram lengths (UDP) and IPDs sampled from a benign `.pcap`.
- **`cmd/probe`**: Offline Zeek NDJSON (`conn.log` + `ssl.log`) and optional `.pcap`/`.pcapng` extractor outputting normalized `FlowFeatures` JSON (`schema_version: "1.0"`), including TCP TLS record lengths, UDP datagram lengths (`udp_datagram_lengths`), and TCP/UDP IPD entropy.
- **`cmd/bench`**: Compares covert vs. benign `FlowFeatures` JSON datasets across JA4 uniqueness/collision, duration, byte asymmetry, IPD entropy, TLS/UDP length entropy, flow-equalized two-sample KS and 1D Wasserstein-1 (EMD) distance against the benign pool, cohort filtering (`-match-ja4`, `-ja4-prefix`, `-min-records`), and held-out fixed-FPR train/test evaluation (`-split`, `-seed`).
- **`internal/pcaprec`**: Pure-Go `gopacket/pcapgo` reader, 5-tuple matcher, outer TLS 1.3 record-length parser (`ExtractTLSRecordLengths`), UDP datagram-length capture, and 10ms-binned IPD Shannon entropy calculator (`IPDShannonEntropy`).
- **`Dockerfile.zeek`**: Ephemeral `zeek/zeek:lts` + `zeek/foxio/ja4-zeek-scripts` + `tcpdump` image.
- **`corpora/`**: Reproducible corpus harnesses (scripts only; captures stay gitignored) for self-generated Playwright Firefox + Chromium benign TLS 1.3 / HTTP/3 traffic (`corpora/benign/`) and air-gapped Sliver `v1.7.9` C2 baselines (`corpora/sliver/`). See [corpora/README.md](corpora/README.md).

## CLI Reference

### `ch-tls`
- `-role`: `server` or `client` (required)
- `-addr`: listen or target `host:port` (default `10.99.0.2:443`)
- `-mode`: `exfil` or `beacon` (default `exfil`)
- `-bytes`: total payload bytes for `exfil` mode (default `5242880`)
- `-chunk`: frame size for `exfil` mode (default `16384`)
- `-interval`: sleep interval between beacons (default `2s`)
- `-count`: number of beacons (default `30`)
- `-beacon-bytes`: payload bytes per beacon frame (default `64`)
- `-sni`: TLS SNI sent by client (default `covertbench.local`)
- `-manifest`: optional output path for `RunManifest` JSON
- `-notes`: optional notes stored in `RunManifest`
- `-once`: server exits after handling one client session (default `false`)

### `ch-utls`
Supports all `ch-tls` flags plus:
- `-profile`: uTLS ClientHello profile (`firefox`, `firefox120`, `chrome`, `randomized`; default `firefox`, matching modern Firefox `t13d1517h2_8daaf6152771_3cbfd9057e0d`)
- `-shaper`: traffic shaper (`none` or `empirical`; default `none`)
- `-sample-mode`: empirical sampling mode (`single-flow` median-entropy flow or `pooled`; default `single-flow`)
- `-chaff-ratio`: server-side downstream chaff ratio per inbound chunk byte when `-shaper empirical` (e.g. `2.5`; default `0`)
- `-profile-pcap`: benign `.pcap`/`.pcapng` path sampled when `-shaper empirical` (client)
- `-profile-logs`: matching Zeek logs directory sampled when `-shaper empirical` (client)
- `-profile-ja4-prefix`: optional JA4 prefix filter for sampling a specific browser cohort
- `-max-ipd`: cap on sampled IPD delay (default `250ms`; `0` = uncapped)
- `-burst-size`: mean chunks per burst before an idle pause (`0` = disabled)
- `-idle-min`: minimum pause between bursts when `-burst-size > 0`
- `-idle-max`: maximum pause between bursts when `-burst-size > 0`

### `ch-quic`
Supports all `ch-tls` flags plus the same shaping flags as `ch-utls` (`-shaper`, `-sample-mode`, `-chaff-ratio`, `-profile-pcap`, `-profile-logs`, `-profile-ja4-prefix`, `-max-ipd`, `-burst-size`, `-idle-min`, `-idle-max`) and two QUIC-specific framing controls over QUIC/UDP (`ALPN: h3`, TLS 1.3):
- `-fixed-chunk`: fixed shaper chunk envelope bytes (`0` = sample empirical lengths; e.g. `1100` to fit cleanly inside one QUIC datagram and avoid high-entropy smear)
- `-min-ipd`: minimum sleep between shaped chunks (`0` = no floor; prevents consecutive writes from coalescing into variable-size datagrams)

Use `capture-docker -Channel ch-quic` (PowerShell) or `make capture-docker CHANNEL=ch-quic` (Linux) to automatically capture `udp port 443`. Pass `-Flows 20` (PowerShell) or `FLOWS=20` (Linux) to capture multiple sequential covert flows into a single `.pcap` for held-out `-split` evaluation.

### `probe`
- `-logs`: directory containing Zeek NDJSON `conn.log` (and optional `ssl.log`) (required)
- `-pcap`: optional matching `.pcap`/`.pcapng` for TLS record lengths (`tls_record_lengths`), UDP datagram lengths (`udp_datagram_lengths`), and IPD entropy (`ipd_entropy_bits`)
- `-out`: output JSON path (writes to stdout if omitted)

### `bench`
- `-covert`: path to covert `FlowFeatures` JSON file (required)
- `-benign`: path to benign `FlowFeatures` JSON file (required)
- `-proto`: optional benign protocol filter (`tcp` or `udp`) when benchmarking against mixed TCP+UDP captures
- `-match-ja4`: filter benign dataset to flows matching any non-empty JA4 in the covert dataset
- `-ja4-prefix`: filter benign dataset to flows whose JA4 starts with this prefix
- `-min-records`: filter benign dataset to flows with at least `N` extracted TLS records or UDP datagrams (avoids comparing long tunnels against 1–4 packet handshakes)
- `-split`: optional train fraction in `(0, 1)` (e.g. `0.5`) for held-out fixed-FPR (`0.1%`, `1%`, `5%`) and JA4 novelty evaluation without in-sample optimism
- `-seed`: PRNG seed for deterministic `-split` train/test shuffling (default `42`)
- `-json`: emit `BenchReport` JSON instead of Markdown summary

## Quickstart: Windows (PowerShell + Docker Desktop)

```powershell
# 1. Verify tests & build binaries
.\scripts\lab.ps1 test
.\scripts\lab.ps1 build

# 2. Build the disposable Zeek + JA4 image (one-time)
.\scripts\lab.ps1 zeek-build

# 3. Run an air-gapped Docker capture (exfil mode, 1 MiB)
.\scripts\lab.ps1 capture-docker -Mode exfil -Run smoke-exfil -Bytes 1048576

# 4. Run offline Zeek + JA4 on the capture
.\scripts\lab.ps1 zeek-run -Pcap captures\smoke-exfil\traffic.pcap -OutDir captures\smoke-exfil\logs

# 5. Extract features and benchmark against synthetic benign fixture (or your own Firefox pcap logs)
.\bin\probe.exe -logs captures\smoke-exfil\logs -out captures\smoke-exfil\features.json
.\bin\probe.exe -logs testdata\benign -out captures\smoke-exfil\benign.json
.\bin\bench.exe -covert captures\smoke-exfil\features.json -benign captures\smoke-exfil\benign.json
```

## Quickstart: Linux (`Makefile` + `ip netns` or Docker)

```bash
# Build, test, and build the Zeek image
make test
make build
make zeek-build

# Option A: Isolated Linux network namespace capture
make netns-up
mkdir -p captures/smoke-exfil/logs
sudo ip netns exec ns-server tcpdump -i veth-s -s 0 -U -w captures/smoke-exfil/traffic.pcap 'tcp port 443' &
TCPDUMP_PID=$!
sudo ip netns exec ns-server ./bin/ch-tls -role server -addr 10.99.0.2:443 -mode exfil -once &
sleep 1
sudo ip netns exec ns-client ./bin/ch-tls -role client -addr 10.99.0.2:443 -mode exfil -bytes 1048576 -manifest captures/smoke-exfil/manifest.json
sleep 1
sudo kill -INT $TCPDUMP_PID
wait $TCPDUMP_PID || true
make netns-down

# Option B: Cross-platform air-gapped Docker capture
make capture-docker MODE=exfil RUN=smoke-exfil BYTES=1048576

# Run offline Zeek + probe + bench
make zeek-run PCAP=captures/smoke-exfil/traffic.pcap OUTDIR=captures/smoke-exfil/logs
./bin/probe -logs captures/smoke-exfil/logs -out captures/smoke-exfil/features.json
./bin/probe -logs testdata/benign -out captures/smoke-exfil/benign.json
./bin/bench -covert captures/smoke-exfil/features.json -benign captures/smoke-exfil/benign.json
```
