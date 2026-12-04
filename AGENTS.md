# covertbench — Workspace Rules & Architecture Invariants

## Project Purpose
A long-lived, spare-time empirical benchmarking suite for covert network channels, traffic shaping/evasion, and passive encrypted-traffic detection. Every component must remain standalone, reproducible, and zero-ops.

## 4-Layer Modular Architecture
All components communicate exclusively through `.pcap` files and versioned JSON files—never via databases, daemons, or IPC:
1. `cmd/ch-*` (Channels): Pluggable covert transports implementing `internal/channel.Transport`.
2. `internal/shape` (Evasion Middleware): Wraps any `Transport` to reshape packet sizes, chaff, and inter-packet delays (IPDs).
3. `cmd/probe` (Offline Extractors): Ingests `.pcap` files and/or Zeek JSON logs and emits a unified `FlowFeatures` JSON array to stdout or file.
4. `cmd/bench` (Scoreboard): Compares covert vs. benign `FlowFeatures` JSON datasets and outputs reproducible throughput vs. TPR/FPR metrics.

## Hard Engineering Constraints
- **Go 1.24+ & Stdlib First:** Prefer the Go standard library (`flag`, `encoding/json`, `crypto/tls`, `net`, `bufio`). Do not add CLI frameworks (no Cobra/Viper), ORMs, web dashboards, or logging frameworks.
- **Approved External Dependencies Only:** Only introduce external modules when explicitly requested by the current sprint:
  - `github.com/gopacket/gopacket` (prefer pure-Go `pcapgo` over CGo `pcap` to avoid libpcap build friction)
  - `github.com/refraction-networking/utls` (pin `v1.8.2` or newer)
  - `github.com/quic-go/quic-go`
- **Zero-Ops Policy:** Never introduce always-on background services, SIEM stacks, or persistent Docker Compose setups. Offline Zeek runs must execute via ephemeral `docker run --rm` containers.
- **Schema Stability (`schema_version: "1.0"`):** All JSON structs in `internal/schema` must carry `schema_version`. Never silently rename or delete existing JSON fields.
- **Readability Over Abstraction:** Write explicit, idiomatic Go with small functions. Avoid speculative generics, plugin registries, or premature abstractions—this repo is built for direct human comprehension and protocol research.

## Lab Safety Boundaries
- Never generate traffic against external hosts, public DNS/bridges, or production interfaces in automated tests.
- All automated capture scripts must bind exclusively to `127.0.0.1`, an isolated Linux network namespace (`veth` pair on `10.99.0.0/24`), or an ephemeral `--internal` Docker network air-gapped from external routing.
- Keep raw `.pcap` files and Zeek log directories out of Git (`.gitignore` `captures/`). Only commit small synthetic fixtures under `testdata/` for unit tests.

## Verification Requirements
Before considering any implementation task complete:
1. Run `go vet ./...` and `go test -race ./...` and ensure all tests pass without requiring root or Docker.
2. Verify all CLI flags and Makefile targets match `README.md`.
3. Do not implement features belonging to future sprints unless explicitly approved.
