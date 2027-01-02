SHELL := /bin/bash
.PHONY: build test zeek-build netns-up netns-down zeek-run capture-docker corpus-benign corpus-sliver

ZEEK_IMAGE := covertbench-zeek
GOARCH ?= $(shell go env GOARCH)
PCAP ?= captures/run01.pcap
OUTDIR ?= captures/run01/logs
CHANNEL ?= ch-tls
PROFILE ?= firefox
MODE ?= exfil
RUN ?= docker-run01
BYTES ?= 5242880
COUNT ?= 30
INTERVAL ?= 2s
FLOWS ?= 1
EXTRA_SERVER_ARGS ?=
EXTRA_CLIENT_ARGS ?=

build:
	mkdir -p bin
	go build -o bin/ch-tls ./cmd/ch-tls
	go build -o bin/ch-utls ./cmd/ch-utls
	go build -o bin/ch-quic ./cmd/ch-quic
	go build -o bin/probe ./cmd/probe
	go build -o bin/bench ./cmd/bench

test:
	go vet ./...
	go test -race ./...

zeek-build:
	docker build -f Dockerfile.zeek -t $(ZEEK_IMAGE) .

netns-up:
	sudo ip netns add ns-client
	sudo ip netns add ns-server
	sudo ip link add veth-c type veth peer name veth-s
	sudo ip link set veth-c netns ns-client
	sudo ip link set veth-s netns ns-server
	sudo ip netns exec ns-client ip link set lo up
	sudo ip netns exec ns-server ip link set lo up
	sudo ip netns exec ns-client ip addr add 10.99.0.1/24 dev veth-c
	sudo ip netns exec ns-client ip link set veth-c up
	sudo ip netns exec ns-server ip addr add 10.99.0.2/24 dev veth-s
	sudo ip netns exec ns-server ip link set veth-s up

netns-down:
	-sudo ip netns del ns-client
	-sudo ip netns del ns-server

zeek-run:
	mkdir -p $(OUTDIR)
	docker run --rm -v "$(CURDIR):/work" -w /work $(ZEEK_IMAGE) \
		zeek -C -r "/work/$(PCAP)" \
		LogAscii::use_json=T \
		"Log::default_logdir=/work/$(OUTDIR)" \
		packages

capture-docker:
	mkdir -p "bin" "captures/$(RUN)"
	GOOS=linux GOARCH=$(GOARCH) CGO_ENABLED=0 go build -o bin/$(CHANNEL)-linux ./cmd/$(CHANNEL)
	@set -euo pipefail; \
	NET="covertbench-lab"; \
	SRV="covertbench-srv-$(RUN)"; \
	CAP="covertbench-cap-$(RUN)"; \
	PROFILE_ARG=""; \
	if [ "$(CHANNEL)" = "ch-utls" ]; then PROFILE_ARG="-profile $(PROFILE)"; fi; \
	BPF="tcp port 443"; \
	if [ "$(CHANNEL)" = "ch-quic" ]; then BPF="udp port 443"; fi; \
	ONCE_ARG="-once"; \
	if [ "$(FLOWS)" -gt 1 ]; then ONCE_ARG=""; fi; \
	cleanup() { \
		docker rm -f "$$CAP" "$$SRV" >/dev/null 2>&1 || true; \
		docker network rm "$$NET" >/dev/null 2>&1 || true; \
	}; \
	trap cleanup EXIT; \
	docker network rm "$$NET" >/dev/null 2>&1 || true; \
	docker network create --driver bridge --internal "$$NET" >/dev/null; \
	docker run -d --name "$$SRV" --network "$$NET" --network-alias covert-srv \
		-v "$(CURDIR)/bin:/bin-host:ro" $(ZEEK_IMAGE) \
		sh -c '"$$@"; rc=$$?; sleep 2; exit $$rc' _ /bin-host/$(CHANNEL)-linux -role server -addr 0.0.0.0:443 -mode $(MODE) $$ONCE_ARG $(EXTRA_SERVER_ARGS) >/dev/null; \
	docker run -d --name "$$CAP" --network "container:$$SRV" --cap-add NET_RAW --cap-add NET_ADMIN \
		-v "$(CURDIR)/captures/$(RUN):/cap" $(ZEEK_IMAGE) \
		tcpdump -i eth0 -s 0 --immediate-mode -U -w /cap/traffic.pcap "$$BPF" >/dev/null; \
	sleep 1; \
	for i in $$(seq 1 $(FLOWS)); do \
		MANIFEST="/cap/manifest.json"; \
		if [ "$(FLOWS)" -gt 1 ]; then MANIFEST="/cap/manifest-$$i.json"; fi; \
		docker run --rm --network "$$NET" \
			-v "$(CURDIR)/bin:/bin-host:ro" -v "$(CURDIR)/captures:/captures-ro:ro" -v "$(CURDIR)/captures/$(RUN):/cap" $(ZEEK_IMAGE) \
			/bin-host/$(CHANNEL)-linux -role client -addr covert-srv:443 -mode $(MODE) $$PROFILE_ARG -bytes $(BYTES) -count $(COUNT) -interval $(INTERVAL) -manifest "$$MANIFEST" $(EXTRA_CLIENT_ARGS); \
	done; \
	sleep 1; \
	docker stop -s INT "$$CAP" >/dev/null

corpus-benign:
	bash corpora/benign/run.sh

corpus-sliver:
	bash corpora/sliver/run.sh
