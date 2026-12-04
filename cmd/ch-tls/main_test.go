package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"covertbench/internal/schema"
)

func TestExfilIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverCfg := Config{
		Role: "server",
		Addr: "127.0.0.1:0",
		Mode: "exfil",
		Once: true,
	}
	addr, wait, err := StartServer(ctx, serverCfg)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	manifestPath := filepath.Join(t.TempDir(), "nested", "manifest.json")
	const wantBytes = int64(262144) // 256 KiB

	manifest, err := RunClient(ctx, Config{
		Role:     "client",
		Addr:     addr,
		Mode:     "exfil",
		Bytes:    wantBytes,
		Chunk:    16384,
		SNI:      "covertbench.local",
		Manifest: manifestPath,
		Notes:    "integration exfil test",
	})
	if err != nil {
		t.Fatalf("RunClient exfil: %v", err)
	}
	if err := wait(); err != nil {
		t.Fatalf("server wait: %v", err)
	}

	if manifest.SchemaVersion != schema.SchemaVersion {
		t.Fatalf("schema_version = %q, want %q", manifest.SchemaVersion, schema.SchemaVersion)
	}
	if manifest.Channel != "ch-tls" || manifest.Shaper != "none" || manifest.TrafficMode != "exfil" {
		t.Fatalf("unexpected manifest identity fields: %+v", manifest)
	}
	if manifest.PayloadBytes != wantBytes {
		t.Fatalf("payload_bytes = %d, want %d", manifest.PayloadBytes, wantBytes)
	}
	if manifest.EffectiveBPS <= 0 {
		t.Fatalf("effective_bps = %v, want > 0", manifest.EffectiveBPS)
	}

	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest file: %v", err)
	}
	var diskManifest schema.RunManifest
	if err := json.Unmarshal(raw, &diskManifest); err != nil {
		t.Fatalf("unmarshal manifest file: %v", err)
	}
	if diskManifest != manifest {
		t.Fatalf("disk manifest %+v != returned %+v", diskManifest, manifest)
	}
}

func TestBeaconIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverCfg := Config{
		Role: "server",
		Addr: "127.0.0.1:0",
		Mode: "beacon",
		Once: true,
	}
	addr, wait, err := StartServer(ctx, serverCfg)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	manifestPath := filepath.Join(t.TempDir(), "beacon-manifest.json")
	const count = 5
	const beaconBytes = 64

	manifest, err := RunClient(ctx, Config{
		Role:        "client",
		Addr:        addr,
		Mode:        "beacon",
		Count:       count,
		BeaconBytes: beaconBytes,
		Interval:    10 * time.Millisecond,
		Manifest:    manifestPath,
		Notes:       "integration beacon test",
	})
	if err != nil {
		t.Fatalf("RunClient beacon: %v", err)
	}
	if err := wait(); err != nil {
		t.Fatalf("server wait: %v", err)
	}

	wantTotal := int64(count * beaconBytes)
	if manifest.PayloadBytes != wantTotal {
		t.Fatalf("payload_bytes = %d, want %d", manifest.PayloadBytes, wantTotal)
	}
	if manifest.TrafficMode != "beacon" {
		t.Fatalf("traffic_mode = %q, want beacon", manifest.TrafficMode)
	}
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("expected manifest file at %s: %v", manifestPath, err)
	}
}
