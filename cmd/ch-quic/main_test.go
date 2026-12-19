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

func TestQUICExfilIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	addr, wait, err := StartServer(ctx, Config{
		Role: "server",
		Addr: "127.0.0.1:0",
		Mode: "exfil",
		Once: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	manifestPath := filepath.Join(t.TempDir(), "nested", "manifest.json")
	const wantBytes = int64(131072)

	manifest, err := RunClient(ctx, Config{
		Role:     "client",
		Addr:     addr,
		Mode:     "exfil",
		Bytes:    wantBytes,
		Chunk:    16384,
		SNI:      "covertbench.local",
		Manifest: manifestPath,
		Notes:    "integration quic exfil test",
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
	if manifest.Channel != "ch-quic" || manifest.Shaper != "none" || manifest.TrafficMode != "exfil" {
		t.Fatalf("unexpected manifest fields: %+v", manifest)
	}
	if manifest.PayloadBytes != wantBytes || manifest.EffectiveBPS <= 0 {
		t.Fatalf("unexpected bytes/bps: %+v", manifest)
	}

	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var disk schema.RunManifest
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if disk != manifest {
		t.Fatalf("disk manifest %+v != %+v", disk, manifest)
	}
}

func TestQUICBeaconIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	addr, wait, err := StartServer(ctx, Config{
		Role: "server",
		Addr: "127.0.0.1:0",
		Mode: "beacon",
		Once: true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	manifest, err := RunClient(ctx, Config{
		Role:        "client",
		Addr:        addr,
		Mode:        "beacon",
		Count:       5,
		BeaconBytes: 64,
		Interval:    10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunClient beacon: %v", err)
	}
	if err := wait(); err != nil {
		t.Fatalf("server wait: %v", err)
	}
	if manifest.Channel != "ch-quic" || manifest.PayloadBytes != 320 || manifest.TrafficMode != "beacon" {
		t.Fatalf("unexpected beacon manifest: %+v", manifest)
	}
}
