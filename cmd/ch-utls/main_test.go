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

func TestUTLSExfilAndBeaconProfiles(t *testing.T) {
	for _, profile := range []string{"firefox", "chrome"} {
		t.Run(profile+"-exfil", func(t *testing.T) {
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

			manifestPath := filepath.Join(t.TempDir(), "manifest.json")
			const wantBytes = int64(131072)
			manifest, err := RunClient(ctx, Config{
				Role:     "client",
				Addr:     addr,
				Mode:     "exfil",
				Profile:  profile,
				Bytes:    wantBytes,
				Chunk:    16384,
				SNI:      "covertbench.local",
				Manifest: manifestPath,
			})
			if err != nil {
				t.Fatalf("RunClient exfil (%s): %v", profile, err)
			}
			if err := wait(); err != nil {
				t.Fatalf("server wait: %v", err)
			}
			if manifest.Channel != "ch-utls-"+profile || manifest.PayloadBytes != wantBytes {
				t.Fatalf("unexpected manifest: %+v", manifest)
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
		})

		t.Run(profile+"-beacon", func(t *testing.T) {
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
				Profile:     profile,
				Count:       5,
				BeaconBytes: 64,
				Interval:    10 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("RunClient beacon (%s): %v", profile, err)
			}
			if err := wait(); err != nil {
				t.Fatalf("server wait: %v", err)
			}
			if manifest.PayloadBytes != 320 || manifest.TrafficMode != "beacon" {
				t.Fatalf("unexpected beacon manifest: %+v", manifest)
			}
		})
	}
}
