package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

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

func writeSyntheticUDPProfile(t *testing.T, dir string) (pcapPath, logsDir string) {
	t.Helper()
	pcapPath = filepath.Join(dir, "profile.pcap")
	logsDir = filepath.Join(dir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}

	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("write pcap header: %v", err)
	}

	t0 := time.Unix(1733000000, 0).UTC()
	sizes := []int{1200, 96, 256, 512, 128, 384, 768, 1024, 192, 640, 320, 896}
	for i, sz := range sizes {
		eth := &layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
			DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
			EthernetType: layers.EthernetTypeIPv4,
		}
		ip := &layers.IPv4{
			Version:  4,
			TTL:      64,
			Protocol: layers.IPProtocolUDP,
			SrcIP:    net.IPv4(10, 99, 0, 1).To4(),
			DstIP:    net.IPv4(10, 99, 0, 2).To4(),
		}
		udp := &layers.UDP{
			SrcPort: 54001,
			DstPort: 443,
		}
		_ = udp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(make([]byte, sz))); err != nil {
			t.Fatalf("serialize udp: %v", err)
		}
		data := buf.Bytes()
		if err := w.WritePacket(gopacket.CaptureInfo{
			Timestamp:     t0.Add(time.Duration(i*5) * time.Millisecond),
			CaptureLength: len(data),
			Length:        len(data),
		}, data); err != nil {
			t.Fatalf("write packet: %v", err)
		}
	}
	_ = f.Close()

	connLine := fmt.Sprintf(`{"ts":%d,"uid":"CProfileUDP","id.orig_h":"10.99.0.1","id.orig_p":54001,"id.resp_h":"10.99.0.2","id.resp_p":443,"proto":"udp","duration":0.1,"orig_bytes":6400,"resp_bytes":12000,"orig_pkts":12,"resp_pkts":10}`+"\n", t0.Unix())
	sslLine := `{"uid":"CProfileUDP","ja4":"q13d0315h3_55b375c5d22e_dc5437974b47","ja4s":"q130200_1301_a56c5b993250"}` + "\n"
	if err := os.WriteFile(filepath.Join(logsDir, "conn.log"), []byte(connLine), 0o644); err != nil {
		t.Fatalf("write conn.log: %v", err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "ssl.log"), []byte(sslLine), 0o644); err != nil {
		t.Fatalf("write ssl.log: %v", err)
	}
	return pcapPath, logsDir
}

func TestQUICShapedExfilIntegration(t *testing.T) {
	pcapPath, logsDir := writeSyntheticUDPProfile(t, t.TempDir())

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	addr, wait, err := StartServer(ctx, Config{
		Role:       "server",
		Addr:       "127.0.0.1:0",
		Mode:       "exfil",
		Shaper:     "empirical",
		ChaffRatio: 2.5,
		Once:       true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	const wantBytes = int64(8192)
	manifest, err := RunClient(ctx, Config{
		Role:             "client",
		Addr:             addr,
		Mode:             "exfil",
		Shaper:           "empirical",
		SampleMode:       "single-flow",
		ProfilePcap:      pcapPath,
		ProfileLogs:      logsDir,
		ProfileJA4Prefix: "q13d0315h3_55b375c5d22e",
		MaxIPD:           10 * time.Millisecond,
		BurstSize:        3,
		IdleMin:          5 * time.Millisecond,
		IdleMax:          15 * time.Millisecond,
		Bytes:            wantBytes,
		Chunk:            1024,
		SNI:              "covertbench.local",
		Notes:            "shaped quic burst integration test",
	})
	if err != nil {
		t.Fatalf("RunClient shaped exfil: %v", err)
	}
	if err := wait(); err != nil {
		t.Fatalf("server wait: %v", err)
	}

	if manifest.Channel != "ch-quic" || manifest.Shaper != "empirical-burst" || manifest.TrafficMode != "exfil" {
		t.Fatalf("unexpected manifest fields: %+v", manifest)
	}
	if manifest.PayloadBytes != wantBytes || manifest.EffectiveBPS <= 0 {
		t.Fatalf("unexpected bytes/bps: %+v", manifest)
	}
}

func TestQUICFixedChunkShapingIntegration(t *testing.T) {
	pcapPath, logsDir := writeSyntheticUDPProfile(t, t.TempDir())

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	addr, wait, err := StartServer(ctx, Config{
		Role:       "server",
		Addr:       "127.0.0.1:0",
		Mode:       "exfil",
		Shaper:     "empirical",
		ChaffRatio: 8.0,
		Once:       true,
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	const wantBytes = int64(8192)
	manifest, err := RunClient(ctx, Config{
		Role:             "client",
		Addr:             addr,
		Mode:             "exfil",
		Shaper:           "empirical",
		SampleMode:       "single-flow",
		ProfilePcap:      pcapPath,
		ProfileLogs:      logsDir,
		ProfileJA4Prefix: "q13d0315h3_55b375c5d22e",
		FixedChunk:       1100,
		MinIPD:           2 * time.Millisecond,
		MaxIPD:           10 * time.Millisecond,
		Bytes:            wantBytes,
		Chunk:            1024,
		SNI:              "covertbench.local",
		Notes:            "fixed-chunk quic integration test",
	})
	if err != nil {
		t.Fatalf("RunClient fixed-chunk exfil: %v", err)
	}
	if err := wait(); err != nil {
		t.Fatalf("server wait: %v", err)
	}

	if manifest.Channel != "ch-quic" || manifest.Shaper != "empirical-fixed" || manifest.TrafficMode != "exfil" {
		t.Fatalf("unexpected manifest fields: %+v", manifest)
	}
	if manifest.PayloadBytes != wantBytes || manifest.EffectiveBPS <= 0 {
		t.Fatalf("unexpected bytes/bps: %+v", manifest)
	}
}

func TestQUICStartServerValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, _, err := StartServer(ctx, Config{Role: "server", Addr: "127.0.0.1:0", Mode: "exfil", Shaper: "empiricla"}); err == nil {
		t.Fatal("expected error for invalid -shaper")
	}
	if _, _, err := StartServer(ctx, Config{Role: "server", Addr: "127.0.0.1:0", Mode: "exfil", Shaper: "empirical", ChaffRatio: -1}); err == nil {
		t.Fatal("expected error for negative -chaff-ratio")
	}
}
