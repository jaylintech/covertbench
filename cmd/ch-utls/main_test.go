package main

import (
	"context"
	"encoding/json"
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

func TestUTLSExfilAndBeaconProfiles(t *testing.T) {
	for _, profile := range []string{"firefox", "firefox120", "chrome"} {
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

func writeSyntheticProfileFixture(t *testing.T, dir string) (pcapPath, logsDir string) {
	t.Helper()
	logsDir = filepath.Join(dir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	connLine := `{"ts":1733000000.0,"uid":"CBenProf1","id.orig_h":"192.168.1.50","id.orig_p":52001,"id.resp_h":"93.184.216.34","id.resp_p":443,"proto":"tcp","duration":1.0,"orig_bytes":220,"resp_bytes":1000,"orig_pkts":2,"resp_pkts":2}` + "\n"
	sslLine := `{"ts":1733000000.0,"uid":"CBenProf1","ja4":"t13d1517h2_8daaf6152771_3cbfd9057e0d"}` + "\n"
	if err := os.WriteFile(filepath.Join(logsDir, "conn.log"), []byte(connLine), 0o644); err != nil {
		t.Fatalf("write conn.log: %v", err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "ssl.log"), []byte(sslLine), 0o644); err != nil {
		t.Fatalf("write ssl.log: %v", err)
	}

	pcapPath = filepath.Join(dir, "profile.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("write pcap header: %v", err)
	}

	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP("192.168.1.50").To4(),
		DstIP:    net.ParseIP("93.184.216.34").To4(),
	}
	t0 := time.Unix(1733000000, 0).UTC()
	recs := []struct {
		seq uint32
		dt  time.Duration
		len int
	}{
		{1, 0, 120},
		{200, 5 * time.Millisecond, 480},
	}
	for _, r := range recs {
		tcp := &layers.TCP{
			SrcPort: 52001,
			DstPort: 443,
			Seq:     r.seq,
			PSH:     true,
			ACK:     true,
			Window:  64240,
		}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		tlsRec := make([]byte, 5+r.len)
		tlsRec[0], tlsRec[1], tlsRec[2] = 0x17, 0x03, 0x03
		tlsRec[3], tlsRec[4] = byte(r.len>>8), byte(r.len)

		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(tlsRec)); err != nil {
			t.Fatalf("serialize: %v", err)
		}
		pkt := buf.Bytes()
		if err := w.WritePacket(gopacket.CaptureInfo{
			Timestamp:     t0.Add(r.dt),
			CaptureLength: len(pkt),
			Length:        len(pkt),
		}, pkt); err != nil {
			t.Fatalf("write packet: %v", err)
		}
	}
	_ = f.Close()
	return pcapPath, logsDir
}

func TestUTLSEmpiricalShapedExfilAndBeacon(t *testing.T) {
	pcapPath, logsDir := writeSyntheticProfileFixture(t, t.TempDir())

	t.Run("shaped-exfil", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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
			Profile:          "firefox",
			Shaper:           "empirical",
			SampleMode:       "single-flow",
			ProfilePcap:      pcapPath,
			ProfileLogs:      logsDir,
			ProfileJA4Prefix: "t13d1517h2_8daaf6152771",
			MaxIPD:           5 * time.Millisecond,
			Bytes:            wantBytes,
			Chunk:            4096,
		})
		if err != nil {
			t.Fatalf("RunClient shaped exfil: %v", err)
		}
		if err := wait(); err != nil {
			t.Fatalf("server wait: %v", err)
		}
		if manifest.Shaper != "empirical" || manifest.PayloadBytes != wantBytes {
			t.Fatalf("unexpected shaped exfil manifest: %+v", manifest)
		}
	})

	t.Run("shaped-beacon", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		addr, wait, err := StartServer(ctx, Config{
			Role:   "server",
			Addr:   "127.0.0.1:0",
			Mode:   "beacon",
			Shaper: "empirical",
			Once:   true,
		})
		if err != nil {
			t.Fatalf("StartServer: %v", err)
		}

		manifest, err := RunClient(ctx, Config{
			Role:        "client",
			Addr:        addr,
			Mode:        "beacon",
			Profile:     "firefox",
			Shaper:      "empirical",
			ProfilePcap: pcapPath,
			ProfileLogs: logsDir,
			MaxIPD:      5 * time.Millisecond,
			Count:       4,
			BeaconBytes: 64,
			Interval:    5 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("RunClient shaped beacon: %v", err)
		}
		if err := wait(); err != nil {
			t.Fatalf("server wait: %v", err)
		}
		if manifest.Shaper != "empirical" || manifest.PayloadBytes != 256 {
			t.Fatalf("unexpected shaped beacon manifest: %+v", manifest)
		}
	})

	t.Run("shaped-burst-exfil", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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

		const wantBytes = int64(4096)
		manifest, err := RunClient(ctx, Config{
			Role:        "client",
			Addr:        addr,
			Mode:        "exfil",
			Profile:     "firefox",
			Shaper:      "empirical",
			SampleMode:  "single-flow",
			ProfilePcap: pcapPath,
			ProfileLogs: logsDir,
			MaxIPD:      5 * time.Millisecond,
			BurstSize:   4,
			IdleMin:     10 * time.Millisecond,
			IdleMax:     20 * time.Millisecond,
			Bytes:       wantBytes,
			Chunk:       2048,
		})
		if err != nil {
			t.Fatalf("RunClient shaped burst exfil: %v", err)
		}
		if err := wait(); err != nil {
			t.Fatalf("server wait: %v", err)
		}
		if manifest.Shaper != "empirical-burst" || manifest.PayloadBytes != wantBytes {
			t.Fatalf("unexpected burst exfil manifest: %+v", manifest)
		}
	})
}

func TestUTLSStartServerValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, _, err := StartServer(ctx, Config{Role: "server", Addr: "127.0.0.1:0", Mode: "exfil", Shaper: "empiricla"}); err == nil {
		t.Fatal("expected error for invalid -shaper")
	}
	if _, _, err := StartServer(ctx, Config{Role: "server", Addr: "127.0.0.1:0", Mode: "exfil", Shaper: "empirical", ChaffRatio: -1}); err == nil {
		t.Fatal("expected error for negative -chaff-ratio")
	}
}
