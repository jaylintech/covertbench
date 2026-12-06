package main

import (
	"bytes"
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

func TestRunProbeStdoutAndFile(t *testing.T) {
	logsDir := filepath.Join("..", "..", "testdata", "covert")

	var buf bytes.Buffer
	if err := runProbe(logsDir, "", "", &buf); err != nil {
		t.Fatalf("runProbe stdout: %v", err)
	}

	var stdoutFlows []schema.FlowFeatures
	if err := json.Unmarshal(buf.Bytes(), &stdoutFlows); err != nil {
		t.Fatalf("unmarshal stdout JSON: %v", err)
	}
	if len(stdoutFlows) != 4 {
		t.Fatalf("got %d flows on stdout, want 4", len(stdoutFlows))
	}

	outFile := filepath.Join(t.TempDir(), "nested", "features.json")
	if err := runProbe(logsDir, "", outFile, &buf); err != nil {
		t.Fatalf("runProbe file: %v", err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read %s: %v", outFile, err)
	}
	var fileFlows []schema.FlowFeatures
	if err := json.Unmarshal(raw, &fileFlows); err != nil {
		t.Fatalf("unmarshal file JSON: %v", err)
	}
	if len(fileFlows) != 4 {
		t.Fatalf("got %d flows in file, want 4", len(fileFlows))
	}
}

func TestRunProbeWithPcap(t *testing.T) {
	tmp := t.TempDir()
	logsDir := filepath.Join(tmp, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	connLine := `{"ts":1733000000.0,"uid":"CProbePcap01","id.orig_h":"10.99.0.1","id.orig_p":51001,"id.resp_h":"10.99.0.2","id.resp_p":443,"proto":"tcp","duration":1.0,"orig_bytes":8,"resp_bytes":0,"orig_pkts":1,"resp_pkts":0}` + "\n"
	if err := os.WriteFile(filepath.Join(logsDir, "conn.log"), []byte(connLine), 0o644); err != nil {
		t.Fatalf("write conn.log: %v", err)
	}

	pcapPath := filepath.Join(tmp, "test.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("write header: %v", err)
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
		SrcIP:    net.ParseIP("10.99.0.1").To4(),
		DstIP:    net.ParseIP("10.99.0.2").To4(),
	}
	tcp := &layers.TCP{
		SrcPort: 51001,
		DstPort: 443,
		Seq:     1,
		PSH:     true,
		ACK:     true,
		Window:  64240,
	}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	payload := []byte{0x17, 0x03, 0x03, 0x00, 0x03, 'a', 'b', 'c'}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	pkt := buf.Bytes()
	if err := w.WritePacket(gopacket.CaptureInfo{
		Timestamp:     time.Unix(1733000000, 0).UTC(),
		CaptureLength: len(pkt),
		Length:        len(pkt),
	}, pkt); err != nil {
		t.Fatalf("write packet: %v", err)
	}
	_ = f.Close()

	var out bytes.Buffer
	if err := runProbe(logsDir, pcapPath, "", &out); err != nil {
		t.Fatalf("runProbe with pcap: %v", err)
	}
	var flows []schema.FlowFeatures
	if err := json.Unmarshal(out.Bytes(), &flows); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}
	if len(flows) != 1 || flows[0].SchemaVersion != schema.SchemaVersion || flows[0].UID != "CProbePcap01" {
		t.Fatalf("unexpected flows: %+v", flows)
	}
}
