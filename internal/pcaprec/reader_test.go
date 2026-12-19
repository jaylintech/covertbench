package pcaprec

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"covertbench/internal/schema"
	"covertbench/internal/zeeklog"
)

func buildTCPPacket(t *testing.T, srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP(srcIP).To4(),
		DstIP:    net.ParseIP(dstIP).To4(),
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     seq,
		PSH:     true,
		ACK:     true,
		Window:  64240,
	}
	_ = tcp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("serialize packet: %v", err)
	}
	return buf.Bytes()
}

func TestEnrichFlowsMatchesOrigStream(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "test.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("write pcap header: %v", err)
	}

	t0 := time.Unix(1733000000, 0).UTC()
	p1 := []byte{0x17, 0x03, 0x03, 0x00, 0x03, 'a', 'b', 'c'}
	p2 := []byte{0x17, 0x03, 0x03, 0x00, 0x02, 'd', 'e'}
	rev := []byte{0x17, 0x03, 0x03, 0x00, 0x01, 'z'}

	pkts := []struct {
		ts   time.Time
		data []byte
	}{
		{t0, buildTCPPacket(t, "10.99.0.1", "10.99.0.2", 51001, 443, 100, p1)},
		// Exact duplicate retransmission should be ignored.
		{t0.Add(5 * time.Millisecond), buildTCPPacket(t, "10.99.0.1", "10.99.0.2", 51001, 443, 100, p1)},
		// Reverse server->client packet should be ignored for origPayload/origDataTimes.
		{t0.Add(10 * time.Millisecond), buildTCPPacket(t, "10.99.0.2", "10.99.0.1", 443, 51001, 200, rev)},
		{t0.Add(2000 * time.Millisecond), buildTCPPacket(t, "10.99.0.1", "10.99.0.2", 51001, 443, 108, p2)},
	}
	for _, p := range pkts {
		ci := gopacket.CaptureInfo{
			Timestamp:     p.ts,
			CaptureLength: len(p.data),
			Length:        len(p.data),
		}
		if err := w.WritePacket(ci, p.data); err != nil {
			t.Fatalf("write packet: %v", err)
		}
	}
	_ = f.Close()

	records := []zeeklog.FlowRecord{
		{
			OrigP:   51001,
			StartTS: float64(t0.Unix()),
			Features: schema.FlowFeatures{
				SchemaVersion: schema.SchemaVersion,
				UID:           "CTestFlow01",
				OrigH:         "10.99.0.1",
				RespH:         "10.99.0.2",
				RespP:         443,
				Proto:         "tcp",
			},
		},
	}

	// Verify scanCapture captures exact deduplicated orig->resp bytes and timestamps.
	streams := map[FlowKey]*streamData{
		{OrigH: "10.99.0.1", OrigP: 51001, RespH: "10.99.0.2", RespP: 443}: {seen: make(map[seenSeg]struct{})},
	}
	if err := scanCapture(pcapPath, streams, nil); err != nil {
		t.Fatalf("scanCapture: %v", err)
	}
	s := streams[FlowKey{OrigH: "10.99.0.1", OrigP: 51001, RespH: "10.99.0.2", RespP: 443}]
	wantPayload := append(append([]byte{}, p1...), p2...)
	if !bytes.Equal(s.origPayload, wantPayload) {
		t.Fatalf("origPayload = %x, want %x", s.origPayload, wantPayload)
	}
	if len(s.origDataTimes) != 2 {
		t.Fatalf("origDataTimes len = %d, want 2", len(s.origDataTimes))
	}

	// Verify EnrichFlows preserves schema_version and does not error even while hybrid stubs return empty.
	enriched, err := EnrichFlows(pcapPath, records)
	if err != nil {
		t.Fatalf("EnrichFlows: %v", err)
	}
	if len(enriched) != 1 || enriched[0].SchemaVersion != schema.SchemaVersion {
		t.Fatalf("unexpected EnrichFlows result: %+v", enriched)
	}
}

func buildUDPPacket(t *testing.T, srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.ParseIP(srcIP).To4(),
		DstIP:    net.ParseIP(dstIP).To4(),
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(srcPort),
		DstPort: layers.UDPPort(dstPort),
	}
	_ = udp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("serialize udp packet: %v", err)
	}
	return buf.Bytes()
}

func TestEnrichFlowsUDPQUICIPD(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "udp.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("write header: %v", err)
	}

	t0 := time.Unix(1733000000, 0).UTC()
	pkts := []struct {
		ts   time.Time
		data []byte
	}{
		{t0, buildUDPPacket(t, "10.99.0.1", "10.99.0.2", 52001, 443, []byte("quic-1"))},
		{t0.Add(500 * time.Millisecond), buildUDPPacket(t, "10.99.0.1", "10.99.0.2", 52001, 443, []byte("quic-2"))},
		// Reverse server->client UDP packet should not affect orig IPD.
		{t0.Add(510 * time.Millisecond), buildUDPPacket(t, "10.99.0.2", "10.99.0.1", 443, 52001, []byte("ack"))},
		{t0.Add(1000 * time.Millisecond), buildUDPPacket(t, "10.99.0.1", "10.99.0.2", 52001, 443, []byte("quic-3"))},
	}
	for _, p := range pkts {
		if err := w.WritePacket(gopacket.CaptureInfo{
			Timestamp:     p.ts,
			CaptureLength: len(p.data),
			Length:        len(p.data),
		}, p.data); err != nil {
			t.Fatalf("write packet: %v", err)
		}
	}
	_ = f.Close()

	records := []zeeklog.FlowRecord{
		{
			OrigP:   52001,
			StartTS: float64(t0.Unix()),
			Features: schema.FlowFeatures{
				SchemaVersion: schema.SchemaVersion,
				UID:           "CQuicFlow01",
				OrigH:         "10.99.0.1",
				RespH:         "10.99.0.2",
				RespP:         443,
				Proto:         "udp",
			},
		},
	}

	enriched, err := EnrichFlows(pcapPath, records)
	if err != nil {
		t.Fatalf("EnrichFlows UDP: %v", err)
	}
	if len(enriched) != 1 || enriched[0].IPDEntropyBits == nil {
		t.Fatalf("expected IPDEntropyBits populated for UDP flow, got %+v", enriched)
	}
	if *enriched[0].IPDEntropyBits != 0.0 {
		t.Fatalf("constant 500ms UDP IPD entropy = %v, want 0.0", *enriched[0].IPDEntropyBits)
	}
}
