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
	if got := reassembleTCP(s.tcpSegs); !bytes.Equal(got, wantPayload) {
		t.Fatalf("reassembleTCP(tcpSegs) = %x, want %x", got, wantPayload)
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
		{t0.Add(500 * time.Millisecond), buildUDPPacket(t, "10.99.0.1", "10.99.0.2", 52001, 443, []byte("quic-packet2"))},
		// Reverse server->client UDP packet should not affect orig IPD or datagram lengths.
		{t0.Add(510 * time.Millisecond), buildUDPPacket(t, "10.99.0.2", "10.99.0.1", 443, 52001, []byte("ack"))},
		{t0.Add(1000 * time.Millisecond), buildUDPPacket(t, "10.99.0.1", "10.99.0.2", 52001, 443, []byte("quic-packet-000003"))},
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
	wantLens := []int{6, 12, 18}
	if len(enriched[0].UDPDatagramLengths) != len(wantLens) {
		t.Fatalf("UDPDatagramLengths = %v, want %v", enriched[0].UDPDatagramLengths, wantLens)
	}
	for i, want := range wantLens {
		if enriched[0].UDPDatagramLengths[i] != want {
			t.Fatalf("UDPDatagramLengths[%d] = %d, want %d", i, enriched[0].UDPDatagramLengths[i], want)
		}
	}
}

func TestExtractFlowSamplesUDP(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "udp-samples.pcap")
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
		{t0, buildUDPPacket(t, "10.99.0.1", "10.99.0.2", 53001, 443, make([]byte, 1200))},
		{t0.Add(20 * time.Millisecond), buildUDPPacket(t, "10.99.0.1", "10.99.0.2", 53001, 443, make([]byte, 64))},
		{t0.Add(55 * time.Millisecond), buildUDPPacket(t, "10.99.0.1", "10.99.0.2", 53001, 443, make([]byte, 512))},
		// Non-matching JA4 prefix flow should be ignored.
		{t0.Add(10 * time.Millisecond), buildUDPPacket(t, "10.99.0.1", "10.99.0.3", 53002, 443, make([]byte, 999))},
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
			OrigP:   53001,
			StartTS: float64(t0.Unix()),
			Features: schema.FlowFeatures{
				SchemaVersion: schema.SchemaVersion,
				UID:           "CQuicMatch",
				OrigH:         "10.99.0.1",
				RespH:         "10.99.0.2",
				RespP:         443,
				Proto:         "udp",
				JA4:           "q13d0315h3_55b375c5d22e_dc5437974b47",
			},
		},
		{
			OrigP:   53002,
			StartTS: float64(t0.Unix()),
			Features: schema.FlowFeatures{
				SchemaVersion: schema.SchemaVersion,
				UID:           "CQuicOther",
				OrigH:         "10.99.0.1",
				RespH:         "10.99.0.3",
				RespP:         443,
				Proto:         "udp",
				JA4:           "q13d0316h3_55b375c5d22e_dc4af083c550",
			},
		},
	}

	samples, err := ExtractFlowSamples(pcapPath, records, "q13d0315h3_55b375c5d22e")
	if err != nil {
		t.Fatalf("ExtractFlowSamples UDP: %v", err)
	}
	if len(samples) != 1 || samples[0].UID != "CQuicMatch" {
		t.Fatalf("unexpected samples: %+v", samples)
	}
	wantLens := []int{1200, 64, 512}
	if len(samples[0].RecordLengths) != len(wantLens) {
		t.Fatalf("RecordLengths = %v, want %v", samples[0].RecordLengths, wantLens)
	}
	for i, want := range wantLens {
		if samples[0].RecordLengths[i] != want {
			t.Fatalf("RecordLengths[%d] = %d, want %d", i, samples[0].RecordLengths[i], want)
		}
	}
	wantIPDs := []time.Duration{20 * time.Millisecond, 35 * time.Millisecond}
	if len(samples[0].IPDs) != len(wantIPDs) {
		t.Fatalf("IPDs = %v, want %v", samples[0].IPDs, wantIPDs)
	}
	for i, want := range wantIPDs {
		if samples[0].IPDs[i] != want {
			t.Fatalf("IPDs[%d] = %v, want %v", i, samples[0].IPDs[i], want)
		}
	}
}

func TestEnrichFlowsTCPOutOfOrderReassembly(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "ooo.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("write pcap header: %v", err)
	}

	t0 := time.Unix(1733000000, 0).UTC()
	rec1 := []byte{0x17, 0x03, 0x03, 0x00, 0x03, 'a', 'b', 'c'} // seq 100..108
	rec2 := []byte{0x17, 0x03, 0x03, 0x00, 0x02, 'd', 'e'}      // seq 108..115
	// Partial overlapping retransmission spanning end of rec1 and start of rec2 (seq 104..111).
	overlap := append(append([]byte{}, rec1[4:]...), rec2[:3]...)

	pkts := []struct {
		ts   time.Time
		data []byte
	}{
		{t0, buildTCPPacket(t, "10.99.0.1", "10.99.0.2", 51002, 443, 108, rec2)},
		{t0.Add(2 * time.Millisecond), buildTCPPacket(t, "10.99.0.1", "10.99.0.2", 51002, 443, 104, overlap)},
		{t0.Add(4 * time.Millisecond), buildTCPPacket(t, "10.99.0.1", "10.99.0.2", 51002, 443, 100, rec1)},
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
			OrigP:   51002,
			StartTS: float64(t0.Unix()),
			Features: schema.FlowFeatures{
				SchemaVersion: schema.SchemaVersion,
				UID:           "CTcpOOO01",
				OrigH:         "10.99.0.1",
				RespH:         "10.99.0.2",
				RespP:         443,
				Proto:         "tcp",
			},
		},
	}

	enriched, err := EnrichFlows(pcapPath, records)
	if err != nil {
		t.Fatalf("EnrichFlows OOO: %v", err)
	}
	want := []int{3, 2}
	if len(enriched) != 1 || len(enriched[0].TLSRecordLengths) != len(want) {
		t.Fatalf("TLSRecordLengths = %v, want %v", enriched[0].TLSRecordLengths, want)
	}
	for i, wlen := range want {
		if enriched[0].TLSRecordLengths[i] != wlen {
			t.Fatalf("TLSRecordLengths[%d] = %d, want %d", i, enriched[0].TLSRecordLengths[i], wlen)
		}
	}
}
