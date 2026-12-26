// Package pcaprec enriches Zeek FlowRecords with raw outer TLS 1.3 record lengths and packet IPD entropy.
package pcaprec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"covertbench/internal/schema"
	"covertbench/internal/zeeklog"
)

const pcapngMagic = 0x0a0d0d0a

// FlowKey identifies a unidirectional client-to-server TCP 4-tuple matching Zeek's orig -> resp convention.
type FlowKey struct {
	OrigH string
	OrigP int
	RespH string
	RespP int
}

type seenSeg struct {
	seq    uint32
	length int
}

type tcpSegment struct {
	seq     uint32
	payload []byte
}

type streamData struct {
	tcpSegs          []tcpSegment
	origDataTimes    []time.Time
	origDatagramLens []int
	seen             map[seenSeg]struct{}
}

type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

// EnrichFlows reads pcapPath (.pcap or .pcapng) using pure-Go pcapgo, collects client->server payloads
// and data-packet timestamps for matching Zeek TCP and UDP flows, and populates Sprint 2 FlowFeatures fields.
func EnrichFlows(pcapPath string, records []zeeklog.FlowRecord) ([]schema.FlowFeatures, error) {
	tcpStreams := make(map[FlowKey]*streamData, len(records))
	udpStreams := make(map[FlowKey]*streamData)
	for _, rec := range records {
		if rec.OrigP <= 0 {
			continue
		}
		key := FlowKey{
			OrigH: rec.Features.OrigH,
			OrigP: rec.OrigP,
			RespH: rec.Features.RespH,
			RespP: rec.Features.RespP,
		}
		switch rec.Features.Proto {
		case "tcp":
			if _, exists := tcpStreams[key]; !exists {
				tcpStreams[key] = &streamData{seen: make(map[seenSeg]struct{})}
			}
		case "udp":
			if _, exists := udpStreams[key]; !exists {
				udpStreams[key] = &streamData{}
			}
		}
	}

	if len(tcpStreams) > 0 || len(udpStreams) > 0 {
		if err := scanCapture(pcapPath, tcpStreams, udpStreams); err != nil {
			return nil, err
		}
	}

	out := make([]schema.FlowFeatures, 0, len(records))
	for _, rec := range records {
		feat := rec.Features
		if rec.OrigP > 0 {
			key := FlowKey{
				OrigH: feat.OrigH,
				OrigP: rec.OrigP,
				RespH: feat.RespH,
				RespP: feat.RespP,
			}
			switch feat.Proto {
			case "tcp":
				if s, ok := tcpStreams[key]; ok {
					if lens := ExtractTLSRecordLengths(reassembleTCP(s.tcpSegs)); len(lens) > 0 {
						feat.TLSRecordLengths = lens
					}
					if h, ok := IPDShannonEntropy(s.origDataTimes); ok {
						val := h
						feat.IPDEntropyBits = &val
					}
				}
			case "udp":
				if s, ok := udpStreams[key]; ok {
					if len(s.origDatagramLens) > 0 {
						feat.UDPDatagramLengths = s.origDatagramLens
					}
					if h, ok := IPDShannonEntropy(s.origDataTimes); ok {
						val := h
						feat.IPDEntropyBits = &val
					}
				}
			}
		}
		out = append(out, feat)
	}
	return out, nil
}

// FlowSample holds per-flow outer TLS record lengths and client->server IPDs for empirical sampling.
type FlowSample struct {
	UID           string
	JA4           string
	RecordLengths []int
	IPDs          []time.Duration
}

// ExtractFlowSamples scans pcapPath for TCP or UDP flows matching records (and optional ja4Prefix)
// and returns per-flow outer TLS record lengths (TCP) or UDP datagram payload lengths (UDP)
// along with client->server inter-packet delays.
func ExtractFlowSamples(pcapPath string, records []zeeklog.FlowRecord, ja4Prefix string) ([]FlowSample, error) {
	tcpStreams := make(map[FlowKey]*streamData)
	udpStreams := make(map[FlowKey]*streamData)
	type flowMeta struct {
		uid   string
		ja4   string
		proto string
		key   FlowKey
	}
	var matched []flowMeta
	for _, rec := range records {
		if (rec.Features.Proto != "tcp" && rec.Features.Proto != "udp") || rec.OrigP <= 0 {
			continue
		}
		if ja4Prefix != "" && !strings.HasPrefix(rec.Features.JA4, ja4Prefix) {
			continue
		}
		key := FlowKey{
			OrigH: rec.Features.OrigH,
			OrigP: rec.OrigP,
			RespH: rec.Features.RespH,
			RespP: rec.Features.RespP,
		}
		switch rec.Features.Proto {
		case "tcp":
			if _, exists := tcpStreams[key]; !exists {
				tcpStreams[key] = &streamData{seen: make(map[seenSeg]struct{})}
			}
		case "udp":
			if _, exists := udpStreams[key]; !exists {
				udpStreams[key] = &streamData{}
			}
		}
		matched = append(matched, flowMeta{
			uid:   rec.Features.UID,
			ja4:   rec.Features.JA4,
			proto: rec.Features.Proto,
			key:   key,
		})
	}

	if len(tcpStreams) == 0 && len(udpStreams) == 0 {
		return nil, fmt.Errorf("no matching TCP/UDP flows found for prefix %q", ja4Prefix)
	}
	if err := scanCapture(pcapPath, tcpStreams, udpStreams); err != nil {
		return nil, err
	}

	samples := make([]FlowSample, 0, len(matched))
	for _, m := range matched {
		var s *streamData
		var lens []int
		switch m.proto {
		case "tcp":
			s = tcpStreams[m.key]
			lens = ExtractTLSRecordLengths(reassembleTCP(s.tcpSegs))
		case "udp":
			s = udpStreams[m.key]
			lens = append([]int(nil), s.origDatagramLens...)
		}
		ipds := make([]time.Duration, 0, len(s.origDataTimes))
		for i := 1; i < len(s.origDataTimes); i++ {
			dt := s.origDataTimes[i].Sub(s.origDataTimes[i-1])
			if dt < 0 {
				dt = 0
			}
			ipds = append(ipds, dt)
		}
		samples = append(samples, FlowSample{
			UID:           m.uid,
			JA4:           m.ja4,
			RecordLengths: lens,
			IPDs:          ipds,
		})
	}
	return samples, nil
}

// ExtractEmpiricalProfile scans pcapPath for TCP flows matching records (and optional ja4Prefix)
// and returns pooled outer TLS record lengths and client->server inter-packet delays (IPDs).
func ExtractEmpiricalProfile(pcapPath string, records []zeeklog.FlowRecord, ja4Prefix string) ([]int, []time.Duration, error) {
	samples, err := ExtractFlowSamples(pcapPath, records, ja4Prefix)
	if err != nil {
		return nil, nil, err
	}
	var (
		recordLengths []int
		ipds          []time.Duration
	)
	for _, s := range samples {
		recordLengths = append(recordLengths, s.RecordLengths...)
		ipds = append(ipds, s.IPDs...)
	}
	return recordLengths, ipds, nil
}

func scanCapture(pcapPath string, tcpStreams, udpStreams map[FlowKey]*streamData) error {
	f, err := os.Open(pcapPath)
	if err != nil {
		return fmt.Errorf("open pcap %s: %w", pcapPath, err)
	}
	defer func() { _ = f.Close() }()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return fmt.Errorf("read pcap header %s: %w", pcapPath, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek pcap %s: %w", pcapPath, err)
	}

	var reader packetReader
	var linkType layers.LinkType
	if binary.LittleEndian.Uint32(magic[:]) == pcapngMagic {
		ng, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return fmt.Errorf("open pcapng %s: %w", pcapPath, err)
		}
		reader = ng
		linkType = ng.LinkType()
	} else {
		r, err := pcapgo.NewReader(f)
		if err != nil {
			return fmt.Errorf("open pcap %s: %w", pcapPath, err)
		}
		reader = r
		linkType = r.LinkType()
	}

	for {
		data, ci, err := reader.ReadPacketData()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("read packet from %s: %w", pcapPath, err)
		}
		pkt := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
		srcIP, dstIP, ok := extractIPs(pkt)
		if !ok {
			continue
		}
		if tcpLayer := pkt.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			if len(tcpStreams) == 0 {
				continue
			}
			tcp, _ := tcpLayer.(*layers.TCP)
			if tcp == nil || len(tcp.Payload) == 0 {
				continue
			}

			key := FlowKey{
				OrigH: srcIP,
				OrigP: int(tcp.SrcPort),
				RespH: dstIP,
				RespP: int(tcp.DstPort),
			}
			s, tracked := tcpStreams[key]
			if !tracked {
				continue
			}

			seg := seenSeg{seq: tcp.Seq, length: len(tcp.Payload)}
			if _, dup := s.seen[seg]; dup {
				continue
			}
			s.seen[seg] = struct{}{}
			s.tcpSegs = append(s.tcpSegs, tcpSegment{
				seq:     tcp.Seq,
				payload: append([]byte(nil), tcp.Payload...),
			})
			s.origDataTimes = append(s.origDataTimes, ci.Timestamp)
			continue
		}

		if len(udpStreams) > 0 {
			if udpLayer := pkt.Layer(layers.LayerTypeUDP); udpLayer != nil {
				udp, _ := udpLayer.(*layers.UDP)
				if udp == nil || len(udp.Payload) == 0 {
					continue
				}
				key := FlowKey{
					OrigH: srcIP,
					OrigP: int(udp.SrcPort),
					RespH: dstIP,
					RespP: int(udp.DstPort),
				}
				if s, tracked := udpStreams[key]; tracked {
					s.origDataTimes = append(s.origDataTimes, ci.Timestamp)
					s.origDatagramLens = append(s.origDatagramLens, len(udp.Payload))
				}
			}
		}
	}
	return nil
}

func reassembleTCP(segs []tcpSegment) []byte {
	if len(segs) == 0 {
		return nil
	}
	sorted := append([]tcpSegment(nil), segs...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].seq != sorted[j].seq {
			return int32(sorted[i].seq-sorted[j].seq) < 0
		}
		return len(sorted[i].payload) > len(sorted[j].payload)
	})

	var out []byte
	nextSeq := sorted[0].seq
	for _, seg := range sorted {
		if len(seg.payload) == 0 {
			continue
		}
		segEnd := seg.seq + uint32(len(seg.payload))
		if int32(segEnd-nextSeq) <= 0 {
			continue
		}
		startOff := 0
		if diff := int32(nextSeq - seg.seq); diff > 0 {
			startOff = int(diff)
		}
		out = append(out, seg.payload[startOff:]...)
		nextSeq = segEnd
	}
	return out
}

func extractIPs(pkt gopacket.Packet) (string, string, bool) {
	if netLayer := pkt.NetworkLayer(); netLayer != nil {
		switch ip := netLayer.(type) {
		case *layers.IPv4:
			return ip.SrcIP.String(), ip.DstIP.String(), true
		case *layers.IPv6:
			return ip.SrcIP.String(), ip.DstIP.String(), true
		}
	}
	if v4, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok && v4 != nil {
		return net.IP(v4.SrcIP).String(), net.IP(v4.DstIP).String(), true
	}
	if v6, ok := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok && v6 != nil {
		return net.IP(v6.SrcIP).String(), net.IP(v6.DstIP).String(), true
	}
	return "", "", false
}
