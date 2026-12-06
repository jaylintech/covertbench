// Package pcaprec enriches Zeek FlowRecords with raw outer TLS 1.3 record lengths and packet IPD entropy.
package pcaprec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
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

type streamData struct {
	origPayload   []byte
	origDataTimes []time.Time
	seen          map[seenSeg]struct{}
}

type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

// EnrichFlows reads pcapPath (.pcap or .pcapng) using pure-Go pcapgo, collects client->server TCP payloads
// and data-packet timestamps for matching Zeek TCP records, and populates Sprint 2 FlowFeatures fields.
func EnrichFlows(pcapPath string, records []zeeklog.FlowRecord) ([]schema.FlowFeatures, error) {
	streams := make(map[FlowKey]*streamData, len(records))
	for _, rec := range records {
		if rec.Features.Proto != "tcp" || rec.OrigP <= 0 {
			continue
		}
		key := FlowKey{
			OrigH: rec.Features.OrigH,
			OrigP: rec.OrigP,
			RespH: rec.Features.RespH,
			RespP: rec.Features.RespP,
		}
		if _, exists := streams[key]; !exists {
			streams[key] = &streamData{seen: make(map[seenSeg]struct{})}
		}
	}

	if len(streams) > 0 {
		if err := scanCapture(pcapPath, streams); err != nil {
			return nil, err
		}
	}

	out := make([]schema.FlowFeatures, 0, len(records))
	for _, rec := range records {
		feat := rec.Features
		if feat.Proto == "tcp" && rec.OrigP > 0 {
			key := FlowKey{
				OrigH: feat.OrigH,
				OrigP: rec.OrigP,
				RespH: feat.RespH,
				RespP: feat.RespP,
			}
			if s, ok := streams[key]; ok {
				if lens := ExtractTLSRecordLengths(s.origPayload); len(lens) > 0 {
					feat.TLSRecordLengths = lens
				}
				if h, ok := IPDShannonEntropy(s.origDataTimes); ok {
					val := h
					feat.IPDEntropyBits = &val
				}
			}
		}
		out = append(out, feat)
	}
	return out, nil
}

// ExtractEmpiricalProfile scans pcapPath for TCP flows matching records (and optional ja4Prefix)
// and returns pooled outer TLS record lengths and client->server inter-packet delays (IPDs).
func ExtractEmpiricalProfile(pcapPath string, records []zeeklog.FlowRecord, ja4Prefix string) ([]int, []time.Duration, error) {
	streams := make(map[FlowKey]*streamData)
	var keys []FlowKey
	for _, rec := range records {
		if rec.Features.Proto != "tcp" || rec.OrigP <= 0 {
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
		if _, exists := streams[key]; !exists {
			streams[key] = &streamData{seen: make(map[seenSeg]struct{})}
			keys = append(keys, key)
		}
	}

	if len(streams) == 0 {
		return nil, nil, fmt.Errorf("no matching TCP flows found for prefix %q", ja4Prefix)
	}
	if err := scanCapture(pcapPath, streams); err != nil {
		return nil, nil, err
	}

	var (
		recordLengths []int
		ipds          []time.Duration
	)
	for _, key := range keys {
		s := streams[key]
		if lens := ExtractTLSRecordLengths(s.origPayload); len(lens) > 0 {
			recordLengths = append(recordLengths, lens...)
		}
		for i := 1; i < len(s.origDataTimes); i++ {
			dt := s.origDataTimes[i].Sub(s.origDataTimes[i-1])
			if dt < 0 {
				dt = 0
			}
			ipds = append(ipds, dt)
		}
	}
	return recordLengths, ipds, nil
}

func scanCapture(pcapPath string, streams map[FlowKey]*streamData) error {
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
		tcpLayer := pkt.Layer(layers.LayerTypeTCP)
		if tcpLayer == nil {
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
		s, tracked := streams[key]
		if !tracked {
			continue
		}

		seg := seenSeg{seq: tcp.Seq, length: len(tcp.Payload)}
		if _, dup := s.seen[seg]; dup {
			continue
		}
		s.seen[seg] = struct{}{}
		s.origPayload = append(s.origPayload, tcp.Payload...)
		s.origDataTimes = append(s.origDataTimes, ci.Timestamp)
	}
	return nil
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
