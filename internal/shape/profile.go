// Package shape provides empirical traffic shaping middleware wrapping any channel.Transport.
package shape

import (
	"fmt"
	"path/filepath"

	"covertbench/internal/pcaprec"
	"covertbench/internal/schema"
	"covertbench/internal/zeeklog"
)

// Profile captures empirical outer TLS record lengths and inter-packet delays (ms)
// extracted from a benign control capture.
type Profile struct {
	SchemaVersion string  `json:"schema_version"`
	Source        string  `json:"source"`
	JA4Prefix     string  `json:"ja4_prefix,omitempty"`
	RecordLengths []int   `json:"record_lengths"`
	IPDMillis     []int64 `json:"ipd_millis"`
}

// LoadProfile builds an empirical shaping profile from a matching .pcap and Zeek log directory,
// optionally restricted to benign flows matching ja4Prefix.
func LoadProfile(pcapPath, logsDir, ja4Prefix string) (Profile, error) {
	if pcapPath == "" || logsDir == "" {
		return Profile{}, fmt.Errorf("pcapPath and logsDir are required")
	}

	records, err := zeeklog.ParseDirWithMeta(logsDir)
	if err != nil {
		return Profile{}, fmt.Errorf("load zeek logs: %w", err)
	}

	recLens, ipds, err := pcaprec.ExtractEmpiricalProfile(pcapPath, records, ja4Prefix)
	if err != nil {
		return Profile{}, fmt.Errorf("extract empirical profile: %w", err)
	}
	if len(recLens) == 0 {
		return Profile{}, fmt.Errorf("empirical profile has 0 TLS application-data records")
	}

	millis := make([]int64, 0, len(ipds))
	for _, dt := range ipds {
		millis = append(millis, dt.Milliseconds())
	}
	if len(millis) == 0 {
		millis = []int64{0}
	}

	return Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        filepath.Base(pcapPath),
		JA4Prefix:     ja4Prefix,
		RecordLengths: recLens,
		IPDMillis:     millis,
	}, nil
}

// DefaultServerProfile returns a minimal valid Profile for server-side ShapedTransport instances
// that primarily unwrap client traffic and send short control acks.
func DefaultServerProfile() Profile {
	return Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        "server-default",
		RecordLengths: []int{96, 128, 256, 512},
		IPDMillis:     []int64{0},
	}
}
