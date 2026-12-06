// Package zeeklog parses Zeek NDJSON conn.log and ssl.log files into FlowFeatures.
package zeeklog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"covertbench/internal/schema"
)

const maxLineBytes = 4 * 1024 * 1024 // 4 MiB

type connRecord struct {
	TS        float64 `json:"ts"`
	UID       string  `json:"uid"`
	OrigH     string  `json:"id.orig_h"`
	OrigP     int     `json:"id.orig_p"`
	RespH     string  `json:"id.resp_h"`
	RespP     int     `json:"id.resp_p"`
	Proto     string  `json:"proto"`
	Duration  float64 `json:"duration"`
	OrigBytes int64   `json:"orig_bytes"`
	RespBytes int64   `json:"resp_bytes"`
	OrigPkts  int64   `json:"orig_pkts"`
	RespPkts  int64   `json:"resp_pkts"`
	JA4T      string  `json:"ja4t"`
	JA4TS     string  `json:"ja4ts"`
	JA4L      string  `json:"ja4l"`
	JA4LS     string  `json:"ja4ls"`
}

// FlowRecord wraps FlowFeatures with Zeek 5-tuple matching metadata needed for offline .pcap enrichment.
type FlowRecord struct {
	Features schema.FlowFeatures
	OrigP    int
	StartTS  float64
}

type sslRecord struct {
	UID  string `json:"uid"`
	JA4  string `json:"ja4"`
	JA4S string `json:"ja4s"`
}

// ParseDir reads conn.log (required) and ssl.log (optional) from logDir, joins on uid,
// and returns normalized v1.0 FlowFeatures records.
func ParseDir(logDir string) ([]schema.FlowFeatures, error) {
	records, err := ParseDirWithMeta(logDir)
	if err != nil {
		return nil, err
	}
	features := make([]schema.FlowFeatures, 0, len(records))
	for _, r := range records {
		features = append(features, r.Features)
	}
	return features, nil
}

// ParseDirWithMeta reads conn.log and ssl.log from logDir and preserves OrigP and StartTS
// for matching flows against raw packet captures.
func ParseDirWithMeta(logDir string) ([]FlowRecord, error) {
	sslByUID, err := parseSSLLog(filepath.Join(logDir, "ssl.log"))
	if err != nil {
		return nil, err
	}

	conns, err := parseConnLog(filepath.Join(logDir, "conn.log"))
	if err != nil {
		return nil, err
	}

	records := make([]FlowRecord, 0, len(conns))
	for _, c := range conns {
		ssl := sslByUID[c.UID]
		denom := c.RespBytes
		if denom < 1 {
			denom = 1
		}
		records = append(records, FlowRecord{
			OrigP:   c.OrigP,
			StartTS: c.TS,
			Features: schema.FlowFeatures{
				SchemaVersion:      schema.SchemaVersion,
				UID:                c.UID,
				OrigH:              c.OrigH,
				RespH:              c.RespH,
				RespP:              c.RespP,
				Proto:              c.Proto,
				DurationSec:        c.Duration,
				OrigBytes:          c.OrigBytes,
				RespBytes:          c.RespBytes,
				OrigPkts:           c.OrigPkts,
				RespPkts:           c.RespPkts,
				ByteAsymmetryRatio: float64(c.OrigBytes) / float64(denom),
				JA4:                ssl.JA4,
				JA4S:               ssl.JA4S,
				JA4T:               c.JA4T,
				JA4TS:              c.JA4TS,
				JA4L:               c.JA4L,
				JA4LS:              c.JA4LS,
			},
		})
	}
	return records, nil
}

func parseSSLLog(path string) (map[string]sslRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]sslRecord{}, nil
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	out := make(map[string]sslRecord)
	if err := scanNDJSON(f, path, func(line []byte) error {
		var rec sslRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return err
		}
		if rec.UID == "" {
			return nil
		}
		existing := out[rec.UID]
		if existing.JA4 == "" {
			existing.JA4 = rec.JA4
		}
		if existing.JA4S == "" {
			existing.JA4S = rec.JA4S
		}
		existing.UID = rec.UID
		out[rec.UID] = existing
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func parseConnLog(path string) ([]connRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var out []connRecord
	if err := scanNDJSON(f, path, func(line []byte) error {
		var rec connRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return err
		}
		out = append(out, rec)
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func scanNDJSON(f *os.File, path string, fn func([]byte) error) error {
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineBytes)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if err := fn(line); err != nil {
			return fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan %s: %w", path, err)
	}
	return nil
}
