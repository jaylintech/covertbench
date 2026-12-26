// Command probe extracts normalized FlowFeatures JSON from offline Zeek log directories.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"covertbench/internal/pcaprec"
	"covertbench/internal/schema"
	"covertbench/internal/zeeklog"
)

func runProbe(logsDir, pcapPath, outPath string, stdout io.Writer) error {
	if logsDir == "" {
		return fmt.Errorf("-logs is required")
	}

	var (
		features []schema.FlowFeatures
		err      error
	)
	if pcapPath == "" {
		features, err = zeeklog.ParseDir(logsDir)
	} else {
		var records []zeeklog.FlowRecord
		records, err = zeeklog.ParseDirWithMeta(logsDir)
		if err == nil {
			features, err = pcaprec.EnrichFlows(pcapPath, records)
		}
	}
	if err != nil {
		return err
	}

	raw, err := json.MarshalIndent(features, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal features: %w", err)
	}
	raw = append(raw, '\n')

	if outPath == "" {
		_, err := stdout.Write(raw)
		return err
	}

	dir := filepath.Dir(outPath)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output dir %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}
	return nil
}

func main() {
	var logsDir, pcapPath, outPath string
	flag.StringVar(&logsDir, "logs", "", "directory containing Zeek conn.log and ssl.log")
	flag.StringVar(&pcapPath, "pcap", "", "optional matching .pcap/.pcapng for TLS record lengths, UDP datagram lengths, and IPD entropy")
	flag.StringVar(&outPath, "out", "", "optional output JSON file (writes to stdout if omitted)")
	flag.Parse()

	if err := runProbe(logsDir, pcapPath, outPath, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "probe: %v\n", err)
		os.Exit(1)
	}
}
