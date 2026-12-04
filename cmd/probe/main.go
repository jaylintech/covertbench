// Command probe extracts normalized FlowFeatures JSON from offline Zeek log directories.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"covertbench/internal/zeeklog"
)

func runProbe(logsDir, outPath string, stdout io.Writer) error {
	if logsDir == "" {
		return fmt.Errorf("-logs is required")
	}

	features, err := zeeklog.ParseDir(logsDir)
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
	var logsDir, outPath string
	flag.StringVar(&logsDir, "logs", "", "directory containing Zeek conn.log and ssl.log")
	flag.StringVar(&outPath, "out", "", "optional output JSON file (writes to stdout if omitted)")
	flag.Parse()

	if err := runProbe(logsDir, outPath, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "probe: %v\n", err)
		os.Exit(1)
	}
}
