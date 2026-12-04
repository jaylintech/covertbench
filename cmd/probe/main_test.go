package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"covertbench/internal/schema"
)

func TestRunProbeStdoutAndFile(t *testing.T) {
	logsDir := filepath.Join("..", "..", "testdata", "covert")

	var buf bytes.Buffer
	if err := runProbe(logsDir, "", &buf); err != nil {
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
	if err := runProbe(logsDir, outFile, &buf); err != nil {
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
