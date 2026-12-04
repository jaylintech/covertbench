package main

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"covertbench/internal/schema"
	"covertbench/internal/zeeklog"
)

func writeFeaturesFixture(t *testing.T, logDir, outPath string) {
	t.Helper()
	flows, err := zeeklog.ParseDir(logDir)
	if err != nil {
		t.Fatalf("ParseDir(%s): %v", logDir, err)
	}
	raw, err := json.MarshalIndent(flows, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", logDir, err)
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		t.Fatalf("write %s: %v", outPath, err)
	}
}

func TestBenchOnTestdataFixtures(t *testing.T) {
	tmp := t.TempDir()
	covertJSON := filepath.Join(tmp, "covert.json")
	benignJSON := filepath.Join(tmp, "benign.json")
	writeFeaturesFixture(t, filepath.Join("..", "..", "testdata", "covert"), covertJSON)
	writeFeaturesFixture(t, filepath.Join("..", "..", "testdata", "benign"), benignJSON)

	var mdBuf bytes.Buffer
	if err := runBench(covertJSON, benignJSON, false, &mdBuf); err != nil {
		t.Fatalf("runBench markdown: %v", err)
	}
	md := mdBuf.String()
	for _, want := range []string{"JA4 Uniqueness", "Duration (s)", "Byte Asymmetry", "t13d131000_f57a46bbacb6_e7d705a3286e"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown output missing %q:\n%s", want, md)
		}
	}

	var jsonBuf bytes.Buffer
	if err := runBench(covertJSON, benignJSON, true, &jsonBuf); err != nil {
		t.Fatalf("runBench json: %v", err)
	}
	var report schema.BenchReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal BenchReport: %v", err)
	}

	if report.SchemaVersion != schema.SchemaVersion {
		t.Fatalf("schema_version = %q, want %q", report.SchemaVersion, schema.SchemaVersion)
	}
	if report.CovertFlowCount != 4 || report.BenignFlowCount != 4 {
		t.Fatalf("counts = (%d, %d), want (4, 4)", report.CovertFlowCount, report.BenignFlowCount)
	}
	if math.Abs(report.JA4Analysis.NoveltyRuleTPR-1.0) > 1e-9 {
		t.Fatalf("NoveltyRuleTPR = %v, want 1.0", report.JA4Analysis.NoveltyRuleTPR)
	}
	if report.JA4Analysis.CollidingHashes != 0 {
		t.Fatalf("CollidingHashes = %d, want 0", report.JA4Analysis.CollidingHashes)
	}
	if math.Abs(report.AsymmetrySeparation.ROCAUC-1.0) > 1e-9 {
		t.Fatalf("AsymmetrySeparation.ROCAUC = %v, want 1.0", report.AsymmetrySeparation.ROCAUC)
	}
	if report.DurationSeparation.ROCAUC <= 0.5 {
		t.Fatalf("DurationSeparation.ROCAUC = %v, want > 0.5", report.DurationSeparation.ROCAUC)
	}
}
