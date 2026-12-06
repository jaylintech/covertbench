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
	if report.IPDEntropySeparation != nil || report.RecordLenEntropySeparation != nil {
		t.Fatalf("expected nil Sprint 2 separation metrics on Sprint 1 fixtures")
	}
}

func TestBenchSprint2Metrics(t *testing.T) {
	tmp := t.TempDir()
	covertJSON := filepath.Join(tmp, "covert-s2.json")
	benignJSON := filepath.Join(tmp, "benign-s2.json")

	covIPD1, covIPD2 := 0.0, 0.1
	benIPD1, benIPD2 := 2.4, 3.1

	covert := []schema.FlowFeatures{
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CCov1",
			DurationSec:        60.0,
			ByteAsymmetryRatio: 1.1,
			JA4:                "t13d1517h2_8daaf6152771_3cbfd9057e0d",
			TLSRecordLengths:   []int{85, 85, 85, 85},
			IPDEntropyBits:     &covIPD1,
		},
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CCov2",
			DurationSec:        58.0,
			ByteAsymmetryRatio: 1.2,
			JA4:                "t13d1517h2_8daaf6152771_3cbfd9057e0d",
			TLSRecordLengths:   []int{85, 85, 85, 85},
			IPDEntropyBits:     &covIPD2,
		},
	}
	benign := []schema.FlowFeatures{
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CBen1",
			DurationSec:        45.0,
			ByteAsymmetryRatio: 0.4,
			JA4:                "t13d1517h2_8daaf6152771_3cbfd9057e0d",
			TLSRecordLengths:   []int{120, 412, 1380, 79},
			IPDEntropyBits:     &benIPD1,
		},
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CBen2",
			DurationSec:        75.0,
			ByteAsymmetryRatio: 0.2,
			JA4:                "t13d1517h2_8daaf6152771_3cbfd9057e0d",
			TLSRecordLengths:   []int{64, 512, 1400, 910},
			IPDEntropyBits:     &benIPD2,
		},
	}

	writeJSON := func(path string, v any) {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	writeJSON(covertJSON, covert)
	writeJSON(benignJSON, benign)

	var mdBuf bytes.Buffer
	if err := runBench(covertJSON, benignJSON, false, &mdBuf); err != nil {
		t.Fatalf("runBench markdown: %v", err)
	}
	md := mdBuf.String()
	for _, want := range []string{"IPD Entropy (bits)", "TLS Rec-Len Entropy (bits)"} {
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
	if report.IPDEntropySeparation == nil || math.Abs(report.IPDEntropySeparation.ROCAUC-1.0) > 1e-9 {
		t.Fatalf("unexpected IPDEntropySeparation: %+v", report.IPDEntropySeparation)
	}
	if report.RecordLenEntropySeparation == nil || math.Abs(report.RecordLenEntropySeparation.ROCAUC-1.0) > 1e-9 {
		t.Fatalf("unexpected RecordLenEntropySeparation: %+v", report.RecordLenEntropySeparation)
	}
}
