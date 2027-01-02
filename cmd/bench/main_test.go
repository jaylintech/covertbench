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
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON}, &mdBuf); err != nil {
		t.Fatalf("runBench markdown: %v", err)
	}
	md := mdBuf.String()
	for _, want := range []string{"JA4 Uniqueness", "Duration (s)", "Byte Asymmetry", "t13d131000_f57a46bbacb6_e7d705a3286e"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown output missing %q:\n%s", want, md)
		}
	}

	var jsonBuf bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, AsJSON: true}, &jsonBuf); err != nil {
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
	if report.IPDEntropySeparation != nil || report.RecordLenEntropySeparation != nil || report.UDPLenEntropySeparation != nil ||
		report.RecordLenKSSeparation != nil || report.RecordLenEMDSeparation != nil ||
		report.UDPLenKSSeparation != nil || report.UDPLenEMDSeparation != nil {
		t.Fatalf("expected nil Sprint 2/7/9 separation metrics on Sprint 1 fixtures")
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
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON}, &mdBuf); err != nil {
		t.Fatalf("runBench markdown: %v", err)
	}
	md := mdBuf.String()
	for _, want := range []string{"IPD Entropy (bits)", "TLS Rec-Len Entropy (bits)"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown output missing %q:\n%s", want, md)
		}
	}

	var jsonBuf bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, AsJSON: true}, &jsonBuf); err != nil {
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

func TestBenchCohortFiltering(t *testing.T) {
	tmp := t.TempDir()
	covertJSON := filepath.Join(tmp, "covert-cohort.json")
	benignJSON := filepath.Join(tmp, "benign-cohort.json")

	writeJSON := func(path string, v any) {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	covert := []schema.FlowFeatures{
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CCovFF",
			DurationSec:        12.0,
			ByteAsymmetryRatio: 2.0,
			JA4:                "t13d1517h2_8daaf6152771_3cbfd9057e0d",
		},
	}
	benign := []schema.FlowFeatures{
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CBenFF1",
			DurationSec:        5.0,
			ByteAsymmetryRatio: 0.2,
			JA4:                "t13d1517h2_8daaf6152771_3cbfd9057e0d",
		},
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CBenLady",
			DurationSec:        3.0,
			ByteAsymmetryRatio: 0.1,
			JA4:                "t13d1512h2_8daaf6152771_882d495ac381",
		},
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CBenChrome",
			DurationSec:        4.0,
			ByteAsymmetryRatio: 0.3,
			JA4:                "t13d1516h2_8daaf6152771_0c27189014cf",
		},
	}
	writeJSON(covertJSON, covert)
	writeJSON(benignJSON, benign)

	var matchOut bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, MatchJA4: true, AsJSON: true}, &matchOut); err != nil {
		t.Fatalf("runBench -match-ja4: %v", err)
	}
	var matchReport schema.BenchReport
	if err := json.Unmarshal(matchOut.Bytes(), &matchReport); err != nil {
		t.Fatalf("unmarshal matchReport: %v", err)
	}
	if matchReport.CohortFilter != "match-ja4" || matchReport.BenignFlowCount != 1 {
		t.Fatalf("unexpected match-ja4 report: filter=%q count=%d", matchReport.CohortFilter, matchReport.BenignFlowCount)
	}

	var prefixOut bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, JA4Prefix: "t13d1512h2_8daaf6152771"}, &prefixOut); err != nil {
		t.Fatalf("runBench -ja4-prefix: %v", err)
	}
	if !strings.Contains(prefixOut.String(), "ja4-prefix:t13d1512h2_8daaf6152771") || !strings.Contains(prefixOut.String(), "**Benign flows:** 1") {
		t.Fatalf("unexpected prefix markdown output:\n%s", prefixOut.String())
	}

	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, JA4Prefix: "t13d9999zz"}, &prefixOut); err == nil {
		t.Fatal("expected error when cohort prefix matches 0 benign flows")
	}
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, MatchJA4: true, JA4Prefix: "t13d"}, &prefixOut); err == nil {
		t.Fatal("expected error when both -match-ja4 and -ja4-prefix are set")
	}
}

func TestBenchMinRecordsFilter(t *testing.T) {
	tmp := t.TempDir()
	covertJSON := filepath.Join(tmp, "covert-minrec.json")
	benignJSON := filepath.Join(tmp, "benign-minrec.json")

	writeJSON := func(path string, v any) {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	covert := []schema.FlowFeatures{
		{
			SchemaVersion:    schema.SchemaVersion,
			UID:              "CCovFF",
			DurationSec:      10.0,
			JA4:              "t13d1517h2_8daaf6152771_3cbfd9057e0d",
			TLSRecordLengths: []int{53, 120, 240, 360, 480, 120, 240, 360, 480, 120},
		},
	}
	benign := []schema.FlowFeatures{
		{
			SchemaVersion:    schema.SchemaVersion,
			UID:              "CBenShort",
			DurationSec:      1.0,
			JA4:              "t13d1517h2_8daaf6152771_3cbfd9057e0d",
			TLSRecordLengths: []int{53, 120, 19},
		},
		{
			SchemaVersion:    schema.SchemaVersion,
			UID:              "CBenLongMatch",
			DurationSec:      12.0,
			JA4:              "t13d1517h2_8daaf6152771_3cbfd9057e0d",
			TLSRecordLengths: []int{53, 120, 240, 360, 480, 120, 240, 360, 480, 120},
		},
		{
			SchemaVersion:    schema.SchemaVersion,
			UID:              "CBenLongOther",
			DurationSec:      15.0,
			JA4:              "t13d1512h2_8daaf6152771_882d495ac381",
			TLSRecordLengths: []int{53, 100, 200, 300, 400, 500, 600, 700, 800, 900},
		},
	}
	writeJSON(covertJSON, covert)
	writeJSON(benignJSON, benign)

	var minOnlyOut bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, MinRecords: 10, AsJSON: true}, &minOnlyOut); err != nil {
		t.Fatalf("runBench -min-records: %v", err)
	}
	var minOnlyReport schema.BenchReport
	if err := json.Unmarshal(minOnlyOut.Bytes(), &minOnlyReport); err != nil {
		t.Fatalf("unmarshal minOnlyReport: %v", err)
	}
	if minOnlyReport.CohortFilter != "min-records:10" || minOnlyReport.BenignFlowCount != 2 {
		t.Fatalf("unexpected min-records report: filter=%q count=%d", minOnlyReport.CohortFilter, minOnlyReport.BenignFlowCount)
	}

	var comboOut bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, MatchJA4: true, MinRecords: 10, AsJSON: true}, &comboOut); err != nil {
		t.Fatalf("runBench -match-ja4 -min-records: %v", err)
	}
	var comboReport schema.BenchReport
	if err := json.Unmarshal(comboOut.Bytes(), &comboReport); err != nil {
		t.Fatalf("unmarshal comboReport: %v", err)
	}
	if comboReport.CohortFilter != "match-ja4, min-records:10" || comboReport.BenignFlowCount != 1 {
		t.Fatalf("unexpected combo report: filter=%q count=%d", comboReport.CohortFilter, comboReport.BenignFlowCount)
	}

	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, MinRecords: 50}, &comboOut); err == nil {
		t.Fatal("expected error when -min-records matches 0 benign flows")
	}
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, MinRecords: -1}, &comboOut); err == nil {
		t.Fatal("expected error when -min-records < 0")
	}
}

func TestBenchUDPLenEntropyAndMinRecords(t *testing.T) {
	tmp := t.TempDir()
	covertJSON := filepath.Join(tmp, "covert-udp.json")
	benignJSON := filepath.Join(tmp, "benign-udp.json")

	writeJSON := func(path string, v any) {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	covert := []schema.FlowFeatures{
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CCovUDP1",
			Proto:              "udp",
			DurationSec:        6.0,
			ByteAsymmetryRatio: 1.2,
			JA4:                "q13d0313h3_55b375c5d22e_4156cdf64688",
			UDPDatagramLengths: []int{96, 96, 96, 96, 96, 96},
		},
	}
	benign := []schema.FlowFeatures{
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CBenUDPShort",
			Proto:              "udp",
			DurationSec:        0.05,
			ByteAsymmetryRatio: 0.5,
			JA4:                "q13d0315h3_55b375c5d22e_dc5437974b47",
			UDPDatagramLengths: []int{1200, 64, 512},
		},
		{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CBenUDPLong",
			Proto:              "udp",
			DurationSec:        12.0,
			ByteAsymmetryRatio: 0.4,
			JA4:                "q13d0315h3_55b375c5d22e_dc5437974b47",
			UDPDatagramLengths: []int{1200, 64, 72, 90, 140, 210, 380, 512, 890, 1180},
		},
	}
	writeJSON(covertJSON, covert)
	writeJSON(benignJSON, benign)

	var mdBuf bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON}, &mdBuf); err != nil {
		t.Fatalf("runBench markdown: %v", err)
	}
	if !strings.Contains(mdBuf.String(), "UDP Len Entropy (bits)") {
		t.Fatalf("markdown output missing UDP Len Entropy (bits):\n%s", mdBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, MinRecords: 10, AsJSON: true}, &jsonBuf); err != nil {
		t.Fatalf("runBench json -min-records: %v", err)
	}
	var report schema.BenchReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if report.CohortFilter != "min-records:10" || report.BenignFlowCount != 1 {
		t.Fatalf("unexpected UDP min-records report: filter=%q count=%d", report.CohortFilter, report.BenignFlowCount)
	}
	if report.UDPLenEntropySeparation == nil || math.Abs(report.UDPLenEntropySeparation.ROCAUC-1.0) > 1e-9 {
		t.Fatalf("unexpected UDPLenEntropySeparation: %+v", report.UDPLenEntropySeparation)
	}
	if report.UDPLenKSSeparation == nil || report.UDPLenEMDSeparation == nil {
		t.Fatalf("expected UDPLenKSSeparation and UDPLenEMDSeparation populated")
	}
}

func TestKSAndEMDExactMath(t *testing.T) {
	// Identical distributions -> KS = 0, EMD = 0.
	h1 := buildFlowHist([]int{100, 200})
	h2 := buildFlowHist([]int{100, 200})
	ks, emd := ksAndEMD(h1, h2)
	if ks != 0 || emd != 0 {
		t.Fatalf("identical distributions: got ks=%v emd=%v, want 0, 0", ks, emd)
	}

	// Point mass at 10 vs point mass at 20 -> KS = 1.0, EMD = 10.0.
	ks, emd = ksAndEMD(buildFlowHist([]int{10}), buildFlowHist([]int{20}))
	if math.Abs(ks-1.0) > 1e-9 || math.Abs(emd-10.0) > 1e-9 {
		t.Fatalf("shifted points: got ks=%v emd=%v, want 1.0, 10.0", ks, emd)
	}

	// Flow-equalized pooling: a 1000-packet flow should NOT drown out a 2-packet flow.
	giant := make([]int, 1000)
	for i := range giant {
		giant[i] = 40
	}
	small := []int{1200, 1200}
	pool, nFlows := buildEqualFlowPool([][]int{giant, small})
	if nFlows != 2 {
		t.Fatalf("nFlows = %d, want 2", nFlows)
	}
	ref := poolToHist(pool, nil)
	if len(ref.entries) != 2 || math.Abs(ref.entries[0].weight-1.0) > 1e-9 || math.Abs(ref.entries[1].weight-1.0) > 1e-9 {
		t.Fatalf("expected equal flow weights (1.0 each), got %+v", ref.entries)
	}
}

func TestBenchHeldOutSplitFixedFPR(t *testing.T) {
	tmp := t.TempDir()
	covertJSON := filepath.Join(tmp, "covert-split.json")
	benignJSON := filepath.Join(tmp, "benign-split.json")

	writeJSON := func(path string, v any) {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	var covert, benign []schema.FlowFeatures
	for i := 0; i < 20; i++ {
		ipd := 0.2 + float64(i)*0.01
		covert = append(covert, schema.FlowFeatures{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CCov",
			Proto:              "tcp",
			DurationSec:        30.0 + float64(i),
			ByteAsymmetryRatio: 5.0 + float64(i)*0.1,
			JA4:                "t13d031100_55b375c5d22e_b36ed9cfacdc",
			TLSRecordLengths:   []int{85, 85, 85, 85, 85, 85},
			IPDEntropyBits:     &ipd,
		})
	}
	for i := 0; i < 40; i++ {
		ipd := 2.0 + float64(i)*0.02
		ja4 := "t13d1517h2_8daaf6152771_3cbfd9057e0d"
		if i == 0 {
			// One rare benign JA4 to test held-out benign novelty FPR tracking.
			ja4 = "t13d1518h2_8daaf6152771_rarehash0001"
		}
		benign = append(benign, schema.FlowFeatures{
			SchemaVersion:      schema.SchemaVersion,
			UID:                "CBen",
			Proto:              "tcp",
			DurationSec:        2.0 + float64(i)*0.1,
			ByteAsymmetryRatio: 0.2 + float64(i)*0.01,
			JA4:                ja4,
			TLSRecordLengths:   []int{200, 500, 1200, 1400, 350, 900},
			IPDEntropyBits:     &ipd,
		})
	}
	writeJSON(covertJSON, covert)
	writeJSON(benignJSON, benign)

	var mdBuf bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, Split: 0.5, Seed: 42}, &mdBuf); err != nil {
		t.Fatalf("runBench -split markdown: %v", err)
	}
	md := mdBuf.String()
	for _, want := range []string{"Held-Out Fixed-FPR Evaluation", "TLS Rec-Len KS", "TLS Rec-Len EMD (B)", "record_len_ks", "record_len_emd_bytes"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}

	var jsonBuf bytes.Buffer
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, Split: 0.5, Seed: 42, AsJSON: true}, &jsonBuf); err != nil {
		t.Fatalf("runBench -split json: %v", err)
	}
	var report schema.BenchReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal split report: %v", err)
	}
	if report.SplitFraction != 0.5 || report.SplitSeed != 42 {
		t.Fatalf("unexpected split metadata: frac=%v seed=%d", report.SplitFraction, report.SplitSeed)
	}
	if report.HeldOutJA4 == nil || math.Abs(report.HeldOutJA4.TestNoveltyTPR-1.0) > 1e-9 {
		t.Fatalf("unexpected HeldOutJA4: %+v", report.HeldOutJA4)
	}
	if len(report.HeldOutMetrics) < 5 {
		t.Fatalf("expected >= 5 HeldOutMetrics, got %d", len(report.HeldOutMetrics))
	}
	foundKS := false
	for _, m := range report.HeldOutMetrics {
		if m.Feature == "record_len_ks" {
			foundKS = true
			if math.Abs(m.TestROCAUC-1.0) > 1e-9 {
				t.Fatalf("record_len_ks TestROCAUC = %v, want 1.0", m.TestROCAUC)
			}
			if len(m.OperatingPts) != 3 {
				t.Fatalf("expected 3 target FPR operating points, got %d", len(m.OperatingPts))
			}
			if math.Abs(m.OperatingPts[1].TestTPR-1.0) > 1e-9 || m.OperatingPts[1].TestFPR > 0.05 {
				t.Fatalf("unexpected @1%% FPR point: %+v", m.OperatingPts[1])
			}
		}
	}
	if !foundKS {
		t.Fatal("missing record_len_ks in HeldOutMetrics")
	}

	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, Split: 1.5}, &mdBuf); err == nil {
		t.Fatal("expected error for invalid -split >= 1")
	}
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, Proto: "tcp"}, &mdBuf); err != nil {
		t.Fatalf("runBench -proto tcp: %v", err)
	}
	if err := runBench(benchOptions{CovertPath: covertJSON, BenignPath: benignJSON, Proto: "icmp"}, &mdBuf); err == nil {
		t.Fatal("expected error for invalid -proto")
	}
}
