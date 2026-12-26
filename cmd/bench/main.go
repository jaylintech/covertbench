// Command bench compares covert and benign FlowFeatures JSON datasets across JA4, duration, and asymmetry.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"

	"covertbench/internal/schema"
)

func loadFeatures(path string) ([]schema.FlowFeatures, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var flows []schema.FlowFeatures
	if err := json.Unmarshal(raw, &flows); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return flows, nil
}

func evaluateReport(covert, benign []schema.FlowFeatures) (schema.BenchReport, error) {
	if len(covert) == 0 {
		return schema.BenchReport{}, fmt.Errorf("covert dataset has 0 flows")
	}
	if len(benign) == 0 {
		return schema.BenchReport{}, fmt.Errorf("benign dataset has 0 flows")
	}

	ja4 := analyzeJA4(covert, benign)

	covertDurs := make([]float64, len(covert))
	covertAsym := make([]float64, len(covert))
	for i, f := range covert {
		covertDurs[i] = f.DurationSec
		covertAsym[i] = f.ByteAsymmetryRatio
	}

	benignDurs := make([]float64, len(benign))
	benignAsym := make([]float64, len(benign))
	for i, f := range benign {
		benignDurs[i] = f.DurationSec
		benignAsym[i] = f.ByteAsymmetryRatio
	}

	report := schema.BenchReport{
		SchemaVersion:       schema.SchemaVersion,
		CovertFlowCount:     len(covert),
		BenignFlowCount:     len(benign),
		JA4Analysis:         ja4,
		DurationSeparation:  analyzeSeparation("duration_sec", covertDurs, benignDurs),
		AsymmetrySeparation: analyzeSeparation("byte_asymmetry_ratio", covertAsym, benignAsym),
	}

	if covIPD, benIPD := collectIPDEntropies(covert), collectIPDEntropies(benign); len(covIPD) > 0 && len(benIPD) > 0 {
		m := analyzeSeparation("ipd_entropy_bits", covIPD, benIPD)
		report.IPDEntropySeparation = &m
	}
	if covRec, benRec := collectRecordLenEntropies(covert), collectRecordLenEntropies(benign); len(covRec) > 0 && len(benRec) > 0 {
		m := analyzeSeparation("record_len_entropy_bits", covRec, benRec)
		report.RecordLenEntropySeparation = &m
	}
	if covUDP, benUDP := collectUDPLenEntropies(covert), collectUDPLenEntropies(benign); len(covUDP) > 0 && len(benUDP) > 0 {
		m := analyzeSeparation("udp_len_entropy_bits", covUDP, benUDP)
		report.UDPLenEntropySeparation = &m
	}

	return report, nil
}

func collectIPDEntropies(flows []schema.FlowFeatures) []float64 {
	var vals []float64
	for _, f := range flows {
		if f.IPDEntropyBits != nil {
			vals = append(vals, *f.IPDEntropyBits)
		}
	}
	return vals
}

func collectRecordLenEntropies(flows []schema.FlowFeatures) []float64 {
	var vals []float64
	for _, f := range flows {
		if len(f.TLSRecordLengths) > 0 {
			vals = append(vals, recordLengthEntropy(f.TLSRecordLengths))
		}
	}
	return vals
}

func collectUDPLenEntropies(flows []schema.FlowFeatures) []float64 {
	var vals []float64
	for _, f := range flows {
		if len(f.UDPDatagramLengths) > 0 {
			vals = append(vals, recordLengthEntropy(f.UDPDatagramLengths))
		}
	}
	return vals
}

func recordLengthEntropy(lengths []int) float64 {
	if len(lengths) == 0 {
		return 0
	}
	counts := make(map[int]int, len(lengths))
	for _, l := range lengths {
		counts[l]++
	}
	total := float64(len(lengths))
	var h float64
	for _, c := range counts {
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	if h == 0 {
		return 0
	}
	return h
}

func analyzeJA4(covert, benign []schema.FlowFeatures) schema.JA4Summary {
	covCounts := make(map[string]int)
	covTLSFlows := 0
	for _, f := range covert {
		if f.JA4 == "" {
			continue
		}
		covTLSFlows++
		covCounts[f.JA4]++
	}

	benCounts := make(map[string]int)
	benTLSFlows := 0
	for _, f := range benign {
		if f.JA4 == "" {
			continue
		}
		benTLSFlows++
		benCounts[f.JA4]++
	}

	hashes := make([]string, 0, len(covCounts))
	for h := range covCounts {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)

	details := make([]schema.JA4Detail, 0, len(hashes))
	collidingHashes := 0
	collidingFlows := 0
	for _, h := range hashes {
		benCount := benCounts[h]
		collides := benCount > 0
		if collides {
			collidingHashes++
			collidingFlows += covCounts[h]
		}
		details = append(details, schema.JA4Detail{
			JA4:             h,
			CovertFlowCount: covCounts[h],
			BenignFlowCount: benCount,
			Collides:        collides,
		})
	}

	var collisionRate, noveltyTPR float64
	if covTLSFlows > 0 {
		collisionRate = float64(collidingFlows) / float64(covTLSFlows)
		noveltyTPR = float64(covTLSFlows-collidingFlows) / float64(covTLSFlows)
	}

	return schema.JA4Summary{
		CovertTLSFlows:     covTLSFlows,
		BenignTLSFlows:     benTLSFlows,
		UniqueCovertJA4:    len(covCounts),
		UniqueBenignJA4:    len(benCounts),
		CollidingHashes:    collidingHashes,
		CollidingFlows:     collidingFlows,
		CollisionRate:      collisionRate,
		NoveltyRuleTPR:     noveltyTPR,
		CovertFingerprints: details,
	}
}

func analyzeSeparation(feature string, covertVals, benignVals []float64) schema.SeparationMetric {
	covStats := computeStats(covertVals)
	benStats := computeStats(benignVals)
	auc := computeROCAUC(covertVals, benignVals)
	dir, thresh, tpr, fpr, youdenJ := bestThreshold(covertVals, benignVals)

	return schema.SeparationMetric{
		Feature:       feature,
		CovertStats:   covStats,
		BenignStats:   benStats,
		ROCAUC:        auc,
		BestDirection: dir,
		BestThreshold: thresh,
		BestTPR:       tpr,
		BestFPR:       fpr,
		BestYoudenJ:   youdenJ,
	}
}

func computeStats(vals []float64) schema.DistributionStats {
	sorted := append([]float64(nil), vals...)
	sort.Float64s(sorted)
	n := len(sorted)
	if n == 0 {
		return schema.DistributionStats{}
	}

	var sum float64
	for _, v := range sorted {
		sum += v
	}

	var median float64
	if n%2 == 1 {
		median = sorted[n/2]
	} else {
		median = (sorted[n/2-1] + sorted[n/2]) / 2.0
	}

	p95Idx := int(math.Ceil(0.95*float64(n))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= n {
		p95Idx = n - 1
	}

	return schema.DistributionStats{
		Count:  n,
		Min:    sorted[0],
		Median: median,
		Mean:   sum / float64(n),
		P95:    sorted[p95Idx],
		Max:    sorted[n-1],
	}
}

// computeROCAUC returns the max(AUC, 1-AUC) symmetric ROC AUC via pairwise Mann-Whitney U.
func computeROCAUC(covertVals, benignVals []float64) float64 {
	if len(covertVals) == 0 || len(benignVals) == 0 {
		return 0.5
	}
	var wins float64
	for _, c := range covertVals {
		for _, b := range benignVals {
			if c > b {
				wins += 1.0
			} else if c == b {
				wins += 0.5
			}
		}
	}
	auc := wins / float64(len(covertVals)*len(benignVals))
	if auc < 0.5 {
		return 1.0 - auc
	}
	return auc
}

func bestThreshold(covertVals, benignVals []float64) (dir string, thresh, tpr, fpr, bestJ float64) {
	candidates := make([]float64, 0, len(covertVals)+len(benignVals))
	candidates = append(candidates, covertVals...)
	candidates = append(candidates, benignVals...)
	sort.Float64s(candidates)

	bestJ = -1.0
	for i, c := range candidates {
		if i > 0 && c == candidates[i-1] {
			continue
		}
		for _, d := range []string{">=", "<="} {
			curTPR, curFPR := evalThreshold(covertVals, benignVals, d, c)
			j := curTPR - curFPR
			if j > bestJ {
				bestJ = j
				dir = d
				thresh = c
				tpr = curTPR
				fpr = curFPR
			}
		}
	}
	return dir, thresh, tpr, fpr, bestJ
}

func evalThreshold(covertVals, benignVals []float64, dir string, thresh float64) (tpr, fpr float64) {
	tp := countMatch(covertVals, dir, thresh)
	fp := countMatch(benignVals, dir, thresh)
	return float64(tp) / float64(len(covertVals)), float64(fp) / float64(len(benignVals))
}

func countMatch(vals []float64, dir string, thresh float64) int {
	n := 0
	for _, v := range vals {
		if (dir == ">=" && v >= thresh) || (dir == "<=" && v <= thresh) {
			n++
		}
	}
	return n
}

func formatMarkdown(r schema.BenchReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "## covertbench Summary (`schema_version: %s`)\n\n", r.SchemaVersion)
	if r.CohortFilter != "" {
		fmt.Fprintf(&sb, "- **Benign cohort filter:** `%s`\n", r.CohortFilter)
	}
	fmt.Fprintf(&sb, "- **Covert flows:** %d (%d TLS w/ JA4)\n", r.CovertFlowCount, r.JA4Analysis.CovertTLSFlows)
	fmt.Fprintf(&sb, "- **Benign flows:** %d (%d TLS w/ JA4)\n\n", r.BenignFlowCount, r.JA4Analysis.BenignTLSFlows)

	sb.WriteString("| Axis | Covert Summary | Benign Summary | Separation / Detection |\n")
	sb.WriteString("| --- | --- | --- | --- |\n")

	j := r.JA4Analysis
	fmt.Fprintf(&sb, "| **JA4 Uniqueness** | %d unique (%d flows) | %d unique (%d flows) | Collisions: %d/%d (%.1f%%), Novelty TPR: %.1f%% |\n",
		j.UniqueCovertJA4, j.CovertTLSFlows,
		j.UniqueBenignJA4, j.BenignTLSFlows,
		j.CollidingFlows, j.CovertTLSFlows, j.CollisionRate*100, j.NoveltyRuleTPR*100)

	d := r.DurationSeparation
	fmt.Fprintf(&sb, "| **Duration (s)** | med %.2fs (min %.2fs, max %.2fs) | med %.2fs (min %.2fs, max %.2fs) | AUC %.3f; `%s %.2fs` -> TPR %.1f%%, FPR %.1f%% |\n",
		d.CovertStats.Median, d.CovertStats.Min, d.CovertStats.Max,
		d.BenignStats.Median, d.BenignStats.Min, d.BenignStats.Max,
		d.ROCAUC, d.BestDirection, d.BestThreshold, d.BestTPR*100, d.BestFPR*100)

	a := r.AsymmetrySeparation
	fmt.Fprintf(&sb, "| **Byte Asymmetry** | med %.2f (min %.2f, max %.2f) | med %.2f (min %.2f, max %.2f) | AUC %.3f; `%s %.2f` -> TPR %.1f%%, FPR %.1f%% |\n",
		a.CovertStats.Median, a.CovertStats.Min, a.CovertStats.Max,
		a.BenignStats.Median, a.BenignStats.Min, a.BenignStats.Max,
		a.ROCAUC, a.BestDirection, a.BestThreshold, a.BestTPR*100, a.BestFPR*100)

	if e := r.IPDEntropySeparation; e != nil {
		fmt.Fprintf(&sb, "| **IPD Entropy (bits)** | med %.3f (min %.3f, max %.3f) | med %.3f (min %.3f, max %.3f) | AUC %.3f; `%s %.3f` -> TPR %.1f%%, FPR %.1f%% |\n",
			e.CovertStats.Median, e.CovertStats.Min, e.CovertStats.Max,
			e.BenignStats.Median, e.BenignStats.Min, e.BenignStats.Max,
			e.ROCAUC, e.BestDirection, e.BestThreshold, e.BestTPR*100, e.BestFPR*100)
	}

	if rl := r.RecordLenEntropySeparation; rl != nil {
		fmt.Fprintf(&sb, "| **TLS Rec-Len Entropy (bits)** | med %.3f (min %.3f, max %.3f) | med %.3f (min %.3f, max %.3f) | AUC %.3f; `%s %.3f` -> TPR %.1f%%, FPR %.1f%% |\n",
			rl.CovertStats.Median, rl.CovertStats.Min, rl.CovertStats.Max,
			rl.BenignStats.Median, rl.BenignStats.Min, rl.BenignStats.Max,
			rl.ROCAUC, rl.BestDirection, rl.BestThreshold, rl.BestTPR*100, rl.BestFPR*100)
	}

	if ul := r.UDPLenEntropySeparation; ul != nil {
		fmt.Fprintf(&sb, "| **UDP Len Entropy (bits)** | med %.3f (min %.3f, max %.3f) | med %.3f (min %.3f, max %.3f) | AUC %.3f; `%s %.3f` -> TPR %.1f%%, FPR %.1f%% |\n",
			ul.CovertStats.Median, ul.CovertStats.Min, ul.CovertStats.Max,
			ul.BenignStats.Median, ul.BenignStats.Min, ul.BenignStats.Max,
			ul.ROCAUC, ul.BestDirection, ul.BestThreshold, ul.BestTPR*100, ul.BestFPR*100)
	}

	if len(j.CovertFingerprints) > 0 {
		sb.WriteString("\n### Covert JA4 Fingerprints\n\n")
		sb.WriteString("| JA4 | Covert Flows | Benign Flows | Collides |\n")
		sb.WriteString("| --- | ---: | ---: | --- |\n")
		for _, fp := range j.CovertFingerprints {
			fmt.Fprintf(&sb, "| `%s` | %d | %d | %t |\n", fp.JA4, fp.CovertFlowCount, fp.BenignFlowCount, fp.Collides)
		}
	}

	return sb.String()
}

type benchOptions struct {
	CovertPath string
	BenignPath string
	MatchJA4   bool
	JA4Prefix  string
	MinRecords int
	AsJSON     bool
}

func filterBenignCohort(covert, benign []schema.FlowFeatures, matchJA4 bool, ja4Prefix string, minRecords int) ([]schema.FlowFeatures, string, error) {
	if matchJA4 && ja4Prefix != "" {
		return nil, "", fmt.Errorf("-match-ja4 and -ja4-prefix are mutually exclusive")
	}
	if minRecords < 0 {
		return nil, "", fmt.Errorf("-min-records must be >= 0, got %d", minRecords)
	}
	if !matchJA4 && ja4Prefix == "" && minRecords == 0 {
		return benign, "", nil
	}

	filtered := benign
	var labels []string

	if matchJA4 {
		labels = append(labels, "match-ja4")
		wanted := make(map[string]struct{})
		for _, f := range covert {
			if f.JA4 != "" {
				wanted[f.JA4] = struct{}{}
			}
		}
		if len(wanted) == 0 {
			return nil, "", fmt.Errorf("-match-ja4: covert dataset has no flows with non-empty JA4")
		}
		var next []schema.FlowFeatures
		for _, f := range filtered {
			if _, ok := wanted[f.JA4]; ok {
				next = append(next, f)
			}
		}
		filtered = next
	} else if ja4Prefix != "" {
		labels = append(labels, "ja4-prefix:"+ja4Prefix)
		var next []schema.FlowFeatures
		for _, f := range filtered {
			if strings.HasPrefix(f.JA4, ja4Prefix) {
				next = append(next, f)
			}
		}
		filtered = next
	}

	if minRecords > 0 {
		labels = append(labels, fmt.Sprintf("min-records:%d", minRecords))
		var next []schema.FlowFeatures
		for _, f := range filtered {
			recCount := len(f.TLSRecordLengths)
			if recCount == 0 {
				recCount = len(f.UDPDatagramLengths)
			}
			if recCount >= minRecords {
				next = append(next, f)
			}
		}
		filtered = next
	}

	label := strings.Join(labels, ", ")
	if len(filtered) == 0 {
		return nil, "", fmt.Errorf("cohort filter %q matched 0 benign flows", label)
	}
	return filtered, label, nil
}

func runBench(opts benchOptions, stdout io.Writer) error {
	if opts.CovertPath == "" || opts.BenignPath == "" {
		return fmt.Errorf("-covert and -benign are required")
	}

	covert, err := loadFeatures(opts.CovertPath)
	if err != nil {
		return err
	}
	benign, err := loadFeatures(opts.BenignPath)
	if err != nil {
		return err
	}

	benign, cohortLabel, err := filterBenignCohort(covert, benign, opts.MatchJA4, opts.JA4Prefix, opts.MinRecords)
	if err != nil {
		return err
	}

	report, err := evaluateReport(covert, benign)
	if err != nil {
		return err
	}
	report.CohortFilter = cohortLabel

	if opts.AsJSON {
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal report: %w", err)
		}
		raw = append(raw, '\n')
		_, err = stdout.Write(raw)
		return err
	}

	_, err = io.WriteString(stdout, formatMarkdown(report))
	return err
}

func main() {
	var opts benchOptions
	flag.StringVar(&opts.CovertPath, "covert", "", "path to covert FlowFeatures JSON file")
	flag.StringVar(&opts.BenignPath, "benign", "", "path to benign FlowFeatures JSON file")
	flag.BoolVar(&opts.MatchJA4, "match-ja4", false, "filter benign dataset to flows matching any JA4 in the covert dataset")
	flag.StringVar(&opts.JA4Prefix, "ja4-prefix", "", "filter benign dataset to flows whose JA4 starts with this prefix")
	flag.IntVar(&opts.MinRecords, "min-records", 0, "filter benign dataset to flows with at least N extracted TLS records or UDP datagrams")
	flag.BoolVar(&opts.AsJSON, "json", false, "emit BenchReport JSON instead of Markdown")
	flag.Parse()

	if err := runBench(opts, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "bench: %v\n", err)
		os.Exit(1)
	}
}
