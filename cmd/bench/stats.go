package main

import (
	"fmt"
	"math"
	mathrand "math/rand/v2"
	"sort"

	"covertbench/internal/schema"
)

var defaultTargetFPRs = []float64{0.001, 0.01, 0.05}

type weightedVal struct {
	val    int
	weight float64
}

type weightedHist struct {
	entries []weightedVal
	total   float64
}

func buildFlowHist(lengths []int) weightedHist {
	if len(lengths) == 0 {
		return weightedHist{}
	}
	counts := make(map[int]int, len(lengths))
	for _, l := range lengths {
		counts[l]++
	}
	entries := make([]weightedVal, 0, len(counts))
	invN := 1.0 / float64(len(lengths))
	for v, c := range counts {
		entries = append(entries, weightedVal{val: v, weight: float64(c) * invN})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].val < entries[j].val
	})
	return weightedHist{entries: entries, total: 1.0}
}

// buildEqualFlowPool builds a flow-equalized reference histogram across multiple flows
// so every reference flow contributes total weight 1.0 regardless of packet count.
func buildEqualFlowPool(flowLens [][]int) (map[int]float64, int) {
	pool := make(map[int]float64)
	nFlows := 0
	for _, lens := range flowLens {
		if len(lens) == 0 {
			continue
		}
		nFlows++
		invN := 1.0 / float64(len(lens))
		for _, l := range lens {
			pool[l] += invN
		}
	}
	return pool, nFlows
}

func poolToHist(pool map[int]float64, exclude []int) weightedHist {
	if len(pool) == 0 {
		return weightedHist{}
	}
	var excl map[int]float64
	if len(exclude) > 0 {
		excl = make(map[int]float64, len(exclude))
		invN := 1.0 / float64(len(exclude))
		for _, l := range exclude {
			excl[l] += invN
		}
	}
	entries := make([]weightedVal, 0, len(pool))
	var total float64
	for v, w := range pool {
		rem := w
		if excl != nil {
			rem -= excl[v]
		}
		if rem <= 1e-12 {
			continue
		}
		entries = append(entries, weightedVal{val: v, weight: rem})
		total += rem
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].val < entries[j].val
	})
	return weightedHist{entries: entries, total: total}
}

// ksAndEMD computes the exact two-sample Kolmogorov-Smirnov distance (in [0, 1])
// and 1D Wasserstein-1 (Earth Mover's) distance (in original units, e.g. bytes)
// between two sorted weighted empirical histograms.
func ksAndEMD(a, b weightedHist) (ks, emd float64) {
	if len(a.entries) == 0 || len(b.entries) == 0 || a.total <= 0 || b.total <= 0 {
		return 0, 0
	}
	i, j := 0, 0
	var cdfA, cdfB float64
	var prevX int
	hasPrev := false

	for i < len(a.entries) || j < len(b.entries) {
		var curX int
		switch {
		case i >= len(a.entries):
			curX = b.entries[j].val
		case j >= len(b.entries):
			curX = a.entries[i].val
		case a.entries[i].val <= b.entries[j].val:
			curX = a.entries[i].val
		default:
			curX = b.entries[j].val
		}

		if hasPrev && curX > prevX {
			emd += math.Abs(cdfA-cdfB) * float64(curX-prevX)
		}

		if i < len(a.entries) && a.entries[i].val == curX {
			cdfA += a.entries[i].weight / a.total
			i++
		}
		if j < len(b.entries) && b.entries[j].val == curX {
			cdfB += b.entries[j].weight / b.total
			j++
		}

		if diff := math.Abs(cdfA - cdfB); diff > ks {
			ks = diff
		}
		prevX = curX
		hasPrev = true
	}

	if ks > 1.0 {
		ks = 1.0
	}
	return ks, emd
}

// scoreLengthDistances computes per-flow KS and 1D Wasserstein-1 distances against
// a flow-equalized benign reference pool. When leaveOneOutBenign is true, each benign
// flow is compared against the pool excluding itself (when >= 2 benign flows exist).
func scoreLengthDistances(covertLens, benignLens [][]int, refBenignLens [][]int, leaveOneOutBenign bool) (covKS, benKS, covEMD, benEMD []float64) {
	pool, nRef := buildEqualFlowPool(refBenignLens)
	if nRef == 0 {
		return nil, nil, nil, nil
	}
	fullRef := poolToHist(pool, nil)

	for _, lens := range covertLens {
		if len(lens) == 0 {
			continue
		}
		ks, emd := ksAndEMD(buildFlowHist(lens), fullRef)
		covKS = append(covKS, ks)
		covEMD = append(covEMD, emd)
	}

	for _, lens := range benignLens {
		if len(lens) == 0 {
			continue
		}
		ref := fullRef
		if leaveOneOutBenign && nRef >= 2 {
			ref = poolToHist(pool, lens)
		}
		ks, emd := ksAndEMD(buildFlowHist(lens), ref)
		benKS = append(benKS, ks)
		benEMD = append(benEMD, emd)
	}
	return covKS, benKS, covEMD, benEMD
}

func extractTLSLengths(flows []schema.FlowFeatures) [][]int {
	out := make([][]int, 0, len(flows))
	for _, f := range flows {
		if len(f.TLSRecordLengths) > 0 {
			out = append(out, f.TLSRecordLengths)
		}
	}
	return out
}

func extractUDPLengths(flows []schema.FlowFeatures) [][]int {
	out := make([][]int, 0, len(flows))
	for _, f := range flows {
		if len(f.UDPDatagramLengths) > 0 {
			out = append(out, f.UDPDatagramLengths)
		}
	}
	return out
}

// splitFlows deterministically shuffles a copy of flows and splits it into train and test slices.
func splitFlows(flows []schema.FlowFeatures, trainFrac float64, seed int64) (train, test []schema.FlowFeatures, err error) {
	if trainFrac <= 0 || trainFrac >= 1 {
		return nil, nil, fmt.Errorf("-split must be strictly between 0 and 1, got %v", trainFrac)
	}
	if len(flows) < 2 {
		return nil, nil, fmt.Errorf("-split requires at least 2 flows in each dataset, got %d", len(flows))
	}

	shuffled := append([]schema.FlowFeatures(nil), flows...)
	src := mathrand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15)
	rng := mathrand.New(src)
	rng.Shuffle(len(shuffled), func(i, j int) {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	})

	nTrain := int(math.Round(float64(len(shuffled)) * trainFrac))
	if nTrain < 1 {
		nTrain = 1
	}
	if nTrain >= len(shuffled) {
		nTrain = len(shuffled) - 1
	}
	return shuffled[:nTrain], shuffled[nTrain:], nil
}

// computeDirectedROCAUC computes directional ROC AUC without folding max(AUC, 1-AUC).
// Values < 0.5 indicate that the training-chosen direction inverted on held-out test data.
func computeDirectedROCAUC(covertVals, benignVals []float64, dir string) float64 {
	if len(covertVals) == 0 || len(benignVals) == 0 {
		return 0.5
	}
	var wins float64
	for _, c := range covertVals {
		for _, b := range benignVals {
			switch {
			case c == b:
				wins += 0.5
			case dir == ">=" && c > b:
				wins += 1.0
			case dir == "<=" && c < b:
				wins += 1.0
			}
		}
	}
	return wins / float64(len(covertVals)*len(benignVals))
}

// fitThresholdForFPR finds a threshold on sorted benignTrain values such that
// at most floor(targetFPR * len(benignTrain)) benign training flows trigger an alert.
func fitThresholdForFPR(benignTrain []float64, dir string, targetFPR float64) (thresh, trainFPR float64) {
	sorted := append([]float64(nil), benignTrain...)
	sort.Float64s(sorted)
	n := len(sorted)
	maxAllowedFP := int(math.Floor(targetFPR * float64(n)))
	if maxAllowedFP < 0 {
		maxAllowedFP = 0
	}
	if maxAllowedFP >= n {
		maxAllowedFP = n - 1
	}

	if dir == ">=" {
		idx := n - 1 - maxAllowedFP
		thresh = math.Nextafter(sorted[idx], math.Inf(1))
	} else {
		idx := maxAllowedFP
		thresh = math.Nextafter(sorted[idx], math.Inf(-1))
	}
	trainFPR = float64(countMatch(sorted, dir, thresh)) / float64(n)
	return thresh, trainFPR
}

func evaluateHeldOutFeature(feature string, covTrain, benTrain, covTest, benTest []float64, forceDir string) *schema.HeldOutEval {
	if len(covTrain) == 0 || len(benTrain) == 0 || len(covTest) == 0 || len(benTest) == 0 {
		return nil
	}
	dir := forceDir
	if dir == "" {
		covMed := computeStats(covTrain).Median
		benMed := computeStats(benTrain).Median
		if covMed >= benMed {
			dir = ">="
		} else {
			dir = "<="
		}
	}

	pts := make([]schema.FixedFPRPoint, 0, len(defaultTargetFPRs))
	for _, target := range defaultTargetFPRs {
		thresh, trainFPR := fitThresholdForFPR(benTrain, dir, target)
		testTPR, testFPR := evalThreshold(covTest, benTest, dir, thresh)
		pts = append(pts, schema.FixedFPRPoint{
			TargetFPR: target,
			Direction: dir,
			Threshold: thresh,
			TrainFPR:  trainFPR,
			TestTPR:   testTPR,
			TestFPR:   testFPR,
		})
	}

	return &schema.HeldOutEval{
		Feature:      feature,
		Direction:    dir,
		TrainCovertN: len(covTrain),
		TrainBenignN: len(benTrain),
		TestCovertN:  len(covTest),
		TestBenignN:  len(benTest),
		TestROCAUC:   computeDirectedROCAUC(covTest, benTest, dir),
		OperatingPts: pts,
	}
}

func evaluateHeldOutJA4(benTrain, covTest, benTest []schema.FlowFeatures) schema.HeldOutJA4Eval {
	known := make(map[string]struct{})
	for _, f := range benTrain {
		if f.JA4 != "" {
			known[f.JA4] = struct{}{}
		}
	}

	var covTLS, covNovel int
	for _, f := range covTest {
		if f.JA4 == "" {
			continue
		}
		covTLS++
		if _, ok := known[f.JA4]; !ok {
			covNovel++
		}
	}

	var benTLS, benNovel int
	for _, f := range benTest {
		if f.JA4 == "" {
			continue
		}
		benTLS++
		if _, ok := known[f.JA4]; !ok {
			benNovel++
		}
	}

	var tpr, fpr float64
	if covTLS > 0 {
		tpr = float64(covNovel) / float64(covTLS)
	}
	if benTLS > 0 {
		fpr = float64(benNovel) / float64(benTLS)
	}

	return schema.HeldOutJA4Eval{
		TrainBenignUniqueJA4: len(known),
		TestCovertTLSFlows:   covTLS,
		TestBenignTLSFlows:   benTLS,
		TestNoveltyTPR:       tpr,
		TestBenignNoveltyFPR: fpr,
	}
}

func evaluateHeldOutSplit(covert, benign []schema.FlowFeatures, trainFrac float64, seed int64) (*schema.HeldOutJA4Eval, []schema.HeldOutEval, error) {
	covTrain, covTest, err := splitFlows(covert, trainFrac, seed)
	if err != nil {
		return nil, nil, fmt.Errorf("covert split: %w", err)
	}
	benTrain, benTest, err := splitFlows(benign, trainFrac, seed+1)
	if err != nil {
		return nil, nil, fmt.Errorf("benign split: %w", err)
	}

	ja4Eval := evaluateHeldOutJA4(benTrain, covTest, benTest)

	durs := func(fs []schema.FlowFeatures) []float64 {
		out := make([]float64, len(fs))
		for i, f := range fs {
			out[i] = f.DurationSec
		}
		return out
	}
	asyms := func(fs []schema.FlowFeatures) []float64 {
		out := make([]float64, len(fs))
		for i, f := range fs {
			out[i] = f.ByteAsymmetryRatio
		}
		return out
	}

	var metrics []schema.HeldOutEval
	add := func(ev *schema.HeldOutEval) {
		if ev != nil {
			metrics = append(metrics, *ev)
		}
	}

	add(evaluateHeldOutFeature("duration_sec", durs(covTrain), durs(benTrain), durs(covTest), durs(benTest), ""))
	add(evaluateHeldOutFeature("byte_asymmetry_ratio", asyms(covTrain), asyms(benTrain), asyms(covTest), asyms(benTest), ""))
	add(evaluateHeldOutFeature("ipd_entropy_bits", collectIPDEntropies(covTrain), collectIPDEntropies(benTrain), collectIPDEntropies(covTest), collectIPDEntropies(benTest), ""))
	add(evaluateHeldOutFeature("record_len_entropy_bits", collectRecordLenEntropies(covTrain), collectRecordLenEntropies(benTrain), collectRecordLenEntropies(covTest), collectRecordLenEntropies(benTest), ""))

	// TLS distributional distances: fit reference pool strictly on benignTrain!
	tlsRef := extractTLSLengths(benTrain)
	if len(tlsRef) > 0 {
		covTrKS, benTrKS, covTrEMD, benTrEMD := scoreLengthDistances(extractTLSLengths(covTrain), tlsRef, tlsRef, true)
		covTeKS, benTeKS, covTeEMD, benTeEMD := scoreLengthDistances(extractTLSLengths(covTest), extractTLSLengths(benTest), tlsRef, false)
		add(evaluateHeldOutFeature("record_len_ks", covTrKS, benTrKS, covTeKS, benTeKS, ">="))
		add(evaluateHeldOutFeature("record_len_emd_bytes", covTrEMD, benTrEMD, covTeEMD, benTeEMD, ">="))
	}

	add(evaluateHeldOutFeature("udp_len_entropy_bits", collectUDPLenEntropies(covTrain), collectUDPLenEntropies(benTrain), collectUDPLenEntropies(covTest), collectUDPLenEntropies(benTest), ""))

	// UDP distributional distances: fit reference pool strictly on benignTrain!
	udpRef := extractUDPLengths(benTrain)
	if len(udpRef) > 0 {
		covTrKS, benTrKS, covTrEMD, benTrEMD := scoreLengthDistances(extractUDPLengths(covTrain), udpRef, udpRef, true)
		covTeKS, benTeKS, covTeEMD, benTeEMD := scoreLengthDistances(extractUDPLengths(covTest), extractUDPLengths(benTest), udpRef, false)
		add(evaluateHeldOutFeature("udp_len_ks", covTrKS, benTrKS, covTeKS, benTeKS, ">="))
		add(evaluateHeldOutFeature("udp_len_emd_bytes", covTrEMD, benTrEMD, covTeEMD, benTeEMD, ">="))
	}

	return &ja4Eval, metrics, nil
}
