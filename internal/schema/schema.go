// Package schema defines versioned v1.0 JSON data contracts shared across covertbench tools.
package schema

// SchemaVersion is the frozen JSON schema version for all v1.0 artifacts.
const SchemaVersion = "1.0"

// RunManifest records the parameters and measured throughput of a covert channel execution.
type RunManifest struct {
	SchemaVersion string  `json:"schema_version"`
	RunID         string  `json:"run_id"`
	TimestampUTC  string  `json:"timestamp_utc"`
	Channel       string  `json:"channel"`
	Shaper        string  `json:"shaper"`
	TrafficMode   string  `json:"traffic_mode"`
	PayloadBytes  int64   `json:"payload_bytes"`
	DurationSec   float64 `json:"duration_sec"`
	EffectiveBPS  float64 `json:"effective_bps"`
	Notes         string  `json:"notes"`
}

// FlowFeatures represents a single normalized flow record emitted by cmd/probe.
type FlowFeatures struct {
	SchemaVersion      string   `json:"schema_version"`
	UID                string   `json:"uid"`
	OrigH              string   `json:"orig_h"`
	RespH              string   `json:"resp_h"`
	RespP              int      `json:"resp_p"`
	Proto              string   `json:"proto"`
	DurationSec        float64  `json:"duration_sec"`
	OrigBytes          int64    `json:"orig_bytes"`
	RespBytes          int64    `json:"resp_bytes"`
	OrigPkts           int64    `json:"orig_pkts"`
	RespPkts           int64    `json:"resp_pkts"`
	ByteAsymmetryRatio float64  `json:"byte_asymmetry_ratio"`
	JA4                string   `json:"ja4"`
	JA4S               string   `json:"ja4s"`
	JA4T               string   `json:"ja4t"`
	JA4TS              string   `json:"ja4ts"`
	JA4L               string   `json:"ja4l"`
	JA4LS              string   `json:"ja4ls"`
	TLSRecordLengths   []int    `json:"tls_record_lengths,omitempty"`
	UDPDatagramLengths []int    `json:"udp_datagram_lengths,omitempty"`
	IPDEntropyBits     *float64 `json:"ipd_entropy_bits,omitempty"`
}

// JA4Detail summarizes a single covert JA4 fingerprint and whether it collides with benign traffic.
type JA4Detail struct {
	JA4             string `json:"ja4"`
	CovertFlowCount int    `json:"covert_flow_count"`
	BenignFlowCount int    `json:"benign_flow_count"`
	Collides        bool   `json:"collides"`
}

// JA4Summary reports JA4 collision and novelty-rule metrics between covert and benign flows.
type JA4Summary struct {
	CovertTLSFlows     int         `json:"covert_tls_flows"`
	BenignTLSFlows     int         `json:"benign_tls_flows"`
	UniqueCovertJA4    int         `json:"unique_covert_ja4"`
	UniqueBenignJA4    int         `json:"unique_benign_ja4"`
	CollidingHashes    int         `json:"colliding_hashes"`
	CollidingFlows     int         `json:"colliding_flows"`
	CollisionRate      float64     `json:"collision_rate"`
	NoveltyRuleTPR     float64     `json:"novelty_rule_tpr"`
	CovertFingerprints []JA4Detail `json:"covert_fingerprints"`
}

// DistributionStats captures summary statistics for a numeric feature slice.
type DistributionStats struct {
	Count  int     `json:"count"`
	Min    float64 `json:"min"`
	Median float64 `json:"median"`
	Mean   float64 `json:"mean"`
	P95    float64 `json:"p95"`
	Max    float64 `json:"max"`
}

// SeparationMetric reports ROC AUC and best single-threshold separation for a numeric feature.
type SeparationMetric struct {
	Feature       string            `json:"feature"`
	CovertStats   DistributionStats `json:"covert_stats"`
	BenignStats   DistributionStats `json:"benign_stats"`
	ROCAUC        float64           `json:"roc_auc"`
	BestDirection string            `json:"best_direction"`
	BestThreshold float64           `json:"best_threshold"`
	BestTPR       float64           `json:"best_tpr"`
	BestFPR       float64           `json:"best_fpr"`
	BestYoudenJ   float64           `json:"best_youden_j"`
}

// FixedFPRPoint records held-out TPR/FPR achieved when fitting a threshold to TargetFPR on training data.
type FixedFPRPoint struct {
	TargetFPR float64 `json:"target_fpr"`
	Direction string  `json:"direction"`
	Threshold float64 `json:"threshold"`
	TrainFPR  float64 `json:"train_fpr"`
	TestTPR   float64 `json:"test_tpr"`
	TestFPR   float64 `json:"test_fpr"`
}

// HeldOutEval reports train/test split evaluation for one numeric feature without in-sample optimism.
type HeldOutEval struct {
	Feature      string          `json:"feature"`
	Direction    string          `json:"direction"`
	TrainCovertN int             `json:"train_covert_n"`
	TrainBenignN int             `json:"train_benign_n"`
	TestCovertN  int             `json:"test_covert_n"`
	TestBenignN  int             `json:"test_benign_n"`
	TestROCAUC   float64         `json:"test_roc_auc"`
	OperatingPts []FixedFPRPoint `json:"operating_points"`
}

// HeldOutJA4Eval reports JA4 novelty-rule TPR on covert test flows and false-positive rate on benign test flows.
type HeldOutJA4Eval struct {
	TrainBenignUniqueJA4 int     `json:"train_benign_unique_ja4"`
	TestCovertTLSFlows   int     `json:"test_covert_tls_flows"`
	TestBenignTLSFlows   int     `json:"test_benign_tls_flows"`
	TestNoveltyTPR       float64 `json:"test_novelty_tpr"`
	TestBenignNoveltyFPR float64 `json:"test_benign_novelty_fpr"`
}

// BenchReport is the structured JSON output produced by cmd/bench -json.
type BenchReport struct {
	SchemaVersion              string            `json:"schema_version"`
	CohortFilter               string            `json:"cohort_filter,omitempty"`
	CovertFlowCount            int               `json:"covert_flow_count"`
	BenignFlowCount            int               `json:"benign_flow_count"`
	JA4Analysis                JA4Summary        `json:"ja4_analysis"`
	DurationSeparation         SeparationMetric  `json:"duration_separation"`
	AsymmetrySeparation        SeparationMetric  `json:"asymmetry_separation"`
	IPDEntropySeparation       *SeparationMetric `json:"ipd_entropy_separation,omitempty"`
	RecordLenEntropySeparation *SeparationMetric `json:"record_len_entropy_separation,omitempty"`
	RecordLenKSSeparation      *SeparationMetric `json:"record_len_ks_separation,omitempty"`
	RecordLenEMDSeparation     *SeparationMetric `json:"record_len_emd_separation,omitempty"`
	UDPLenEntropySeparation    *SeparationMetric `json:"udp_len_entropy_separation,omitempty"`
	UDPLenKSSeparation         *SeparationMetric `json:"udp_len_ks_separation,omitempty"`
	UDPLenEMDSeparation        *SeparationMetric `json:"udp_len_emd_separation,omitempty"`
	SplitFraction              float64           `json:"split_fraction,omitempty"`
	SplitSeed                  int64             `json:"split_seed,omitempty"`
	HeldOutJA4                 *HeldOutJA4Eval   `json:"held_out_ja4,omitempty"`
	HeldOutMetrics             []HeldOutEval     `json:"held_out_metrics,omitempty"`
}
