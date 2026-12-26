// Package shape provides empirical traffic shaping middleware wrapping any channel.Transport.
package shape

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"

	"covertbench/internal/pcaprec"
	"covertbench/internal/schema"
	"covertbench/internal/zeeklog"
)

const (
	// SampleModeSingleFlow selects the single benign flow at median TLS record-length entropy.
	SampleModeSingleFlow = "single-flow"
	// SampleModePooled pools TLS record lengths and IPDs across all matching benign flows.
	SampleModePooled = "pooled"
)

// Profile captures empirical outer TLS record lengths and inter-packet delays (ms)
// extracted from a benign control capture.
type Profile struct {
	SchemaVersion string  `json:"schema_version"`
	Source        string  `json:"source"`
	JA4Prefix     string  `json:"ja4_prefix,omitempty"`
	SampleMode    string  `json:"sample_mode,omitempty"`
	SelectedUID   string  `json:"selected_uid,omitempty"`
	RecordLengths []int   `json:"record_lengths"`
	IPDMillis     []int64 `json:"ipd_millis"`
}

// LoadProfile builds a single-flow median-entropy empirical shaping profile from a matching
// .pcap and Zeek log directory, optionally restricted to benign flows matching ja4Prefix.
func LoadProfile(pcapPath, logsDir, ja4Prefix string) (Profile, error) {
	return LoadProfileWithMode(pcapPath, logsDir, ja4Prefix, SampleModeSingleFlow)
}

// LoadProfileWithMode builds an empirical shaping profile using SampleModeSingleFlow or SampleModePooled.
func LoadProfileWithMode(pcapPath, logsDir, ja4Prefix, sampleMode string) (Profile, error) {
	if pcapPath == "" || logsDir == "" {
		return Profile{}, fmt.Errorf("pcapPath and logsDir are required")
	}
	if sampleMode == "" {
		sampleMode = SampleModeSingleFlow
	}
	if sampleMode != SampleModeSingleFlow && sampleMode != SampleModePooled {
		return Profile{}, fmt.Errorf("invalid sample_mode %q: expected %q or %q", sampleMode, SampleModeSingleFlow, SampleModePooled)
	}

	records, err := zeeklog.ParseDirWithMeta(logsDir)
	if err != nil {
		return Profile{}, fmt.Errorf("load zeek logs: %w", err)
	}

	samples, err := pcaprec.ExtractFlowSamples(pcapPath, records, ja4Prefix)
	if err != nil {
		return Profile{}, fmt.Errorf("extract empirical profile: %w", err)
	}

	return buildProfileFromSamples(filepath.Base(pcapPath), ja4Prefix, sampleMode, samples)
}

func buildProfileFromSamples(source, ja4Prefix, sampleMode string, samples []pcaprec.FlowSample) (Profile, error) {
	var (
		selectedUID string
		recLens     []int
		millis      []int64
	)

	if sampleMode == SampleModeSingleFlow {
		chosen, ok := selectMedianEntropyFlow(samples)
		if !ok {
			return Profile{}, fmt.Errorf("empirical profile has 0 TLS records or UDP datagrams")
		}
		selectedUID = chosen.UID
		recLens = append([]int(nil), chosen.RecordLengths...)
		for _, dt := range chosen.IPDs {
			millis = append(millis, dt.Milliseconds())
		}
		// Fallback to cohort IPDs if the chosen flow has too few inter-packet gaps.
		if len(millis) < 5 {
			for _, s := range samples {
				for _, dt := range s.IPDs {
					millis = append(millis, dt.Milliseconds())
				}
			}
		}
	} else {
		for _, s := range samples {
			recLens = append(recLens, s.RecordLengths...)
			for _, dt := range s.IPDs {
				millis = append(millis, dt.Milliseconds())
			}
		}
	}

	if len(recLens) == 0 {
		return Profile{}, fmt.Errorf("empirical profile has 0 TLS records or UDP datagrams")
	}
	if len(millis) == 0 {
		millis = []int64{0}
	}

	return Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        source,
		JA4Prefix:     ja4Prefix,
		SampleMode:    sampleMode,
		SelectedUID:   selectedUID,
		RecordLengths: recLens,
		IPDMillis:     millis,
	}, nil
}

func selectMedianEntropyFlow(samples []pcaprec.FlowSample) (pcaprec.FlowSample, bool) {
	type candidate struct {
		sample  pcaprec.FlowSample
		entropy float64
	}
	var eligible []candidate
	for _, s := range samples {
		if len(s.RecordLengths) >= 10 {
			eligible = append(eligible, candidate{sample: s, entropy: recordLengthEntropy(s.RecordLengths)})
		}
	}
	if len(eligible) == 0 {
		for _, s := range samples {
			if len(s.RecordLengths) > 0 {
				eligible = append(eligible, candidate{sample: s, entropy: recordLengthEntropy(s.RecordLengths)})
			}
		}
	}
	if len(eligible) == 0 {
		return pcaprec.FlowSample{}, false
	}

	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].entropy != eligible[j].entropy {
			return eligible[i].entropy < eligible[j].entropy
		}
		return eligible[i].sample.UID < eligible[j].sample.UID
	})
	return eligible[len(eligible)/2].sample, true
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

// DefaultServerProfile returns a minimal valid Profile for server-side ShapedTransport instances
// that primarily unwrap client traffic and send short control acks.
func DefaultServerProfile() Profile {
	return Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        "server-default",
		SampleMode:    SampleModeSingleFlow,
		RecordLengths: []int{96, 128, 256, 512},
		IPDMillis:     []int64{0},
	}
}
