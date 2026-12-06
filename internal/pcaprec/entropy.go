package pcaprec

import (
	"math"
	"time"
)

const ipdBucketWidth = 10 * time.Millisecond

// IPDShannonEntropy computes the binned Shannon entropy (in bits) of inter-packet delays (IPDs)
// across ordered packet capture timestamps.
func IPDShannonEntropy(timestamps []time.Time) (float64, bool) {
	if len(timestamps) < 2 {
		return 0, false
	}

	counts := make(map[int64]int)
	n := len(timestamps) - 1
	for i := 1; i < len(timestamps); i++ {
		dt := timestamps[i].Sub(timestamps[i-1])
		if dt < 0 {
			dt = 0
		}
		bucket := int64(dt / ipdBucketWidth)
		counts[bucket]++
	}

	total := float64(n)
	var h float64
	for _, c := range counts {
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	if h == 0 {
		h = 0 // normalize IEEE-754 -0.0 to +0.0
	}
	return h, true
}
