package pcaprec

import (
	"math"
	"testing"
	"time"
)

func TestIPDShannonEntropy(t *testing.T) {
	t0 := time.Unix(1733000000, 0).UTC()

	if _, ok := IPDShannonEntropy([]time.Time{t0}); ok {
		t.Fatal("expected ok=false for < 2 timestamps")
	}

	// Constant 2s beacon -> all IPDs land in one bucket -> H = 0.0 bits.
	beacon := []time.Time{
		t0,
		t0.Add(2 * time.Second),
		t0.Add(4 * time.Second),
		t0.Add(6 * time.Second),
	}
	hBeacon, ok := IPDShannonEntropy(beacon)
	if !ok || math.Abs(hBeacon-0.0) > 1e-9 {
		t.Fatalf("beacon entropy = (%v, %v), want (0.0, true)", hBeacon, ok)
	}

	// 4 equally likely distinct 10ms+ buckets -> H = log2(4) = 2.0 bits.
	uniform := []time.Time{
		t0,
		t0.Add(10 * time.Millisecond),
		t0.Add(30 * time.Millisecond),  // +20ms
		t0.Add(60 * time.Millisecond),  // +30ms
		t0.Add(100 * time.Millisecond), // +40ms
	}
	hUniform, ok := IPDShannonEntropy(uniform)
	if !ok || math.Abs(hUniform-2.0) > 1e-9 {
		t.Fatalf("uniform 4-bin entropy = (%v, %v), want (2.0, true)", hUniform, ok)
	}
}
