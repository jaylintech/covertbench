package shape

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	mathrand "math/rand/v2"
	"sync"
	"time"

	"covertbench/internal/channel"
)

const (
	shapeFlagFinal = 0x00
	shapeFlagMore  = 0x01
	shapeHeaderLen = 3
	// TLS 1.3 adds 17B (16B AEAD tag + 1B inner ContentType) and singleWriteTransport adds 4B framing.
	tlsFrameOverhead = 21
	maxChunkEnvelope = 16384 - 4
)

// Options configures Empirical traffic shaping behavior.
type Options struct {
	MaxIPD time.Duration
	Seed   int64
}

// ShapedTransport wraps an inner channel.Transport to fragment, chaff-pad, and delay
// outbound payloads using sampled distributions from an empirical Profile.
type ShapedTransport struct {
	inner   channel.Transport
	profile Profile
	maxIPD  time.Duration

	mu  sync.Mutex
	rng *mathrand.Rand
}

// NewShapedTransport constructs a channel.Transport wrapper using profile and opts.
func NewShapedTransport(inner channel.Transport, profile Profile, opts Options) (*ShapedTransport, error) {
	if inner == nil {
		return nil, fmt.Errorf("inner transport cannot be nil")
	}
	if len(profile.RecordLengths) == 0 {
		return nil, fmt.Errorf("shape profile requires at least one record length")
	}

	seed := opts.Seed
	if seed == 0 {
		seed = time.Now().UnixNano()
	}
	src := mathrand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15)

	return &ShapedTransport{
		inner:   inner,
		profile: profile,
		maxIPD:  opts.MaxIPD,
		rng:     mathrand.New(src),
	}, nil
}

// Send fragments payload into chaff-padded envelopes matching sampled outer TLS record lengths
// and sleeps a sampled empirical IPD after each chunk.
func (s *ShapedTransport) Send(ctx context.Context, payload []byte) error {
	if len(payload) == 0 {
		target := s.sampleEnvelopeLen(shapeHeaderLen)
		pkt := make([]byte, target)
		pkt[0] = shapeFlagFinal
		binary.BigEndian.PutUint16(pkt[1:3], 0)
		if err := fillChaff(pkt[shapeHeaderLen:]); err != nil {
			return err
		}
		if err := s.inner.Send(ctx, pkt); err != nil {
			return err
		}
		return s.sleepSampledIPD(ctx)
	}

	for offset := 0; offset < len(payload); {
		target := s.sampleEnvelopeLen(shapeHeaderLen + 1)
		maxReal := target - shapeHeaderLen
		rem := len(payload) - offset

		realLen := rem
		flag := byte(shapeFlagFinal)
		if realLen > maxReal {
			realLen = maxReal
			flag = shapeFlagMore
		}
		if target < shapeHeaderLen+realLen {
			target = shapeHeaderLen + realLen
		}

		pkt := make([]byte, target)
		pkt[0] = flag
		binary.BigEndian.PutUint16(pkt[1:3], uint16(realLen))
		copy(pkt[shapeHeaderLen:], payload[offset:offset+realLen])
		if err := fillChaff(pkt[shapeHeaderLen+realLen:]); err != nil {
			return err
		}

		if err := s.inner.Send(ctx, pkt); err != nil {
			return err
		}
		offset += realLen

		if err := s.sleepSampledIPD(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Recv reassembles one logical payload across shaped chunks and strips chaff padding.
func (s *ShapedTransport) Recv(ctx context.Context) ([]byte, error) {
	var out []byte
	for {
		chunk, err := s.inner.Recv(ctx)
		if err != nil {
			return nil, err
		}
		if len(chunk) < shapeHeaderLen {
			return nil, fmt.Errorf("shaped chunk length %d < header size %d", len(chunk), shapeHeaderLen)
		}
		flag := chunk[0]
		if flag != shapeFlagFinal && flag != shapeFlagMore {
			return nil, fmt.Errorf("invalid shaped chunk flag 0x%02x", flag)
		}
		realLen := int(binary.BigEndian.Uint16(chunk[1:3]))
		if shapeHeaderLen+realLen > len(chunk) {
			return nil, fmt.Errorf("shaped real length %d exceeds chunk size %d", realLen, len(chunk))
		}
		out = append(out, chunk[shapeHeaderLen:shapeHeaderLen+realLen]...)
		if flag == shapeFlagFinal {
			if out == nil {
				return []byte{}, nil
			}
			return out, nil
		}
	}
}

// Close closes the underlying transport.
func (s *ShapedTransport) Close() error {
	return s.inner.Close()
}

var _ channel.Transport = (*ShapedTransport)(nil)

func (s *ShapedTransport) sampleEnvelopeLen(minLen int) int {
	s.mu.Lock()
	idx := s.rng.IntN(len(s.profile.RecordLengths))
	sampledOuter := s.profile.RecordLengths[idx]
	s.mu.Unlock()

	target := sampledOuter - tlsFrameOverhead
	if target < minLen {
		target = minLen
	}
	if target > maxChunkEnvelope {
		target = maxChunkEnvelope
	}
	return target
}

func (s *ShapedTransport) sleepSampledIPD(ctx context.Context) error {
	if len(s.profile.IPDMillis) == 0 {
		return nil
	}
	s.mu.Lock()
	idx := s.rng.IntN(len(s.profile.IPDMillis))
	ms := s.profile.IPDMillis[idx]
	s.mu.Unlock()

	if ms <= 0 {
		return ctx.Err()
	}
	d := time.Duration(ms) * time.Millisecond
	if s.maxIPD > 0 && d > s.maxIPD {
		d = s.maxIPD
	}
	if d <= 0 {
		return ctx.Err()
	}

	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func fillChaff(dst []byte) error {
	if len(dst) == 0 {
		return nil
	}
	_, err := rand.Read(dst)
	return err
}
