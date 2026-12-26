package shape

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	mathrand "math/rand/v2"
	"sync"
	"time"

	"covertbench/internal/channel"
)

const (
	shapeFlagFinal = 0x00
	shapeFlagMore  = 0x01
	shapeFlagChaff = 0x02
	shapeHeaderLen = 3
	// TLS 1.3 adds 17B (16B AEAD tag + 1B inner ContentType) and singleWriteTransport adds 4B framing.
	tlsFrameOverhead = 21
	maxChunkEnvelope = 16384 - 4
	minChaffFrame    = 512
	maxChaffFrame    = 4096
)

// Options configures Empirical traffic shaping behavior.
type Options struct {
	MaxIPD               time.Duration
	MinIPD               time.Duration
	FixedChunkBytes      int
	Seed                 int64
	DownstreamChaffRatio float64
	BurstSize            int
	IdleMin              time.Duration
	IdleMax              time.Duration
}

type recvItem struct {
	payload []byte
	err     error
}

// ShapedTransport wraps an inner channel.Transport to fragment, chaff-pad, and delay
// outbound payloads using sampled distributions from an empirical Profile, while concurrently
// draining inbound chaff frames so downstream chaff never stalls TCP.
type ShapedTransport struct {
	inner                channel.Transport
	profile              Profile
	maxIPD               time.Duration
	minIPD               time.Duration
	fixedChunkBytes      int
	downstreamChaffRatio float64
	burstSize            int
	idleMin              time.Duration
	idleMax              time.Duration
	burstRemaining       int

	sendMu sync.Mutex
	rngMu  sync.Mutex
	rng    *mathrand.Rand

	cancel     context.CancelFunc
	msgCh      chan recvItem
	readerDone chan struct{}
	closeOnce  sync.Once
	closeErr   error
}

// NewShapedTransport constructs a channel.Transport wrapper using profile and opts.
func NewShapedTransport(inner channel.Transport, profile Profile, opts Options) (*ShapedTransport, error) {
	if inner == nil {
		return nil, fmt.Errorf("inner transport cannot be nil")
	}
	if len(profile.RecordLengths) == 0 && opts.FixedChunkBytes == 0 {
		return nil, fmt.Errorf("shape profile requires at least one record length")
	}
	if opts.FixedChunkBytes < 0 {
		return nil, fmt.Errorf("fixed chunk bytes must be >= 0, got %d", opts.FixedChunkBytes)
	}
	if opts.MinIPD < 0 {
		return nil, fmt.Errorf("min IPD must be >= 0, got %v", opts.MinIPD)
	}
	if opts.MaxIPD > 0 && opts.MinIPD > opts.MaxIPD {
		return nil, fmt.Errorf("min IPD %v exceeds max IPD %v", opts.MinIPD, opts.MaxIPD)
	}
	if opts.BurstSize < 0 {
		return nil, fmt.Errorf("burst size must be >= 0, got %d", opts.BurstSize)
	}
	if opts.IdleMin < 0 || opts.IdleMax < 0 {
		return nil, fmt.Errorf("idle durations must be >= 0")
	}
	if opts.IdleMax > 0 && opts.IdleMin > opts.IdleMax {
		return nil, fmt.Errorf("idle min %v exceeds idle max %v", opts.IdleMin, opts.IdleMax)
	}

	seed := opts.Seed
	if seed == 0 {
		seed = time.Now().UnixNano()
	}
	src := mathrand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15)

	readCtx, cancel := context.WithCancel(context.Background())
	st := &ShapedTransport{
		inner:                inner,
		profile:              profile,
		maxIPD:               opts.MaxIPD,
		minIPD:               opts.MinIPD,
		fixedChunkBytes:      opts.FixedChunkBytes,
		downstreamChaffRatio: opts.DownstreamChaffRatio,
		burstSize:            opts.BurstSize,
		idleMin:              opts.IdleMin,
		idleMax:              opts.IdleMax,
		rng:                  mathrand.New(src),
		cancel:               cancel,
		msgCh:                make(chan recvItem, 32),
		readerDone:           make(chan struct{}),
	}
	go st.readLoop(readCtx)
	return st, nil
}

func (s *ShapedTransport) readLoop(ctx context.Context) {
	defer close(s.readerDone)
	defer close(s.msgCh)

	var assembled []byte
	for {
		chunk, err := s.inner.Recv(ctx)
		if err != nil {
			select {
			case s.msgCh <- recvItem{err: err}:
			case <-ctx.Done():
			}
			return
		}
		if len(chunk) < shapeHeaderLen {
			select {
			case s.msgCh <- recvItem{err: fmt.Errorf("shaped chunk length %d < header size %d", len(chunk), shapeHeaderLen)}:
			case <-ctx.Done():
			}
			return
		}

		flag := chunk[0]
		if flag == shapeFlagChaff {
			continue
		}
		if flag != shapeFlagFinal && flag != shapeFlagMore {
			select {
			case s.msgCh <- recvItem{err: fmt.Errorf("invalid shaped chunk flag 0x%02x", flag)}:
			case <-ctx.Done():
			}
			return
		}

		realLen := int(binary.BigEndian.Uint16(chunk[1:3]))
		if shapeHeaderLen+realLen > len(chunk) {
			select {
			case s.msgCh <- recvItem{err: fmt.Errorf("shaped real length %d exceeds chunk size %d", realLen, len(chunk))}:
			case <-ctx.Done():
			}
			return
		}

		if s.downstreamChaffRatio > 0 {
			if err := s.sendDownstreamChaff(ctx, len(chunk)); err != nil {
				select {
				case s.msgCh <- recvItem{err: err}:
				case <-ctx.Done():
				}
				return
			}
		}

		assembled = append(assembled, chunk[shapeHeaderLen:shapeHeaderLen+realLen]...)
		if flag == shapeFlagFinal {
			msg := assembled
			if msg == nil {
				msg = []byte{}
			}
			assembled = nil
			select {
			case s.msgCh <- recvItem{payload: msg}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (s *ShapedTransport) sendDownstreamChaff(ctx context.Context, inboundChunkBytes int) error {
	targetBytes := int(math.Ceil(float64(inboundChunkBytes) * s.downstreamChaffRatio))
	for sent := 0; sent < targetBytes; {
		rem := targetBytes - sent
		frameLen := s.sampleChaffLen()
		if rem < frameLen {
			frameLen = rem
		}
		if frameLen < shapeHeaderLen {
			frameLen = shapeHeaderLen
		}

		pkt := make([]byte, frameLen)
		pkt[0] = shapeFlagChaff
		binary.BigEndian.PutUint16(pkt[1:3], 0)
		if err := fillChaff(pkt[shapeHeaderLen:]); err != nil {
			return err
		}

		s.sendMu.Lock()
		err := s.inner.Send(ctx, pkt)
		s.sendMu.Unlock()
		if err != nil {
			return err
		}
		sent += frameLen
	}
	return nil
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
		s.sendMu.Lock()
		err := s.inner.Send(ctx, pkt)
		s.sendMu.Unlock()
		if err != nil {
			return err
		}
		return s.sleepAfterChunk(ctx)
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

		s.sendMu.Lock()
		err := s.inner.Send(ctx, pkt)
		s.sendMu.Unlock()
		if err != nil {
			return err
		}
		offset += realLen

		if err := s.sleepAfterChunk(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Recv returns the next reassembled logical payload, discarding any inbound chaff frames.
func (s *ShapedTransport) Recv(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case item, ok := <-s.msgCh:
		if !ok {
			return nil, fmt.Errorf("shaped transport closed")
		}
		return item.payload, item.err
	}
}

// Close cancels the background reader, closes the underlying transport, and waits for reader shutdown.
func (s *ShapedTransport) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.closeErr = s.inner.Close()
		<-s.readerDone
	})
	return s.closeErr
}

var _ channel.Transport = (*ShapedTransport)(nil)

func (s *ShapedTransport) sampleEnvelopeLen(minLen int) int {
	if s.fixedChunkBytes > 0 {
		target := s.fixedChunkBytes
		if target < minLen {
			target = minLen
		}
		if target > maxChunkEnvelope {
			target = maxChunkEnvelope
		}
		return target
	}

	s.rngMu.Lock()
	idx := s.rng.IntN(len(s.profile.RecordLengths))
	sampledOuter := s.profile.RecordLengths[idx]
	s.rngMu.Unlock()

	target := sampledOuter - tlsFrameOverhead
	if target < minLen {
		target = minLen
	}
	if target > maxChunkEnvelope {
		target = maxChunkEnvelope
	}
	return target
}

func (s *ShapedTransport) sampleChaffLen() int {
	s.rngMu.Lock()
	n := minChaffFrame + s.rng.IntN(maxChaffFrame-minChaffFrame+1)
	s.rngMu.Unlock()
	return n
}

func (s *ShapedTransport) nextBurstLenLocked() int {
	low := s.burstSize / 2
	if low < 1 {
		low = 1
	}
	high := s.burstSize + s.burstSize/2
	if high < low {
		high = low
	}
	return low + s.rng.IntN(high-low+1)
}

func (s *ShapedTransport) sleepAfterChunk(ctx context.Context) error {
	if s.burstSize <= 0 || s.idleMax <= 0 {
		return s.sleepSampledIPD(ctx)
	}

	s.rngMu.Lock()
	if s.burstRemaining <= 0 {
		s.burstRemaining = s.nextBurstLenLocked()
	}
	s.burstRemaining--
	isIdle := s.burstRemaining <= 0
	var idleDur time.Duration
	if isIdle {
		span := s.idleMax - s.idleMin
		if span > 0 {
			idleDur = s.idleMin + time.Duration(s.rng.Int64N(int64(span)+1))
		} else {
			idleDur = s.idleMin
		}
	}
	s.rngMu.Unlock()

	if !isIdle {
		return s.sleepSampledIPD(ctx)
	}
	if idleDur <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(idleDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *ShapedTransport) sleepSampledIPD(ctx context.Context) error {
	var d time.Duration
	if len(s.profile.IPDMillis) > 0 {
		s.rngMu.Lock()
		idx := s.rng.IntN(len(s.profile.IPDMillis))
		ms := s.profile.IPDMillis[idx]
		s.rngMu.Unlock()
		if ms > 0 {
			d = time.Duration(ms) * time.Millisecond
		}
	}
	if s.minIPD > 0 && d < s.minIPD {
		d = s.minIPD
	}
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
