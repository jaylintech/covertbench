package shape

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"covertbench/internal/pcaprec"
	"covertbench/internal/schema"
)

type pipeTransport struct {
	in        <-chan []byte
	out       chan<- []byte
	closeOnce sync.Once
	mu        sync.Mutex
	snt       [][]byte
	bytesSent int
}

func newPipePair() (*pipeTransport, *pipeTransport) {
	c1 := make(chan []byte, 512)
	c2 := make(chan []byte, 512)
	return &pipeTransport{in: c1, out: c2}, &pipeTransport{in: c2, out: c1}
}

func (p *pipeTransport) Send(ctx context.Context, payload []byte) error {
	cp := append([]byte(nil), payload...)
	p.mu.Lock()
	p.snt = append(p.snt, cp)
	p.bytesSent += len(cp)
	p.mu.Unlock()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.out <- cp:
		return nil
	}
}

func (p *pipeTransport) Recv(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case msg, ok := <-p.in:
		if !ok {
			return nil, io.EOF
		}
		return msg, nil
	}
}

func (p *pipeTransport) Close() error {
	p.closeOnce.Do(func() {
		close(p.out)
	})
	return nil
}

func (p *pipeTransport) sentFrames() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]byte, len(p.snt))
	copy(out, p.snt)
	return out
}

func (p *pipeTransport) totalBytesSent() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bytesSent
}

func TestShapedTransportRoundTripAndSizes(t *testing.T) {
	cPipe, sPipe := newPipePair()
	profile := Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        "synthetic",
		RecordLengths: []int{95, 221, 521, 1421},
		IPDMillis:     []int64{0, 2, 5, 1000},
	}

	client, err := NewShapedTransport(cPipe, profile, Options{MaxIPD: 5 * time.Millisecond, Seed: 42})
	if err != nil {
		t.Fatalf("NewShapedTransport client: %v", err)
	}
	defer func() { _ = client.Close() }()

	server, err := NewShapedTransport(sPipe, DefaultServerProfile(), Options{MaxIPD: 5 * time.Millisecond, Seed: 7})
	if err != nil {
		t.Fatalf("NewShapedTransport server: %v", err)
	}
	defer func() { _ = server.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Empty payload (EOF terminator)
	if err := client.Send(ctx, nil); err != nil {
		t.Fatalf("send nil: %v", err)
	}
	gotEmpty, err := server.Recv(ctx)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("recv empty = (%v, %v), want ([], nil)", gotEmpty, err)
	}

	// 2. Small payload (64 bytes, padded up to sampled envelope)
	small := bytes.Repeat([]byte{0x41}, 64)
	if err := client.Send(ctx, small); err != nil {
		t.Fatalf("send small: %v", err)
	}
	gotSmall, err := server.Recv(ctx)
	if err != nil || !bytes.Equal(gotSmall, small) {
		t.Fatalf("recv small mismatch: err=%v len=%d", err, len(gotSmall))
	}

	// 3. Large payload (32 KiB fragmented across multiple shaped chunks)
	large := make([]byte, 32768)
	for i := range large {
		large[i] = byte((i*17 + 3) & 0xff)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Send(ctx, large)
	}()
	gotLarge, err := server.Recv(ctx)
	if err != nil {
		t.Fatalf("recv large: %v", err)
	}
	if sendErr := <-errCh; sendErr != nil {
		t.Fatalf("send large: %v", sendErr)
	}
	if !bytes.Equal(gotLarge, large) {
		t.Fatalf("large payload integrity mismatch (got %d bytes, want %d)", len(gotLarge), len(large))
	}

	allowed := map[int]bool{
		95 - tlsFrameOverhead:   true,
		221 - tlsFrameOverhead:  true,
		521 - tlsFrameOverhead:  true,
		1421 - tlsFrameOverhead: true,
	}
	frames := cPipe.sentFrames()
	if len(frames) < 5 {
		t.Fatalf("expected fragmented frames, got %d", len(frames))
	}
	for i, f := range frames {
		if !allowed[len(f)] {
			t.Fatalf("frame %d length %d not in sampled profile %v", i, len(f), allowed)
		}
	}
}

func TestShapedTransportDownstreamChaff(t *testing.T) {
	cPipe, sPipe := newPipePair()
	profile := Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        "synthetic",
		RecordLengths: []int{521, 1421},
		IPDMillis:     []int64{0},
	}

	client, err := NewShapedTransport(cPipe, profile, Options{Seed: 11})
	if err != nil {
		t.Fatalf("NewShapedTransport client: %v", err)
	}
	defer func() { _ = client.Close() }()

	server, err := NewShapedTransport(sPipe, DefaultServerProfile(), Options{Seed: 13, DownstreamChaffRatio: 2.5})
	if err != nil {
		t.Fatalf("NewShapedTransport server: %v", err)
	}
	defer func() { _ = server.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	payload := bytes.Repeat([]byte{0x5a}, 32768)
	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Send(ctx, payload)
	}()
	got, err := server.Recv(ctx)
	if err != nil {
		t.Fatalf("server.Recv: %v", err)
	}
	if sendErr := <-errCh; sendErr != nil {
		t.Fatalf("client.Send: %v", sendErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload integrity mismatch")
	}

	// Send logical ack after client upload; client must discard all chaff and receive ack intact.
	ack := []byte("ack-ok")
	if err := server.Send(ctx, ack); err != nil {
		t.Fatalf("server.Send ack: %v", err)
	}
	gotAck, err := client.Recv(ctx)
	if err != nil || !bytes.Equal(gotAck, ack) {
		t.Fatalf("client.Recv ack = (%q, %v), want %q", gotAck, err, ack)
	}

	upBytes := cPipe.totalBytesSent()
	downBytes := sPipe.totalBytesSent()
	if float64(downBytes) < float64(upBytes)*2.5 {
		t.Fatalf("downstream bytes %d < 2.5x upstream bytes %d", downBytes, upBytes)
	}
}

func TestBuildProfileSingleFlowMedian(t *testing.T) {
	samples := []pcaprec.FlowSample{
		{
			UID:           "LowEntropy",
			RecordLengths: []int{100, 100, 100, 100, 100, 100, 100, 100, 100, 100}, // H = 0.0
			IPDs:          []time.Duration{5 * time.Millisecond, 10 * time.Millisecond},
		},
		{
			UID:           "MedianEntropy",
			RecordLengths: []int{100, 100, 100, 100, 100, 200, 200, 200, 200, 200}, // H = 1.0
			IPDs:          []time.Duration{5 * time.Millisecond, 15 * time.Millisecond, 25 * time.Millisecond, 35 * time.Millisecond, 45 * time.Millisecond},
		},
		{
			UID:           "HighEntropy",
			RecordLengths: []int{101, 102, 103, 104, 105, 106, 107, 108, 109, 110}, // H = log2(10)
			IPDs:          []time.Duration{5 * time.Millisecond, 10 * time.Millisecond},
		},
	}

	prof, err := buildProfileFromSamples("test.pcap", "", SampleModeSingleFlow, samples)
	if err != nil {
		t.Fatalf("buildProfileFromSamples: %v", err)
	}
	if prof.SelectedUID != "MedianEntropy" || prof.SampleMode != SampleModeSingleFlow {
		t.Fatalf("expected MedianEntropy single-flow selection, got uid=%q mode=%q", prof.SelectedUID, prof.SampleMode)
	}
	if len(prof.RecordLengths) != 10 || prof.RecordLengths[0] != 100 || prof.RecordLengths[9] != 200 {
		t.Fatalf("unexpected selected record lengths: %v", prof.RecordLengths)
	}
}

func TestShapedTransportContextCancelDuringIPD(t *testing.T) {
	cPipe, _ := newPipePair()
	profile := Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        "slow",
		RecordLengths: []int{128},
		IPDMillis:     []int64{5000},
	}
	client, err := NewShapedTransport(cPipe, profile, Options{MaxIPD: 2 * time.Second, Seed: 1})
	if err != nil {
		t.Fatalf("NewShapedTransport: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	err = client.Send(ctx, []byte("hello"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during IPD sleep, got %v", err)
	}
}

func TestShapedTransportBurstIdleDelays(t *testing.T) {
	cPipe, sPipe := newPipePair()
	profile := Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        "burst-test",
		RecordLengths: []int{277}, // 256B envelope -> 253B real payload
		IPDMillis:     []int64{0},
	}

	if _, err := NewShapedTransport(cPipe, profile, Options{BurstSize: -1}); err == nil {
		t.Fatal("expected error for negative BurstSize")
	}
	if _, err := NewShapedTransport(cPipe, profile, Options{BurstSize: 2, IdleMin: 50 * time.Millisecond, IdleMax: 10 * time.Millisecond}); err == nil {
		t.Fatal("expected error when IdleMin > IdleMax")
	}

	client, err := NewShapedTransport(cPipe, profile, Options{
		BurstSize: 2,
		IdleMin:   15 * time.Millisecond,
		IdleMax:   25 * time.Millisecond,
		Seed:      99,
	})
	if err != nil {
		t.Fatalf("NewShapedTransport client: %v", err)
	}
	defer func() { _ = client.Close() }()

	server, err := NewShapedTransport(sPipe, DefaultServerProfile(), Options{Seed: 1})
	if err != nil {
		t.Fatalf("NewShapedTransport server: %v", err)
	}
	defer func() { _ = server.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// ~2000 bytes / 253B = 8 chunks -> at least 2 idle pauses across bursts of size [1..3].
	payload := bytes.Repeat([]byte{0x42}, 2000)
	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Send(ctx, payload)
	}()
	got, err := server.Recv(ctx)
	if err != nil {
		t.Fatalf("server.Recv: %v", err)
	}
	if sendErr := <-errCh; sendErr != nil {
		t.Fatalf("client.Send: %v", sendErr)
	}
	elapsed := time.Since(start)
	if !bytes.Equal(got, payload) {
		t.Fatalf("burst payload integrity mismatch")
	}
	if elapsed < 30*time.Millisecond {
		t.Fatalf("expected burst idle pauses >= 30ms total, got %v", elapsed)
	}

	// Verify context cancellation interrupts an idle pause cleanly.
	slowClient, err := NewShapedTransport(cPipe, profile, Options{
		BurstSize: 1,
		IdleMin:   2 * time.Second,
		IdleMax:   3 * time.Second,
		Seed:      2,
	})
	if err != nil {
		t.Fatalf("NewShapedTransport slowClient: %v", err)
	}
	defer func() { _ = slowClient.Close() }()

	cancelCtx, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	if err := slowClient.Send(cancelCtx, []byte("x")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during idle pause, got %v", err)
	}
}

func TestShapedTransportFixedChunkAndMinIPD(t *testing.T) {
	cPipe, sPipe := newPipePair()
	emptyProfile := Profile{
		SchemaVersion: schema.SchemaVersion,
		Source:        "fixed-test",
		RecordLengths: nil,
		IPDMillis:     []int64{0},
	}

	if _, err := NewShapedTransport(cPipe, emptyProfile, Options{FixedChunkBytes: -1}); err == nil {
		t.Fatal("expected error for negative FixedChunkBytes")
	}
	if _, err := NewShapedTransport(cPipe, emptyProfile, Options{FixedChunkBytes: 512, MinIPD: -time.Millisecond}); err == nil {
		t.Fatal("expected error for negative MinIPD")
	}
	if _, err := NewShapedTransport(cPipe, emptyProfile, Options{FixedChunkBytes: 512, MinIPD: 20 * time.Millisecond, MaxIPD: 5 * time.Millisecond}); err == nil {
		t.Fatal("expected error when MinIPD > MaxIPD")
	}

	client, err := NewShapedTransport(cPipe, emptyProfile, Options{
		FixedChunkBytes: 512,
		MinIPD:          8 * time.Millisecond,
		MaxIPD:          50 * time.Millisecond,
		Seed:            7,
	})
	if err != nil {
		t.Fatalf("NewShapedTransport client: %v", err)
	}
	defer func() { _ = client.Close() }()

	server, err := NewShapedTransport(sPipe, DefaultServerProfile(), Options{Seed: 3})
	if err != nil {
		t.Fatalf("NewShapedTransport server: %v", err)
	}
	defer func() { _ = server.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1500 bytes at 512B chunks (509B real) -> exactly 3 chunks -> ~24ms minimum total sleep.
	payload := make([]byte, 1500)
	for i := range payload {
		payload[i] = byte((i*13 + 5) & 0xff)
	}
	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		errCh <- client.Send(ctx, payload)
	}()
	got, err := server.Recv(ctx)
	if err != nil {
		t.Fatalf("server.Recv: %v", err)
	}
	if sendErr := <-errCh; sendErr != nil {
		t.Fatalf("client.Send: %v", sendErr)
	}
	elapsed := time.Since(start)
	if !bytes.Equal(got, payload) {
		t.Fatalf("fixed chunk payload integrity mismatch")
	}
	frames := cPipe.sentFrames()
	if len(frames) != 3 {
		t.Fatalf("expected 3 fixed-size frames, got %d", len(frames))
	}
	for i, f := range frames {
		if len(f) != 512 {
			t.Fatalf("frame %d length = %d, want 512", i, len(f))
		}
	}
	if elapsed < 18*time.Millisecond {
		t.Fatalf("expected MinIPD floor >= 18ms for 3 chunks, got %v", elapsed)
	}
}
