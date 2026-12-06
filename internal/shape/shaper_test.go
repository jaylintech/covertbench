package shape

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"covertbench/internal/schema"
)

type pipeTransport struct {
	in  <-chan []byte
	out chan<- []byte
	mu  sync.Mutex
	snt [][]byte
}

func newPipePair() (*pipeTransport, *pipeTransport) {
	c1 := make(chan []byte, 256)
	c2 := make(chan []byte, 256)
	return &pipeTransport{in: c1, out: c2}, &pipeTransport{in: c2, out: c1}
}

func (p *pipeTransport) Send(ctx context.Context, payload []byte) error {
	cp := append([]byte(nil), payload...)
	p.mu.Lock()
	p.snt = append(p.snt, cp)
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
	return nil
}

func (p *pipeTransport) sentFrames() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]byte, len(p.snt))
	copy(out, p.snt)
	return out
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
	server, err := NewShapedTransport(sPipe, DefaultServerProfile(), Options{MaxIPD: 5 * time.Millisecond, Seed: 7})
	if err != nil {
		t.Fatalf("NewShapedTransport server: %v", err)
	}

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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	err = client.Send(ctx, []byte("hello"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during IPD sleep, got %v", err)
	}
}
