// Command ch-tls implements a naive TLS 1.3 covert channel using Go stdlib crypto/tls.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"covertbench/internal/channel"
	"covertbench/internal/schema"
)

const (
	maxFrameSize = 16 << 20 // 16 MiB
	exfilAckSize = 8 + sha256.Size
	beaconAckLen = 32
)

// Config holds CLI configuration for ch-tls server or client execution.
type Config struct {
	Role        string
	Addr        string
	Mode        string
	Bytes       int64
	Chunk       int
	Interval    time.Duration
	Count       int
	BeaconBytes int
	SNI         string
	Manifest    string
	Notes       string
	Once        bool
}

type tlsTransport struct {
	conn *tls.Conn
}

// Send writes one length-prefixed frame (4-byte big-endian length + payload) over the TLS connection.
func (t *tlsTransport) Send(ctx context.Context, payload []byte) error {
	if len(payload) > maxFrameSize {
		return fmt.Errorf("frame length %d exceeds max %d", len(payload), maxFrameSize)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = t.conn.SetWriteDeadline(time.Unix(0, 1))
	})
	defer func() {
		stop()
		_ = t.conn.SetWriteDeadline(time.Time{})
	}()

	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if err := writeAll(t.conn, header[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if err := writeAll(t.conn, payload); err != nil {
			return err
		}
	}
	return nil
}

// Recv reads one length-prefixed frame from the TLS connection.
func (t *tlsTransport) Recv(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = t.conn.SetReadDeadline(time.Unix(0, 1))
	})
	defer func() {
		stop()
		_ = t.conn.SetReadDeadline(time.Time{})
	}()

	var header [4]byte
	if _, err := io.ReadFull(t.conn, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n > maxFrameSize {
		return nil, fmt.Errorf("received frame length %d exceeds max %d", n, maxFrameSize)
	}
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(t.conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// Close closes the underlying TLS connection.
func (t *tlsTransport) Close() error {
	return t.conn.Close()
}

var _ channel.Transport = (*tlsTransport)(nil)

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// generateSelfSignedCert creates an in-memory ECDSA P-256 certificate for lab TLS 1.3 testing.
func generateSelfSignedCert(hosts ...string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "covertbench.local",
			Organization: []string{"covertbench"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "covertbench.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.99.0.2")},
	}

	for _, h := range hosts {
		host, _, err := net.SplitHostPort(h)
		if err != nil {
			host = h
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// StartServer listens with TLS 1.3 and returns the bound address and a wait function.
func StartServer(ctx context.Context, cfg Config) (string, func() error, error) {
	if cfg.Mode != "exfil" && cfg.Mode != "beacon" {
		return "", nil, fmt.Errorf("invalid mode %q: expected exfil or beacon", cfg.Mode)
	}
	cert, err := generateSelfSignedCert(cfg.Addr, cfg.SNI)
	if err != nil {
		return "", nil, err
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", cfg.Addr, tlsCfg)
	if err != nil {
		return "", nil, fmt.Errorf("tls listen %s: %w", cfg.Addr, err)
	}

	done := make(chan struct{})
	var serveErr error
	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					serveErr = err
				}
				break
			}
			tlsConn, ok := conn.(*tls.Conn)
			if !ok {
				_ = conn.Close()
				continue
			}

			wg.Add(1)
			go func(c *tls.Conn) {
				defer wg.Done()
				handleServerConn(ctx, c, cfg.Mode)
			}(tlsConn)

			if cfg.Once {
				break
			}
		}
		wg.Wait()
		_ = ln.Close()
	}()

	wait := func() error {
		<-done
		return serveErr
	}
	return ln.Addr().String(), wait, nil
}

func handleServerConn(ctx context.Context, conn *tls.Conn, mode string) {
	tr := &tlsTransport{conn: conn}
	defer func() { _ = tr.Close() }()

	if err := conn.HandshakeContext(ctx); err != nil {
		if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "server handshake error: %v\n", err)
		}
		return
	}

	switch mode {
	case "exfil":
		if err := handleServerExfil(ctx, tr); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "server exfil error: %v\n", err)
		}
	case "beacon":
		if err := handleServerBeacon(ctx, tr); err != nil && !errors.Is(err, io.EOF) && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "server beacon error: %v\n", err)
		}
	}
}

func handleServerExfil(ctx context.Context, tr channel.Transport) error {
	h := sha256.New()
	var total uint64
	for {
		frame, err := tr.Recv(ctx)
		if err != nil {
			return err
		}
		if len(frame) == 0 {
			break
		}
		_, _ = h.Write(frame)
		total += uint64(len(frame))
	}

	var ack [exfilAckSize]byte
	binary.BigEndian.PutUint64(ack[:8], total)
	copy(ack[8:], h.Sum(nil))
	return tr.Send(ctx, ack[:])
}

func handleServerBeacon(ctx context.Context, tr channel.Transport) error {
	for {
		frame, err := tr.Recv(ctx)
		if err != nil {
			return err
		}
		var pong [beaconAckLen]byte
		if len(frame) >= 8 {
			copy(pong[:8], frame[:8])
		}
		if err := tr.Send(ctx, pong[:]); err != nil {
			return err
		}
	}
}

// RunClient executes one covert exfil or beacon session and optionally writes a RunManifest.
func RunClient(ctx context.Context, cfg Config) (schema.RunManifest, error) {
	if cfg.Mode != "exfil" && cfg.Mode != "beacon" {
		return schema.RunManifest{}, fmt.Errorf("invalid mode %q: expected exfil or beacon", cfg.Mode)
	}
	if cfg.Mode == "exfil" && (cfg.Bytes < 0 || cfg.Chunk <= 0) {
		return schema.RunManifest{}, fmt.Errorf("invalid exfil parameters: bytes=%d chunk=%d", cfg.Bytes, cfg.Chunk)
	}
	if cfg.Mode == "beacon" && (cfg.Count <= 0 || cfg.BeaconBytes < 8) {
		return schema.RunManifest{}, fmt.Errorf("invalid beacon parameters: count=%d beacon-bytes=%d", cfg.Count, cfg.BeaconBytes)
	}

	sni := cfg.SNI
	if sni == "" {
		sni = "covertbench.local"
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			ServerName:         sni,
			InsecureSkipVerify: true, // Lab self-signed server certificate.
		},
	}

	conn, err := dialer.DialContext(ctx, "tcp", cfg.Addr)
	if err != nil {
		return schema.RunManifest{}, fmt.Errorf("tls dial %s: %w", cfg.Addr, err)
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return schema.RunManifest{}, errors.New("unexpected non-TLS connection")
	}

	tr := &tlsTransport{conn: tlsConn}
	defer func() { _ = tr.Close() }()

	start := time.Now()
	var totalBytes int64
	switch cfg.Mode {
	case "exfil":
		totalBytes, err = runClientExfil(ctx, tr, cfg.Bytes, cfg.Chunk)
	case "beacon":
		totalBytes, err = runClientBeacon(ctx, tr, cfg.Count, cfg.BeaconBytes, cfg.Interval)
	}
	if err != nil {
		return schema.RunManifest{}, err
	}
	durationSec := time.Since(start).Seconds()
	var effectiveBPS float64
	if durationSec > 0 {
		effectiveBPS = (float64(totalBytes) * 8) / durationSec
	}

	runID, err := newRunID(cfg.Mode)
	if err != nil {
		return schema.RunManifest{}, err
	}

	manifest := schema.RunManifest{
		SchemaVersion: schema.SchemaVersion,
		RunID:         runID,
		TimestampUTC:  time.Now().UTC().Format(time.RFC3339),
		Channel:       "ch-tls",
		Shaper:        "none",
		TrafficMode:   cfg.Mode,
		PayloadBytes:  totalBytes,
		DurationSec:   durationSec,
		EffectiveBPS:  effectiveBPS,
		Notes:         cfg.Notes,
	}

	if cfg.Manifest != "" {
		if err := writeManifest(cfg.Manifest, manifest); err != nil {
			return schema.RunManifest{}, err
		}
	}
	return manifest, nil
}

func runClientExfil(ctx context.Context, tr channel.Transport, totalBytes int64, chunkSize int) (int64, error) {
	h := sha256.New()
	pattern := make([]byte, chunkSize)
	for i := range pattern {
		pattern[i] = byte((i*31 + 7) & 0xff)
	}

	var sent int64
	for sent < totalBytes {
		n := int64(chunkSize)
		if rem := totalBytes - sent; rem < n {
			n = rem
		}
		chunk := pattern[:n]
		if err := tr.Send(ctx, chunk); err != nil {
			return 0, fmt.Errorf("send exfil chunk at %d: %w", sent, err)
		}
		_, _ = h.Write(chunk)
		sent += n
	}

	// Send 0-length terminator frame to signal end of exfiltration stream.
	if err := tr.Send(ctx, nil); err != nil {
		return 0, fmt.Errorf("send exfil terminator: %w", err)
	}

	ack, err := tr.Recv(ctx)
	if err != nil {
		return 0, fmt.Errorf("recv exfil ack: %w", err)
	}
	if len(ack) != exfilAckSize {
		return 0, fmt.Errorf("unexpected ack size %d, want %d", len(ack), exfilAckSize)
	}
	gotCount := binary.BigEndian.Uint64(ack[:8])
	if gotCount != uint64(sent) {
		return 0, fmt.Errorf("server byte count mismatch: got %d, want %d", gotCount, sent)
	}
	wantSum := h.Sum(nil)
	if !bytes.Equal(ack[8:], wantSum) {
		return 0, errors.New("server SHA-256 digest mismatch")
	}
	return sent, nil
}

func runClientBeacon(ctx context.Context, tr channel.Transport, count, beaconBytes int, interval time.Duration) (int64, error) {
	payload := make([]byte, beaconBytes)
	for i := 8; i < len(payload); i++ {
		payload[i] = byte(i & 0xff)
	}

	var sent int64
	for seq := 0; seq < count; seq++ {
		binary.BigEndian.PutUint64(payload[:8], uint64(seq))
		if err := tr.Send(ctx, payload); err != nil {
			return 0, fmt.Errorf("send beacon %d: %w", seq, err)
		}
		pong, err := tr.Recv(ctx)
		if err != nil {
			return 0, fmt.Errorf("recv beacon pong %d: %w", seq, err)
		}
		if len(pong) < 8 || binary.BigEndian.Uint64(pong[:8]) != uint64(seq) {
			return 0, fmt.Errorf("beacon pong sequence mismatch at %d", seq)
		}
		sent += int64(len(payload))

		if seq < count-1 && interval > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return sent, nil
}

func newRunID(mode string) (string, error) {
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate run_id: %w", err)
	}
	return fmt.Sprintf("ch-tls-%s-%s-%s", mode, time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(suffix[:])), nil
}

func writeManifest(path string, manifest schema.RunManifest) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create manifest dir %s: %w", dir, err)
		}
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("write manifest %s: %w", path, err)
	}
	return nil
}

func parseFlags(args []string) (Config, error) {
	fs := flag.NewFlagSet("ch-tls", flag.ContinueOnError)
	cfg := Config{}
	fs.StringVar(&cfg.Role, "role", "", "role: server or client")
	fs.StringVar(&cfg.Addr, "addr", "10.99.0.2:443", "listen or target host:port")
	fs.StringVar(&cfg.Mode, "mode", "exfil", "traffic mode: exfil or beacon")
	fs.Int64Var(&cfg.Bytes, "bytes", 5242880, "total payload bytes in exfil mode")
	fs.IntVar(&cfg.Chunk, "chunk", 16384, "frame chunk size in exfil mode")
	fs.DurationVar(&cfg.Interval, "interval", 2*time.Second, "beacon interval in beacon mode")
	fs.IntVar(&cfg.Count, "count", 30, "beacon count in beacon mode")
	fs.IntVar(&cfg.BeaconBytes, "beacon-bytes", 64, "payload bytes per beacon frame")
	fs.StringVar(&cfg.SNI, "sni", "covertbench.local", "TLS SNI sent by client")
	fs.StringVar(&cfg.Manifest, "manifest", "", "optional path to write RunManifest JSON")
	fs.StringVar(&cfg.Notes, "notes", "", "optional notes saved in RunManifest")
	fs.BoolVar(&cfg.Once, "once", false, "server exits after handling one client session")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if cfg.Role != "server" && cfg.Role != "client" {
		return Config{}, fmt.Errorf("-role must be 'server' or 'client'")
	}
	return cfg, nil
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "ch-tls: %v\n", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cfg.Role {
	case "server":
		addr, wait, err := StartServer(ctx, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ch-tls server: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("ch-tls server listening on %s (mode=%s)\n", addr, cfg.Mode)
		if err := wait(); err != nil {
			fmt.Fprintf(os.Stderr, "ch-tls server: %v\n", err)
			os.Exit(1)
		}
	case "client":
		manifest, err := RunClient(ctx, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ch-tls client: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("ch-tls client done: run_id=%s mode=%s bytes=%d duration=%.3fs bps=%.1f\n",
			manifest.RunID, manifest.TrafficMode, manifest.PayloadBytes, manifest.DurationSec, manifest.EffectiveBPS)
	}
}
