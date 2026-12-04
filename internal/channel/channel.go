// Package channel defines the minimal Transport interface implemented by covert channels.
package channel

import "context"

// Transport represents a bidirectional framed covert channel.
type Transport interface {
	Send(ctx context.Context, payload []byte) error
	Recv(ctx context.Context) ([]byte, error)
	Close() error
}
