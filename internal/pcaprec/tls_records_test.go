package pcaprec

import (
	"reflect"
	"testing"
)

func TestExtractTLSRecordLengths(t *testing.T) {
	var stream []byte
	// Handshake record (0x16 0x03 0x01 len=4) -> ignored
	stream = append(stream, 0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4)
	// Application Data record (0x17 0x03 0x03 len=5)
	stream = append(stream, 0x17, 0x03, 0x03, 0x00, 0x05, 10, 11, 12, 13, 14)
	// ChangeCipherSpec (0x14 0x03 0x03 len=1) -> ignored
	stream = append(stream, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	// Second Application Data record (0x17 0x03 0x03 len=3)
	stream = append(stream, 0x17, 0x03, 0x03, 0x00, 0x03, 20, 21, 22)
	// Truncated trailing Application Data record (claims len=10, only 2 bytes present) -> stops cleanly
	stream = append(stream, 0x17, 0x03, 0x03, 0x00, 0x0a, 99, 99)

	got := ExtractTLSRecordLengths(stream)
	want := []int{5, 3}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtractTLSRecordLengths() = %v, want %v", got, want)
	}

	if gotEmpty := ExtractTLSRecordLengths(nil); len(gotEmpty) != 0 {
		t.Fatalf("expected empty slice for nil stream, got %v", gotEmpty)
	}
	if gotGarbage := ExtractTLSRecordLengths([]byte("GET / HTTP/1.1\r\n")); len(gotGarbage) != 0 {
		t.Fatalf("expected empty slice for non-TLS bytes, got %v", gotGarbage)
	}
}
