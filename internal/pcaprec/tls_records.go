package pcaprec

import "encoding/binary"

const (
	tlsContentChangeCipherSpec = 0x14
	tlsContentAlert            = 0x15
	tlsContentHandshake        = 0x16
	tlsContentApplicationData  = 0x17
	tlsMaxRecordPayload        = 16384 + 256 // RFC 8446 §5.2 TLSCiphertext max
)

// ExtractTLSRecordLengths parses a reassembled client->server byte stream and returns
// the payload lengths of all TLS Application Data records (ContentType 0x17).
func ExtractTLSRecordLengths(stream []byte) []int {
	var lengths []int
	for offset := 0; offset+5 <= len(stream); {
		contentType := stream[offset]
		major := stream[offset+1]
		minor := stream[offset+2]

		if !isTLSContentType(contentType) || major != 0x03 || minor > 0x04 {
			break
		}

		recLen := int(binary.BigEndian.Uint16(stream[offset+3 : offset+5]))
		if recLen > tlsMaxRecordPayload || offset+5+recLen > len(stream) {
			break
		}

		if contentType == tlsContentApplicationData {
			lengths = append(lengths, recLen)
		}
		offset += 5 + recLen
	}
	return lengths
}

func isTLSContentType(ct byte) bool {
	return ct == tlsContentChangeCipherSpec ||
		ct == tlsContentAlert ||
		ct == tlsContentHandshake ||
		ct == tlsContentApplicationData
}
