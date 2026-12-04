package zeeklog

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"covertbench/internal/schema"
)

func TestParseDirCovertFixtures(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "covert")
	flows, err := ParseDir(dir)
	if err != nil {
		t.Fatalf("ParseDir(%s): %v", dir, err)
	}
	if len(flows) != 4 {
		t.Fatalf("got %d flows, want 4", len(flows))
	}

	first := flows[0]
	if first.SchemaVersion != schema.SchemaVersion {
		t.Fatalf("schema_version = %q, want %q", first.SchemaVersion, schema.SchemaVersion)
	}
	if first.UID != "CCovExfil001" {
		t.Fatalf("first.UID = %q, want CCovExfil001", first.UID)
	}
	if first.JA4 != "t13d131000_f57a46bbacb6_e7d705a3286e" {
		t.Fatalf("first.JA4 = %q", first.JA4)
	}
	if first.JA4T != "t13d151600_64240_65535_7" || first.JA4L != "120_64" {
		t.Fatalf("unexpected TCP/latency fingerprints: %+v", first)
	}

	// Fourth row has no ssl.log entry and resp_bytes == 0.
	noSSL := flows[3]
	if noSSL.JA4 != "" || noSSL.JA4S != "" {
		t.Fatalf("expected empty JA4/JA4S for row without ssl.log match, got %q / %q", noSSL.JA4, noSSL.JA4S)
	}
	if math.Abs(noSSL.ByteAsymmetryRatio-120.0) > 1e-9 {
		t.Fatalf("resp_bytes=0 ratio = %v, want 120.0", noSSL.ByteAsymmetryRatio)
	}
}

func TestParseDirWithoutSSLLog(t *testing.T) {
	dir := t.TempDir()
	connLine := `{"uid":"CTest01","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2","id.resp_p":443,"proto":"tcp","duration":1.5,"orig_bytes":200,"resp_bytes":100,"orig_pkts":3,"resp_pkts":2}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "conn.log"), []byte(connLine), 0o644); err != nil {
		t.Fatalf("write conn.log: %v", err)
	}

	flows, err := ParseDir(dir)
	if err != nil {
		t.Fatalf("ParseDir without ssl.log: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(flows))
	}
	if math.Abs(flows[0].ByteAsymmetryRatio-2.0) > 1e-9 {
		t.Fatalf("ByteAsymmetryRatio = %v, want 2.0", flows[0].ByteAsymmetryRatio)
	}
}

func TestParseDirEmptyConnLog(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "conn.log"), []byte(""), 0o644); err != nil {
		t.Fatalf("write empty conn.log: %v", err)
	}
	flows, err := ParseDir(dir)
	if err != nil {
		t.Fatalf("ParseDir empty conn.log: %v", err)
	}
	if flows == nil || len(flows) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", flows)
	}
}

func TestParseDirMalformedJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "conn.log"), []byte("{not-json\n"), 0o644); err != nil {
		t.Fatalf("write malformed conn.log: %v", err)
	}
	if _, err := ParseDir(dir); err == nil {
		t.Fatal("expected error for malformed conn.log JSON, got nil")
	}
}
