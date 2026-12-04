package androiddev

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/craggy-io/environment-services/envspec"
)

func TestInputQuoteSafeAndNoSpuriousBackslashes(t *testing.T) {
	// Single-quoted POSIX strings must not add literal backslashes before
	// $, &, ;, ", etc., and must properly escape single quotes as '\''.
	got := inputQuote("p@ss'w$rd & 1")
	want := `'p@ss'\''w$rd%s&%s1'`
	if got != want {
		t.Fatalf("inputQuote = %q, want %q", got, want)
	}
}

func TestParseLogcatBinaryExtendedHeaderDoesNotPanic(t *testing.T) {
	// logger_entry v4+ with hdrLen=32 (> 28) previously panicked slicing hdr[4:hdrLen].
	var buf bytes.Buffer
	payload := append([]byte{4}, []byte("MyTag\x00hello world\x00")...)
	hdr := make([]byte, 32)
	binary.LittleEndian.PutUint16(hdr[0:2], uint16(len(payload)))
	binary.LittleEndian.PutUint16(hdr[2:4], 32)
	binary.LittleEndian.PutUint32(hdr[4:8], 1234)
	binary.LittleEndian.PutUint32(hdr[8:12], 5678)
	binary.LittleEndian.PutUint32(hdr[12:16], 1700000000)
	buf.Write(hdr)
	buf.Write(payload)

	var lines []envspec.LogLine
	if err := parseLogcatBinary(&buf, func(l envspec.LogLine, _ time.Time) {
		lines = append(lines, l)
	}); err != nil {
		t.Fatalf("parseLogcatBinary: %v", err)
	}
	if len(lines) != 1 || lines[0].Tag != "MyTag" || lines[0].Text != "hello world" || lines[0].PID != 1234 {
		t.Fatalf("lines = %+v", lines)
	}
}

func TestCASubjectHashCanonical(t *testing.T) {
	// Two certs whose CN differs only by case/whitespace must produce the
	// exact same OpenSSL canonical X509_NAME_hash.
	mkCert := func(cn string) string {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	h1 := caSubjectHash(mkCert("Craggy Proxy CA"))
	h2 := caSubjectHash(mkCert("  CRAGGY   proxy  ca "))
	if len(h1) != 8 || h1 != h2 {
		t.Fatalf("caSubjectHash mismatch: %q vs %q", h1, h2)
	}
}

func TestParseIPCLineResistsCallerSpoofing(t *testing.T) {
	line := `I/ActivityTaskManager: START u0 {act=android.intent.action.VIEW dat=https://x.test/} from uid 0 { cmp=com.target/.Main} from uid 10123`
	ev, ok := parseIPCLine(line)
	if !ok {
		t.Fatal("expected IPC match")
	}
	if ev.CallerUID != 10123 {
		t.Fatalf("CallerUID = %d, want 10123 (spoofed inside Intent body!)", ev.CallerUID)
	}
}

func TestParseInotifydLineToyboxAndSpaces(t *testing.T) {
	d, ok := parseInotifydLine("n\t/data/data/com.app/files\tmy secret file.txt", []string{"/data/data/com.app"})
	if !ok {
		t.Fatal("expected ok")
	}
	if d.Op != "create" || d.Path != "/data/data/com.app/files/my secret file.txt" || d.Root != "/data/data/com.app" {
		t.Fatalf("got %+v", d)
	}
}

func TestParseBinderLineSpacedTaskName(t *testing.T) {
	line := "AsyncTask #1-4567 [001] .... 123.456: binder_transaction_received: transaction=99"
	d := parseBinderLine(line)
	if d.PID != 4567 || !d.Reply {
		t.Fatalf("got %+v, want PID=4567 Reply=true", d)
	}
}

func TestBackupSucceededAllowsFailInPackageName(t *testing.T) {
	out := "Running incremental backup for 1 requested packages.\nPackage com.example.failover with result: Success\nBackup finished with result: Success\n"
	if !backupSucceeded(out) {
		t.Fatalf("backupSucceeded falsely rejected package containing 'fail'")
	}
	if backupSucceeded("Package com.example.app with result: Backup failed\n") {
		t.Fatalf("backupSucceeded falsely accepted failure")
	}
}

func TestParseActivityFocusLineAndroid14(t *testing.T) {
	line := "    topResumedActivity=ActivityRecord{1234abcd u0 com.example.app/.MainActivity t42}"
	if got := parseActivityFocusLine(line); got != "com.example.app" {
		t.Fatalf("got %q, want com.example.app", got)
	}
}

func TestFridaNameSanitizesUnsafeNames(t *testing.T) {
	got := fridaName(&envspec.FridaOptions{Name: "../bad; id"}, "avd1")
	if strings.ContainsAny(got, "/; ") {
		t.Fatalf("unsafe frida name accepted: %q", got)
	}
}

func TestExecArgvRejectsInvalidEnvKey(t *testing.T) {
	d := New(nil, Config{Serial: "S1"})
	_, err := d.ExecArgv(context.Background(), []string{"echo", "hi"}, "", "", map[string]string{"A;id": "1"}, nil, 0)
	if err == nil {
		t.Fatal("expected error for invalid env key")
	}
}

func TestCollectStderrIdempotent(t *testing.T) {
	fn := collectStderr(strings.NewReader("  boom \n"))
	if a, b := fn(), fn(); a != "boom" || b != "boom" {
		t.Fatalf("collectStderr repeated calls = %q, %q", a, b)
	}
}
