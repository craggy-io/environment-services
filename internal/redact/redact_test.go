package redact_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/craggy-io/environment-services/internal/redact"
)

func TestSecretNeverPrints(t *testing.T) {
	s := redact.NewSecret("hunter2-password")
	forms := []string{s.String(), s.GoString(), fmt.Sprintf("%v", s), fmt.Sprintf("%s", s), fmt.Sprintf("%+v", s)}
	b, _ := json.Marshal(map[string]redact.Secret{"password": s})
	forms = append(forms, string(b))
	for _, f := range forms {
		if strings.Contains(f, "hunter2") {
			t.Fatalf("secret leaked in %q", f)
		}
	}
	if !strings.Contains(string(b), "[redacted]") {
		t.Fatalf("json = %s", b)
	}
}

func TestRedactorFormsAndSignalShapes(t *testing.T) {
	r := redact.New()
	r.Hold("env:x", "cred_1", map[string]redact.Secret{"password": redact.NewSecret("Correct Horse 42!")})
	for _, in := range []string{
		"pw is Correct Horse 42! ok",
		"b64 " + base64.StdEncoding.EncodeToString([]byte("Correct Horse 42!")),
	} {
		out := r.RedactString(in)
		if strings.Contains(out, "Correct Horse") || !strings.Contains(out, "[secret:cred_1/password]") {
			t.Fatalf("redact(%q) = %q", in, out)
		}
	}
	if got := r.RedactString("short tp"); got != "short tp" {
		t.Fatalf("text with no secret changed: %q", got)
	}
	if !r.ContainsSecret([]byte("xx Correct Horse 42! yy")) {
		t.Fatal("ContainsSecret missed pcap-style bytes")
	}
	// Signal.Redactor shape: maps scrubbed, bytes passed through.
	m := r.Redact("s@1", map[string]any{"text": "Correct Horse 42!"})
	if strings.Contains(fmt.Sprintf("%v", m), "Correct Horse") {
		t.Fatalf("map redact failed: %v", m)
	}
	raw := []byte("binary Correct Horse 42! bytes")
	got, _ := r.Redact("net.pcap", raw).([]byte)
	if string(got) != string(raw) {
		t.Fatal("byte payloads must pass through untouched")
	}
}

func TestRedactorForgetsPerHolder(t *testing.T) {
	r := redact.New()
	secret := map[string]redact.Secret{"password": redact.NewSecret("Correct Horse 42!")}
	r.Hold("env:x", "cred_1", secret)
	r.Hold("env:y", "cred_1", secret)
	r.Hold("env:y", "cred_2", map[string]redact.Secret{"api_key": redact.NewSecret("sk-0123456789")})
	raw := []byte("Correct Horse 42!")
	r.Forget("env:x")
	if !r.ContainsSecret(raw) {
		t.Fatal("a secret another holder still has must stay matched")
	}
	r.Forget("env:y")
	if r.ContainsSecret(raw) || r.ContainsSecret([]byte("sk-0123456789")) {
		t.Fatal("the redactor must forget what no holder has")
	}
	r.Forget("env:never")
}

func TestRedactorJSONEscapingAndNestedTypes(t *testing.T) {
	r := redact.New()
	tricky := `pa"ss\w<o>&rd`
	r.Hold("env:a", "cred_1", map[string]redact.Secret{
		"password": redact.NewSecret(tricky),
		"pin":      redact.NewSecret("1234"),
	})

	type inner struct {
		Line string `json:"line"`
		Pin  string `json:"pin"`
	}
	// Struct payload with JSON-escapable characters and short secret.
	got := r.Redact("s@1", inner{Line: "got " + tricky + " here", Pin: "1234"})
	s := fmt.Sprintf("%v", got)
	if strings.Contains(s, tricky) || strings.Contains(s, "1234") || !strings.Contains(s, "[secret:cred_1/password]") || !strings.Contains(s, "[secret:cred_1/pin]") {
		t.Fatalf("struct redaction leaked or missed: %v", got)
	}

	// Nested struct and map[string]string inside map[string]any.
	nested := map[string]any{
		"headers": map[string]string{"Authorization": tricky, "Pin": "1234"},
		"payload": inner{Line: tricky, Pin: "1234"},
	}
	gotNested := r.Redact("s@1", nested)
	ns := fmt.Sprintf("%v", gotNested)
	if strings.Contains(ns, tricky) || strings.Contains(ns, "1234") {
		t.Fatalf("nested redaction leaked: %v", gotNested)
	}

	// Shorts applied in Redact for string and []string.
	if out := r.Redact("s@1", "1234"); out != "[secret:cred_1/pin]" {
		t.Fatalf("short string = %v", out)
	}
	if out, ok := r.Redact("s@1", []string{"ok", "1234"}).([]string); !ok || out[0] != "ok" || out[1] != "[secret:cred_1/pin]" {
		t.Fatalf("short []string = %v", out)
	}
}

func TestRedactorEncodingsAndAccumulation(t *testing.T) {
	r := redact.New()
	// Value whose base64 has '+'/'/' so URLEncoding differs from StdEncoding, and space so PathEscape differs from QueryEscape.
	val := "a?b>c d/e+f~"
	r.Hold("env:a", "cred_1", map[string]redact.Secret{"tok": redact.NewSecret(val)})
	// Second Hold for same (holder, cred) adds another field and another value for same field; must merge, not overwrite.
	r.Hold("env:a", "cred_1", map[string]redact.Secret{
		"tok":    redact.NewSecret("second-token-value"),
		"backup": redact.NewSecret("9999-8888-7777"),
	})

	forms := []string{
		val,
		base64.URLEncoding.EncodeToString([]byte(val)),
		base64.RawURLEncoding.EncodeToString([]byte(val)),
		url.PathEscape(val),
		"second-token-value",
		"9999-8888-7777",
	}
	for _, f := range forms {
		out := r.RedactString("prefix " + f + " suffix")
		if strings.Contains(out, f) {
			t.Fatalf("encoding/merged secret leaked for %q -> %q", f, out)
		}
	}

	// Binary bytes with invalid UTF-8 around secret must match via byte-level Aho-Corasick.
	bin := append([]byte{0xff, 0xfe, 0x00}, []byte("second-token-value")...)
	bin = append(bin, 0x80, 0x81)
	if !r.ContainsSecret(bin) {
		t.Fatal("ContainsSecret failed on binary buffer with invalid UTF-8")
	}
}
