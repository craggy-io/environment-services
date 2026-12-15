package core

import (
	"strings"
	"testing"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/envtestfake"
)

func TestInjectCredentialAndLoginSecretByHandle(t *testing.T) {
	dir := t.TempDir()
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	creds := newFakeCreds()
	m := openMgr(t, credsConfig(dir, creds, created))
	defer func() { _ = m.Close(inCall(), ShutdownDrain) }()

	h, err := m.Provision(inCall(), ownerA, envspec.Spec{Profile: "fake"})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Dynamic post-provision env:NAME injection must succeed and teach redactor.
	if err := m.InjectCredential(inCall(), h, envspec.CredRequest{
		Cred:    "cred_key",
		Deliver: "env:DYNAMIC_API_KEY",
	}); err != nil {
		t.Fatalf("InjectCredential env: %v", err)
	}
	r := m.refreshRuntimeEnv(h.EnvID)
	r.mu.Lock()
	gotEnv := r.credEnv["DYNAMIC_API_KEY"]
	r.mu.Unlock()
	if gotEnv != testSecret {
		t.Fatalf("expected injected env %q, got %q", testSecret, gotEnv)
	}
	if red := m.redact("leaked " + testSecret); strings.Contains(red, testSecret) {
		t.Fatalf("redactor failed to scrub dynamically injected secret: %q", red)
	}

	// Delivery other than env:/file: must be rejected by InjectCredential.
	if err := m.InjectCredential(inCall(), h, envspec.CredRequest{
		Cred:    "cred_key",
		Deliver: "type",
	}); err == nil {
		t.Fatalf("expected InjectCredential to reject deliver=type")
	}

	// LoginSecretByHandle resolves handle under UseLogin and teaches redactor.
	sec, err := m.LoginSecretByHandle(inCall(), h.EnvID, "cred_acct", "password", false)
	if err != nil {
		t.Fatalf("LoginSecretByHandle: %v", err)
	}
	if sec.Reveal() == "" {
		t.Fatalf("expected non-empty login secret")
	}
	if red := m.redact("pw=" + sec.Reveal()); strings.Contains(red, sec.Reveal()) {
		t.Fatalf("redactor failed to scrub LoginSecretByHandle value: %q", red)
	}
}
