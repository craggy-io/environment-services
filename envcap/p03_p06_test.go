package envcap_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	registry "github.com/craggy-io/capability-services/registry"
	"github.com/craggy-io/environment-services/envcap"
	"github.com/craggy-io/environment-services/envspec"
)

func TestEffectsAuditAndAllNewCapabilitiesRegistered(t *testing.T) {
	mgr := newFakeManager()
	caps := envcap.Capabilities(envcap.Deps{
		Manager: mgr,
		Owner:   func(context.Context) (envspec.Owner, error) { return envspec.Owner{ID: "lab:a", Session: "a"}, nil },
	})
	byName := make(map[string]registry.Capability, len(caps))
	for _, c := range caps {
		byName[c.Name] = c
	}

	// All 11 P0.3 capabilities + env.inject (P0.6) must be registered.
	required := []string{
		"env.reset",
		"env.lend",
		"env.inject",
		"env.android.device",
		"env.android.shell",
		"env.android.app.start",
		"env.android.app.stop",
		"env.android.uninstall",
		"env.android.install-bytes",
		"env.android.package.snapshot",
		"env.android.package.sequence",
		"env.android.backup",
	}
	for _, name := range required {
		if _, ok := byName[name]; !ok {
			t.Fatalf("missing required capability %q", name)
		}
	}

	// Pure local inspection ops are ReadOnly & closed-world (!OpenWorld).
	for _, name := range []string{"env.status", "env.profiles.list", "env.list", "env.get", "env.snapshot.list", "host.status", "env.android.device"} {
		c := byName[name]
		if !c.Effects.Has(registry.ReadOnly) {
			t.Errorf("%s should be ReadOnly, got %v", name, c.Effects)
		}
		if c.Effects.Has(registry.OpenWorld) {
			t.Errorf("%s should NOT be OpenWorld, got %v", name, c.Effects)
		}
	}

	// Live environment reads are ReadOnly AND OpenWorld.
	for _, name := range []string{"env.fs.list", "env.fs.stat", "env.android.package.snapshot"} {
		c := byName[name]
		if !c.Effects.Has(registry.ReadOnly) || !c.Effects.Has(registry.OpenWorld) {
			t.Errorf("%s should be ReadOnly|OpenWorld, got %v", name, c.Effects)
		}
	}

	// Mutating / device-driving ops must be non-ReadOnly AND OpenWorld so
	// closed-world Starlark code cannot bypass EffectClampMiddleware.
	for _, name := range []string{
		"env.provision", "env.attach", "env.release", "env.reset", "env.lend", "env.inject",
		"env.exec", "env.push", "env.pull",
		"env.android.install", "env.android.install-bytes", "env.android.shell",
		"env.android.app.start", "env.android.app.stop", "env.android.uninstall",
		"env.android.package.sequence", "env.android.backup", "env.android.type-secret",
	} {
		c := byName[name]
		if c.Effects.Has(registry.ReadOnly) {
			t.Errorf("%s must NOT be ReadOnly, got %v", name, c.Effects)
		}
		if !c.Effects.Has(registry.OpenWorld) {
			t.Errorf("%s MUST be OpenWorld, got %v", name, c.Effects)
		}
	}
}

func TestAndroidDeviceExtraCapabilitiesAndSecretHandles(t *testing.T) {
	ctx := context.Background()
	dev := &fakeDevice{
		serial:   "emulator-5588",
		packages: map[string]envspec.PackageSnapshot{"com.demo.app": {Package: "com.demo.app", Installed: true, UID: 10042}},
	}
	mgr := newFakeManager()
	mgr.dev = dev
	mgr.redactFn = func(s string) string { return strings.ReplaceAll(s, "TOPSECRET", "[REDACTED]") }
	arts := newFakeArtifacts()
	reg := registry.New()
	defer reg.Close()
	if err := reg.Add(envcap.Capabilities(envcap.Deps{
		Manager:   mgr,
		Artifacts: arts,
		Owner:     func(context.Context) (envspec.Owner, error) { return envspec.Owner{ID: "lab:sec", Session: "sec"}, nil },
	})...); err != nil {
		t.Fatal(err)
	}
	v := reg.View(nil)

	// Provision an Android env.
	pRaw, err := v.Invoke(ctx, "env.provision", json.RawMessage(`{"profile":"android-play"}`))
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	var prov struct {
		Env string `json:"env"`
	}
	_ = json.Unmarshal(pRaw, &prov)

	// 1. env.android.device
	dRaw, err := v.Invoke(ctx, "env.android.device", json.RawMessage(`{"env":"`+prov.Env+`"}`))
	if err != nil || !strings.Contains(string(dRaw), `"emulator-5588"`) {
		t.Fatalf("device: %s err=%v", dRaw, err)
	}

	// 2. env.android.shell (redacted + root)
	dev.shellOut = "ok TOPSECRET done"
	sRaw, err := v.Invoke(ctx, "env.android.shell", json.RawMessage(`{"env":"`+prov.Env+`","cmd":"id","root":true}`))
	if err != nil {
		t.Fatalf("shell: %v", err)
	}
	if !dev.lastRoot || strings.Contains(string(sRaw), "TOPSECRET") || !strings.Contains(string(sRaw), "[REDACTED]") {
		t.Fatalf("expected root + redacted shell output, got root=%v out=%s", dev.lastRoot, sRaw)
	}

	// A command that never returns is stopped at its limit with an error
	// that says so, instead of holding the caller until the caller is killed.
	dev.shellHangs = true
	began := time.Now()
	_, err = v.Invoke(ctx, "env.android.shell", json.RawMessage(`{"env":"`+prov.Env+`","cmd":"am start -W -n x/.Y","timeout_seconds":1}`))
	if err == nil || !strings.Contains(err.Error(), "did not finish within 1 seconds") || time.Since(began) > 10*time.Second {
		t.Fatalf("a hung command should stop at its limit, got %v after %s", err, time.Since(began))
	}
	dev.shellHangs = false
	if _, err = v.Invoke(ctx, "env.android.shell", json.RawMessage(`{"env":"`+prov.Env+`","cmd":"id","timeout_seconds":901}`)); err == nil || !strings.Contains(err.Error(), "timeout_seconds") {
		t.Fatalf("a limit above the maximum should be refused, got %v", err)
	}

	// 3. app.start, app.stop, uninstall, install-bytes
	if _, err := v.Invoke(ctx, "env.android.app.start", json.RawMessage(`{"env":"`+prov.Env+`","package":"com.demo.app"}`)); err != nil {
		t.Fatalf("app.start: %v", err)
	}
	if _, err := v.Invoke(ctx, "env.android.app.stop", json.RawMessage(`{"env":"`+prov.Env+`","package":"com.demo.app"}`)); err != nil {
		t.Fatalf("app.stop: %v", err)
	}
	if _, err := v.Invoke(ctx, "env.android.uninstall", json.RawMessage(`{"env":"`+prov.Env+`","package":"com.demo.app"}`)); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	apkB64 := base64.StdEncoding.EncodeToString([]byte("PK\x03\x04fakeapk"))
	if _, err := v.Invoke(ctx, "env.android.install-bytes", json.RawMessage(`{"env":"`+prov.Env+`","apk_base64":"`+apkB64+`","replace":true}`)); err != nil {
		t.Fatalf("install-bytes: %v", err)
	}
	if dev.installed != "PK\x03\x04fakeapk" {
		t.Fatalf("expected installed apk bytes, got %q", dev.installed)
	}

	// An APK inside an artifact that holds several files is installed by its path.
	tree := arts.seed(map[string][]byte{"a/notes.txt": []byte("notes"), "components/0000/original.apk": []byte("PK\x03\x04inner")})
	if _, err := v.Invoke(ctx, "env.android.install", json.RawMessage(`{"env":"`+prov.Env+`","artifact":"`+tree+`","path":"components/0000/original.apk"}`)); err != nil {
		t.Fatalf("install by path: %v", err)
	}
	if dev.installed != "PK\x03\x04inner" {
		t.Fatalf("installed %q, not the file at the path", dev.installed)
	}
	if _, err := v.Invoke(ctx, "env.android.install", json.RawMessage(`{"env":"`+prov.Env+`","artifact":"`+tree+`","path":"components/0000/missing.apk"}`)); err == nil || !strings.Contains(err.Error(), "holds no file") {
		t.Fatalf("a path the artifact does not hold: %v", err)
	}

	// 4. package.snapshot & package.sequence
	seqIn, _ := json.Marshal(map[string]any{
		"env": prov.Env,
		"steps": []map[string]any{
			{"operation": "install", "package": "com.demo.app", "apk_base64": apkB64},
		},
		"action": map[string]any{
			"package":  "com.demo.app",
			"activity": ".ProbeActivity",
			"command":  map[string]any{"op": "ping"},
		},
	})
	if _, err := v.Invoke(ctx, "env.android.package.sequence", seqIn); err != nil {
		t.Fatalf("package.sequence: %v", err)
	}
	snapRaw, err := v.Invoke(ctx, "env.android.package.snapshot", json.RawMessage(`{"env":"`+prov.Env+`","package":"com.demo.app"}`))
	if err != nil || !strings.Contains(string(snapRaw), `"installed":true`) {
		t.Fatalf("package.snapshot: %s err=%v", snapRaw, err)
	}

	// 5. backup (normal and refused)
	dev.backupErr = envspec.ErrBackupRejected
	bRaw, err := v.Invoke(ctx, "env.android.backup", json.RawMessage(`{"env":"`+prov.Env+`","package":"com.demo.app"}`))
	if err != nil || !strings.Contains(string(bRaw), `"refused":"rejected"`) {
		t.Fatalf("backup refused: %s err=%v", bRaw, err)
	}

	// 6. env.inject & env.android.type-secret by handle
	if _, err := v.Invoke(ctx, "env.inject", json.RawMessage(`{"env":"`+prov.Env+`","handle":"demo-token","deliver":"env:API_KEY"}`)); err != nil {
		t.Fatalf("env.inject: %v", err)
	}
	if _, err := v.Invoke(ctx, "env.android.type-secret", json.RawMessage(`{"env":"`+prov.Env+`","handle":"demo-login","field":"password"}`)); err != nil {
		t.Fatalf("type-secret by handle: %v", err)
	}
	if len(mgr.injected) != 1 || len(mgr.typed) != 1 || mgr.typed[0] != "handle:demo-login/password" {
		t.Fatalf("unexpected cred calls: injected=%v typed=%v", mgr.injected, mgr.typed)
	}
}

func TestEnvLendAndResetLifecycle(t *testing.T) {
	ctx := context.Background()
	mgr := newFakeManager()
	currentOwner := envspec.Owner{ID: "lab:main", Session: "main"}
	reg := registry.New()
	defer reg.Close()
	if err := reg.Add(envcap.Capabilities(envcap.Deps{
		Manager:  mgr,
		Owner:    func(context.Context) (envspec.Owner, error) { return currentOwner, nil },
		StateDir: t.TempDir(),
	})...); err != nil {
		t.Fatal(err)
	}
	v := reg.View(nil)

	// Main lab provisions a keyed env.
	pRaw, err := v.Invoke(ctx, "env.provision", json.RawMessage(`{"profile":"linux-tools","key":"dev1"}`))
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	var prov struct {
		Env string `json:"env"`
	}
	_ = json.Unmarshal(pRaw, &prov)

	// Main lab lends it to trial1.
	lRaw, err := v.Invoke(ctx, "env.lend", json.RawMessage(`{"to":"trial1"}`))
	if err != nil || !strings.Contains(string(lRaw), prov.Env) {
		t.Fatalf("lend: %s err=%v", lRaw, err)
	}

	// Switch caller to trial1: keyed provision reuses lent env; env.release refuses to destroy it.
	currentOwner = envspec.Owner{ID: "lab:trial1", Session: "trial1"}
	reuseRaw, err := v.Invoke(ctx, "env.provision", json.RawMessage(`{"profile":"linux-tools","key":"dev1"}`))
	if err != nil || !strings.Contains(string(reuseRaw), `"lent_by":"main"`) {
		t.Fatalf("expected borrowed env reuse, got %s err=%v", reuseRaw, err)
	}
	relRaw, err := v.Invoke(ctx, "env.release", json.RawMessage(`{"env":"`+prov.Env+`"}`))
	if err != nil || !strings.Contains(string(relRaw), `"released":false`) {
		t.Fatalf("borrower release should keep borrowed env, got %s err=%v", relRaw, err)
	}

	// Borrower env.reset gives lent env back to main instead of destroying it!
	if _, err := v.Invoke(ctx, "env.reset", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("borrower reset: %v", err)
	}

	// Switch back to main: main holds the env again, and main's env.reset releases it.
	currentOwner = envspec.Owner{ID: "lab:main", Session: "main"}
	resetRaw, err := v.Invoke(ctx, "env.reset", json.RawMessage(`{}`))
	if err != nil || !strings.Contains(string(resetRaw), prov.Env) {
		t.Fatalf("main reset should release %s, got %s err=%v", prov.Env, resetRaw, err)
	}
}
