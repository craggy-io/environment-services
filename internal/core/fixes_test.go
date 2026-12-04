package core

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/envtestfake"
	"github.com/craggy-io/environment-services/internal/hostmon"
	"github.com/craggy-io/environment-services/internal/store"
	"github.com/craggy-io/environment-services/internal/xfer"
)

func TestAdmissionNoDoubleCountAndZeroFreeRejects(t *testing.T) {
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Host)
	var freeMB atomic.Int64
	freeMB.Store(12000) // total=16000, reserve=25% (4000) -> budget=12000, free above reserve=8000
	mon := hostmon.New(hostmon.Config{
		ReservePct: 0.25, ReserveCPUs: 2,
		Sampler: func() (envspec.HostSnapshot, error) {
			return envspec.HostSnapshot{
				Time: time.Now(), CPUs: 16, CPUPercent: 10,
				MemTotalMB: 16000, MemFreeMB: freeMB.Load(), MemUsedPct: 25,
			}, nil
		},
	})
	if err := mon.Sample(); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t.TempDir(), created)
	cfg.Host = mon
	cfg.Profiles = []envspec.Profile{{
		Name: "host-big", Kind: envspec.Host,
		Resources: envspec.Resources{CPUs: 1, MemoryMB: 5000},
		TTL:       time.Hour,
	}}
	m := openMgr(t, cfg)

	// First 5000 MiB env becomes present. Measured FreeMB above reserve is still
	// 8000 MiB (reflecting live host RAM). A second 5000 MiB env must fit
	// (total budget 12000 - 5000 = 7000 >= 5000, and measured free 8000 - 0 acquiring >= 5000).
	h1, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "host-big"}, NoWait())
	if err != nil {
		t.Fatalf("first provision: %v", err)
	}
	h2, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "host-big"}, NoWait())
	if err != nil {
		t.Fatalf("second provision falsely double-counted present RAM: %v", err)
	}
	_ = m.Release(context.Background(), h1.EnvID)
	_ = m.Release(context.Background(), h2.EnvID)

	// Host exhausted: MemFreeMB <= reserve -> FreeMB == 0. Must NOT bypass free check.
	freeMB.Store(2000)
	_ = mon.Sample()
	if _, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "host-big"}, NoWait()); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("provision on 0 FreeMB host: err=%v, want ErrNoCapacity", err)
	}
}

type coldStartAdapter struct {
	*envtestfake.Created
	started atomic.Bool
	starts  atomic.Int32
}

func (c *coldStartAdapter) Check(ctx context.Context) error {
	if !c.started.Load() {
		return errors.New("daemon stopped")
	}
	return nil
}

func (c *coldStartAdapter) StartBackend(ctx context.Context, progress func(envspec.Progress)) error {
	c.starts.Add(1)
	c.started.Store(true)
	return nil
}

func (c *coldStartAdapter) Capacity(ctx context.Context) (int64, int, error) {
	if !c.started.Load() {
		return 0, 0, errors.New("daemon stopped")
	}
	return 8192, 8, nil
}

func TestDockerColdStartRunsBeforeAdmission(t *testing.T) {
	world := envtestfake.NewWorld()
	ad := &coldStartAdapter{Created: envtestfake.NewCreated(world, envspec.Container)}
	mon := hostmon.New(hostmon.Config{
		Sampler: func() (envspec.HostSnapshot, error) {
			return envspec.HostSnapshot{Time: time.Now(), CPUs: 8, MemTotalMB: 16384, MemFreeMB: 12000}, nil
		},
	})
	_ = mon.Sample()
	// Docker capacity is initially 0 (backend stopped at boot).
	cfg := testConfig(t.TempDir(), ad)
	cfg.Host = mon
	m := openMgr(t, cfg)

	h, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake"}, NoWait())
	if err != nil {
		t.Fatalf("cold-start provision failed: %v", err)
	}
	if ad.starts.Load() != 1 {
		t.Fatalf("StartBackend calls = %d, want 1", ad.starts.Load())
	}
	_ = m.Release(context.Background(), h.EnvID)
}

func TestQuotasBeforeWarmClaimAndWarmEligibility(t *testing.T) {
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	cfg := testConfigWarm(t.TempDir(), created)
	cfg.Quotas = []Quota{{OwnerGlob: "agent:*", MaxContainers: 1}}
	m := openMgr(t, cfg)

	eventually(t, "warm env ready", func() bool {
		rows, _ := m.store.ListLiveEnvs()
		for _, e := range rows {
			if e.Warm && e.Phase == envspec.StatePresent {
				return true
			}
		}
		return false
	})

	// Claim warm env with custom TTL (must persist caller's TTL onto env.Spec).
	h1, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake-warm", TTL: 2 * time.Minute})
	if err != nil {
		t.Fatalf("first provision: %v", err)
	}
	row, _ := m.store.GetEnv(h1.EnvID)
	if row.Spec.TTL != 2*time.Minute {
		t.Fatalf("warm claim spec TTL = %s, want 2m", row.Spec.TTL)
	}

	// Wait for warm pool to top up, then verify quota blocks 2nd provision even with warm env available.
	eventually(t, "warm pool topped up", func() bool {
		rows, _ := m.store.ListLiveEnvs()
		for _, e := range rows {
			if e.Warm && e.Phase == envspec.StatePresent {
				return true
			}
		}
		return false
	})
	if _, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake-warm"}); !errors.Is(err, ErrQuota) {
		t.Fatalf("quota bypassed by warm claim: err=%v, want ErrQuota", err)
	}

	// warmEligible rejects overrides on Network, PublishedTCPPort, DiskMB, Labels, Params, Image.
	p := envspec.Profile{
		Name: "p", Kind: envspec.Container,
		Build:         &envspec.Build{Context: fstest.MapFS{"Dockerfile": {Data: []byte("FROM alpine:3.19\n")}}},
		Resources:     envspec.Resources{CPUs: 1, MemoryMB: 512, DiskMB: 1024},
		Network:       envspec.NetworkNone,
		AllowNetworks: []envspec.Network{envspec.NetworkNone, envspec.NetworkEgress},
		AllowImages:   []string{"*"},
		TTL:           time.Hour,
	}
	def, _ := mergeSpec(p, envspec.Spec{Profile: "p"})
	if !warmEligible(def, p) {
		t.Fatal("default merged spec should be warmEligible")
	}
	ttlOnly := def
	ttlOnly.TTL = 5 * time.Minute
	if !warmEligible(ttlOnly, p) {
		t.Fatal("TTL-only override should be warmEligible")
	}
	for name, mutate := range map[string]func(*envspec.Spec){
		"image override on Build": func(s *envspec.Spec) { s.Image = "alpine:3.19" },
		"network override":        func(s *envspec.Spec) { s.Network = envspec.NetworkEgress },
		"published port":          func(s *envspec.Spec) { s.PublishedTCPPort = 8080 },
		"disk override":           func(s *envspec.Spec) { s.Resources.DiskMB = 2048 },
		"labels override":         func(s *envspec.Spec) { s.Labels = map[string]string{"a": "b"} },
		"params override":         func(s *envspec.Spec) { s.Params = map[string]string{"k": "v"} },
	} {
		s := def
		mutate(&s)
		if warmEligible(s, p) {
			t.Errorf("%s should not be warmEligible", name)
		}
	}
}

func TestWarmPoolCapAndEvictionOnCapacity(t *testing.T) {
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	mon := hostmon.New(hostmon.Config{
		Sampler: func() (envspec.HostSnapshot, error) {
			return envspec.HostSnapshot{Time: time.Now(), CPUs: 8, MemTotalMB: 16384, MemFreeMB: 12000}, nil
		},
	})
	_ = mon.Sample()
	mon.SetDockerCapacity(1024, 4) // room for 2x 512 MiB envs

	cfg := testConfig(t.TempDir(), created)
	cfg.Host = mon
	m := openMgr(t, cfg)

	// Provision two fake-reuse envs (Reuse: true, Warm: 0 -> cap 1), release both.
	h1, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake-reuse"})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake-reuse"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Release(context.Background(), h1.EnvID); err != nil {
		t.Fatal(err)
	}
	if err := m.Release(context.Background(), h2.EnvID); err != nil {
		t.Fatal(err)
	}
	// Cap is 1: first returned to warm pool, second was destroyed.
	warmCount := 0
	rows, _ := m.store.ListLiveEnvs()
	for _, r := range rows {
		if r.Warm {
			warmCount++
		}
	}
	if warmCount != 1 {
		t.Fatalf("warm envs after releasing 2 reuse envs = %d, want 1", warmCount)
	}

	// Now request a 1024 MiB non-warm-eligible env: pool has 1024 MiB total with 512 MiB held
	// by the idle warm env. Provision must evict the idle warm env and succeed!
	h3, err := m.Provision(context.Background(), ownerA, envspec.Spec{
		Profile:   "fake",
		Resources: envspec.Resources{CPUs: 1, MemoryMB: 1024},
	}, NoWait())
	if err != nil {
		t.Fatalf("provision did not evict idle warm env to free capacity: %v", err)
	}
	_ = m.Release(context.Background(), h3.EnvID)
}

func TestDeadWarmClaimFallsBackToNormalProvision(t *testing.T) {
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	cfg := testConfigWarm(t.TempDir(), created)
	cfg.HealthInterval = time.Hour // avoid racing presence probe with envtestfake.World.Vanish
	m := openMgr(t, cfg)

	var warmID string
	eventually(t, "warm env ready", func() bool {
		rows, _ := m.store.ListLiveEnvs()
		for _, e := range rows {
			if e.Warm && e.Phase == envspec.StatePresent {
				warmID = e.ID
				return true
			}
		}
		return false
	})
	// Kill the warm resource externally before claim.
	world.Vanish(adapter.NameFor(warmID))

	h, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake-warm", Key: "fallback-key"})
	if err != nil {
		t.Fatalf("provision with dead warm env should fall back cleanly: %v", err)
	}
	if h.EnvID == warmID {
		t.Fatal("returned the vanished warm env ID")
	}
	if _, _, code, err := h.Exec(context.Background(), envspec.Cmd{Argv: []string{"true"}}); err != nil || code != 0 {
		t.Fatalf("fallback env exec failed: code=%d err=%v", code, err)
	}
}

func TestFailedAcquireNotReturnedToWarmPool(t *testing.T) {
	world := envtestfake.NewWorld()
	creds := newFakeCreds()
	creds.refuse = fmt.Errorf("%w: refused", ErrCredentialDenied)
	created := envtestfake.NewCreated(world, envspec.Container)
	m := openMgr(t, credsConfig(t.TempDir(), creds, created))

	_, err := m.Provision(inCall(), ownerA, envspec.Spec{
		Profile: "fake-reuse",
		Creds:   []envspec.CredRequest{{Cred: "cred_key", Deliver: "env:TOK"}},
	})
	if err == nil {
		t.Fatal("expected provision to fail on refused cred")
	}
	// Failed acquire must be destroyed, NEVER pooled into the warm pool.
	rows, _ := m.store.ListLiveEnvs()
	for _, r := range rows {
		if r.Warm {
			t.Fatalf("failed acquire was pooled into warm pool: %+v", r)
		}
	}
	if world.Count() != 0 {
		t.Fatalf("world count = %d, want 0", world.Count())
	}
}

type buildOverrideAdapter struct {
	*envtestfake.Created
	builds   atomic.Int32
	lastSpec envspec.Spec
	mu       sync.Mutex
	gate     chan struct{}
}

func (b *buildOverrideAdapter) ImageExists(ctx context.Context, ref string) (string, bool, error) {
	return "", false, nil
}

func (b *buildOverrideAdapter) EnsureImage(ctx context.Context, p envspec.Profile, digest string, progress func(envspec.Progress)) (string, string, error) {
	if p.Name != "built" {
		return ImageTagFor(p.Name, digest), "sha256:stock", nil
	}
	b.builds.Add(1)
	if b.gate != nil {
		select {
		case <-b.gate:
		case <-ctx.Done():
			return "", "", ctx.Err()
		}
	}
	return ImageTagFor(p.Name, digest), "sha256:built", nil
}

func (b *buildOverrideAdapter) Create(ctx context.Context, oc adapter.OpContext, spec envspec.Spec, progress func(envspec.Progress)) (adapter.Instance, error) {
	b.mu.Lock()
	b.lastSpec = spec
	b.mu.Unlock()
	return b.Created.Create(ctx, oc, spec, progress)
}

func TestBuildProfileImageOverrideAndSingleflight(t *testing.T) {
	world := envtestfake.NewWorld()
	gate := make(chan struct{})
	ad := &buildOverrideAdapter{Created: envtestfake.NewCreated(world, envspec.Container), gate: gate}
	cfg := testConfig(t.TempDir(), ad)
	cfg.Profiles = []envspec.Profile{{
		Name:        "built",
		Kind:        envspec.Container,
		Build:       &envspec.Build{Context: fstest.MapFS{"Dockerfile": {Data: []byte("FROM alpine:3.19\n")}}},
		Resources:   envspec.Resources{CPUs: 1, MemoryMB: 512},
		AllowImages: []string{"*"},
		TTL:         time.Hour,
	}}
	m := openMgr(t, cfg)

	// Explicit Image override on a Build profile must not trigger EnsureImage or be clobbered.
	h, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "built", Image: "alpine:custom"})
	if err != nil {
		t.Fatal(err)
	}
	ad.mu.Lock()
	gotImg := ad.lastSpec.Image
	ad.mu.Unlock()
	if gotImg != "alpine:custom" || ad.builds.Load() != 0 {
		t.Fatalf("got image=%q builds=%d, want alpine:custom / 0", gotImg, ad.builds.Load())
	}
	_ = m.Release(context.Background(), h.EnvID)

	// Concurrent ensureProfileImage calls deduplicate via singleflight.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = m.ensureProfileImage(context.Background(), "built", nil)
		}(i)
	}
	eventually(t, "single build started", func() bool { return ad.builds.Load() == 1 })
	close(gate)
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("caller %d err: %v", i, e)
		}
	}
	if ad.builds.Load() != 1 {
		t.Fatalf("EnsureImage called %d times, want 1 (singleflight)", ad.builds.Load())
	}
}

func TestMergeSpecRejectsNegativeValues(t *testing.T) {
	p := testProfiles[0]
	for name, spec := range map[string]envspec.Spec{
		"negative cpus": {Profile: p.Name, Resources: envspec.Resources{CPUs: -1}},
		"negative mem":  {Profile: p.Name, Resources: envspec.Resources{MemoryMB: -128}},
		"negative disk": {Profile: p.Name, Resources: envspec.Resources{DiskMB: -10}},
		"negative ttl":  {Profile: p.Name, TTL: -time.Second},
	} {
		if _, err := mergeSpec(p, spec); !errors.Is(err, envspec.ErrInvalid) {
			t.Errorf("%s: err=%v, want ErrInvalid", name, err)
		}
	}
}

func TestTailBufferAndDeltaPushSingleTar(t *testing.T) {
	// Ring buffer unit test.
	tb := tailBuffer{cap: 8}
	_, _ = tb.Write([]byte("01234"))
	_, _ = tb.Write([]byte("56789"))
	_, _ = tb.Write([]byte("abc"))
	if got := string(tb.Bytes()); got != "56789abc" {
		t.Fatalf("tailBuffer = %q, want 56789abc", got)
	}
	_, _ = tb.Write([]byte("0123456789XYZ"))
	if got := string(tb.Bytes()); got != "56789XYZ" {
		t.Fatalf("tailBuffer oversize write = %q, want 56789XYZ", got)
	}

	// deltaPush Mirror: true writes .craggy-delete inside the single tar stream.
	var captured []byte
	tr := &captureTransferrer{
		man: []envspec.Entry{
			{Path: "keep.txt", Mode: 0o100644, Size: 1, Digest: mustDigest("a")},
			{Path: "old.txt", Mode: 0o100644, Size: 1, Digest: mustDigest("b")},
		},
		onPut: func(r io.Reader) error {
			var err error
			captured, err = io.ReadAll(r)
			return err
		},
	}
	r := newRuntime("env_t", 1, tr, nil)
	e := store.Env{ID: "env_t", Generation: 1}
	m := &Manager{}
	src := envspec.MemSource(map[string][]byte{"keep.txt": []byte("a"), "new.txt": []byte("c")})
	_, err, handled := m.deltaPush(context.Background(), e, r, tr, src, "/work", xfer.Options{Delta: true, Mirror: true})
	if err != nil || !handled {
		t.Fatalf("deltaPush: handled=%v err=%v", handled, err)
	}
	// Must parse cleanly as ONE tar stream containing both new.txt and .craggy-delete.
	seen := map[string]string{}
	tarR := tar.NewReader(bytes.NewReader(captured))
	for {
		hdr, err := tarR.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar read error: %v", err)
		}
		b, _ := io.ReadAll(tarR)
		seen[hdr.Name] = string(b)
	}
	if seen["new.txt"] != "c" || strings.TrimSpace(seen[xfer.DeleteListName]) != "old.txt" {
		t.Fatalf("deltaPush tar entries = %v", seen)
	}
}

func mustDigest(s string) string {
	d, _, _ := xfer.DigestOf(strings.NewReader(s))
	return d
}

type captureTransferrer struct {
	man   []envspec.Entry
	onPut func(io.Reader) error
}

func (c *captureTransferrer) Ref() adapter.Ref { return adapter.Ref{EnvID: "env_t"} }
func (c *captureTransferrer) Dispose(context.Context, adapter.OpContext, adapter.Disposition) error {
	return nil
}
func (c *captureTransferrer) PutArchive(ctx context.Context, oc adapter.OpContext, dst string, r io.Reader) error {
	return c.onPut(r)
}
func (c *captureTransferrer) GetArchive(context.Context, adapter.OpContext, string) (io.ReadCloser, error) {
	return nil, adapter.ErrUnsupported
}
func (c *captureTransferrer) Manifest(context.Context, adapter.OpContext, string) ([]envspec.Entry, error) {
	return c.man, nil
}

func TestCredsInvalidBase64AndMultiFieldRehydrate(t *testing.T) {
	// Invalid base64 returns error instead of silently dropping field.
	bad := HeldCredential{
		CredentialLease: CredentialLease{Cred: "cred_bad"},
		Secret:          map[string]string{"bin": "not!!valid!!base64"},
		Base64:          []string{"bin"},
	}
	if _, err := bad.plain(); !errors.Is(err, envspec.ErrInvalid) {
		t.Fatalf("invalid base64 plain() err = %v, want ErrInvalid", err)
	}

	// Rehydration delivers multiple CredRequests referencing different fields of the SAME cred.
	dir := t.TempDir()
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	creds := newFakeCreds()
	m1 := openMgr(t, credsConfig(dir, creds, created))
	h, err := m1.Provision(inCall(), ownerA, envspec.Spec{Profile: "fake", Creds: []envspec.CredRequest{
		{Cred: "cred_store", Deliver: "file:/keys/release.jks", Field: "keystore"},
		{Cred: "cred_store", Deliver: "env:STORE_PASSWORD", Field: "store_password"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	m1.simulateCrash()

	m2 := openMgr(t, credsConfig(dir, creds, created))
	if err := m2.SyncCredentials(inCall()); err != nil {
		t.Fatal(err)
	}
	r := m2.refreshRuntimeEnv(h.EnvID)
	r.mu.Lock()
	gotPW := r.credEnv["STORE_PASSWORD"]
	r.mu.Unlock()
	if gotPW != "store-pw-91" {
		t.Fatalf("rehydrated second field STORE_PASSWORD = %q, want store-pw-91", gotPW)
	}
}

func TestRedactorForgetDeferredUntilReleaseCompletes(t *testing.T) {
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	creds := newFakeCreds()
	m := openMgr(t, credsConfig(t.TempDir(), creds, created))
	h, err := m.Provision(inCall(), ownerA, envspec.Spec{Profile: "fake", Creds: []envspec.CredRequest{
		{Cred: "cred_key", Deliver: "env:API_TOKEN"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// Make Dispose fail so Release does NOT complete yet.
	created.Script.Set(func(s *envtestfake.Script) { s.DestroyErr = errors.New("busy") })
	if err := m.Release(inCall(), h.EnvID); err == nil {
		t.Fatal("expected Release failure")
	}
	// Secret MUST still be redacted until release completes!
	if got := m.redact("leaked " + testSecret); strings.Contains(got, testSecret) {
		t.Fatalf("redactor forgot secret before release completed: %q", got)
	}
	created.Script.Set(func(s *envtestfake.Script) { s.DestroyErr = nil })
	if err := m.Release(inCall(), h.EnvID); err != nil {
		t.Fatal(err)
	}
	if got := m.redact(testSecret); got != testSecret {
		t.Fatalf("redactor kept secret after release completed: %q", got)
	}
}

func TestCheckHandleRejectsAcquiringAndReleasing(t *testing.T) {
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	m := openMgr(t, testConfig(t.TempDir(), created))
	h, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	// Make destroy fail so env stays in StateReleasing with DesiredReleased.
	created.Script.Set(func(s *envtestfake.Script) { s.DestroyErr = errors.New("stuck") })
	_ = m.Release(context.Background(), h.EnvID)

	if _, _, _, err := h.Exec(context.Background(), envspec.Cmd{Argv: []string{"true"}}); !errors.Is(err, ErrStaleHandle) {
		t.Fatalf("Exec on releasing env = %v, want ErrStaleHandle", err)
	}
	// Retrying Release via Handle still succeeds once destroy recovers.
	created.Script.Set(func(s *envtestfake.Script) { s.DestroyErr = nil })
	if err := h.Release(context.Background()); err != nil {
		t.Fatalf("retry h.Release on releasing env failed: %v", err)
	}
}

func TestServiceDrainRetryAndCleanup(t *testing.T) {
	world := envtestfake.NewWorld()
	f := newServiceFixture(world)
	m := openMgr(t, testConfig(t.TempDir(), f.driver))
	r := svcRequest()
	r.Service.IdleTimeout = 50 * time.Millisecond
	a := acquireSvc(t, m, ownerA, r)
	oldID := a.ServiceInfo().ID
	_ = a.Release(context.Background())

	eventually(t, "idle service cleaned from m.services", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.services) == 0
	})

	// Acquiring again produces a fresh generation cleanly.
	b := acquireSvc(t, m, ownerA, r)
	if b.ServiceInfo().ID == oldID {
		t.Fatal("reused cleaned-up service ID")
	}
}

func TestCloseScopeContinuesPastFirstReleaseError(t *testing.T) {
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	m := openMgr(t, testConfig(t.TempDir(), created))
	owner := envspec.Owner{ID: "agent:test", Session: "sess-multi"}
	h1, err := m.Provision(context.Background(), owner, envspec.Spec{Profile: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := m.Provision(context.Background(), owner, envspec.Spec{Profile: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	// Fail only the first destroy; CloseSession must still release h2 and return joined error.
	created.Script.Set(func(s *envtestfake.Script) { s.FailDestroyTimes = 1 })
	err = m.CloseSession(context.Background(), "sess-multi")
	if err == nil {
		t.Fatal("expected CloseSession to report first release error")
	}
	e1, _ := m.store.GetEnv(h1.EnvID)
	e2, _ := m.store.GetEnv(h2.EnvID)
	if e2.Phase != envspec.StateReleased {
		t.Fatalf("second env was not released when first failed: e1=%s e2=%s", e1.Phase, e2.Phase)
	}
}
