// Package environments is the one assembly and manager package: Open
// builds the host sampler, secret redactor, signal hub + recorder,
// rule engine and runtime adapters over a state directory, and
// Manager is the whole consumer-facing lifecycle surface. Everything
// below it (durable core, adapters, signal plumbing) is internal;
// records and the holder/service interfaces live in envspec.
//
// There is no legacy compatibility here: identities are craggy.*
// only, state directories are fresh, and foreign resources are never
// adopted.
package environments

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	osexec "os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/adapters/androidemu"
	"github.com/craggy-io/environment-services/internal/adapters/androidphys"
	"github.com/craggy-io/environment-services/internal/adapters/docker"
	"github.com/craggy-io/environment-services/internal/adapters/hostenv"
	"github.com/craggy-io/environment-services/internal/androiddev"
	"github.com/craggy-io/environment-services/internal/core"
	"github.com/craggy-io/environment-services/internal/hostmon"
	"github.com/craggy-io/environment-services/internal/redact"
	"github.com/craggy-io/environment-services/internal/rules"
	"github.com/craggy-io/environment-services/internal/signalcore"
)

// Config opens a Manager. Only Dir is required.
type Config struct {
	// Dir is the manager state directory (state DB, signal segments,
	// host workspaces). Use a fresh directory per manager
	// identity; never share one between managers.
	Dir string
	// ManagerID names this manager in runtime ownership labels.
	// Empty mints a fresh ID per Open; set it when resources must be
	// recognised as this manager's across restarts.
	ManagerID string
	// AndroidSDK is the Android SDK root. The Android adapters
	// (emulator and physical attach) register only when it is set.
	AndroidSDK string
	// FridaServerDir holds frida-server binaries for Android
	// environments; empty uses the manager's download cache.
	FridaServerDir string
	// FridaAutoDownload fetches a missing frida-server (matching the
	// host client version) when FridaServerDir does not have one.
	FridaAutoDownload bool
	// AVDHome is where emulator AVDs live; empty uses
	// <Dir>/android/avd. Set it to share prepared AVDs across
	// manager state directories.
	AVDHome string
	// HostSampler overrides host sampling (tests); nil samples the
	// real host once per second.
	HostSampler func() (envspec.HostSnapshot, error)
	// PoolLedgerDir is where the managers on this machine record what each
	// has reserved of the memory and processors they share: the host's, and
	// the Docker VM's. A request is let in only when it fits beside what
	// every one of them holds, and waits otherwise. Empty uses one place
	// for the machine, so managers in separate processes count each other,
	// unless HostSampler is set: a manager with an invented host keeps its
	// pools to itself.
	PoolLedgerDir string
	// Profiles are registered in addition to the stock profiles and the
	// user profiles bundle at <Dir>/profiles. They don't override either:
	// a Profiles name that is already defined is an Open error.
	Profiles []envspec.Profile
	// HostPaths are extra disk-free watch paths for the host sampler
	// (Dir is always watched).
	HostPaths []string
	// MutationPolicy gates autonomous repair/reap; nil allows all.
	MutationPolicy envspec.MutationPolicy
	// Credentials is the port to the application's credential store.
	// The manager keeps no credential: it leases through the port when a
	// spec asks for one, is handed a secret only to deliver it, and says
	// when an environment that held leases is gone. Nil: a spec with
	// Creds, and typing a secret, are unavailable.
	Credentials Credentials
	// VolumeDir keeps the records of the Docker volumes that hold mounted
	// artifacts (envspec.Spec.Mounts). Managers and processes that share it
	// share the volumes, so an artifact is copied once for all of them; every
	// one of them must be allowed to read the others' artifacts' bytes from
	// the Docker daemon. Empty uses <Dir>/volumes, which is this manager's
	// own: ShutdownDrain then removes its volumes too.
	VolumeDir string
	// VolumeLimit is the most disk, in bytes, unused volumes may take; the
	// least recently used go first. Zero means 20 GiB. A volume in use is
	// never removed.
	VolumeLimit int64
	// Logger receives assembly notes (adapter skipped, rule trigger
	// captures); nil discards.
	Logger *slog.Logger
	// EndLeftovers destroys at Open what an earlier run over the same
	// Dir left running: every environment it recorded as live, warm
	// or held, is released and destroyed (never pooled; an attached
	// device is disconnected), and every resource made over this Dir
	// (labelled with ManagerID, or in Dir's instance records) that has
	// no record is destroyed. Set it when nothing may outlive the
	// process that made it; never on a reopen whose environments are
	// still in use. Resources of other managers are never touched.
	EndLeftovers bool
}

// ShutdownMode selects what Close does with live environments.
type ShutdownMode int

const (
	// ShutdownDisconnect stops the manager and leaves resources
	// running for the next Open over the same Dir.
	ShutdownDisconnect ShutdownMode = iota
	// ShutdownDrain releases every live environment first, the idle
	// warm-pool ones included: created ones are destroyed, attached
	// ones disconnected (bounded by the Close context; unfinished
	// releases stay durable operations for the next Open).
	ShutdownDrain
)

// Filter selects environments for List. Zero fields match anything.
type Filter struct {
	Owner   string
	Session string
	Kind    envspec.Kind
	State   envspec.State
	Live    bool // only non-terminal
	Warm    bool // only those idle in a warm pool
}

// Driver describes one registered runtime adapter.
type Driver struct {
	Name    string
	Kinds   []envspec.Kind
	Version string
}

// ProvisionOption tunes one Provision call.
type ProvisionOption struct{ opt core.ProvisionOption }

// OnProgress reports provisioning progress (stage-scoped, throttled
// by the manager).
func OnProgress(fn func(envspec.Progress)) ProvisionOption {
	return ProvisionOption{opt: core.OnProgress(fn)}
}

// WithRequestKey makes the call idempotent under (owner, key):
// repeating it returns the existing operation's environment, and a
// different spec under the same key fails with envspec.ErrConflict.
// Equivalent to setting Spec.Key.
func WithRequestKey(key string) ProvisionOption {
	return ProvisionOption{opt: core.WithRequestKey(key)}
}

// MountSources reads one artifact Spec.Mounts names. It is asked only for an
// artifact that has no volume yet; every file entry must carry its digest.
type MountSources func(ctx context.Context, artifact string) (envspec.Source, error)

// WithMountSources supplies the artifacts a spec mounts. The library knows
// nothing of artifact access: the caller checks that the owner may read each
// one before it provisions, whether or not a volume already holds it.
func WithMountSources(sources MountSources) ProvisionOption {
	return ProvisionOption{opt: core.WithMountSources(adapter.MountSources(sources))}
}

func coreOpts(opts []ProvisionOption) []core.ProvisionOption {
	out := make([]core.ProvisionOption, 0, len(opts))
	for _, o := range opts {
		if o.opt != nil {
			out = append(out, o.opt)
		}
	}
	return out
}

// Manager owns environments, leases, admission and lifecycle events
// over one state directory. Safe for concurrent use. Exactly one
// Manager per Dir (enforced by a lock file).
type Manager struct {
	core      *core.Manager
	mon       *hostmon.Monitor
	redactor  *redact.Redactor
	hub       *signalcore.Hub
	rec       *signalcore.Recorder
	rules     *rules.Engine
	cancelMon context.CancelFunc
	// ownVolumes is set when no other manager shares the artifact volumes.
	ownVolumes *docker.Adapter

	closeOnce sync.Once
	closeErr  error
}

var _ envspec.ServiceProvider = (*Manager)(nil)

// Open assembles and opens a Manager: host sampler, redactor, signal
// hub + recorder, rule engine, then adapters — host always; docker
// when the docker binary (or DOCKER_HOST) is present and the backend
// answers; Android only when Config.AndroidSDK is set. Adapters that
// are absent are skipped with a log note, never an error: profiles
// for a missing kind report not-ready through ProfileStatus.
func Open(ctx context.Context, cfg Config) (*Manager, error) {
	if cfg.Dir == "" {
		return nil, fmt.Errorf("%w: Config.Dir is required", envspec.ErrInvalid)
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(discardWriter{}, nil))
	}
	managerID := cfg.ManagerID
	if managerID == "" {
		managerID = envspec.NewID("mgr_")
	}
	if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
		return nil, err
	}

	paths := append([]string{cfg.Dir}, cfg.HostPaths...)
	mon := hostmon.New(hostmon.Config{Paths: paths, Sampler: cfg.HostSampler})
	monCtx, cancelMon := context.WithCancel(context.Background())
	mon.Start(monCtx)

	redactor := redact.New()

	rec := signalcore.NewRecorder(signalcore.RecorderConfig{Dir: filepath.Join(cfg.Dir, "signals")})
	hub := signalcore.NewHub(signalcore.WithRecorder(rec), signalcore.WithRedactor(redactor))

	m := &Manager{mon: mon, redactor: redactor, hub: hub, rec: rec, cancelMon: cancelMon}
	m.rules = rules.NewEngine(hub, rec,
		rules.WithTriggerSink(m.triggerSink(log)),
		rules.WithLookups(rules.Lookups{EnvInfo: m.ruleEnvInfo, HostSnapshot: m.ruleHostSnapshot}))

	adapters := []adapter.Adapter{hostenv.Default(cfg.Dir, "")}
	if dd, ok := dockerAdapter(ctx, managerID, mon, log); ok {
		dir := cfg.VolumeDir
		if dir == "" {
			dir = filepath.Join(cfg.Dir, "volumes")
			m.ownVolumes = dd
		}
		if err := dd.UseVolumes(dir, cfg.VolumeLimit); err != nil {
			hub.Close()
			cancelMon()
			return nil, fmt.Errorf("artifact volumes: %w", err)
		}
		adapters = append(adapters, dd)
	}
	if cfg.AndroidSDK != "" {
		emu := androidemu.New(cfg.Dir)
		emu.SDK = cfg.AndroidSDK
		emu.AVDHome = cfg.AVDHome
		emu.FridaServer = &androiddev.FridaServer{ServerDir: cfg.FridaServerDir, StateDir: cfg.Dir, AutoDownload: cfg.FridaAutoDownload}
		emu.CaptureFn = m.captureBeforeRepair
		phys := androidphys.New()
		phys.FridaServer = emu.FridaServer
		phys.CaptureFn = m.captureBeforeRepair
		adapters = append(adapters, emu, phys)
	} else {
		log.Debug("android adapters skipped: Config.AndroidSDK not set")
	}

	cm, err := core.Open(ctx, core.Config{
		Dir: cfg.Dir, ManagerID: managerID, Adapters: adapters,
		Host: mon, Credentials: cfg.Credentials, Redactor: redactor, Signals: hub,
		Profiles: cfg.Profiles, MutationPolicy: cfg.MutationPolicy,
		EndLeftovers: cfg.EndLeftovers,
		SharedPools:  sharedPools(cfg),
	})
	if err != nil {
		hub.Close()
		cancelMon()
		return nil, err
	}
	m.core = cm
	return m, nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// DropVolumes removes the artifact volumes kept for dir, a VolumeDir (or a
// deleted manager's <Dir>/volumes) that nothing will use again. A volume that a
// container still refers to stays. A folder that is missing or empty never
// had a volume, and needs no Docker.
func DropVolumes(ctx context.Context, dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(entries) == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	dd, err := docker.New("")
	if err != nil {
		return err
	}
	if err := dd.UseVolumes(dir, 0); err != nil {
		return err
	}
	return dd.DropVolumes(ctx)
}

// sharedPools names the machine's ledger for each pool. Docker daemons are
// told apart by DOCKER_HOST: two of them are two pools.
func sharedPools(cfg Config) map[envspec.Pool]string {
	dir := cfg.PoolLedgerDir
	if dir == "" {
		if cfg.HostSampler != nil {
			return nil
		}
		dir = filepath.Join(os.TempDir(), "craggy-environments", "pools")
	}
	daemon := "docker"
	if host := os.Getenv("DOCKER_HOST"); host != "" {
		sum := sha256.Sum256([]byte(host))
		daemon += "-" + hex.EncodeToString(sum[:6])
	}
	return map[envspec.Pool]string{
		envspec.PoolHost:   filepath.Join(dir, "host"),
		envspec.PoolDocker: filepath.Join(dir, daemon),
	}
}

// dockerAdapter registers the docker adapter when a client is
// plausibly configured (docker binary on PATH or DOCKER_HOST set),
// whether or not the backend answers right now: a stopped Docker
// stays startable later via EnsureProfileBackend/provision. The
// runtime is never started here; the ping only seeds capacity.
func dockerAdapter(ctx context.Context, managerID string, mon *hostmon.Monitor, log *slog.Logger) (*docker.Adapter, bool) {
	if os.Getenv("DOCKER_HOST") == "" {
		if _, err := osexec.LookPath("docker"); err != nil {
			log.Debug("docker adapter skipped: docker binary not on PATH and DOCKER_HOST unset")
			return nil, false
		}
	}
	dd, err := docker.New(managerID)
	if err != nil {
		log.Debug("docker adapter skipped: client init failed", "err", err)
		return nil, false
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := dd.Check(pingCtx); err != nil {
		log.Debug("docker backend not answering at open; registered for start-on-need", "err", err)
		return dd, true
	}
	if memMB, cpus, err := dd.Capacity(pingCtx); err == nil {
		mon.SetDockerCapacity(memMB, cpus)
	}
	return dd, true
}

// triggerSink persists rule triggers as captures: a trigger with a
// capture window pins that range in the recorder and reports its ID.
func (m *Manager) triggerSink(log *slog.Logger) rules.TriggerSink {
	return func(t rules.Trigger) (string, error) {
		log.Debug("rule triggered", "rule", t.Rule, "kind", t.Kind)
		if t.Capture == nil {
			return "", nil
		}
		sel := envspec.Selector{Streams: t.Capture.Streams, Sources: t.Capture.Sources}
		cap, err := m.rec.Capture(sel, t.Time.Add(-t.Capture.Before), t.Time.Add(t.Capture.After))
		if err != nil {
			return "", err
		}
		return cap.ID(), nil
	}
}

// captureBeforeRepair pins the recent signal range of a failing
// Android env so repair never destroys the evidence of the failure.
func (m *Manager) captureBeforeRepair(envID string, f androiddev.FailureInfo) string {
	now := time.Now()
	cap, err := m.rec.Capture(envspec.Selector{Sources: []string{envID}}, now.Add(-2*time.Minute), now)
	if err != nil {
		return ""
	}
	return cap.ID()
}

func (m *Manager) ruleEnvInfo(id string) (map[string]any, bool) {
	if m.core == nil {
		return nil, false
	}
	info, err := m.core.Info(id)
	if err != nil {
		return nil, false
	}
	return toMap(info), true
}

func (m *Manager) ruleHostSnapshot() map[string]any {
	s, ok := m.mon.Latest()
	if !ok {
		return map[string]any{}
	}
	return toMap(s)
}

// toMap flattens a record to the map shape rule lookups expose.
func toMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return out
}
