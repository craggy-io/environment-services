package docker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/core"
	"github.com/craggy-io/environment-services/internal/xfer"
)

// tree is an artifact whose entries carry digests, as a store's do.
type tree struct {
	entries []envspec.Entry
	files   map[string][]byte
}

func newTree(t *testing.T, files map[string]string) *tree {
	t.Helper()
	tr := &tree{files: map[string][]byte{}}
	for p, body := range files {
		tr.files[p] = []byte(body)
	}
	var err error
	if tr.entries, err = xfer.Manifest(context.Background(), envspec.MemSource(tr.files)); err != nil {
		t.Fatal(err)
	}
	return tr
}

func (tr *tree) Entries(context.Context) iter.Seq2[envspec.Entry, error] {
	return func(yield func(envspec.Entry, error) bool) {
		for _, e := range tr.entries {
			if !yield(e, nil) {
				return
			}
		}
	}
}

func (tr *tree) Open(_ context.Context, e envspec.Entry) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(tr.files[e.Path])), nil
}

// store serves trees by artifact ID and counts the reads.
type store struct {
	trees map[string]*tree
	reads atomic.Int32
}

func (s *store) source(_ context.Context, id string) (envspec.Source, error) {
	s.reads.Add(1)
	tr, ok := s.trees[id]
	if !ok {
		return nil, envspec.ErrNotFound
	}
	return tr, nil
}

func volumeAdapter(t *testing.T, f *fakeEngine, dir string, limit int64) *Adapter {
	t.Helper()
	a := &Adapter{cli: f, ManagerID: "mgr-1"}
	if err := a.UseVolumes(dir, limit); err != nil {
		t.Fatal(err)
	}
	return a
}

func mountSpec(artifacts ...string) envspec.Spec {
	s := envspec.Spec{Kind: envspec.Container, Profile: "tiny", Image: "busybox:latest"}
	for _, a := range artifacts {
		s.Mounts = append(s.Mounts, envspec.Mount{Artifact: a, Path: "/work/in/" + a})
	}
	return s
}

func createMounted(a *Adapter, s *store, env string, artifacts ...string) (*Instance, error) {
	var src adapter.MountSources
	if s != nil {
		src = s.source
	}
	inst, err := a.CreateMounted(context.Background(), adapter.OpContext{EnvID: env}, mountSpec(artifacts...), src, nil)
	if err != nil {
		return nil, err
	}
	return inst.(*Instance), nil
}

func dispose(t *testing.T, i *Instance) {
	t.Helper()
	if err := i.Dispose(context.Background(), adapter.OpContext{}, adapter.Destroy); err != nil {
		t.Fatal(err)
	}
}

func (f *fakeEngine) volumeOf(artifact string) (string, *fakeVolume) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name, v := range f.volumes {
		if v.labels[LabelVolumeArtifact] == artifact {
			return name, v
		}
	}
	return "", nil
}

func TestVolumeFilledOnceAndMountedReadOnly(t *testing.T) {
	f, s := newFakeEngine(), &store{trees: map[string]*tree{
		"a": newTree(t, map[string]string{"src/A.java": "class A", "run.sh": "x"}),
		"b": newTree(t, map[string]string{"B.java": "class B"}),
	}}
	s.trees["a"].entries[0].Mode = 0o100700 // run.sh: only its owner may read it
	dir := t.TempDir()
	a := volumeAdapter(t, f, dir, 0)
	i1, err := createMounted(a, s, "env_1", "a")
	if err != nil {
		t.Fatal(err)
	}
	name, vol := f.volumeOf("a")
	if string(vol.files["src/A.java"]) != "class A" || vol.modes["run.sh"]&0o777 != 0o755 || vol.modes["src/A.java"]&0o777 != 0o644 {
		t.Fatalf("volume = %q modes %v", vol.files, vol.modes)
	}
	mounts := f.containers[i1.id].hostCfg.Mounts
	if len(mounts) != 1 || !mounts[0].ReadOnly || mounts[0].Source != name || mounts[0].Target != "/work/in/a" || !mounts[0].VolumeOptions.NoCopy {
		t.Fatalf("mounts = %+v", mounts)
	}
	if len(f.containers) != 1 {
		t.Fatalf("the fill container was left: %d containers", len(f.containers))
	}
	// Another manager over the same directory reuses it without the source,
	// and gets only what it asked for.
	other := volumeAdapter(t, f, dir, 0)
	i2, err := createMounted(other, nil, "env_2", "a")
	if err != nil || s.reads.Load() != 1 {
		t.Fatalf("second use: %v after %d reads", err, s.reads.Load())
	}
	if m := f.containers[i2.id].hostCfg.Mounts; len(m) != 1 || m[0].Source != name || !m[0].ReadOnly {
		t.Fatalf("second mounts = %+v", m)
	}
	if _, err := createMounted(a, s, "env_3", "b", "a"); err != nil {
		t.Fatal(err)
	}
	if bName, _ := f.volumeOf("b"); bName == name {
		t.Fatal("two artifacts share a volume")
	}
}

func TestVolumeConcurrentUsesFillOnce(t *testing.T) {
	f, s := newFakeEngine(), &store{trees: map[string]*tree{"a": newTree(t, map[string]string{"x": "1"}), "b": newTree(t, map[string]string{"y": "2"})}}
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ids := []string{"a", "b"}
			if i%2 == 1 {
				ids = []string{"b", "a"}
			}
			if _, err := createMounted(volumeAdapter(t, f, dir, 0), s, "env_"+itoaTest(i), ids...); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if s.reads.Load() != 2 || len(f.volumes) != 2 {
		t.Fatalf("%d reads, %d volumes", s.reads.Load(), len(f.volumes))
	}
}

func itoaTest(i int) string { return string(rune('0' + i)) }

// A tree whose bytes, size or digests are wrong never becomes a volume.
func TestVolumeRefusesUnverifiedTree(t *testing.T) {
	for name, spoil := range map[string]func(*tree){
		"changed": func(tr *tree) { tr.files["x"] = []byte("evil") },
		"short":   func(tr *tree) { tr.files["x"] = []byte("go") },
		"long":    func(tr *tree) { tr.files["x"] = []byte("good and more") },
		"nameless": func(tr *tree) {
			tr.entries[0].Digest = ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, tr := newFakeEngine(), newTree(t, map[string]string{"x": "good", "z": "last"})
			spoil(tr)
			a := volumeAdapter(t, f, t.TempDir(), 0)
			if _, err := createMounted(a, &store{trees: map[string]*tree{"a": tr}}, "env_1", "a"); err == nil {
				t.Fatal("mounted")
			}
			if len(f.volumes) != 0 || len(f.containers) != 0 {
				t.Fatalf("left %d volumes, %d containers", len(f.volumes), len(f.containers))
			}
			if _, err := createMounted(a, nil, "env_2", "a"); !errors.Is(err, envspec.ErrNotReady) {
				t.Fatalf("after a failed fill: %v", err)
			}
		})
	}
}

// What a killed process leaves (a labelled volume, its fill container, no
// record) is never mounted, and the next fill clears it.
func TestVolumeInterruptedFill(t *testing.T) {
	f, s := newFakeEngine(), &store{trees: map[string]*tree{"a": newTree(t, map[string]string{"x": "1", "y": "2"}), "b": newTree(t, map[string]string{"z": "3"})}}
	dir := t.TempDir()
	a := volumeAdapter(t, f, dir, 0)
	leave := func(artifact, name string) {
		labels := map[string]string{LabelVolumeStore: a.volumes.store, LabelVolumeArtifact: artifact}
		f.volumes[name] = &fakeVolume{labels: labels, files: map[string][]byte{"x": []byte("half")}, modes: map[string]int64{}}
		f.seed("fill-"+name, map[string]string{LabelVolumeStore: a.volumes.store, LabelVolumeFill: name})
	}
	leave("a", "partial-a")
	leave("b", "partial-b")
	leave("busy", "partial-busy")
	f.volumes["foreign"] = &fakeVolume{labels: map[string]string{LabelVolumeStore: "someone-else", LabelVolumeArtifact: "a"}}
	filling, err := a.volumes.lock(context.Background(), volumeKey("busy")) // a fill still going on elsewhere
	if err != nil {
		t.Fatal(err)
	}
	defer filling.Unlock()

	if _, err := createMounted(a, nil, "env_1", "a"); !errors.Is(err, envspec.ErrNotReady) {
		t.Fatalf("a partial volume was mounted: %v", err)
	}
	i, err := createMounted(a, s, "env_2", "a")
	if err != nil {
		t.Fatal(err)
	}
	src := f.containers[i.id].hostCfg.Mounts[0].Source
	if src == "partial-a" || len(f.volumes[src].files) != 2 {
		t.Fatalf("mounted %s with %q", src, f.volumes[src].files)
	}
	for name, want := range map[string]bool{"partial-a": false, "partial-b": false, "partial-busy": true, "foreign": true} {
		if _, there := f.volumes[name]; there != want {
			t.Errorf("volume %s present = %v, want %v", name, there, want)
		}
	}
	if len(f.containers) != 2 { // the environment and the live fill
		t.Errorf("%d containers", len(f.containers))
	}
}

func TestVolumeFillFailuresLeaveNothing(t *testing.T) {
	for name, set := range map[string]func(*fakeEngine, context.CancelFunc){
		"daemon refuses": func(f *fakeEngine, _ context.CancelFunc) {
			f.copyHook = func(client.CopyToContainerOptions) error { return errors.New("no space left on device") }
		},
		"caller gives up": func(f *fakeEngine, cancel context.CancelFunc) {
			f.copyHook = func(client.CopyToContainerOptions) error { cancel(); return context.Canceled }
		},
		"not flushed": func(f *fakeEngine, _ context.CancelFunc) { f.syncCode = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			f, s := newFakeEngine(), &store{trees: map[string]*tree{"a": newTree(t, map[string]string{"x": strings.Repeat("1", 1<<20)})}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			set(f, cancel)
			a := volumeAdapter(t, f, t.TempDir(), 0)
			if _, err := a.CreateMounted(ctx, adapter.OpContext{EnvID: "env_1"}, mountSpec("a"), s.source, nil); err == nil {
				t.Fatal("mounted")
			}
			if len(f.volumes) != 0 || len(f.containers) != 0 {
				t.Fatalf("left %d volumes, %d containers", len(f.volumes), len(f.containers))
			}
			f.copyHook, f.syncCode = nil, 0
			if _, err := createMounted(a, s, "env_2", "a"); err != nil {
				t.Fatalf("after a failed fill: %v", err)
			}
		})
	}
}

// A volume someone removed is filled again, never replaced by the empty one
// Docker would make.
func TestVolumeRemovedOutside(t *testing.T) {
	f, s := newFakeEngine(), &store{trees: map[string]*tree{"a": newTree(t, map[string]string{"x": "1"})}}
	a := volumeAdapter(t, f, t.TempDir(), 0)
	i, err := createMounted(a, s, "env_1", "a")
	if err != nil {
		t.Fatal(err)
	}
	dispose(t, i)
	name, _ := f.volumeOf("a")
	f.volumes[name] = &fakeVolume{files: map[string][]byte{}}
	if i, err = createMounted(a, s, "env_2", "a"); err != nil {
		t.Fatal(err)
	}
	if got := f.volumes[f.containers[i.id].hostCfg.Mounts[0].Source]; string(got.files["x"]) != "1" {
		t.Fatalf("mounted %q", got.files)
	}
	// Removed between the check and the container: the container is refused.
	held, err := a.volumes.hold(context.Background(), "busybox:latest", mountSpec("a").Mounts, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	f.volumes[held.recs[0].Volume] = &fakeVolume{files: map[string][]byte{}}
	if err := held.confirm(context.Background()); err == nil {
		t.Fatal("an empty replacement was accepted")
	}
}

func TestVolumeEviction(t *testing.T) {
	f, s := newFakeEngine(), &store{trees: map[string]*tree{}}
	for _, id := range []string{"a", "b", "c", "d"} {
		s.trees[id] = newTree(t, map[string]string{id: id}) // two blocks each
	}
	a := volumeAdapter(t, f, t.TempDir(), 4*volumeBlock)
	clock := time.Unix(1000, 0)
	a.volumes.now = func() time.Time { clock = clock.Add(time.Second); return clock }
	has := func(want string) {
		t.Helper()
		got := ""
		for _, id := range []string{"a", "b", "c", "d"} {
			if name, _ := f.volumeOf(id); name != "" {
				got += id
			}
		}
		if got != want {
			t.Fatalf("volumes %q, want %q", got, want)
		}
	}
	use := func(env, id string) *Instance {
		t.Helper()
		i, err := createMounted(a, s, env, id)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	ia := use("env_1", "a")
	dispose(t, use("env_2", "b"))
	has("ab")
	dispose(t, use("env_3", "c")) // a is older but in use, so b goes
	has("ac")
	ic := use("env_4", "c")
	id := use("env_5", "d") // everything else is in use: over the limit
	has("acd")
	dispose(t, ia) // the first to be free goes
	has("cd")
	dispose(t, ic)
	dispose(t, id)
	has("cd")
	dispose(t, use("env_6", "c")) // c is now the more recent
	dispose(t, use("env_7", "a"))
	has("ac")
	if err := a.DropVolumes(context.Background()); err != nil {
		t.Fatal(err)
	}
	has("")
}

// Through the durable core: a request without sources, a wrong target and a
// restart in the middle of an acquire.
func TestCoreMounts(t *testing.T) {
	f, s := newFakeEngine(), &store{trees: map[string]*tree{"a": newTree(t, map[string]string{"x": "1"})}}
	a := volumeAdapter(t, f, t.TempDir(), 0)
	a.SidecarImage = "mitmproxy/mitmproxy:latest"
	m, err := core.Open(context.Background(), core.Config{Dir: t.TempDir(), ManagerID: "mgr-1", Adapters: []adapter.Adapter{a},
		Profiles: []envspec.Profile{{Name: "tiny", Kind: envspec.Container, Image: "busybox:latest", AllowImages: []string{"busybox:*"}, Network: envspec.NetworkNone},
			{Name: "machine", Kind: envspec.Host, Network: envspec.NetworkOpen}}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background(), core.ShutdownDrain)
	ctx, owner := context.Background(), envspec.Owner{ID: "agent:test"}
	for _, path := range []string{"", "/", "/work", ".", "/work/../work", "/proc/x", "/run/secrets", "/sys", "/dev/shm"} {
		if _, err := m.Provision(ctx, owner, envspec.Spec{Profile: "tiny", Mounts: []envspec.Mount{{Artifact: "a", Path: path}}}, core.WithMountSources(s.source)); !errors.Is(err, envspec.ErrInvalid) {
			t.Errorf("path %q: %v", path, err)
		}
	}
	for _, sp := range []envspec.Spec{
		{Profile: "machine", Mounts: []envspec.Mount{{Artifact: "a", Path: "in"}}},
		{Profile: "tiny", Mounts: []envspec.Mount{{Path: "in"}}},
		{Profile: "tiny", Mounts: []envspec.Mount{{Artifact: "a", Path: "in"}, {Artifact: "a", Path: "/work/in/deep"}}},
	} {
		if _, err := m.Provision(ctx, owner, sp, core.WithMountSources(s.source)); !errors.Is(err, envspec.ErrInvalid) {
			t.Errorf("%+v: %v", sp.Mounts, err)
		}
	}
	spec := envspec.Spec{Profile: "tiny", Key: "k", Mounts: []envspec.Mount{{Artifact: "a", Path: "in/source"}}}
	if _, err := m.Provision(ctx, owner, spec); !errors.Is(err, envspec.ErrNotReady) {
		t.Fatalf("without sources: %v", err)
	}
	h, err := m.Provision(ctx, owner, spec, core.WithMountSources(s.source))
	if err != nil {
		t.Fatal(err)
	}
	again, err := m.Provision(ctx, owner, spec, core.WithMountSources(s.source))
	if err != nil || again.ID() != h.ID() {
		t.Fatalf("keyed repeat = %s, %v", again.ID(), err)
	}
	if got := h.Info().Spec.Mounts; len(got) != 1 || got[0].Path != "/work/in/source" {
		t.Fatalf("recorded mounts = %+v", got)
	}
	spec.Mounts[0].Artifact = "b"
	if _, err := m.Provision(ctx, owner, spec, core.WithMountSources(s.source)); !errors.Is(err, envspec.ErrConflict) {
		t.Fatalf("same key, other artifact: %v", err)
	}
	if n := s.reads.Load(); n != 1 {
		t.Fatalf("%d reads", n)
	}
}
