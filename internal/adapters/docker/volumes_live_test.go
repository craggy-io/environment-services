package docker_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapters/docker"
	"github.com/craggy-io/environment-services/internal/core"
	"github.com/craggy-io/environment-services/internal/xfer"
)

// digested is a tree in memory whose entries carry digests.
type digested struct {
	entries []envspec.Entry
	files   map[string][]byte
}

func (d digested) Entries(context.Context) iter.Seq2[envspec.Entry, error] {
	return func(yield func(envspec.Entry, error) bool) {
		for _, e := range d.entries {
			if !yield(e, nil) {
				return
			}
		}
	}
}

func (d digested) Open(_ context.Context, e envspec.Entry) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(d.files[e.Path])), nil
}

func digestedTree(t *testing.T, files map[string][]byte) digested {
	t.Helper()
	entries, err := xfer.Manifest(context.Background(), envspec.MemSource(files))
	if err != nil {
		t.Fatal(err)
	}
	return digested{entries, files}
}

func mountSource(trees map[string]digested) core.ProvisionOption {
	return core.WithMountSources(func(_ context.Context, id string) (envspec.Source, error) {
		tr, ok := trees[id]
		if !ok {
			return nil, envspec.ErrNotFound
		}
		return tr, nil
	})
}

// TestDockerMountIsolation is the claim against a real daemon: a container
// sees exactly the artifacts it mounts, as any user, and can change none.
func TestDockerMountIsolation(t *testing.T) {
	d := liveAdapter(t)
	if err := d.UseVolumes(t.TempDir(), 1); err != nil { // every unused volume is over the limit
		t.Fatal(err)
	}
	profile := tinyProfile()
	root := tinyProfile()
	root.Name = "root"
	root.Params = map[string]string{"container.user": "0:0"}
	profile.Params = map[string]string{"container.user": "nobody"}
	m := openManager(t, t.TempDir(), d, profile, root)
	defer func() {
		_ = m.Close(context.Background(), core.ShutdownDrain)
		if err := d.DropVolumes(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner := envspec.Owner{ID: "agent:mounts"}
	one := digestedTree(t, map[string][]byte{"src/A.java": []byte("class A"), "tool.sh": []byte("echo ran")})
	one.entries[1].Mode = 0o100700
	one.entries = append(one.entries,
		envspec.Entry{Path: "zempty", Mode: 0o040755}, linkEntry(t, one.files, "zlink", "src/A.java"))
	trees := map[string]digested{"one": one, "two": digestedTree(t, map[string][]byte{"SECRET": []byte("other")})}

	run := func(h envspec.Handle, script string) (string, int) {
		t.Helper()
		out, errOut, code, err := h.Exec(ctx, envspec.Cmd{Argv: []string{"sh", "-c", script}})
		if err != nil {
			t.Fatal(err)
		}
		return string(out) + string(errOut), code
	}
	for _, name := range []string{"tiny", "root"} {
		h, err := m.Provision(ctx, owner, envspec.Spec{Profile: name, Mounts: []envspec.Mount{{Artifact: "one", Path: "in/source"}}}, mountSource(trees))
		if err != nil {
			t.Fatal(err)
		}
		if out, code := run(h, "cat /work/in/source/src/A.java && sh /work/in/source/tool.sh && test -x /work/in/source/tool.sh && test -d /work/in/source/zempty && cat /work/in/source/zlink"); code != 0 || out != "class Aran\nclass A" {
			t.Fatalf("%s reads: %q (%d)", name, out, code)
		}
		for _, change := range []string{"echo x >> /work/in/source/src/A.java", "echo x > /work/in/source/new", "rm /work/in/source/tool.sh",
			"chmod 777 /work/in/source", "mv /work/in/source/src /work/in/source/s", "mount -o remount,rw /work/in/source"} {
			if out, code := run(h, change); code == 0 {
				t.Errorf("%s could %s: %s", name, change, out)
			}
		}
		if err := h.Push(ctx, envspec.MemSource(map[string][]byte{"x": []byte("1")}), "/work/in/source"); err == nil {
			t.Error("a push into the mount succeeded")
		}
		if out, _ := run(h, "grep -c craggy-artifact /proc/self/mountinfo; find / -name SECRET 2>/dev/null"); strings.TrimSpace(out) != "1" {
			t.Errorf("%s sees more than its mount: %q", name, out)
		}
		// Files pushed beside the mount still arrive, and the tree pulls.
		if err := h.Push(ctx, envspec.MemSource(map[string][]byte{"request.json": []byte("{}")}), "/work/in"); err != nil {
			t.Fatal(err)
		}
		sink := envspec.NewMemSink()
		if err := h.Pull(ctx, "/work/in/source", sink); err != nil || string(sink.Files["src/A.java"]) != "class A" {
			t.Fatalf("pull = %q, %v", sink.Files, err)
		}
		// A lease: another fill must evict, and cannot take this one.
		h2, err := m.Provision(ctx, owner, envspec.Spec{Profile: name, Mounts: []envspec.Mount{{Artifact: "two", Path: "in"}}}, mountSource(trees))
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := run(h, "cat /work/in/source/src/A.java"); out != "class A" {
			t.Fatalf("a mounted volume was evicted: %q", out)
		}
		if out, _ := run(h2, "ls /work/in; cat /work/in/SECRET"); out != "SECRET\nother" {
			t.Fatalf("second artifact: %q", out)
		}
		if err := h2.Release(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Provision(ctx, owner, envspec.Spec{Profile: name, Mounts: []envspec.Mount{{Artifact: "two", Path: "in"}}}); err == nil {
			t.Fatal("the unused volume over the limit was kept")
		}
		if err := h.Release(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func linkEntry(t *testing.T, files map[string][]byte, name, target string) envspec.Entry {
	t.Helper()
	files[name] = []byte(target)
	digest, size, err := xfer.DigestOf(strings.NewReader(target))
	if err != nil {
		t.Fatal(err)
	}
	return envspec.Entry{Path: name, Mode: 0o120000, Size: size, Digest: digest}
}

// TestDockerMount100k is the point of a mount: the first use of a large tree
// copies it, the second starts in seconds.
func TestDockerMount100k(t *testing.T) {
	if testing.Short() {
		t.Skip("100k docker gate skipped in -short")
	}
	d := liveAdapter(t)
	if err := d.UseVolumes(t.TempDir(), 0); err != nil {
		t.Fatal(err)
	}
	m := openManager(t, t.TempDir(), d, tinyProfile())
	defer func() {
		_ = m.Close(context.Background(), core.ShutdownDrain)
		if err := d.DropVolumes(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	files := make(map[string][]byte, 100_000)
	for i := range 100_000 {
		files[fmt.Sprintf("src/p%03d/F%05d.java", i/1000, i)] = repeatTo([]byte(fmt.Sprintf("file-%d-", i)), 32+(i*37)%3000)
	}
	trees := map[string]digested{"big": digestedTree(t, files)}
	spec := envspec.Spec{Profile: "tiny", Mounts: []envspec.Mount{{Artifact: "big", Path: "in/source"}}}
	var took [2]time.Duration
	for i := range took {
		start := time.Now()
		h, err := m.Provision(context.Background(), envspec.Owner{ID: "agent:bench"}, spec, mountSource(trees))
		if err != nil {
			t.Fatal(err)
		}
		took[i] = time.Since(start)
		out, _, _, err := h.Exec(context.Background(), envspec.Cmd{Argv: []string{"sh", "-c", "find /work/in/source -type f | wc -l"}})
		if err != nil || strings.TrimSpace(string(out)) != "100000" {
			t.Fatalf("container sees %q files, %v", out, err)
		}
		if err := h.Release(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("first use %s, second use %s", took[0], took[1])
	if took[1] > 5*time.Second {
		t.Fatalf("gate: second use took %s (>5s)", took[1])
	}
}

// stuck is a tree whose last file never finishes arriving.
type stuck struct{ digested }

func (s stuck) Open(ctx context.Context, e envspec.Entry) (io.ReadCloser, error) {
	if e.Path == "z" {
		fmt.Println("filling")
		select {}
	}
	return s.digested.Open(ctx, e)
}

// TestDockerMountKilledFill kills a process in the middle of a fill. What it
// leaves is never mounted, and the next fill clears it.
func TestDockerMountKilledFill(t *testing.T) {
	d := liveAdapter(t)
	tree := digestedTree(t, map[string][]byte{"a": []byte("first"), "z": []byte("last")})
	spec := envspec.Spec{Profile: "tiny", Mounts: []envspec.Mount{{Artifact: "one", Path: "in"}}}
	owner := envspec.Owner{ID: "agent:killed"}
	if dir := os.Getenv("CRAGGY_TEST_STUCK_FILL"); dir != "" {
		if err := d.UseVolumes(dir, 0); err != nil {
			t.Fatal(err)
		}
		_, err := openManager(t, t.TempDir(), d, tinyProfile()).Provision(context.Background(), owner, spec,
			core.WithMountSources(func(context.Context, string) (envspec.Source, error) { return stuck{tree}, nil }))
		t.Fatalf("the fill ended: %v", err)
	}

	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestDockerMountKilledFill$")
	child.Env = append(os.Environ(), "CRAGGY_TEST_STUCK_FILL="+dir)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	_ = child.Process.Kill()
	_ = child.Wait()
	if err != nil || strings.TrimSpace(line) != "filling" {
		t.Fatalf("the child said %q, %v", line, err)
	}

	if err := d.UseVolumes(dir, 0); err != nil {
		t.Fatal(err)
	}
	m := openManager(t, t.TempDir(), d, tinyProfile())
	defer func() {
		_ = m.Close(context.Background(), core.ShutdownDrain)
		if err := d.DropVolumes(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	ctx := context.Background()
	if _, err := m.Provision(ctx, owner, spec); !errors.Is(err, envspec.ErrNotReady) {
		t.Fatalf("a partial volume was mounted: %v", err)
	}
	h, err := m.Provision(ctx, owner, spec, mountSource(map[string]digested{"one": tree}))
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _, err := h.Exec(ctx, envspec.Cmd{Argv: []string{"cat", "/work/in/a", "/work/in/z"}}); err != nil || string(got) != "firstlast" {
		t.Fatalf("after recovery: %q, %v", got, err)
	}
	vols, err := exec.Command("docker", "volume", "ls", "-q", "--filter", "label="+docker.LabelVolumeArtifact+"=one").Output()
	if err != nil || len(strings.Fields(string(vols))) != 1 {
		t.Fatalf("volumes left: %q, %v", vols, err)
	}
}
