package environments_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"iter"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/craggy-io/environment-services/environments"
	"github.com/craggy-io/environment-services/envspec"
)

// oneFile is an artifact of one file, with its digest.
type oneFile struct{}

func (oneFile) Entries(context.Context) iter.Seq2[envspec.Entry, error] {
	return func(yield func(envspec.Entry, error) bool) {
		yield(envspec.Entry{Path: "a.txt", Mode: 0o100644, Size: 5,
			Digest: "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}, nil)
	}
}

func (oneFile) Open(context.Context, envspec.Entry) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader([]byte("hello"))), nil
}

func openMounts(t *testing.T, dir, volumes string) *environments.Manager {
	t.Helper()
	m, err := environments.Open(context.Background(), environments.Config{Dir: dir, VolumeDir: volumes,
		Profiles: []envspec.Profile{{Name: "tiny", Kind: envspec.Container, Image: "busybox:latest",
			AllowImages: []string{"busybox:*"}, Network: envspec.NetworkNone}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close(context.Background(), environments.ShutdownDrain) })
	return m
}

func countingSource(reads *int) environments.ProvisionOption {
	return environments.WithMountSources(func(context.Context, string) (envspec.Source, error) {
		*reads++
		return oneFile{}, nil
	})
}

func TestMountsNeedAContainer(t *testing.T) {
	m, reads := openMounts(t, t.TempDir(), ""), 0
	_, err := m.Provision(context.Background(), envspec.Owner{ID: "agent:test"},
		envspec.Spec{Profile: "host-tools", Mounts: []envspec.Mount{{Artifact: "a", Path: "in"}}}, countingSource(&reads))
	if !errors.Is(err, envspec.ErrInvalid) || reads != 0 {
		t.Fatalf("host environment with a mount: %v after %d reads", err, reads)
	}
}

// Managers that share a VolumeDir copy an artifact once. The volumes outlive
// one that was told of the folder, and end with the one whose own it is.
func TestMountsSharedBetweenManagers(t *testing.T) {
	if os.Getenv("CRAGGY_TEST_DOCKER") != "1" {
		t.Skip("set CRAGGY_TEST_DOCKER=1 to run live docker tests")
	}
	const artifact = "environments-shared-mount-test"
	ctx, reads := context.Background(), 0
	use := func(m *environments.Manager, wantVolumes int) {
		t.Helper()
		h, err := m.Provision(ctx, envspec.Owner{ID: "agent:test"},
			envspec.Spec{Profile: "tiny", Mounts: []envspec.Mount{{Artifact: artifact, Path: "in"}}}, countingSource(&reads))
		if err != nil {
			t.Fatal(err)
		}
		if out, _, _, err := h.Exec(ctx, envspec.Cmd{Argv: []string{"cat", "/work/in/a.txt"}}); err != nil || string(out) != "hello" {
			t.Fatalf("read %q, %v", out, err)
		}
		if err := m.Close(ctx, environments.ShutdownDrain); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("docker", "volume", "ls", "-q", "--filter", "label=craggy.volume.artifact="+artifact).Output()
		if err != nil || len(bytes.Fields(out)) != wantVolumes {
			t.Fatalf("volumes %q, want %d (%v)", out, wantVolumes, err)
		}
	}
	dir := t.TempDir()
	shared := filepath.Join(dir, "volumes")
	use(openMounts(t, t.TempDir(), shared), 1)
	use(openMounts(t, dir, ""), 0)
	if reads != 1 {
		t.Fatalf("%d copies for two managers", reads)
	}
	use(openMounts(t, t.TempDir(), shared), 1)
	if err := environments.DropVolumes(ctx, shared); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("docker", "volume", "ls", "-q", "--filter", "label=craggy.volume.artifact="+artifact).Output(); err != nil || len(out) != 0 {
		t.Fatalf("volumes left: %q, %v", out, err)
	}
}

func TestDropVolumesOfNothing(t *testing.T) {
	for _, dir := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing")} {
		if err := environments.DropVolumes(context.Background(), dir); err != nil {
			t.Error(err)
		}
	}
}
