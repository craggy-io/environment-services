package androidemu

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/adb"
)

func TestSyncBufferRingWrapPreservesExactTail(t *testing.T) {
	var b syncBuffer
	chunk := strings.Repeat("A", 100<<10)
	for range 3 {
		_, _ = b.Write([]byte(chunk))
	}
	_, _ = b.Write([]byte("TAIL_MARKER"))
	got := b.String()
	if len(got) != syncBufferMax {
		t.Fatalf("len = %d, want %d", len(got), syncBufferMax)
	}
	if !strings.HasSuffix(got, "TAIL_MARKER") {
		t.Fatalf("tail missing marker: %q", got[len(got)-32:])
	}
}

func TestObserveOfflineIsUnknownAndAbsentReclaimsPort(t *testing.T) {
	ctx := context.Background()
	f := &bootFake{devices: []adb.Device{{Serial: "emulator-5554", State: "offline"}}}
	d := newBootFakeAdapter(t, f)
	d.ports[5554] = "env_1"
	ref := adapter.Ref{EnvID: "env_1", External: "emulator-5554"}
	obs, err := d.Observe(ctx, adapter.OpContext{}, ref)
	if err != nil || obs.Presence != adapter.Unknown || !strings.Contains(obs.Detail, "offline") {
		t.Fatalf("offline observe = %+v err=%v, want Unknown(offline)", obs, err)
	}
	// Once gone, Observe returns Absent and reclaims the port.
	f.devices = nil
	obs, err = d.Observe(ctx, adapter.OpContext{}, ref)
	if err != nil || obs.Presence != adapter.Absent {
		t.Fatalf("absent observe = %+v err=%v", obs, err)
	}
	if got := d.ports[5554]; got != "" {
		t.Fatalf("port 5554 leaked after Absent: %q", got)
	}
}

func TestCleanSnapshotExistsRejectsEmptyDir(t *testing.T) {
	d := New(t.TempDir())
	key := "craggy-google-apis-34-x86_64-adb"
	dir := d.cleanSnapshotDir(key)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if d.cleanSnapshotExists(key) {
		t.Fatal("empty snapshots/clean dir must not count as a ready clean snapshot")
	}
	if err := os.WriteFile(filepath.Join(dir, ".craggy-ready"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !d.cleanSnapshotExists(key) {
		t.Fatal("snapshots/clean with .craggy-ready sentinel must count as ready")
	}
}

func TestReadOnlyLoadHintsAndResetRunsFastInGuestReset(t *testing.T) {
	ctx := context.Background()
	f := &bootFake{devices: []adb.Device{{Serial: "emulator-5554", State: "device"}}}
	d := newBootFakeAdapter(t, f)
	inst := &Instance{ad: d, envID: "env_1", serial: "emulator-5554", port: 5554, writable: false}
	inst.wire()

	if err := inst.Load(ctx, adapter.OpContext{}, "clean"); err == nil || !strings.Contains(err.Error(), "avd.writable") {
		t.Fatalf("read-only Load = %v, want avd.writable hint", err)
	}
	if err := inst.Reset(ctx, adapter.OpContext{}); err != nil {
		t.Fatalf("read-only fast Reset failed: %v", err)
	}
	ranCleanup, clearedLogs := false, false
	for _, cmd := range f.runs {
		if strings.Contains(cmd, ".craggy-baseline-pkgs") {
			ranCleanup = true
		}
		if strings.Contains(cmd, "logcat -b all -c") {
			clearedLogs = true
		}
	}
	if !clearedLogs {
		t.Fatalf("read-only Reset left the last holder's logcat; runs=%v", f.runs)
	}
	if !ranCleanup {
		t.Fatalf("read-only Reset did not run in-guest package/workspace reset; runs=%v", f.runs)
	}
}

func TestVariantKeyDefaultsEmptyRoot(t *testing.T) {
	got := VariantKey(&envspec.AndroidOptions{API: 34, Image: envspec.GooglePlay, ABI: "x86_64"})
	if strings.HasSuffix(got, "-") || !strings.HasSuffix(got, "-none") {
		t.Fatalf("VariantKey with empty root = %q, want -none suffix", got)
	}
}

func TestWriteNewcAvoidsInodeCollision(t *testing.T) {
	entries := []cpioEntry{
		{name: "existing", ino: 1, mode: 0o100644, data: []byte("a")},
		{name: "added", ino: 0, mode: 0o100644, data: []byte("b")},
	}
	parsed, err := parseNewc(writeNewc(entries))
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 2 || parsed[0].ino == parsed[1].ino {
		t.Fatalf("inode collision in writeNewc: %+v", parsed)
	}
}
