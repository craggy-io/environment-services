package androidemu

// Live check that an emulator provisioned with no network has none, and
// still has none once Wi-Fi would have reconnected. Gated like the other
// live emulator tests: CRAGGY_TEST_ANDROID_EMU=1.

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
)

func TestLiveEmulatorOffline(t *testing.T) {
	if os.Getenv("CRAGGY_TEST_ANDROID_EMU") != "1" {
		t.Skip("set CRAGGY_TEST_ANDROID_EMU=1 to run against a real Android SDK")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	d := New(t.TempDir())
	if err := d.Check(ctx); err != nil {
		t.Skipf("android SDK unavailable: %v", err)
	}
	op := adapter.OpContext{EnvID: "env_live_offline", Generation: 1}
	spec := envspec.Spec{Kind: envspec.Android, Profile: "android", Network: envspec.NetworkNone,
		Android: &envspec.AndroidOptions{API: 30, Image: envspec.GoogleAPIs, Root: envspec.RootADB}}
	inst, err := d.Create(ctx, op, spec, func(p envspec.Progress) { t.Logf("%s: %s", p.Stage, p.Message) })
	if err != nil {
		t.Fatal(err)
	}
	emu := inst.(*Instance)
	defer func() { _ = inst.Dispose(context.Background(), op, adapter.Destroy) }()

	// With only the network card cut, Wi-Fi brought the guest back online
	// about 40 seconds after boot. Check again well past that.
	for _, wait := range []time.Duration{0, 90 * time.Second} {
		time.Sleep(wait)
		if err := d.verifyInstanceOffline(ctx, emu); err != nil {
			t.Fatalf("after %s: %v", wait, err)
		}
		out, _, err := emu.Device().Shell(ctx, "ping -c 1 -W 2 8.8.8.8 2>&1; ip -o link show | grep -c wlan")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "1 received") {
			t.Fatalf("after %s: the guest reached the internet: %s", wait, out)
		}
		t.Logf("after %s: %s", wait, strings.TrimSpace(out))
	}
	if out, code, err := emu.Device().Shell(ctx, "pm path android"); err != nil || code != 0 || !strings.Contains(out, "package:") {
		t.Fatalf("package manager after the offline boot: %q code=%d err=%v", out, code, err)
	}
}
