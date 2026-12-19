package androidemu

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"

	"github.com/craggy-io/environment-services/envspec"
)

func TestOfflineNetwork(t *testing.T) {
	for n, want := range map[envspec.Network]bool{
		"":                      true,
		envspec.NetworkNone:     true,
		envspec.NetworkIsolated: true,
		envspec.NetworkEgress:   false,
		envspec.NetworkOpen:     false,
		"something-new":         true,
	} {
		if got := offlineNetwork(n); got != want {
			t.Errorf("offlineNetwork(%q) = %v, want %v", n, got, want)
		}
	}
}

// The card alone is not enough: with Wi-Fi left on, the guest is back
// online through netsim some 40 seconds after boot.
func TestOfflineArgsCutCardAndWifi(t *testing.T) {
	got := strings.Join(offlineArgs(47001), " ")
	for _, want := range []string{"-net-socket listen=127.0.0.1:47001", "-feature -VirtioWifi", "-feature -Wifi"} {
		if !strings.Contains(got, want) {
			t.Errorf("offlineArgs = %q, missing %q", got, want)
		}
	}
}

var probePort = regexp.MustCompile(`nc -w 2 "\$h" (\d+)`)

func TestVerifyOffline(t *testing.T) {
	ctx := context.Background()
	quiet := func(ctx context.Context, cmd string) (string, int, error) {
		return offlineProbeDone + "\n", 0, nil
	}
	if err := verifyOffline(ctx, quiet); err != nil {
		t.Fatalf("offline guest: %v", err)
	}

	cases := map[string]func(ctx context.Context, cmd string) (string, int, error){
		"reaches the host": func(ctx context.Context, cmd string) (string, int, error) {
			m := probePort.FindStringSubmatch(cmd)
			if m == nil {
				return "", 1, fmt.Errorf("no port in probe: %s", cmd)
			}
			c, err := net.Dial("tcp", "127.0.0.1:"+m[1])
			if err != nil {
				return "", 1, err
			}
			_ = c.Close()
			return offlineProbeDone + "\n", 0, nil
		},
		"holds an address": func(ctx context.Context, cmd string) (string, int, error) {
			return "12: wlan0    inet 10.0.2.16/24 brd 10.0.2.255 scope global wlan0\n" + offlineProbeDone + "\n", 0, nil
		},
		"probe cut short": func(ctx context.Context, cmd string) (string, int, error) {
			return "", 0, nil
		},
		"probe failed": func(ctx context.Context, cmd string) (string, int, error) {
			return offlineProbeDone, 1, nil
		},
		"shell unavailable": func(ctx context.Context, cmd string) (string, int, error) {
			return "", -1, errors.New("device offline")
		},
	}
	for name, run := range cases {
		if err := verifyOffline(ctx, run); err == nil {
			t.Errorf("%s: verifyOffline passed, want an error", name)
		}
	}
}

func TestSnapshotReadyNeedsSentinel(t *testing.T) {
	d := New(t.TempDir())
	if d.snapshotReady("k", offlineSnapshot) {
		t.Fatal("ready with nothing saved")
	}
}
