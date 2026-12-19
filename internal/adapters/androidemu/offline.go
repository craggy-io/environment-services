package androidemu

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/craggy-io/environment-services/envspec"
)

// An emulator has two ways out: the radio/ethernet card, which the emulator
// backs with user-mode networking, and Wi-Fi, which a separate netsim process
// backs with its own. Both reach the host and whatever the host can reach.
// The emulator's "restrict=on" user-mode option changes neither (tested on
// emulator 37.3.10: the guest still reached the host and the internet).
//
// An offline emulator is therefore cut on the host side, where nothing in
// the guest (root included) can undo it:
//
//   - the network card is given a socket backend that listens on a loopback
//     port nobody connects to, so it has no peer, no DHCP and no route;
//   - the Wi-Fi features are turned off, so there is no wlan0 and no netsim.
//
// Cutting only the card is not enough: Wi-Fi then reconnects through netsim
// some 40 seconds after boot and the guest is online again.

// offlineSnapshot is the clean snapshot of a variant booted offline. The
// emulator refuses a snapshot saved with Wi-Fi on a boot that has it off, so
// offline boots have their own.
const offlineSnapshot = "clean-offline"

// offlineNetwork reports whether a network posture gives an emulator no
// network at all. The emulator has no private network to offer, so
// NetworkIsolated is offline too; an unset posture is offline, as it is for
// a container.
func offlineNetwork(n envspec.Network) bool {
	switch n {
	case envspec.NetworkEgress, envspec.NetworkOpen:
		return false
	}
	return true
}

// offlineArgs are the emulator flags that cut both ways out. port is a free
// loopback port the network card's socket backend listens on.
func offlineArgs(port int) []string {
	return []string{
		"-net-socket", fmt.Sprintf("listen=127.0.0.1:%d", port),
		"-feature", "-VirtioWifi",
		"-feature", "-Wifi",
	}
}

func freeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("android: reserve a loopback port for the offline network card: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

const offlineProbeDone = "craggy-offline-probe-done"

// offlineProbeCommand is run in the guest. It tries the address the
// emulator gives the host (10.0.2.2) and every default gateway the guest
// knows, on a port the host is listening on, then lists every address the
// guest holds beyond loopback and link-local.
func offlineProbeCommand(port int) string {
	return fmt.Sprintf(`for h in 10.0.2.2 $(ip -4 route show table all 2>/dev/null | sed -n 's/.*default via \([0-9.]*\).*/\1/p' | sort -u); do echo probe | nc -w 2 "$h" %d >/dev/null 2>&1; done; ip -o -4 addr show scope global 2>&1; ip -o -6 addr show scope global 2>&1; echo %s`,
		port, offlineProbeDone)
}

// verifyOffline proves a booted emulator has no way out, or says why not.
// The host listens on a loopback port, which a networked emulator reaches
// as 10.0.2.2; the guest tries to connect to it and reports its addresses.
// The emulator is offline only if the probe ran to its end, no connection
// arrived, and the guest holds no routable address. Anything else, a probe
// that could not run included, is a failure: the caller must not hand out
// the emulator.
func verifyOffline(ctx context.Context, run func(ctx context.Context, cmd string) (string, int, error)) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("android: offline check: listen: %w", err)
	}
	var reached atomic.Bool
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			reached.Store(true)
			_ = c.Close()
		}
	}()
	probeCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	out, code, runErr := run(probeCtx, offlineProbeCommand(ln.Addr().(*net.TCPAddr).Port))
	cancel()
	_ = ln.Close()
	<-accepted

	if runErr != nil {
		return fmt.Errorf("android: offline check could not run: %w", runErr)
	}
	if code != 0 || !strings.Contains(out, offlineProbeDone) {
		return fmt.Errorf("android: offline check did not finish (exit %d): %s", code, strings.TrimSpace(out))
	}
	if reached.Load() {
		return fmt.Errorf("android: the emulator reached the host: it is not offline")
	}
	if addrs := strings.TrimSpace(strings.Replace(out, offlineProbeDone, "", 1)); addrs != "" {
		return fmt.Errorf("android: the emulator holds a routable address: it is not offline: %s", addrs)
	}
	return nil
}

// verifyInstanceOffline runs verifyOffline over the instance's adb shell.
func (d *Adapter) verifyInstanceOffline(ctx context.Context, inst *Instance) error {
	return verifyOffline(ctx, func(ctx context.Context, cmd string) (string, int, error) {
		return d.transport().Run(ctx, inst.serial, cmd)
	})
}

func (d *Adapter) snapshotDir(key, name string) string {
	return filepath.Join(d.avdHome(), key+".avd", "snapshots", name)
}

// snapshotReady reports whether a prepared snapshot was saved to its end:
// only the sentinel written after the save counts.
func (d *Adapter) snapshotReady(key, name string) bool {
	_, err := os.Stat(filepath.Join(d.snapshotDir(key, name), ".craggy-ready"))
	return err == nil
}

// prepareOfflineSnapshot boots a prepared variant once with no network and
// saves offlineSnapshot, so offline environments quickboot as networked ones
// do. The variant's image, AVD and clean snapshot must already exist.
func (d *Adapter) prepareOfflineSnapshot(ctx context.Context, key string, o *envspec.AndroidOptions, progress func(envspec.Progress)) error {
	release, err := d.holdVariant(ctx, key)
	if err != nil {
		return err
	}
	defer release()
	if d.snapshotReady(key, offlineSnapshot) {
		return nil
	}
	report := func(stage, msg string) {
		if progress != nil {
			progress(envspec.Progress{Op: "provision", Stage: stage, Message: msg})
		}
	}
	report("base-avd", "first offline boot of "+key+" to save its "+offlineSnapshot+" snapshot")
	_ = os.RemoveAll(d.snapshotDir(key, offlineSnapshot))
	bootCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	inst, err := d.bootEmulator(bootCtx, "env_prepare_offline_"+key, key, envspec.Spec{Android: o},
		bootOptions{writable: true, noSnapshot: true, offline: true}, progress)
	if err != nil {
		return err
	}
	defer func() { _ = inst.destroy(context.Background()) }()
	if err := d.setupBase(ctx, inst, o, report); err != nil {
		return err
	}
	if err := d.verifyInstanceOffline(ctx, inst); err != nil {
		return err
	}
	report("base-avd", "saving "+offlineSnapshot+" snapshot")
	if _, err := d.emu(ctx, inst.serial, "avd snapshot save "+offlineSnapshot); err != nil {
		_ = os.RemoveAll(d.snapshotDir(key, offlineSnapshot))
		return fmt.Errorf("android: save %s snapshot: %w", offlineSnapshot, err)
	}
	_, _ = d.emu(ctx, inst.serial, "avd snapshot list")
	return os.WriteFile(filepath.Join(d.snapshotDir(key, offlineSnapshot), ".craggy-ready"), []byte("ok\n"), 0o644)
}
