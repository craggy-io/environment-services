package androidemu

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/craggy-io/environment-services/internal/hostlock"
)

// An adapter's own bookkeeping covers the emulators it started. A machine
// has one range of console ports and one copy of each base AVD, and more
// than one adapter may be open on it: a harness opens one for each station
// it runs, and another process may hold one too. The locks here are files
// the operating system locks, so they hold between adapters and between
// processes, and one is given back when its holder dies.

// hostLockDir is where the locks for machine-wide resources are kept.
func hostLockDir() string {
	return filepath.Join(os.TempDir(), "craggy-android-emulator")
}

// portLockPath is the lock for one console port, its adb port and its gRPC
// port. Whoever holds it is choosing that port or starting an emulator on it.
func portLockPath(port int) string {
	return filepath.Join(hostLockDir(), "port-"+strconv.Itoa(port)+".lock")
}

// launchSettle is the longest one emulator's start keeps the next waiting.
// A start takes under a second.
const launchSettle = 20 * time.Second

// holdLaunch takes the lock on starting an emulator of one AVD. Four
// emulators of one read-only AVD started in the same instant lost one or two
// of the four, three times in five: one exited with an access violation
// after two seconds, one exited with code 0, one ran and never came online.
// Started once the one before was listening on its console port, which
// takes 0.8 seconds, twenty of twenty booted. The lock is beside the AVD, so
// every manager and process that shares the AVD home takes turns.
func (d *Adapter) holdLaunch(ctx context.Context, avdName string) (func(), error) {
	return lockFile(ctx, filepath.Join(d.avdHome(), avdName+".launch.lock"))
}

// waitListening returns when the emulator on a console port is past its
// start: the port takes a connection, the process is gone, or limit has
// passed.
func waitListening(ctx context.Context, port int, gone <-chan struct{}, limit time.Duration) {
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	for {
		if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond); err == nil {
			_ = conn.Close()
			return
		}
		select {
		case <-gone:
			return
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// tryLockFile takes the lock on path if nobody holds it. ok is false, with
// no error, when somebody does.
func tryLockFile(path string) (release func(), ok bool, err error) {
	release, ok, err = hostlock.TryLock(path)
	if err != nil {
		err = fmt.Errorf("android: %w", err)
	}
	return release, ok, err
}

// lockFile waits for the lock on path. It gives up when ctx does.
func lockFile(ctx context.Context, path string) (func(), error) {
	release, err := hostlock.Lock(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("android: %w", err)
	}
	return release, nil
}
