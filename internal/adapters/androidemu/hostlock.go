package androidemu

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// An adapter's own bookkeeping covers the emulators it started. A machine
// has one range of console ports and one copy of each base AVD, and more
// than one adapter may be open on it: a harness opens one for each station
// it runs, and another process may hold one too. The locks here are files
// the operating system locks, so they hold between adapters and between
// processes, and one is given back when its holder dies.

const hostLockPoll = 50 * time.Millisecond

// hostLockDir is where the locks for machine-wide resources are kept.
func hostLockDir() string {
	return filepath.Join(os.TempDir(), "craggy-android-emulator")
}

// portLockPath is the lock for one console port, its adb port and its gRPC
// port. Whoever holds it is choosing that port or starting an emulator on it.
func portLockPath(port int) string {
	return filepath.Join(hostLockDir(), "port-"+strconv.Itoa(port)+".lock")
}

// tryLockFile takes the lock on path if nobody holds it. ok is false, with
// no error, when somebody does.
func tryLockFile(path string) (release func(), ok bool, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, false, fmt.Errorf("android: lock %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, false, fmt.Errorf("android: lock %s: %w", path, err)
	}
	held, err := lockHandle(f)
	if err != nil || !held {
		_ = f.Close()
		if err != nil {
			err = fmt.Errorf("android: lock %s: %w", path, err)
		}
		return nil, false, err
	}
	return func() {
		unlockHandle(f)
		_ = f.Close()
	}, true, nil
}

// lockFile waits for the lock on path. It gives up when ctx does.
func lockFile(ctx context.Context, path string) (func(), error) {
	for {
		release, ok, err := tryLockFile(path)
		if err != nil {
			return nil, err
		}
		if ok {
			return release, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("android: waiting for %s: %w", path, ctx.Err())
		case <-time.After(hostLockPoll):
		}
	}
}
