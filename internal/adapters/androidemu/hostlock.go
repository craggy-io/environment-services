package androidemu

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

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
