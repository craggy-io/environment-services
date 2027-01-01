// Package hostlock holds locks that every process on a machine honours. A
// lock is a file the operating system locks, so it holds between managers
// and between processes, and it is given back when its holder dies.
package hostlock

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const poll = 50 * time.Millisecond

// TryLock takes the lock on path if nobody holds it. ok is false, with no
// error, when somebody does.
func TryLock(path string) (release func(), ok bool, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, false, fmt.Errorf("lock %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, false, fmt.Errorf("lock %s: %w", path, err)
	}
	held, err := lockHandle(f)
	if err != nil || !held {
		_ = f.Close()
		if err != nil {
			err = fmt.Errorf("lock %s: %w", path, err)
		}
		return nil, false, err
	}
	return func() {
		unlockHandle(f)
		_ = f.Close()
	}, true, nil
}

// Lock waits for the lock on path. It gives up when ctx does.
func Lock(ctx context.Context, path string) (func(), error) {
	for {
		release, ok, err := TryLock(path)
		if err != nil {
			return nil, err
		}
		if ok {
			return release, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for %s: %w", path, ctx.Err())
		case <-time.After(poll):
		}
	}
}
