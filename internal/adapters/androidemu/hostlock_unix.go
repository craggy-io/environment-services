//go:build !windows

package androidemu

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// lockHandle takes an exclusive lock on f without waiting. held is false,
// with no error, when another open file has it.
func lockHandle(f *os.File) (held bool, err error) {
	err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

func unlockHandle(f *os.File) {
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
