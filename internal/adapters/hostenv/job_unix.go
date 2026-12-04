//go:build !windows

package hostenv

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

// On Unix the "job" tracks the process groups started by this environment.
type job struct {
	name  string
	mu    sync.Mutex
	pgids map[int]struct{}
}

func createJob(name string, memMB int64, maxProcs uint32) (*job, error) {
	return &job{name: name, pgids: map[int]struct{}{}}, nil
}

func openJob(name string) (*job, error) {
	return &job{name: name, pgids: map[int]struct{}{}}, nil
}

func (j *job) assign(cmd *exec.Cmd) error {
	if cmd.Process != nil {
		j.mu.Lock()
		if j.pgids == nil {
			j.pgids = map[int]struct{}{}
		}
		j.pgids[cmd.Process.Pid] = struct{}{}
		j.mu.Unlock()
	}
	return nil
}

func (j *job) adopt(pid int) {
	if pid <= 0 {
		return
	}
	j.mu.Lock()
	if j.pgids == nil {
		j.pgids = map[int]struct{}{}
	}
	j.pgids[pid] = struct{}{}
	j.mu.Unlock()
}

func (j *job) untrack(pid int) {
	j.mu.Lock()
	delete(j.pgids, pid)
	j.mu.Unlock()
}

func (j *job) terminate() error {
	j.mu.Lock()
	pgids := make([]int, 0, len(j.pgids))
	for pgid := range j.pgids {
		pgids = append(pgids, pgid)
	}
	j.pgids = map[int]struct{}{}
	j.mu.Unlock()

	var firstErr error
	for _, pgid := range pgids {
		if pgid > 0 {
			if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && err != syscall.ESRCH && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (j *job) close() {}

func (j *job) accounting() (time.Duration, uint32, error) { return 0, 0, nil }

func processCreationTime(pid int) (time.Time, bool) {
	p, err := process.NewProcess(int32(pid))
	if err != nil {
		return time.Time{}, false
	}
	createdMS, err := p.CreateTime()
	if err != nil || createdMS <= 0 {
		return time.Time{}, false
	}
	return time.UnixMilli(createdMS), true
}

func killProcess(pid int) error {
	if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil || err == syscall.ESRCH {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

func sysProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }
