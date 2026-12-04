package androidemu

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/shirou/gopsutil/v4/process"
)

// findProcess returns the running emulator recorded as pid on
// console port, or nil when that PID is gone or now belongs to another
// program (Windows reuses PIDs, so a state file's PID alone proves
// nothing). When d.Transport == nil and pid is gone (e.g. emulator.exe
// launcher exited while its child qemu-system-* survived, or cache was
// lost with pid <= 0), it falls back to scanning for a craggy-owned
// emulator/qemu-system-* process matching port (and avd when non-empty).
// When pid > 0 is alive but belongs to a non-emulator process (reused
// PID), it returns nil without scanning.
func (d *Adapter) findProcess(pid, port int, avd string) *process.Process {
	// Never scan live host emulators when a unit test supplies a fake Transport.
	return findEmulatorProcess(pid, port, avd, d.Transport == nil)
}

func findEmulatorProcess(pid, port int, avd string, allowScan bool) *process.Process {
	if pid > 0 {
		if p, err := process.NewProcess(int32(pid)); err == nil {
			if name, err := p.Name(); err == nil {
				cmdline, _ := p.Cmdline()
				if isEmulatorCommand(name, cmdline, port) {
					return p
				}
				// PID is alive but belongs to another program: do not adopt
				// whatever else happens to be listening on port.
				return nil
			}
		}
	}
	if !allowScan || port <= 0 {
		return nil
	}
	procs, err := process.Processes()
	if err != nil {
		return nil
	}
	wantAVD := " -avd craggy-"
	if avd != "" {
		wantAVD = " -avd " + avd + " "
	}
	for _, p := range procs {
		name, err := p.Name()
		if err != nil {
			continue
		}
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(name), filepath.Ext(name)))
		if base != "emulator" && !strings.HasPrefix(base, "qemu-system-") {
			continue
		}
		cmdline, _ := p.Cmdline()
		padded := " " + cmdline + " "
		if cmdline != "" && isEmulatorCommand(name, cmdline, port) && strings.Contains(padded, wantAVD) {
			return p
		}
	}
	return nil
}

// isEmulatorCommand reports whether a process image name and command
// line are an emulator launched on console port. An unreadable command
// line (empty) is judged by the name alone.
func isEmulatorCommand(name, cmdline string, port int) bool {
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(name), filepath.Ext(name)))
	if base != "emulator" && !strings.HasPrefix(base, "qemu-system-") {
		return false
	}
	if cmdline == "" {
		return true
	}
	return port > 0 && strings.Contains(" "+cmdline+" ", " -port "+strconv.Itoa(port)+" ")
}

// killTree kills p's descendants bottom-up before killing p. On Windows
// emulator.exe runs QEMU as a separate child process; killing children
// first avoids reparenting races that leave QEMU holding the AVD and RAM.
func killTree(p *process.Process) {
	children, _ := p.Children()
	for _, c := range children {
		killTree(c)
	}
	_ = p.Kill()
}
