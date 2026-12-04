package hostmon

import "testing"

func TestIsQemuMatchesArchitectures(t *testing.T) {
	wantTrue := []string{
		"qemu-system-x86_64",
		"qemu-system-x86_64.exe",
		"qemu-system-aarch64",
		"qemu-system-aarch64.exe",
		"QEMU-SYSTEM-ARM.EXE",
		"qemu-x86_64",
	}
	for _, name := range wantTrue {
		if !isQemu(name) {
			t.Errorf("isQemu(%q) = false, want true", name)
		}
	}
	wantFalse := []string{
		"emulator.exe",
		"crashpad_handler.exe",
		"svchost.exe",
		"qemu",
		"",
	}
	for _, name := range wantFalse {
		if isQemu(name) {
			t.Errorf("isQemu(%q) = true, want false", name)
		}
	}
}
