package androiddev

import (
	"context"
	"testing"

	"github.com/craggy-io/environment-services/envspec"
)

// "The shell user" is uid 2000 on every device: where adbd runs as root
// the plain shell is uid 0, so the command drops to the shell user first.
// A device with Magisk, or with no root, has that user's shell already.
func TestTheShellUserIsNotRootWhereAdbdIs(t *testing.T) {
	for mode, want := range map[envspec.RootMode]string{
		envspec.RootADB:    `su 2000 sh -c 'content query --uri '\''content://a.b'\'''`,
		envspec.RootMagisk: `content query --uri 'content://a.b'`,
		envspec.RootNone:   `content query --uri 'content://a.b'`,
	} {
		f := &fakeTransport{}
		dev := New(f, Config{Serial: "emulator-5554", Root: mode})
		if _, _, err := dev.UserShell(context.Background(), `content query --uri 'content://a.b'`); err != nil {
			t.Fatal(err)
		}
		if len(f.commands) != 1 || f.commands[0] != want {
			t.Errorf("%s: ran %q, want %q", mode, f.commands, want)
		}
	}
	// Root stays root, and the package's own plumbing stays as it was.
	f := &fakeTransport{}
	dev := New(f, Config{Serial: "s", Root: envspec.RootADB})
	_, _, _ = dev.RootShell(context.Background(), "id")
	_, _, _ = dev.Shell(context.Background(), "pm path a.b")
	if len(f.commands) != 2 || f.commands[0] != "id" || f.commands[1] != "pm path a.b" {
		t.Errorf("ran %q", f.commands)
	}
}
