package hostmon

import (
	"testing"
	"time"
)

// Monitors in one process share a fresh host reading instead of each
// scanning the machine, but each reports its own disk paths.
func TestMonitorsShareOneHostReading(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	a := New(Config{Paths: []string{dirA}, Interval: time.Minute})
	b := New(Config{Paths: []string{dirB}, Interval: time.Minute})
	if err := a.Sample(); err != nil {
		t.Fatal(err)
	}
	if err := b.Sample(); err != nil {
		t.Fatal(err)
	}
	sa, _ := a.Latest()
	sb, _ := b.Latest()
	if !sa.Time.Equal(sb.Time) {
		t.Fatalf("second monitor took its own reading (%v vs %v)", sa.Time, sb.Time)
	}
	if _, ok := sa.DiskFreeMB[dirA]; !ok || len(sa.DiskFreeMB) != 1 {
		t.Fatalf("monitor a disk paths = %v", sa.DiskFreeMB)
	}
	if _, ok := sb.DiskFreeMB[dirB]; !ok || len(sb.DiskFreeMB) != 1 {
		t.Fatalf("monitor b disk paths = %v", sb.DiskFreeMB)
	}
	// A reading older than half the interval is taken again.
	c := New(Config{Paths: []string{dirA}, Interval: 2 * time.Millisecond})
	time.Sleep(5 * time.Millisecond)
	if err := c.Sample(); err != nil {
		t.Fatal(err)
	}
	if sc, _ := c.Latest(); !sc.Time.After(sa.Time) {
		t.Fatal("a stale reading was reused")
	}
}
