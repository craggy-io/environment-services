package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/envtestfake"
	"github.com/craggy-io/environment-services/internal/hostmon"
)

// sharedManager opens a manager of its own over one machine: 16000 MiB with
// a quarter held back, so 12000 to give out, and a profile that takes 5000.
func sharedManager(t *testing.T, ledger string) *Manager {
	t.Helper()
	mon := hostmon.New(hostmon.Config{
		ReservePct: 0.25, ReserveCPUs: 2,
		Sampler: func() (envspec.HostSnapshot, error) {
			return envspec.HostSnapshot{Time: time.Now(), CPUs: 16, CPUPercent: 10, MemTotalMB: 16000, MemFreeMB: 16000}, nil
		},
	})
	if err := mon.Sample(); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t.TempDir(), envtestfake.NewCreated(envtestfake.NewWorld(), envspec.Host))
	cfg.Host = mon
	cfg.Profiles = []envspec.Profile{{
		Name: "host-big", Kind: envspec.Host,
		Resources: envspec.Resources{CPUs: 1, MemoryMB: 5000}, TTL: time.Hour,
	}}
	// A harness opens a manager for each station it runs, all under its
	// lab's one ID.
	cfg.ManagerID = "mgr_lab"
	if ledger != "" {
		cfg.SharedPools = map[envspec.Pool]string{envspec.PoolHost: ledger}
	}
	return openMgr(t, cfg)
}

func big(m *Manager, opts ...ProvisionOption) (Handle, error) {
	return m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "host-big"}, opts...)
}

// Managers on one machine share its memory. Each used to count only what it
// had made itself, so every one of them gave out the whole pool.
func TestManagersOnOneMachineShareAPool(t *testing.T) {
	ledger := t.TempDir()
	a, b, c := sharedManager(t, ledger), sharedManager(t, ledger), sharedManager(t, ledger)

	ha, err := big(a, NoWait())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := big(b, NoWait()); err != nil {
		t.Fatalf("5000 of 12000 were taken and a second 5000 was refused: %v", err)
	}
	if _, err := big(c, NoWait()); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("10000 of 12000 were taken and a third 5000 was let in: %v", err)
	}
	if _, err := big(a, NoWait()); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("the manager that holds 5000 was let in past the others' 5000: %v", err)
	}
	if pc := c.PoolCapacity(envspec.PoolHost); pc.ReservedMemoryMB != 10000 {
		t.Fatalf("a manager that holds nothing reports %d MiB reserved, want the 10000 the others hold", pc.ReservedMemoryMB)
	}

	// A request that waits is let in when another manager lets go.
	got := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := c.Provision(ctx, ownerA, envspec.Spec{Profile: "host-big"})
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("a request that does not fit did not wait: %v", err)
	case <-time.After(3 * sharedPublishEvery):
	}
	if err := a.Release(context.Background(), ha.EnvID); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatalf("room was given back and the waiting request was not let in: %v", err)
	}
}

// Two managers asking at the same moment for the last room: one gets it.
func TestManagersRacingForTheLastRoom(t *testing.T) {
	for round := 0; round < 5; round++ {
		ledger := t.TempDir()
		ms := []*Manager{sharedManager(t, ledger), sharedManager(t, ledger), sharedManager(t, ledger), sharedManager(t, ledger)}
		var wg sync.WaitGroup
		var mu sync.Mutex
		in := 0
		for _, m := range ms {
			wg.Add(1)
			go func(m *Manager) {
				defer wg.Done()
				_, err := big(m, NoWait())
				if err == nil {
					mu.Lock()
					in++
					mu.Unlock()
				} else if !errors.Is(err, ErrNoCapacity) {
					t.Error(err)
				}
			}(m)
		}
		wg.Wait()
		if in != 2 {
			t.Fatalf("round %d: %d requests of 5000 were let into 12000, want 2", round, in)
		}
	}
}

// A manager that closes, or whose process dies, gives its room back.
func TestAManagerThatGoesGivesItsRoomBack(t *testing.T) {
	ledger := t.TempDir()
	a, b, c := sharedManager(t, ledger), sharedManager(t, ledger), sharedManager(t, ledger)
	if _, err := big(a, NoWait()); err != nil {
		t.Fatal(err)
	}
	if _, err := big(b, NoWait()); err != nil {
		t.Fatal(err)
	}
	if _, err := big(c, NoWait()); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("a full pool let a request in: %v", err)
	}
	if err := a.Close(context.Background(), ShutdownDrain); err != nil {
		t.Fatal(err)
	}
	if _, err := big(c, NoWait()); err != nil {
		t.Fatalf("a manager closed and its room was not given back: %v", err)
	}
	// A process that dies drops its lock and leaves its file behind.
	dead := b.shared.id
	b.simulateCrash()
	if err := os.WriteFile(filepath.Join(ledger, dead+".json"), []byte(`{"cpus":1,"memory_mb":5000}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ledger, dead+".held"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := big(c, NoWait()); err != nil {
		t.Fatalf("a dead manager's record still held its room: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ledger, dead+".json")); !os.IsNotExist(err) {
		t.Fatalf("a dead manager's record was left in the ledger: %v", err)
	}
}

// A manager with no ledger keeps the whole pool to itself, as before.
func TestAManagerWithNoLedgerCountsOnlyItsOwn(t *testing.T) {
	a, b := sharedManager(t, ""), sharedManager(t, "")
	for _, m := range []*Manager{a, b, a, b} {
		if _, err := big(m, NoWait()); err != nil {
			t.Fatal(err)
		}
	}
}
