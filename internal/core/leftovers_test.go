package core

import (
	"context"
	"testing"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/envtestfake"
)

// warmOne provisions an environment of the reuse profile and releases it,
// which keeps it idle in the warm pool.
func warmOne(t *testing.T, m *Manager) string {
	t.Helper()
	h, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake-reuse"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Release(context.Background(), h.EnvID); err != nil {
		t.Fatal(err)
	}
	if row, _ := m.store.GetEnv(h.EnvID); !row.Warm || row.Phase != envspec.StatePresent {
		t.Fatalf("after release: warm=%v phase=%s, want a warm present env", row.Warm, row.Phase)
	}
	return h.EnvID
}

// A warm environment is listed, and only it, by a Warm filter.
func TestListWarmFilter(t *testing.T) {
	world := envtestfake.NewWorld()
	m := openMgr(t, testConfig(t.TempDir(), envtestfake.NewCreated(world, envspec.Container)))
	held, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	warm := warmOne(t, m)
	got := m.List(Filter{Live: true, Warm: true})
	if len(got) != 1 || got[0].ID != warm || !got[0].Warm {
		t.Fatalf("warm list = %+v, want only %s", got, warm)
	}
	if all := m.List(Filter{Live: true}); len(all) != 2 {
		t.Fatalf("live list = %d envs, want %s and %s", len(all), held.EnvID, warm)
	}
}

// Nothing outlives a drained manager: the idle warm environment is
// destroyed with the held one, not kept for the next Open.
func TestDrainDestroysTheWarmPool(t *testing.T) {
	world := envtestfake.NewWorld()
	m, err := Open(context.Background(), testConfig(t.TempDir(), envtestfake.NewCreated(world, envspec.Container)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake"}); err != nil {
		t.Fatal(err)
	}
	warmOne(t, m)
	if world.Count() != 2 {
		t.Fatalf("resources before drain = %d, want 2", world.Count())
	}
	if err := m.Close(context.Background(), ShutdownDrain); err != nil {
		t.Fatal(err)
	}
	if n := world.Count(); n != 0 {
		t.Fatalf("resources after drain = %d, want 0", n)
	}
}

// Open with EndLeftovers destroys what a run that died left over the same
// Dir: the held environment, the warm one (not pooled again) and one of
// its own resources it never recorded. Another manager's is left alone.
func TestEndLeftoversDestroysWhatAnEarlierRunLeft(t *testing.T) {
	dir := t.TempDir()
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	m1 := openMgr(t, testConfig(dir, created))
	held, err := m1.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	warm := warmOne(t, m1)
	m1.simulateCrash()
	orphan := world.Plant("env_orphan1", false)
	foreign := world.Plant("env_foreign1", true)

	cfg := testConfig(dir, created)
	cfg.EndLeftovers = true
	m2 := openMgr(t, cfg)
	eventually(t, "leftovers destroyed", func() bool {
		return world.Get(adapter.NameFor(held.EnvID)) == nil && world.Get(adapter.NameFor(warm)) == nil && world.Get(orphan.Name) == nil
	})
	for _, id := range []string{held.EnvID, warm} {
		eventually(t, id+" released", func() bool {
			e, err := m2.store.GetEnv(id)
			return err == nil && e.Phase == envspec.StateReleased
		})
	}
	if world.Get(foreign.Name) == nil {
		t.Fatal("another manager's resource was destroyed")
	}
	if got := m2.List(Filter{Live: true}); len(got) != 0 {
		t.Fatalf("live after the sweep = %+v, want none", got)
	}
}

// Without EndLeftovers a reopen takes its environments up again: a
// manager reopened to load new profiles keeps what is in use.
func TestReopenKeepsEnvironmentsWithoutEndLeftovers(t *testing.T) {
	dir := t.TempDir()
	world := envtestfake.NewWorld()
	created := envtestfake.NewCreated(world, envspec.Container)
	m1 := openMgr(t, testConfig(dir, created))
	held, err := m1.Provision(context.Background(), ownerA, envspec.Spec{Profile: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	warm := warmOne(t, m1)
	if err := m1.Close(context.Background(), ShutdownDisconnect); err != nil {
		t.Fatal(err)
	}
	m2 := openMgr(t, testConfig(dir, created))
	m2.ReconcileOnce(context.Background())
	for _, id := range []string{held.EnvID, warm} {
		if e, err := m2.store.GetEnv(id); err != nil || e.Phase != envspec.StatePresent {
			t.Fatalf("%s after reopen: %+v %v, want present", id, e.Phase, err)
		}
	}
	if world.Count() != 2 {
		t.Fatalf("resources after reopen = %d, want 2", world.Count())
	}
}

// Destroy ends an environment for good. Release of a reusable profile's
// environment keeps it warm, and Release of the warm one pools it again, so
// without Destroy an operator could not end an idle emulator.
func TestDestroyEndsHeldAndWarmEnvironments(t *testing.T) {
	world := envtestfake.NewWorld()
	m := openMgr(t, testConfig(t.TempDir(), envtestfake.NewCreated(world, envspec.Container)))
	ctx := context.Background()

	warm := warmOne(t, m)
	if err := m.Release(ctx, warm); err != nil {
		t.Fatal(err)
	}
	if world.Count() != 1 {
		t.Fatalf("resources after releasing the warm env = %d, want it still pooled", world.Count())
	}
	if err := m.Destroy(ctx, warm); err != nil {
		t.Fatal(err)
	}
	if n := world.Count(); n != 0 {
		t.Fatalf("resources after destroying the warm env = %d, want 0", n)
	}

	held, err := m.Provision(ctx, ownerA, envspec.Spec{Profile: "fake-reuse"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Destroy(ctx, held.EnvID); err != nil {
		t.Fatal(err)
	}
	if n := world.Count(); n != 0 {
		t.Fatalf("resources after destroying the held env = %d, want 0 (not pooled)", n)
	}
	if got := m.List(Filter{Live: true}); len(got) != 0 {
		t.Fatalf("live after destroy = %+v", got)
	}
	if err := m.Destroy(ctx, held.EnvID); err != nil {
		t.Fatalf("second destroy: %v", err)
	}
}
