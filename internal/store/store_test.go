package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/craggy-io/environment-services/envspec"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func provisionFixture(id string) (Env, Operation, Lease) {
	now := time.Unix(1000, 0)
	e := Env{ID: id, Kind: envspec.Container, Profile: "p", Owner: envspec.Owner{ID: "agent:a"},
		Generation: 1, Revision: 1, Desired: DesiredPresent, Phase: envspec.StateAcquiring,
		Presence: PresenceUnknown, CostPool: envspec.PoolDocker, CostMemMB: 512, Created: now}
	op := Operation{ID: "op_" + id, Env: id, Generation: 1, Kind: OpProvision,
		OwnerScope: "agent:a", RequestKey: "k1", RequestDigest: "d1",
		Outcome: OutcomePending, Created: now, Updated: now}
	lease := Lease{Env: id, LeaseID: "lease_" + id, Epoch: 1, Holder: "agent:a", State: LeaseHeld}
	return e, op, lease
}

func TestInsertProvisionIdempotentAndAtomic(t *testing.T) {
	st := testStore(t)
	now := time.Unix(1000, 0)
	e, op, lease := provisionFixture("env_a")
	if _, _, existed, err := st.InsertProvision(e, op, lease, now); err != nil || existed {
		t.Fatalf("insert: existed=%v err=%v", existed, err)
	}
	// Same key+digest: returns the prior env/op (the join point).
	e2, op2, lease2 := provisionFixture("env_b")
	gotE, gotOp, existed, err := st.InsertProvision(e2, op2, lease2, now)
	if err != nil || !existed || gotE.ID != "env_a" || gotOp.ID != op.ID {
		t.Fatalf("join: env=%s op=%s existed=%v err=%v", gotE.ID, gotOp.ID, existed, err)
	}
	// Same key, different digest: conflict.
	op2.RequestDigest = "other"
	if _, _, _, err := st.InsertProvision(e2, op2, lease2, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("digest conflict: err=%v", err)
	}
	// Event landed in the same tx.
	evs, err := st.EventsSince(context.Background(), 0, 10)
	if err != nil || len(evs) < 2 || evs[0].Kind != "env.acquiring" {
		t.Fatalf("events: %v %v", evs, err)
	}
	// Admission SUM counts acquiring envs.
	if _, mem, err := st.ReservedCost(envspec.PoolDocker); err != nil || mem != 512 {
		t.Fatalf("reserved: mem=%d err=%v", mem, err)
	}
}

func TestRevisionConditionalTransitions(t *testing.T) {
	st := testStore(t)
	now := time.Unix(1000, 0)
	e, op, lease := provisionFixture("env_a")
	e, _, _, _ = st.InsertProvision(e, op, lease, now)
	stale := e
	e, err := st.RecordInstance(e, `{"env":"env_a"}`, "img", PresencePresent, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordInstance(stale, `{}`, "", PresencePresent, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision should conflict, got %v", err)
	}
	if !st.Healthy() {
		t.Fatal("conflict must not flip store unhealthy (it is a lost race, not a failed write)") // may be false if impl marks; check below
	}
}

func TestClaimWarmOneWinner(t *testing.T) {
	st := testStore(t)
	now := time.Unix(1000, 0)
	e, op, lease := provisionFixture("env_w")
	lease.LeaseID, lease.State = "", LeaseReleased
	e.Warm = true
	e, _, _, _ = st.InsertProvision(e, op, lease, now)
	e, _ = st.RecordInstance(e, `{}`, "", PresencePresent, now)
	if _, err := st.MarkPresent(e, op.ID, now); err != nil {
		t.Fatal(err)
	}
	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			claimOp := Operation{ID: envspec.NewID("op_"), Kind: OpProvision, Created: now, Updated: now}
			claimedSpec := envspec.Spec{Profile: "p", TTL: 30 * time.Minute}
			envRow, _, won, err := st.ClaimWarm("p", envspec.Owner{ID: "agent:x"}, claimedSpec, envspec.NewID("lease_"), time.Time{}, claimOp, now)
			if err != nil {
				t.Error(err)
			}
			if won {
				if envRow.Spec.TTL != 30*time.Minute {
					t.Errorf("claimed spec TTL = %s, want 30m", envRow.Spec.TTL)
				}
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("warm claim winners = %d, want 1", wins)
	}
	l, err := st.GetLease("env_w")
	if err != nil || l.State != LeaseHeld || l.Epoch != 2 {
		t.Fatalf("lease after claim: %+v %v", l, err)
	}
}

func TestRenewLeaseFencedByEpoch(t *testing.T) {
	st := testStore(t)
	now := time.Unix(1000, 0)
	e, op, lease := provisionFixture("env_a")
	_, _, _, _ = st.InsertProvision(e, op, lease, now)
	if _, err := st.RenewLease("env_a", lease.LeaseID, 99, now.Add(time.Hour), now); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong epoch should conflict, got %v", err)
	}
	if _, err := st.RenewLease("env_a", lease.LeaseID, 1, now.Add(time.Hour), now); err != nil {
		t.Fatalf("right epoch: %v", err)
	}
}

func TestCredDropsQueueUntilCleared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, holder := range []string{"env:b", "env:a", "env:b"} {
		if err := st.QueueCredDrop(holder); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got, err := st.CredDrops(); err != nil || len(got) != 2 || got[0] != "env:a" || got[1] != "env:b" {
		t.Fatalf("queued after reopen = %v, %v", got, err)
	}
	if err := st.ClearCredDrops([]string{"env:a", "env:never"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.CredDrops(); len(got) != 1 || got[0] != "env:b" {
		t.Fatalf("queued after clearing one = %v", got)
	}
}

func TestStoreGuardsAndHelpers(t *testing.T) {
	st := testStore(t)
	now := time.Unix(1000, 0)

	// UpdateOperation conflict must not brick Healthy.
	if err := st.UpdateOperation(Operation{ID: "op_missing"}, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateOperation missing = %v, want ErrConflict", err)
	}
	if !st.Healthy() {
		t.Fatal("UpdateOperation conflict flipped store unhealthy")
	}

	// BeginRelease on missing env returns ErrNotFound and stays healthy.
	if _, _, err := st.BeginRelease(Env{ID: "env_missing"}, Operation{ID: "op_r"}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("BeginRelease missing = %v, want ErrNotFound", err)
	}
	if !st.Healthy() {
		t.Fatal("BeginRelease ErrNoRows flipped store unhealthy")
	}

	// Provision acquiring + present envs to test ReservedCostByPhase and ListLiveEnvs.
	e1, op1, lease1 := provisionFixture("env_acq")
	e1.CostCPUs, e1.CostMemMB = 1, 256
	lease1.Expires = now.Add(time.Minute)
	e1, _, _, err := st.InsertProvision(e1, op1, lease1, now)
	if err != nil {
		t.Fatal(err)
	}
	e2, op2, lease2 := provisionFixture("env_pres")
	op2.RequestKey = "k2"
	e2.CostCPUs, e2.CostMemMB = 2, 512
	lease2.Expires = now.Add(time.Minute)
	e2, _, _, err = st.InsertProvision(e2, op2, lease2, now)
	if err != nil {
		t.Fatal(err)
	}
	e2, _ = st.RecordInstance(e2, `{}`, "", PresencePresent, now)
	e2, err = st.MarkPresent(e2, op2.ID, now)
	if err != nil {
		t.Fatal(err)
	}

	pc, err := st.ReservedCostByPhase(envspec.PoolDocker)
	if err != nil || pc.AcquiringMemMB != 256 || pc.PresentMemMB != 512 || pc.AcquiringCPUs != 1 || pc.PresentCPUs != 2 {
		t.Fatalf("ReservedCostByPhase = %+v, err=%v", pc, err)
	}

	// TransferLease rejects acquiring env and rejects env with active borrow.
	if _, _, err := st.TransferLease(e1, envspec.Owner{ID: "agent:b"}, "lease_x", time.Time{}, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("TransferLease acquiring = %v, want ErrConflict", err)
	}
	if err := st.SetBorrow(e2.ID, "job_1", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.TransferLease(e2, envspec.Owner{ID: "agent:b"}, "lease_x", time.Time{}, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("TransferLease with borrow = %v, want ErrConflict", err)
	}

	// ExpireLease refuses before deadline, with wrong epoch, or with active borrow.
	if err := st.ExpireLease(e2.ID, lease2.Epoch, e2, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("ExpireLease before expiry = %v, want ErrConflict", err)
	}
	if err := st.ExpireLease(e2.ID, lease2.Epoch, e2, now.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("ExpireLease with active borrow = %v, want ErrConflict", err)
	}
	if err := st.DeleteJobBorrows("job_1"); err != nil {
		t.Fatal(err)
	}
	if err := st.ExpireLease(e2.ID, 99, e2, now.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("ExpireLease wrong epoch = %v, want ErrConflict", err)
	}
	// Exact boundary (expires == now) must expire.
	if err := st.ExpireLease(e2.ID, lease2.Epoch, e2, lease2.Expires); err != nil {
		t.Fatalf("ExpireLease at boundary: %v", err)
	}
	if !st.Healthy() {
		t.Fatal("store flipped unhealthy after conflicts")
	}

	// BeginRelease fails open OpProvision for e1.
	relOp := Operation{ID: "op_rel1", Kind: OpRelease, Outcome: OutcomePending, Created: now, Updated: now}
	e1, _, err = st.BeginRelease(e1, relOp, now)
	if err != nil {
		t.Fatal(err)
	}
	gotOp1, err := st.GetOperation(op1.ID)
	if err != nil || gotOp1.Outcome != OutcomeFailed {
		t.Fatalf("open provision op after BeginRelease = %+v, err=%v", gotOp1, err)
	}
	_, err = st.CompleteRelease(e1, relOp.ID, "destroy", PresenceAbsent, now)
	if err != nil {
		t.Fatal(err)
	}
	live, err := st.ListLiveEnvs()
	if err != nil || len(live) != 1 || live[0].ID != e2.ID {
		t.Fatalf("ListLiveEnvs = %+v, err=%v", live, err)
	}

	// Activity upsert reset + UpdateActivityState preserving desired="stopped".
	act := Activity{Env: e2.ID, Generation: e2.Generation, Name: "signal:s", Kind: ActivityCollector, Desired: "running", State: ActivityFailed, Attempts: 3, NextAttempt: now.Add(time.Minute), LastError: "boom"}
	if err := st.UpsertActivity(act); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateActivity(act); err != nil {
		t.Fatal(err)
	}
	// Re-upsert with desired="running" resets state/attempts/next_attempt/last_error.
	if err := st.UpsertActivity(Activity{Env: e2.ID, Generation: e2.Generation, Name: "signal:s", Kind: ActivityCollector, Desired: "running", State: ActivityPending}); err != nil {
		t.Fatal(err)
	}
	gotAct, err := st.GetActivity(e2.ID, e2.Generation, "signal:s")
	if err != nil || gotAct.State != ActivityPending || gotAct.Attempts != 0 || !gotAct.NextAttempt.IsZero() || gotAct.LastError != "" {
		t.Fatalf("UpsertActivity reset = %+v, err=%v", gotAct, err)
	}
	// Flip desired to stopped, then UpdateActivityState with stale Desired="running" must keep desired="stopped".
	gotAct.Desired = "stopped"
	gotAct.State = ActivityStopping
	if err := st.UpdateActivity(gotAct); err != nil {
		t.Fatal(err)
	}
	stale := gotAct
	stale.Desired = "running"
	stale.State = ActivityRunning
	if err := st.UpdateActivityState(stale); err != nil {
		t.Fatal(err)
	}
	after, _ := st.GetActivity(e2.ID, e2.Generation, "signal:s")
	if after.Desired != "stopped" || after.State != ActivityRunning {
		t.Fatalf("UpdateActivityState clobbered desired: %+v", after)
	}
}
