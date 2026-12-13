package core

import (
	"cmp"
	"context"
	"errors"

	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/store"
)

// endLeftovers is Open's sweep of what an earlier run over this Dir left
// running (Config.EndLeftovers). Every environment recorded as live, warm
// or held, gets a release that destroys it (never pooled); the op loop
// drives each like any other release, across restarts until it is
// verified gone. A resource an adapter recognises as this manager's (by
// its labels or its instance record in Dir) with no record at all is
// destroyed directly. A foreign resource is never touched.
func (m *Manager) endLeftovers(ctx context.Context) {
	rows, err := m.store.ListLiveEnvs()
	if err != nil {
		return
	}
	for _, e := range rows {
		if e.Phase.Terminal() {
			continue
		}
		op := m.newOp(e, store.OpRelease, "", "")
		op.Disposition = string(adapter.Destroy)
		_, got, err := m.store.BeginRelease(e, op, m.now())
		if err != nil || got.ID == "" {
			continue
		}
		if got.Disposition != string(adapter.Destroy) {
			// A release already open from the earlier run: it destroys too.
			got.Disposition = string(adapter.Destroy)
			_ = m.store.UpdateOperation(got, m.now())
		}
		m.emit("env.leftover", e.ID, map[string]any{"warm": e.Warm, "owner": e.Owner.ID, "op": got.ID})
	}

	var orphans []func(context.Context)
	for _, ad := range m.cfg.Adapters {
		cr, ok := ad.(adapter.Creator)
		if !ok {
			continue
		}
		cands, err := ad.Discover(ctx, adapter.Scope{ManagerID: m.cfg.ManagerID})
		if err != nil {
			continue
		}
		for _, c := range cands {
			if c.Foreign || c.Ref.EnvID == "" {
				continue
			}
			if _, err := m.store.GetEnv(c.Ref.EnvID); !errors.Is(err, store.ErrNotFound) {
				continue // recorded: its release (above) or its history owns it
			}
			orphans = append(orphans, func(ctx context.Context) {
				oc := adapter.OpContext{EnvID: c.Ref.EnvID}
				inst, err := cr.Open(ctx, oc, c.Ref)
				if err != nil || inst == nil {
					m.emit("env.leftover_failed", c.Ref.EnvID, map[string]any{"ref": refJSON(c.Ref), "error": cmp.Or(m.redact(errText(err)), "no instance")})
					return
				}
				if err := inst.Dispose(ctx, oc, adapter.Destroy); err != nil {
					m.emit("env.leftover_failed", c.Ref.EnvID, map[string]any{"ref": refJSON(c.Ref), "error": m.redact(err.Error())})
					return
				}
				m.emit("env.leftover", c.Ref.EnvID, map[string]any{"unrecorded": true, "ref": refJSON(c.Ref)})
			})
		}
	}
	if len(orphans) == 0 {
		return
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for _, destroy := range orphans {
			if m.ctx.Err() != nil {
				return
			}
			destroy(m.ctx)
		}
	}()
}
