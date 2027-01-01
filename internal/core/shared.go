package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/hostlock"
)

// A manager's own ledger covers the environments it made. A machine has one
// Docker VM and one set of memory, and more than one manager may be open on
// it: a harness opens one for each station it runs, and another process may
// hold one too. Each believed the whole pool was its own, so three analyses
// given 28 GiB each were started together in a 43 GiB VM, and the kernel
// killed one.
//
// sharedPools is the machine's ledger. Each manager keeps, for each pool, a
// file that says what it has reserved, and holds a lock beside it for as
// long as it is open. Admission adds up what the other managers say before
// it decides, under one lock for the pool, so two managers cannot both take
// the last of it. A manager that dies drops its lock, and the next reader
// removes what it left.
//
// What a manager left running after it closed without draining is not
// counted until a manager opens on its directory again.
type sharedPools struct {
	dirs map[envspec.Pool]string
	id   string

	mu   sync.Mutex
	held map[envspec.Pool]func()
	said map[envspec.Pool]sharedCost
}

type sharedCost struct {
	CPUs     float64 `json:"cpus"`
	MemoryMB int64   `json:"memory_mb"`
}

const sharedPublishEvery = 250 * time.Millisecond

// newSharedPools gives this open manager an entry of its own. A ManagerID
// does not name one: a consumer may open several managers under one ID, each
// over its own directory, and they are separate holders of the pool.
func newSharedPools(dirs map[envspec.Pool]string) *sharedPools {
	if len(dirs) == 0 {
		return nil
	}
	return &sharedPools{dirs: dirs, id: envspec.NewID("open_"), held: map[envspec.Pool]func(){}, said: map[envspec.Pool]sharedCost{}}
}

// admit takes the pool's lock. Whoever holds it is deciding whether a
// request fits, or saying what it has reserved. With no ledger for the pool
// it takes nothing.
func (s *sharedPools) admit(ctx context.Context, pool envspec.Pool) (func(), error) {
	if s == nil || s.dirs[pool] == "" {
		return func() {}, nil
	}
	return hostlock.Lock(ctx, filepath.Join(s.dirs[pool], "admit.lock"))
}

// others adds up what every other live manager has reserved in the pool.
// The caller holds the pool's lock.
func (s *sharedPools) others(pool envspec.Pool) (sharedCost, error) {
	var sum sharedCost
	if s == nil || s.dirs[pool] == "" {
		return sum, nil
	}
	entries, err := os.ReadDir(s.dirs[pool])
	if err != nil {
		if os.IsNotExist(err) {
			return sum, nil
		}
		return sum, err
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".held")
		if !ok || id == s.id {
			continue
		}
		base := filepath.Join(s.dirs[pool], id)
		// A lock nobody holds is a manager that has gone.
		if release, free, lerr := hostlock.TryLock(base + ".held"); lerr == nil && free {
			_ = os.Remove(base + ".json")
			release()
			_ = os.Remove(base + ".held")
			continue
		}
		body, rerr := os.ReadFile(base + ".json")
		if rerr != nil {
			continue // it has reserved nothing yet
		}
		var c sharedCost
		if json.Unmarshal(body, &c) == nil {
			sum.CPUs += c.CPUs
			sum.MemoryMB += c.MemoryMB
		}
	}
	return sum, nil
}

// say records what this manager has reserved in the pool. The caller holds
// the pool's lock.
func (s *sharedPools) say(pool envspec.Pool, c sharedCost) error {
	if s == nil || s.dirs[pool] == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	base := filepath.Join(s.dirs[pool], s.id)
	if s.held[pool] == nil {
		release, ok, err := hostlock.TryLock(base + ".held")
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("pool ledger entry %s is held by another manager", base)
		}
		s.held[pool] = release
	} else if s.said[pool] == c {
		return nil
	}
	body, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := base + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, base+".json"); err != nil {
		return err
	}
	s.said[pool] = c
	return nil
}

// close takes this manager out of the ledger.
func (s *sharedPools) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for pool, release := range s.held {
		base := filepath.Join(s.dirs[pool], s.id)
		_ = os.Remove(base + ".json")
		release()
		_ = os.Remove(base + ".held")
	}
	s.held = map[envspec.Pool]func(){}
}

// publishShared says what this manager has reserved in each shared pool.
// provMu is held, so it never runs between an admission and the row that
// admission made room for.
func (m *Manager) publishShared() {
	for pool := range m.shared.dirs {
		m.provMu.Lock()
		if release, err := m.shared.admit(m.ctx, pool); err == nil {
			if cpus, mem, err := m.store.ReservedCost(pool); err == nil {
				_ = m.shared.say(pool, sharedCost{CPUs: cpus, MemoryMB: mem})
			}
			release()
		}
		m.provMu.Unlock()
	}
}

// sharedLoop keeps the ledger in step with what this manager releases.
// Admission says at once what it takes, so the ledger is never too low for
// longer than a release takes to show.
func (m *Manager) sharedLoop() {
	defer m.wg.Done()
	t := time.NewTicker(sharedPublishEvery)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
			m.publishShared()
		}
	}
}
