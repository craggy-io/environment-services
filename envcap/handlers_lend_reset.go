package envcap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/craggy-io/environment-services/envspec"
)

const loansFilename = "loans.json"

// lendDrain bounds how long giving a lent environment back waits for active
// borrows/commands on it to finish before returning conflict.
var lendDrain = 2 * time.Minute

type envLoan struct {
	Env      string        `json:"env"`
	Lender   string        `json:"lender"`
	Borrower string        `json:"borrower"`
	Owner    envspec.Owner `json:"owner"`
	Since    time.Time     `json:"since"`
}

func ownerSession(o envspec.Owner) string {
	if s := strings.TrimSpace(o.Session); s != "" {
		return s
	}
	return strings.TrimSpace(o.ID)
}

func borrowerOwnerFor(lender envspec.Owner, target string) envspec.Owner {
	if strings.HasPrefix(lender.ID, "lab:") {
		return envspec.Owner{ID: "lab:" + target, Session: target}
	}
	return envspec.Owner{ID: target, Session: target}
}

func (s *set) readLoansLocked() ([]envLoan, error) {
	if strings.TrimSpace(s.deps.StateDir) == "" {
		return append([]envLoan(nil), s.loans...), nil
	}
	p := filepath.Join(s.deps.StateDir, loansFilename)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []envLoan
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *set) writeLoansLocked(loans []envLoan) error {
	if strings.TrimSpace(s.deps.StateDir) == "" {
		s.loans = append([]envLoan(nil), loans...)
		return nil
	}
	if err := os.MkdirAll(s.deps.StateDir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(loans, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(s.deps.StateDir, loansFilename)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (s *set) borrowedProvision(owner envspec.Owner, profile, key string) (map[string]any, bool) {
	borrower := ownerSession(owner)
	if borrower == "" || profile == "" || key == "" {
		return nil, false
	}
	s.loansMu.Lock()
	loans, err := s.readLoansLocked()
	s.loansMu.Unlock()
	if err != nil {
		return nil, false
	}
	var matched *envLoan
	var sameProfile []envLoan
	for i := range loans {
		l := loans[i]
		if l.Borrower != borrower {
			continue
		}
		info, err := s.deps.Manager.EnvInfo(l.Env)
		if err != nil || info.Profile != profile {
			continue
		}
		if info.Spec.Key == key {
			cp := l
			matched = &cp
			break
		}
		sameProfile = append(sameProfile, l)
	}
	if matched == nil && len(sameProfile) == 1 {
		cp := sameProfile[0]
		matched = &cp
	}
	if matched == nil {
		return nil, false
	}
	info, err := s.deps.Manager.EnvInfo(matched.Env)
	if err != nil {
		return nil, false
	}
	return map[string]any{
		"env":     matched.Env,
		"info":    viewInfo(info),
		"lent_by": matched.Lender,
	}, true
}

func (s *set) keepBorrowedRelease(owner envspec.Owner, envID string) (map[string]any, bool) {
	borrower := ownerSession(owner)
	if borrower == "" || envID == "" {
		return nil, false
	}
	s.loansMu.Lock()
	loans, err := s.readLoansLocked()
	s.loansMu.Unlock()
	if err != nil {
		return nil, false
	}
	for _, l := range loans {
		if l.Borrower == borrower && l.Env == envID {
			return map[string]any{
				"env":      l.Env,
				"released": false,
				"lent_by":  l.Lender,
				"note":     "This environment was lent to " + borrower + " by " + l.Lender + " and returns to it when work ends. Nothing was released.",
			}, true
		}
	}
	return nil, false
}

func (s *set) giveBackLocked(ctx context.Context, match func(envLoan) bool) ([]string, error) {
	loans, err := s.readLoansLocked()
	if err != nil {
		return nil, err
	}
	returned := []string{}
	kept := loans[:0:0]
	var failed error
	for _, l := range loans {
		if !match(l) {
			kept = append(kept, l)
			continue
		}
		if _, err := s.deps.Manager.EnvInfo(l.Env); err != nil {
			continue // gone since
		}
		deadline := time.Now().Add(lendDrain)
		for {
			err = s.deps.Manager.TransferEnv(l.Env, l.Owner)
			if err == nil || !errors.Is(err, envspec.ErrConflict) || time.Now().After(deadline) || ctx.Err() != nil {
				break
			}
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
			}
		}
		if err != nil {
			kept = append(kept, l)
			failed = errors.Join(failed, fmt.Errorf("environment %s: %w", l.Env, err))
			continue
		}
		returned = append(returned, l.Env)
	}
	if err := s.writeLoansLocked(kept); err != nil {
		return returned, err
	}
	if failed != nil {
		return returned, &agentError{Code: "conflict", Message: fmt.Sprintf("not given back yet: %v", failed)}
	}
	return returned, nil
}

func (s *set) handleReset(ctx context.Context, _ *call) (any, error) {
	if err := requireManager(s); err != nil {
		return nil, err
	}
	owner, err := s.owner(ctx)
	if err != nil {
		return nil, err
	}
	session := ownerSession(owner)

	// Return any environments lent to this session before releasing our own.
	if session != "" {
		s.loansMu.Lock()
		_, backErr := s.giveBackLocked(ctx, func(l envLoan) bool { return l.Borrower == session })
		s.loansMu.Unlock()
		if backErr != nil {
			return nil, backErr
		}
	}

	held := s.heldEnvs(owner)
	released := make([]string, 0, len(held))
	for _, v := range held {
		res, err := s.deps.Manager.ReleaseEnv(ctx, v.Env)
		if err != nil {
			return nil, err
		}
		if s.deps.Artifacts != nil {
			op, _ := s.operation(ctx, "env.release@1", res.OperationID, v.Env, nil)
			op.Generation = res.Generation
			op.LeaseEpoch = res.LeaseEpoch
			op.Envs = []EnvIdentityRef{{Env: v.Env, Generation: res.Generation, LeaseEpoch: res.LeaseEpoch}}
			if _, rerr := s.deps.Artifacts.Run(ctx, op, func(ctx context.Context, run ArtifactRun) error {
				return run.Record(ctx, Evidence{Environment: v.Env})
			}); rerr != nil {
				return nil, rerr
			}
		}
		released = append(released, v.Env)
	}
	return map[string]any{"released": released}, nil
}

func (s *set) handleLend(ctx context.Context, call *call) (any, error) {
	if err := requireManager(s); err != nil {
		return nil, err
	}
	var in lendIn
	if err := decode(call, &in); err != nil {
		return nil, err
	}
	owner, err := s.owner(ctx)
	if err != nil {
		return nil, err
	}
	lender := ownerSession(owner)
	if lender == "" {
		return nil, &agentError{Code: "invalid", Message: "env.lend requires an owner session"}
	}
	target := strings.TrimSpace(in.To)
	if target == "" || target == lender {
		return nil, &agentError{Code: "invalid", Message: "env.lend needs another lab/session in 'to'"}
	}

	s.loansMu.Lock()
	defer s.loansMu.Unlock()

	if in.Back {
		returned, err := s.giveBackLocked(ctx, func(l envLoan) bool {
			return l.Lender == lender && l.Borrower == target
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"lent": returned}, nil
	}

	loans, err := s.readLoansLocked()
	if err != nil {
		return nil, err
	}
	var otherLoan *envLoan
	borrowerProfiles := map[string]bool{}
	borrowerHasAny := false
	for i := range loans {
		l := loans[i]
		if l.Lender != lender {
			continue
		}
		info, ierr := s.deps.Manager.EnvInfo(l.Env)
		if ierr != nil {
			continue
		}
		if l.Borrower == target {
			borrowerHasAny = true
			borrowerProfiles[info.Profile] = true
			continue
		}
		if otherLoan == nil {
			cp := l
			otherLoan = &cp
		}
	}
	if !in.Share && otherLoan != nil {
		return nil, &agentError{Code: "conflict",
			Message: fmt.Sprintf("environment %s of %s is lent to %s", otherLoan.Env, lender, otherLoan.Borrower)}
	}
	if in.Share && borrowerHasAny {
		return map[string]any{"lent": []string{}}, nil
	}

	available := s.heldEnvs(owner)
	if len(available) == 0 {
		if otherLoan != nil {
			return nil, &agentError{Code: "conflict",
				Message: fmt.Sprintf("environment %s of %s is lent to %s", otherLoan.Env, lender, otherLoan.Borrower)}
		}
		return map[string]any{"lent": []string{}}, nil
	}

	toOwner := borrowerOwnerFor(owner, target)
	pickedProfiles := map[string]bool{}
	lent := []string{}
	for _, v := range available {
		if in.Share {
			if borrowerProfiles[v.Profile] || pickedProfiles[v.Profile] {
				continue
			}
			pickedProfiles[v.Profile] = true
		}
		info, ierr := s.deps.Manager.EnvInfo(v.Env)
		if ierr != nil {
			continue
		}
		if err := s.deps.Manager.TransferEnv(v.Env, toOwner); err != nil {
			return nil, err
		}
		loans = append(loans, envLoan{
			Env:      v.Env,
			Lender:   lender,
			Borrower: target,
			Owner:    info.Owner,
			Since:    time.Now().UTC(),
		})
		lent = append(lent, v.Env)
		if err := s.writeLoansLocked(loans); err != nil {
			return nil, err
		}
	}
	return map[string]any{"lent": lent}, nil
}

func (s *set) handleInject(ctx context.Context, call *call) (any, error) {
	if err := requireManager(s); err != nil {
		return nil, err
	}
	var in injectIn
	if err := decode(call, &in); err != nil {
		return nil, err
	}
	if _, _, err := s.envOwned(ctx, in.Env); err != nil {
		return nil, err
	}
	handle := strings.TrimSpace(in.Handle)
	deliver := strings.TrimSpace(in.Deliver)
	if handle == "" {
		return nil, &agentError{Code: "invalid", Message: "env.inject requires handle"}
	}
	if deliver == "" {
		return nil, &agentError{Code: "invalid", Message: "env.inject requires deliver (env:NAME or file:/path)"}
	}
	if !strings.HasPrefix(deliver, "env:") && !strings.HasPrefix(deliver, "file:") {
		return nil, &agentError{Code: "invalid", Message: fmt.Sprintf("env.inject deliver %q must start with env: or file:", deliver)}
	}
	req := envspec.CredRequest{
		Cred:    handle,
		Deliver: deliver,
		Field:   strings.TrimSpace(in.Field),
	}
	if err := s.deps.Manager.InjectCredential(ctx, in.Env, req); err != nil {
		return nil, err
	}
	return map[string]any{
		"env":       in.Env,
		"handle":    handle,
		"delivered": deliver,
	}, nil
}
