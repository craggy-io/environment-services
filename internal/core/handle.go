package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/store"
	"github.com/craggy-io/environment-services/internal/xfer"
)

// Handle is a lease-aware value: env, generation, lease ID and epoch.
// The runtime env object never escapes; every operation re-validates
// the handle via checkHandle, so a handle from before reassignment
// (warm claim, transfer, pool return) is permanently stale.
type Handle struct {
	m          *Manager
	EnvID      string
	Generation int64
	LeaseID    string
	Epoch      int64

	// borrowJob, when set, authorises via a live borrow instead of the
	// holder lease (managed-service borrowers).
	borrowJob string

	// allowAcquiring permits internal credential account injectors to use a
	// handle while the environment is still in the acquiring barrier.
	allowAcquiring bool
}

var _ envspec.Handle = Handle{}

// checkHandle is the one epoch fence for Exec/Push/Pull/Snapshot/Stat/ListFS/
// Manifest/Reset/device access. It enforces present phase & desired state
// (unless h.allowAcquiring is set for internal credential injection). There is
// no renew-on-use: checking never extends.
func (m *Manager) checkHandle(h Handle) (store.Env, *runtimeEnv, error) {
	e, err := m.checkHandleLease(h)
	if err != nil {
		return e, nil, err
	}
	if e.Desired != store.DesiredPresent {
		return e, nil, fmt.Errorf("%w: environment %s is %s", ErrStaleHandle, h.EnvID, e.Phase)
	}
	if e.Phase != envspec.StatePresent && !(h.allowAcquiring && e.Phase == envspec.StateAcquiring) {
		if e.Phase == envspec.StateAcquiring {
			return e, nil, fmt.Errorf("%w: environment %s is %s", envspec.ErrNotReady, h.EnvID, e.Phase)
		}
		return e, nil, fmt.Errorf("%w: environment %s is %s", ErrStaleHandle, h.EnvID, e.Phase)
	}
	r := m.refreshRuntimeEnv(h.EnvID)
	if r == nil || r.generation != h.Generation {
		return e, nil, fmt.Errorf("%w: environment %s not running under this manager", ErrEnvironmentLost, h.EnvID)
	}
	return e, r, nil
}

// checkHandleLease verifies generation and lease/borrow authority without
// requiring StatePresent (used by Release so a holder can release an acquiring
// or retry a releasing env).
func (m *Manager) checkHandleLease(h Handle) (store.Env, error) {
	e, err := m.freshEnv(h.EnvID)
	if err != nil {
		return e, err
	}
	if e.Generation != h.Generation {
		return e, fmt.Errorf("%w: generation %d, env is %d", ErrStaleHandle, h.Generation, e.Generation)
	}
	if h.borrowJob != "" {
		bs, berr := m.store.Borrows(h.EnvID)
		if berr != nil {
			return e, berr
		}
		live := false
		for _, b := range bs {
			if b.Job == h.borrowJob && (b.Expires.IsZero() || m.now().Before(b.Expires)) {
				live = true
			}
		}
		if !live {
			return e, fmt.Errorf("%w: borrow %s not live", ErrStaleHandle, h.borrowJob)
		}
	} else {
		lease, lerr := m.store.GetLease(h.EnvID)
		if lerr != nil {
			return e, lerr
		}
		if lease.State != store.LeaseHeld || lease.LeaseID != h.LeaseID || lease.Epoch != h.Epoch {
			return e, fmt.Errorf("%w: lease %s epoch %d not held", ErrStaleHandle, h.LeaseID, h.Epoch)
		}
		if !lease.Expires.IsZero() && !m.now().Before(lease.Expires) {
			return e, fmt.Errorf("%w: lease expired", ErrStaleHandle)
		}
	}
	return e, nil
}

func (h Handle) ID() string { return h.EnvID }

// Info snapshots the environment.
func (h Handle) Info() envspec.Info {
	info, _ := h.m.Info(h.EnvID)
	return info
}

func operationError(ctx context.Context, err error) error {
	cause := context.Cause(ctx)
	if errors.Is(cause, ErrEnvironmentLost) {
		if err == nil {
			return ErrEnvironmentLost
		}
		return fmt.Errorf("%w: %v", ErrEnvironmentLost, err)
	}
	if errors.Is(cause, ErrClosed) {
		if err == nil {
			return ErrClosed
		}
		return fmt.Errorf("%w: %v", ErrClosed, err)
	}
	return err
}

const inlineCap = 64 << 10

// tailBuffer is an io.Writer retaining at most cap trailing bytes in a bounded
// ring buffer, avoiding unbounded memory growth on chatty commands.
type tailBuffer struct {
	buf  []byte
	cap  int
	pos  int
	full bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if t.cap <= 0 || n == 0 {
		return n, nil
	}
	if !t.full {
		if len(t.buf)+n <= t.cap {
			t.buf = append(t.buf, p...)
			if len(t.buf) == t.cap {
				t.pos = 0
				t.full = true
			}
			return n, nil
		}
		ring := make([]byte, t.cap)
		if n >= t.cap {
			copy(ring, p[n-t.cap:])
		} else {
			keep := t.cap - n
			copy(ring, t.buf[len(t.buf)-keep:])
			copy(ring[keep:], p)
		}
		t.buf = ring
		t.pos = 0
		t.full = true
		return n, nil
	}
	if n >= t.cap {
		copy(t.buf, p[n-t.cap:])
		t.pos = 0
		return n, nil
	}
	first := t.cap - t.pos
	if n <= first {
		copy(t.buf[t.pos:], p)
		t.pos += n
		if t.pos == t.cap {
			t.pos = 0
		}
		return n, nil
	}
	copy(t.buf[t.pos:], p[:first])
	copy(t.buf, p[first:])
	t.pos = n - first
	return n, nil
}

func (t *tailBuffer) Bytes() []byte {
	if !t.full {
		if len(t.buf) == 0 {
			return nil
		}
		return append([]byte(nil), t.buf...)
	}
	out := make([]byte, t.cap)
	n := copy(out, t.buf[t.pos:])
	copy(out[n:], t.buf[:t.pos])
	return out
}

// execProcess starts one streaming command against a checked runtime,
// with credential env merged. Output is teed to env.process@1.
func (m *Manager) execProcess(ctx context.Context, e store.Env, r *runtimeEnv, cmd adapter.ExecCmd) (*adapter.Process, string, error) {
	ex, ok := r.inst.(adapter.Executor)
	if !ok {
		return nil, "", fmt.Errorf("%w: exec on %s", adapter.ErrUnsupported, e.Kind)
	}
	r.mu.Lock()
	waiting := r.credsWaiting
	r.mu.Unlock()
	if waiting && m.cfg.Credentials != nil {
		if rerr := m.rehydrateCreds(ctx, r); rerr != nil && !errors.Is(rerr, ErrNoCall) {
			return nil, "", rerr
		}
	}
	r.mu.Lock()
	if len(r.credEnv) > 0 {
		env := make(map[string]string, len(r.credEnv)+len(cmd.Env))
		for k, v := range r.credEnv {
			env[k] = v
		}
		for k, v := range cmd.Env {
			env[k] = v
		}
		cmd.Env = env
	}
	r.mu.Unlock()
	if cmd.User == "root" {
		if cr, ok := r.inst.(adapter.ComponentReporter); ok {
			_ = cr.EnsureComponent(ctx, "root")
		}
	}
	opCtx, done := r.operationContext(ctx)
	oc := adapter.OpContext{EnvID: e.ID, Generation: e.Generation}
	p, err := ex.Exec(opCtx, oc, cmd)
	if err != nil {
		done()
		return nil, "", operationError(opCtx, err)
	}
	procID := envspec.NewID("proc_")
	out := m.teeProcess(e, p, procID, done, opCtx)
	return out, procID, nil
}

// teeProcess tees output to env.process@1 while passing it through.
func (m *Manager) teeProcess(e store.Env, p *adapter.Process, procID string, done func(), opCtx context.Context) *adapter.Process {
	tee := func(rd io.Reader, stream string) io.Reader {
		if rd == nil {
			return nil
		}
		pr, pw := io.Pipe()
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, err := rd.Read(buf)
				if n > 0 {
					if m.cfg.Signals != nil {
						chunk := append([]byte(nil), buf[:n]...)
						m.cfg.Signals.Publish(envspec.SignalEvent{
							Stream: envspec.StreamEnvProcess, Source: e.ID, Collector: procID,
							Data: envspec.ProcessData{Proc: procID, Stream: stream, Text: string(chunk)},
						})
						_, _ = pw.Write(chunk)
					} else {
						_, _ = pw.Write(buf[:n])
					}
				}
				if err != nil {
					if errors.Is(err, io.EOF) {
						_ = pw.Close()
					} else {
						pw.CloseWithError(err)
					}
					return
				}
			}
		}()
		return pr
	}
	out := adapter.NewProcess(tee(p.Stdout, "stdout"), tee(p.Stderr, "stderr"), p.Stdin,
		func() (int, error) {
			code, err := p.Wait()
			err = operationError(opCtx, err)
			done()
			return code, err
		}, func(sig string) error { return p.Signal(sig) })
	out.SetPID(p.PID())
	return out
}

// ExecCapture runs one command to completion (bounded tails returned).
func (m *Manager) ExecCapture(ctx context.Context, h Handle, cmd envspec.Cmd) ([]byte, []byte, int, error) {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return nil, nil, -1, err
	}
	return m.execCapture(ctx, e, r, cmd)
}

func (m *Manager) execCapture(ctx context.Context, e store.Env, r *runtimeEnv, cmd envspec.Cmd) ([]byte, []byte, int, error) {
	p, _, err := m.execProcess(ctx, e, r, adapter.ExecCmd{Argv: cmd.Argv, Env: cmd.Env, Timeout: cmd.Timeout})
	if err != nil {
		return nil, nil, -1, err
	}
	outBuf := tailBuffer{cap: inlineCap}
	errBuf := tailBuffer{cap: inlineCap}
	done := make(chan struct{}, 2)
	for _, s := range []struct {
		r io.Reader
		w *tailBuffer
	}{{p.Stdout, &outBuf}, {p.Stderr, &errBuf}} {
		go func(rd io.Reader, w *tailBuffer) {
			if rd != nil {
				_, _ = io.Copy(w, rd)
			}
			done <- struct{}{}
		}(s.r, s.w)
	}
	exit, err := p.Wait()
	<-done
	<-done
	return outBuf.Bytes(), errBuf.Bytes(), exit, err
}

// Exec implements envspec.Handle.
func (h Handle) Exec(ctx context.Context, cmd envspec.Cmd) ([]byte, []byte, int, error) {
	return h.m.ExecCapture(ctx, h, cmd)
}

// ExecStream starts a streaming command (services, capability layer).
func (m *Manager) ExecStream(ctx context.Context, h Handle, cmd adapter.ExecCmd) (*adapter.Process, string, error) {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return nil, "", err
	}
	return m.execProcess(ctx, e, r, cmd)
}

// push moves a Source tree into an env through the instance's archive
// transfer port (docker archive API, host tar, tar over adb).
func (m *Manager) push(ctx context.Context, e store.Env, r *runtimeEnv, src envspec.Source, dst string, o xfer.Options) (envspec.TransferStats, error) {
	tr, err := requireTransferrer(e, r)
	if err != nil {
		return envspec.TransferStats{}, err
	}
	oc := adapter.OpContext{EnvID: e.ID, Generation: e.Generation}
	opCtx, done := r.operationContext(ctx)
	defer done()
	if o.Delta {
		if st, err, handled := m.deltaPush(opCtx, e, r, tr, src, dst, o); handled {
			return st, operationError(opCtx, err)
		}
	}
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	var st envspec.TransferStats
	go func() {
		var err error
		st, err = xfer.WriteTar(opCtx, src, pw, o)
		_ = pw.CloseWithError(err)
		errCh <- err
	}()
	err = tr.PutArchive(opCtx, oc, dst, pr)
	_ = pr.CloseWithError(err)
	if werr := <-errCh; err == nil {
		err = werr
	}
	return st, operationError(opCtx, err)
}

func (m *Manager) deltaPush(ctx context.Context, e store.Env, r *runtimeEnv, tr adapter.Transferrer, src envspec.Source, dst string, o xfer.Options) (envspec.TransferStats, error, bool) {
	oc := adapter.OpContext{EnvID: e.ID, Generation: e.Generation}
	dstMan, err, ok := m.manifestOf(ctx, e, r, dst)
	if !ok {
		return envspec.TransferStats{}, nil, false
	}
	if err != nil {
		return envspec.TransferStats{}, err, true
	}
	srcMan, err := xfer.Manifest(ctx, src)
	if err != nil {
		return envspec.TransferStats{}, err, true
	}
	send, del := xfer.Diff(srcMan, dstMan, o.Mirror)
	only := map[string]bool{}
	for _, e2 := range send {
		only[e2.Path] = true
	}
	writeOpts := o
	if len(del) > 0 {
		var body bytes.Buffer
		for _, d := range del {
			body.WriteString(d + "\n")
		}
		extra := make(map[string][]byte, len(o.ExtraFiles)+1)
		for k, v := range o.ExtraFiles {
			extra[k] = v
		}
		extra[xfer.DeleteListName] = body.Bytes()
		writeOpts.ExtraFiles = extra
	}
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	var st envspec.TransferStats
	go func() {
		var err error
		st, err = xfer.WriteTarSubset(ctx, src, only, pw, writeOpts)
		_ = pw.CloseWithError(err)
		errCh <- err
	}()
	perr := tr.PutArchive(ctx, oc, dst, pr)
	_ = pr.CloseWithError(perr)
	if werr := <-errCh; perr == nil {
		perr = werr
	}
	st.Skipped = int64(len(srcMan) - len(send))
	return st, perr, true
}

// pull reads a tree out of an env into a Sink.
func (m *Manager) pull(ctx context.Context, e store.Env, r *runtimeEnv, src string, dst envspec.Sink, o xfer.Options) (envspec.TransferStats, error) {
	tr, err := requireTransferrer(e, r)
	if err != nil {
		return envspec.TransferStats{}, err
	}
	oc := adapter.OpContext{EnvID: e.ID, Generation: e.Generation}
	opCtx, done := r.operationContext(ctx)
	defer done()
	rc, err := tr.GetArchive(opCtx, oc, src)
	if err != nil {
		return envspec.TransferStats{}, operationError(opCtx, err)
	}
	st, err := xfer.ReadTar(opCtx, rc, dst, o)
	if cerr := rc.Close(); err == nil {
		err = cerr
	}
	return st, operationError(opCtx, err)
}

// requireTransferrer returns the instance's archive port, or
// ErrUnsupported when its runtime has no file transfer.
func requireTransferrer(e store.Env, r *runtimeEnv) (adapter.Transferrer, error) {
	tr, ok := r.inst.(adapter.Transferrer)
	if !ok {
		return nil, fmt.Errorf("%w: transfer on %s", adapter.ErrUnsupported, e.Kind)
	}
	return tr, nil
}

// manifestOf returns a tree manifest via the instance fast path.
func (m *Manager) manifestOf(ctx context.Context, e store.Env, r *runtimeEnv, root string) ([]envspec.Entry, error, bool) {
	if mf, ok := r.inst.(adapter.Manifestor); ok {
		man, err := mf.Manifest(ctx, adapter.OpContext{EnvID: e.ID, Generation: e.Generation}, root)
		return man, err, true
	}
	return nil, nil, false
}

// Push implements envspec.Handle.
func (h Handle) Push(ctx context.Context, src envspec.Source, dst string) error {
	_, err := h.m.Push(ctx, h, src, dst, xfer.Options{})
	return err
}

// Pull implements envspec.Handle.
func (h Handle) Pull(ctx context.Context, src string, dst envspec.Sink) error {
	_, err := h.m.Pull(ctx, h, src, dst, xfer.Options{})
	return err
}

// Push is Push with transfer options (capability layer).
func (m *Manager) Push(ctx context.Context, h Handle, src envspec.Source, dst string, o xfer.Options) (envspec.TransferStats, error) {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return envspec.TransferStats{}, err
	}
	return m.push(ctx, e, r, src, dst, o)
}

// Pull is Pull with transfer options.
func (m *Manager) Pull(ctx context.Context, h Handle, src string, dst envspec.Sink, o xfer.Options) (envspec.TransferStats, error) {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return envspec.TransferStats{}, err
	}
	return m.pull(ctx, e, r, src, dst, o)
}

// Release implements envspec.Handle: holder-initiated release requires
// the live holder lease (borrower handles cannot release the env).
func (h Handle) Release(ctx context.Context) error {
	if h.borrowJob != "" {
		return fmt.Errorf("%w: borrowers cannot release the environment", envspec.ErrConflict)
	}
	if _, err := h.m.checkHandleLease(h); err != nil {
		// A stale handle's Release is a no-op success for terminal envs,
		// an error while someone else holds it.
		if e, ferr := h.m.freshEnv(h.EnvID); ferr == nil && e.Phase.Terminal() {
			return nil
		}
		return err
	}
	return h.m.Release(ctx, h.EnvID)
}

// RenewLease extends this handle's lease.
func (h Handle) RenewLease() error { return h.m.RenewLease(h) }

// Instance returns the adapter instance behind a checked handle
// (assembly use: AndroidDevice extraction). Holders never see it.
func (m *Manager) Instance(h Handle) (adapter.Instance, error) {
	_, r, err := m.checkHandle(h)
	if err != nil {
		return nil, err
	}
	return r.inst, nil
}

// Snapshot/Restore/Snapshots over a checked handle.
func (m *Manager) Snapshot(ctx context.Context, h Handle, name string) error {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return err
	}
	sn, ok := r.inst.(adapter.Snapshotter)
	if !ok {
		return fmt.Errorf("%w: snapshots on %s", adapter.ErrUnsupported, e.Kind)
	}
	opCtx, done := r.operationContext(ctx)
	defer done()
	return operationError(opCtx, sn.Save(opCtx, adapter.OpContext{EnvID: e.ID, Generation: e.Generation}, name))
}

func (m *Manager) Restore(ctx context.Context, h Handle, name string) error {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return err
	}
	sn, ok := r.inst.(adapter.Snapshotter)
	if !ok {
		return fmt.Errorf("%w: snapshots on %s", adapter.ErrUnsupported, e.Kind)
	}
	opCtx, done := r.operationContext(ctx)
	defer done()
	return operationError(opCtx, sn.Load(opCtx, adapter.OpContext{EnvID: e.ID, Generation: e.Generation}, name))
}

func (m *Manager) Snapshots(ctx context.Context, h Handle) ([]string, error) {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return nil, err
	}
	sn, ok := r.inst.(adapter.Snapshotter)
	if !ok {
		return nil, fmt.Errorf("%w: snapshots on %s", adapter.ErrUnsupported, e.Kind)
	}
	opCtx, done := r.operationContext(ctx)
	defer done()
	snaps, serr := sn.Snapshots(opCtx, adapter.OpContext{EnvID: e.ID, Generation: e.Generation})
	return snaps, operationError(opCtx, serr)
}

// Stat/List over a checked handle.
func (m *Manager) Stat(ctx context.Context, h Handle, path string) (envspec.Entry, error) {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return envspec.Entry{}, err
	}
	opCtx, done := r.operationContext(ctx)
	defer done()
	oc := adapter.OpContext{EnvID: e.ID, Generation: e.Generation}
	if lf, ok := r.inst.(adapter.FSLister); ok {
		entry, serr := lf.StatFS(opCtx, oc, path)
		return entry, operationError(opCtx, serr)
	}
	return envspec.Entry{}, fmt.Errorf("%w: stat on %s", adapter.ErrUnsupported, e.Kind)
}

func (m *Manager) ListFS(ctx context.Context, h Handle, path string, recursive bool, limit int) ([]envspec.Entry, error) {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return nil, err
	}
	opCtx, done := r.operationContext(ctx)
	defer done()
	oc := adapter.OpContext{EnvID: e.ID, Generation: e.Generation}
	if lf, ok := r.inst.(adapter.FSLister); ok && !recursive {
		entries, lerr := lf.ListFS(opCtx, oc, path)
		if lerr != nil {
			return nil, operationError(opCtx, lerr)
		}
		if limit > 0 && len(entries) > limit {
			entries = entries[:limit]
		}
		return entries, nil
	}
	man, merr, ok := m.manifestOf(opCtx, e, r, path)
	if !ok {
		return nil, fmt.Errorf("%w: list on %s", adapter.ErrUnsupported, e.Kind)
	}
	if merr != nil {
		return nil, operationError(opCtx, merr)
	}
	if limit > 0 && len(man) > limit {
		man = man[:limit]
	}
	return man, nil
}

// Manifest returns a tree manifest over a checked handle.
func (m *Manager) Manifest(ctx context.Context, h Handle, root string) ([]envspec.Entry, error) {
	e, r, err := m.checkHandle(h)
	if err != nil {
		return nil, err
	}
	opCtx, done := r.operationContext(ctx)
	defer done()
	man, merr, ok := m.manifestOf(opCtx, e, r, root)
	if !ok {
		return nil, fmt.Errorf("%w: manifest on %s", adapter.ErrUnsupported, e.Kind)
	}
	return man, operationError(opCtx, merr)
}
