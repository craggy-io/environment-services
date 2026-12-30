package docker

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"iter"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/xfer"
	"github.com/craggy-io/foundation-kit/fsx"
)

// Labels on artifact volumes and on the containers that fill them. Neither
// carries craggy.env, so environment recovery never sees them.
const (
	LabelVolumeStore    = "craggy.volume.store"
	LabelVolumeArtifact = "craggy.volume.artifact"
	LabelVolumeFill     = "craggy.volume.fill" // on a fill container: the volume it fills
)

// DefaultVolumeLimit is the size cap of a volume store that names none.
const DefaultVolumeLimit = 20 << 30

const (
	volumeKeyVersion = "1" // bump when the same artifact would fill differently
	volumeTarget     = "/craggy-volume"
	volumePoll       = 50 * time.Millisecond
	volumeCleanup    = 30 * time.Second
	volumeBlock      = 4096
)

// Volumes keeps one Docker volume per artifact, filled once and mounted
// read-only from then on. Several managers and processes may share one
// directory:
//
//   - <key>.lock is held while a volume is filled, checked, mounted or
//     removed. The system drops it with the process.
//   - <key>.json is written only after a complete, verified and synced fill.
//     A volume no record names is never mounted: it is what an interrupted
//     fill left, and the next fill removes it.
//   - A container that mounts a volume is its lease. Docker refuses to remove
//     a volume any container refers to, running or not, so the lease needs
//     no record, survives a crash and ends with the container.
type Volumes struct {
	cli   engine
	dir   string
	limit int64
	store string
	now   func() time.Time
}

// volumeRecord says that a volume holds all of an artifact.
type volumeRecord struct {
	Artifact string    `json:"artifact"`
	Volume   string    `json:"volume"`
	Files    int64     `json:"files"`
	Bytes    int64     `json:"bytes"` // disk the tree takes, by whole blocks
	Used     time.Time `json:"used"`
}

// UseVolumes lets the adapter mount artifacts, keeping its records in dir and
// unused volumes under limit bytes (DefaultVolumeLimit when zero).
func (a *Adapter) UseVolumes(dir string, limit int64) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return err
	}
	// The store is named after its directory, so one deleted and made again
	// still recognises, and clears, the volumes of the first.
	id := abs
	if runtime.GOOS == "windows" {
		id = strings.ToLower(id)
	}
	sum := sha256.Sum256([]byte(id))
	a.volumes = &Volumes{cli: a.cli, dir: abs, limit: cmp.Or(limit, DefaultVolumeLimit),
		store: hex.EncodeToString(sum[:8]), now: time.Now}
	return nil
}

// DropVolumes removes every volume of the store that no container uses. It is
// for a store nothing will open again.
func (a *Adapter) DropVolumes(ctx context.Context) error {
	if a.volumes == nil {
		return nil
	}
	if err := a.volumes.sweep(ctx, ""); err != nil {
		return err
	}
	return a.volumes.trimTo(ctx, 0, 0)
}

func volumeKey(artifact string) string {
	sum := sha256.Sum256([]byte(volumeKeyVersion + "\x00" + artifact))
	return hex.EncodeToString(sum[:16])
}

func (v *Volumes) recordPath(key string) string { return filepath.Join(v.dir, key+".json") }

// lock waits for the key's lock.
func (v *Volumes) lock(ctx context.Context, key string) (*fsx.Lock, error) {
	for {
		l, err := fsx.TryLock(filepath.Join(v.dir, key+".lock"))
		if err == nil || !errors.Is(err, fsx.ErrLocked) {
			return l, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(volumePoll):
		}
	}
}

// read returns the key's record. One that cannot be read counts as none: the
// volume is then filled again.
func (v *Volumes) read(key string) (volumeRecord, bool) {
	var rec volumeRecord
	b, err := fsx.ReadFile(v.recordPath(key))
	if err != nil || json.Unmarshal(b, &rec) != nil || rec.Volume == "" || volumeKey(rec.Artifact) != key {
		return volumeRecord{}, false
	}
	return rec, true
}

func (v *Volumes) write(key string, rec volumeRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return fsx.WriteFile(v.recordPath(key), b, 0o644)
}

func (v *Volumes) forget(key string) error {
	if err := os.Remove(v.recordPath(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// present reports whether the recorded volume is still the one that was
// filled. Docker makes an empty volume for a name that is gone, and that one
// has no labels.
func (v *Volumes) present(ctx context.Context, rec volumeRecord) (bool, error) {
	res, err := v.cli.VolumeInspect(ctx, rec.Volume, client.VolumeInspectOptions{})
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, engineErr(err)
	}
	l := res.Volume.Labels
	return l[LabelVolumeStore] == v.store && l[LabelVolumeArtifact] == rec.Artifact, nil
}

// heldMounts are the mounts of one container about to be created, with the
// locks that keep their volumes in place until the container refers to them.
type heldMounts struct {
	v      *Volumes
	mounts []mount.Mount
	recs   []volumeRecord
	locks  []*fsx.Lock
}

func (h *heldMounts) release() {
	for _, l := range h.locks {
		_ = l.Unlock()
	}
	h.locks = nil
}

// confirm checks, once a container refers to the volumes, that each is the
// one that was filled.
func (h *heldMounts) confirm(ctx context.Context) error {
	for _, rec := range h.recs {
		ok, err := h.v.present(ctx, rec)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("docker: the volume of artifact %s was removed while it was being mounted; provision again", rec.Artifact)
		}
	}
	return nil
}

// hold makes every mount's volume ready, filling those that are not. The
// caller releases the result once its container exists.
func (v *Volumes) hold(ctx context.Context, image string, mounts []envspec.Mount, sources adapter.MountSources, report func(done, total int64)) (_ *heldMounts, err error) {
	h := &heldMounts{v: v}
	defer func() {
		if err != nil {
			h.release()
		}
	}()
	artifacts := map[string]string{}
	for _, m := range mounts {
		artifacts[volumeKey(m.Artifact)] = m.Artifact
	}
	// One order for everyone, so two containers with the same mounts cannot
	// wait for each other.
	keys := make([]string, 0, len(artifacts))
	for key := range artifacts {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	volumes := map[string]string{}
	for _, key := range keys {
		l, err := v.lock(ctx, key)
		if err != nil {
			return nil, err
		}
		h.locks = append(h.locks, l)
		rec, err := v.ensure(ctx, key, artifacts[key], image, sources, report)
		if err != nil {
			return nil, fmt.Errorf("docker: mount artifact %s: %w", artifacts[key], err)
		}
		h.recs = append(h.recs, rec)
		volumes[rec.Artifact] = rec.Volume
	}
	for _, m := range mounts {
		h.mounts = append(h.mounts, mount.Mount{Type: mount.TypeVolume, Source: volumes[m.Artifact], Target: m.Path,
			ReadOnly: true, VolumeOptions: &mount.VolumeOptions{NoCopy: true}})
	}
	return h, nil
}

// ensure returns a complete volume of artifact. The caller holds the lock.
func (v *Volumes) ensure(ctx context.Context, key, artifact, image string, sources adapter.MountSources, report func(done, total int64)) (volumeRecord, error) {
	if rec, ok := v.read(key); ok {
		there, err := v.present(ctx, rec)
		if err != nil {
			return volumeRecord{}, err
		}
		if there {
			rec.Used = v.now()
			return rec, v.write(key, rec)
		}
		if err := v.forget(key); err != nil {
			return volumeRecord{}, err
		}
	}
	if sources == nil {
		return volumeRecord{}, fmt.Errorf("%w: its volume is not filled, and the call that could read it has ended; provision again", envspec.ErrNotReady)
	}
	src, err := sources(ctx, artifact)
	if err != nil {
		return volumeRecord{}, err
	}
	return v.fill(ctx, key, artifact, image, src, report)
}

// fill makes a new volume from src. It writes the record last, so a fill that
// stops at any point leaves a volume that is never mounted.
func (v *Volumes) fill(ctx context.Context, key, artifact, image string, src envspec.Source, report func(done, total int64)) (_ volumeRecord, err error) {
	rec := volumeRecord{Artifact: artifact, Bytes: volumeBlock}
	var size int64
	for e, err := range src.Entries(ctx) {
		if err != nil {
			return rec, err
		}
		if !e.IsDir() {
			rec.Files++
			size += e.Size
		}
		rec.Bytes += (max(e.Size, 1) + volumeBlock - 1) / volumeBlock * volumeBlock
	}
	if err := v.sweep(ctx, key); err != nil {
		return rec, err
	}
	if err := v.trimTo(ctx, v.limit, rec.Bytes); err != nil {
		return rec, err
	}
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	rec.Volume = "craggy-artifact-" + key[:16] + "-" + hex.EncodeToString(suffix[:])
	if _, err := v.cli.VolumeCreate(ctx, client.VolumeCreateOptions{Name: rec.Volume,
		Labels: map[string]string{LabelVolumeStore: v.store, LabelVolumeArtifact: artifact}}); err != nil {
		return rec, engineErr(err)
	}
	defer func() {
		if err != nil {
			// The caller's context may be what ended the fill.
			clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), volumeCleanup)
			defer cancel()
			_, _ = v.discard(clean, rec.Volume)
		}
	}()
	pids := int64(16)
	created, err := v.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: rec.Volume,
		Config: &container.Config{Image: image, Entrypoint: []string{"sync"}, User: "65534:65534",
			Labels: map[string]string{LabelVolumeStore: v.store, LabelVolumeFill: rec.Volume}},
		HostConfig: &container.HostConfig{
			NetworkMode: "none", CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges"},
			Resources: container.Resources{PidsLimit: &pids},
			Mounts: []mount.Mount{{Type: mount.TypeVolume, Source: rec.Volume, Target: volumeTarget,
				VolumeOptions: &mount.VolumeOptions{NoCopy: true}}},
		},
	})
	if err != nil {
		return rec, engineErr(err)
	}

	pr, pw := io.Pipe()
	wrote := make(chan error, 1)
	var st envspec.TransferStats
	go func() {
		var werr error
		st, werr = xfer.WriteTar(ctx, verifiedSource{src}, pw, xfer.Options{Progress: func(p envspec.Progress) {
			report(p.Done, size)
		}})
		_ = pw.CloseWithError(werr)
		wrote <- werr
	}()
	// The files belong to root whatever user the image names: nothing that
	// later mounts the volume owns them.
	_, err = v.cli.CopyToContainer(ctx, created.ID, client.CopyToContainerOptions{DestinationPath: volumeTarget, Content: pr})
	_ = pr.CloseWithError(cmp.Or(err, io.ErrClosedPipe))
	werr := <-wrote
	switch {
	case werr != nil && (err == nil || !errors.Is(werr, err)):
		return rec, werr // the source's own failure says more than the daemon's
	case err != nil:
		return rec, engineErr(err)
	case st.Files != rec.Files:
		return rec, fmt.Errorf("the tree changed while it was read: %d files, then %d", rec.Files, st.Files)
	}
	// The record outlives a power cut, so the files must too.
	if err := v.sync(ctx, created.ID); err != nil {
		return rec, err
	}
	if _, err := v.cli.ContainerRemove(ctx, created.ID, client.ContainerRemoveOptions{Force: true}); err != nil {
		return rec, engineErr(err)
	}
	rec.Used = v.now()
	return rec, v.write(key, rec)
}

// sync runs the fill container, whose one command flushes the volume to disk.
func (v *Volumes) sync(ctx context.Context, id string) error {
	if _, err := v.cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("flush the volume: %w", engineErr(err))
	}
	for {
		res, err := v.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
		if err != nil {
			return fmt.Errorf("flush the volume: %w", engineErr(err))
		}
		if s := res.Container.State; s != nil && (s.Status == container.StateExited || s.Status == container.StateDead) {
			if s.ExitCode != 0 {
				return fmt.Errorf("flush the volume: sync exited %d: %s", s.ExitCode, s.Error)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(volumePoll):
		}
	}
}

// discard removes a volume and what was filling it. It reports false for one a
// container still uses.
func (v *Volumes) discard(ctx context.Context, name string) (bool, error) {
	res, err := v.cli.ContainerList(ctx, client.ContainerListOptions{All: true,
		Filters: make(client.Filters).Add("label", LabelVolumeFill+"="+name)})
	if err != nil {
		return false, engineErr(err)
	}
	for _, c := range res.Items {
		if c.Labels[LabelVolumeFill] != name {
			continue
		}
		if _, err := v.cli.ContainerRemove(ctx, c.ID, client.ContainerRemoveOptions{Force: true}); err != nil && !isNotFound(err) {
			return false, engineErr(err)
		}
	}
	// Never forced: a refusal is the lease.
	_, err = v.cli.VolumeRemove(ctx, name, client.VolumeRemoveOptions{})
	switch {
	case err == nil || isNotFound(err):
		return true, nil
	case cerrdefs.IsConflict(err):
		return false, nil
	}
	return false, engineErr(err)
}

// sweep removes the store's volumes that no record names: interrupted fills,
// and volumes whose records were deleted. held is the key the caller has
// locked. A fill in progress elsewhere holds its own lock and is passed over.
func (v *Volumes) sweep(ctx context.Context, held string) error {
	res, err := v.cli.VolumeList(ctx, client.VolumeListOptions{
		Filters: make(client.Filters).Add("label", LabelVolumeStore+"="+v.store)})
	if err != nil {
		return engineErr(err)
	}
	for _, vol := range res.Items {
		if vol.Labels[LabelVolumeStore] != v.store {
			continue
		}
		key := volumeKey(vol.Labels[LabelVolumeArtifact])
		err := v.whileFree(key, held, func() error {
			if rec, ok := v.read(key); ok && rec.Volume == vol.Name {
				return nil
			}
			_, err := v.discard(ctx, vol.Name)
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// whileFree runs fn under the key's lock, or not at all when someone else has
// it.
func (v *Volumes) whileFree(key, held string, fn func() error) error {
	if key != held {
		l, err := fsx.TryLock(filepath.Join(v.dir, key+".lock"))
		if errors.Is(err, fsx.ErrLocked) {
			return nil
		}
		if err != nil {
			return err
		}
		defer func() { _ = l.Unlock() }()
	}
	return fn()
}

// trimTo removes unused volumes, the least recently used first, until the
// store and need more bytes fit in limit. Volumes in use stay, so a store may
// be over its limit for as long as they are.
func (v *Volumes) trimTo(ctx context.Context, limit, need int64) error {
	files, err := os.ReadDir(v.dir)
	if err != nil {
		return err
	}
	var recs []volumeRecord
	total := need
	for _, f := range files {
		key, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok {
			continue
		}
		if rec, ok := v.read(key); ok {
			recs = append(recs, rec)
			total += rec.Bytes
		}
	}
	slices.SortFunc(recs, func(a, b volumeRecord) int { return a.Used.Compare(b.Used) })
	for _, rec := range recs {
		if total <= limit {
			return nil
		}
		key := volumeKey(rec.Artifact)
		err := v.whileFree(key, "", func() error {
			// It may have been used, or filled again, since it was listed.
			if now, ok := v.read(key); !ok || now.Volume != rec.Volume || !now.Used.Equal(rec.Used) {
				return nil
			}
			gone, err := v.discard(ctx, rec.Volume)
			if err != nil || !gone {
				return err
			}
			total -= rec.Bytes
			return v.forget(key)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// verifiedSource passes on a tree only while every file matches its digest,
// and makes it readable by whichever user a container runs as.
type verifiedSource struct{ envspec.Source }

func (s verifiedSource) Entries(ctx context.Context) iter.Seq2[envspec.Entry, error] {
	return func(yield func(envspec.Entry, error) bool) {
		for e, err := range s.Source.Entries(ctx) {
			if err == nil && !e.IsDir() && !strings.HasPrefix(e.Digest, "sha256:") {
				err = fmt.Errorf("%w: file %q has no sha256 digest to check", envspec.ErrInvalid, e.Path)
			}
			switch e.Mode & 0o170000 {
			case 0o040000:
				e.Mode = 0o040000 | cmp.Or(e.Mode&0o777, 0o755) | 0o555
			case 0, 0o100000:
				perm := cmp.Or(e.Mode&0o777, 0o644) | 0o444
				if perm&0o111 != 0 {
					perm |= 0o111
				}
				e.Mode = 0o100000 | perm
			}
			if !yield(e, err) || err != nil {
				return
			}
		}
	}
}

func (s verifiedSource) Open(ctx context.Context, e envspec.Entry) (io.ReadCloser, error) {
	rc, err := s.Source.Open(ctx, e)
	if err != nil {
		return nil, err
	}
	return &verifiedReader{ReadCloser: rc, hash: sha256.New(), entry: e}, nil
}

type verifiedReader struct {
	io.ReadCloser
	hash  hash.Hash
	entry envspec.Entry
}

func (r *verifiedReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.hash.Write(p[:n])
	if err == io.EOF {
		if got := "sha256:" + hex.EncodeToString(r.hash.Sum(nil)); got != r.entry.Digest {
			return n, fmt.Errorf("file %q does not match its digest: want %s, got %s", r.entry.Path, r.entry.Digest, got)
		}
	}
	return n, err
}
