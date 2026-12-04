package xfer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/foundation-kit/fsx"
)

// --- DirSource / DirSink (local folder; tests and core's own use) ---

type dirSource struct{ root string }

// DirSource exposes a local folder as a Source.
func DirSource(path string) envspec.Source { return dirSource{root: path} }

func (d dirSource) Entries(ctx context.Context) iter.Seq2[envspec.Entry, error] {
	return func(yield func(envspec.Entry, error) bool) {
		var entries []envspec.Entry
		err := walkTree(d.root, func(e envspec.Entry) { entries = append(entries, e) })
		if err != nil {
			yield(envspec.Entry{}, err)
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
		for _, e := range entries {
			if !yield(e, nil) {
				return
			}
		}
	}
}

func (d dirSource) Open(ctx context.Context, e envspec.Entry) (io.ReadCloser, error) {
	full := filepath.Join(d.root, filepath.FromSlash(e.Path))
	if info, err := os.Lstat(d.root); err == nil && !info.IsDir() {
		if e.Path != filepath.Base(d.root) {
			return nil, os.ErrNotExist
		}
		full = d.root
	}
	if entryIsSymlink(e) {
		target, err := os.Readlink(full)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(strings.NewReader(filepath.ToSlash(target))), nil
	}
	return os.Open(full)
}

// walkTree emits entries for a local tree (shared with the agent + fschanges).
func walkTree(root string, emit func(envspec.Entry)) error {
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		emit(entryFor(root, filepath.Base(root), info))
		return nil
	}
	return filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		fi, err := de.Info()
		if err != nil {
			return err
		}
		// WalkDir's Info follows no links for symlink entries; ensure lstat mode.
		if de.Type()&fs.ModeSymlink != 0 {
			emit(envspec.Entry{Path: filepath.ToSlash(rel), Mode: 0o120000, Size: fi.Size()})
			return nil
		}
		emit(entryFor(p, filepath.ToSlash(rel), fi))
		return nil
	})
}

func entryFor(full, rel string, fi fs.FileInfo) envspec.Entry {
	mode := int64(fi.Mode().Perm())
	switch {
	case fi.IsDir():
		mode |= 0o040000
	case fi.Mode()&fs.ModeSymlink != 0:
		mode = 0o120000
	default:
		mode |= 0o100000
	}
	return envspec.Entry{Path: rel, Mode: mode, Size: fi.Size()}
}

type dirSink struct {
	root         string
	rootOnce     sync.Once
	resolvedRoot string
	rootErr      error
	mu           sync.RWMutex // write-lock for symlinks, read-lock for regular files
	dirMu        sync.Mutex   // serialises MkdirAll for regular files
}

// DirSink writes into a local folder. It is a ConcurrentSink and a
// DigestSink (present-and-matching files are left alone).
func DirSink(path string) envspec.Sink { return &dirSink{root: path} }

func (d *dirSink) ensureRoot() (string, error) {
	d.rootOnce.Do(func() {
		if err := os.MkdirAll(d.root, 0o755); err != nil {
			d.rootErr = err
			return
		}
		d.resolvedRoot, d.rootErr = filepath.EvalSymlinks(d.root)
	})
	return d.resolvedRoot, d.rootErr
}

func (d *dirSink) localPath(p string) (full string, resolvedRel string, root string, err error) {
	local, err := filepath.Localize(p)
	if err != nil {
		return "", "", "", fmt.Errorf("xfer: path %q escapes sink: %w", p, err)
	}
	root, err = d.ensureRoot()
	if err != nil {
		return "", "", "", err
	}
	target := filepath.Join(root, local)
	// A symlinked component inside the root must not redirect the
	// write outside it: resolve the deepest existing ancestor and
	// require containment, then rebuild the path from it.
	probe := target
	for {
		resolved, err := filepath.EvalSymlinks(probe)
		if err == nil {
			rel, err := filepath.Rel(root, resolved)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return "", "", "", fmt.Errorf("xfer: path %q escapes sink through a symlink", p)
			}
			rest, err := filepath.Rel(probe, target)
			if err != nil {
				return "", "", "", err
			}
			full = filepath.Join(resolved, rest)
			fullRel, err := filepath.Rel(root, full)
			if err != nil || fullRel == "." || fullRel == ".." || strings.HasPrefix(fullRel, ".."+string(filepath.Separator)) {
				return "", "", "", fmt.Errorf("xfer: path %q escapes sink through a symlink", p)
			}
			return full, filepath.ToSlash(fullRel), root, nil
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "", "", "", err
		}
		probe = parent
	}
}

// targetStaysInRoot walks targetSlash from linkDir, resolving any existing
// symlinks along the way, and verifies no step escapes root.
func targetStaysInRoot(root, linkDir, targetSlash string) bool {
	cur := linkDir
	for _, seg := range strings.Split(targetSlash, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			cur = resolved
		}
		rel, err := filepath.Rel(root, cur)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false
		}
	}
	return true
}

func (d *dirSink) Add(path string, mode int64, r io.Reader) error {
	e := envspec.Entry{Path: path, Mode: mode}
	if entryIsSymlink(e) {
		target, err := io.ReadAll(io.LimitReader(r, 64<<10))
		if err != nil {
			return err
		}
		targetSlash := filepath.ToSlash(string(target))
		if !safeLinkTarget(path, targetSlash) {
			return fmt.Errorf("xfer: symlink %q points outside the sink", path)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		full, resolvedRel, root, err := d.localPath(path)
		if err != nil {
			return err
		}
		if !safeLinkTarget(resolvedRel, targetSlash) || !targetStaysInRoot(root, filepath.Dir(full), targetSlash) {
			return fmt.Errorf("xfer: symlink %q points outside the sink", path)
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		_ = os.Remove(full)
		return os.Symlink(string(target), full)
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	full, _, _, err := d.localPath(path)
	if err != nil {
		return err
	}
	d.dirMu.Lock()
	err = os.MkdirAll(filepath.Dir(full), 0o755)
	d.dirMu.Unlock()
	if err != nil {
		return err
	}
	perm := os.FileMode(mode & 0o7777)
	if perm == 0 {
		perm = 0o644
	}
	return fsx.Write(full, perm, func(w io.Writer) error {
		_, err := io.Copy(w, r)
		return err
	})
}

func (d *dirSink) Concurrent() bool { return true }

func (d *dirSink) Has(digest string) bool { return false } // per-path check below

func (d *dirSink) AddDigest(path string, mode int64, digest string, size int64) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	full, _, _, err := d.localPath(path)
	if err != nil {
		return err
	}
	// Only accept if the file already there matches the digest.
	f, err := os.Open(full)
	if err != nil {
		return fmt.Errorf("xfer: AddDigest %s: %w", path, err)
	}
	defer f.Close()
	got, _, err := DigestOf(f)
	if err != nil {
		return err
	}
	if got != digest {
		return fmt.Errorf("xfer: AddDigest %s: digest mismatch", path)
	}
	return nil
}

// SingleFileSource is a one-entry Source (a blob).
func SingleFileSource(name string, content []byte) envspec.Source {
	return envspec.MemSource(map[string][]byte{name: content})
}

type singleFileSource struct {
	name    string
	content []byte
	mode    int64
}

func (s singleFileSource) Entries(ctx context.Context) iter.Seq2[envspec.Entry, error] {
	return func(yield func(envspec.Entry, error) bool) {
		yield(envspec.Entry{Path: s.name, Mode: s.mode, Size: int64(len(s.content))}, nil)
	}
}

func (s singleFileSource) Open(ctx context.Context, e envspec.Entry) (io.ReadCloser, error) {
	if e.Path != s.name {
		return nil, fmt.Errorf("xfer: no such entry %q", e.Path)
	}
	return io.NopCloser(bytes.NewReader(s.content)), nil
}

// SingleFileSourceMode is a one-entry Source with an explicit POSIX mode
// (e.g. 0o100400 for read-only credential files).
func SingleFileSourceMode(name string, content []byte, mode int64) envspec.Source {
	if mode == 0 {
		mode = 0o100644
	}
	return singleFileSource{name: name, content: content, mode: mode}
}
