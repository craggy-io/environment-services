package hostenv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/adapter"
	"github.com/craggy-io/environment-services/internal/xfer"
)

// mapPath turns a caller path into a host path. Only /work-rooted or
// relative paths are accepted, so host paths never leak.
func (i *Instance) mapPath(p string) (string, error) {
	p = strings.ReplaceAll(p, "\\", "/")
	var rel string
	switch {
	case p == "/work" || p == "/work/":
		return i.workspace, nil
	case strings.HasPrefix(p, "/work/"):
		rel = p[len("/work/"):]
	case strings.HasPrefix(p, "/"):
		return "", fmt.Errorf("hostenv: path %q is outside the workspace; use /work…", p)
	default:
		rel = p
	}
	full := filepath.Join(i.workspace, filepath.FromSlash(rel))
	cleanFull := filepath.Clean(full)
	cleanWS := filepath.Clean(i.workspace)
	if cleanFull != cleanWS && !strings.HasPrefix(cleanFull, cleanWS+string(os.PathSeparator)) {
		return "", fmt.Errorf("hostenv: path %q escapes the workspace", p)
	}
	return cleanFull, nil
}

// hostEnvAllowed reports whether a manager-process variable may pass
// into a host-environment exec. Agent code runs there, so the manager's
// own API keys must not ride along; deliberate values still arrive via
// the profile's Env, delivered credentials and the command's Env.
func hostEnvAllowed(k string) bool {
	switch k {
	case "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
		"TEMP", "TMP", "TMPDIR", "USERPROFILE", "HOME", "HOMEDRIVE", "HOMEPATH",
		"APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
		"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS",
		"USER", "LOGNAME", "USERNAME", "SHELL", "LANG", "TZ", "TERM",
		"CC", "CXX", "AR", "VIRTUAL_ENV", "PROMPT", "PSMODULEPATH":
		return true
	}
	for _, p := range []string{"LC_", "GO", "CGO_", "ANDROID_", "JAVA_", "PYTHON", "PIP_", "CONDA_", "DOTNET_", "XDG_", "RUST"} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return strings.HasSuffix(k, "_HOME")
}

func normEnvKey(k string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(k)
	}
	return k
}

type envEntry struct {
	key string
	val string
}

func (i *Instance) buildEnv(c adapter.ExecCmd) []string {
	envmap := map[string]envEntry{}
	setEnv := func(k, v string) {
		nk := normEnvKey(k)
		envmap[nk] = envEntry{key: k, val: v}
	}
	expand := func(s string) string {
		return os.Expand(s, func(name string) string {
			if e, ok := envmap[normEnvKey(name)]; ok {
				return e.val
			}
			return ""
		})
	}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if hostEnvAllowed(strings.ToUpper(k)) {
			setEnv(k, v)
		}
	}
	var extra map[string]string
	var pathPrepend []string
	if i.spec.Host != nil {
		extra = i.spec.Host.Env
		for _, p := range i.spec.Host.Path {
			pathPrepend = append(pathPrepend, expand(p))
		}
	}
	for k, v := range extra {
		setEnv(k, expand(v))
	}
	i.mu.Lock()
	for k, v := range i.credEnv {
		setEnv(k, v)
	}
	i.mu.Unlock()
	for k, v := range c.Env {
		setEnv(k, v)
	}
	if len(pathPrepend) > 0 {
		pk := normEnvKey("PATH")
		cur, exists := envmap[pk]
		keyName := "PATH"
		if exists && cur.key != "" {
			keyName = cur.key
		}
		joined := strings.Join(pathPrepend, string(os.PathListSeparator))
		if cur.val != "" {
			joined = joined + string(os.PathListSeparator) + cur.val
		}
		envmap[pk] = envEntry{key: keyName, val: joined}
	}
	out := make([]string, 0, len(envmap))
	for _, e := range envmap {
		out = append(out, e.key+"="+e.val)
	}
	return out
}

func (i *Instance) lookPath(name string, environ []string) (string, error) {
	if filepath.IsAbs(name) || strings.ContainsAny(name, `/\`) {
		return name, nil
	}
	var pathVal string
	for _, kv := range environ {
		if strings.HasPrefix(strings.ToUpper(kv), "PATH=") {
			pathVal = kv[5:]
		}
	}
	for _, dir := range filepath.SplitList(pathVal) {
		if dir == "" {
			continue
		}
		for _, ext := range executableExts(name) {
			cand := filepath.Join(dir, name+ext)
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
				return cand, nil
			}
		}
	}
	return osexec.LookPath(name)
}

func executableExts(name string) []string {
	if runtime.GOOS != "windows" {
		return []string{""}
	}
	if filepath.Ext(name) != "" {
		return []string{""}
	}
	exts := []string{".exe", ".cmd", ".bat", ".com"}
	if v := os.Getenv("PATHEXT"); v != "" {
		exts = nil
		for _, e := range strings.Split(v, ";") {
			e = strings.ToLower(strings.TrimSpace(e))
			if e != "" {
				exts = append(exts, e)
			}
		}
	}
	return append(exts, "")
}

// processOutput owns the read end until the consumer finishes draining it.
// adapter.Process exposes readers, so the consumer has no Close obligation.
type processOutput struct{ file *os.File }

func (s *processOutput) Read(buf []byte) (int, error) {
	if s.file == nil {
		return 0, io.EOF
	}
	n, err := s.file.Read(buf)
	if err != nil {
		_ = s.file.Close()
		s.file = nil
	}
	return n, err
}

// startCommand gives the child its own pipe writers. The core can call Wait
// while draining output. Cmd.StdoutPipe and StderrPipe would let Wait close
// the readers before the last bytes (or even the first bytes) were read.
func startCommand(cmd *osexec.Cmd, input io.Reader) (io.Reader, io.Reader, io.WriteCloser, error) {
	stdout, outWriter, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, err
	}
	defer outWriter.Close()
	stderr, errWriter, err := os.Pipe()
	if err != nil {
		_ = stdout.Close()
		return nil, nil, nil, err
	}
	defer errWriter.Close()
	cmd.Stdout, cmd.Stderr = outWriter, errWriter
	var stdin io.WriteCloser
	if input != nil {
		stdin, err = cmd.StdinPipe()
	}
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, nil, nil, err
	}
	if stdin != nil {
		go func() {
			_, _ = io.Copy(stdin, input)
			_ = stdin.Close()
		}()
	}
	return &processOutput{stdout}, &processOutput{stderr}, stdin, nil
}

// Exec runs any command as the manager's user, in the job and
// workspace. ExecCmd.User is ignored (host processes run as us).
func (i *Instance) Exec(ctx context.Context, op adapter.OpContext, c adapter.ExecCmd) (*adapter.Process, error) {
	if len(c.Argv) == 0 {
		return nil, fmt.Errorf("hostenv: empty argv")
	}
	environ := i.buildEnv(c)
	bin, err := i.lookPath(c.Argv[0], environ)
	if err != nil {
		if errors.Is(err, osexec.ErrNotFound) {
			return nil, fmt.Errorf("%w: hostenv: executable %q is not installed on this %s host; choose a host command or a Linux environment", envspec.ErrNotFound, c.Argv[0], runtime.GOOS)
		}
		return nil, fmt.Errorf("hostenv: find %q: %w", c.Argv[0], err)
	}
	execCtx := ctx
	var cancel context.CancelFunc
	if c.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, c.Timeout)
	}
	stop := func() {
		if cancel != nil {
			cancel()
		}
	}
	cmd := osexec.Command(bin, c.Argv[1:]...)
	cmd.Env = environ
	workdir := i.workspace
	if c.Dir != "" {
		mapped, err := i.mapPath(c.Dir)
		if err != nil {
			stop()
			return nil, err
		}
		workdir = mapped
	}
	cmd.Dir = workdir
	cmd.SysProcAttr = sysProcAttr()
	stdout, stderr, stdin, err := startCommand(cmd, c.Stdin)
	if err != nil {
		stop()
		return nil, err
	}
	pid := cmd.Process.Pid
	_ = i.job.assign(cmd)
	i.recordProc(pid)
	i.mu.Lock()
	i.running[pid] = cmd
	i.mu.Unlock()

	var procMu sync.Mutex
	exited := false
	safeKill := func() error {
		procMu.Lock()
		defer procMu.Unlock()
		if exited {
			return nil
		}
		return killProcess(pid)
	}
	// Context cancellation kills only this process (or its process group on Unix).
	stopCancel := context.AfterFunc(execCtx, func() { _ = safeKill() })

	wait := func() (int, error) {
		werr := cmd.Wait()
		procMu.Lock()
		exited = true
		procMu.Unlock()
		stopCancel()
		ctxErr := execCtx.Err()
		i.job.untrack(pid)
		i.unrecordProc(pid)
		stop()
		code := cmd.ProcessState.ExitCode()
		if code < 0 {
			code = 1
		}
		if werr != nil && cmd.ProcessState.Exited() {
			werr = nil
		}
		if ctxErr != nil {
			return code, ctxErr
		}
		return code, werr
	}
	p := adapter.NewProcess(stdout, stderr, stdin, wait, func(sig string) error {
		return safeKill()
	})
	p.SetPID(pid)
	return p, nil
}

func (i *Instance) recordProc(pid int) {
	rec := procRec{PID: pid}
	if t, ok := processCreationTime(pid); ok {
		rec.Created = t.UnixNano()
	}
	i.mu.Lock()
	i.procs = append(i.procs, rec)
	i.mu.Unlock()
	_ = i.saveState()
}

func (i *Instance) unrecordProc(pid int) {
	i.mu.Lock()
	delete(i.running, pid)
	kept := i.procs[:0]
	for _, p := range i.procs {
		if p.PID != pid {
			kept = append(kept, p)
		}
	}
	i.procs = kept
	i.mu.Unlock()
	_ = i.saveState()
}

// --- Transferrer (local tar) / Manifestor / FSLister / CredInjector ---

func (i *Instance) PutArchive(ctx context.Context, op adapter.OpContext, dst string, tarStream io.Reader) error {
	full, err := i.mapPath(dst)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(full, 0o755); err != nil {
		return err
	}
	_, err = xfer.ReadTar(ctx, tarStream, &hostRecvSink{root: full}, xfer.Options{})
	return err
}

type hostRecvSink struct{ root string }

func (s *hostRecvSink) Add(path string, mode int64, r io.Reader) error {
	if path == xfer.DeleteListName {
		b, _ := io.ReadAll(r)
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			local, err := filepath.Localize(line)
			if err != nil {
				continue
			}
			full := filepath.Join(s.root, local)
			cleanFull, cleanRoot := filepath.Clean(full), filepath.Clean(s.root)
			if strings.HasPrefix(cleanFull, cleanRoot+string(os.PathSeparator)) {
				_ = os.Remove(full)
			}
		}
		return nil
	}
	return xfer.DirSink(s.root).Add(path, mode, r)
}

type singleFileSource struct {
	full string
	name string
	mode int64
	size int64
}

func (s singleFileSource) Entries(ctx context.Context) iter.Seq2[envspec.Entry, error] {
	return func(yield func(envspec.Entry, error) bool) {
		yield(envspec.Entry{Path: s.name, Mode: s.mode, Size: s.size}, nil)
	}
}

func (s singleFileSource) Open(ctx context.Context, e envspec.Entry) (io.ReadCloser, error) {
	return os.Open(s.full)
}

func (i *Instance) GetArchive(ctx context.Context, op adapter.OpContext, src string) (io.ReadCloser, error) {
	full, err := i.mapPath(src)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(full)
	if err != nil {
		return nil, err
	}
	var source envspec.Source
	if fi.IsDir() {
		source = xfer.DirSource(full)
	} else {
		source = singleFileSource{
			full: full,
			name: filepath.Base(full),
			mode: 0o100000 | int64(fi.Mode().Perm()),
			size: fi.Size(),
		}
	}
	pr, pw := io.Pipe()
	go func() {
		_, werr := xfer.WriteTar(ctx, source, pw, xfer.Options{})
		_ = pw.CloseWithError(werr)
	}()
	return pr, nil
}

// Manifest computes manifests in-process (no helper needed).
func (i *Instance) Manifest(ctx context.Context, op adapter.OpContext, root string) ([]envspec.Entry, error) {
	full, err := i.mapPath(root)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(full)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		f, err := os.Open(full)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		d, n, err := xfer.DigestOf(f)
		return []envspec.Entry{{Path: filepath.Base(full), Mode: 0o100000 | int64(fi.Mode().Perm()), Size: n, Digest: d}}, err
	}
	return xfer.LocalManifest(full)
}

func entryMode(fi os.FileInfo, isDir, isLink bool) int64 {
	mode := int64(fi.Mode().Perm())
	switch {
	case isDir:
		mode |= 0o040000
	case isLink:
		mode = 0o120000
	default:
		mode |= 0o100000
	}
	return mode
}

func (i *Instance) StatFS(ctx context.Context, op adapter.OpContext, path string) (envspec.Entry, error) {
	full, err := i.mapPath(path)
	if err != nil {
		return envspec.Entry{}, err
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return envspec.Entry{}, err
	}
	return envspec.Entry{Path: path, Mode: entryMode(fi, fi.IsDir(), fi.Mode()&os.ModeSymlink != 0), Size: fi.Size()}, nil
}

func (i *Instance) ListFS(ctx context.Context, op adapter.OpContext, path string) ([]envspec.Entry, error) {
	full, err := i.mapPath(path)
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(full)
	if err != nil {
		return nil, err
	}
	var out []envspec.Entry
	for _, de := range ents {
		fi, err := de.Info()
		if err != nil {
			continue
		}
		out = append(out, envspec.Entry{Path: de.Name(),
			Mode: entryMode(fi, de.IsDir(), de.Type()&os.ModeSymlink != 0), Size: fi.Size()})
	}
	return out, nil
}

// InjectEnv stores env vars applied on exec (adapter.CredInjector).
func (i *Instance) InjectEnv(name, value string) {
	i.mu.Lock()
	i.credEnv[name] = value
	i.mu.Unlock()
}

// InjectFile writes to .secrets beside the workspace for absolute
// in-env paths, or a /work path, current-user readable only.
func (i *Instance) InjectFile(ctx context.Context, path string, value []byte) error {
	var full string
	p := strings.ReplaceAll(path, "\\", "/")
	if strings.HasPrefix(p, "/work") || !strings.HasPrefix(p, "/") {
		mapped, err := i.mapPath(p)
		if err != nil {
			return err
		}
		full = mapped
	} else {
		full = filepath.Join(i.root, ".secrets", filepath.Base(p))
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	return os.WriteFile(full, value, 0o600)
}

var (
	_ adapter.Adapter           = (*Adapter)(nil)
	_ adapter.Creator           = (*Adapter)(nil)
	_ adapter.Checker           = (*Adapter)(nil)
	_ adapter.Coster            = (*Adapter)(nil)
	_ adapter.Instance          = (*Instance)(nil)
	_ adapter.Executor          = (*Instance)(nil)
	_ adapter.Transferrer       = (*Instance)(nil)
	_ adapter.Manifestor        = (*Instance)(nil)
	_ adapter.FSLister          = (*Instance)(nil)
	_ adapter.CredInjector      = (*Instance)(nil)
	_ adapter.CollectorProvider = (*Instance)(nil)
)
