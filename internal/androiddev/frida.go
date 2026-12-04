package androiddev

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/craggy-io/environment-services/envspec"
)

// FridaServer locates frida-server binaries on the host and,
// optionally, downloads missing ones. It is shared by every Device
// an adapter builds; per-device frida lifecycle lives on Device.
type FridaServer struct {
	// ServerDir holds frida-server binaries named
	// frida-server-<version>-android-<arch>.
	ServerDir string
	// StateDir is the manager dir; the download cache defaults to
	// <StateDir>/android/frida-server when ServerDir is empty.
	StateDir string
	// AutoDownload fetches a missing frida-server — matching
	// FridaOptions.Version, else the host client's version — from
	// the official Frida GitHub releases. Off by default.
	AutoDownload bool
	// Checksums optionally pin "frida-server-<version>-android-<arch>"
	// to the SHA-256 (hex) of the decompressed binary. A download
	// whose asset is in the map must match; assets not in the map
	// still download unpinned, so hosts that want verification for
	// every version must pin each one they allow.
	Checksums map[string]string

	mu sync.Mutex // serializes downloads
}

var fridaNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// fridaName picks a randomised on-device binary name. Custom names
// are validated to prevent path traversal or shell metacharacters.
func fridaName(o *envspec.FridaOptions, avd string) string {
	if o != nil && o.Name != "" && o.Name != "." && o.Name != ".." && fridaNamePattern.MatchString(o.Name) {
		return o.Name
	}
	seed := int64(0)
	for _, r := range avd {
		seed = seed*31 + int64(r)
	}
	return fmt.Sprintf(".svc-%06x", uint32(seed*2654435761)&0xffffff)
}

func fridaPort(o *envspec.FridaOptions) int {
	if o != nil && o.Port > 0 {
		return o.Port
	}
	return 27042
}

var (
	hostFridaMu      sync.Mutex
	hostFridaVer     string
	hostFridaChecked time.Time
)

// HostFridaVersion returns the host frida client's version, if installed:
// the frida command's, else the frida module's of the Python the collector
// runs. The result is cached for 60s to avoid spawning Python on every
// periodic health probe.
func HostFridaVersion() string {
	hostFridaMu.Lock()
	if time.Since(hostFridaChecked) < time.Minute && hostFridaVer != "" {
		v := hostFridaVer
		hostFridaMu.Unlock()
		return v
	}
	hostFridaMu.Unlock()

	v := probeHostFridaVersion()
	hostFridaMu.Lock()
	hostFridaVer = v
	hostFridaChecked = time.Now()
	hostFridaMu.Unlock()
	return v
}

func probeHostFridaVersion() string {
	if bin, err := osexec.LookPath("frida"); err == nil {
		if out, err := osexec.Command(bin, "--version").Output(); err == nil {
			if v := strings.TrimSpace(string(out)); v != "" {
				return v
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	py, err := fridaPython(ctx)
	if err != nil {
		return ""
	}
	out, err := osexec.CommandContext(ctx, py, "-c", "import frida; print(frida.__version__)").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func hostFridaVersion() string { return HostFridaVersion() }

// fridaReleaseBase is the official Frida releases download root
// (overridable in tests).
var fridaReleaseBase = "https://github.com/frida/frida/releases/download"

// cacheDir is where auto-downloaded binaries live: the configured
// server dir, else a cache under the driver state dir.
func (f *FridaServer) cacheDir() (string, error) {
	if f.ServerDir != "" {
		return f.ServerDir, nil
	}
	if f.StateDir != "" {
		return filepath.Join(f.StateDir, "android", "frida-server"), nil
	}
	return "", fmt.Errorf("nowhere to cache frida-server: set FridaServer.ServerDir")
}

// download fetches frida-server-<version>-android-<arch>.xz
// from the Frida releases, decompresses it into the cache dir under the
// name binary looks for, and returns its path. An existing file is
// reused. The payload must look like an ELF binary of plausible size —
// a bad download fails closed and leaves nothing behind.
// fridaVersionArchOK validates the strings that end up in URLs and
// file names: a dotted-numeric version and a known android arch.
func fridaVersionArchOK(arch, version string) bool {
	switch arch {
	case "arm", "arm64", "x86", "x86_64":
	default:
		return false
	}
	if version == "" || len(version) > 32 {
		return false
	}
	for _, r := range version {
		if !(r >= '0' && r <= '9' || r == '.') {
			return false
		}
	}
	return true
}

func (f *FridaServer) download(ctx context.Context, arch, version string) (string, error) {
	if !fridaVersionArchOK(arch, version) {
		return "", fmt.Errorf("download frida-server: bad version %q or arch %q", version, arch)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	dir, err := f.cacheDir()
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("frida-server-%s-android-%s", version, arch)
	dest := filepath.Join(dir, name)
	if st, err := os.Stat(dest); err == nil && st.Size() > 0 {
		if want, pinned := f.Checksums[name]; pinned {
			if got, herr := fileSHA256(dest); herr != nil {
				return "", herr
			} else if !strings.EqualFold(got, want) {
				return "", fmt.Errorf("cached frida-server %s: sha256 mismatch (got %s, pinned %s)", version, got, want)
			}
		}
		return dest, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	url := fmt.Sprintf("%s/%s/%s.xz", fridaReleaseBase, version, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download frida-server %s: %w", version, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download frida-server %s: %s (check the version exists)", version, resp.Status)
	}
	// Bound both directions: a hostile or broken endpoint must not be
	// able to stream an endless body or decompress without limit.
	const maxCompressed = 128 << 20
	const maxBinary = 512 << 20
	xr, err := xz.NewReader(io.LimitReader(resp.Body, maxCompressed+1))
	if err != nil {
		return "", fmt.Errorf("download frida-server %s: xz stream: %w", version, err)
	}
	tmp, err := os.CreateTemp(dir, name+".part-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	head := make([]byte, 4)
	if _, err := io.ReadFull(xr, head); err != nil {
		tmp.Close()
		return "", fmt.Errorf("download frida-server %s: %w", version, err)
	}
	if !bytes.Equal(head, []byte{0x7f, 'E', 'L', 'F'}) {
		tmp.Close()
		return "", fmt.Errorf("download frida-server %s: payload is not an ELF binary", version)
	}
	sum := sha256.New()
	mw := io.MultiWriter(tmp, sum)
	if _, err := mw.Write(head); err != nil {
		tmp.Close()
		return "", err
	}
	written, err := io.Copy(mw, io.LimitReader(xr, maxBinary))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("download frida-server %s: %w", version, err)
	}
	if written+4 >= maxBinary {
		return "", fmt.Errorf("download frida-server %s: decompressed beyond %d bytes", version, maxBinary)
	}
	if written+4 < 1<<20 {
		return "", fmt.Errorf("download frida-server %s: suspiciously small (%d bytes)", version, written+4)
	}
	if want, pinned := f.Checksums[name]; pinned {
		if got := hex.EncodeToString(sum.Sum(nil)); !strings.EqualFold(got, want) {
			return "", fmt.Errorf("download frida-server %s: sha256 mismatch (got %s, pinned %s)", version, got, want)
		}
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// noFridaServer explains why no frida-server could be had, naming the
// directory actually searched and the one step that would fix it.
func (f *FridaServer) missingError(arch, want string) error {
	dir, err := f.cacheDir()
	if err != nil {
		return err
	}
	if want == "" {
		return fmt.Errorf("no frida-server for android-%s in %s, and no version to fetch: install the frida client on the host (its version is matched) or set Frida.Version", arch, dir)
	}
	return fmt.Errorf("no frida-server binary for android-%s version %q in %s; put frida-server-%s-android-%s there or enable FridaServer.AutoDownload", arch, want, dir, want, fridaArchName(arch))
}

// fridaBinary finds a server binary for the wanted version.
func (f *FridaServer) binary(arch, wantVersion string) (path, version string, ok bool) {
	dir, err := f.cacheDir()
	if err != nil {
		return "", "", false
	}
	arches := []string{fridaArchName(arch)}
	if arch != arches[0] {
		arches = append(arches, arch)
	}
	if wantVersion != "" {
		for _, a := range arches {
			cand := filepath.Join(dir, fmt.Sprintf("frida-server-%s-android-%s", wantVersion, a))
			if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Size() > 0 {
				return cand, wantVersion, true
			}
		}
		return "", "", false
	}
	// Any version present for this arch (exact suffix match so x86 never
	// matches x86_64 and .xz / .part-* files are ignored).
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", false
	}
	for _, a := range arches {
		suffix := "-android-" + a
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			base := ent.Name()
			if !strings.HasPrefix(base, "frida-server-") || !strings.HasSuffix(base, suffix) {
				continue
			}
			ver := strings.TrimSuffix(strings.TrimPrefix(base, "frida-server-"), suffix)
			if ver != "" && !strings.Contains(ver, "-") {
				return filepath.Join(dir, base), ver, true
			}
		}
	}
	return "", "", false
}

func fridaArchName(arch string) string {
	switch arch {
	case "amd64", "x86_64":
		return "x86_64"
	case "arm64", "arm64-v8a":
		return "arm64"
	case "armeabi-v7a", "armeabi", "arm":
		return "arm"
	default:
		return arch
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (d *Device) guestArch() string {
	abi := d.cfg.ABI
	if abi == "" {
		abi = "x86_64"
	}
	return fridaArchName(abi)
}

// EnsureFridaBinary places the frida-server binary on a freshly
// booted base device (prepared snapshot), so instances never repeat
// it. Best-effort: the frida component reports degraded with
// guidance when no binary is available.
func (d *Device) EnsureFridaBinary(ctx context.Context) {
	if d.cfg.Frida == nil {
		return
	}
	_ = d.repairFrida(ctx)
}

// probeFrida: process alive, port answers, version matches the host client.
func (d *Device) probeFrida(ctx context.Context) error {
	name := fridaName(d.cfg.Frida, d.nameSeed())
	// pidof ONLY: a `pgrep -f` fallback self-matches, because the probing
	// shell's own command line contains the literal daemon name (from the
	// pidof argument) — the probe then reports a phantom daemon forever.
	out, _, err := d.Shell(ctx, "pidof "+adbQuote(name))
	if err != nil {
		// Transport hiccup (guest busy) is not evidence the daemon is
		// down; one retry before declaring failure.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		out, _, err = d.Shell(ctx, "pidof "+adbQuote(name))
		if err != nil {
			return err
		}
	}
	if strings.TrimSpace(out) == "" {
		return fmt.Errorf("frida-server (%s) not running", name)
	}
	// Frida speaks over its port; a TCP connect through adb forward is
	// heavy, so smoke-test via the host client when present.
	if hv := hostFridaVersion(); hv != "" {
		if want := d.cfg.Frida; want != nil && want.Version != "" && want.Version != hv {
			return fmt.Errorf("frida version mismatch: want %s, host client is %s (the most common Frida failure)", want.Version, hv)
		}
	}
	return nil
}

// repairFrida (re)pushes the right binary and restarts the daemon.
// Repair of the instrument only — target processes are untouched.
func (d *Device) repairFrida(ctx context.Context) error {
	o := d.cfg.Frida
	fs := d.cfg.FridaServer
	if fs == nil {
		return fmt.Errorf("no frida-server source configured: set FridaServer (FridaServerDir) so frida-server binaries can be found")
	}
	arch := d.guestArch()
	want := ""
	if o != nil {
		want = o.Version
	}
	if want == "" {
		want = hostFridaVersion()
	}
	path, _, ok := fs.binary(arch, want)
	if !ok && fs.AutoDownload && want != "" {
		dl, derr := fs.download(ctx, fridaArchName(arch), want)
		if derr != nil {
			return fmt.Errorf("no frida-server binary for android-%s version %q locally and auto-download failed: %w", arch, want, derr)
		}
		path, ok = dl, true
	}
	if !ok {
		return fs.missingError(arch, want)
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	name := fridaName(o, d.nameSeed())
	remote := "/data/local/tmp/" + name
	// Stop any stale daemon first so replacing the binary never hits
	// ETXTBSY and the port is released before starting the fresh one.
	killCmd := fmt.Sprintf("pids=$(pidof %s 2>/dev/null); if [ -n \"$pids\" ]; then kill $pids 2>/dev/null; sleep 0.2; fi", adbQuote(name))
	_, _, _ = d.Shell(ctx, d.RootCmd(killCmd))

	// Skip re-pushing the ~50 MiB binary when an identically-sized file is
	// already in place (e.g. baked into the clean snapshot or prior repair).
	needPush := true
	if sizeOut, code, err := d.Shell(ctx, "stat -c %s "+adbQuote(remote)+" 2>/dev/null"); err == nil && code == 0 {
		if n, perr := strconv.ParseInt(strings.TrimSpace(sizeOut), 10, 64); perr == nil && n == st.Size() && n > 0 {
			needPush = false
		}
	}
	if needPush {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		serr := d.tr.SyncSend(ctx, d.cfg.Serial, remote, 0o100755, f)
		_ = f.Close()
		if serr != nil {
			return fmt.Errorf("push frida-server: %w", serr)
		}
	}
	port := fridaPort(o)
	// Start fresh, detached. Ensure /data/local/tmp/work exists for the log
	// (e.g. during PrepareProfile before workspace creation).
	// setsid is load-bearing: shell-v2 sessions reap their process
	// group when they close, which would kill a plain `&` daemon as
	// soon as this start command returns.
	qRemote := adbQuote(remote)
	qLog := adbQuote("/data/local/tmp/work/" + name + ".log")
	startCmd := fmt.Sprintf("mkdir -p /data/local/tmp/work; chmod 755 %s; setsid %s -l 0.0.0.0:%d >%s 2>&1 </dev/null &", qRemote, qRemote, port, qLog)
	streamCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	_, _, _ = d.Shell(streamCtx, d.RootCmd(startCmd))
	cancel()
	// Verify the daemon actually stayed up; a start that died with its
	// shell session looks exactly like success until first use, so the
	// guest log is the evidence and belongs in the error.
	for i := 0; i < 10; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if err := d.probeFrida(ctx); err == nil {
			d.mu.Lock()
			d.fridaOwned = true
			d.mu.Unlock()
			return nil
		}
	}
	log, _, _ := d.Shell(ctx, "cat "+qLog+" 2>/dev/null; ls -la "+qRemote+" 2>&1")
	return fmt.Errorf("frida-server did not stay up after start; guest says: %s", strings.TrimSpace(log))
}

// --- Proxy CA ---

// caSubjectHash computes OpenSSL's modern -subject_hash (X509_NAME_hash),
// which Android's Conscrypt TrustedCertificateStore uses for <hash>.0
// filenames: first 4 bytes (little-endian hex) of SHA-1 over the
// canonicalized RDN SET sequence (outer SEQUENCE stripped; string
// attribute values converted to trimmed, whitespace-collapsed,
// ASCII-lowercased UTF8String).
func caSubjectHash(pemText string) string {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	canon, err := canonicalSubjectDER(cert.RawSubject)
	if err != nil {
		return ""
	}
	sum := sha1.Sum(canon)
	v := binary.LittleEndian.Uint32(sum[:4])
	return fmt.Sprintf("%08x", v)
}

type rawATV struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

func canonicalSubjectDER(rawSubject []byte) ([]byte, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(rawSubject, &seq)
	if err != nil || len(rest) > 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, fmt.Errorf("invalid subject DER")
	}
	var out bytes.Buffer
	rdns := seq.Bytes
	for len(rdns) > 0 {
		var rdn asn1.RawValue
		rdns, err = asn1.Unmarshal(rdns, &rdn)
		if err != nil {
			return nil, err
		}
		var atvs []rawATV
		inner := rdn.Bytes
		for len(inner) > 0 {
			var atv rawATV
			inner, err = asn1.Unmarshal(inner, &atv)
			if err != nil {
				return nil, err
			}
			atv.Value = canonicalizeASN1Value(atv.Value)
			atvs = append(atvs, atv)
		}
		enc, err := asn1.MarshalWithParams(atvs, "set")
		if err != nil {
			return nil, err
		}
		out.Write(enc)
	}
	return out.Bytes(), nil
}

func canonicalizeASN1Value(v asn1.RawValue) asn1.RawValue {
	if v.Class != asn1.ClassUniversal || v.IsCompound {
		return v
	}
	switch v.Tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagT61String, asn1.TagIA5String, asn1.TagGeneralString, 26 /* VisibleString */, asn1.TagBMPString:
		var s string
		if _, err := asn1.Unmarshal(v.FullBytes, &s); err != nil {
			s = string(v.Bytes)
		}
		canon := canonicalizeX509String(s)
		return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte(canon)}
	default:
		return v
	}
}

func canonicalizeX509String(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
		inSpace = false
	}
	res := b.String()
	return strings.TrimSuffix(res, " ")
}

// EnsureProxyCA installs the configured proxy CA when one is set
// (base-AVD preparation; per-instance health is the proxy-ca
// component's job).
func (d *Device) EnsureProxyCA(ctx context.Context) error {
	if d.cfg.ProxyCAPEM == "" {
		return nil
	}
	return d.installProxyCA(ctx)
}

// installProxyCA puts the proxy CA into the system store (root;
// Android 14+ Conscrypt APEX tmpfs overlay, or /system/etc/security/cacerts
// on older releases).
func (d *Device) installProxyCA(ctx context.Context) error {
	hash := caSubjectHash(d.cfg.ProxyCAPEM)
	if hash == "" {
		return fmt.Errorf("android: cannot parse ProxyCAPEM")
	}
	remote := "/data/local/tmp/" + hash + ".0"
	if err := d.tr.SyncSend(ctx, d.cfg.Serial, remote, 0o100644, strings.NewReader(d.cfg.ProxyCAPEM)); err != nil {
		return err
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _, _ = d.Shell(cleanCtx, "rm -f "+remote)
	}()
	// On Android 14+ (API 34+), Conscrypt loads system CAs from
	// /apex/com.android.conscrypt/cacerts. Mount a writable tmpfs overlay
	// copying existing CAs plus ours when not already mounted.
	script := fmt.Sprintf(`
if [ -d /apex/com.android.conscrypt/cacerts ]; then
  if [ ! -f /apex/com.android.conscrypt/cacerts/%s.0 ]; then
    tmp=/data/local/tmp/craggy-cacerts
    mkdir -p "$tmp"
    cp /apex/com.android.conscrypt/cacerts/* "$tmp/" 2>/dev/null || true
    cp %s "$tmp/%s.0"
    mount -t tmpfs tmpfs /apex/com.android.conscrypt/cacerts 2>/dev/null || true
    cp "$tmp"/* /apex/com.android.conscrypt/cacerts/ 2>/dev/null || true
    chmod 644 /apex/com.android.conscrypt/cacerts/* 2>/dev/null || true
    chcon u:object_r:system_file:s0 /apex/com.android.conscrypt/cacerts/* 2>/dev/null || true
    rm -rf "$tmp"
  fi
  ls /apex/com.android.conscrypt/cacerts/%s.0 2>/dev/null
else
  mount -o rw,remount /system 2>/dev/null; mount -o rw,remount / 2>/dev/null
  cp %s /system/etc/security/cacerts/%s.0 2>/dev/null || true
  chmod 644 /system/etc/security/cacerts/%s.0 2>/dev/null || true
  chcon u:object_r:system_file:s0 /system/etc/security/cacerts/%s.0 2>/dev/null || true
  ls /system/etc/security/cacerts/%s.0 2>/dev/null
fi`, hash, remote, hash, hash, remote, hash, hash, hash, hash)
	out, _, err := d.RootShell(ctx, script)
	if err != nil {
		return err
	}
	if !strings.Contains(out, hash+".0") {
		return fmt.Errorf("android: install CA %s.0 into system store failed (read-only system?)", hash)
	}
	return nil
}
