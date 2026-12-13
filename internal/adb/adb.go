// Package adb is a small client for the adb server protocol (port 5037),
// so the driver never spawns adb.exe per call. It
// implements host queries, host:transport, shell protocol v2 (separate
// stdout/stderr plus exit code), exec: for binary-safe streams, and sync:
// for single files.
package adb

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Device is one row of host:devices.
type Device struct {
	Serial string
	State  string // device, offline, unauthorized
}

// Client talks to one adb server.
type Client struct {
	Addr    string // default 127.0.0.1:5037
	Timeout time.Duration
	// ADBBin optionally locates the adb executable so StartServer can
	// bring the daemon back after KillServer or when port 5037 is down.
	ADBBin string

	startMu sync.Mutex
	// started is when dial last tried to bring the server up (under
	// startMu), so a server that won't start isn't tried on every call.
	started time.Time
	// start stands in for StartServer in a test.
	start func(context.Context) error
}

// defaultAddr is where `adb start-server` puts the server.
const defaultAddr = "127.0.0.1:5037"

// restartEvery is how often dial tries to start a server that isn't
// listening.
const restartEvery = 10 * time.Second

// New builds a client for the local adb server.
func New() *Client { return &Client{Addr: "127.0.0.1:5037", Timeout: 15 * time.Second} }

func (c *Client) opTimeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 15 * time.Second
}

// bindConn enforces both ctx cancellation and the tighter of ctx's
// deadline and fallback (when fallback > 0) on conn. Always defer the
// returned stop function before closing conn.
func bindConn(ctx context.Context, conn net.Conn, fallback time.Duration) func() bool {
	var deadline time.Time
	if fallback > 0 {
		deadline = time.Now().Add(fallback)
	}
	if d, ok := ctx.Deadline(); ok && (deadline.IsZero() || d.Before(deadline)) {
		deadline = d
	}
	if !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
	}
	return context.AfterFunc(ctx, func() { _ = conn.Close() })
}

// clearHandshakeDeadline lifts a per-handshake timeout once a streaming
// session begins, preserving any caller ctx deadline.
func clearHandshakeDeadline(ctx context.Context, conn net.Conn) {
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	} else {
		_ = conn.SetDeadline(time.Time{})
	}
}

// dial connects to the adb server, starting it first when nothing is
// listening, as the adb command does for every request. Without that a
// host that restarted has no server until something else happens to
// start one, and every question asked of it meanwhile (is this
// emulator still there?) has no answer: a release of an emulator that
// went with the restart then never completes.
func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	conn, err := c.dialOnce(ctx)
	if err == nil || ctx.Err() != nil || !c.startsItsServer() {
		return conn, err
	}
	if c.startDown(ctx) != nil {
		return nil, err
	}
	return c.dialOnce(ctx)
}

// dialOnce connects to the adb server as it stands.
func (c *Client) dialOnce(ctx context.Context) (net.Conn, error) {
	addr := c.Addr
	if addr == "" {
		addr = defaultAddr
	}
	d := net.Dialer{Timeout: c.opTimeout()}
	return d.DialContext(ctx, "tcp", addr)
}

// startsItsServer says whether this client's server is the one `adb
// start-server` starts: the local default. A server elsewhere (a
// test's, another host's) is not this client's to start.
func (c *Client) startsItsServer() bool {
	return c.start != nil || c.Addr == "" || c.Addr == defaultAddr
}

// startDown starts a server found not listening, at most once every
// restartEvery.
func (c *Client) startDown(ctx context.Context) error {
	c.startMu.Lock()
	recent := !c.started.IsZero() && time.Since(c.started) < restartEvery
	if !recent {
		c.started = time.Now()
	}
	c.startMu.Unlock()
	if recent {
		return errors.New("adb: the server was started a moment ago")
	}
	if c.start != nil {
		return c.start(ctx)
	}
	return c.StartServer(ctx)
}

// request sends a length-prefixed service string and checks OKAY/FAIL.
func request(conn net.Conn, service string) error {
	if len(service) > 0xffff {
		return fmt.Errorf("adb: service request too long (%d bytes)", len(service))
	}
	if _, err := fmt.Fprintf(conn, "%04x%s", len(service), service); err != nil {
		return err
	}
	return readStatus(conn, service)
}

func readStatus(conn net.Conn, service string) error {
	var status [4]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return err
	}
	switch string(status[:]) {
	case "OKAY":
		return nil
	case "FAIL":
		msg, _ := readLengthPrefixed(conn)
		return fmt.Errorf("adb: %s failed: %s", service, msg)
	default:
		return fmt.Errorf("adb: unexpected status %q for %s", status, service)
	}
}

func readLengthPrefixed(conn net.Conn) (string, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(string(lenBuf[:]), 16, 16)
	if err != nil {
		return "", fmt.Errorf("adb: bad length %q", lenBuf)
	}
	buf := make([]byte, n)
	_, err = io.ReadFull(conn, buf)
	return string(buf), err
}

// Version returns the server version (host:version).
func (c *Client) Version(ctx context.Context) (string, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return "", err
	}
	stop := bindConn(ctx, conn, c.opTimeout())
	defer stop()
	defer conn.Close()
	if err := request(conn, "host:version"); err != nil {
		return "", err
	}
	return readLengthPrefixed(conn)
}

// Devices lists attached devices/emulators.
func (c *Client) Devices(ctx context.Context) ([]Device, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := bindConn(ctx, conn, c.opTimeout())
	defer stop()
	defer conn.Close()
	if err := request(conn, "host:devices"); err != nil {
		return nil, err
	}
	body, err := readLengthPrefixed(conn)
	if err != nil {
		return nil, err
	}
	var out []Device
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if line == "" {
			continue
		}
		serial, state, _ := strings.Cut(line, "\t")
		out = append(out, Device{Serial: strings.TrimSpace(serial), State: strings.TrimSpace(state)})
	}
	return out, nil
}

// KillServer asks the adb server to exit (host:kill).
func (c *Client) KillServer(ctx context.Context) error {
	conn, err := c.dialOnce(ctx)
	if err != nil {
		return err
	}
	stop := bindConn(ctx, conn, c.opTimeout())
	defer stop()
	defer conn.Close()
	// host:kill closes without an OKAY.
	_, err = fmt.Fprintf(conn, "%04xhost:kill", len("host:kill"))
	return err
}

// StartServer ensures the local adb server is running by executing
// `adb start-server` (using ADBBin or "adb" on PATH).
func (c *Client) StartServer(ctx context.Context) error {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	bin := c.ADBBin
	if bin == "" {
		var err error
		bin, err = osexec.LookPath("adb")
		if err != nil {
			return fmt.Errorf("adb start-server: adb binary not found: %w", err)
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := osexec.CommandContext(runCtx, bin, "start-server").CombinedOutput()
	if err != nil {
		return fmt.Errorf("adb start-server: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ReconnectSerial asks the adb server to reconnect one device transport
// without disrupting other devices on the host.
func (c *Client) ReconnectSerial(ctx context.Context, serial string) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	stop := bindConn(ctx, conn, c.opTimeout())
	defer stop()
	defer conn.Close()
	return request(conn, "host-serial:"+serial+":reconnect")
}

// ReconnectOffline asks the adb server to reset all offline device
// transports without killing the server.
func (c *Client) ReconnectOffline(ctx context.Context) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	stop := bindConn(ctx, conn, c.opTimeout())
	defer stop()
	defer conn.Close()
	return request(conn, "host:reconnect-offline")
}

func (c *Client) transport(ctx context.Context, serial string) (net.Conn, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := bindConn(ctx, conn, c.opTimeout())
	err = request(conn, "host:transport:"+serial)
	stop()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// Shell Streams: stdout/stderr demuxed from shell protocol v2 frames.
// Frame: 1 id byte + uint32le length + payload. IDs: 0 stdin (client→
// device), 1 stdout, 2 stderr, 3 exit (1-byte code), 4 close-stdin.
const (
	frameStdin    = 0
	frameStdout   = 1
	frameStderr   = 2
	frameExit     = 3
	frameCloseIn  = 4
	maxFrameChunk = 64 << 10
)

// ShellProc is one shell v2 session.
type ShellProc struct {
	Stdout io.Reader
	Stderr io.Reader
	Stdin  io.WriteCloser

	conn net.Conn
	done chan struct{}
	exit int
	err  error
	once sync.Once
}

// Wait blocks for the exit frame and returns the exit code.
func (p *ShellProc) Wait() (int, error) {
	<-p.done
	return p.exit, p.err
}

// Kill closes the connection (the daemon kills the process group).
func (p *ShellProc) Kill() error { return p.conn.Close() }

type frameWriter struct {
	conn net.Conn
	mu   sync.Mutex
	buf  []byte
}

func (w *frameWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxFrameChunk {
			chunk = chunk[:maxFrameChunk]
		}
		need := 5 + len(chunk)
		if cap(w.buf) < need {
			w.buf = make([]byte, need)
		}
		frame := w.buf[:need]
		frame[0] = frameStdin
		binary.LittleEndian.PutUint32(frame[1:5], uint32(len(chunk)))
		copy(frame[5:], chunk)
		if _, err := w.conn.Write(frame); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (w *frameWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var hdr [5]byte
	hdr[0] = frameCloseIn
	_, err := w.conn.Write(hdr[:])
	return err
}

// Shell opens a shell v2 session. cmd is passed as ONE string to the
// device shell; quote arguments with Quote when building from argv.
func (c *Client) Shell(ctx context.Context, serial, cmd string) (*ShellProc, error) {
	conn, err := c.transport(ctx, serial)
	if err != nil {
		return nil, err
	}
	stopHandshake := bindConn(ctx, conn, c.opTimeout())
	err = request(conn, "shell,v2,TERM=dumb:"+cmd)
	stopHandshake()
	if err != nil {
		conn.Close()
		return nil, err
	}
	clearHandshakeDeadline(ctx, conn)
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	p := &ShellProc{Stdout: outR, Stderr: errR, Stdin: &frameWriter{conn: conn},
		conn: conn, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		defer outW.Close()
		defer errW.Close()
		defer conn.Close()
		defer stopCancel()
		br := bufio.NewReaderSize(conn, 64<<10)
		var hdr [5]byte
		for {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				if ctx.Err() != nil {
					p.err = ctx.Err()
				} else if err == io.EOF {
					p.err = io.ErrUnexpectedEOF
				} else {
					p.err = err
				}
				return
			}
			id := hdr[0]
			n := binary.LittleEndian.Uint32(hdr[1:5])
			switch id {
			case frameStdout:
				if _, err := io.CopyN(outW, br, int64(n)); err != nil {
					p.err = err
					return
				}
			case frameStderr:
				if _, err := io.CopyN(errW, br, int64(n)); err != nil {
					p.err = err
					return
				}
			case frameExit:
				if n > 64 {
					p.err = fmt.Errorf("adb: oversized exit frame (%d bytes)", n)
					return
				}
				var exitBuf [64]byte
				if _, err := io.ReadFull(br, exitBuf[:n]); err != nil {
					p.err = err
					return
				}
				if n > 0 {
					p.exit = int(exitBuf[0])
				}
				return
			default:
				if _, err := io.CopyN(io.Discard, br, int64(n)); err != nil {
					p.err = err
					return
				}
			}
		}
	}()
	return p, nil
}

// ShellLegacy uses the v1 shell (merged stream, no exit code). Some old
// devices lack v2; the driver prefers Shell and falls back here.
func (c *Client) ShellLegacy(ctx context.Context, serial, cmd string, stdin io.Reader) (io.ReadCloser, func() (int, error), error) {
	conn, err := c.transport(ctx, serial)
	if err != nil {
		return nil, nil, err
	}
	stopHandshake := bindConn(ctx, conn, c.opTimeout())
	err = request(conn, "shell:"+cmd)
	stopHandshake()
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	clearHandshakeDeadline(ctx, conn)
	if stdin != nil {
		go func() {
			_, _ = io.Copy(conn, stdin)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	closer := &connCloser{Conn: conn, stop: stopCancel}
	wait := func() (int, error) {
		// Reading to EOF is completion; exit code unknown in v1.
		return 0, nil
	}
	return closer, wait, nil
}

type connCloser struct {
	net.Conn
	stop func() bool
	once sync.Once
	err  error
}

func (c *connCloser) Close() error {
	c.once.Do(func() {
		if c.stop != nil {
			c.stop()
		}
		c.err = c.Conn.Close()
	})
	return c.err
}

// ExecOut opens an exec: raw stream (binary-safe; stderr merged to the
// log). Used for screencap and tar.
func (c *Client) ExecOut(ctx context.Context, serial, cmd string, stdin io.Reader) (io.ReadCloser, func() error, error) {
	conn, err := c.transport(ctx, serial)
	if err != nil {
		return nil, nil, err
	}
	stopHandshake := bindConn(ctx, conn, c.opTimeout())
	err = request(conn, "exec:"+cmd)
	stopHandshake()
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	clearHandshakeDeadline(ctx, conn)
	if stdin != nil {
		go func() {
			_, _ = io.Copy(conn, stdin)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	closer := &connCloser{Conn: conn, stop: stopCancel}
	return closer, closer.Close, nil
}

// Forward sets up a host→device TCP forward (host-serial:…:forward).
// A zero local port asks adb to allocate an unused port atomically. A zero
// remote port removes the named forward. The result is the local port.
func (c *Client) Forward(ctx context.Context, serial string, localPort, remotePort int) (int, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return 0, err
	}
	stop := bindConn(ctx, conn, c.opTimeout())
	defer stop()
	defer conn.Close()
	local := fmt.Sprintf("tcp:%d", localPort)
	if remotePort == 0 {
		if err := request(conn, fmt.Sprintf("host-serial:%s:killforward:%s", serial, local)); err != nil {
			return 0, err
		}
		return localPort, readStatus(conn, "killforward")
	}
	if err := request(conn, fmt.Sprintf("host-serial:%s:forward:%s;tcp:%d", serial, local, remotePort)); err != nil {
		return 0, err
	}
	// The host service acknowledges selection, then the forward operation.
	if err := readStatus(conn, "forward"); err != nil {
		return 0, err
	}
	if localPort != 0 {
		return localPort, nil
	}
	assigned, err := readLengthPrefixed(conn)
	if err != nil {
		return 0, err
	}
	port, err := strconv.Atoi(assigned)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("adb: invalid allocated port %q", assigned)
	}
	return port, nil
}

// Root restarts adbd as root and waits for the reply text.
func (c *Client) Root(ctx context.Context, serial string) (string, error) {
	conn, err := c.transport(ctx, serial)
	if err != nil {
		return "", err
	}
	stop := bindConn(ctx, conn, 10*time.Second)
	defer stop()
	defer conn.Close()
	if err := request(conn, "root:"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(conn)
	if err != nil && len(b) == 0 {
		return "", err
	}
	return string(b), nil
}

// Emu sends an emulator console command (snapshots, kill). It speaks to
// the emulator console port directly (serial emulator-<port>), handling
// the auth-token handshake from ~/.emulator_console_auth_token, and
// falls back to the adb emu: service when the port is unknown.
// KOError is an emulator console "KO: ..." rejection — a definitive
// answer, never something to paper over with a fallback.
type KOError struct{ Message string }

func (e *KOError) Error() string { return "adb: emulator console: " + e.Message }

func isConsoleOK(trimmed string) bool {
	return trimmed == "OK" || strings.HasPrefix(trimmed, "OK:") || strings.HasPrefix(trimmed, "OK ")
}

func consoleKO(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "KO") {
			return trimmed
		}
	}
	return ""
}

func (c *Client) Emu(ctx context.Context, serial, cmd string) (string, error) {
	if strings.HasPrefix(serial, "emulator-") {
		out, err := c.emuConsole(ctx, serial, cmd)
		if err == nil {
			return out, nil
		}
		var ko *KOError
		if errors.As(err, &ko) || ctx.Err() != nil {
			return out, err
		}
	}
	conn, err := c.transport(ctx, serial)
	if err != nil {
		return "", err
	}
	stop := bindConn(ctx, conn, 120*time.Second)
	defer stop()
	defer conn.Close()
	if err := request(conn, "emu:"+cmd); err != nil {
		return "", err
	}
	b, err := io.ReadAll(conn)
	out := string(b)
	if ko := consoleKO(out); ko != "" {
		return out, &KOError{Message: ko}
	}
	if err != nil && len(b) == 0 {
		return "", err
	}
	return out, nil
}

// emuConsole runs one console command over TCP with the auth handshake.
func (c *Client) emuConsole(ctx context.Context, serial, cmd string) (string, error) {
	port := strings.TrimPrefix(serial, "emulator-")
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", "127.0.0.1:"+port)
	if err != nil {
		return "", err
	}
	stop := bindConn(ctx, conn, 180*time.Second)
	defer stop()
	defer conn.Close()
	br := bufio.NewReader(conn)
	// The console greeting itself ends with an "OK" line; drain it first,
	// then authenticate and drain the auth reply's OK. (Consuming only one
	// OK leaves the auth reply buffered and every command reads it as an
	// empty success.)
	readUntilOK := func() error {
		for i := 0; i < 32; i++ {
			line, err := br.ReadString('\n')
			if err != nil {
				return err
			}
			trimmed := strings.TrimSpace(line)
			if isConsoleOK(trimmed) {
				return nil
			}
			if strings.HasPrefix(trimmed, "KO") {
				return &KOError{Message: trimmed}
			}
		}
		return fmt.Errorf("adb: emulator console greeting did not end with OK")
	}
	if token := consoleAuthToken(); token != "" {
		if err := readUntilOK(); err != nil {
			return "", err
		}
		if _, err := fmt.Fprintf(conn, "auth %s\r\n", token); err != nil {
			return "", err
		}
		if err := readUntilOK(); err != nil {
			return "", err
		}
	} else {
		// No token file: drain the full greeting ending in OK with a short bound.
		shortDeadline := time.Now().Add(2 * time.Second)
		if d, ok := ctx.Deadline(); ok && d.Before(shortDeadline) {
			shortDeadline = d
		}
		_ = conn.SetReadDeadline(shortDeadline)
		_ = readUntilOK()
		fullDeadline := time.Now().Add(180 * time.Second)
		if d, ok := ctx.Deadline(); ok && d.Before(fullDeadline) {
			fullDeadline = d
		}
		_ = conn.SetReadDeadline(fullDeadline)
	}
	if _, err := fmt.Fprintf(conn, "%s\r\n", cmd); err != nil {
		return "", err
	}
	var out strings.Builder
	for i := 0; i < 2048; i++ {
		line, err := br.ReadString('\n')
		out.WriteString(line)
		trimmed := strings.TrimSpace(line)
		if isConsoleOK(trimmed) {
			return out.String(), nil
		}
		if strings.HasPrefix(trimmed, "KO") {
			return out.String(), &KOError{Message: trimmed}
		}
		if err != nil {
			if ctx.Err() != nil {
				return out.String(), ctx.Err()
			}
			return out.String(), err
		}
	}
	return out.String(), fmt.Errorf("adb: emulator console reply for %q exceeded line limit", cmd)
}

// consoleAuthToken reads the emulator console auth token.
func consoleAuthToken() string {
	if v := os.Getenv("ANDROID_EMULATOR_CONSOLE_AUTH_TOKEN"); v != "" {
		return v
	}
	b, err := os.ReadFile(filepath.Join(homeDir(), ".emulator_console_auth_token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return os.Getenv("USERPROFILE")
}

// Run executes a shell command to completion and returns merged stdout.
func (c *Client) Run(ctx context.Context, serial, cmd string) (string, int, error) {
	p, err := c.Shell(ctx, serial, cmd)
	if err != nil {
		return "", -1, err
	}
	_ = p.Stdin.Close()
	var outBuf, errBuf strings.Builder
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(&outBuf, p.Stdout); done <- struct{}{} }()
	go func() { _, _ = io.Copy(&errBuf, p.Stderr); done <- struct{}{} }()
	code, werr := p.Wait()
	<-done
	<-done
	out := outBuf.String()
	if errBuf.Len() > 0 {
		// Callers parsing output usually only want stdout; stderr kept
		// separate in Shell; Run appends it only on failure.
		if code != 0 {
			out += errBuf.String()
		}
	}
	return out, code, werr
}

// Quote joins argv into one device-shell-safe string.
func Quote(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = shellQuote(a)
	}
	return strings.Join(parts, " ")
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '/' || r == '.' || r == '_' || r == '-' || r == ':' || r == '@' || r == '=' || r == ',' || r == '+') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
