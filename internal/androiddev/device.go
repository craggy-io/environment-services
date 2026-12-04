package androiddev

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Install pushes an APK stream and installs it with pm. Reinstall keeps
// data (-r), matching agent expectations for iterative analysis.
func (d *Device) Install(ctx context.Context, apk io.Reader, replace bool) error {
	return installAPK(ctx, d.tr, d.cfg.Serial, apk, replace)
}

type apkInstaller interface {
	SyncSend(context.Context, string, string, uint32, io.Reader) error
	Run(context.Context, string, string) (string, int, error)
}

func installAPK(ctx context.Context, client apkInstaller, serial string, apk io.Reader, replace bool) (result error) {
	tmp := "/data/local/tmp/craggy-install-" + rand.Text() + ".apk"
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		out, code, err := client.Run(cleanup, serial, "rm -f "+tmp)
		if err != nil || code != 0 {
			result = errors.Join(result, fmt.Errorf("android: remove staged APK (exit %d): %s: %v", code, strings.TrimSpace(out), err))
		}
	}()
	if err := client.SyncSend(ctx, serial, tmp, 0o100644, apk); err != nil {
		return fmt.Errorf("android: push apk: %w", err)
	}
	args := "pm install "
	if replace {
		args += "-r "
	}
	args += tmp + " 2>&1"
	out, code, err := client.Run(ctx, serial, args)
	if err != nil {
		return fmt.Errorf("android: pm install interrupted (exit %d): %s: %w", code, strings.TrimSpace(out), err)
	}
	if code != 0 || !strings.Contains(out, "Success") {
		return fmt.Errorf("android: pm install failed (%d): %s", code, strings.TrimSpace(out))
	}
	return nil
}

// Uninstall removes a package.
func (d *Device) Uninstall(ctx context.Context, pkg string) error {
	if err := validatePackageName(pkg); err != nil {
		return err
	}
	out, code, err := d.Shell(ctx, "pm uninstall "+pkg+" 2>&1")
	if err != nil {
		return err
	}
	if code != 0 || !strings.Contains(out, "Success") {
		return fmt.Errorf("android: pm uninstall %s (%d): %s", pkg, code, strings.TrimSpace(out))
	}
	return nil
}

// Packages lists installed packages (optionally filtered by substring).
func (d *Device) Packages(ctx context.Context, filter string) ([]string, error) {
	out, code, err := d.Shell(ctx, "pm list packages 2>&1")
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("android: pm list packages (%d): %s", code, strings.TrimSpace(out))
	}
	var pkgs []string
	for _, line := range strings.Split(out, "\n") {
		p := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "package:"))
		if p != "" && (filter == "" || strings.Contains(p, filter)) {
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}

// Screenshot returns a PNG via exec:screencap (binary-safe).
func (d *Device) Screenshot(ctx context.Context) ([]byte, error) {
	rc, closeFn, err := d.tr.ExecOut(ctx, d.cfg.Serial, "screencap -p", nil)
	if err != nil {
		return nil, fmt.Errorf("android: screencap: %w", err)
	}
	defer closeFn()
	png, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	if len(png) < 8 || !bytes.HasPrefix(png, []byte{0x89, 'P', 'N', 'G'}) {
		return nil, fmt.Errorf("android: screencap returned %d non-PNG bytes", len(png))
	}
	return png, nil
}

func (d *Device) inputOK(out string, code int, err error, what string) error {
	if err == nil && code != 0 {
		msg := strings.TrimSpace(out)
		if msg != "" {
			return fmt.Errorf("input %s exit %d: %s", what, code, msg)
		}
		err = fmt.Errorf("input %s exit %d", what, code)
	}
	return err
}

// Tap sends a tap at x,y.
func (d *Device) Tap(ctx context.Context, x, y int) error {
	out, code, err := d.Shell(ctx, fmt.Sprintf("input tap %d %d 2>&1", x, y))
	return d.inputOK(out, code, err, "tap")
}

// Swipe sends a swipe gesture.
func (d *Device) Swipe(ctx context.Context, x1, y1, x2, y2, durationMS int) error {
	out, code, err := d.Shell(ctx, fmt.Sprintf("input swipe %d %d %d %d %d 2>&1", x1, y1, x2, y2, durationMS))
	return d.inputOK(out, code, err, "swipe")
}

// KeyEvent sends an Android keycode (e.g. 66 = ENTER, 4 = BACK).
func (d *Device) KeyEvent(ctx context.Context, code int) error {
	out, ec, err := d.Shell(ctx, fmt.Sprintf("input keyevent %d 2>&1", code))
	return d.inputOK(out, ec, err, "keyevent")
}

// Text types text into the focused field (input text, spaces as %s).
// A secret value reaches it only from the caller (environments/envcap
// glue), which the manager handed it to be typed; this package never
// sees a credential.
func (d *Device) Text(ctx context.Context, text string) error {
	if !strings.ContainsAny(text, "\r\n\t") {
		out, code, err := d.Shell(ctx, "input text "+inputQuote(text)+" 2>&1")
		return d.inputOK(out, code, err, "text")
	}
	// Split on newlines/tabs and send corresponding keyevents so
	// multi-line text or tab-separated fields work cleanly.
	var seg strings.Builder
	flush := func() error {
		if seg.Len() == 0 {
			return nil
		}
		s := seg.String()
		seg.Reset()
		out, code, err := d.Shell(ctx, "input text "+inputQuote(s)+" 2>&1")
		return d.inputOK(out, code, err, "text")
	}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\r':
			continue
		case '\n':
			if err := flush(); err != nil {
				return err
			}
			if err := d.KeyEvent(ctx, 66); err != nil {
				return err
			}
		case '\t':
			if err := flush(); err != nil {
				return err
			}
			if err := d.KeyEvent(ctx, 61); err != nil {
				return err
			}
		default:
			seg.WriteByte(text[i])
		}
	}
	return flush()
}

// inputQuote safely single-quotes text for POSIX sh / Android mksh
// (`input text <arg>`), converting spaces to Android's `%s` token
// without inserting spurious literal backslashes inside single quotes.
func inputQuote(s string) string {
	return adbQuote(strings.ReplaceAll(s, " ", "%s"))
}

// ConditionUI disables animations, keeps the screen awake and
// dismisses the keyguard so agent UI actions, screenshots and
// uiautomator dumps run deterministically without mid-transition or
// screen-off failures. Best-effort across API levels.
func (d *Device) ConditionUI(ctx context.Context) error {
	script := strings.Join([]string{
		"settings put global window_animation_scale 0 2>/dev/null || true",
		"settings put global transition_animation_scale 0 2>/dev/null || true",
		"settings put global animator_duration_scale 0 2>/dev/null || true",
		"settings put system screen_off_timeout 2147483647 2>/dev/null || true",
		"settings put secure show_ime_with_hard_keyboard 0 2>/dev/null || true",
		"svc power stayon true 2>/dev/null || true",
		"wm dismiss-keyguard 2>/dev/null || true",
	}, "; ")
	_, _, err := d.Shell(ctx, script)
	return err
}

// ForegroundPackage returns the focused app's package (supervisor input).
func (d *Device) ForegroundPackage(ctx context.Context) string {
	// Android 11+ (API 30+) reports the active app under ActivityTaskManager
	// topResumedActivity / mResumedActivity rather than dumpsys window windows.
	out, _, err := d.Shell(ctx, "dumpsys activity activities 2>/dev/null | grep -m1 -E 'topResumedActivity|mResumedActivity'; dumpsys window 2>/dev/null | grep -m1 mCurrentFocus")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		if pkg := parseActivityFocusLine(line); pkg != "" {
			return pkg
		}
	}
	return ""
}

func parseActivityFocusLine(line string) string {
	for _, f := range strings.Fields(line) {
		f = strings.Trim(f, "}")
		if strings.Contains(f, "/") && !strings.HasPrefix(f, "/") {
			pkg, _, _ := strings.Cut(f, "/")
			if strings.Contains(pkg, ".") {
				return pkg
			}
		}
	}
	return ""
}

// StartApp launches a package's main activity via monkey.
func (d *Device) StartApp(ctx context.Context, pkg string) error {
	if err := validatePackageName(pkg); err != nil {
		return err
	}
	out, code, err := d.Shell(ctx, fmt.Sprintf("monkey -p %s -c android.intent.category.LAUNCHER 1 2>&1", pkg))
	if err != nil {
		return err
	}
	if strings.Contains(out, "No activities found") {
		return fmt.Errorf("android: no launcher activity in %s", pkg)
	}
	if code != 0 {
		return fmt.Errorf("android: start app %s (%d): %s", pkg, code, strings.TrimSpace(out))
	}
	return nil
}

// ForceStop stops a package. The supervisor never calls this during
// repairs (only agents/direct callers may).
func (d *Device) ForceStop(ctx context.Context, pkg string) error {
	if err := validatePackageName(pkg); err != nil {
		return err
	}
	out, code, err := d.Shell(ctx, "am force-stop "+pkg+" 2>&1")
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("android: force-stop %s (%d): %s", pkg, code, strings.TrimSpace(out))
	}
	return nil
}

// Logcat streams raw logcat text (the android.logcat collector uses
// the binary path; this is a convenience for callers).
func (d *Device) Logcat(ctx context.Context, args string) (io.ReadCloser, func() error, error) {
	return d.tr.ExecOut(ctx, d.cfg.Serial, "logcat "+args, nil)
}
