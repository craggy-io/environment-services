package envcap

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/craggy-io/environment-services/envspec"
)

// MaxInlineAPK is the largest APK taken inline as base64 in env.android.install-bytes
// or env.android.package.sequence. Larger APKs should be passed by artifact ID.
const MaxInlineAPK = 40 << 20

// MaxShellOutput is the maximum output returned by env.android.shell.
const MaxShellOutput = 32 << 20

// DefaultShellSeconds and MaxShellSeconds bound one env.android.shell
// command: the limit when the caller names none, and the most it may ask for.
const (
	DefaultShellSeconds = 120
	MaxShellSeconds     = 900
)

const (
	backupRejected = "rejected"
	backupEmpty    = "empty"
)

type androidBackupOut struct {
	envspec.BackupReceipt
	Refused string `json:"refused,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

func (s *set) buildAndroidDeviceExtras() []capability {
	return []capability{
		{Name: "env.android.device", Version: 1, Effects: "readonly", Tags: []string{"agent"},
			Description: "Return the ADB serial of an Android environment you hold. Everything else about it is env.get.",
			Input:       inputSchema[envIDIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in envIDIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "serial": dev.Serial()}, nil
			}},
		{Name: "env.android.shell", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Run one command line in the shell of an Android environment you hold (as shell user or root:true) and return all of its output and exit code.",
			Input:       inputSchema[androidShellIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidShellIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if in.Cmd == "" {
					return nil, &agentError{Code: "invalid", Message: "env.android.shell needs cmd"}
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				run := dev.Shell
				if in.Root {
					run = dev.RootShell
				}
				limit := in.TimeoutSeconds
				switch {
				case limit < 0 || limit > MaxShellSeconds:
					return nil, &agentError{Code: "invalid", Message: fmt.Sprintf("env.android.shell timeout_seconds must be between 1 and %d", MaxShellSeconds)}
				case limit == 0:
					limit = DefaultShellSeconds
				}
				runCtx, cancel := context.WithTimeout(ctx, time.Duration(limit)*time.Second)
				defer cancel()
				output, exit, err := run(runCtx, in.Cmd)
				if err != nil {
					if runCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
						return nil, &agentError{Code: "unavailable",
							Message: fmt.Sprintf("command did not finish within %d seconds and was stopped; a command that waits on the device (am start -W, logcat without -d) needs a form that returns, or a longer timeout_seconds (at most %d)", limit, MaxShellSeconds)}
					}
					return nil, err
				}
				if len(output) > MaxShellOutput {
					return nil, &agentError{Code: "invalid",
						Message: fmt.Sprintf("command wrote %d bytes and env.android.shell returns at most %d; narrow the command or use env.exec", len(output), MaxShellOutput)}
				}
				output = s.deps.Manager.RedactString(output)
				return map[string]any{"env": in.Env, "output": output, "exit": exit}, nil
			}},
		{Name: "env.android.app.start", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Start the launcher activity of an installed package on an Android environment you hold.",
			Input:       inputSchema[androidPackageIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidPackageIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if strings.TrimSpace(in.Package) == "" {
					return nil, &agentError{Code: "invalid", Message: "env.android.app.start needs package"}
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				if err := dev.StartApp(ctx, in.Package); err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "package": in.Package, "done": "started"}, nil
			}},
		{Name: "env.android.app.stop", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Force-stop an installed package on an Android environment you hold.",
			Input:       inputSchema[androidPackageIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidPackageIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if strings.TrimSpace(in.Package) == "" {
					return nil, &agentError{Code: "invalid", Message: "env.android.app.stop needs package"}
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				if err := dev.ForceStop(ctx, in.Package); err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "package": in.Package, "done": "stopped"}, nil
			}},
		{Name: "env.android.uninstall", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Uninstall a package and its data from an Android environment you hold.",
			Input:       inputSchema[androidPackageIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidPackageIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if strings.TrimSpace(in.Package) == "" {
					return nil, &agentError{Code: "invalid", Message: "env.android.uninstall needs package"}
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				if err := dev.Uninstall(ctx, in.Package); err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "package": in.Package, "done": "uninstalled"}, nil
			}},
		{Name: "env.android.install-bytes", Version: 1, Effects: "long", OpenWorld: true, Tags: []string{"agent"},
			Description: "Install an APK given inline as base64 (at most 40 MiB) on an Android environment you hold. For larger APKs use env.android.install with an artifact.",
			Input:       inputSchema[androidInstallBytesIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidInstallBytesIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				apk, err := decodeInlineAPK("env.android.install-bytes", in.APK)
				if err != nil {
					return nil, err
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				if err := dev.Install(ctx, bytes.NewReader(apk), in.Replace); err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "installed": true, "bytes": len(apk)}, nil
			}},
		{Name: "env.android.package.snapshot", Version: 1, Effects: "readonly", OpenWorld: true, Tags: []string{"agent"},
			Description: "Inspect whether a package is installed on an Android environment you hold and, when present, its uid, code path, and code sha256.",
			Input:       inputSchema[androidPackageIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidPackageIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if strings.TrimSpace(in.Package) == "" {
					return nil, &agentError{Code: "invalid", Message: "env.android.package.snapshot needs package"}
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				return dev.PackageSnapshot(ctx, in.Package)
			}},
		{Name: "env.android.package.sequence", Version: 1, Effects: "long", OpenWorld: true, Tags: []string{"agent"},
			Description: "Apply package installs and uninstalls in order on an Android environment you hold, then execute one package action as its own uid under a receipted protocol.",
			Input:       inputSchema[androidSequenceIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidSequenceIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				steps, err := s.resolveSequenceSteps(ctx, in)
				if err != nil {
					return nil, err
				}
				action := envspec.PackageAction{
					Package:  in.Action.Package,
					Activity: in.Action.Activity,
					Command:  in.Action.Command,
					Timeout:  time.Duration(in.Action.TimeoutSeconds) * time.Second,
				}
				found := installedBefore(ctx, dev, steps)
				receipt, err := dev.ApplyPackageSequenceAndAction(ctx, steps, action)
				if err != nil {
					return nil, reportRemovedPackages(ctx, dev, found, err)
				}
				return receipt, nil
			}},
		{Name: "env.android.backup", Version: 1, Effects: "long", OpenWorld: true, Tags: []string{"agent"},
			Description: "Back up one package to Android's local debug transport on an Android environment you hold and return every file retained for it.",
			Input:       inputSchema[androidPackageIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidPackageIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if strings.TrimSpace(in.Package) == "" {
					return nil, &agentError{Code: "invalid", Message: "env.android.backup needs package"}
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				receipt, err := dev.BackupToLocalTransport(ctx, in.Package)
				out := androidBackupOut{BackupReceipt: receipt}
				switch {
				case errors.Is(err, envspec.ErrBackupRejected):
					out.Refused, out.Detail = backupRejected, err.Error()
				case errors.Is(err, envspec.ErrBackupRecipientEmpty):
					out.Refused, out.Detail = backupEmpty, err.Error()
				case err != nil:
					return nil, err
				}
				return out, nil
			}},
	}
}

func decodeInlineAPK(capName, encoded string) ([]byte, error) {
	if base64.StdEncoding.DecodedLen(len(encoded)) > MaxInlineAPK+2 {
		return nil, &agentError{Code: "invalid",
			Message: fmt.Sprintf("%s: APK exceeds inline limit of %d bytes; pass it as an artifact via env.android.install", capName, MaxInlineAPK)}
	}
	apk, err := base64.StdEncoding.DecodeString(encoded)
	switch {
	case err != nil:
		return nil, &agentError{Code: "invalid", Message: fmt.Sprintf("%s: apk_base64 is not valid base64: %v", capName, err)}
	case len(apk) == 0:
		return nil, &agentError{Code: "invalid", Message: fmt.Sprintf("%s needs apk_base64", capName)}
	case len(apk) > MaxInlineAPK:
		return nil, &agentError{Code: "invalid",
			Message: fmt.Sprintf("%s: APK exceeds inline limit of %d bytes; pass it as an artifact via env.android.install", capName, MaxInlineAPK)}
	}
	return apk, nil
}

func (s *set) resolveSequenceSteps(ctx context.Context, in androidSequenceIn) ([]envspec.PackageMutation, error) {
	steps := make([]envspec.PackageMutation, 0, len(in.Steps))
	for i, st := range in.Steps {
		step := envspec.PackageMutation{
			Operation: st.Operation,
			Package:   st.Package,
			Replace:   st.Replace,
		}
		var err error
		switch {
		case st.Operation != "install":
		case st.Artifact != "" && st.APK != "":
			err = &agentError{Code: "invalid", Message: fmt.Sprintf("step %d specifies both apk_base64 and artifact", i)}
		case st.Artifact != "":
			step.APK, err = s.readArtifactFirstFile(ctx, in.Env, st.Artifact)
		default:
			step.APK, err = decodeInlineAPK(fmt.Sprintf("step %d of env.android.package.sequence", i), st.APK)
		}
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	return steps, nil
}

func (s *set) readArtifactFirstFile(ctx context.Context, envID, artifactID string) ([]byte, error) {
	if s.deps.Artifacts == nil {
		return nil, &agentError{Code: "unavailable", Message: fmt.Sprintf("no artifact store wired, cannot read artifact %s", artifactID)}
	}
	op, opErr := s.operation(ctx, "env.android.package.sequence@1", "", envID, []string{artifactID})
	if opErr != nil {
		return nil, opErr
	}
	var data []byte
	_, err := s.deps.Artifacts.Run(ctx, op, func(ctx context.Context, run ArtifactRun) error {
		src, err := run.Source(ctx, artifactID)
		if err != nil {
			return err
		}
		rc, err := openFirstFile(ctx, src)
		if err != nil {
			return err
		}
		defer rc.Close()
		data, err = io.ReadAll(rc)
		if err != nil {
			return err
		}
		return run.Record(ctx, Evidence{Environment: envID})
	})
	return data, err
}

func installedBefore(ctx context.Context, dev AndroidDevice, steps []envspec.PackageMutation) []string {
	var found []string
	for _, st := range steps {
		if st.Operation != "uninstall" || slices.Contains(found, st.Package) {
			continue
		}
		if snap, err := dev.PackageSnapshot(ctx, st.Package); err == nil && snap.Installed {
			found = append(found, st.Package)
		}
	}
	return found
}

func reportRemovedPackages(ctx context.Context, dev AndroidDevice, found []string, failed error) error {
	var gone []string
	for _, pkg := range found {
		if snap, err := dev.PackageSnapshot(ctx, pkg); err == nil && !snap.Installed {
			gone = append(gone, pkg)
		}
	}
	if len(gone) == 0 {
		return failed
	}
	return fmt.Errorf("%w; sequence uninstalled %s (previously installed) and failed before reinstalling", failed, strings.Join(gone, ", "))
}
