package envcap

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/craggy-io/environment-services/envspec"
)

// deviceOf resolves the Android device for an env the caller holds.
func (s *set) deviceOf(ctx context.Context, envID string) (AndroidDevice, error) {
	info, _, err := s.envOwned(ctx, envID)
	if err != nil {
		return nil, err
	}
	if info.Kind != envspec.Android {
		return nil, &agentError{Code: "unavailable",
			Message: fmt.Sprintf("%s is not an Android environment (kind %s)", envID, info.Kind),
			Hint:    `env.provision {"profile":"android"}`}
	}
	dev, err := s.deps.Manager.Android(envID)
	if err != nil {
		return nil, &agentError{Code: "unavailable",
			Message: fmt.Sprintf("android device %s unavailable: %s", envID, trimStack(err.Error())),
			Hint:    "env.get shows the environment's state and component health"}
	}
	return dev, nil
}

func (s *set) buildAndroid() []capability {
	caps := []capability{
		{Name: "env.android.install", Version: 1, Effects: "long", OpenWorld: true, Tags: []string{"agent"},
			Description: "Install an APK artifact on an Android environment.",
			Input:       inputSchema[androidInstallIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidInstallIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				if s.deps.Artifacts == nil || in.Artifact == "" {
					return nil, &agentError{Code: "invalid", Message: "install needs an artifact", Hint: "pass the APK artifact id"}
				}
				op, opErr := s.operation(ctx, "env.android.install@1", "", in.Env, []string{in.Artifact})
				if opErr != nil {
					return nil, opErr
				}
				_, err = s.deps.Artifacts.Run(ctx, op, func(ctx context.Context, run ArtifactRun) error {
					src, err := run.Source(ctx, in.Artifact)
					if err != nil {
						return err
					}
					rc, err := openAPK(ctx, src, in.Path)
					if err != nil {
						return err
					}
					defer rc.Close()
					if err := dev.Install(ctx, rc, in.Replace); err != nil {
						return err
					}
					return run.Record(ctx, Evidence{Environment: in.Env})
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "installed": true}, nil
			}},
		{Name: "env.android.screenshot", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Capture the screen; returns a PNG artifact.",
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
				png, err := dev.Screenshot(ctx)
				if err != nil {
					return nil, err
				}
				if s.deps.Artifacts == nil {
					return map[string]any{"env": in.Env, "png_base64": base64.StdEncoding.EncodeToString(png)}, nil
				}
				op, opErr := s.operation(ctx, "env.android.screenshot@1", "", in.Env, nil)
				if opErr != nil {
					return nil, opErr
				}
				refs, err := s.deps.Artifacts.Run(ctx, op, func(ctx context.Context, run ArtifactRun) error {
					if err := run.Record(ctx, Evidence{Environment: in.Env}); err != nil {
						return err
					}
					if err := run.Stage(ctx, "screenshot", func(sink envspec.Sink) error {
						return sink.Add("screen.png", 0o100644, bytes.NewReader(png))
					}); err != nil {
						return err
					}
					return run.Keep("screenshot")
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "artifact": refs["screenshot"].ID}, nil
			}},
		{Name: "env.android.input", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Send input: {tap:[x,y]} | {swipe:[x1,y1,x2,y2,ms]} | {keycode:n} | {text:\"...\"}.",
			Input:       inputSchema[androidInputIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in androidInputIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				dev, err := s.deviceOf(ctx, in.Env)
				if err != nil {
					return nil, err
				}
				switch {
				case len(in.Tap) == 2:
					err = dev.Tap(ctx, in.Tap[0], in.Tap[1])
				case len(in.Swipe) >= 4:
					ms := 300
					if len(in.Swipe) > 4 {
						ms = in.Swipe[4]
					}
					err = dev.Swipe(ctx, in.Swipe[0], in.Swipe[1], in.Swipe[2], in.Swipe[3], ms)
				case in.Keycode != nil:
					err = dev.KeyEvent(ctx, *in.Keycode)
				case in.Text != "":
					err = dev.Text(ctx, in.Text)
				default:
					return nil, &agentError{Code: "invalid", Message: "give tap, swipe, keycode or text"}
				}
				if err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "sent": true}, nil
			}},
		{Name: "env.android.type-secret", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Type one secret field of a credential lease or host-permitted credential handle into the focused field. You never see the value. Pass either handle (scoped via policy.credential_handles) or lease (lease_… held by env:<this environment's id> for " + envspec.UseLogin + " or " + envspec.UseAndroidAccount + ").",
			Input:       inputSchema[typeSecretIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in typeSecretIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if err := requireManager(s); err != nil {
					return nil, err
				}
				hasLease := strings.TrimSpace(in.Lease) != ""
				hasHandle := strings.TrimSpace(in.Handle) != ""
				if hasLease == hasHandle {
					return nil, &agentError{Code: "invalid", Message: "env.android.type-secret requires exactly one of lease or handle"}
				}
				if hasLease && !envspec.HasPrefix(in.Lease, "lease_") {
					return nil, &agentError{Code: "invalid", Message: fmt.Sprintf("%q is not a lease ID (want lease_…)", in.Lease)}
				}
				if _, _, err := s.envOwned(ctx, in.Env); err != nil {
					return nil, err
				}
				if hasHandle {
					if err := s.deps.Manager.TypeSecretHandle(ctx, in.Env, strings.TrimSpace(in.Handle), in.Field, in.Once); err != nil {
						return nil, err
					}
					return map[string]any{"env": in.Env, "handle": strings.TrimSpace(in.Handle), "typed": in.Field}, nil
				}
				if err := s.deps.Manager.TypeSecret(ctx, in.Env, in.Lease, in.Field, in.Once); err != nil {
					return nil, err
				}
				return map[string]any{"env": in.Env, "typed": in.Field}, nil
			}},
		{Name: "env.android.frida.hook", Version: 1, Effects: "long", OpenWorld: true, Tags: []string{"agent"},
			Description: "Attach/spawn a Frida script (param script = JavaScript). Frida setup is handled for you; output streams to android.frida@1. Returns a collector id.",
			Input:       inputSchema[fridaHookIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in fridaHookIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				params, _ := json.Marshal(envspec.FridaParams{
					Script:               in.Script,
					Package:              in.Package,
					Process:              in.Process,
					Spawn:                in.Spawn,
					CheckpointIntervalMS: in.CheckpointIntervalMS,
				})
				pin, err := s.pinStream(ctx, in.Env, "android.frida@1", params)
				if err != nil {
					return nil, err
				}
				col := ""
				if ids := s.deps.Manager.StreamState("android.frida@1", in.Env, params).Collectors; len(ids) == 1 {
					col = ids[0]
				}
				return map[string]any{"env": in.Env, "collector": col, "stream": "android.frida@1", "pin": pin.ID,
					"hint": "signals.unpin {pin} stops the hook"}, nil
			}},
	}
	caps = append(caps, s.buildAndroidDeviceExtras()...)
	return append(caps, s.buildAndroidActor())
}

type signalsQueryIn struct {
	Collectors  []string       `json:"collectors,omitempty" jsonschema:"exact collector instance ids"`
	Streams     []string       `json:"streams,omitempty" jsonschema:"stream names, e.g. android.logcat@1"`
	Sources     []string       `json:"sources,omitempty" jsonschema:"source ids (usually environment ids)"`
	Env         string         `json:"env,omitempty" jsonschema:"shorthand for one environment source (env_…)"`
	Where       map[string]any `json:"where,omitempty" jsonschema:"field equality filter on event data"`
	FromAgo     string         `json:"from_ago,omitempty" jsonschema:"window start as a duration before now, e.g. 2m"`
	Within      string         `json:"within,omitempty" jsonschema:"window as a duration ending now; default 15m"`
	From        string         `json:"from,omitempty" jsonschema:"window start, RFC3339"`
	To          string         `json:"to,omitempty" jsonschema:"window end, RFC3339; default now"`
	Offset      int            `json:"offset,omitempty"`
	Limit       int            `json:"limit,omitempty" jsonschema:"events per page, at most 200"`
	WaitSeconds int            `json:"wait_seconds,omitempty" jsonschema:"signals.tail only: how long to wait, at most 60"`
}

func (in signalsQueryIn) window() (sel envspec.Selector, from, to time.Time, err error) {
	sel = envspec.Selector{Streams: in.Streams, Sources: in.Sources, Collectors: in.Collectors}
	if in.Env != "" {
		sel.Sources = append(sel.Sources, in.Env)
	}
	now := time.Now()
	from, to = time.Time{}, now
	switch {
	case in.From != "":
		t, perr := time.Parse(time.RFC3339, in.From)
		if perr != nil {
			return sel, from, to, &agentError{Code: "invalid",
				Message: fmt.Sprintf("invalid from timestamp %q: %v", in.From, perr),
				Hint:    "use RFC3339, e.g. 2026-01-01T00:00:00Z"}
		}
		from = t
	case in.FromAgo != "":
		d, perr := time.ParseDuration(in.FromAgo)
		if perr != nil || d < 0 {
			return sel, from, to, &agentError{Code: "invalid",
				Message: fmt.Sprintf("invalid from_ago duration %q", in.FromAgo),
				Hint:    "use a non-negative Go duration like 2m or 30s"}
		}
		from = now.Add(-d)
	case in.Within != "":
		d, perr := time.ParseDuration(in.Within)
		if perr != nil || d < 0 {
			return sel, from, to, &agentError{Code: "invalid",
				Message: fmt.Sprintf("invalid within duration %q", in.Within),
				Hint:    "use a non-negative Go duration like 15m"}
		}
		from = now.Add(-d)
	default:
		from = now.Add(-15 * time.Minute)
	}
	if in.To != "" {
		t, perr := time.Parse(time.RFC3339, in.To)
		if perr != nil {
			return sel, from, to, &agentError{Code: "invalid",
				Message: fmt.Sprintf("invalid to timestamp %q: %v", in.To, perr),
				Hint:    "use RFC3339, e.g. 2026-01-01T00:00:00Z"}
		}
		to = t
	}
	return sel, from, to, nil
}

// noSignalsSource matches no real source; used when scoping leaves a
// caller with no readable sources (an empty Sources list would mean any).
const noSignalsSource = "\x00none"

// scopeSignals narrows sel to sources the caller may read: environments
// it holds (live, or its own by EnvInfo for exact ids of released envs)
// plus the "host" source. A selector naming someone else's environment
// fails exactly as envOwned does; globs and an empty Sources list are
// expanded against the held set, never left meaning "anywhere". The
// returned set is for post-filtering results as a second line of defence.
func (s *set) scopeSignals(ctx context.Context, sel envspec.Selector) (envspec.Selector, map[string]bool, error) {
	owner, err := s.owner(ctx)
	if err != nil {
		return sel, nil, err
	}
	held := map[string]bool{"host": true}
	for _, v := range s.heldEnvs(owner) {
		held[v.Env] = true
	}
	allowed := map[string]bool{}
	var sources []string
	keep := func(id string) {
		if !allowed[id] {
			allowed[id] = true
			sources = append(sources, id)
		}
	}
	if len(sel.Sources) == 0 {
		for id := range held {
			keep(id)
		}
	}
	for _, src := range sel.Sources {
		if strings.ContainsAny(src, "*?[") {
			for id := range held {
				if ok, _ := path.Match(src, id); ok {
					keep(id)
				}
			}
			continue
		}
		if held[src] {
			keep(src)
			continue
		}
		// Exact id of an env not currently live-held: readable only if
		// it is the caller's own (e.g. released, for history queries).
		if _, _, err := s.envOwned(ctx, src); err != nil {
			return sel, nil, err
		}
		keep(src)
	}
	// A named collector on someone else's env is not readable either.
	if len(sel.Collectors) > 0 {
		byID := map[string]string{}
		for _, rc := range s.deps.Manager.RunningCollectors() {
			byID[rc.ID] = rc.Source
		}
		for _, c := range sel.Collectors {
			if src, known := byID[c]; known && !allowed[src] && !held[src] {
				return sel, nil, &agentError{Code: "not_found",
					Message: fmt.Sprintf("collector %s is not among yours", c),
					Hint:    "env.status lists the collectors on environments you hold"}
			}
		}
	}
	if len(sources) == 0 {
		sources = []string{noSignalsSource}
	}
	sort.Strings(sources)
	sel.Sources = sources
	return sel, allowed, nil
}

// filterSignals drops events from sources outside the allowed set.
func filterSignals(evs []envspec.SignalEvent, allowed map[string]bool) []envspec.SignalEvent {
	out := evs[:0:0]
	for _, ev := range evs {
		if allowed[ev.Source] {
			out = append(out, ev)
		}
	}
	return out
}

func eventsOut(evs []envspec.SignalEvent, offset, limit int, q envspec.Quality) map[string]any {
	total := len(evs)
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	page := evs
	if offset > 0 {
		if offset >= len(page) {
			page = nil
		} else {
			page = page[offset:]
		}
	}
	if len(page) > limit {
		page = page[:limit]
	}
	items := []map[string]any{}
	for _, ev := range page {
		items = append(items, map[string]any{
			"stream": ev.Stream, "source": ev.Source, "seq": ev.Seq,
			"time": ev.Time.Format(time.RFC3339Nano), "data": ev.Data,
		})
	}
	return map[string]any{"total": total, "events": items, "offset": offset,
		"has_more": offset+len(page) < total, "loss_free": q.LossFree(),
		"quality": map[string]any{"dropped": q.Dropped, "seq_gaps": q.SeqGaps, "restarts": q.Restarts, "contains_secret": q.ContainsSecret}}
}

func (s *set) buildSignals() []capability {
	return []capability{
		{Name: "signals.streams.list", Version: 1, Effects: "readonly", Tags: []string{"agent"},
			Description: "Streams available per environment with schema summaries and cost. With env: whether each can run there, whether it is running now, its pins and its last failure. Most streams record nothing until started: signals.pin starts one.",
			Input:       inputSchema[streamsListIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in streamsListIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if in.Env != "" {
					if _, _, err := s.envOwned(ctx, in.Env); err != nil {
						return nil, err
					}
				}
				streams := []map[string]any{}
				for _, d := range s.deps.Manager.Streams(in.Env) {
					m := map[string]any{"stream": d.Stream, "description": d.Description, "cost": d.Cost, "bytes": d.Bytes}
					if in.Env != "" {
						if d.Available != nil {
							m["available"] = *d.Available
							if !*d.Available {
								m["why_not"] = d.WhyNot
							}
						}
						m["running"] = d.Running
						if d.LastFailure != "" {
							m["last_failure"] = d.LastFailure
							m["failed_at"] = d.FailedAt.Format(time.RFC3339)
						}
						if len(d.Pins) > 0 {
							m["pins"] = d.Pins
						}
					}
					streams = append(streams, m)
				}
				return map[string]any{"streams": streams}, nil
			}},
		{Name: "signals.query", Version: 1, Effects: "readonly", Tags: []string{"agent"},
			Description: "Query recorded signals (what did logcat say before the crash?). Paginated. Only streams whose collector was running were recorded; notes say when a requested stream was not.",
			Input:       inputSchema[signalsQueryIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in signalsQueryIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				sel, from, to, err := in.window()
				if err != nil {
					return nil, err
				}
				sel, allowed, err := s.scopeSignals(ctx, sel)
				if err != nil {
					return nil, err
				}
				evs, q, err := s.deps.Manager.QuerySignals(sel, in.Where, from, to)
				if err != nil {
					return nil, err
				}
				evs = filterSignals(evs, allowed)
				out := eventsOut(evs, in.Offset, in.Limit, q)
				if notes := s.coverageNotes(sel, from, to, evs); len(notes) > 0 {
					out["notes"] = notes
				}
				return out, nil
			}},
		{Name: "signals.tail", Version: 1, Effects: "readonly", Tags: []string{"agent"},
			Description: "Wait up to 60s for new matching events. Tail never starts a collector: signals.pin the stream first, or nothing arrives.",
			Input:       inputSchema[signalsQueryIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in signalsQueryIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				sel, _, _, err := in.window()
				if err != nil {
					return nil, err
				}
				sel, allowed, err := s.scopeSignals(ctx, sel)
				if err != nil {
					return nil, err
				}
				wait := in.WaitSeconds
				if wait <= 0 {
					wait = 10
				}
				if wait > 60 {
					wait = 60
				}
				limit := in.Limit
				if limit <= 0 || limit > 200 {
					limit = 50
				}
				got, q, err := s.deps.Manager.TailSignals(ctx, sel, in.Where, time.Duration(wait)*time.Second, limit)
				got = filterSignals(got, allowed)
				if err != nil {
					stream := ""
					if len(sel.Streams) == 1 {
						stream = sel.Streams[0]
					}
					return nil, pinErr(in.Env, stream, err)
				}
				return eventsOut(got, 0, limit, q), nil
			}},
		{Name: "signals.pin", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Start recording one stream (e.g. net.flows@1, net.pcap, android.binder@1) on an environment you hold, and keep it recording until signals.unpin or the environment is released. Checks the environment can produce it first and fails with the reason if not. Idempotent per env, stream and params.",
			Input:       inputSchema[pinIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				var in pinIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				if in.Env == "" || in.Stream == "" {
					return nil, &agentError{Code: "invalid", Message: "signals.pin needs env and stream",
						Hint: "signals.streams.list {env} lists the streams"}
				}
				if strings.ContainsAny(in.Stream, "*?") {
					return nil, &agentError{Code: "invalid", Message: "signals.pin takes one exact stream name, not a glob",
						Hint: "pin each stream separately; signals.streams.list {env} lists them"}
				}
				pin, err := s.pinStream(ctx, in.Env, in.Stream, in.Params)
				if err != nil {
					return nil, err
				}
				out := pinView(pin, s.deps.Manager.StreamState(in.Stream, in.Env, pin.Params))
				out["hint"] = "recording from since; signals.query or signals.capture read it, signals.unpin {pin} stops it"
				return out, nil
			}},
		{Name: "signals.unpin", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Let go of a signals.pin. A stream pinned more than once keeps recording until every pin of it is unpinned. What was recorded stays queryable (signals.query) and capturable (signals.capture) while it is retained.",
			Input:       inputSchema[unpinIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in unpinIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				pin, err := s.pinRecord(in.Pin)
				if err != nil {
					return nil, err
				}
				owner, err := s.owner(ctx)
				if err != nil {
					return nil, err
				}
				if pin.Owner != owner.ID {
					if _, _, err := s.envOwned(ctx, pin.Env); err != nil {
						return nil, err
					}
				}
				stopped, err := s.deps.Manager.UnpinStream(pin.ID)
				if err != nil {
					return nil, err
				}
				out := map[string]any{"pin": stopped.ID, "env": stopped.Env, "stream": stopped.Stream,
					"since": stopped.Since.Format(time.RFC3339), "until": time.Now().Format(time.RFC3339),
					"recording": stopped.Holds > 0,
					"hint":      "signals.capture {env, streams, from: since, to: until} stores the recording as an artifact"}
				if stopped.Holds > 0 {
					out["hint"] = fmt.Sprintf("the stream is still recording: %d other signals.pin call(s) hold it. ", stopped.Holds) + out["hint"].(string)
				}
				return out, nil
			}},
		{Name: "signals.capture", Version: 1, Effects: "long", OpenWorld: true, Tags: []string{"agent"},
			Description: "Store an already-recorded time range of signals (before/after windows OK) as an artifact. It saves what running collectors recorded and starts none: start streams with signals.pin before the activity. Notes say when a requested stream was not being recorded.",
			Input:       inputSchema[captureIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in captureIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				sel, from, to, err := in.window()
				if err != nil {
					return nil, err
				}
				sel, _, err = s.scopeSignals(ctx, sel)
				if err != nil {
					return nil, err
				}
				if in.Before != "" || in.After != "" {
					now := time.Now()
					if in.Before != "" {
						d, perr := time.ParseDuration(in.Before)
						if perr != nil || d < 0 {
							return nil, &agentError{Code: "invalid",
								Message: fmt.Sprintf("invalid before duration %q", in.Before),
								Hint:    "use a non-negative Go duration like 2m"}
						}
						from = now.Add(-d)
					}
					if in.After != "" {
						d, perr := time.ParseDuration(in.After)
						if perr != nil || d < 0 {
							return nil, &agentError{Code: "invalid",
								Message: fmt.Sprintf("invalid after duration %q", in.After),
								Hint:    "use a non-negative Go duration like 30s"}
						}
						to = now.Add(d)
					}
				}
				capObj, err := s.deps.Manager.CaptureSignals(sel, in.Where, from, to)
				if err != nil {
					return nil, err
				}
				defer capObj.Close()
				out := map[string]any{"capture": capObj.ID()}
				evs, q, evsErr := capObj.Events()
				if evsErr == nil {
					if notes := s.coverageNotes(sel, from, to, evs); len(notes) > 0 {
						out["notes"] = notes
					}
				}
				if s.deps.Artifacts != nil {
					name := in.Name
					if name == "" {
						name = "capture"
					}
					var envs []EnvIdentityRef
					for _, src := range sel.Sources {
						if src == "" || src == "host" || src == noSignalsSource {
							continue
						}
						ref := EnvIdentityRef{Env: src}
						if ident, ierr := s.deps.Manager.EnvIdentity(src); ierr == nil {
							ref.Generation = ident.Generation
							ref.LeaseEpoch = ident.LeaseEpoch
						}
						envs = append(envs, ref)
					}
					// A capture may cover environments that are gone; their
					// references then carry no fencing identity.
					op, _ := s.operation(ctx, "signals.capture@1", "", in.Env, nil)
					if len(envs) > 0 {
						op.Envs = envs
						if op.Env == "" && len(envs) == 1 {
							op.Env = envs[0].Env
							op.Generation = envs[0].Generation
							op.LeaseEpoch = envs[0].LeaseEpoch
						}
					}
					refs, err := s.deps.Artifacts.Run(ctx, op, func(ctx context.Context, run ArtifactRun) error {
						if err := run.Record(ctx, Evidence{Range: capObj.ID()}); err != nil {
							return err
						}
						if err := stageTree(ctx, run, name, capObj.Source()); err != nil {
							return err
						}
						return run.Keep(name)
					})
					if err != nil {
						return nil, err
					}
					out["artifact"] = refs[name].ID
				} else {
					out["events"] = len(evs)
					out["loss_free"] = q.LossFree()
				}
				return out, nil
			}},
	}
}

// pinRecord looks a pin up by id. Pins("") is the manager's
// all-pins listing; ownership is checked against the record.
func (s *set) pinRecord(pinID string) (PinRecord, error) {
	for _, p := range s.deps.Manager.Pins("") {
		if p.ID == pinID {
			return p, nil
		}
	}
	return PinRecord{}, &agentError{Code: "not_found",
		Message: fmt.Sprintf("no pin %q (already unpinned, or its environment was released)", pinID),
		Hint:    "signals.streams.list {env} shows the pins on an environment"}
}

// sameOwner reports whether two owners are the same principal (by id
// or by session), mirroring envOwned.
func sameOwner(a, b envspec.Owner) bool {
	return a.ID != "" && a.ID == b.ID || a.Session != "" && a.Session == b.Session
}

func (s *set) recordRule(instance string, owner envspec.Owner) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ruleOwners == nil {
		s.ruleOwners = map[string]envspec.Owner{}
		s.ruleNames = map[string]string{}
	}
	s.ruleOwners[instance] = owner
	// Refresh the instance->rule-name map from the manager so trigger
	// filtering can work by rule name.
	for _, ri := range s.deps.Manager.ListRules() {
		s.ruleNames[ri.Instance] = ri.Rule
	}
}

// ownedRules returns the rule instances/names this caller loaded.
func (s *set) ownedRules(owner envspec.Owner) (instances, names map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	instances, names = map[string]bool{}, map[string]bool{}
	for inst, o := range s.ruleOwners {
		if sameOwner(owner, o) {
			instances[inst] = true
			if n := s.ruleNames[inst]; n != "" {
				names[n] = true
			}
		}
	}
	return instances, names
}

func (s *set) buildRules() []capability {
	return []capability{
		{Name: "rules.load", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Load (or hot-reload) a Starlark signal rule from source text with params.",
			Input:       inputSchema[ruleLoadIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in ruleLoadIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				owner, err := s.owner(ctx)
				if err != nil {
					return nil, err
				}
				// The host stores the source as an artifact first;
				// without a bridge a content digest is the code ref.
				codeRef := "sha256:rule-" + shortDigest(in.Source)
				if s.deps.Artifacts != nil {
					op, _ := s.operation(ctx, "rules.load@1", "", "", nil) // no environment, so no identity to read
					refs, runErr := s.deps.Artifacts.Run(ctx, op, func(ctx context.Context, run ArtifactRun) error {
						if err := run.Stage(ctx, "rule-source", func(sink envspec.Sink) error {
							return sink.Add("rule.star", 0o100644, strings.NewReader(in.Source))
						}); err != nil {
							return err
						}
						return run.Keep("rule-source")
					})
					if runErr != nil {
						// Loading a rule whose source was not stored would
						// leave a running rule nobody can trace to its code.
						return nil, fmt.Errorf("rules.load: store rule source: %w", runErr)
					}
					if ref, ok := refs["rule-source"]; ok && ref.ID != "" {
						codeRef = ref.ID
					}
				}
				id, err := s.deps.Manager.LoadRule(ctx, []byte(in.Source), codeRef, in.Params)
				if err != nil {
					return nil, &agentError{Code: "invalid", Message: err.Error(), Hint: "fix the rule and load again; the running version was left in place"}
				}
				s.recordRule(id, owner)
				return map[string]any{"rule_instance": id, "code_ref": codeRef}, nil
			}},
		{Name: "rules.unload", Version: 1, Effects: "mutating", OpenWorld: true, Tags: []string{"agent"},
			Description: "Stop a rule instance. Idempotent.",
			Input:       inputSchema[ruleUnloadIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in ruleUnloadIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				owner, err := s.owner(ctx)
				if err != nil {
					return nil, err
				}
				s.mu.Lock()
				recOwner, recorded := s.ruleOwners[in.RuleInstance]
				s.mu.Unlock()
				if !recorded || !sameOwner(owner, recOwner) {
					return nil, &agentError{Code: "not_found",
						Message: fmt.Sprintf("rule instance %s is not among yours", in.RuleInstance),
						Hint:    "rules.list shows the rules you loaded"}
				}
				_ = s.deps.Manager.UnloadRule(in.RuleInstance)
				s.mu.Lock()
				delete(s.ruleOwners, in.RuleInstance)
				delete(s.ruleNames, in.RuleInstance)
				s.mu.Unlock()
				return map[string]any{"unloaded": in.RuleInstance}, nil
			}},
		{Name: "rules.list", Version: 1, Effects: "readonly", Tags: []string{"agent"},
			Description: "List rule instances with counters and last triggers.",
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				owner, err := s.owner(ctx)
				if err != nil {
					return nil, err
				}
				mine, _ := s.ownedRules(owner)
				out := []map[string]any{}
				for _, ri := range s.deps.Manager.ListRules() {
					if !mine[ri.Instance] {
						continue
					}
					m := map[string]any{"instance": ri.Instance, "rule": ri.Rule, "version": ri.Version,
						"description": ri.Description, "code_ref": ri.CodeRef, "state": ri.State,
						"events": ri.Events, "emits": ri.Emits, "triggers": ri.Triggers, "faults": ri.Faults}
					if !ri.LoadedAt.IsZero() {
						m["loaded_at"] = ri.LoadedAt.Format(time.RFC3339)
					}
					if !ri.LastTrigger.IsZero() {
						m["last_trigger"] = ri.LastTrigger.Format(time.RFC3339)
					}
					out = append(out, m)
				}
				return map[string]any{"rules": out}, nil
			}},
		{Name: "rules.test", Version: 1, Effects: "readonly", Tags: []string{"agent"},
			Description: "Backtest a rule against a recorded window (default last 10m) without publishing anything.",
			Input:       inputSchema[ruleTestIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in ruleTestIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				within := 10 * time.Minute
				if in.Within != "" {
					d, perr := time.ParseDuration(in.Within)
					if perr != nil || d <= 0 {
						return nil, &agentError{Code: "invalid",
							Message: fmt.Sprintf("invalid within duration %q", in.Within),
							Hint:    "use a positive Go duration like 10m"}
					}
					within = d
				}
				sel := envspec.Selector{}
				if in.Env != "" {
					sel.Sources = []string{in.Env}
				}
				sel, allowed, err := s.scopeSignals(ctx, sel)
				if err != nil {
					return nil, err
				}
				now := time.Now()
				evs, _, err := s.deps.Manager.QuerySignals(sel, nil, now.Add(-within), now)
				evs = filterSignals(evs, allowed)
				if err != nil {
					return nil, err
				}
				res, err := s.deps.Manager.TestRule(ctx, []byte(in.Source), in.Params, evs)
				if err != nil {
					return nil, &agentError{Code: "invalid", Message: err.Error()}
				}
				trigs := []map[string]any{}
				for _, t := range res.Triggers {
					trigs = append(trigs, map[string]any{"kind": t.Kind, "time": t.Time.Format(time.RFC3339), "data": t.Data})
				}
				return map[string]any{"rule": res.Rule, "emits": res.Emits, "triggers": trigs, "faults": res.Faults, "replayed": len(evs)}, nil
			}},
		{Name: "rules.triggers.wait", Version: 1, Effects: "readonly", Tags: []string{"agent"},
			Description: "Wait for your rules to trigger (up to 60s).",
			Input:       inputSchema[triggersWaitIn](),
			Handler: func(ctx context.Context, call *call) (any, error) {
				if err := requireManager(s); err != nil {
					return nil, err
				}
				var in triggersWaitIn
				if err := decode(call, &in); err != nil {
					return nil, err
				}
				wait := in.WaitSeconds
				if wait <= 0 {
					wait = 30
				}
				if wait > 60 {
					wait = 60
				}
				owner, err := s.owner(ctx)
				if err != nil {
					return nil, err
				}
				_, myNames := s.ownedRules(owner)
				if in.Rule != "" && !myNames[in.Rule] {
					return map[string]any{"triggers": []map[string]any{}}, nil
				}
				deadline := time.Now().Add(time.Duration(wait) * time.Second)
				out := []map[string]any{}
				for {
					rem := time.Until(deadline)
					if rem <= 0 {
						break
					}
					ts, err := s.deps.Manager.WaitRuleTriggers(ctx, in.Rule, rem)
					if err != nil {
						return nil, err
					}
					for _, t := range ts {
						if !myNames[t.Rule] {
							continue
						}
						out = append(out, map[string]any{"rule": t.Rule, "kind": t.Kind, "time": t.Time.Format(time.RFC3339),
							"data": t.Data, "capture": t.CaptureID})
					}
					if len(out) > 0 || len(ts) == 0 {
						break
					}
					pause := 100 * time.Millisecond
					if left := time.Until(deadline); left < pause {
						pause = left
					}
					if pause <= 0 {
						break
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(pause):
					}
				}
				return map[string]any{"triggers": out}, nil
			}},
	}
}
