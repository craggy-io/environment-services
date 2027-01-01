package envcap

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/craggy-io/environment-services/envspec"
)

const ordinaryActorPackage = "lab.craggy.actor"

// AndroidActorPolicy pins the actor and the only directly addressable targets.
// The host obtains authorities from its reviewed APK, never from model input.
type AndroidActorPolicy struct {
	ActorSHA256 string               `json:"actor_sha256"`
	Targets     []AndroidActorTarget `json:"targets"`
}

type AndroidActorTarget struct {
	Package     string   `json:"package"`
	SHA256      string   `json:"sha256"`
	Authorities []string `json:"authorities,omitempty"`
}

type androidActorIn struct {
	Env    string         `json:"env"`
	Action map[string]any `json:"action" jsonschema:"Structured ordinary-app action; explicit component or content URI required. No shell command or root flag."`
}

var actorPackagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
var actorClassPattern = regexp.MustCompile(`^\.?[A-Za-z_$][A-Za-z0-9_.$]*$`)

func validActorDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

func cloneActorPolicy(p *AndroidActorPolicy) *AndroidActorPolicy {
	if p == nil {
		return nil
	}
	c := *p
	c.Targets = slices.Clone(p.Targets)
	for i := range c.Targets {
		c.Targets[i].Authorities = slices.Clone(c.Targets[i].Authorities)
	}
	return &c
}

func actorTarget(p *AndroidActorPolicy, a map[string]any) (AndroidActorTarget, error) {
	if p == nil || !validActorDigest(p.ActorSHA256) || len(p.Targets) == 0 {
		return AndroidActorTarget{}, &agentError{Code: "denied", Message: "ordinary actor requires a host-pinned actor and target grant"}
	}
	op, _ := a["op"].(string)
	allowed := map[string]bool{"op": true}
	var pkg, authority string
	switch op {
	case "start-activity", "start-service", "bind-service", "transact", "broadcast":
		for _, k := range []string{"component", "action", "data", "type", "categories", "extras"} {
			allowed[k] = true
		}
		if op == "transact" {
			for _, k := range []string{"code", "interface", "args"} {
				allowed[k] = true
			}
		}
		component, _ := a["component"].(string)
		parts := strings.Split(component, "/")
		if len(parts) != 2 || !actorPackagePattern.MatchString(parts[0]) || !actorClassPattern.MatchString(parts[1]) {
			return AndroidActorTarget{}, &agentError{Code: "invalid", Message: "actor intent requires an explicit package/class component"}
		}
		pkg = parts[0]
	case "query", "read", "call":
		allowed["uri"] = true
		if op == "query" {
			for _, k := range []string{"projection", "selection", "selectionArgs"} {
				allowed[k] = true
			}
		}
		if op == "call" {
			for _, k := range []string{"method", "arg", "extras"} {
				allowed[k] = true
			}
		}
		uri, _ := a["uri"].(string)
		u, err := url.Parse(uri)
		if err != nil || u.Scheme != "content" || u.Host == "" || u.User != nil || strings.ContainsAny(u.Host, ":%@\\") {
			return AndroidActorTarget{}, &agentError{Code: "invalid", Message: "actor content action needs a content URI with an unambiguous authority"}
		}
		authority = u.Host
	default:
		return AndroidActorTarget{}, &agentError{Code: "invalid", Message: "unknown ordinary actor operation"}
	}
	for k := range a {
		if !allowed[k] {
			return AndroidActorTarget{}, &agentError{Code: "invalid", Message: "unsupported ordinary actor field: " + k}
		}
	}
	for _, t := range p.Targets {
		if actorPackagePattern.MatchString(t.Package) && t.Package != ordinaryActorPackage && validActorDigest(t.SHA256) &&
			((pkg != "" && pkg == t.Package) || (authority != "" && slices.Contains(t.Authorities, authority))) {
			return t, nil
		}
	}
	// The caller chose the target, so naming it back tells it nothing new.
	what := pkg
	if what == "" {
		what = "content://" + authority
	}
	return AndroidActorTarget{}, &agentError{Code: "denied", Message: "ordinary actor action on " + what + " is outside the host target grant: the host's android_actor policy lists no target with that package or authority"}
}

func actorIdentity(ctx context.Context, d AndroidDevice, pkg, digest string) (envspec.PackageSnapshot, error) {
	s, err := d.PackageSnapshot(ctx, pkg)
	if err != nil {
		return s, err
	}
	if !s.Installed || s.Package != pkg || s.UID < 10000 || !strings.EqualFold(s.CodeSHA256, digest) {
		return s, &agentError{Code: "denied", Message: "ordinary actor or target installed identity does not match the host grant"}
	}
	return s, nil
}

func (s *set) buildAndroidActor() capability {
	policy := cloneActorPolicy(s.deps.AndroidActor)
	return capability{Name: "env.android.actor.act", Version: 1, Effects: "long", OpenWorld: true, Tags: []string{"agent"},
		Description: "Have the pinned lab.craggy.actor app act as its ordinary UID against a host-granted target; no raw shell authority. Root reads only its fixed nonce result file. Returns host-observed APK/UID identities and exact actor JSON.",
		Input:       inputSchema[androidActorIn](),
		Handler: func(ctx context.Context, call *call) (any, error) {
			var in androidActorIn
			if err := decode(call, &in); err != nil {
				return nil, err
			}
			target, err := actorTarget(policy, in.Action)
			if err != nil {
				return nil, err
			}
			d, err := s.deviceOf(ctx, in.Env)
			if err != nil {
				return nil, err
			}
			return invokeOrdinaryActor(ctx, d, policy.ActorSHA256, target, in.Action)
		}}
}

func invokeOrdinaryActor(ctx context.Context, d AndroidDevice, actorDigest string, target AndroidActorTarget, action map[string]any) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	actor, err := actorIdentity(ctx, d, ordinaryActorPackage, actorDigest)
	if err != nil {
		return nil, err
	}
	before, err := actorIdentity(ctx, d, target.Package, target.SHA256)
	if err != nil {
		return nil, err
	}
	if actor.UID == before.UID {
		return nil, &agentError{Code: "denied", Message: "actor and target must have different ordinary application UIDs"}
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(random[:])
	envelope, err := json.Marshal(map[string]any{"nonce": nonce, "action": action})
	if err != nil || len(envelope) > 24000 {
		return nil, &agentError{Code: "invalid", Message: "ordinary actor action is invalid or too large"}
	}
	encoded := base64.StdEncoding.EncodeToString(envelope)
	entry := "am broadcast --include-stopped-packages -n lab.craggy.actor/.ActReceiver"
	if action["op"] == "start-activity" {
		// Not "am start -W": that waits for the actor's window to be drawn.
		// The actor starts the target's activity and closes, so when the
		// target's activity closes itself at once nothing is ever drawn and
		// the wait never ends. The actor's result file says what happened.
		entry = "am start -n lab.craggy.actor/.Act"
	}
	started := time.Now().UTC()
	out, exit, err := d.Shell(ctx, entry+" --es cmd '"+encoded+"'")
	if err != nil {
		return nil, fmt.Errorf("ordinary actor dispatch failed (exit %d): %w", exit, err)
	}
	if exit != 0 || strings.Contains(out, "Error:") {
		return nil, fmt.Errorf("ordinary actor dispatch failed (exit %d)", exit)
	}
	// No caller-controlled material enters this path or either shell command.
	path := "/data/data/lab.craggy.actor/files/act/" + nonce + ".json"
	deadline := time.Now().Add(15 * time.Second)
	var raw string
	for {
		raw, _, err = d.RootShell(ctx, "[ -s "+path+" ] && cat "+path+" 2>/dev/null")
		if err != nil {
			return nil, fmt.Errorf("ordinary actor result collection: %w", err)
		}
		raw = strings.TrimSpace(raw)
		if len(raw) > 1<<20 {
			return nil, fmt.Errorf("ordinary actor result exceeds 1 MiB")
		}
		if raw != "" && json.Valid([]byte(raw)) {
			break
		}
		if time.Now().After(deadline) {
			return map[string]any{"confirmed": false, "outcome": "unconfirmed", "op": action["op"], "action": action,
				"result": "", "actor_package": ordinaryActorPackage, "actor_uid": actor.UID,
				"actor_before": actor, "target_before": before,
				"why": "ordinary actor wrote no complete result within 15 seconds; no attack outcome established"}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	var result struct {
		UID     int    `json:"uid"`
		Outcome string `json:"outcome"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil || result.UID != actor.UID || result.Outcome == "" {
		return nil, fmt.Errorf("ordinary actor result lacks the observed actor UID or outcome")
	}
	actorAfter, err := actorIdentity(ctx, d, ordinaryActorPackage, actorDigest)
	if err != nil {
		return nil, err
	}
	targetAfter, err := actorIdentity(ctx, d, target.Package, target.SHA256)
	if err != nil {
		return nil, err
	}
	if actorAfter.UID != actor.UID || targetAfter.UID != before.UID {
		return nil, fmt.Errorf("ordinary actor or target UID changed during action")
	}
	if _, code, err := d.RootShell(ctx, "rm -f "+path); err != nil || code != 0 {
		return nil, fmt.Errorf("ordinary actor result cleanup failed (exit %d): %v", code, err)
	}
	sum := sha256.Sum256([]byte(raw))
	return map[string]any{"confirmed": true, "outcome": result.Outcome, "op": action["op"], "action": action,
		"result": raw, "result_sha256": hex.EncodeToString(sum[:]), "actor_package": ordinaryActorPackage, "actor_uid": actor.UID,
		"actor_before": actor, "actor_after": actorAfter, "target_before": before, "target_after": targetAfter,
		"started_at": started.Format(time.RFC3339Nano), "completed_at": time.Now().UTC().Format(time.RFC3339Nano)}, nil
}
