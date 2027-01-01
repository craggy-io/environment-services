package envcap

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/craggy-io/capability-services/registry"
	"github.com/craggy-io/environment-services/envspec"
)

func actorTestPolicy() *AndroidActorPolicy {
	return &AndroidActorPolicy{ActorSHA256: strings.Repeat("a", 64), Targets: []AndroidActorTarget{
		{Package: "example.target", SHA256: strings.Repeat("b", 64), Authorities: []string{"example.provider"}},
	}}
}

func TestOrdinaryActorGrantRejectsOtherTargetsAndShellInputs(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    map[string]any
	}{
		{"implicit", map[string]any{"op": "broadcast", "action": "example.ACTION"}},
		{"other component", map[string]any{"op": "start-activity", "component": "other.app/.Main"}},
		{"other provider", map[string]any{"op": "query", "uri": "content://other.provider/data"}},
		{"user authority", map[string]any{"op": "read", "uri": "content://0@example.provider/data"}},
		{"encoded authority", map[string]any{"op": "read", "uri": "content://example%2eprovider/data"}},
		{"root", map[string]any{"op": "read", "uri": "content://example.provider/data", "root": true}},
		{"command", map[string]any{"op": "read", "uri": "content://example.provider/data", "cmd": "id"}},
		{"shell op", map[string]any{"op": "shell", "cmd": "id"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := actorTarget(actorTestPolicy(), tc.a); err == nil {
				t.Fatal("ungranted action accepted")
			}
		})
	}
	if _, err := actorTarget(nil, map[string]any{"op": "read", "uri": "content://example.provider/data"}); err == nil {
		t.Fatal("missing host policy accepted")
	}
	// A refusal names the target the caller chose, so a person can list it.
	for a, want := range map[string]string{"other.app/.Main": "on other.app is outside", "content://other.provider/data": "on content://other.provider is outside"} {
		args := map[string]any{"op": "start-activity", "component": a}
		if strings.HasPrefix(a, "content:") {
			args = map[string]any{"op": "query", "uri": a}
		}
		if _, err := actorTarget(actorTestPolicy(), args); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal does not name %s: %v", a, err)
		}
	}
	for _, a := range []map[string]any{
		{"op": "query", "uri": "content://example.provider/data"},
		{"op": "start-activity", "component": "example.target/.Main"},
	} {
		if _, err := actorTarget(actorTestPolicy(), a); err != nil {
			t.Fatal(err)
		}
	}
}

type actorTestDevice struct {
	AndroidDevice
	packages map[string]envspec.PackageSnapshot
	commands []string
	roots    []string
	envelope map[string]any
	result   string
	mutate   bool
}

func newActorTestDevice() *actorTestDevice {
	return &actorTestDevice{packages: map[string]envspec.PackageSnapshot{
		ordinaryActorPackage: {Package: ordinaryActorPackage, Installed: true, UID: 10101, CodeSHA256: strings.Repeat("a", 64)},
		"example.target":     {Package: "example.target", Installed: true, UID: 10102, CodeSHA256: strings.Repeat("b", 64)},
	}, result: `{"uid":10101,"outcome":"ok","data":"synthetic"}`}
}

func (d *actorTestDevice) PackageSnapshot(_ context.Context, pkg string) (envspec.PackageSnapshot, error) {
	return d.packages[pkg], nil
}

// Unused methods deliberately panic through the embedded nil interface: the
// protocol must never install a package, execute UI input or call other APIs.

func (d *actorTestDevice) Shell(_ context.Context, cmd string) (string, int, error) {
	d.commands = append(d.commands, cmd)
	encoded := strings.Split(cmd, "--es cmd '")[1]
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(encoded, "'"))
	if err == nil {
		err = json.Unmarshal(raw, &d.envelope)
	}
	return "Broadcast completed", 0, err
}

func (d *actorTestDevice) RootShell(_ context.Context, cmd string) (string, int, error) {
	d.roots = append(d.roots, cmd)
	if d.mutate {
		s := d.packages["example.target"]
		s.CodeSHA256 = strings.Repeat("c", 64)
		d.packages["example.target"] = s
	}
	if strings.HasPrefix(cmd, "rm -f ") {
		return "", 0, nil
	}
	return d.result, 0, nil
}

func TestOrdinaryActorTransportCannotTurnPayloadIntoShell(t *testing.T) {
	d := newActorTestDevice()
	a := map[string]any{"op": "read", "uri": "content://example.provider/data?x=';id;#"}
	p := actorTestPolicy()
	out, err := invokeOrdinaryActor(t.Context(), d, p.ActorSHA256, p.Targets[0], a)
	if err != nil {
		t.Fatal(err)
	}
	if out["actor_uid"] != 10101 || out["result"] != d.result || len(d.commands) != 1 || len(d.roots) != 2 {
		t.Fatalf("incomplete receipt: %+v, commands=%v roots=%v", out, d.commands, d.roots)
	}
	if strings.Contains(d.commands[0], ";id;") || !strings.HasPrefix(d.commands[0], "am broadcast --include-stopped-packages -n lab.craggy.actor/.ActReceiver --es cmd '") {
		t.Fatalf("payload reached shell command: %s", d.commands[0])
	}
	nonce, ok := d.envelope["nonce"].(string)
	if !ok || len(nonce) != 32 {
		t.Fatalf("bad nonce: %+v", d.envelope)
	}
	path := "/data/data/lab.craggy.actor/files/act/" + nonce + ".json"
	if d.roots[0] != "[ -s "+path+" ] && cat "+path+" 2>/dev/null" || d.roots[1] != "rm -f "+path {
		t.Fatalf("root access escaped actor result: %v", d.roots)
	}
}

// An activity that closes itself as soon as it is started draws no window.
// Waiting for one held the dispatch until its 45 seconds ran out, and the
// action, which had been made, was reported as a failure.
func TestOrdinaryActorStartsAnActivityWithoutWaitingForAWindow(t *testing.T) {
	d := newActorTestDevice()
	a := map[string]any{"op": "start-activity", "component": "example.target/example.target.Redirect"}
	p := actorTestPolicy()
	out, err := invokeOrdinaryActor(t.Context(), d, p.ActorSHA256, p.Targets[0], a)
	if err != nil {
		t.Fatal(err)
	}
	if out["confirmed"] != true || len(d.commands) != 1 {
		t.Fatalf("receipt %+v, commands %v", out, d.commands)
	}
	if !strings.HasPrefix(d.commands[0], "am start -n lab.craggy.actor/.Act --es cmd '") {
		t.Fatalf("dispatch waits on the device: %s", d.commands[0])
	}
}

func TestOrdinaryActorRejectsUIDForgeryAndChangedBuild(t *testing.T) {
	for _, name := range []string{"forged uid", "changed target", "shared uid", "wrong actor digest"} {
		t.Run(name, func(t *testing.T) {
			d := newActorTestDevice()
			p := actorTestPolicy()
			switch name {
			case "forged uid":
				d.result = `{"uid":2000,"outcome":"ok"}`
			case "changed target":
				d.mutate = true
			case "shared uid":
				s := d.packages["example.target"]
				s.UID = 10101
				d.packages["example.target"] = s
			case "wrong actor digest":
				p.ActorSHA256 = strings.Repeat("f", 64)
			}
			if _, err := invokeOrdinaryActor(t.Context(), d, p.ActorSHA256, p.Targets[0], map[string]any{"op": "read", "uri": "content://example.provider/data"}); err == nil {
				t.Fatal("invalid action attribution accepted")
			}
		})
	}
}

type actorTestManager struct {
	Manager
	d *actorTestDevice
}

func (m actorTestManager) EnvInfo(id string) (envspec.Info, error) {
	return envspec.Info{ID: id, Kind: envspec.Android, Owner: envspec.Owner{ID: "worker"}}, nil
}

func (m actorTestManager) Android(string) (AndroidDevice, error) { return m.d, nil }

func TestOrdinaryActorWorksWithoutShellCapabilityAndRejectsForeignOwner(t *testing.T) {
	d := newActorTestDevice()
	caps := Capabilities(Deps{Manager: actorTestManager{d: d}, AndroidActor: actorTestPolicy(),
		Owner: func(context.Context) (envspec.Owner, error) { return envspec.Owner{ID: "worker"}, nil }})
	r := registry.New()
	t.Cleanup(r.Close)
	for _, c := range caps {
		if c.Name == "env.android.actor.act" {
			if err := r.Add(c); err != nil {
				t.Fatal(err)
			}
		}
	}
	view := r.View(nil)
	if _, ok := view.Get("env.android.shell"); ok {
		t.Fatal("shell capability exposed")
	}
	input := json.RawMessage(`{"env":"env-owned","action":{"op":"read","uri":"content://example.provider/data"}}`)
	if _, err := view.Invoke(t.Context(), "env.android.actor.act", input); err != nil {
		t.Fatalf("native actor still needs shell tool: %v", err)
	}
	foreign := &set{deps: Deps{Manager: actorTestManager{d: d}, AndroidActor: actorTestPolicy(),
		Owner: func(context.Context) (envspec.Owner, error) { return envspec.Owner{ID: "other-worker"}, nil }}}
	if _, err := foreign.deviceOf(t.Context(), "env-owned"); err == nil {
		t.Fatal("actor can resolve a foreign environment")
	}
}
