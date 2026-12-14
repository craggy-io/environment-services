package envcap_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/craggy-io/environment-services/envcap"
)

func TestLifecycleAndMultiSourceArtifactOperations(t *testing.T) {
	reg, _, art := setupSet(t)
	ctx := context.Background()

	// Provision two container envs and one Android env.
	r1 := call(t, reg, "env.provision", map[string]any{"profile": "linux-tools"})
	env1 := r1["env"].(string)
	r2 := call(t, reg, "env.provision", map[string]any{"profile": "linux-tools"})
	env2 := r2["env"].(string)
	rAnd := call(t, reg, "env.provision", map[string]any{"profile": "android-play"})
	envAnd := rAnd["env"].(string)

	apkID := art.seed(map[string][]byte{"app.apk": []byte("apk-bytes")})

	// 1. env.push records Evidence{Environment, Path} and op.Envs.
	call(t, reg, "env.push", map[string]any{"env": env1, "artifact": apkID, "path": "/work/in"})
	if len(art.ops) == 0 || art.ops[len(art.ops)-1].Capability != "env.push@1" {
		t.Fatalf("missing env.push@1 op: %+v", art.ops)
	}
	pushOp := art.ops[len(art.ops)-1]
	if !reflect.DeepEqual(pushOp.Inputs, []string{apkID}) || len(pushOp.Envs) != 1 || pushOp.Envs[0].Env != env1 || pushOp.Envs[0].Generation != 1 || pushOp.Envs[0].LeaseEpoch != 1 {
		t.Fatalf("push op = %+v", pushOp)
	}
	if len(art.evid) == 0 || art.evid[len(art.evid)-1].Environment != env1 || art.evid[len(art.evid)-1].Path != "/work/in" {
		t.Fatalf("push evidence = %+v", art.evid)
	}

	// 2. env.android.install records Evidence{Environment} and op.Envs.
	evBefore := len(art.evid)
	call(t, reg, "env.android.install", map[string]any{"env": envAnd, "artifact": apkID})
	instOp := art.ops[len(art.ops)-1]
	if instOp.Capability != "env.android.install@1" || len(instOp.Envs) != 1 || instOp.Envs[0].Env != envAnd {
		t.Fatalf("install op = %+v", instOp)
	}
	if len(art.evid) != evBefore+1 || art.evid[len(art.evid)-1].Environment != envAnd {
		t.Fatalf("install evidence not recorded: %+v", art.evid[evBefore:])
	}

	// 3. env.snapshot.save and env.snapshot.load route through Artifacts.Run with Snapshot evidence.
	call(t, reg, "env.snapshot.save", map[string]any{"env": env1, "name": "clean"})
	saveOp := art.ops[len(art.ops)-1]
	if saveOp.Capability != "env.snapshot.save@1" || len(saveOp.Envs) != 1 || saveOp.Envs[0].Env != env1 {
		t.Fatalf("snapshot.save op = %+v", saveOp)
	}
	if art.evid[len(art.evid)-1].Snapshot != "clean" || art.evid[len(art.evid)-1].Environment != env1 {
		t.Fatalf("snapshot.save evidence = %+v", art.evid[len(art.evid)-1])
	}

	call(t, reg, "env.snapshot.load", map[string]any{"env": env1, "name": "clean"})
	loadOp := art.ops[len(art.ops)-1]
	if loadOp.Capability != "env.snapshot.load@1" || len(loadOp.Envs) != 1 || loadOp.Envs[0].Env != env1 {
		t.Fatalf("snapshot.load op = %+v", loadOp)
	}
	if art.evid[len(art.evid)-1].Snapshot != "clean" {
		t.Fatalf("snapshot.load evidence = %+v", art.evid[len(art.evid)-1])
	}

	// 4. env.pull forwards derived_from into op.Inputs.
	call(t, reg, "env.pull", map[string]any{"env": env1, "path": "/work/in", "derived_from": []string{apkID}})
	pullOp := art.ops[len(art.ops)-1]
	if pullOp.Capability != "env.pull@1" || !reflect.DeepEqual(pullOp.Inputs, []string{apkID}) {
		t.Fatalf("pull op = %+v, want Inputs=[%s]", pullOp, apkID)
	}

	// 5. signals.capture with empty Env populates op.Envs from every resolved non-host held env!
	call(t, reg, "signals.capture", map[string]any{"sources": []string{env1, env2, "host"}})
	capOp := art.ops[len(art.ops)-1]
	if capOp.Capability != "signals.capture@1" {
		t.Fatalf("capOp = %+v", capOp)
	}
	wantEnvs := []envcap.EnvIdentityRef{
		{Env: env1, Generation: 1, LeaseEpoch: 1},
		{Env: env2, Generation: 1, LeaseEpoch: 1},
	}
	if !reflect.DeepEqual(capOp.Envs, wantEnvs) {
		t.Fatalf("signals.capture op.Envs = %+v, want %+v", capOp.Envs, wantEnvs)
	}

	// 6. env.release routes through Artifacts.Run with pre-release (OperationID, Generation, LeaseEpoch).
	_ = ctx
	call(t, reg, "env.release", map[string]any{"env": env1})
	relOp := art.ops[len(art.ops)-1]
	if relOp.Capability != "env.release@1" || relOp.ID != "op_release_"+env1 || relOp.Generation != 1 || relOp.LeaseEpoch != 1 {
		t.Fatalf("release op = %+v", relOp)
	}
	if !reflect.DeepEqual(relOp.Envs, []envcap.EnvIdentityRef{{Env: env1, Generation: 1, LeaseEpoch: 1}}) {
		t.Fatalf("release op.Envs = %+v", relOp.Envs)
	}
}
