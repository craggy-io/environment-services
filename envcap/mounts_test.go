package envcap_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	registry "github.com/craggy-io/capability-services/registry"

	"github.com/craggy-io/environment-services/envcap"
	"github.com/craggy-io/environment-services/envspec"
)

// mountManager records what a provision with mounts was given.
type mountManager struct {
	*fakeManager
	reqs     []envcap.ProvisionRequest
	released []string
	created  time.Time
}

func (m *mountManager) ProvisionEnv(ctx context.Context, req envcap.ProvisionRequest) (envcap.EnvResult, error) {
	m.reqs = append(m.reqs, req)
	res, err := m.fakeManager.ProvisionEnv(ctx, req)
	res.Info.Created = m.created
	return res, err
}

func (m *mountManager) ReleaseEnv(ctx context.Context, id string) (envcap.EnvResult, error) {
	m.released = append(m.released, id)
	return envcap.EnvResult{Env: id}, nil
}

func provisionCall(t *testing.T, m envcap.Manager, a envcap.Artifacts, in string) (map[string]any, error) {
	t.Helper()
	for _, c := range envcap.Capabilities(envcap.Deps{Manager: m, Artifacts: a,
		Owner: func(context.Context) (envspec.Owner, error) { return testOwner, nil }}) {
		if c.Name == "env.provision" {
			out, err := c.Handler(context.Background(), json.RawMessage(in))
			res, _ := out.(map[string]any)
			return res, err
		}
	}
	t.Fatal("no env.provision")
	return nil, nil
}

func TestProvisionMounts(t *testing.T) {
	m, a := &mountManager{fakeManager: newFakeManager()}, newFakeArtifacts()
	id := a.seed(map[string][]byte{"A.java": []byte("class A")})
	in := `{"profile":"linux-tools","key":"k","mounts":[{"artifact":"` + id + `","path":"/work/in/source"}]}`
	out, err := provisionCall(t, m, a, in)
	if err != nil {
		t.Fatal(err)
	}
	req := m.reqs[0]
	if len(req.Spec.Mounts) != 1 || req.Spec.Mounts[0] != (envspec.Mount{Artifact: id, Path: "/work/in/source"}) {
		t.Fatalf("mounts = %+v", req.Spec.Mounts)
	}
	if _, err := req.Sources(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := req.Sources(context.Background(), "art_other"); !errors.Is(err, envspec.ErrInvalid) {
		t.Fatalf("an artifact nobody asked for: %v", err)
	}
	op := a.ops[len(a.ops)-1]
	if op.Capability != "env.mount@1" || op.ID == "" || op.Env != out["env"] || op.Generation != 1 ||
		len(op.Envs) != 1 || len(op.Inputs) != 1 || op.Inputs[0] != id {
		t.Fatalf("recorded operation = %+v", op)
	}
	if len(a.evid) != 1 || a.evid[0].Path != "/work/in/source" || a.evid[0].Environment != out["env"] {
		t.Fatalf("evidence = %+v", a.evid)
	}
	// The same key again: the same environment, recorded for this call too.
	if _, err := provisionCall(t, m, a, in); err != nil {
		t.Fatal(err)
	}
	if last := a.ops[len(a.ops)-1]; last.Capability != "env.mount@1" || last.ID == op.ID || last.Env != op.Env {
		t.Fatalf("a repeat recorded %+v", last)
	}
}

// The store's own check comes first, whatever a volume already holds.
func TestProvisionMountsRefused(t *testing.T) {
	m, a := &mountManager{fakeManager: newFakeManager()}, newFakeArtifacts()
	in := `{"profile":"linux-tools","mounts":[{"artifact":"art_hidden","path":"in"}]}`
	if _, err := provisionCall(t, m, a, in); registry.CodeOf(err) != registry.NotFound {
		t.Fatalf("unreadable artifact: %v", err)
	}
	if _, err := provisionCall(t, m, nil, in); err == nil || !strings.Contains(err.Error(), "artifact store") {
		t.Fatalf("no store: %v", err)
	}
	if len(m.reqs) != 0 {
		t.Fatalf("%d environments were asked for", len(m.reqs))
	}
}

// refusesMounts fails to record what an environment mounts.
type refusesMounts struct{ *fakeArtifacts }

func (a refusesMounts) Run(ctx context.Context, op envcap.Operation, fn func(context.Context, envcap.ArtifactRun) error) (map[string]envcap.Ref, error) {
	if op.Capability == "env.mount@1" {
		return nil, errors.New("lineage is down")
	}
	return a.fakeArtifacts.Run(ctx, op, fn)
}

func TestProvisionMountsUnrecordedIsReleased(t *testing.T) {
	m, a := &mountManager{fakeManager: newFakeManager()}, newFakeArtifacts()
	id := a.seed(map[string][]byte{"x": []byte("1")})
	in := `{"profile":"linux-tools","mounts":[{"artifact":"` + id + `","path":"in"}]}`
	for _, tc := range []struct {
		created time.Time
		release int
	}{{time.Now().Add(-time.Hour), 0}, {time.Now().Add(time.Second), 1}} {
		m.created, m.released = tc.created, nil
		if _, err := provisionCall(t, m, refusesMounts{a}, in); err == nil || len(m.released) != tc.release {
			t.Fatalf("created %s: err = %v, released %v", tc.created, err, m.released)
		}
	}
}
