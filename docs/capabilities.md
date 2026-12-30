# Capabilities (envcap)

`envcap` projects a manager into a
[`capability-services`](https://github.com/craggy-io/capability-services)
registry: `Capabilities(Deps)` returns `registry.Capability` values,
grouped by `Groups()`, ready for `Registry.Add`/`AddGroup`, so every
registry projection (HTTP, MCP, tools, Starlark) sees the same surface.

Import path: `github.com/craggy-io/environment-services/envcap`.

**Trust boundary:** envcap sits *inside* it. `Deps.Manager` deliberately
includes operations the consumer facade hides — borrows, by-ID
exec/transfer, secret typing — because the host
assembling envcap has decided its callers may do these things. Map callers
to owners only through `Deps.Owner` (trusted invocation context), never
from capability arguments. envcap does not import `environments`; wire it
with `environments.NewEnvCapDeps(mgr)`, which satisfies `envcap.Manager`
structurally (compile-time asserted in `environments`). envcap imports no
Starlark: hosts assemble a Starlark surface themselves
(capability-services' `starlarkcap`).

## Capability groups

| Group | Capabilities |
| --- | --- |
| `env` | `env.status`, `env.profiles.list`, `env.provision`, `env.attach`, `env.list`, `env.get`, `env.release`, `env.keepalive`, `env.exec`, `env.fs.list`, `env.fs.stat`, `env.push`, `env.pull`, `env.snapshot.save`, `env.snapshot.load`, `env.snapshot.list` |
| `env.android` | `env.android.install`, `env.android.screenshot`, `env.android.input`, `env.android.type-secret`, `env.android.frida.hook`, `env.android.actor.act` and device/package operations |
| `host` | `host.status` |
| `signals` | `signals.streams.list`, `signals.query`, `signals.tail`, `signals.pin`, `signals.unpin`, `signals.capture` |
| `rules` | `rules.load`, `rules.unload`, `rules.list`, `rules.test`, `rules.triggers.wait` |

Every capability declares a strict JSON-Schema input (closed objects) and a
description that says when to choose it. Owners see only their own
environments; a foreign environment is indistinguishable from a gone one.
Errors carry stable codes, recovery hints, and — for unavailability — a
reason (`no_capacity`, `backend_down`, …) so agents can decide whether to
retry. Long operations report `envspec.Progress` verbatim as registry job
progress.

### Ordinary application actor

`env.android.actor.act` accepts `env` and a structured `action` object using
the bundled `lab.craggy.actor` protocol. It accepts no shell command or root
flag. Intent operations require an explicit `package/class`; content operations
require an exact host-approved authority. Implicit intents and other targets
are denied. Supported operations are `start-activity`, `start-service`,
`bind-service`, `transact`, `broadcast`, `query`, `read` and `call`.

The trusted host supplies `Deps.AndroidActor` with the actor APK SHA-256 and
target package/APK SHA-256/authority declarations. Omitting it denies actions.
Do not derive this grant from the action being tested. The capability resolves
the environment through the normal owner/lease checks, observes both installed
packages before and after, requires distinct application UIDs and matching code
digests, and compares the actor-reported UID to the observed actor UID.

The shell only delivers a base64 envelope to the fixed actor entrypoint. Root
only collects/removes the fixed actor-owned nonce result file; root never
executes the submitted action. The result retains complete actor JSON, its
digest, timings and package snapshots. An absent complete result is
`confirmed: false, outcome: unconfirmed`, and establishes no attack outcome.
These receipts attribute execution; independent impact observation is still
required. This does not confine a separate desktop coding session.

For a USB device already authorised for ADB debugging, use
`env.attach {"serial":"DEVICE_SERIAL","key":"optional-retry-key"}`.
The `android-physical` profile uses an unrooted device configuration.
The attach verifies identity and claims an exclusive local lease; `env.release`
disconnects the lab without wiping the device. Device commands and app
experiments can still change the device, so callers must choose those
actions deliberately.
For an already rooted device requiring instrumentation, explicitly use
`env.attach {"serial":"DEVICE_SERIAL","root":"magisk","frida":true}`.
This requests a Magisk root shell and may push and start a managed
frida-server; `frida:true` without an explicit root mode is rejected.
The physical adapter reads `ro.product.cpu.abi` so it selects the matching
Frida binary on arm64 devices.

## Operations and artifacts

Lifecycle handlers (`env.provision`, `env.attach`, `env.release`) start the durable
lifecycle operation first, then stamp `operation_id`, `job_id`, `env`,
`generation` and `lease_epoch` **distinctly** into results: the registry job
is a projection (after a restart the job is lost; the operation resumes, and
a retry mints a new job bound to the same operation). `Operation.ID` is
always set; `Operation.JobID` comes from the registry JobID, never the
owner's job; `WithParentOperation` threads a parent operation through ctx.

`env.provision` takes `mounts: [{artifact, path}]` for containers: the
artifact appears read-only at `path` without a copy per container (see
[environments](environments.md#artifact-mounts)). Its access rules are those
of `env.push`. The handler opens every artifact with `ArtifactRun.Source`
before anything is provisioned, also when a volume already holds it. It then
records an `env.mount@1` operation whose `Inputs` are the artifacts and
which carries one `Evidence` per mount with its path. A keyed provision that
is repeated records its mounts again, for the call that repeated it. A host that treats `env.push@1` as putting an artifact
into an environment must treat `env.mount@1` the same way. If the record
fails, the provision fails, and an environment it created is released.

Artifact publication is a port owned here — this module has **no
artifact-services dependency**. The host implements `Artifacts.Run` once
over its artifact store (`nil` degrades artifact paths to inline/count-only
results):

- `Stage` copies a tree into the run; `Keep` publishes it. Outputs kept
  before a later failure stay kept: `Run` returns them with an error
  wrapping `PartialOutputs` (see `PartialOutputsOf`).
- Directory, symlink and executable modes survive via a
  `craggy.envspec.modes` manifest prefixed into staged trees
  (`EncodeModes`/`DecodeModes`), because artifact link kinds are not
  filesystem symlinks.
- Evidence (`envcap.Evidence`) rides on the durable operation; the artifact
  occurrence is publication identity only.

`env.android.type-secret` is the one secret-moving capability: it types a
leased credential field into a device, and the secret value never appears in
inputs, outputs or logs. envcap serves no credential store: the lease id
comes from the application's own (`core.credentials.lease` in the harness),
taken for the use `env.login` or `env.android.account` with the holder
`env:<environment id>`. The manager redeems it through its credentials port
([environments](environments.md#credentials)) and refuses a lease taken for
`env.inject` or held by anything else. `env.provision`'s `creds` lease and
deliver the same way; `env.status` reports no credential leases, which are
the store's to list.
