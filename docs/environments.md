# environments

`environments` is the one assembly and manager package. `Open` builds the
whole stack over a state directory — host sampler, secret redactor, signal
hub and recorder, rule engine, runtime adapters, durable core — and `Manager`
is the entire consumer-facing lifecycle surface (24 methods, pinned by
`TestManagerMethodSet`).

Import path: `github.com/craggy-io/environment-services/environments`.

## Open and Config

```go
mgr, err := environments.Open(ctx, environments.Config{
    Dir:       "/var/lib/craggy/environments", // required; fresh per identity
    ManagerID: "mgr_platform",                 // stable across restarts
    AndroidSDK: "/opt/android-sdk",            // empty = no Android adapters
})
```

Only `Dir` is required. The host adapter always registers. Docker registers
when a `docker` binary (or `DOCKER_HOST`) is present, whether or not the
backend answers at Open — a stopped Docker stays startable on first need
(`EnsureProfileBackend`, or provisioning itself); Open never starts a
backend, it only seeds capacity when one answers. Android (emulator +
physical attach) registers only when `AndroidSDK` is set; `AVDHome` overrides
where emulator AVDs live (default `<Dir>/android/avd`), and
`FridaServerDir`/`FridaAutoDownload` control frida-server provisioning. Exactly one Manager may own a `Dir`
at a time (lock file). Set `ManagerID` when resources must be recognised as
this manager's across restarts — it is the value of the `craggy.manager`
ownership label; empty mints a fresh ID per Open. `MutationPolicy` gates
autonomous repair/reap (nil allows all); `Profiles` adds to the stock set
(`host-tools`, `linux-tools`, `android`, `android-play`,
`android-play-rooted`) and the user profiles (see [Profiles](#profiles));
`HostSampler` overrides host sampling in tests. `Credentials` is the port to
the application's credential store (see [Credentials](#credentials)); nil
makes a spec with `Creds`, and typing a secret, unavailable.

### Several managers, one machine's memory

More than one manager may be open on a machine: a consumer that opens one
for each job it runs, or two processes. They share the host's memory and
processors and the Docker VM's, so they count each other's reservations. A
request is let in when it fits beside what every manager on the machine
holds. Otherwise it waits, and its progress says how much is reserved on the
machine, or with `NoWait` it fails with `ErrNoCapacity`.

- The ledger is in the system temp folder, under `craggy-environments/pools`,
  with one folder for the host and one for each Docker daemon (told apart by
  `DOCKER_HOST`). `PoolLedgerDir` puts it elsewhere.
- Each manager keeps a file there that says what it has reserved and holds
  a lock beside it. A manager that dies drops the lock, and its file is
  removed by the next manager that reads the ledger.
- A manager opened with a `HostSampler` has an invented host and keeps its
  pools to itself, unless `PoolLedgerDir` is set.
- What a manager left running after `ShutdownDisconnect` is not counted
  until a manager opens on its `Dir` again.
- A profile's memory is what it reserves. Three environments of 28 GiB do
  not run together in a 43 GiB Docker VM: the third and the second wait.

## Artifact mounts

`Spec.Mounts` puts an artifact's tree in a container, always read-only. The
tree is copied once into a Docker volume, and every later container that
mounts the same artifact uses that volume, so a large tree costs a copy once
instead of once per container (100,000 small files: 17 s for the first
container, 0.6 s for the next).

```go
h, err := mgr.Provision(ctx, owner, envspec.Spec{
    Profile: "linux-tools",
    Mounts:  []envspec.Mount{{Artifact: id, Path: "in/source"}},
}, environments.WithMountSources(open)) // func(ctx, artifact) (envspec.Source, error)
```

- **Access is the caller's to check.** The library knows artifacts only by ID.
  Check that the owner may read each one before every provision, because the
  source is not asked for a tree that already has a volume.
  `env.provision` does this (see [capabilities](capabilities.md)).
- **Only whole trees are mounted.** A fill checks every file against the
  digest its entry carries (an entry without one is refused), flushes the
  volume to disk, and only then records it. A volume that no record names is
  never mounted; the next fill removes it.
- **Files belong to root and are readable by every user** of the container.
  Executables stay executable. The mount is read-only for root too.
- **The container is the lease.** Docker refuses to remove a volume that any
  container refers to, so there is no lease to leak: it survives a crash of
  the manager and ends when the container is removed.
- **`VolumeLimit` bounds unused volumes** (20 GiB by default). Before a fill
  and after a release, the least recently used go first. Volumes in use stay,
  even over the limit.
- **`VolumeDir` may be shared** between managers and processes; the records
  and locks in it make each artifact fill once for all of them. It must be a
  local disk. Left empty it is `<Dir>/volumes`, private to the manager, and
  `ShutdownDrain` removes its volumes.
- **Paths:** a folder inside `/work` (relative paths start there) or elsewhere
  in the container, not `/work` itself, not under `/proc`, `/sys`, `/dev` or
  `/run`, and no two that overlap.

A provision the manager resumes by itself after a crash has no source. It
mounts a volume that is ready and fails otherwise: provision again. Warm
environments are never used for a spec with mounts.

`environments.DropVolumes(ctx, dir)` removes a folder's volumes; call it before
deleting the folder. Otherwise they stay until the next fill over the same
path. To remove them by hand, find them by label:
`docker volume ls --filter label=craggy.volume.store`.

## Credentials

The manager keeps no credential. The application implements
`environments.Credentials` over its own store and sets it as
`Config.Credentials`:

```go
type Credentials interface {
	Hold(ctx context.Context, req CredentialRequest) (CredentialLease, error)
	Redeem(ctx context.Context, lease, holder string) (HeldCredential, error)
	RedeemHolder(ctx context.Context, holder string) ([]HeldCredential, error)
	Drop(ctx context.Context, holders []string) error
}
```

A holder is `env:<environment id>`. Every lease names a use, one of three
the application declares to its store, and the delivery of an
`envspec.CredRequest` decides which:

| Use (`envspec`) | Delivery | What it does |
| --- | --- | --- |
| `UseAndroidAccount` `env.android.account` | `account`, or `type` with `use` set | Signs an Android device or emulator in to the account. |
| `UseLogin` `env.login` | `type` (the default), `env.android.type-secret` | Typed into a sign-in form or field inside an environment. |
| `UseInject` `env.inject` | `env:NAME`, `file:/path` | Handed to the environment's processes as a variable or a file, where whoever runs commands there can read it. |

Provisioning a spec with `Creds` calls `Hold` for each request, then
`Redeem` and delivers; a `type` request is only held, and redeemed when it
is typed. The use of a redeemed lease is checked against the delivery every
time, so a lease taken for typing is never written into a variable or a
file, and the reverse. Each redeemed secret is taught to the redactor for
as long as its holder lives.

The port is called with the context of the work it is part of. The
manager's own background work (the reaper releasing an expired
environment, recovery at Open) belongs to no call the application could
act under, so the port returns `ErrNoCall` there and the manager defers:

- **Ending leases.** Release queues the holder in the state database, then
  calls `Drop`; the holder leaves the queue only when `Drop` succeeds.
- **After a restart.** Nothing is redeemed at Open. A reopened environment
  gets its variables and files back, and the redactor its secrets, from
  `RedeemHolder`.

Both happen in `Manager.SyncCredentials(ctx)`, which the application calls
with the context of each call it serves, before the call's own work. It is
cheap when nothing waits. A provision the manager resumes by itself after a
crash can't lease, so one with `Creds` fails and is released: provision
again.

Port errors pass through to the caller. Wrap `envspec.ErrNotFound`,
`environments.ErrCredentialUnavailable` (the store's limits refuse the lease
for now; envcap answers `unavailable`) or `environments.ErrCredentialDenied`
(the credential may not be put to that use; `denied`).

## Profiles

Open loads profiles once, through one foundation-kit `bundle.Load`, from
three owners:

| Owner | What it is |
| --- | --- |
| `craggy.environments.stock` | The built-in profiles (`StockProfiles`), a Go provider. |
| `craggy.environments.user` | The bundle at `<Dir>/profiles`, if that folder exists. |
| `craggy.environments.config` | `Config.Profiles`, a Go provider. |

The user bundle overrides the stock provider: a user profile with a stock
name replaces it, and new names are added. `Config.Profiles` overrides
nothing, so a name that stock or the user bundle already defines is an
Open error (`bundle.id_conflict`). Order never picks a winner.

`<Dir>/profiles` must be a bundle. Open doesn't create the folder; if it
is missing or empty there are no user profiles, and if it holds files but no
`bundle.yaml` Open fails (`bundle.manifest_missing`). The manifest's
`metadata.id` must be `craggy.environments.user`, and each profile is one
contribution of kind `environments.profile@1` whose file holds **one**
JSON `envspec.Profile` (not a list). Its `name` must equal the
contribution `id`. Unknown fields are errors, and each file is checked as
`RegisterProfiles` would check it:

```yaml
# <Dir>/profiles/bundle.yaml
apiVersion: craggy.io/bundle/v1
metadata:
  id: craggy.environments.user
  version: 0.1.0
contributions:
  - id: busybox
    kind: environments.profile@1
    path: busybox.json
```

```json
{"name": "busybox", "kind": "container", "image": "busybox:latest", "allow_images": ["busybox:*"]}
```

Profile names are bundle IDs, so they use letters, digits, `.`, `_` and
`-`, and start and end with a letter or digit. Profiles are read only at
Open; edit the bundle and reopen the manager to pick up changes.
`RegisterProfiles` still registers profiles at run time from Go.

## Provision, use, release

```go
h, err := mgr.Provision(ctx, owner, envspec.Spec{Profile: "linux-tools"},
    environments.WithRequestKey("job-42"),
    environments.OnProgress(func(p envspec.Progress) { /* stage updates */ }))
out, _, code, err := h.Exec(ctx, envspec.Cmd{Argv: []string{"echo", "hi"}})
err = h.Push(ctx, envspec.MemSource(map[string][]byte{"in.txt": data}), "/work")
sink := envspec.NewMemSink()
err = h.Pull(ctx, "/work", sink)
err = h.Release(ctx) // or mgr.Release(ctx, h.ID())
```

For host commands, `Exec` drains stdout and stderr concurrently and returns
the last 64 KiB of each, including output buffered when the process exits.
Check both the exit code and the error. A command can exit with a nonzero
code and still produce valid output on either stream.

Provisioning is durable: the environment row, operation and lease are
persisted before any runtime action, so a crash mid-provision resumes instead
of leaking. The handle is issued last, after admission, identity
verification, credential injection and required-signal barriers. Release is
equally durable — it completes only after the runtime resource is verified
gone (or disconnected, for attached devices); failures stay pending and
retry across restarts.

Release of an environment whose profile reuses (the Android emulator
profiles) resets it and keeps it idle in the warm pool, and Release of one
already idle there pools it again. `mgr.Destroy(ctx, id)` ends an environment
without pooling it: it is how an operator ends an idle one.

Holders keep a lease alive only by calling `RenewLease(handle)`; using a
handle never renews it implicitly. Long-running holders must run their own
renewal ticker.

## Reading state

- `Get(id)` re-acquires a handle — it validates the live lease, so a handle
  obtained before reassignment stays permanently stale.
- `List(Filter)`, `mgr` events: `Events`/`EventsSince`/`RecentEvents` page
  the durable lifecycle log (`envspec.LifecycleEvent`) by sequence cursor.
- `Profiles`, `Profile`, `ProfileStatus` (`Ready`/`NotReady` says why not),
  `StockProfiles`, `EnsureProfileBackend`, `BuildDigest`, `Drivers`,
  `HostSnapshot`, `ManagerID`.
- `RedactString` scrubs the secrets the manager is delivering from a string.

There is deliberately no overview/aggregation struct: render from
`Profiles`/`List`/`EventsSince`/`HostSnapshot` (plus envcap JSON where a
capability surface is in play).

## Android

`Android(envID)` returns an `AndroidDevice` for an Android environment this
manager owns: `Shell`/`RootShell` (device-shell strings, unlike argv-only
`Handle.Exec`), `Install`/`Uninstall`/`StartApp`/`ForceStop`,
`Tap`/`Swipe`/`KeyEvent`/`Text`, `PackageSnapshot`,
`ApplyPackageSequenceAndAction`, `BackupToLocalTransport`, `Logcat`,
`Screenshot`. Typing a leased secret into a device is intentionally **not**
on this interface; it exists only inside the capability surface, where the
manager redeems the lease and the value crosses no capability.

`StartTLSChallenge(ctx, envspec.TLSChallengeOptions)` and
`StartCleartextChallenge(ctx, envspec.CleartextChallengeOptions)` start a
host-owned network peer for the app under test and return a
`Challenge[R]` (`URL`, `Receipt`, `Close`) whose receipt is observed by the
host, independently of what the app reports:

- TLS: a leaf issued for `ExpectedHost` by an ephemeral, untrusted CA, so
  the only validation failure is `envspec.TLSFailureUntrustedChain`.
  `envspec.TLSChallengeReceipt` pins the leaf (`CertificateSHA256`,
  `CertificateDER`) and lists the `Sessions` that completed a handshake — a
  correctly validating or pinning client completes none.
- Cleartext: HTTP on an unguessable path. `envspec.CleartextChallengeReceipt`
  lists every request by path digest and whether it matched; the raw path
  is never retained.

The device reaches the peer at `envspec.ChallengeHostAlias` (`10.0.2.2`, the
emulator's alias for the host loopback, where the server then listens
loopback-only). A physical device or another bridge needs an explicit
`AdvertiseHost`, which binds every interface. The lease owns each challenge:
release, expiry, warm reset and destroy close it, as do `Close` and
cancelling the start `ctx`; `Receipt` stays readable afterwards.

### Several managers on one machine

A machine has one range of emulator console ports (5554 to 5584), and
managers that share an `AVDHome` share each variant's base AVD. More than
one manager may be open at once: a consumer that opens one for each job it
runs, or two processes. The emulator adapter keeps them apart with lock
files the operating system holds, which a holder that dies gives back:

- A console port is locked from the moment a manager chooses it until that
  manager gives it back. A port looks free until its emulator is listening,
  so two managers choosing together would otherwise take the same one. The
  locks are in the system temp folder, under `craggy-android-emulator`.
- Starting an emulator holds `<avd>.launch.lock` in the `AVDHome` until the
  emulator is listening on its console port, which takes under a second.
  Emulators of one read-only AVD started in the same instant lose one or two
  in four: one exits within two seconds, with an access violation or with
  code 0, or runs and never comes online.
- Preparing a variant, and the first boot from it, hold `<variant>.prepare.lock`
  in the `AVDHome`. The emulator lets one process boot a base AVD writable at
  a time; the second manager waits and finds the snapshot the first saved.

Share one `AVDHome` between managers that should not each prepare their own
copy of a variant, which takes minutes and several gigabytes.

### Emulator network

An emulator's network follows the environment's `Network`:

| `Network` | Emulator |
| --- | --- |
| `none`, `isolated`, unset | Offline: no network card peer and no Wi-Fi. |
| `egress`, `open` | The emulator's own user-mode networking, which reaches the host and whatever the host reaches. |

An offline emulator is cut on the host side, so nothing in the guest can
undo it, root included: its network card is backed by a loopback socket with
no peer (`-net-socket listen=127.0.0.1:<port>`) and the Wi-Fi features are
off (`-feature -VirtioWifi -feature -Wifi`). Both are needed. With only the
card cut, Wi-Fi reconnects through the emulator's netsim process about 40
seconds after boot; the emulator's `restrict=on` user-mode option cuts
neither.

Before an offline emulator is handed out, the adapter checks it: the host
listens on a loopback port, the guest tries to reach it at `10.0.2.2` and at
each default gateway it knows, and reports its addresses. Provisioning fails,
and the emulator is destroyed, if a connection arrives, the guest holds a
routable address, or the check cannot run to its end.

What follows from it:

- An offline boot has its own `clean-offline` snapshot, saved on the first
  offline provision of a variant (one extra boot). The emulator refuses a
  snapshot saved with Wi-Fi on a boot without it.
- A challenge peer is unreachable from an offline emulator: start challenges
  on an `egress` or `open` one.
- The first boot that prepares a variant (root, Frida, the proxy CA) still has
  a network. No app under test is on the device then.
- The card's loopback port accepts a connection from a process on the host.

## Services

`AcquireService(owner, ServiceRequest)` returns an `envspec.ServiceLease`
over a shared managed service environment; `StopService(id, generation)` is
generation-fenced, so a stale stop can never kill a newer incarnation.
`Manager` satisfies `envspec.ServiceProvider`.
For a host-side HTTP probe, set `ServiceRequest.Environment.PublishedTCPPort`
to the container's listening TCP port and select an `open` or `egress`
network. The Docker adapter publishes an ephemeral loopback-only host port;
borrowers read its address from `ServiceLease.Info().Endpoints["tcp"]`.

## Observation and capabilities

`Observation()` returns the signal surface — see [signals](signals.md).
`NewEnvCapDeps(mgr)` adapts the manager to the capability surface — see
[capabilities](capabilities.md). Neither widens `Manager` itself.

## Shutdown

`Close(ctx, ShutdownDrain)` releases everything this manager owns, the idle
warm-pool environments included: created ones are destroyed, attached ones
disconnected. `Close(ctx, ShutdownDisconnect)` detaches and leaves durable
intent for the next Open over the same `Dir` to resume (pending operations,
warm pools). There is no retain mode. `Close` is idempotent.

`Config.EndLeftovers` makes Open destroy what an earlier run over the same
`Dir` left running, for an application in which nothing may outlive the
process that made it: every environment recorded as live, warm or held, is
released and destroyed (never pooled), and a resource of this manager's
(labelled with `ManagerID`, or in `Dir`'s instance records) that has no
record is destroyed. Never set it on a reopen whose environments are still
in use.

Foreign resources — other managers', other tooling's, leftovers — are never
adopted. Discovery skips them, and this package creates and recognises only
`craggy.*` identities.
