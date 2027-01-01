package envcap

import "encoding/json"

// Input types of the android, signals and rules capabilities.
// Each is the capability's declared input schema (inputSchema) as
// well as what its handler decodes, so the two cannot drift; the
// env.* ones sit beside their handlers in handlers_env.go.

type androidInstallIn struct {
	Env      string `json:"env" jsonschema:"environment id (env_…) from env.provision, env.list or env.status"`
	Artifact string `json:"artifact" jsonschema:"APK artifact id"`
	Path     string `json:"path,omitempty" jsonschema:"the APK's path inside an artifact that holds several files; left out, the artifact's first file is installed"`
	Replace  bool   `json:"replace,omitempty" jsonschema:"reinstall over an existing install, keeping its data"`
}

type androidInputIn struct {
	Env     string `json:"env" jsonschema:"environment id (env_…) from env.provision, env.list or env.status"`
	Tap     []int  `json:"tap,omitempty" jsonschema:"[x, y]"`
	Swipe   []int  `json:"swipe,omitempty" jsonschema:"[x1, y1, x2, y2] or [x1, y1, x2, y2, ms]"`
	Keycode *int   `json:"keycode,omitempty" jsonschema:"Android KEYCODE_* number"`
	Text    string `json:"text,omitempty" jsonschema:"text to type into the focused field"`
}

type typeSecretIn struct {
	Env    string `json:"env" jsonschema:"environment id (env_…) from env.provision, env.list or env.status"`
	Lease  string `json:"lease,omitempty" jsonschema:"credential lease id (lease_…) held by env:<env> (mutually exclusive with handle)"`
	Handle string `json:"handle,omitempty" jsonschema:"opaque host-permitted credential handle from blueprint policy.credential_handles (mutually exclusive with lease)"`
	Field  string `json:"field,omitempty" jsonschema:"secret field to type (e.g. password, totp_code, api_key); omit to use password or the sole field"`
	Once   bool   `json:"once,omitempty" jsonschema:"take one value of a once-only field, such as backup_codes: it is typed and then gone from the credential. Needs field"`
}

type injectIn struct {
	Env     string `json:"env" jsonschema:"environment id (env_…) from env.provision, env.list or env.status"`
	Handle  string `json:"handle" jsonschema:"opaque host-permitted credential handle from blueprint policy.credential_handles"`
	Deliver string `json:"deliver" jsonschema:"injection target: env:NAME (environment variable) or file:/path (0400 file inside the environment)"`
	Field   string `json:"field,omitempty" jsonschema:"optional secret field name when the credential carries multiple fields"`
}

type resetIn struct{}

type lendIn struct {
	To    string `json:"to" jsonschema:"the target lab/session the environments are lent to"`
	Back  bool   `json:"back,omitempty" jsonschema:"take back what was lent to that lab/session"`
	Share bool   `json:"share,omitempty" jsonschema:"lend at most one available environment per profile so a multi-device lab can serve concurrent trials"`
}

type androidShellIn struct {
	Env  string `json:"env" jsonschema:"environment id (env_…) of an Android environment"`
	Cmd  string `json:"cmd" jsonschema:"command line run by the device's own shell"`
	Root bool   `json:"root,omitempty" jsonschema:"run as root (adbd as root or su); fails on an image without root"`
	// TimeoutSeconds bounds the command. A command that waits on the device
	// (am start -W on an activity that never reports, logcat without -d)
	// would otherwise hold its caller until the caller is stopped.
	TimeoutSeconds int `json:"timeout_seconds,omitempty" jsonschema:"stop the command after this many seconds (default 120, at most 900)"`
}

type androidPackageIn struct {
	Env     string `json:"env" jsonschema:"environment id (env_…) of an Android environment"`
	Package string `json:"package" jsonschema:"Android package name"`
}

type androidInstallBytesIn struct {
	Env     string `json:"env" jsonschema:"environment id (env_…) of an Android environment"`
	APK     string `json:"apk_base64" jsonschema:"the APK encoded as base64 (at most 40 MiB); for larger APKs use env.android.install with an artifact"`
	Replace bool   `json:"replace,omitempty" jsonschema:"reinstall over an existing install, keeping its data"`
}

type androidSequenceStepIn struct {
	Operation string `json:"operation" jsonschema:"install or uninstall"`
	Package   string `json:"package"`
	APK       string `json:"apk_base64,omitempty" jsonschema:"install: the APK as base64 (or give artifact)"`
	Artifact  string `json:"artifact,omitempty" jsonschema:"install: the APK as an artifact id"`
	Replace   bool   `json:"replace,omitempty"`
}

type androidSequenceActionIn struct {
	Package        string          `json:"package" jsonschema:"installed package performing the action as its own uid"`
	Activity       string          `json:"activity" jsonschema:"package-relative activity taking the command, e.g. .ActionActivity"`
	Command        json.RawMessage `json:"command" jsonschema:"JSON command passed to the activity"`
	TimeoutSeconds int             `json:"timeout_seconds,omitempty" jsonschema:"wait timeout in seconds (0 uses library default)"`
}

type androidSequenceIn struct {
	Env    string                  `json:"env" jsonschema:"environment id (env_…) of an Android environment"`
	Steps  []androidSequenceStepIn `json:"steps" jsonschema:"package mutations applied in order"`
	Action androidSequenceActionIn `json:"action"`
}

type fridaHookIn struct {
	Env                  string `json:"env" jsonschema:"environment id (env_…) from env.provision, env.list or env.status"`
	Package              string `json:"package,omitempty" jsonschema:"Android package to attach to or spawn; mutually exclusive with process"`
	Process              string `json:"process,omitempty" jsonschema:"exact running process name to attach to; mutually exclusive with package; cannot spawn"`
	Script               string `json:"script" jsonschema:"Frida JavaScript"`
	Spawn                bool   `json:"spawn,omitempty" jsonschema:"spawn the package instead of attaching to it"`
	CheckpointIntervalMS int    `json:"checkpoint_interval_ms,omitempty" jsonschema:"zero disables; 100..60000 polls the script checkpoint RPC with host timestamps and a 5 second deadline"`
}

type streamsListIn struct {
	Env string `json:"env,omitempty" jsonschema:"environment (env_…) to check each stream against"`
}

type pinIn struct {
	Env    string          `json:"env" jsonschema:"environment id (env_…) from env.provision, env.list or env.status"`
	Stream string          `json:"stream" jsonschema:"one exact stream name from signals.streams.list, e.g. net.flows@1"`
	Params json.RawMessage `json:"params,omitempty" jsonschema:"collector parameters"`
}

type unpinIn struct {
	Pin string `json:"pin" jsonschema:"pin id from signals.pin"`
}

type captureIn struct {
	signalsQueryIn
	Before string `json:"before,omitempty" jsonschema:"window start as a duration before now, e.g. 2m"`
	After  string `json:"after,omitempty" jsonschema:"window end as a duration after now"`
	Name   string `json:"name,omitempty" jsonschema:"name of the capture artifact"`
}

type ruleLoadIn struct {
	Source string         `json:"source" jsonschema:"Starlark rule source"`
	Params map[string]any `json:"params,omitempty"`
}

type ruleUnloadIn struct {
	RuleInstance string `json:"rule_instance" jsonschema:"rule instance id from rules.load"`
}

type ruleTestIn struct {
	Source string         `json:"source" jsonschema:"Starlark rule source"`
	Params map[string]any `json:"params,omitempty"`
	Within string         `json:"within,omitempty" jsonschema:"recorded window to replay, as a duration ending now; default 10m"`
	Env    string         `json:"env,omitempty" jsonschema:"replay only this environment's signals"`
}

type triggersWaitIn struct {
	Rule        string `json:"rule,omitempty" jsonschema:"only this rule's triggers"`
	WaitSeconds int    `json:"wait_seconds,omitempty" jsonschema:"at most 60; default 30"`
}
