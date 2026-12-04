// Package redact keeps secret values out of what leaves the manager: a
// Secret prints as "[redacted]" in every formatting path, and a Redactor
// scrubs the values the manager is delivering from command output, errors
// and signals.
package redact

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Secret wraps a credential value. All formatting prints "[redacted]". It
// is not encryption: it keeps values out of logs, tool results and agent
// context.
type Secret struct{ v string }

// NewSecret wraps a value.
func NewSecret(v string) Secret { return Secret{v: v} }

func (s Secret) String() string               { return "[redacted]" }
func (s Secret) GoString() string             { return "[redacted]" }
func (s Secret) Format(f fmt.State, _ rune)   { fmt.Fprint(f, "[redacted]") }
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func (s Secret) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// Reveal returns the value. It exists for the delivery code inside this
// library; agent-facing code must never call it.
func (s Secret) Reveal() string { return s.v }

// Redactor matches the secret values the manager is delivering. It
// implements signalcore.Redactor. Matching is Aho–Corasick over raw values
// plus their base64 and URL-encoded forms; values shorter than 6 bytes are
// matched only as whole payload fields, never as substrings. It knows only what it is told: Hold when a credential is
// redeemed for a holder, Forget when the holder is gone.
type Redactor struct {
	hasSecrets atomic.Bool
	mu         sync.RWMutex
	held       map[string]map[string]map[string]map[string]struct{} // holder -> cred -> field -> values
	ac         *aho
	patterns   []pattern
	// shorts holds sub-6-byte values by exact value: too short for
	// substring matching (they would redact half of any output), but a
	// payload field that is exactly the secret is still scrubbed.
	shorts map[string]string
}

type pattern struct {
	text string
	tag  string // "[secret:cred_…/field]"
}

// New returns a redactor that matches nothing yet.
func New() *Redactor {
	return &Redactor{held: map[string]map[string]map[string]map[string]struct{}{}}
}

// Hold makes the redactor match a credential's secret fields for as long
// as holder has it. Subsequent calls for the same (holder, cred) merge
// additional fields and values (e.g. rotating TOTP or one-time backup codes)
// rather than forgetting previously redeemed ones.
func (r *Redactor) Hold(holder, cred string, secret map[string]Secret) {
	if len(secret) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held[holder] == nil {
		r.held[holder] = map[string]map[string]map[string]struct{}{}
	}
	if r.held[holder][cred] == nil {
		r.held[holder][cred] = map[string]map[string]struct{}{}
	}
	for field, s := range secret {
		if r.held[holder][cred][field] == nil {
			r.held[holder][cred][field] = map[string]struct{}{}
		}
		r.held[holder][cred][field][s.v] = struct{}{}
	}
	r.rebuild()
}

// Forget drops everything held for holder.
func (r *Redactor) Forget(holder string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.held[holder]; !ok {
		return
	}
	delete(r.held, holder)
	r.rebuild()
}

// rebuild makes the matcher from every held secret. The caller holds the
// lock.
func (r *Redactor) rebuild() {
	var pats []pattern
	seen := map[string]bool{}
	shorts := map[string]string{}
	for _, creds := range r.held {
		for cred, fields := range creds {
			for field, vals := range fields {
				tag := "[secret:" + cred + "/" + field + "]"
				for val := range vals {
					if len(val) < 6 {
						if val != "" {
							shorts[val] = tag
						}
						continue
					}
					raw := []byte(val)
					for _, form := range []string{
						val,
						base64.StdEncoding.EncodeToString(raw),
						base64.RawStdEncoding.EncodeToString(raw),
						base64.URLEncoding.EncodeToString(raw),
						base64.RawURLEncoding.EncodeToString(raw),
						url.QueryEscape(val),
						url.PathEscape(val),
					} {
						if len(form) >= 6 && !seen[form] {
							seen[form] = true
							pats = append(pats, pattern{text: form, tag: tag})
						}
					}
				}
			}
		}
	}
	// Longest first so overlapping forms prefer the full value; ties by
	// text so the matcher is the same for the same secrets.
	sort.Slice(pats, func(i, j int) bool {
		if len(pats[i].text) != len(pats[j].text) {
			return len(pats[i].text) > len(pats[j].text)
		}
		return pats[i].text < pats[j].text
	})
	texts := make([]string, len(pats))
	for i, p := range pats {
		texts[i] = p.text
	}
	r.patterns = pats
	r.ac = newAho(texts)
	r.shorts = shorts
	r.hasSecrets.Store(len(pats) > 0 || len(shorts) > 0)
}

// RedactString replaces every matched secret form in s with its tag.
func (r *Redactor) RedactString(s string) string {
	if !r.hasSecrets.Load() || s == "" {
		return s
	}
	r.mu.RLock()
	ac, pats := r.ac, r.patterns
	r.mu.RUnlock()
	if ac == nil || len(pats) == 0 {
		return s
	}
	type hit struct{ start, end, pat int }
	var hits []hit
	ac.scanString(s, func(pat, end int) bool {
		hits = append(hits, hit{end - len(pats[pat].text), end, pat})
		return true
	})
	if len(hits) == 0 {
		return s
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].start != hits[j].start {
			return hits[i].start < hits[j].start
		}
		return hits[i].end > hits[j].end
	})
	var b strings.Builder
	pos := 0
	for _, h := range hits {
		if h.start < pos {
			continue
		}
		b.WriteString(s[pos:h.start])
		b.WriteString(pats[h.pat].tag)
		pos = h.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// ContainsSecret reports whether bytes hold any matched secret. Pcap bytes
// are never rewritten; captures containing a match are flagged.
func (r *Redactor) ContainsSecret(b []byte) bool {
	if !r.hasSecrets.Load() || len(b) == 0 {
		return false
	}
	r.mu.RLock()
	ac := r.ac
	r.mu.RUnlock()
	if ac == nil {
		return false
	}
	found := false
	ac.scanBytes(b, func(pat, end int) bool {
		found = true
		return false
	})
	return found
}

// Redact implements signalcore.Redactor: text payloads (strings and string
// fields of maps/structs via their common shapes) are scrubbed; byte
// payloads pass through untouched.
func (r *Redactor) Redact(stream string, data any) any {
	if !r.hasSecrets.Load() || data == nil {
		return data
	}
	if _, ok := data.([]byte); ok {
		return data
	}
	out, _ := r.redactValue(data)
	return out
}

func (r *Redactor) redactScalarString(d string) (string, bool) {
	if d == "" {
		return d, false
	}
	r.mu.RLock()
	tag, isShort := r.shorts[d]
	r.mu.RUnlock()
	if isShort {
		return tag, true
	}
	out := r.RedactString(d)
	return out, out != d
}

func (r *Redactor) redactValue(v any) (any, bool) {
	switch d := v.(type) {
	case nil, bool, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, float32, float64,
		json.Number, []byte:
		return v, false
	case string:
		return r.redactScalarString(d)
	case map[string]any:
		changed := false
		out := make(map[string]any, len(d))
		for k, val := range d {
			rk, kc := r.redactScalarString(k)
			rv, vc := r.redactValue(val)
			if kc || vc {
				changed = true
			}
			out[rk] = rv
		}
		if !changed {
			return v, false
		}
		return out, true
	case map[string]string:
		changed := false
		out := make(map[string]string, len(d))
		for k, val := range d {
			rk, kc := r.redactScalarString(k)
			rv, vc := r.redactScalarString(val)
			if kc || vc {
				changed = true
			}
			out[rk] = rv
		}
		if !changed {
			return v, false
		}
		return out, true
	case []any:
		changed := false
		out := make([]any, len(d))
		for i, val := range d {
			rv, vc := r.redactValue(val)
			if vc {
				changed = true
			}
			out[i] = rv
		}
		if !changed {
			return v, false
		}
		return out, true
	case []string:
		changed := false
		out := make([]string, len(d))
		for i, s := range d {
			rs, sc := r.redactScalarString(s)
			if sc {
				changed = true
			}
			out[i] = rs
		}
		if !changed {
			return v, false
		}
		return out, true
	default:
		return redactJSON(r, v)
	}
}

// --- Aho–Corasick (byte-level) ---

type ahoNode struct {
	next map[byte]int
	fail int
	out  []int
}

type aho struct {
	nodes []ahoNode
}

func newAho(patterns []string) *aho {
	if len(patterns) == 0 {
		return nil
	}
	a := &aho{nodes: []ahoNode{{next: map[byte]int{}}}}
	for pi, p := range patterns {
		state := 0
		for i := 0; i < len(p); i++ {
			ch := p[i]
			nxt, ok := a.nodes[state].next[ch]
			if !ok {
				nxt = len(a.nodes)
				a.nodes = append(a.nodes, ahoNode{next: map[byte]int{}})
				a.nodes[state].next[ch] = nxt
			}
			state = nxt
		}
		a.nodes[state].out = append(a.nodes[state].out, pi)
	}
	// Build failure links (BFS).
	var queue []int
	for _, s := range a.nodes[0].next {
		a.nodes[s].fail = 0
		queue = append(queue, s)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for ch, nxt := range a.nodes[cur].next {
			f := a.nodes[cur].fail
			for {
				if to, ok := a.nodes[f].next[ch]; ok && to != nxt {
					a.nodes[nxt].fail = to
					break
				}
				if f == 0 {
					a.nodes[nxt].fail = 0
					break
				}
				f = a.nodes[f].fail
			}
			a.nodes[nxt].out = append(a.nodes[nxt].out, a.nodes[a.nodes[nxt].fail].out...)
			queue = append(queue, nxt)
		}
	}
	return a
}

// scanString calls fn(patternIndex, endByteIndex) for every match, stopping
// early if fn returns false.
func (a *aho) scanString(s string, fn func(pat, end int) bool) {
	state := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		for {
			if nxt, ok := a.nodes[state].next[ch]; ok {
				state = nxt
				break
			}
			if state == 0 {
				break
			}
			state = a.nodes[state].fail
		}
		for _, pat := range a.nodes[state].out {
			if !fn(pat, i+1) {
				return
			}
		}
	}
}

// scanBytes calls fn(patternIndex, endByteIndex) for every match on b without
// copying b to a string, stopping early if fn returns false.
func (a *aho) scanBytes(b []byte, fn func(pat, end int) bool) {
	state := 0
	for i := 0; i < len(b); i++ {
		ch := b[i]
		for {
			if nxt, ok := a.nodes[state].next[ch]; ok {
				state = nxt
				break
			}
			if state == 0 {
				break
			}
			state = a.nodes[state].fail
		}
		for _, pat := range a.nodes[state].out {
			if !fn(pat, i+1) {
				return
			}
		}
	}
}
