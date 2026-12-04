package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// redactJSON scrubs struct and other composite payloads by marshalling to JSON,
// decoding to generic values (so JSON escapes such as \", \\, \u003c are
// decoded before matching), and recursively redacting every string (including
// short exact-match secrets). When nothing changes the original value is
// returned intact; on marshal/decode failure it fails closed by scrubbing the
// formatted text rather than returning raw data.
func redactJSON(r *Redactor, data any) (any, bool) {
	b, err := json.Marshal(data)
	if err != nil {
		s := fmt.Sprint(data)
		out, changed := r.redactScalarString(s)
		if !changed {
			return data, false
		}
		return out, true
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		scrubbed := r.RedactString(string(b))
		if scrubbed == string(b) {
			return data, false
		}
		return scrubbed, true
	}
	out, changed := r.redactValue(generic)
	if !changed {
		return data, false
	}
	return out, true
}
