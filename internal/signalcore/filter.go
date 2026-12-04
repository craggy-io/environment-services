package signalcore

import (
	"encoding/json"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"strings"
	"sync"

	"github.com/craggy-io/environment-services/envspec"
)

// Matching lives here, over the envspec records: envspec.Predicate and
// envspec.Selector are pure data (JSON-frozen), so the compiled regexes
// and glob evaluation belong to the hub side.

// compiledPredicate is one envspec.Predicate with its regex ready.
type compiledPredicate struct {
	field string
	op    envspec.Op
	value any
	re    *regexp.Regexp
}

type compiledFilter []compiledPredicate

func compilePredicate(p envspec.Predicate) (compiledPredicate, error) {
	cp := compiledPredicate{field: p.Field, op: p.Op, value: p.Value}
	if cp.op == "" {
		cp.op = envspec.OpEq
	}
	if cp.op == envspec.OpRegex {
		s, ok := p.Value.(string)
		if !ok {
			return cp, fmt.Errorf("signalcore: regex predicate on %q needs a string value", p.Field)
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return cp, fmt.Errorf("signalcore: predicate %q: %w", p.Field, err)
		}
		cp.re = re
	}
	return cp, nil
}

func compileFilter(f envspec.Filter) (compiledFilter, error) {
	out := make(compiledFilter, len(f))
	for i, p := range f {
		cp, err := compilePredicate(p)
		if err != nil {
			return nil, err
		}
		out[i] = cp
	}
	return out, nil
}

// compiledSelector is an envspec.Selector ready for repeated matching.
type compiledSelector struct {
	sel   envspec.Selector
	where compiledFilter
}

func compileSelector(sel envspec.Selector) (compiledSelector, error) {
	where, err := compileFilter(sel.Where)
	if err != nil {
		return compiledSelector{}, err
	}
	return compiledSelector{sel: sel, where: where}, nil
}

func (c compiledSelector) match(ev envspec.SignalEvent) bool {
	if len(c.sel.Collectors) > 0 {
		matched := false
		for _, id := range c.sel.Collectors {
			if id == ev.Collector {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(c.sel.Streams) > 0 && !globAny(c.sel.Streams, ev.Stream) {
		return false
	}
	if len(c.sel.Sources) > 0 && !globAny(c.sel.Sources, ev.Source) {
		return false
	}
	return c.where.match(ev)
}

func (c compiledSelector) streamMatches(stream string) bool {
	return len(c.sel.Streams) == 0 || globAny(c.sel.Streams, stream)
}

// SelectorMatch reports whether ev passes sel. It compiles on every call;
// hot paths inside the hub and recorder compile once.
func SelectorMatch(sel envspec.Selector, ev envspec.SignalEvent) bool {
	c, err := compileSelector(sel)
	if err != nil {
		return false
	}
	return c.match(ev)
}

// FilterMatch reports whether ev passes f (compiling on every call).
func FilterMatch(f envspec.Filter, ev envspec.SignalEvent) bool {
	c, err := compileFilter(f)
	if err != nil {
		return false
	}
	return c.match(ev)
}

// Where builds an envspec.Filter from a simple map of field → expected
// value(s) (rules builtins). A string starting "re:" is a regex, a list
// means "in".
func Where(m map[string]any) (envspec.Filter, error) {
	var f envspec.Filter
	for k, v := range m {
		switch t := v.(type) {
		case string:
			if strings.HasPrefix(t, "re:") {
				f = append(f, envspec.Predicate{Field: k, Op: envspec.OpRegex, Value: strings.TrimPrefix(t, "re:")})
			} else {
				f = append(f, envspec.Predicate{Field: k, Op: envspec.OpEq, Value: t})
			}
		case []any:
			f = append(f, envspec.Predicate{Field: k, Op: envspec.OpIn, Value: t})
		default:
			if rv := reflect.ValueOf(v); rv.IsValid() && (rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array) && rv.Type().Elem().Kind() != reflect.Uint8 {
				f = append(f, envspec.Predicate{Field: k, Op: envspec.OpIn, Value: v})
			} else {
				f = append(f, envspec.Predicate{Field: k, Op: envspec.OpEq, Value: v})
			}
		}
	}
	if _, err := compileFilter(f); err != nil {
		return nil, err
	}
	return f, nil
}

func (f compiledFilter) match(ev envspec.SignalEvent) bool {
	if len(f) == 0 {
		return true
	}
	for _, p := range f {
		v, ok := DataField(ev, p.field)
		if !p.matchValue(v, ok) {
			return false
		}
	}
	return true
}

func (p compiledPredicate) matchValue(v any, ok bool) bool {
	switch p.op {
	case envspec.OpExists:
		return ok
	case envspec.OpEq, "":
		return ok && valuesEqual(v, p.value)
	case envspec.OpNe:
		return !ok || !valuesEqual(v, p.value)
	case envspec.OpIn:
		if !ok {
			return false
		}
		if list, isList := p.value.([]any); isList {
			for _, item := range list {
				if valuesEqual(v, item) {
					return true
				}
			}
			return false
		}
		if rv := reflect.ValueOf(p.value); rv.IsValid() && (rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array) {
			for i := 0; i < rv.Len(); i++ {
				if valuesEqual(v, rv.Index(i).Interface()) {
					return true
				}
			}
			return false
		}
		return valuesEqual(v, p.value)
	case envspec.OpPrefix:
		s, sok := v.(string)
		prefix, pok := p.value.(string)
		return ok && sok && pok && strings.HasPrefix(s, prefix)
	case envspec.OpRegex:
		s, sok := v.(string)
		if !ok || !sok {
			return false
		}
		re := p.re
		if re == nil {
			pat, pok := p.value.(string)
			if !pok {
				return false
			}
			var err error
			if re, err = regexp.Compile(pat); err != nil {
				return false
			}
		}
		return re.MatchString(s)
	case envspec.OpGT, envspec.OpGE, envspec.OpLT, envspec.OpLE:
		a, aok := toFloat(v)
		b, bok := toFloat(p.value)
		if !ok || !aok || !bok {
			return false
		}
		switch p.op {
		case envspec.OpGT:
			return a > b
		case envspec.OpGE:
			return a >= b
		case envspec.OpLT:
			return a < b
		case envspec.OpLE:
			return a <= b
		}
	}
	return false
}

func globAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// MatchGlob reports a single glob match.
func MatchGlob(pattern, name string) bool {
	ok, _ := path.Match(pattern, name)
	return ok
}

type structFieldSpec struct {
	index     []int
	omitEmpty bool
}

var (
	structFieldsCache sync.Map // reflect.Type -> map[string]structFieldSpec
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
)

func cachedStructFields(t reflect.Type) map[string]structFieldSpec {
	if v, ok := structFieldsCache.Load(t); ok {
		return v.(map[string]structFieldSpec)
	}
	fields := map[string]structFieldSpec{}
	collectStructFields(t, nil, fields)
	actual, _ := structFieldsCache.LoadOrStore(t, fields)
	return actual.(map[string]structFieldSpec)
}

func collectStructFields(t reflect.Type, prefix []int, out map[string]structFieldSpec) {
	// Collect direct fields first so outer fields shadow embedded struct fields.
	type embedded struct {
		typ   reflect.Type
		index []int
	}
	var embeds []embedded
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		isUnexported := !sf.IsExported()
		if isUnexported && !sf.Anonymous {
			continue
		}
		idx := make([]int, len(prefix)+1)
		copy(idx, prefix)
		idx[len(prefix)] = i

		tag := sf.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if sf.Anonymous && name == "" {
			ft := sf.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				embeds = append(embeds, embedded{typ: ft, index: idx})
				continue
			}
			if isUnexported {
				continue
			}
		} else if isUnexported {
			continue
		}
		if name == "" {
			name = sf.Name
		}
		omitEmpty := false
		for opts != "" {
			var opt string
			opt, opts, _ = strings.Cut(opts, ",")
			if opt == "omitempty" {
				omitEmpty = true
			}
		}
		if _, exists := out[name]; !exists {
			out[name] = structFieldSpec{index: idx, omitEmpty: omitEmpty}
		}
	}
	for _, emb := range embeds {
		collectStructFields(emb.typ, emb.index, out)
	}
}

func isEmptyReflectValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	}
	return false
}

func normalizeFieldValue(v reflect.Value) any {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Type().PkgPath() != "" {
		switch v.Kind() {
		case reflect.String:
			return v.String()
		case reflect.Bool:
			return v.Bool()
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			return v.Int()
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			return v.Uint()
		case reflect.Float32, reflect.Float64:
			return v.Float()
		}
	}
	return v.Interface()
}

func lookupInData(data any, field string) (any, bool) {
	if data == nil {
		return nil, false
	}
	cur := data
	rest := field
	for {
		var part string
		var more bool
		part, rest, more = strings.Cut(rest, ".")

		if cur == nil {
			return nil, false
		}
		if mm, ok := cur.(map[string]any); ok {
			v, exists := mm[part]
			if !exists {
				return nil, false
			}
			if !more {
				return v, true
			}
			cur = v
			continue
		}

		rv := reflect.ValueOf(cur)
		for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
			if rv.IsNil() {
				return nil, false
			}
			rv = rv.Elem()
		}
		switch rv.Kind() {
		case reflect.Map:
			if rv.Type().Key().Kind() != reflect.String {
				return nil, false
			}
			kv := reflect.ValueOf(part)
			if rv.Type().Key() != kv.Type() {
				kv = kv.Convert(rv.Type().Key())
			}
			mv := rv.MapIndex(kv)
			if !mv.IsValid() {
				return nil, false
			}
			if !more {
				return normalizeFieldValue(mv), true
			}
			cur = mv.Interface()
		case reflect.Struct:
			if rv.Type().Implements(jsonMarshalerType) || reflect.PointerTo(rv.Type()).Implements(jsonMarshalerType) {
				b, err := json.Marshal(cur)
				if err != nil {
					return nil, false
				}
				var mm map[string]any
				if json.Unmarshal(b, &mm) != nil {
					return nil, false
				}
				rem := part
				if more {
					rem = part + "." + rest
				}
				return lookup(mm, rem)
			}
			spec, exists := cachedStructFields(rv.Type())[part]
			if !exists {
				return nil, false
			}
			fv, ok := fieldByIndexSafe(rv, spec.index)
			if !ok {
				return nil, false
			}
			if spec.omitEmpty && isEmptyReflectValue(fv) {
				return nil, false
			}
			if !more {
				return normalizeFieldValue(fv), true
			}
			cur = fv.Interface()
		default:
			return nil, false
		}
	}
}

func fieldByIndexSafe(v reflect.Value, index []int) (reflect.Value, bool) {
	for _, i := range index {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		v = v.Field(i)
	}
	return v, true
}

// DataField reads one dotted field from an event (rules use it too).
func DataField(ev envspec.SignalEvent, field string) (any, bool) {
	switch ev.Data.(type) {
	case nil, []byte, string:
	default:
		if v, ok := lookupInData(ev.Data, field); ok {
			return v, true
		}
	}
	switch field {
	case "stream":
		return ev.Stream, true
	case "source":
		return ev.Source, true
	case "collector":
		return ev.Collector, true
	}
	return nil, false
}

func lookup(m map[string]any, field string) (any, bool) {
	var cur any = m
	for _, part := range strings.Split(field, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = mm[part]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func valuesEqual(a, b any) bool {
	if af, ok1 := toFloat(a); ok1 {
		if bf, ok2 := toFloat(b); ok2 {
			return af == bf
		}
	}
	return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case uint32:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}
