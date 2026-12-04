package signalcore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/klauspost/compress/zstd"
)

// RecorderConfig tunes the recorder ring and spill.
type RecorderConfig struct {
	Dir        string        // segment root; empty = memory only
	RingWindow time.Duration // default 15m
	RingBytes  int64         // per (source,stream); default 64 MiB
	Now        func() time.Time
}

type ringKey struct{ source, stream string }

type collectorRestart struct {
	source, collector string
	streams           []StreamDef
	at                time.Time
}

type storedEvent struct {
	id             uint64
	ev             envspec.SignalEvent
	raw            json.RawMessage // marshalled envelope (Data as JSON)
	containsSecret bool
	size           int64
}

type segment struct {
	path           string
	from, to       time.Time
	fromSeq, toSeq uint64 // per collector is mixed; seq kept for index display
	count          int
}

var zstdEncPool = sync.Pool{
	New: func() any {
		zw, err := zstd.NewWriter(nil)
		if err != nil {
			return nil
		}
		return zw
	},
}

// Recorder is a subscriber to every running collector (fed by the hub). It
// keeps a per-stream ring in memory, spills older events to zstd segments,
// and answers Range queries and Captures over both.
type Recorder struct {
	cfg     RecorderConfig
	spillMu sync.Mutex // serializes disk spills; lock order is always spillMu -> mu
	mu      sync.Mutex
	nextID  uint64
	rings   map[ringKey][]storedEvent
	bytes   map[ringKey]int64
	segs    map[ringKey][]segment
	flushed map[ringKey]uint64 // highest storedEvent.id already committed to segs
	// in-flight evicted batches currently being compressed/written outside r.mu
	inflight  map[ringKey]map[uint64][]storedEvent
	nextBatch uint64
	// quality tracking per source
	gaps     map[ringKey][]envspec.Gap
	lastSeq  map[string]uint64 // collector → seq
	restarts []collectorRestart
	skew     map[string]time.Duration
	pinned   map[string]*Capture // capture ID → capture (retention pins)
}

// NewRecorder builds a recorder. Attach it with WithRecorder.
func NewRecorder(cfg RecorderConfig) *Recorder {
	if cfg.RingWindow <= 0 {
		cfg.RingWindow = 15 * time.Minute
	}
	if cfg.RingBytes <= 0 {
		cfg.RingBytes = 64 << 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	r := &Recorder{
		cfg: cfg, rings: map[ringKey][]storedEvent{}, bytes: map[ringKey]int64{},
		segs: map[ringKey][]segment{}, flushed: map[ringKey]uint64{},
		inflight: map[ringKey]map[uint64][]storedEvent{},
		gaps:     map[ringKey][]envspec.Gap{},
		lastSeq:  map[string]uint64{},
		skew:     map[string]time.Duration{}, pinned: map[string]*Capture{},
	}
	if cfg.Dir != "" {
		r.loadIndex()
	}
	return r
}

func (r *Recorder) loadIndex() {
	entries, _ := filepath.Glob(filepath.Join(r.cfg.Dir, "*", "*", "*.meta.json"))
	for _, meta := range entries {
		b, err := os.ReadFile(meta)
		if err != nil {
			continue
		}
		var m struct {
			Source, Stream string
			From, To       time.Time
			FromSeq, ToSeq uint64
			Count          int
		}
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		key := ringKey{m.Source, m.Stream}
		r.segs[key] = append(r.segs[key], segment{
			path: strings.TrimSuffix(meta, ".meta.json") + ".zst",
			from: m.From, to: m.To, fromSeq: m.FromSeq, toSeq: m.ToSeq, count: m.Count,
		})
	}
	for k := range r.segs {
		sort.Slice(r.segs[k], func(i, j int) bool { return r.segs[k][i].from.Before(r.segs[k][j].from) })
	}
}

type wireEvent struct {
	Stream         string          `json:"stream"`
	Source         string          `json:"source"`
	Collector      string          `json:"collector"`
	Seq            uint64          `json:"seq"`
	Time           time.Time       `json:"time"`
	Data           json.RawMessage `json:"data,omitempty"`
	IsBytes        bool            `json:"is_bytes,omitempty"`
	Depth          int             `json:"depth,omitempty"`
	CodeRef        string          `json:"code_ref,omitempty"`
	ContainsSecret bool            `json:"contains_secret,omitempty"`
}

func marshalEvent(ev envspec.SignalEvent, containsSecret bool) (storedEvent, error) {
	var data json.RawMessage
	_, isBytes := ev.Data.([]byte)
	if ev.Data != nil {
		var err error
		data, err = json.Marshal(ev.Data)
		if err != nil {
			return storedEvent{}, fmt.Errorf("signalcore: encode event data: %w", err)
		}
	}
	w := wireEvent{Stream: ev.Stream, Source: ev.Source, Collector: ev.Collector, Seq: ev.Seq,
		Time: ev.Time, Data: data, IsBytes: isBytes, Depth: ev.Depth, CodeRef: ev.CodeRef, ContainsSecret: containsSecret}
	raw, err := json.Marshal(w)
	if err != nil {
		return storedEvent{}, fmt.Errorf("signalcore: encode event envelope: %w", err)
	}
	return storedEvent{ev: ev, raw: raw, containsSecret: containsSecret, size: int64(len(raw)) + 64}, nil
}

func unmarshalWire(raw json.RawMessage) (envspec.SignalEvent, bool, error) {
	var w wireEvent
	if err := json.Unmarshal(raw, &w); err != nil {
		return envspec.SignalEvent{}, false, err
	}
	ev := envspec.SignalEvent{Stream: w.Stream, Source: w.Source, Collector: w.Collector, Seq: w.Seq,
		Time: w.Time, Depth: w.Depth, CodeRef: w.CodeRef}
	if len(w.Data) > 0 {
		if w.IsBytes {
			var b []byte
			if json.Unmarshal(w.Data, &b) == nil {
				ev.Data = b
			}
		} else {
			var m any
			if json.Unmarshal(w.Data, &m) == nil {
				ev.Data = m
			}
		}
	}
	return ev, w.ContainsSecret, nil
}

func (r *Recorder) record(ev envspec.SignalEvent, containsSecret bool) {
	se, encodeErr := marshalEvent(ev, containsSecret)
	key := ringKey{ev.Source, ev.Stream}
	r.mu.Lock()
	if last, ok := r.lastSeq[ev.Collector]; ok && ev.Seq > last+1 && ev.Collector != "" {
		r.gaps[key] = append(r.gaps[key], envspec.Gap{Collector: ev.Collector, FromSeq: last + 1, ToSeq: ev.Seq - 1, To: ev.Time, Reason: "seq-gap"})
	}
	if ev.Collector != "" && ev.Seq > r.lastSeq[ev.Collector] {
		r.lastSeq[ev.Collector] = ev.Seq
	}
	if encodeErr != nil {
		r.noteLossLocked(key, ev, "encoding-failed")
		r.mu.Unlock()
		return
	}
	r.nextID++
	se.id = r.nextID
	r.rings[key] = append(r.rings[key], se)
	r.bytes[key] += se.size
	evicted := r.takeEvictedLocked(key, ev.Time)
	if len(evicted) == 0 {
		r.mu.Unlock()
		return
	}
	if r.cfg.Dir == "" {
		for _, event := range evicted {
			r.noteLossLocked(key, event.ev, "memory-evicted")
		}
		r.mu.Unlock()
		return
	}
	// If everything in evicted was already flushed by Flush(), no spill needed.
	if evicted[len(evicted)-1].id <= r.flushed[key] {
		r.mu.Unlock()
		return
	}
	r.nextBatch++
	bid := r.nextBatch
	if r.inflight[key] == nil {
		r.inflight[key] = map[uint64][]storedEvent{}
	}
	r.inflight[key][bid] = evicted
	r.mu.Unlock()

	r.spillMu.Lock()
	defer r.spillMu.Unlock()

	r.mu.Lock()
	flushedID := r.flushed[key]
	r.mu.Unlock()

	var toSpill []storedEvent
	for _, e := range evicted {
		if e.id > flushedID {
			toSpill = append(toSpill, e)
		}
	}
	var (
		seg      segment
		spillErr error
	)
	if len(toSpill) > 0 {
		seg, spillErr = r.writeSegment(key, toSpill)
	}

	r.mu.Lock()
	if m := r.inflight[key]; m != nil {
		delete(m, bid)
		if len(m) == 0 {
			delete(r.inflight, key)
		}
	}
	if spillErr != nil {
		for _, event := range toSpill {
			r.noteLossLocked(key, event.ev, "spill-failed")
		}
	} else if len(toSpill) > 0 {
		r.segs[key] = append(r.segs[key], seg)
		if lastID := toSpill[len(toSpill)-1].id; lastID > r.flushed[key] {
			r.flushed[key] = lastID
		}
	}
	r.mu.Unlock()
}

func (r *Recorder) takeEvictedLocked(key ringKey, now time.Time) []storedEvent {
	ring := r.rings[key]
	if len(ring) == 0 {
		return nil
	}
	cutoff := now.Add(-r.cfg.RingWindow)
	timeN := 0
	var timeBytes int64
	for timeN < len(ring) && ring[timeN].ev.Time.Before(cutoff) {
		timeBytes += ring[timeN].size
		timeN++
	}
	overBytes := r.bytes[key] > r.cfg.RingBytes
	n := 0
	if overBytes {
		// Evict expired events plus oldest events down to 75% of RingBytes
		// so steady-state traffic spills in batches rather than 1 event at a time.
		target := r.cfg.RingBytes * 3 / 4
		curBytes := r.bytes[key]
		for n < len(ring) && (n < timeN || curBytes > target) {
			curBytes -= ring[n].size
			n++
		}
		r.bytes[key] = curBytes
	} else if timeN > 0 {
		if r.cfg.Dir == "" {
			n = timeN
			r.bytes[key] -= timeBytes
		} else {
			// Batch time-only evictions when spilling to disk to avoid 1-event segments.
			minBatchBytes := r.cfg.RingBytes / 4
			if minBatchBytes > 64<<10 {
				minBatchBytes = 64 << 10
			}
			if minBatchBytes < 1 {
				minBatchBytes = 1
			}
			if timeN >= 64 || timeBytes >= minBatchBytes {
				n = timeN
				r.bytes[key] -= timeBytes
			}
		}
	}
	if n == 0 {
		return nil
	}
	evicted := append([]storedEvent(nil), ring[:n]...)
	r.rings[key] = append([]storedEvent(nil), ring[n:]...)
	return evicted
}

// Losses carry their envelope collector identity. Adjacent losses are merged
// to bound bookkeeping; a query overlapping any part remains incomplete.
func (r *Recorder) noteLossLocked(key ringKey, ev envspec.SignalEvent, reason string) {
	gap := envspec.Gap{Collector: ev.Collector, FromSeq: ev.Seq, ToSeq: ev.Seq, From: ev.Time, To: ev.Time, Dropped: 1, Reason: reason}
	list := r.gaps[key]
	if len(list) > 0 {
		last := &list[len(list)-1]
		if last.Reason == reason && last.Collector == ev.Collector && last.ToSeq+1 == ev.Seq && !ev.Time.Before(last.To) {
			last.ToSeq, last.To = ev.Seq, ev.Time
			last.Dropped++
			return
		}
	}
	r.gaps[key] = append(list, gap)
}

func segDir(base, source, stream string) string {
	clean := func(s string) string {
		return strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(s)
	}
	return filepath.Join(base, clean(source), clean(stream))
}

func (r *Recorder) writeSegment(key ringKey, evs []storedEvent) (segment, error) {
	if len(evs) == 0 {
		return segment{}, nil
	}
	dir := segDir(r.cfg.Dir, key.source, key.stream)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return segment{}, err
	}
	var buf bytes.Buffer
	zw, _ := zstdEncPool.Get().(*zstd.Encoder)
	if zw == nil {
		var err error
		zw, err = zstd.NewWriter(&buf)
		if err != nil {
			return segment{}, err
		}
	} else {
		zw.Reset(&buf)
	}
	defer func() {
		zw.Reset(nil)
		zstdEncPool.Put(zw)
	}()
	nl := []byte{'\n'}
	for _, e := range evs {
		if _, err := zw.Write(e.raw); err != nil {
			return segment{}, err
		}
		if _, err := zw.Write(nl); err != nil {
			return segment{}, err
		}
	}
	if err := zw.Close(); err != nil {
		return segment{}, err
	}
	// Time and sequence are not unique across collector instances. Allocate
	// the file exclusively so equal-timestamp events cannot overwrite a peer.
	file, err := os.CreateTemp(dir, "segment-*.zst")
	if err != nil {
		return segment{}, err
	}
	zpath := file.Name()
	metaPath := strings.TrimSuffix(zpath, ".zst") + ".meta.json"
	complete := false
	defer func() {
		if !complete {
			_ = os.Remove(zpath)
			_ = os.Remove(metaPath)
		}
	}()
	_, writeErr := file.Write(buf.Bytes())
	closeErr := file.Close()
	if writeErr != nil {
		return segment{}, writeErr
	}
	if closeErr != nil {
		return segment{}, closeErr
	}
	from, to := evs[0].ev.Time, evs[0].ev.Time
	for _, e := range evs[1:] {
		if e.ev.Time.Before(from) {
			from = e.ev.Time
		}
		if e.ev.Time.After(to) {
			to = e.ev.Time
		}
	}
	meta := map[string]any{
		"Source": key.source, "Stream": key.stream,
		"From": from, "To": to,
		"FromSeq": evs[0].ev.Seq, "ToSeq": evs[len(evs)-1].ev.Seq, "Count": len(evs),
	}
	mb, err := json.Marshal(meta)
	if err != nil {
		return segment{}, err
	}
	if err := os.WriteFile(metaPath, mb, 0600); err != nil {
		return segment{}, err
	}
	complete = true
	return segment{
		path: zpath, from: from, to: to,
		fromSeq: evs[0].ev.Seq, toSeq: evs[len(evs)-1].ev.Seq, count: len(evs),
	}, nil
}

// Flush spills every ring's unflushed events to disk (shutdown, tests).
func (r *Recorder) Flush() error {
	if r.cfg.Dir == "" {
		return nil
	}
	r.spillMu.Lock()
	defer r.spillMu.Unlock()

	type flushBatch struct {
		key ringKey
		evs []storedEvent
	}
	r.mu.Lock()
	var batches []flushBatch
	for key, ring := range r.rings {
		flushedID := r.flushed[key]
		var toSpill []storedEvent
		for _, se := range ring {
			if se.id > flushedID {
				toSpill = append(toSpill, se)
			}
		}
		if len(toSpill) > 0 {
			batches = append(batches, flushBatch{key: key, evs: toSpill})
		}
	}
	r.mu.Unlock()

	for _, b := range batches {
		seg, err := r.writeSegment(b.key, b.evs)
		if err != nil {
			return err
		}
		r.mu.Lock()
		r.segs[b.key] = append(r.segs[b.key], seg)
		if lastID := b.evs[len(b.evs)-1].id; lastID > r.flushed[b.key] {
			r.flushed[b.key] = lastID
		}
		r.mu.Unlock()
	}
	return nil
}

func (r *Recorder) noteRestart(source, collector string, streams []StreamDef, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.restarts = append(r.restarts, collectorRestart{source: source, collector: collector,
		streams: append([]StreamDef(nil), streams...), at: at})
}

// NoteSkew records a source's device→host clock skew for envspec.Quality.
func (r *Recorder) NoteSkew(source string, skew time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.skew[source] = skew
}

// Range returns recorded events matching sel in [from,to] in time order,
// merging spill segments and the in-memory ring.
func (r *Recorder) Range(sel envspec.Selector, from, to time.Time) iter.Seq2[envspec.SignalEvent, error] {
	return func(yield func(envspec.SignalEvent, error) bool) {
		evs, _, err := r.collect(sel, from, to)
		if err != nil {
			yield(envspec.SignalEvent{}, err)
			return
		}
		for _, ev := range evs {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// Query is Range collected into a slice with its envspec.Quality.
func (r *Recorder) Query(sel envspec.Selector, from, to time.Time) ([]envspec.SignalEvent, envspec.Quality, error) {
	return r.collect(sel, from, to)
}

func (r *Recorder) collect(sel envspec.Selector, from, to time.Time) ([]envspec.SignalEvent, envspec.Quality, error) {
	cs, err := compileSelector(sel)
	if err != nil {
		return nil, envspec.Quality{}, err
	}
	r.mu.Lock()
	var keys []ringKey
	seen := map[ringKey]bool{}
	for k := range r.rings {
		seen[k] = true
	}
	for k := range r.inflight {
		seen[k] = true
	}
	for k := range r.segs {
		seen[k] = true
	}
	for k := range r.gaps {
		seen[k] = true
	}
	for k := range seen {
		if cs.streamMatches(k.stream) && (len(sel.Sources) == 0 || globAny(sel.Sources, k.source)) {
			keys = append(keys, k)
		}
	}
	rings := make(map[ringKey][]storedEvent, len(keys))
	inflight := make(map[ringKey][]storedEvent, len(keys))
	segs := make(map[ringKey][]segment, len(keys))
	flushed := make(map[ringKey]uint64, len(keys))
	var q envspec.Quality
	for _, k := range keys {
		flushed[k] = r.flushed[k]
		rings[k] = append([]storedEvent(nil), r.rings[k]...)
		if m := r.inflight[k]; len(m) > 0 {
			bids := make([]uint64, 0, len(m))
			for bid := range m {
				bids = append(bids, bid)
			}
			sort.Slice(bids, func(i, j int) bool { return bids[i] < bids[j] })
			for _, bid := range bids {
				inflight[k] = append(inflight[k], m[bid]...)
			}
		}
		segs[k] = append([]segment(nil), r.segs[k]...)
		for _, g := range r.gaps[k] {
			if g.Collector != "" && len(sel.Collectors) > 0 && !globAny(sel.Collectors, g.Collector) {
				continue
			}
			if (from.IsZero() || g.To.IsZero() || !g.To.Before(from)) && (to.IsZero() || g.From.IsZero() || !g.From.After(to)) {
				q.Gaps = append(q.Gaps, g)
				q.Dropped += g.Dropped
				if g.Reason == "seq-gap" && g.ToSeq >= g.FromSeq {
					q.SeqGaps += g.ToSeq - g.FromSeq + 1
				}
			}
		}
		if s := r.skew[k.source]; s != 0 {
			q.ClockSkew = s
		}
	}
	for _, restart := range r.restarts {
		if (!from.IsZero() && restart.at.Before(from)) || (!to.IsZero() && restart.at.After(to)) ||
			(len(sel.Sources) > 0 && !globAny(sel.Sources, restart.source)) ||
			(len(sel.Collectors) > 0 && !globAny(sel.Collectors, restart.collector)) {
			continue
		}
		for _, stream := range restart.streams {
			if cs.streamMatches(stream.Name) {
				q.Restarts++
				break
			}
		}
	}
	r.mu.Unlock()

	dedupe := map[string]bool{}
	var out []envspec.SignalEvent
	add := func(ev envspec.SignalEvent, secret bool) {
		if !from.IsZero() && ev.Time.Before(from) {
			return
		}
		if !to.IsZero() && ev.Time.After(to) {
			return
		}
		if ev.Collector != "" {
			id := fmt.Sprintf("%s/%d/%d", ev.Collector, ev.Seq, ev.Time.UnixNano())
			if dedupe[id] {
				return
			}
			dedupe[id] = true
		}
		if !cs.match(ev) {
			return
		}
		if secret {
			q.ContainsSecret = true
		}
		out = append(out, ev)
	}
	for _, k := range keys {
		flushedID := flushed[k]
		for _, seg := range segs[k] {
			if !to.IsZero() && seg.from.After(to) || !from.IsZero() && seg.to.Before(from) {
				continue
			}
			evs, err := readSegment(seg.path)
			if err != nil {
				return nil, q, err
			}
			for _, item := range evs {
				add(item.ev, item.containsSecret)
			}
		}
		for _, se := range inflight[k] {
			if se.id <= flushedID {
				continue
			}
			add(se.ev, se.containsSecret)
		}
		for _, se := range rings[k] {
			if se.id <= flushedID {
				continue
			}
			add(se.ev, se.containsSecret)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	q.Received = uint64(len(out))
	return out, q, nil
}

func readSegment(path string) ([]storedEvent, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := zstd.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	data, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	var out []storedEvent
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		ev, secret, err := unmarshalWire(line)
		if err != nil {
			continue
		}
		out = append(out, storedEvent{ev: ev, raw: append(json.RawMessage(nil), line...), containsSecret: secret})
	}
	return out, nil
}

// Latest returns the newest recorded time for a source (zero if none).
func (r *Recorder) Latest(source string) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	var latest time.Time
	for k, ring := range r.rings {
		if k.source == source && len(ring) > 0 && ring[len(ring)-1].ev.Time.After(latest) {
			latest = ring[len(ring)-1].ev.Time
		}
	}
	for k, batches := range r.inflight {
		if k.source != source {
			continue
		}
		for _, batch := range batches {
			for _, se := range batch {
				if se.ev.Time.After(latest) {
					latest = se.ev.Time
				}
			}
		}
	}
	for k, segs := range r.segs {
		if k.source != source {
			continue
		}
		for _, seg := range segs {
			if seg.to.After(latest) {
				latest = seg.to
			}
		}
	}
	return latest
}

// Stats lists retention per (source, stream), sorted by source then
// stream. It reads only the in-memory index: no segment is opened.
func (r *Recorder) Stats() []envspec.StreamStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[ringKey]bool{}
	for k := range r.rings {
		seen[k] = true
	}
	for k := range r.inflight {
		seen[k] = true
	}
	for k := range r.segs {
		seen[k] = true
	}
	out := make([]envspec.StreamStats, 0, len(seen))
	for k := range seen {
		st := envspec.StreamStats{Source: k.source, Stream: k.stream, RingBytes: r.bytes[k], Gaps: len(r.gaps[k])}
		widen := func(from, to time.Time) {
			if !from.IsZero() && (st.Oldest.IsZero() || from.Before(st.Oldest)) {
				st.Oldest = from
			}
			if to.After(st.Newest) {
				st.Newest = to
			}
		}
		for _, seg := range r.segs[k] {
			st.Segments++
			st.SpilledEvents += seg.count
			widen(seg.from, seg.to)
		}
		for _, batch := range r.inflight[k] {
			for _, se := range batch {
				widen(se.ev.Time, se.ev.Time)
			}
		}
		if ring := r.rings[k]; len(ring) > 0 {
			st.RingEvents = len(ring)
			widen(ring[0].ev.Time, ring[len(ring)-1].ev.Time)
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Stream < out[j].Stream
	})
	return out
}

// Tail returns up to n of the newest events matching sel, newest
// first. It reads only the in-memory rings (the last RingWindow), so
// it is cheap enough for status views; Query covers spilled history.
func (r *Recorder) Tail(sel envspec.Selector, n int) []envspec.SignalEvent {
	if n <= 0 {
		return nil
	}
	cs, err := compileSelector(sel)
	if err != nil {
		return nil
	}
	r.mu.Lock()
	var cand []storedEvent
	for k, ring := range r.rings {
		if !cs.streamMatches(k.stream) || len(sel.Sources) > 0 && !globAny(sel.Sources, k.source) {
			continue
		}
		// Each ring is time-ordered, so only its last n can make the cut.
		kept := 0
		for i := len(ring) - 1; i >= 0 && kept < n; i-- {
			if cs.match(ring[i].ev) {
				cand = append(cand, ring[i])
				kept++
			}
		}
	}
	r.mu.Unlock()
	sort.SliceStable(cand, func(i, j int) bool { return cand[i].ev.Time.After(cand[j].ev.Time) })
	if len(cand) > n {
		cand = cand[:n]
	}
	out := make([]envspec.SignalEvent, 0, len(cand))
	for _, se := range cand {
		out = append(out, se.ev)
	}
	return out
}
