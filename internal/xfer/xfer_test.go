package xfer_test

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/craggy-io/environment-services/envspec"
	"github.com/craggy-io/environment-services/internal/xfer"
)

func TestTarRoundTrip(t *testing.T) {
	ctx := context.Background()
	files := map[string][]byte{
		"a.txt":         []byte("hello"),
		"dir/b.bin":     bytes.Repeat([]byte{1, 2, 3}, 1000),
		"dir/deep/c.md": []byte("# title\n"),
		"empty":         {},
	}
	var buf bytes.Buffer
	st, err := xfer.WriteTar(ctx, envspec.MemSource(files), &buf, xfer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Files != int64(len(files)) {
		t.Fatalf("files = %d", st.Files)
	}
	sink := envspec.NewMemSink()
	st2, err := xfer.ReadTar(ctx, &buf, sink, xfer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if st2.Files != st.Files || st2.Bytes != st.Bytes {
		t.Fatalf("stats mismatch: %+v vs %+v", st, st2)
	}
	for name, content := range files {
		if !bytes.Equal(sink.Files[name], content) {
			t.Fatalf("%s round-trip mismatch", name)
		}
	}
}

func TestTarSymlinkAndModes(t *testing.T) {
	ctx := context.Background()
	src := symlinkSource{}
	var buf bytes.Buffer
	if _, err := xfer.WriteTar(ctx, src, &buf, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	sink := envspec.NewMemSink()
	if _, err := xfer.ReadTar(ctx, &buf, sink, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	if string(sink.Files["link"]) != "target/path" {
		t.Fatalf("symlink target = %q", sink.Files["link"])
	}
	if sink.Modes["link"] != 0o120000 {
		t.Fatalf("symlink mode = %o", sink.Modes["link"])
	}
	if sink.Modes["run.sh"]&0o111 == 0 {
		t.Fatalf("executable bit lost: %o", sink.Modes["run.sh"])
	}
}

type symlinkSource struct{}

func (symlinkSource) Entries(ctx context.Context) iter.Seq2[envspec.Entry, error] {
	return func(yield func(envspec.Entry, error) bool) {
		yield(envspec.Entry{Path: "link", Mode: 0o120000, Size: 11}, nil)
		yield(envspec.Entry{Path: "run.sh", Mode: 0o100755, Size: 4}, nil)
	}
}

func (symlinkSource) Open(ctx context.Context, e envspec.Entry) (io.ReadCloser, error) {
	if e.Path == "link" {
		return io.NopCloser(strings.NewReader("target/path")), nil
	}
	return io.NopCloser(strings.NewReader("echo")), nil
}

func TestManifestAndDiff(t *testing.T) {
	ctx := context.Background()
	srcEarly := envspec.MemSource(map[string][]byte{"a": []byte("1"), "b": []byte("22"), "c": []byte("333")})
	man, err := xfer.Manifest(ctx, srcEarly)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range man {
		if e.Digest == "" || !strings.HasPrefix(e.Digest, "sha256:") {
			t.Fatalf("entry %s missing digest", e.Path)
		}
	}
	dst := envspec.MemSource(map[string][]byte{"a": []byte("1"), "b": []byte("CHANGED"), "d": []byte("extra")})
	dstMan, _ := xfer.Manifest(ctx, dst)
	send, del := xfer.Diff(man, dstMan, true)
	var sendPaths []string
	for _, e := range send {
		sendPaths = append(sendPaths, e.Path)
	}
	if strings.Join(sendPaths, ",") != "b,c" {
		t.Fatalf("send = %v, want [b c]", sendPaths)
	}
	if len(del) != 1 || del[0] != "d" {
		t.Fatalf("del = %v", del)
	}
	if _, del2 := xfer.Diff(man, dstMan, false); len(del2) != 0 {
		t.Fatalf("no-mirror del = %v", del2)
	}
}

func TestDirSourceSinkAndDigestSink(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "x.txt"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "y.txt"), []byte("more"), 0o644); err != nil {
		t.Fatal(err)
	}
	dstDir := filepath.Join(t.TempDir(), "out")
	var buf bytes.Buffer
	if _, err := xfer.WriteTar(ctx, xfer.DirSource(srcDir), &buf, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := xfer.ReadTar(ctx, &buf, xfer.DirSink(dstDir), xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dstDir, "sub", "y.txt"))
	if err != nil || string(b) != "more" {
		t.Fatalf("round trip file: %q %v", b, err)
	}
	// LocalManifest digests match Manifest of the same dir.
	lm, err := xfer.LocalManifest(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	gm, err := xfer.Manifest(ctx, xfer.DirSource(srcDir))
	if err != nil {
		t.Fatal(err)
	}
	byDigestLocal, byDigestGen := map[string]string{}, map[string]string{}
	for _, e := range lm {
		byDigestLocal[e.Path] = e.Digest
	}
	for _, e := range gm {
		byDigestGen[e.Path] = e.Digest
	}
	for p, d := range byDigestGen {
		if byDigestLocal[p] != d {
			t.Fatalf("digest mismatch for %s: %s vs %s", p, byDigestLocal[p], d)
		}
	}
}

// Benchmark-sized tree transfer through tar (scaled: the gate's full
// 80k run lives in BenchmarkXfer80k; this asserts correctness at 2k files).
func TestTarManyFiles(t *testing.T) {
	ctx := context.Background()
	files := map[string][]byte{}
	for i := 0; i < 2000; i++ {
		files[fmt.Sprintf("pkg%04d/file%04d.txt", i/100, i)] = []byte(fmt.Sprintf("content-%d", i))
	}
	var buf bytes.Buffer
	st, err := xfer.WriteTar(ctx, envspec.MemSource(files), &buf, xfer.Options{})
	if err != nil || st.Files != 2000 {
		t.Fatalf("write: %+v %v", st, err)
	}
	sink := envspec.NewMemSink()
	st, err = xfer.ReadTar(ctx, &buf, sink, xfer.Options{})
	if err != nil || st.Files != 2000 || len(sink.Files) != 2000 {
		t.Fatalf("read: %+v %v got %d", st, err, len(sink.Files))
	}
}

func TestReadTarSpoolCleansTempFiles(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	t.Setenv("TMP", tmpDir)
	t.Setenv("TEMP", tmpDir)
	t.Setenv("TMPDIR", tmpDir)

	big := bytes.Repeat([]byte("A"), (1<<20)+1024)
	var buf bytes.Buffer
	if _, err := xfer.WriteTar(ctx, envspec.MemSource(map[string][]byte{"big.bin": big}), &buf, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	sink := envspec.NewMemSink()
	if _, err := xfer.ReadTar(ctx, &buf, sink, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sink.Files["big.bin"], big) {
		t.Fatalf("big.bin content mismatch")
	}
	left, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("leaked temp files: %v", left)
	}
}

func TestChainedRelativeSymlinkEscapeBlocked(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, hdr := range []*tar.Header{
		{Name: "a/b", Typeflag: tar.TypeSymlink, Linkname: "..", Mode: 0o777},
		{Name: "a/b/escape", Typeflag: tar.TypeSymlink, Linkname: "..", Mode: 0o777},
	} {
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	sink := envspec.NewMemSink()
	st, err := xfer.ReadTar(ctx, bytes.NewReader(buf.Bytes()), sink, xfer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if st.Skipped != 1 {
		t.Fatalf("expected chained escape symlink to be skipped, stats=%+v", st)
	}
	if _, ok := sink.Files["a/b/escape"]; ok {
		t.Fatal("chained escape symlink reached sink")
	}

	// Direct DirSink check when OS supports symlinks.
	dir := filepath.Join(t.TempDir(), "sink")
	ds := xfer.DirSink(dir)
	if err := ds.Add("a/b", 0o120000, strings.NewReader("..")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable on this Windows host: %v", err)
		}
		t.Fatal(err)
	}
	if err := ds.Add("a/b/escape", 0o120000, strings.NewReader("..")); err == nil {
		t.Fatal("DirSink accepted chained relative symlink escape")
	}
}

func TestDirSourceSingleFileAndLocalManifestCollision(t *testing.T) {
	ctx := context.Background()
	// Single-file DirSource.
	single := filepath.Join(t.TempDir(), "solo.txt")
	if err := os.WriteFile(single, []byte("solo-data"), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := xfer.WriteTar(ctx, xfer.DirSource(single), &buf, xfer.Options{}); err != nil {
		t.Fatalf("WriteTar single file DirSource: %v", err)
	}
	sink := envspec.NewMemSink()
	if _, err := xfer.ReadTar(ctx, &buf, sink, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	if string(sink.Files["solo.txt"]) != "solo-data" {
		t.Fatalf("solo.txt = %q", sink.Files["solo.txt"])
	}

	// Directory containing a single file with the same name as the directory.
	sameDir := filepath.Join(t.TempDir(), "dup")
	if err := os.MkdirAll(sameDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sameDir, "dup"), []byte("inner"), 0o644); err != nil {
		t.Fatal(err)
	}
	man, err := xfer.LocalManifest(sameDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(man) != 1 || man[0].Path != "dup" || man[0].Size != 5 || man[0].Digest == "" {
		t.Fatalf("LocalManifest same-name dir = %+v", man)
	}

	// Slash-sorted order check: "a-b/x" vs "a/x" ('-' < '/' in ASCII, whereas '-' < '\' too,
	// test "a/x" vs "a_b/x": '/' (47) < '_' (95), while on Windows '\' (92) < '_' (95)
	// and '.' (46) < '/' (47) vs '.' (46) < '\' (92), and "a/z" vs "a.b/x": '.' < '/'!
	// Specifically "a.b" vs "a/x" -> '.' (46) < '/' (47), "a-b" < "a/x" < "a0/x").
	sortDir := t.TempDir()
	for _, rel := range []string{"a_b/f", "a/f", "a-b/f"} {
		full := filepath.Join(sortDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	man2, err := xfer.LocalManifest(sortDir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(man2); i++ {
		if man2[i-1].Path >= man2[i].Path {
			t.Fatalf("LocalManifest not slash-sorted: %+v", man2)
		}
	}
}

func TestSingleFileSourceModeAndExtraFiles(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	if _, err := xfer.WriteTar(ctx, xfer.SingleFileSourceMode("secret.key", []byte("top"), 0o100400), &buf, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	sink := envspec.NewMemSink()
	if _, err := xfer.ReadTar(ctx, &buf, sink, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	if sink.Modes["secret.key"] != 0o100400 || string(sink.Files["secret.key"]) != "top" {
		t.Fatalf("mode=%o content=%q", sink.Modes["secret.key"], sink.Files["secret.key"])
	}

	// WriteTarSubset with ExtraFiles writes a single valid tar stream including .craggy-delete.
	buf.Reset()
	src := envspec.MemSource(map[string][]byte{"keep.txt": []byte("k"), "skip.txt": []byte("s")})
	opts := xfer.Options{ExtraFiles: map[string][]byte{xfer.DeleteListName: []byte("old.txt\n")}}
	if _, err := xfer.WriteTarSubset(ctx, src, map[string]bool{"keep.txt": true}, &buf, opts); err != nil {
		t.Fatal(err)
	}
	sink2 := envspec.NewMemSink()
	if _, err := xfer.ReadTar(ctx, &buf, sink2, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	if string(sink2.Files["keep.txt"]) != "k" || string(sink2.Files[xfer.DeleteListName]) != "old.txt\n" {
		t.Fatalf("extra files tar: %+v", sink2.Files)
	}
	if _, skipped := sink2.Files["skip.txt"]; skipped {
		t.Fatal("subset included non-selected file")
	}
}

func TestCleanTarNameAndMaxBytes(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	entries := []struct {
		name string
		body string
	}{
		{"a//b/./c.txt", "ok"},
		{"./dir/sub/d.txt", "clean"},
		{"C:evil.txt", "bad"},
		{"/C:/also-evil.txt", "bad"},
		{"../escape.txt", "bad"},
	}
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	sink := envspec.NewMemSink()
	if _, err := xfer.ReadTar(ctx, &buf, sink, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	if string(sink.Files["a/b/c.txt"]) != "ok" || string(sink.Files["dir/sub/d.txt"]) != "clean" {
		t.Fatalf("cleaned files = %v", sink.Files)
	}
	for name := range sink.Files {
		if strings.Contains(name, "evil") || strings.Contains(name, "escape") {
			t.Fatalf("unsafe name reached sink: %q", name)
		}
	}

	// MaxBytes bound enforcement.
	var bigBuf bytes.Buffer
	if _, err := xfer.WriteTar(ctx, envspec.MemSource(map[string][]byte{"a": bytes.Repeat([]byte("x"), 200)}), &bigBuf, xfer.Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := xfer.ReadTar(ctx, &bigBuf, envspec.NewMemSink(), xfer.Options{MaxBytes: 100}); err == nil {
		t.Fatal("expected MaxBytes error")
	}
}
