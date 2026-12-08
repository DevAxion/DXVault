package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The parallel read-ahead must produce exactly the same tar as a one-worker run:
// same order, same headers, same content, for small, large, unchanged and empty files.
func TestStreamFileShareParallelMatchesSequential(t *testing.T) {
	root := t.TempDir()
	big := bytes.Repeat([]byte("0123456789abcdef"), (smallFileMax/16)*3+7) // > smallFileMax
	for i := 0; i < 300; i++ {
		d := filepath.Join(root, fmt.Sprintf("d%02d", i%7))
		_ = os.MkdirAll(d, 0o755)
		content := bytes.Repeat([]byte{byte(i)}, i*37)
		if i%50 == 0 {
			content = big
		}
		if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("f%03d.bin", i)), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// One file is known (unchanged) and must come out header-only.
	known := map[string]KnownFile{}
	st, _ := os.Stat(filepath.Join(root, "d01", "f001.bin"))
	known["d01/f001.bin"] = KnownFile{Size: st.Size(), MTimeNs: st.ModTime().UnixNano()}

	run := func(workers int) []byte {
		var buf bytes.Buffer
		if err := StreamFileShare(nil, root, FileShareStreamOptions{Known: known, Workers: workers}, &buf); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	seq, par := run(1), run(16)
	if !bytes.Equal(seq, par) {
		t.Fatal("parallel tar differs from sequential tar")
	}

	tr := tar.NewReader(bytes.NewReader(par))
	files, same, bigSeen := 0, 0, 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		files++
		if h.PAXRecords[PaxSame] == "1" {
			same++
			continue
		}
		data, _ := io.ReadAll(tr)
		if int64(len(data)) != h.Size {
			t.Fatalf("%s: %d bytes, header %d", h.Name, len(data), h.Size)
		}
		if len(data) == len(big) {
			if !bytes.Equal(data, big) {
				t.Fatalf("%s: large file corrupted", h.Name)
			}
			bigSeen++
		}
	}
	if files != 300 || same != 1 || bigSeen != 6 {
		t.Fatalf("files=%d same=%d big=%d", files, same, bigSeen)
	}
}

type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n -= len(p); f.n < 0 {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

// A writer error or a cancel must stop the walker and all workers (no hang, no leak).
func TestStreamFileShareStopsOnErrorAndCancel(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 500; i++ {
		_ = os.WriteFile(filepath.Join(root, fmt.Sprintf("f%03d", i)), bytes.Repeat([]byte("x"), 4096), 0o644)
	}
	if err := StreamFileShare(nil, root, FileShareStreamOptions{}, &failAfter{n: 50_000}); err == nil {
		t.Fatal("expected write error")
	}
	ctrl := NewController(context.Background())
	ctrl.Cancel()
	if err := StreamFileShare(ctrl, root, FileShareStreamOptions{}, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancel, got %v", err)
	}
}
