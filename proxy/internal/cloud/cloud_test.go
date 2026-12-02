package cloud

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func TestLocalCopySyncIncrementalAndPull(t *testing.T) {
	srcRepo := filepath.Join(t.TempDir(), "src-repo")
	copyDir := filepath.Join(t.TempDir(), "copy-dest")
	pullDir := filepath.Join(t.TempDir(), "pulled-repo")

	r, err := repo.Init(srcRepo, "CloudTest!123")
	if err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)
	s, _ := r.BeginBackup("vm-cloud", "vm-99", "10.0.0.1", "snap-1")
	if _, err := s.WriteDisk(2000, "Hard disk 1", "[ds] vm/vm.vmdk", int64(len(payload)), bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	man, _, err := s.Commit()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()

	cfg := Config{Provider: ProviderLocalCopy, DestPath: copyDir}

	// Sync #1 uploads everything.
	st1, err := SyncRepo(context.Background(), srcRepo, cfg)
	if err != nil {
		t.Fatalf("SyncRepo #1 failed: %v", err)
	}
	if st1.FilesUploaded < 4 || st1.BytesUploaded == 0 {
		t.Fatalf("unexpected sync1 stats: %+v", st1)
	}

	// Sync #2 skips immutable packs and manifests.
	st2, err := SyncRepo(context.Background(), srcRepo, cfg)
	if err != nil {
		t.Fatalf("SyncRepo #2 failed: %v", err)
	}
	if st2.FilesSkipped < 2 {
		t.Fatalf("expected immutable pack/manifest skipped on sync2, got %+v", st2)
	}

	// Disaster recovery pull to brand-new folder and restore disk!
	if _, err := PullRepo(context.Background(), pullDir, cfg); err != nil {
		t.Fatalf("PullRepo failed: %v", err)
	}
	r2, err := repo.Open(pullDir, "CloudTest!123")
	if err != nil {
		t.Fatalf("open pulled repo failed: %v", err)
	}
	defer r2.Close()

	var restored bytes.Buffer
	if _, err := r2.RestoreDisk(man.BackupID, 0, &restored); err != nil {
		t.Fatalf("restore from pulled repo failed: %v", err)
	}
	if !bytes.Equal(restored.Bytes(), payload) {
		t.Fatal("restored payload mismatch after cloud pull")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestS3SigV4MockSync(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			var sb strings.Builder
			sb.WriteString(`<ListBucketResult><IsTruncated>false</IsTruncated>`)
			for k, v := range objects {
				sb.WriteString(fmt.Sprintf(`<Contents><Key>%s</Key><Size>%d</Size></Contents>`, k, len(v)))
			}
			sb.WriteString(`</ListBucketResult>`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(sb.String()))
			return
		}

		key := strings.TrimPrefix(r.URL.Path, "/mybucket/")
		if r.Method == http.MethodPut {
			data, _ := io.ReadAll(r.Body)
			objects[key] = data
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodGet {
			data, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})

	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			return rr.Result(), nil
		}),
	}

	srcRepo := filepath.Join(t.TempDir(), "s3repo")
	r, err := repo.Init(srcRepo, "S3Pass!123")
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()

	cfg := Config{
		Provider:       ProviderS3,
		Endpoint:       "http://s3.local:9000",
		Bucket:         "mybucket",
		Prefix:         "dxvault",
		Region:         "us-east-1",
		AccessKey:      "AKIAEXAMPLE",
		SecretKey:      "SECRETKEY",
		ForcePathStyle: true,
		ObjectLockMode: "COMPLIANCE",
		ObjectLockDays: 14,
		HTTPClient:     client,
	}
	st, err := SyncRepo(context.Background(), srcRepo, cfg)
	if err != nil {
		t.Fatalf("S3 SyncRepo failed: %v", err)
	}
	if st.FilesUploaded != 2 { // repo.json + chunks.idx
		t.Fatalf("expected 2 uploaded files, got %+v", st)
	}
	if _, ok := objects["dxvault/repo.json"]; !ok {
		t.Fatalf("missing dxvault/repo.json in mock S3 bucket: %v", len(objects))
	}
	_ = os.RemoveAll(srcRepo)
}

func TestS3ObjectLockHeaders(t *testing.T) {
	var gotMode, gotUntil, gotMD5, gotAuth string
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rr := httptest.NewRecorder()
			if req.Method == http.MethodGet {
				rr.WriteHeader(http.StatusOK)
				_, _ = rr.WriteString(`<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`)
				return rr.Result(), nil
			}
			gotMode = req.Header.Get("x-amz-object-lock-mode")
			gotUntil = req.Header.Get("x-amz-object-lock-retain-until-date")
			gotMD5 = req.Header.Get("Content-MD5")
			gotAuth = req.Header.Get("Authorization")
			rr.WriteHeader(http.StatusOK)
			return rr.Result(), nil
		}),
	}
	srcRepo := filepath.Join(t.TempDir(), "s3lockrepo")
	r, err := repo.Init(srcRepo, "S3Lock!123")
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	_, err = SyncRepo(context.Background(), srcRepo, Config{
		Provider:       ProviderS3,
		Endpoint:       "http://s3.local:9000",
		Bucket:         "worm",
		AccessKey:      "AKIA",
		SecretKey:      "SEC",
		ObjectLockMode: "GOVERNANCE",
		ObjectLockDays: 30,
		HTTPClient:     client,
	})
	if err != nil {
		t.Fatalf("SyncRepo object lock failed: %v", err)
	}
	if gotMode != "GOVERNANCE" || gotUntil == "" || gotMD5 == "" {
		t.Fatalf("missing object lock headers: mode=%q until=%q md5=%q", gotMode, gotUntil, gotMD5)
	}
	if !strings.Contains(gotAuth, "x-amz-object-lock-mode") || !strings.Contains(gotAuth, "content-md5") {
		t.Fatalf("expected object-lock headers inside SigV4 SignedHeaders: %s", gotAuth)
	}
}
