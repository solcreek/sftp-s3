package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
	"github.com/pkg/sftp"
)

// TestMultipartCopyRenameConformance runs against both the in-memory store and
// real S3-compatible conformance targets using valid >= 5 MiB parts.
func TestMultipartCopyRenameConformance(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.copyThreshold = 5 << 20
		c.copyPartSize = 5 << 20
	})
	c := e.sftp("alice")

	payload := make([]byte, 6<<20)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	const (
		srcPath = "sub/a+b%20報告.html.filepart"
		dstPath = "sub/a+b%20報告.html"
		endPath = "sub/a+b%20報告.renamed.unknownext"
	)
	ctx := context.Background()
	_, err := e.s3.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      &e.bucket,
		Key:         aws.String(e.base + "alice/" + srcPath),
		Body:        bytes.NewReader(payload),
		ContentType: aws.String("application/octet-stream"),
		Metadata:    map[string]string{"owner": "alice"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := c.Rename("/"+srcPath, "/"+dstPath); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	got, ok := e.object("alice/" + dstPath)
	if !ok || !bytes.Equal(got, payload) {
		t.Fatalf("renamed object mismatch: ok=%v len=%d want=%d", ok, len(got), len(payload))
	}
	if _, ok := e.object("alice/" + srcPath); ok {
		t.Fatal("source .filepart key still exists after Rename")
	}
	head, err := e.s3.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &e.bucket,
		Key:    aws.String(e.base + "alice/" + dstPath),
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := contentType(dstPath); aws.ToString(head.ContentType) != want {
		t.Errorf("Content-Type = %q, want %q", aws.ToString(head.ContentType), want)
	}
	if head.Metadata["owner"] != "alice" {
		t.Errorf("metadata = %v, want owner=alice", head.Metadata)
	}

	// PosixRename onto an unknown extension preserves Content-Type and metadata.
	if err := c.PosixRename("/"+dstPath, "/"+endPath); err != nil {
		t.Fatalf("PosixRename: %v", err)
	}
	got2, ok := e.object("alice/" + endPath)
	if !ok || !bytes.Equal(got2, payload) {
		t.Fatalf("PosixRename object mismatch: ok=%v len=%d want=%d", ok, len(got2), len(payload))
	}
	if _, ok := e.object("alice/" + dstPath); ok {
		t.Fatal("intermediate key still exists after PosixRename")
	}
	head2, err := e.s3.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &e.bucket,
		Key:    aws.String(e.base + "alice/" + endPath),
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := contentType(dstPath); aws.ToString(head2.ContentType) != want {
		t.Errorf("unknown ext Content-Type = %q, want %q", aws.ToString(head2.ContentType), want)
	}
	if !maps.Equal(head2.Metadata, map[string]string{"owner": "alice"}) {
		t.Errorf("unknown ext metadata = %v", head2.Metadata)
	}
}

func TestMultipartCopyRenameBoundaries(t *testing.T) {
	// Verify default thresholds and part-size scaling up to 1 TiB (<= 10,000 parts).
	u := &userFS{}
	if u.maxCopySize() != maxCopyObjectSize {
		t.Fatalf("default maxCopySize = %d, want %d", u.maxCopySize(), maxCopyObjectSize)
	}
	if got := u.copyPartSizeFor(10 << 30); got != defaultCopyPart {
		t.Fatalf("default copyPartSize = %d, want %d", got, defaultCopyPart)
	}
	uLarge := &userFS{partSize: 128 << 20}
	if got := uLarge.copyPartSizeFor(10 << 30); got != 128<<20 {
		t.Fatalf("large partSize copyPartSize = %d, want %d", got, 128<<20)
	}
	const oneTiB = int64(1) << 40
	scaled := u.copyPartSizeFor(oneTiB)
	if parts := (oneTiB + scaled - 1) / scaled; parts > maxMultipartParts {
		t.Fatalf("1 TiB produced %d parts > %d", parts, maxMultipartParts)
	}

	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()

	var (
		mu         sync.Mutex
		copyRanges []string
		singleCopy atomic.Int32
		mpuCreate  atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isUploadPartCopy(r) {
			mu.Lock()
			copyRanges = append(copyRanges, r.Header.Get("X-Amz-Copy-Source-Range"))
			mu.Unlock()
			serveUploadPartCopy(w, r, backend, handler)
			return
		}
		if r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "" {
			singleCopy.Add(1)
		}
		if r.Method == http.MethodPost && r.URL.Query().Has("uploads") {
			mpuCreate.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(c *Config) {
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
		c.copyThreshold = 100
		c.copyPartSize = 40
	})
	c := e.sftp("alice")

	// 1. Exact threshold (100 bytes) uses single CopyObject, no multipart calls.
	atLimit := bytes.Repeat([]byte("a"), 100)
	e.put("alice/at.bin", atLimit)
	if err := c.Rename("/at.bin", "/at-dst.bin"); err != nil {
		t.Fatal(err)
	}
	if singleCopy.Load() != 1 || mpuCreate.Load() != 0 {
		t.Fatalf("at threshold: single=%d mpu=%d, want 1, 0", singleCopy.Load(), mpuCreate.Load())
	}
	if got, ok := e.object("alice/at-dst.bin"); !ok || !bytes.Equal(got, atLimit) {
		t.Fatalf("single copy mismatch")
	}

	// 2. One byte over threshold (101 bytes) with 40-byte parts -> 3 exact ranges.
	over := make([]byte, 101)
	for i := range over {
		over[i] = byte(i)
	}
	e.put("alice/over.bin", over)
	if err := c.Rename("/over.bin", "/over-dst.bin"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotRanges := slices.Clone(copyRanges)
	copyRanges = nil
	mu.Unlock()
	slices.Sort(gotRanges)
	wantRanges := []string{"bytes=0-39", "bytes=40-79", "bytes=80-100"}
	if !slices.Equal(gotRanges, wantRanges) {
		t.Fatalf("part ranges = %v, want %v", gotRanges, wantRanges)
	}
	if got, ok := e.object("alice/over-dst.bin"); !ok || !bytes.Equal(got, over) {
		t.Fatalf("multipart copy 101-byte mismatch")
	}

	// 3. Exact multiple of copyPartSize (120 bytes) -> 3 equal parts.
	exact := bytes.Repeat([]byte("z"), 120)
	e.put("alice/exact.bin", exact)
	if err := c.Rename("/exact.bin", "/exact-dst.bin"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotExact := slices.Clone(copyRanges)
	mu.Unlock()
	slices.Sort(gotExact)
	wantExact := []string{"bytes=0-39", "bytes=40-79", "bytes=80-119"}
	if !slices.Equal(gotExact, wantExact) {
		t.Fatalf("exact multiple ranges = %v, want %v", gotExact, wantExact)
	}
	if got, ok := e.object("alice/exact-dst.bin"); !ok || !bytes.Equal(got, exact) {
		t.Fatalf("multipart copy 120-byte mismatch")
	}
}

func TestMultipartCopyRenameErrorsAbortAndKeepSource(t *testing.T) {
	setup := func(t *testing.T, hook func(http.ResponseWriter, *http.Request) bool) (*env, *sftp.Client, *atomic.Int32) {
		t.Helper()
		backend := s3mem.New()
		if err := backend.CreateBucket(testBucket); err != nil {
			t.Fatal(err)
		}
		handler := gofakes3.New(backend).Server()
		var aborts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") != "" {
				aborts.Add(1)
			}
			if hook != nil && hook(w, r) {
				return
			}
			if isUploadPartCopy(r) {
				serveUploadPartCopy(w, r, backend, handler)
				return
			}
			handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)

		e := newEnv(t, func(c *Config) {
			c.Client = testS3Client(srv.URL)
			c.Bucket = testBucket
			c.Prefix = ""
			c.copyThreshold = 10
			c.copyPartSize = 10
		})
		e.put("alice/src.bin", bytes.Repeat([]byte("s"), 25))
		c := e.sftp("alice")
		return e, c, &aborts
	}

	assertSourceIntact := func(t *testing.T, e *env) {
		t.Helper()
		if got, ok := e.object("alice/src.bin"); !ok || len(got) != 25 {
			t.Fatalf("source damaged after error: ok=%v len=%d", ok, len(got))
		}
		if _, ok := e.object("alice/dst.bin"); ok {
			t.Fatal("destination appeared despite failed multipart copy")
		}
	}

	t.Run("missing_source_etag_rejected", func(t *testing.T) {
		var created atomic.Int32
		e, c, aborts := setup(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodHead {
				w.Header().Set("Content-Length", "25")
				w.WriteHeader(http.StatusOK)
				return true
			}
			if r.Method == http.MethodPost && r.URL.Query().Has("uploads") {
				created.Add(1)
			}
			return false
		})
		if err := c.Rename("/src.bin", "/dst.bin"); err == nil {
			t.Fatal("Rename succeeded despite missing source ETag")
		}
		if created.Load() != 0 {
			t.Fatalf("CreateMultipartUpload calls = %d, want 0", created.Load())
		}
		if aborts.Load() != 0 {
			t.Fatalf("AbortMultipartUpload calls = %d, want 0", aborts.Load())
		}
		assertSourceIntact(t, e)
	})

	t.Run("create_multipart_upload_error", func(t *testing.T) {
		e, c, _ := setup(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPost && r.URL.Query().Has("uploads") {
				w.WriteHeader(http.StatusInternalServerError)
				return true
			}
			return false
		})
		if err := c.Rename("/src.bin", "/dst.bin"); err == nil {
			t.Fatal("Rename succeeded despite CreateMultipartUpload 500")
		}
		assertSourceIntact(t, e)
	})

	t.Run("empty_upload_id", func(t *testing.T) {
		e, c, _ := setup(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPost && r.URL.Query().Has("uploads") {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusOK)
				io.WriteString(w, `<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><UploadId></UploadId></InitiateMultipartUploadResult>`)
				return true
			}
			return false
		})
		if err := c.Rename("/src.bin", "/dst.bin"); err == nil {
			t.Fatal("Rename succeeded despite empty UploadId")
		}
		assertSourceIntact(t, e)
	})

	t.Run("upload_part_copy_part2_error_aborts", func(t *testing.T) {
		e, c, aborts := setup(t, func(w http.ResponseWriter, r *http.Request) bool {
			if isUploadPartCopy(r) && r.URL.Query().Get("partNumber") == "2" {
				w.WriteHeader(http.StatusInternalServerError)
				return true
			}
			return false
		})
		if err := c.Rename("/src.bin", "/dst.bin"); err == nil {
			t.Fatal("Rename succeeded despite part 2 failure")
		}
		if aborts.Load() != 1 {
			t.Fatalf("AbortMultipartUpload calls = %d, want 1", aborts.Load())
		}
		assertSourceIntact(t, e)
	})

	t.Run("upload_part_copy_missing_etag_aborts", func(t *testing.T) {
		e, c, aborts := setup(t, func(w http.ResponseWriter, r *http.Request) bool {
			if isUploadPartCopy(r) && r.URL.Query().Get("partNumber") == "1" {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusOK)
				io.WriteString(w, `<CopyPartResult><ETag></ETag></CopyPartResult>`)
				return true
			}
			return false
		})
		if err := c.Rename("/src.bin", "/dst.bin"); err == nil {
			t.Fatal("Rename succeeded despite empty CopyPartResult ETag")
		}
		if aborts.Load() != 1 {
			t.Fatalf("AbortMultipartUpload calls = %d, want 1", aborts.Load())
		}
		assertSourceIntact(t, e)
	})

	t.Run("complete_multipart_upload_error_aborts", func(t *testing.T) {
		e, c, aborts := setup(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPost && r.URL.Query().Get("uploadId") != "" {
				w.WriteHeader(http.StatusInternalServerError)
				return true
			}
			return false
		})
		if err := c.Rename("/src.bin", "/dst.bin"); err == nil {
			t.Fatal("Rename succeeded despite CompleteMultipartUpload 500")
		}
		if aborts.Load() != 1 {
			t.Fatalf("AbortMultipartUpload calls = %d, want 1", aborts.Load())
		}
		assertSourceIntact(t, e)
	})

	t.Run("source_etag_changed_mid_copy_keeps_new_source", func(t *testing.T) {
		var overwritten atomic.Bool
		var envRef *env
		e, c, aborts := setup(t, func(w http.ResponseWriter, r *http.Request) bool {
			if isUploadPartCopy(r) && r.URL.Query().Get("partNumber") == "2" && overwritten.CompareAndSwap(false, true) {
				// Overwrite the source before serving part 2 so CopySourceIfMatch returns 412.
				envRef.put("alice/src.bin", bytes.Repeat([]byte("N"), 25))
			}
			return false
		})
		envRef = e
		if err := c.Rename("/src.bin", "/dst.bin"); err == nil {
			t.Fatal("Rename succeeded after source ETag changed")
		}
		if aborts.Load() != 1 {
			t.Fatalf("AbortMultipartUpload calls = %d, want 1", aborts.Load())
		}
		if got, ok := e.object("alice/src.bin"); !ok || string(got) != string(bytes.Repeat([]byte("N"), 25)) {
			t.Fatalf("overwritten source was damaged or deleted: ok=%v got=%q", ok, got)
		}
		if _, ok := e.object("alice/dst.bin"); ok {
			t.Fatal("destination created despite ETag mismatch")
		}
	})

	t.Run("client_disconnect_mid_copy_aborts_cleanly", func(t *testing.T) {
		inCopy := make(chan struct{}, 1)
		canceled := make(chan struct{}, 1)
		aborted := make(chan struct{}, 1)
		doneTest := make(chan struct{})
		release := sync.OnceFunc(func() { close(doneTest) })
		defer release()

		backend := s3mem.New()
		if err := backend.CreateBucket(testBucket); err != nil {
			t.Fatal(err)
		}
		handler := gofakes3.New(backend).Server()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isUploadPartCopy(r) && r.URL.Query().Get("partNumber") == "1" {
				select {
				case inCopy <- struct{}{}:
				default:
				}
				select {
				case <-r.Context().Done():
					select {
					case canceled <- struct{}{}:
					default:
					}
				case <-doneTest:
				}
				return
			}
			if r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") != "" {
				handler.ServeHTTP(w, r)
				select {
				case aborted <- struct{}{}:
				default:
				}
				return
			}
			if isUploadPartCopy(r) {
				serveUploadPartCopy(w, r, backend, handler)
				return
			}
			handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)

		e := newEnv(t, func(c *Config) {
			c.Client = testS3Client(srv.URL)
			c.Bucket = testBucket
			c.Prefix = ""
			c.copyThreshold = 10
			c.copyPartSize = 10
		})
		e.put("alice/src.bin", bytes.Repeat([]byte("s"), 25))
		conn, err := e.sshDial("alice", "alice-pw")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		c, err := sftp.NewClient(conn)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		renameErr := make(chan error, 1)
		go func() {
			renameErr <- c.Rename("/src.bin", "/dst.bin")
		}()
		select {
		case <-inCopy:
		case <-time.After(2 * time.Second):
			t.Fatal("multipart copy did not start")
		}

		conn.Close()
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("UploadPartCopy was not canceled on disconnect")
		}
		select {
		case <-aborted:
		case <-time.After(2 * time.Second):
			t.Fatal("AbortMultipartUpload did not run after disconnect")
		}
		if err := <-renameErr; err == nil {
			t.Fatal("Rename succeeded after disconnect")
		}
		if got, ok := e.object("alice/src.bin"); !ok || len(got) != 25 {
			t.Fatalf("source damaged after disconnect: ok=%v len=%d", ok, len(got))
		}
	})
}
