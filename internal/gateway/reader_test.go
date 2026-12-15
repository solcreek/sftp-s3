package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func testS3Client(url string) *s3.Client {
	return s3.New(s3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(url),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("test", "test", ""),
	})
}

func TestS3ReaderIfMatchAndShortCircuitEOF(t *testing.T) {
	var mu sync.Mutex
	var ranges []string
	var ifMatches []string
	mode := "ok"
	getETag := `"v1"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ranges = append(ranges, r.Header.Get("Range"))
		ifMatches = append(ifMatches, r.Header.Get("If-Match"))
		curMode := mode
		curETag := getETag
		mu.Unlock()
		switch curMode {
		case "412":
			w.WriteHeader(http.StatusPreconditionFailed)
		case "changed":
			w.Header().Set("ETag", `"v2"`)
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("0123456789"))
		default:
			if curETag != "" {
				w.Header().Set("ETag", curETag)
			}
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("0123456789"))
		}
	}))
	t.Cleanup(srv.Close)
	client := testS3Client(srv.URL)

	// Empty file: zero GetObject requests.
	empty := newS3Reader(context.Background(), client, "b", "empty", 0, `"v1"`, func(int64, error) {})
	if n, err := empty.ReadAt(make([]byte, 4), 0); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("empty ReadAt = %d, %v; want 0, EOF", n, err)
	}
	empty.Close()

	// Normal 10-byte file: 4-byte reads, zero-length read, and past-EOF read use 1 GetObject.
	var finishErr error
	r := newS3Reader(context.Background(), client, "b", "k", 10, `"v1"`, func(_ int64, err error) { finishErr = err })
	buf := make([]byte, 4)
	if n, err := r.ReadAt(nil, 0); n != 0 || err != nil {
		t.Fatalf("zero-len ReadAt = %d, %v", n, err)
	}
	if n, err := r.ReadAt(buf, 0); n != 4 || err != nil || string(buf) != "0123" {
		t.Fatalf("ReadAt(0) = %d, %q, %v", n, buf, err)
	}
	if n, err := r.ReadAt(buf, 8); n != 2 || !errors.Is(err, io.EOF) || string(buf[:n]) != "89" {
		t.Fatalf("ReadAt(8) = %d, %q, %v", n, buf[:n], err)
	}
	if n, err := r.ReadAt(buf, 10); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt(10) = %d, %v; want 0, EOF", n, err)
	}
	r.Close()
	if finishErr != nil {
		t.Fatalf("unexpected finish err: %v", finishErr)
	}

	mu.Lock()
	if len(ranges) != 1 || ranges[0] != "bytes=0-9" || ifMatches[0] != `"v1"` {
		t.Fatalf("GetObject calls: ranges=%v ifMatches=%v", ranges, ifMatches)
	}
	mu.Unlock()

	// Precondition failed (412) fails loudly.
	mu.Lock()
	mode = "412"
	mu.Unlock()
	r412 := newS3Reader(context.Background(), client, "b", "k", 10, `"v1"`, func(_ int64, err error) { finishErr = err })
	if _, err := r412.ReadAt(buf, 0); err == nil {
		t.Fatal("412 ReadAt succeeded")
	}
	r412.Close()
	if finishErr == nil {
		t.Fatal("412 finish got nil error")
	}

	// Store ignoring If-Match and returning a new ETag fails on client check.
	mu.Lock()
	mode = "changed"
	mu.Unlock()
	rChanged := newS3Reader(context.Background(), client, "b", "k", 10, `"v1"`, func(_ int64, err error) { finishErr = err })
	if _, err := rChanged.ReadAt(buf, 0); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("changed ETag ReadAt = %v, want changed error", err)
	}
	rChanged.Close()
	if finishErr == nil || !strings.Contains(finishErr.Error(), "changed") {
		t.Fatalf("changed ETag finish = %v", finishErr)
	}

	// Surrounding quotes differing between HEAD and GET still match, while
	// If-Match keeps the original HEAD ETag and case differences still fail.
	for _, tc := range []struct {
		headETag string
		respETag string
		wantErr  bool
	}{
		{`"v1"`, "v1", false},
		{"v1", `"v1"`, false},
		{`"v1"`, `"V1"`, true},
		{`"v1"`, "", true},
	} {
		mu.Lock()
		mode = "ok"
		getETag = tc.respETag
		ifMatches = nil
		mu.Unlock()
		finishErr = nil
		rq := newS3Reader(context.Background(), client, "b", "k", 10, tc.headETag, func(_ int64, err error) { finishErr = err })
		_, err := rq.ReadAt(buf, 0)
		rq.Close()
		if (err != nil) != tc.wantErr || (finishErr != nil) != tc.wantErr {
			t.Fatalf("head=%q resp=%q: err=%v finishErr=%v, wantErr=%v", tc.headETag, tc.respETag, err, finishErr, tc.wantErr)
		}
		mu.Lock()
		sent := ifMatches[0]
		mu.Unlock()
		if sent != tc.headETag {
			t.Fatalf("head=%q: sent If-Match=%q, want original HEAD value", tc.headETag, sent)
		}
	}
}

func TestS3ReaderLargeReadAnd416(t *testing.T) {
	var mu sync.Mutex
	var lastRange string
	status := http.StatusPartialContent
	bodyErr := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastRange = r.Header.Get("Range")
		st := status
		be := bodyErr
		mu.Unlock()
		if st != http.StatusPartialContent {
			w.WriteHeader(st)
			return
		}
		if be {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("short")) // truncated response body triggers UnexpectedEOF
			return
		}
		payload := bytes.Repeat([]byte("x"), readWindow+64)
		w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(payload)
	}))
	t.Cleanup(srv.Close)
	client := testS3Client(srv.URL)

	// Read larger than readWindow fetches the full requested span in one GET.
	big := make([]byte, readWindow+64)
	r := newS3Reader(context.Background(), client, "b", "k", int64(len(big)), "", func(int64, error) {})
	if n, err := r.ReadAt(big, 0); err != nil || n != len(big) {
		t.Fatalf("large ReadAt = %d, %v", n, err)
	}
	r.Close()
	mu.Lock()
	if want := fmt.Sprintf("bytes=0-%d", readWindow+63); lastRange != want {
		mu.Unlock()
		t.Fatalf("Range = %q, want %q", lastRange, want)
	}
	status = http.StatusRequestedRangeNotSatisfiable
	mu.Unlock()

	// 416 when size is known (object shrank) must return an error, not io.EOF.
	rKnown := newS3Reader(context.Background(), client, "b", "k", 100, "", func(int64, error) {})
	if _, err := rKnown.ReadAt(make([]byte, 4), 50); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("416 with known size = %v, want non-EOF error", err)
	}
	rKnown.Close()

	// 416 when size is unknown (<0) still returns io.EOF.
	rUnknown := newS3Reader(context.Background(), client, "b", "k", -1, "", func(int64, error) {})
	if n, err := rUnknown.ReadAt(make([]byte, 4), 50); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("416 with unknown size = %d, %v; want 0, EOF", n, err)
	}
	rUnknown.Close()

	// Body read error propagates.
	mu.Lock()
	status = http.StatusPartialContent
	bodyErr = true
	mu.Unlock()
	rBodyErr := newS3Reader(context.Background(), client, "b", "k", 100, "", func(int64, error) {})
	if _, err := rBodyErr.ReadAt(make([]byte, 4), 0); err == nil {
		t.Fatal("truncated body ReadAt succeeded")
	}
	rBodyErr.Close()
}

func TestS3ReaderCloseCancelsInFlightGet(t *testing.T) {
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	r := newS3Reader(context.Background(), testS3Client(srv.URL), "b", "k", 100, "", func(int64, error) {})
	readDone := make(chan error, 1)
	go func() {
		_, err := r.ReadAt(make([]byte, 4), 0)
		readDone <- err
	}()
	<-started
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-readDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadAt after Close = %v, want context.Canceled", err)
	}
}

func TestS3ReaderFailedBodyReadKeepsPreviousWindow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "bytes=0-199" {
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("0123456789"))
			return
		}
		w.Header().Set("Content-Length", "50")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("XXXXX"))
	}))
	t.Cleanup(srv.Close)

	r := newS3Reader(context.Background(), testS3Client(srv.URL), "b", "k", 200, "", func(int64, error) {})
	defer r.Close()

	buf := make([]byte, 4)
	if n, err := r.ReadAt(buf, 0); err != nil || n != 4 || string(buf) != "0123" {
		t.Fatalf("initial ReadAt = %d, %q, %v", n, buf, err)
	}
	if _, err := r.ReadAt(buf, 100); err == nil {
		t.Fatal("truncated ReadAt at offset 100 succeeded")
	}
	if n, err := r.ReadAt(buf, 0); err != nil || n != 4 || string(buf) != "0123" {
		t.Fatalf("cached ReadAt after failed read = %d, %q, %v; want 0123", n, buf, err)
	}
}
