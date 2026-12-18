package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"slices"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
	"github.com/pkg/sftp"
)

func TestListStreamsPagesLazily(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()
	var listCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			listCalls.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(c *Config) {
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
		c.listPageSize = 3
	})
	for i := range 12 {
		e.put(fmt.Sprintf("alice/big/f%02d", i), []byte("x"))
	}

	u := &userFS{client: e.s3, bucket: testBucket, root: "alice/", listPageSize: 3}
	l, err := u.list(context.Background(), "/big")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Opening fetches only the first page, so access/bucket errors surface on
	// OPENDIR while keeping memory bounded to one page.
	if listCalls.Load() != 1 {
		t.Fatalf("list() made %d S3 calls, want 1", listCalls.Load())
	}

	var got []string
	dst := make([]os.FileInfo, 2)
	wantCalls := []struct {
		off   int64
		n     int
		eof   bool
		calls int32
	}{
		{0, 2, false, 1},
		{2, 2, false, 2},
		{4, 2, false, 2},
		{6, 2, false, 3},
		{8, 2, false, 4},
		{10, 2, false, 4},
		{12, 0, true, 4},
	}
	for _, step := range wantCalls {
		n, err := l.ListAt(dst, step.off)
		if n != step.n || (err == io.EOF) != step.eof || (err != nil && err != io.EOF) {
			t.Fatalf("ListAt(off=%d) = (%d, %v), want (%d, eof=%v)", step.off, n, err, step.n, step.eof)
		}
		if listCalls.Load() != step.calls {
			t.Fatalf("at off=%d: S3 list calls = %d, want %d", step.off, listCalls.Load(), step.calls)
		}
		if len(l.buf) > 3 || len(l.prevDirs) > 3 {
			t.Fatalf("at off=%d: buf=%d prevDirs=%d, want <= 3", step.off, len(l.buf), len(l.prevDirs))
		}
		for _, fi := range dst[:n] {
			got = append(got, fi.Name())
		}
	}
	wantNames := make([]string, 12)
	for i := range wantNames {
		wantNames[i] = fmt.Sprintf("f%02d", i)
	}
	if !slices.Equal(got, wantNames) {
		t.Fatalf("streamed names = %v, want %v", got, wantNames)
	}

	// Partial read across the end returns the remaining items with io.EOF.
	dst3 := make([]os.FileInfo, 3)
	if n, err := l.ListAt(dst3, 11); n != 1 || err != io.EOF || nameOrEmpty(dst3[0]) != "f11" {
		t.Fatalf("partial tail ListAt(off=11, len=3) = (%d, %v, %q), want (1, EOF, f11)", n, err, nameOrEmpty(dst3[0]))
	}

	// Verify end-to-end via SFTP ReadDir as well.
	sftpNames := names(t, e.sftp("alice"), "/big")
	if !slices.Equal(sftpNames, wantNames) {
		t.Fatalf("SFTP ReadDir = %v, want %v", sftpNames, wantNames)
	}
}

func TestListDeduplicatesDirsAcrossPageBoundaries(t *testing.T) {
	pages := map[string]string{
		"": `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>test-bucket</Name>
  <Prefix>alice/d/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>p2</NextContinuationToken>
  <Contents>
    <Key>alice/d/</Key>
    <LastModified>2026-01-01T00:00:00Z</LastModified>
    <Size>0</Size>
  </Contents>
  <Contents>
    <Key>alice/d/a.txt</Key>
    <LastModified>2026-01-01T00:00:01Z</LastModified>
    <Size>5</Size>
  </Contents>
  <Contents>
    <Key>alice/d/sub/</Key>
    <LastModified>2026-01-01T00:00:02Z</LastModified>
    <Size>0</Size>
  </Contents>
</ListBucketResult>`,
		"p2": `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>test-bucket</Name>
  <Prefix>alice/d/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>p3</NextContinuationToken>
  <CommonPrefixes>
    <Prefix>alice/d/sub/</Prefix>
  </CommonPrefixes>
</ListBucketResult>`,
		"p3": `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>test-bucket</Name>
  <Prefix>alice/d/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>p3b</NextContinuationToken>
</ListBucketResult>`,
		"p3b": `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>test-bucket</Name>
  <Prefix>alice/d/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>p4</NextContinuationToken>
  <Contents>
    <Key>alice/d/mid.txt</Key>
    <LastModified>2026-01-01T00:00:02Z</LastModified>
    <Size>3</Size>
  </Contents>
</ListBucketResult>`,
		"p4": `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>test-bucket</Name>
  <Prefix>alice/d/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>p5</NextContinuationToken>
  <CommonPrefixes>
    <Prefix>alice/d/sub/</Prefix>
  </CommonPrefixes>
</ListBucketResult>`,
		"p5": `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>test-bucket</Name>
  <Prefix>alice/d/</Prefix>
  <IsTruncated>false</IsTruncated>
  <CommonPrefixes>
    <Prefix>alice/d/sub2/</Prefix>
  </CommonPrefixes>
  <Contents>
    <Key>alice/d/sub2/</Key>
    <LastModified>2026-01-01T00:00:03Z</LastModified>
    <Size>0</Size>
  </Contents>
  <Contents>
    <Key>alice/d/z.txt</Key>
    <LastModified>2026-01-01T00:00:04Z</LastModified>
    <Size>9</Size>
  </Contents>
</ListBucketResult>`,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := pages[r.URL.Query().Get("continuation-token")]
		if !ok {
			http.Error(w, "unexpected continuation token", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(c *Config) {
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
	})
	entries, err := e.sftp("alice").ReadDir("/d")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, fi := range entries {
		if _, dup := got[fi.Name()]; dup {
			t.Fatalf("duplicate entry %q in %v", fi.Name(), entries)
		}
		got[fi.Name()] = fi.IsDir()
	}
	want := map[string]bool{
		"a.txt":   false,
		"mid.txt": false,
		"sub":     true,
		"sub2":    true,
		"z.txt":   false,
	}
	if len(got) != len(want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	for k, w := range want {
		if g, ok := got[k]; !ok || g != w {
			t.Fatalf("entry %q: ok=%v dir=%v, want ok=true dir=%v", k, ok, g, w)
		}
	}
}

func TestListOffsetSemanticsAndClose(t *testing.T) {
	e := newEnv(t)
	for i := range 5 {
		e.put(fmt.Sprintf("alice/off/f%d", i), []byte("x"))
	}
	u := &userFS{client: e.s3, bucket: e.bucket, root: e.base + "alice/", listPageSize: 2}
	l, err := u.list(context.Background(), "/off")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	dst1 := make([]os.FileInfo, 1)
	if _, err := l.ListAt(dst1, -1); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("negative offset: err = %v, want os.ErrInvalid", err)
	}
	if n, err := l.ListAt(nil, 0); n != 0 || err != nil {
		t.Fatalf("empty dst before EOF: (%d, %v), want (0, nil)", n, err)
	}

	// Skip directly to offset 3 with len=2: fills f3 from page 2 + f4 from page 3.
	dst2 := make([]os.FileInfo, 2)
	if n, err := l.ListAt(dst2, 3); n != 2 || err != nil || nameOrEmpty(dst2[0]) != "f3" || nameOrEmpty(dst2[1]) != "f4" {
		t.Fatalf("ListAt(off=3, len=2) = (%d, %v, %q, %q), want (2, nil, f3, f4)", n, err, nameOrEmpty(dst2[0]), nameOrEmpty(dst2[1]))
	}
	// At offset 4 with len=2: fills f4 from last page and returns io.EOF.
	if n, err := l.ListAt(dst2, 4); n != 1 || err != io.EOF || nameOrEmpty(dst2[0]) != "f4" {
		t.Fatalf("ListAt(off=4, len=2) = (%d, %v, %q), want (1, EOF, f4)", n, err, nameOrEmpty(dst2[0]))
	}
	// Empty dst at EOF and past EOF returns io.EOF.
	if n, err := l.ListAt(nil, 5); n != 0 || err != io.EOF {
		t.Fatalf("empty dst at EOF: (%d, %v), want (0, io.EOF)", n, err)
	}
	if n, err := l.ListAt(dst1, 100); n != 0 || err != io.EOF {
		t.Fatalf("ListAt(off=100) = (%d, %v), want (0, io.EOF)", n, err)
	}

	// Rewind to offset 0 resets the paginator and serves from the start.
	if n, err := l.ListAt(dst2, 0); n != 2 || err != nil || dst2[0].Name() != "f0" || dst2[1].Name() != "f1" {
		t.Fatalf("rewind ListAt(off=0) = (%d, %v), names=(%q, %q)", n, err, nameOrEmpty(dst2[0]), nameOrEmpty(dst2[1]))
	}

	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := l.ListAt(dst1, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("ListAt after Close: err = %v, want os.ErrClosed", err)
	}
}

func nameOrEmpty(fi os.FileInfo) string {
	if fi == nil {
		return ""
	}
	return fi.Name()
}

func TestListErrorMidStreamAndCancelOnClose(t *testing.T) {
	t.Run("first_page_error_fails_opendir", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		t.Cleanup(srv.Close)

		u := &userFS{client: testS3Client(srv.URL), bucket: testBucket, root: "alice/"}
		la, err := u.Filelist(&sftp.Request{Method: "List", Filepath: "/d"})
		if err == nil || la != nil {
			t.Fatalf("Filelist(List) = (%v, %v), want (nil, non-nil err)", la, err)
		}
	})

	t.Run("second_page_500_fails_readdir", func(t *testing.T) {
		backend := s3mem.New()
		if err := backend.CreateBucket(testBucket); err != nil {
			t.Fatal(err)
		}
		handler := gofakes3.New(backend).Server()
		var listCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" && listCalls.Add(1) >= 2 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)

		e := newEnv(t, func(c *Config) {
			c.Client = testS3Client(srv.URL)
			c.Bucket = testBucket
			c.Prefix = ""
			c.listPageSize = 2
		})
		for i := range 4 {
			e.put(fmt.Sprintf("alice/d/f%d", i), []byte("x"))
		}
		if _, err := e.sftp("alice").ReadDir("/d"); err == nil {
			t.Fatal("ReadDir succeeded despite HTTP 500 on page 2")
		}
	})

	t.Run("cross_page_error_returns_zero_and_allows_retry", func(t *testing.T) {
		backend := s3mem.New()
		if err := backend.CreateBucket(testBucket); err != nil {
			t.Fatal(err)
		}
		handler := gofakes3.New(backend).Server()
		var listCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" && listCalls.Add(1) == 2 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)

		client := testS3Client(srv.URL)
		for i := range 4 {
			key := fmt.Sprintf("alice/d/f%d", i)
			if _, err := client.PutObject(context.Background(), &s3.PutObjectInput{Bucket: &[]string{testBucket}[0], Key: &key}); err != nil {
				t.Fatal(err)
			}
		}

		u := &userFS{client: client, bucket: testBucket, root: "alice/", listPageSize: 2}
		l, err := u.list(context.Background(), "/d")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()

		dst := make([]os.FileInfo, 2)
		if n, err := l.ListAt(dst, 1); err == nil || n != 0 {
			t.Fatalf("failed cross-page ListAt(off=1) = (%d, %v), want (0, non-nil err)", n, err)
		}
		if n, err := l.ListAt(dst, 1); err != nil || n != 2 || nameOrEmpty(dst[0]) != "f1" || nameOrEmpty(dst[1]) != "f2" {
			t.Fatalf("retry ListAt(off=1) = (%d, %v, %q, %q), want (2, nil, f1, f2)", n, err, nameOrEmpty(dst[0]), nameOrEmpty(dst[1]))
		}
	})

	t.Run("close_cancels_blocked_next_page", func(t *testing.T) {
		backend := s3mem.New()
		if err := backend.CreateBucket(testBucket); err != nil {
			t.Fatal(err)
		}
		handler := gofakes3.New(backend).Server()
		var listCalls atomic.Int32
		inPage2 := make(chan struct{})
		canceled := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" && listCalls.Add(1) == 2 {
				close(inPage2)
				<-r.Context().Done()
				close(canceled)
				return
			}
			handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)

		client := testS3Client(srv.URL)
		for i := range 4 {
			key := fmt.Sprintf("alice/d/f%d", i)
			if _, err := client.PutObject(context.Background(), &s3.PutObjectInput{Bucket: &[]string{testBucket}[0], Key: &key}); err != nil {
				t.Fatal(err)
			}
		}

		u := &userFS{client: client, bucket: testBucket, root: "alice/", listPageSize: 2}
		l, err := u.list(context.Background(), "/d")
		if err != nil {
			t.Fatal(err)
		}

		dst := make([]os.FileInfo, 2)
		if n, err := l.ListAt(dst, 0); n != 2 || err != nil {
			t.Fatalf("page 1 ListAt = (%d, %v), want (2, nil)", n, err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, err := l.ListAt(dst, 2)
			errCh <- err
		}()
		select {
		case <-inPage2:
		case <-time.After(2 * time.Second):
			t.Fatal("ListAt did not reach page 2")
		}
		if err := l.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("Close did not cancel blocked page 2 request")
		}
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("blocked ListAt returned %v, want context.Canceled", err)
		}
	})
}

func TestListManySubdirsBoundedDedup(t *testing.T) {
	e := newEnv(t)
	var want []string
	for i := range 20 {
		name := fmt.Sprintf("d%02d", i)
		want = append(want, name)
		e.put(fmt.Sprintf("alice/subs/%s/", name), nil)
	}
	u := &userFS{client: e.s3, bucket: e.bucket, root: e.base + "alice/", listPageSize: 3}
	l, err := u.list(context.Background(), "/subs")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	var got []string
	dst := make([]os.FileInfo, 2)
	for off := int64(0); ; {
		n, err := l.ListAt(dst, off)
		for _, fi := range dst[:n] {
			got = append(got, fi.Name())
		}
		if len(l.prevDirs) > 3 || len(l.buf) > 3 {
			t.Fatalf("memory grew past page size: prevDirs=%d buf=%d", len(l.prevDirs), len(l.buf))
		}
		off += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Fatalf("got subdirs = %v, want %v", got, want)
	}
}

func TestListConformanceMultiPage(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.listPageSize = 2 })
	c := e.sftp("alice")

	e.put("alice/d/", nil)
	e.put("alice/d/a.txt", []byte("alpha"))
	e.put("alice/d/b.txt", []byte("beta"))
	e.put("alice/d/empty/", nil)
	e.put("alice/d/implied/nested.txt", []byte("nested"))
	e.put("alice/d/both/", nil)
	e.put("alice/d/both/file.txt", []byte("both"))
	e.put("alice/d/z.txt", []byte("omega"))

	entries, err := c.ReadDir("/d")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, fi := range entries {
		if _, dup := got[fi.Name()]; dup {
			t.Fatalf("duplicate entry %q in %v", fi.Name(), entries)
		}
		got[fi.Name()] = fi.IsDir()
		st, err := c.Stat(path.Join("/d", fi.Name()))
		if err != nil {
			t.Fatalf("Stat(%q): %v", fi.Name(), err)
		}
		if st.IsDir() != fi.IsDir() || (!fi.IsDir() && st.Size() != fi.Size()) {
			t.Fatalf("Stat(%q) = (dir=%v size=%d), listing = (dir=%v size=%d)",
				fi.Name(), st.IsDir(), st.Size(), fi.IsDir(), fi.Size())
		}
	}
	want := map[string]bool{
		"a.txt":   false,
		"b.txt":   false,
		"empty":   true,
		"implied": true,
		"both":    true,
		"z.txt":   false,
	}
	if len(got) != len(want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	for k, w := range want {
		if g, ok := got[k]; !ok || g != w {
			t.Fatalf("entry %q: ok=%v dir=%v, want ok=true dir=%v", k, ok, g, w)
		}
	}
}
