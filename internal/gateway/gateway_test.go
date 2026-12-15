package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/pkg/sftp"
)

func bytesReader(b []byte) io.ReadSeeker { return bytes.NewReader(b) }

func upload(t *testing.T, c *sftp.Client, path string, data []byte) {
	t.Helper()
	f, err := c.Create(path)
	if err != nil {
		t.Fatalf("Create(%s): %v", path, err)
	}
	if _, err := f.ReadFrom(bytes.NewReader(data)); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close(%s): %v", path, err)
	}
}

func download(t *testing.T, c *sftp.Client, path string) []byte {
	t.Helper()
	f, err := c.Open(path)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func names(t *testing.T, c *sftp.Client, dir string) []string {
	t.Helper()
	fis, err := c.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	var out []string
	for _, fi := range fis {
		n := fi.Name()
		if fi.IsDir() {
			n += "/"
		}
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func TestUploadRoundTrip(t *testing.T) {
	e := newEnv(t)
	sizes := map[string]int{
		"empty":           0,
		"one-byte":        1,
		"small":           100_000,
		"multipart":       12 << 20, // 3 parts at 5 MiB
		"exact-part-size": 5 << 20,
	}
	for name, size := range sizes {
		t.Run(name, func(t *testing.T) {
			// Concurrent writes make the client send offsets out of order,
			// exercising the reorder buffer end to end.
			c := e.sftp("alice", sftp.UseConcurrentWrites(true))
			data := randBytes(t, size)
			upload(t, c, "/"+name+".bin", data)

			got, ok := e.object("alice/" + name + ".bin")
			if !ok || !bytes.Equal(got, data) {
				t.Fatalf("S3 object: ok=%v, %d bytes; want %d identical bytes", ok, len(got), size)
			}
			if back := download(t, c, "/"+name+".bin"); !bytes.Equal(back, data) {
				t.Fatalf("download: %d bytes, want %d identical bytes", len(back), size)
			}
		})
	}
}

// Compatible stores (GCS among them) reject per-part checksums, so when the
// client is configured to send checksums only when required, multipart
// uploads must not add them on their own.
func TestUploadHonorsClientChecksumMode(t *testing.T) {
	for _, mode := range []aws.RequestChecksumCalculation{
		aws.RequestChecksumCalculationWhenRequired, aws.RequestChecksumCalculationWhenSupported,
	} {
		e := newEnv(t, func(c *Config) {
			o := c.Client.Options()
			o.RequestChecksumCalculation = mode
			c.Client = s3.New(o)
		})
		if e.seen == nil {
			t.Skip("needs the in-memory store to inspect requests")
		}
		upload(t, e.sftp("alice"), "/big.bin", randBytes(t, 11<<20)) // multipart
		sent := e.seen.any("x-amz-checksum-") || e.seen.any("x-amz-sdk-checksum-") || e.seen.any("x-amz-trailer")
		if want := mode == aws.RequestChecksumCalculationWhenSupported; sent != want {
			t.Errorf("mode %v: checksum headers sent = %v, want %v", mode, sent, want)
		}
	}
}

func TestDownloadRandomAccess(t *testing.T) {
	e := newEnv(t)
	data := randBytes(t, 3*readWindow+123) // spans several read windows
	e.put("alice/big.bin", data)
	c := e.sftp("alice")
	f, err := c.Open("/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	for _, off := range []int64{0, readWindow - 10, 2*readWindow + 5, 100, int64(len(data)) - 50} {
		buf := make([]byte, 64)
		n, err := f.ReadAt(buf, off)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt(%d): %v", off, err)
		}
		want := data[off:min(off+64, int64(len(data)))]
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("ReadAt(%d) returned wrong bytes", off)
		}
	}
	if _, err := f.ReadAt(make([]byte, 10), int64(len(data))+10); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt past EOF = %v, want EOF", err)
	}
}

func TestDownloadFailsWhenObjectChangesMidTransfer(t *testing.T) {
	e := newEnv(t)
	first := randBytes(t, readWindow+1024)
	e.put("alice/changing.bin", first)
	c := e.sftp("alice")
	f, err := c.Open("/changing.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	buf := make([]byte, 64)
	if n, err := f.ReadAt(buf, 0); err != nil || n != 64 || !bytes.Equal(buf, first[:64]) {
		t.Fatalf("initial ReadAt = %d, %v", n, err)
	}

	// Overwrite with different bytes of the same length: reading the next
	// window must fail instead of returning bytes from the new version.
	second := bytes.Repeat([]byte{0xff}, len(first))
	e.put("alice/changing.bin", second)
	if n, err := f.ReadAt(buf, readWindow); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt after same-length overwrite = %d, %v; want error", n, err)
	}

	// Overwrite with a shorter object: reading past the new length (but
	// within the original size) must also fail rather than silently truncate.
	e.put("alice/shortening.bin", first)
	f2, err := c.Open("/shortening.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	if _, err := f2.ReadAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	e.put("alice/shortening.bin", []byte("short"))
	if n, err := f2.ReadAt(buf, readWindow); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt after shrinking overwrite = %d, %v; want error", n, err)
	}
}

func TestDownloadDisconnectCancelsBlockedGet(t *testing.T) {
	for _, tc := range []struct {
		name      string
		closeSFTP bool
	}{
		{"ssh disconnect", false},
		{"sftp client close", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getStarted := make(chan struct{})
			getCanceled := make(chan struct{})
			var startOnce, cancelOnce sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead {
					w.Header().Set("Content-Length", "100")
					w.Header().Set("ETag", `"v1"`)
					return
				}
				startOnce.Do(func() { close(getStarted) })
				<-r.Context().Done()
				cancelOnce.Do(func() { close(getCanceled) })
			}))
			t.Cleanup(srv.Close)

			e := newEnv(t, func(cfg *Config) { cfg.Client = testS3Client(srv.URL) })
			c, conn := e.session()
			f, err := c.Open("/slow.bin")
			if err != nil {
				t.Fatal(err)
			}
			readErr := make(chan error, 1)
			go func() {
				_, err := f.Read(make([]byte, 16))
				readErr <- err
			}()

			select {
			case <-getStarted:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for GetObject to start")
			}

			if tc.closeSFTP {
				c.Close() // half-close while keeping the SSH connection open
			} else {
				conn.Close()
			}

			select {
			case <-getCanceled:
			case <-time.After(5 * time.Second):
				t.Fatal("blocked GetObject was not canceled on disconnect")
			}
			if err := <-readErr; err == nil {
				t.Fatal("Read after disconnect succeeded")
			}
			if tc.closeSFTP {
				conn.Close()
			}

			stopped := make(chan struct{})
			go func() {
				e.stop()
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(5 * time.Second):
				t.Fatal("gateway stop hung waiting for disconnected download session")
			}
		})
	}
}

func TestOpenMissingFile(t *testing.T) {
	c := newEnv(t).sftp("alice")
	if _, err := c.Open("/nope.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open missing = %v, want ErrNotExist", err)
	}
}

func TestDownloadRefusesMissingETag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("unexpected %s request when HEAD returned no ETag", r.Method)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Length", "10")
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(cfg *Config) { cfg.Client = testS3Client(srv.URL) })
	if f, err := e.sftp("alice").Open("/no-etag.bin"); err == nil {
		f.Close()
		t.Fatal("Open without ETag succeeded")
	}
}

func TestDirectories(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")

	if err := c.Mkdir("/inbox"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, ok := e.object("alice/inbox/"); !ok {
		t.Fatal("Mkdir did not create the alice/inbox/ marker")
	}
	if got := names(t, c, "/inbox"); len(got) != 0 {
		t.Fatalf("empty dir lists %v; the marker must be hidden", got)
	}

	upload(t, c, "/inbox/a.txt", []byte("a"))
	upload(t, c, "/inbox/sub/b.txt", []byte("bb")) // implicit directory, no marker
	upload(t, c, "/top.txt", []byte("top"))

	if got, want := names(t, c, "/"), []string{"inbox/", "top.txt"}; !slices.Equal(got, want) {
		t.Fatalf("ls / = %v, want %v", got, want)
	}
	if got, want := names(t, c, "/inbox"), []string{"a.txt", "sub/"}; !slices.Equal(got, want) {
		t.Fatalf("ls /inbox = %v, want %v", got, want)
	}

	for path, wantDir := range map[string]bool{"/": true, "/inbox": true, "/inbox/sub": true, "/inbox/a.txt": false} {
		fi, err := c.Stat(path)
		if err != nil {
			t.Fatalf("Stat(%s): %v", path, err)
		}
		if fi.IsDir() != wantDir {
			t.Fatalf("Stat(%s).IsDir() = %v, want %v", path, fi.IsDir(), wantDir)
		}
	}
	fi, err := c.Lstat("/inbox/sub/b.txt")
	if err != nil || fi.Size() != 2 || fi.ModTime().IsZero() {
		t.Fatalf("Lstat file = %+v, %v; want size 2 with a mod time", fi, err)
	}
	if _, err := c.Stat("/missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Stat missing = %v, want ErrNotExist", err)
	}

	if err := c.RemoveDirectory("/inbox"); err == nil {
		t.Fatal("rmdir of a non-empty directory succeeded")
	}
	if err := c.Mkdir("/empty"); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveDirectory("/empty"); err != nil {
		t.Fatalf("rmdir empty: %v", err)
	}
	if _, ok := e.object("alice/empty/"); ok {
		t.Fatal("rmdir left the directory marker behind")
	}
}

func TestListPaginates(t *testing.T) {
	e := newEnv(t)
	if testing.Short() {
		t.Skip("creates 1005 objects")
	}
	const n = 1005 // ListObjectsV2 returns at most 1000 keys per page
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for i := range n {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			key := fmt.Sprintf("%salice/many/f%04d", e.base, i)
			if _, err := e.s3.PutObject(context.Background(), &s3.PutObjectInput{
				Bucket: &e.bucket, Key: &key, Body: bytes.NewReader(nil)}); err != nil {
				t.Error(err) // not Fatal: this is not the test goroutine
			}
		}()
	}
	wg.Wait()
	if got := len(names(t, e.sftp("alice"), "/many")); got != n {
		t.Fatalf("listed %d entries, want %d", got, n)
	}
}

func TestRenameAndRemove(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")
	upload(t, c, "/report.csv.filepart", []byte("data"))

	if err := c.Rename("/report.csv.filepart", "/report.csv"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, ok := e.object("alice/report.csv.filepart"); ok {
		t.Fatal("rename left the source object")
	}
	if got, ok := e.object("alice/report.csv"); !ok || string(got) != "data" {
		t.Fatalf("renamed object = %q, %v", got, ok)
	}
	if err := c.PosixRename("/report.csv", "/final.csv"); err != nil {
		t.Fatalf("PosixRename: %v", err)
	}
	if err := c.Rename("/missing", "/x"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Rename missing = %v, want ErrNotExist", err)
	}

	if err := c.Remove("/final.csv"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, ok := e.object("alice/final.csv"); ok {
		t.Fatal("Remove left the object")
	}
}

func TestSetstatIsAcceptedAndIgnored(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")
	upload(t, c, "/f.txt", []byte("x"))
	if err := c.Chmod("/f.txt", 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if err := c.Chtimes("/f.txt", time.Now(), time.Now()); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
}

func TestUnsupportedOperations(t *testing.T) {
	c := newEnv(t).sftp("alice")
	if err := c.Symlink("/a", "/b"); err == nil {
		t.Fatal("Symlink succeeded; want unsupported")
	}
	if _, err := c.ReadLink("/a"); err == nil {
		t.Fatal("ReadLink succeeded; want unsupported")
	}
}

func TestRandomAccessWriteFailsTheUpload(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")
	f, err := c.Create("/resume.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("hello world"), 0); err != nil {
		t.Fatal(err)
	}
	f.WriteAt([]byte("HELLO"), 0) // rewrite: the server must refuse
	if err := f.Close(); err == nil {
		t.Fatal("Close succeeded after a random-access rewrite")
	}
	if _, ok := e.object("alice/resume.bin"); ok {
		t.Fatal("a failed upload left an object behind")
	}
}

func TestUsersAreIsolated(t *testing.T) {
	e := newEnv(t)
	upload(t, e.sftp("alice"), "/secret.txt", []byte("alice only"))
	bob := e.sftp("bob")

	if got := names(t, bob, "/"); len(got) != 0 {
		t.Fatalf("bob's root lists %v, want empty", got)
	}
	for _, p := range []string{"../alice/secret.txt", "/../alice/secret.txt", "/../../alice/secret.txt"} {
		if _, err := bob.Open(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("bob Open(%q) = %v, want ErrNotExist", p, err)
		}
	}
	// A traversal attempt on write lands inside bob's own root.
	upload(t, bob, "../alice/secret.txt", []byte("bob"))
	if got, _ := e.object("alice/secret.txt"); string(got) != "alice only" {
		t.Fatalf("alice's object was overwritten: %q", got)
	}
	if _, ok := e.object("bob/alice/secret.txt"); !ok {
		t.Fatal("bob's write did not land under bob/")
	}
}

func TestPrefix(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Prefix += "tenants/" })
	upload(t, e.sftp("alice"), "/x.txt", []byte("x"))
	if _, ok := e.object("tenants/alice/x.txt"); !ok {
		t.Fatal("object not written under the configured prefix")
	}
}

// Users may live in buckets of their own, at the bucket root or under a
// prefix, and still never reach another user's files.
func TestUsersOnTheirOwnBuckets(t *testing.T) {
	const other = "other-bucket"
	var own *s3.Client
	e := newEnv(t, func(c *Config) {
		own = c.Client
		c.Users["carol"] = User{Password: "carol-pw", Bucket: other} // the bucket root
		c.Users["dave"] = User{Password: "dave-pw", Bucket: c.Bucket, Root: c.Prefix + "incoming/"}
	})
	if e.seen == nil {
		t.Skip("needs a second bucket: in-memory store only")
	}
	ctx := context.Background()
	if _, err := own.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(other)}); err != nil {
		t.Fatal(err)
	}
	inOther := func(key string) bool {
		_, err := own.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(other), Key: aws.String(key)})
		return err == nil
	}

	upload(t, e.sftp("alice"), "/secret.txt", []byte("alice only"))
	carol, dave := e.sftp("carol"), e.sftp("dave")

	// carol: the root of her own bucket.
	upload(t, carol, "/a.txt", []byte("a"))
	if err := carol.Mkdir("/d"); err != nil {
		t.Fatal(err)
	}
	if !inOther("a.txt") || !inOther("d/") {
		t.Fatal("carol's files are not at the root of her bucket")
	}
	if got := names(t, carol, "/"); !slices.Equal(got, []string{"a.txt", "d/"}) {
		t.Fatalf("carol's root lists %v", got)
	}
	if got := download(t, carol, "/a.txt"); string(got) != "a" {
		t.Fatalf("carol read %q", got)
	}
	// Traversal and renames stay in her bucket.
	upload(t, carol, "../../x.txt", []byte("x"))
	if err := carol.Rename("/a.txt", "/../"+e.bucket+"/a.txt"); err != nil {
		t.Fatal(err)
	}
	if !inOther("x.txt") || !inOther(e.bucket+"/a.txt") {
		t.Fatal("carol's traversal or rename left her bucket")
	}
	if _, ok := e.object("a.txt"); ok {
		t.Fatal("carol's rename reached the default bucket")
	}
	if _, err := carol.Open("/../alice/secret.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("carol opened alice's file: %v", err)
	}
	// The root itself has no key at the bucket root: it cannot be changed.
	for name, op := range map[string]func() error{
		"Mkdir /":           func() error { return carol.Mkdir("/") },
		"Remove /":          func() error { return carol.Remove("/") },
		"RemoveDirectory /": func() error { return carol.RemoveDirectory("/") },
		"Rename / to /y":    func() error { return carol.Rename("/", "/y") },
		"Rename to /":       func() error { return carol.Rename("/x.txt", "/") },
		"Open / to read": func() error {
			f, err := carol.Open("/")
			if err == nil {
				_, err = f.Read(make([]byte, 1))
				f.Close()
			}
			return err
		},
		"Create /": func() error {
			f, err := carol.Create("/")
			if err == nil {
				err = f.Close()
			}
			return err
		},
	} {
		if err := op(); !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s: err = %v, want permission denied", name, err)
		}
	}
	if !inOther("x.txt") {
		t.Fatal("a refused operation on / removed x.txt")
	}

	// dave: a prefix in the default bucket, beside alice's tree.
	upload(t, dave, "/b.txt", []byte("b"))
	if _, ok := e.object("incoming/b.txt"); !ok {
		t.Fatal("dave's file is not under incoming/")
	}
	if got := names(t, dave, "/"); !slices.Equal(got, []string{"b.txt"}) {
		t.Fatalf("dave's root lists %v", got)
	}
	if _, err := dave.Open("/../alice/secret.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dave opened alice's file: %v", err)
	}
}

// Store errors other than "not found" reach the client as failures, and the
// session stays usable.
func TestStoreErrorsAreReported(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.Users["carol"] = User{Password: "carol-pw", Bucket: "no-such-bucket-sftp-s3-test"}
	})
	carol := e.sftp("carol")
	if _, err := carol.ReadDir("/"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("ReadDir: err = %v, want a failure other than not-exist", err)
	}
	if _, err := carol.Stat("/x"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("Stat: err = %v, want a failure other than not-exist", err)
	}
	if err := carol.RemoveDirectory("/d"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("RemoveDirectory: err = %v, want a failure other than not-exist", err)
	}
	if _, err := carol.Getwd(); err != nil {
		t.Errorf("session unusable after errors: %v", err)
	}
}

func (e *env) contentType(key string) string {
	e.t.Helper()
	out, err := e.s3.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: &e.bucket, Key: aws.String(e.base + key)})
	if err != nil {
		e.t.Fatalf("HeadObject(%s): %v", key, err)
	}
	return aws.ToString(out.ContentType)
}

func TestUploadSetsContentTypeFromExtension(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")
	upload(t, c, "/page.html", []byte("<p>hi</p>"))
	upload(t, c, "/blob.unknownext", []byte("x"))

	if got := e.contentType("alice/page.html"); got != "text/html; charset=utf-8" {
		t.Fatalf("page.html Content-Type = %q, want text/html; charset=utf-8", got)
	}
	if got := e.contentType("alice/blob.unknownext"); got != "" && got != "binary/octet-stream" && got != "application/octet-stream" {
		t.Fatalf("blob.unknownext Content-Type = %q, want the store's default", got)
	}
}

func TestRenameSetsContentTypeOfTarget(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")
	upload(t, c, "/page.html.filepart", []byte("<p>hi</p>"))
	if err := c.Rename("/page.html.filepart", "/page.html"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if got := e.contentType("alice/page.html"); got != "text/html; charset=utf-8" {
		t.Fatalf("renamed page.html Content-Type = %q, want text/html; charset=utf-8", got)
	}

	key := e.base + "alice/kept.bin"
	if _, err := e.s3.PutObject(context.Background(), &s3.PutObjectInput{Bucket: &e.bucket, Key: &key,
		Body: bytesReader([]byte("x")), Metadata: map[string]string{"owner": "alice"}, ContentDisposition: aws.String("inline"),
		WebsiteRedirectLocation: aws.String("/elsewhere"), Expires: aws.Time(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))}); err != nil {
		t.Fatal(err)
	}
	before, err := e.s3.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: &e.bucket, Key: &key})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Rename("/kept.bin", "/kept.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	out, err := e.s3.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: &e.bucket, Key: aws.String(e.base + "alice/kept.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if out.Metadata["owner"] != "alice" || aws.ToString(out.ContentDisposition) != "inline" || aws.ToString(out.WebsiteRedirectLocation) != "/elsewhere" {
		t.Fatalf("rename dropped metadata: %v, Content-Disposition %q, redirect %q",
			out.Metadata, aws.ToString(out.ContentDisposition), aws.ToString(out.WebsiteRedirectLocation))
	}
	// Not every store keeps Expires; where it does, the rename must too.
	if want := aws.ToString(before.ExpiresString); want != "" && aws.ToString(out.ExpiresString) != want {
		t.Fatalf("rename changed Expires from %q to %q", want, aws.ToString(out.ExpiresString))
	}

	if err := c.Rename("/missing.html", "/x.html"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Rename missing = %v, want ErrNotExist", err)
	}
}

// A self-rename must not reach the copy: retyping makes S3 accept a copy
// onto itself, and the delete that follows would then remove the file.
func TestRenameOntoItselfKeepsTheFile(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")
	e.put("alice/page.html", []byte("<p>hi</p>"))
	for _, rename := range []func(string, string) error{c.Rename, c.PosixRename} {
		for _, target := range []string{"/page.html", "/x/../page.html"} {
			if err := rename("/page.html", target); err != nil {
				t.Fatalf("Rename to %s: %v", target, err)
			}
			if got, ok := e.object("alice/page.html"); !ok || string(got) != "<p>hi</p>" {
				t.Fatalf("after renaming onto %s the object is %q, %v", target, got, ok)
			}
		}
		if err := rename("/missing.html", "/missing.html"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("self-rename of a missing file = %v, want ErrNotExist", err)
		}
	}
}

func TestRenameUnknownExtensionKeepsType(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")
	upload(t, c, "/big.html", make([]byte, 6<<20)) // multipart
	if got := e.contentType("alice/big.html"); got != "text/html; charset=utf-8" {
		t.Fatalf("multipart upload Content-Type = %q", got)
	}
	if err := c.Rename("/big.html", "/big.unknownext"); err != nil {
		t.Fatal(err)
	}
	if got := e.contentType("alice/big.unknownext"); got != "text/html; charset=utf-8" {
		t.Fatalf("lost multipart upload type: %q", got)
	}
}

func TestRenameKeysThatNeedEncoding(t *testing.T) {
	e := newEnv(t)
	c := e.sftp("alice")
	for _, name := range []string{"a b.txt", "a+b.txt", "a%20b.txt", "a?b=c&d.txt", "報告.html", "a#b.txt", "sub dir/a+b.txt", "資料夾/報告.html"} {
		upload(t, c, "/"+name+".filepart", []byte(name))
		if err := c.Rename("/"+name+".filepart", "/"+name); err != nil {
			t.Fatalf("Rename(%q): %v", name, err)
		}
		if got, ok := e.object("alice/" + name); !ok || string(got) != name {
			t.Fatalf("%q after rename = %q, %v", name, got, ok)
		}
		if _, ok := e.object("alice/" + name + ".filepart"); ok {
			t.Fatalf("rename of %q left the source", name)
		}
	}
}

func TestUploadOpenFlags(t *testing.T) {
	e := newEnv(t)
	e.put("alice/existing.txt", []byte("original"))
	c := e.sftp("alice")

	// Append is unsupported (both on existing and missing targets).
	isOpUnsupported := func(err error) bool {
		var se *sftp.StatusError
		return errors.As(err, &se) && se.FxCode() == sftp.ErrSSHFxOpUnsupported
	}
	for _, flags := range []int{os.O_WRONLY | os.O_APPEND, os.O_WRONLY | os.O_CREATE | os.O_APPEND} {
		if f, err := c.OpenFile("/existing.txt", flags); err == nil {
			f.Close()
			t.Fatalf("OpenFile(/existing.txt, %#x) succeeded; want ErrSSHFxOpUnsupported", flags)
		} else if !isOpUnsupported(err) {
			t.Fatalf("OpenFile(/existing.txt, %#x) = %v, want ErrSSHFxOpUnsupported", flags, err)
		}
	}
	if f, err := c.OpenFile("/new-append.txt", os.O_WRONLY|os.O_CREATE|os.O_APPEND); err == nil {
		f.Close()
		t.Fatal("OpenFile(/new-append.txt, O_APPEND) succeeded")
	} else if !isOpUnsupported(err) {
		t.Fatalf("OpenFile(/new-append.txt, O_APPEND) = %v, want ErrSSHFxOpUnsupported", err)
	}
	if got, ok := e.object("alice/existing.txt"); !ok || string(got) != "original" {
		t.Fatalf("existing.txt after refused append = %q, %v", got, ok)
	}
	if _, ok := e.object("alice/new-append.txt"); ok {
		t.Fatal("new-append.txt was created despite refused append")
	}

	// O_CREATE|O_EXCL fails immediately when the target exists.
	if f, err := c.OpenFile("/existing.txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL); err == nil {
		f.Close()
		t.Fatal("OpenFile(/existing.txt, O_EXCL) succeeded")
	}
	if got, ok := e.object("alice/existing.txt"); !ok || string(got) != "original" {
		t.Fatalf("existing.txt after refused O_EXCL = %q, %v", got, ok)
	}

	// O_CREATE|O_EXCL succeeds when the target does not exist.
	f, err := c.OpenFile("/exclusive.txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatalf("OpenFile(/exclusive.txt, O_EXCL): %v", err)
	}
	if _, err := f.Write([]byte("fresh")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close(/exclusive.txt): %v", err)
	}
	if got, ok := e.object("alice/exclusive.txt"); !ok || string(got) != "fresh" {
		t.Fatalf("exclusive.txt = %q, %v", got, ok)
	}

	// O_CREATE|O_EXCL race: object created after OpenFile cannot be overwritten on Close.
	raced, err := c.OpenFile("/race.txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatalf("OpenFile(/race.txt, O_EXCL): %v", err)
	}
	e.put("alice/race.txt", []byte("winner"))
	if _, err := raced.Write([]byte("loser")); err != nil {
		t.Fatal(err)
	}
	if err := raced.Close(); err == nil {
		t.Fatal("Close(/race.txt) succeeded after concurrent create")
	}
	if got, ok := e.object("alice/race.txt"); !ok || string(got) != "winner" {
		t.Fatalf("race.txt = %q, %v; want winner", got, ok)
	}

	// Multipart (>5 MiB) O_CREATE|O_EXCL succeeds when missing and fails on concurrent create.
	big := randBytes(t, 6<<20)
	fBig, err := c.OpenFile("/exclusive-big.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatalf("OpenFile(/exclusive-big.bin, O_EXCL): %v", err)
	}
	if _, err := fBig.ReadFrom(bytes.NewReader(big)); err != nil {
		t.Fatal(err)
	}
	if err := fBig.Close(); err != nil {
		t.Fatalf("Close(/exclusive-big.bin): %v", err)
	}
	if got, ok := e.object("alice/exclusive-big.bin"); !ok || !bytes.Equal(got, big) {
		t.Fatalf("exclusive-big.bin: ok=%v, len=%d; want %d bytes", ok, len(got), len(big))
	}

	racedBig, err := c.OpenFile("/race-big.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatalf("OpenFile(/race-big.bin, O_EXCL): %v", err)
	}
	e.put("alice/race-big.bin", []byte("winner"))
	if _, err := racedBig.ReadFrom(bytes.NewReader(big)); err != nil {
		t.Fatal(err)
	}
	if err := racedBig.Close(); err == nil {
		t.Fatal("Close(/race-big.bin) succeeded after concurrent create")
	}
	if got, ok := e.object("alice/race-big.bin"); !ok || string(got) != "winner" {
		t.Fatalf("race-big.bin = %q, %v; want winner", got, ok)
	}

	// Store error other than NotFound during O_EXCL HeadObject fails OpenFile.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	eErr := newEnv(t, func(cfg *Config) {
		cfg.Client = s3.New(s3.Options{
			Region:       "us-east-1",
			BaseEndpoint: aws.String(srv.URL),
			UsePathStyle: true,
			Credentials:  credentials.NewStaticCredentialsProvider("test", "test", ""),
		})
	})
	if f, err := eErr.sftp("alice").OpenFile("/x.txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL); err == nil {
		f.Close()
		t.Fatal("OpenFile on forbidden store with O_EXCL succeeded")
	}
}
