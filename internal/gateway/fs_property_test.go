package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// storedFile is what the model expects at one key.
type storedFile struct {
	body  []byte
	ctype string
}

// storeContents lists every object under the env's base prefix with its body
// and Content-Type.
func (e *env) storeContents() map[string]storedFile {
	e.t.Helper()
	ctx := context.Background()
	got := map[string]storedFile{}
	pg := s3.NewListObjectsV2Paginator(e.s3, &s3.ListObjectsV2Input{Bucket: &e.bucket, Prefix: aws.String(e.base)})
	for pg.HasMorePages() {
		out, err := pg.NextPage(ctx)
		if err != nil {
			e.t.Fatal(err)
		}
		for _, o := range out.Contents {
			key := strings.TrimPrefix(*o.Key, e.base)
			obj, err := e.s3.GetObject(ctx, &s3.GetObjectInput{Bucket: &e.bucket, Key: o.Key})
			if err != nil {
				e.t.Fatal(err)
			}
			body, err := io.ReadAll(obj.Body)
			obj.Body.Close()
			if err != nil {
				e.t.Fatal(err)
			}
			got[key] = storedFile{body: body, ctype: aws.ToString(obj.ContentType)}
		}
	}
	return got
}

// Over any sequence of uploads, renames (both SFTP flavours, onto itself,
// onto an existing file, of a missing file) and removes, the store holds
// exactly the files the sequence leaves, each with its bytes, and with the
// Content-Type of its name's extension, or for an unknown extension the
// type it had before the rename. Missing sources are reported as missing.
//
// File names include characters that need escaping in a copy request.
func TestPropertyFileOperationsMatchTheModel(t *testing.T) {
	seed := propSeed(t)
	names := []string{"a.html", "a.html.filepart", "b.txt", "c", "d.css", "d.css.filepart", "e.json", "e f.html", "g+h.txt", "i%20j.txt", "k&l=m?.csv", "日本.txt", "sub dir/n+1.txt", "sub dir/n+1.txt.filepart"}
	runs, steps := 12, 25
	if testing.Short() {
		runs = 3
	}
	for run := range runs {
		t.Run(fmt.Sprint(run), func(t *testing.T) {
			r := runRand(seed, run)
			e := newEnv(t)
			c := e.sftp("alice")
			e.put("alice/.probe", nil)
			defaultType := e.contentType("alice/.probe")
			if _, err := e.s3.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &e.bucket, Key: aws.String(e.base + "alice/.probe")}); err != nil {
				t.Fatal(err)
			}

			model := map[string]storedFile{}
			var did []string
			for range steps {
				var op string
				var err error
				var wantMissing bool
				switch r.IntN(5) {
				case 0, 1:
					name := pick(r, names...)
					body := randBytesFrom(r, r.IntN(3000))
					op = fmt.Sprintf("upload %q (%d bytes)", name, len(body))
					upload(t, c, "/"+name, body)
					ctype := contentType(name)
					if ctype == "" {
						ctype = defaultType
					}
					model[name] = storedFile{body: body, ctype: ctype}
				case 2, 3:
					from, to := pick(r, names...), pick(r, names...)
					if r.IntN(5) == 0 {
						to = from
					}
					posix := r.IntN(2) == 0
					op = fmt.Sprintf("rename %q -> %q (posix %v)", from, to, posix)
					if posix {
						err = c.PosixRename("/"+from, "/"+to)
					} else {
						err = c.Rename("/"+from, "/"+to)
					}
					src, ok := model[from]
					wantMissing = !ok
					if ok && from != to {
						if ct := contentType(to); ct != "" {
							src.ctype = ct
						}
						delete(model, from)
						model[to] = src
					}
				default:
					name := pick(r, names...)
					op = fmt.Sprintf("remove %q", name)
					err = c.Remove("/" + name)
					delete(model, name)
				}
				did = append(did, op)
				if wantMissing != errors.Is(err, os.ErrNotExist) || !wantMissing && err != nil {
					t.Fatalf("after %s: %s returned %v, want missing=%v", strings.Join(did[:len(did)-1], "; "), op, err, wantMissing)
				}

				got := e.storeContents()
				for key, f := range got {
					name, ok := strings.CutPrefix(key, "alice/")
					want, inModel := model[name]
					switch {
					case !ok || !inModel:
						t.Fatalf("after %s: the store holds %q, which should not exist", strings.Join(did, "; "), key)
					case !bytes.Equal(f.body, want.body):
						t.Fatalf("after %s: %q holds %d bytes that differ from the %d expected", strings.Join(did, "; "), name, len(f.body), len(want.body))
					case f.ctype != want.ctype:
						t.Fatalf("after %s: %q has Content-Type %q, want %q", strings.Join(did, "; "), name, f.ctype, want.ctype)
					}
				}
				for name := range model {
					if _, ok := got["alice/"+name]; !ok {
						t.Fatalf("after %s: %q is missing from the store", strings.Join(did, "; "), name)
					}
				}
			}
		})
	}
}

// A rename keeps the object's user metadata and other headers, whatever the
// two names; only Content-Type follows the new name's extension. The
// in-memory store keeps few headers and merges metadata into copies, so this
// means most in a conformance run.
func TestPropertyRenameKeepsHeaders(t *testing.T) {
	r := propRand(t)
	names := []string{"a.html", "a.html.filepart", "b.txt", "c", "d.css.filepart", "e.bin"}
	e := newEnv(t)
	c := e.sftp("alice")
	ctx := context.Background()
	for i := range 20 {
		from, to := pick(r, names...), pick(r, names...)
		if from == to {
			continue
		}
		in := &s3.PutObjectInput{Bucket: &e.bucket, Key: aws.String(e.base + "alice/" + from), Body: bytesReader([]byte("x"))}
		if r.IntN(2) == 0 {
			in.ContentType = aws.String(pick(r, "text/plain", "application/x-custom"))
		}
		if r.IntN(2) == 0 {
			in.Metadata = map[string]string{"run": fmt.Sprint(i)}
		}
		if r.IntN(2) == 0 {
			in.CacheControl = aws.String("max-age=60")
		}
		if r.IntN(2) == 0 {
			in.ContentDisposition = aws.String(`attachment; filename="x"`)
		}
		if r.IntN(2) == 0 {
			in.ContentEncoding = aws.String("gzip")
		}
		if r.IntN(2) == 0 {
			in.ContentLanguage = aws.String("en")
		}
		if r.IntN(2) == 0 {
			in.Expires = aws.Time(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC))
		}
		if r.IntN(2) == 0 {
			in.WebsiteRedirectLocation = aws.String("/elsewhere")
		}
		if _, err := e.s3.PutObject(ctx, in); err != nil {
			t.Fatal(err)
		}
		before, err := e.s3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &e.bucket, Key: in.Key})
		if err != nil {
			t.Fatal(err)
		}
		if r.IntN(2) == 0 {
			err = c.PosixRename("/"+from, "/"+to)
		} else {
			err = c.Rename("/"+from, "/"+to)
		}
		if err != nil {
			t.Fatalf("rename %q -> %q: %v", from, to, err)
		}
		after, err := e.s3.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &e.bucket, Key: aws.String(e.base + "alice/" + to)})
		if err != nil {
			t.Fatal(err)
		}
		wantType := contentType(to)
		if wantType == "" {
			wantType = aws.ToString(before.ContentType)
		}
		for _, h := range []struct{ name, got, want string }{
			{"Content-Type", aws.ToString(after.ContentType), wantType},
			{"Cache-Control", aws.ToString(after.CacheControl), aws.ToString(before.CacheControl)},
			{"Content-Disposition", aws.ToString(after.ContentDisposition), aws.ToString(before.ContentDisposition)},
			{"Content-Encoding", aws.ToString(after.ContentEncoding), aws.ToString(before.ContentEncoding)},
			{"Content-Language", aws.ToString(after.ContentLanguage), aws.ToString(before.ContentLanguage)},
			{"Expires", aws.ToString(after.ExpiresString), aws.ToString(before.ExpiresString)},
			{"website redirect", aws.ToString(after.WebsiteRedirectLocation), aws.ToString(before.WebsiteRedirectLocation)},
		} {
			if h.got != h.want {
				t.Fatalf("rename %q -> %q: %s is %q, want %q", from, to, h.name, h.got, h.want)
			}
		}
		if !maps.Equal(after.Metadata, before.Metadata) {
			t.Fatalf("rename %q -> %q: metadata is %v, want %v", from, to, after.Metadata, before.Metadata)
		}
		if err := c.Remove("/" + to); err != nil {
			t.Fatal(err)
		}
	}
}

// For any set of files and directory markers, a listing names each child
// once, as a directory exactly when a marker or a file lies under it, and
// stat agrees with the listing.
func TestPropertyListingNamesEachChildOnce(t *testing.T) {
	seed := propSeed(t)
	runs := 15
	if testing.Short() {
		runs = 3
	}
	for run := range runs {
		t.Run(fmt.Sprint(run), func(t *testing.T) {
			r := runRand(seed, run)
			pageSize := []int32{0, 1, 2, 3}[run%4]
			e := newEnv(t, func(c *Config) { c.listPageSize = pageSize })
			c := e.sftp("alice")
			wantDir := map[string]bool{} // child of /d -> is a directory
			for range 1 + r.IntN(10) {
				child := pick(r, "f1", "f2", "f3.txt", "s1", "s2", "s3")
				if strings.HasPrefix(child, "f") {
					if !wantDir[child] {
						e.put("alice/d/"+child, []byte(child))
						wantDir[child] = false
					}
					continue
				}
				switch r.IntN(3) {
				case 0:
					e.put("alice/d/"+child+"/", nil) // marker only
				case 1:
					e.put("alice/d/"+child+"/x", []byte("x")) // implied by a file
				default:
					e.put("alice/d/"+child+"/", nil)
					e.put("alice/d/"+child+"/sub/y", []byte("y"))
				}
				wantDir[child] = true
			}
			if r.IntN(2) == 0 {
				e.put("alice/d/", nil) // the directory's own marker
			}

			entries, err := c.ReadDir("/d")
			if err != nil {
				t.Fatal(err)
			}
			var seen []string
			for _, fi := range entries {
				if slices.Contains(seen, fi.Name()) {
					t.Fatalf("listing of %v names %q twice", wantDir, fi.Name())
				}
				seen = append(seen, fi.Name())
				isDir, ok := wantDir[fi.Name()]
				if !ok || fi.IsDir() != isDir {
					t.Fatalf("listing of %v has %q (dir %v)", wantDir, fi.Name(), fi.IsDir())
				}
				st, err := c.Stat(path.Join("/d", fi.Name()))
				if err != nil || st.IsDir() != fi.IsDir() || !fi.IsDir() && st.Size() != fi.Size() {
					t.Fatalf("stat of %q = %v, %v; the listing says dir %v, size %d", fi.Name(), st, err, fi.IsDir(), fi.Size())
				}
			}
			if len(seen) != len(wantDir) {
				t.Fatalf("listing of %v has %v", wantDir, seen)
			}
		})
	}
}

func pick[T any](r *rand.Rand, xs ...T) T { return xs[r.IntN(len(xs))] }
