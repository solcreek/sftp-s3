package gateway

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
	"github.com/pkg/sftp"
)

func TestValidatePermissions(t *testing.T) {
	for _, valid := range [][]string{
		nil,
		{"read"},
		{"write"},
		{"delete"},
		{"read", "write"},
		{"read", "delete"},
		{"write", "delete"},
		{"read", "write", "delete"},
		{"delete", "write", "read"},
	} {
		if err := ValidatePermissions(valid); err != nil {
			t.Errorf("ValidatePermissions(%v) = %v, want nil", valid, err)
		}
		u := User{Password: "pw", Bucket: "b", Permissions: valid}
		if err := u.Validate(); err != nil {
			t.Errorf("User.Validate(%v) = %v, want nil", valid, err)
		}
	}

	for name, invalid := range map[string]struct {
		perms []string
		want  string
	}{
		"empty":     {[]string{}, "must not be empty"},
		"unknown":   {[]string{"admin"}, "unknown permission"},
		"duplicate": {[]string{"read", "read"}, "duplicate permission"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidatePermissions(invalid.perms); err == nil || !strings.Contains(err.Error(), invalid.want) {
				t.Fatalf("ValidatePermissions(%v) = %v, want %q", invalid.perms, err, invalid.want)
			}
			u := User{Password: "pw", Bucket: "b", Permissions: invalid.perms}
			if err := u.Validate(); err == nil || !strings.Contains(err.Error(), invalid.want) {
				t.Fatalf("User.Validate(%v) = %v, want %q", invalid.perms, err, invalid.want)
			}
		})
	}
}

func TestPermissionsMatrix(t *testing.T) {
	modes := []struct {
		name      string
		perms     []string
		wantRead  bool
		wantWrite bool
		wantDel   bool
	}{
		{"default_nil", nil, true, true, true},
		{"full", []string{"read", "write", "delete"}, true, true, true},
		{"read_only", []string{"read"}, true, false, false},
		{"write_only", []string{"write"}, false, true, false},
		{"no_delete", []string{"read", "write"}, true, true, false},
		{"delete_only", []string{"delete"}, false, false, true},
		{"read_delete", []string{"read", "delete"}, true, false, true},
		{"write_delete", []string{"write", "delete"}, false, true, true},
	}

	assertDenied := func(t *testing.T, err error, op string) {
		t.Helper()
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("%s: err = %v, want permission denied", op, err)
		}
	}

	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			logs := captureJSON(t)
			e := newEnv(t, func(c *Config) {
				c.drainGrace = 20 * time.Millisecond
				c.Users["u"] = User{Password: "u-pw", Permissions: m.perms}
			})
			e.put("u/existing.txt", []byte("orig"))
			e.put("u/delme.txt", []byte("bye"))
			e.put("u/emptydir/", nil)
			e.put("u/existingdir/", []byte("keep-marker"))
			e.put("u/ren.txt", []byte("ren"))
			e.put("u/pren.txt", []byte("pren"))

			c, closeSess := openSFTP(t, e, "u", "u-pw")

			// 1. get (Fileread)
			if r, err := c.Open("/existing.txt"); !m.wantRead {
				if r != nil {
					r.Close()
				}
				assertDenied(t, err, "Open")
			} else if err != nil {
				t.Fatalf("Open allowed failed: %v", err)
			} else {
				data, err := io.ReadAll(r)
				r.Close()
				if err != nil || string(data) != "orig" {
					t.Fatalf("ReadAll = %q, %v", data, err)
				}
			}

			// 2. ls (Filelist List)
			if entries, err := c.ReadDir("/"); !m.wantRead {
				assertDenied(t, err, "ReadDir")
			} else if err != nil || len(entries) == 0 {
				t.Fatalf("ReadDir allowed = (%d entries, %v)", len(entries), err)
			}

			// 3. stat / lstat (Filelist Stat/Lstat)
			if _, err := c.Stat("/existing.txt"); !m.wantRead {
				assertDenied(t, err, "Stat")
			} else if err != nil {
				t.Fatalf("Stat allowed failed: %v", err)
			}
			if _, err := c.Lstat("/existing.txt"); !m.wantRead {
				assertDenied(t, err, "Lstat")
			} else if err != nil {
				t.Fatalf("Lstat allowed failed: %v", err)
			}

			// 4. put new file (Filewrite)
			if f, err := c.Create("/new.txt"); !m.wantWrite {
				if f != nil {
					f.Close()
				}
				assertDenied(t, err, "Create(/new.txt)")
				if _, ok := e.object("u/new.txt"); ok {
					t.Fatal("denied Create(/new.txt) created an S3 object")
				}
			} else if err != nil {
				t.Fatalf("Create(/new.txt) allowed failed: %v", err)
			} else {
				if _, err := f.Write([]byte("new-data")); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				if got, ok := e.object("u/new.txt"); !ok || string(got) != "new-data" {
					t.Fatalf("u/new.txt = (%q, %v)", got, ok)
				}
			}

			// 5. put overwrite existing file (requires write + delete)
			if f, err := c.Create("/existing.txt"); !(m.wantWrite && m.wantDel) {
				if f != nil {
					f.Close()
				}
				assertDenied(t, err, "overwrite Create(/existing.txt)")
				if got, ok := e.object("u/existing.txt"); !ok || string(got) != "orig" {
					t.Fatalf("denied overwrite changed u/existing.txt: (%q, %v)", got, ok)
				}
			} else if err != nil {
				t.Fatalf("overwrite Create(/existing.txt) allowed failed: %v", err)
			} else {
				if _, err := f.Write([]byte("replaced")); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				if got, ok := e.object("u/existing.txt"); !ok || string(got) != "replaced" {
					t.Fatalf("u/existing.txt = (%q, %v)", got, ok)
				}
			}

			// 6. put O_CREATE|O_EXCL on existing file returns file-already-exists (not
			//    permission denied) when write is allowed, or ErrPermission when write is denied.
			if f, err := c.OpenFile("/existing.txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL); !m.wantWrite {
				if f != nil {
					f.Close()
				}
				assertDenied(t, err, "excl Create(/existing.txt)")
			} else {
				if f != nil {
					f.Close()
				}
				if err == nil || errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "file already exists") {
					t.Fatalf("excl on existing: err = %v, want file already exists", err)
				}
			}

			// 7. mkdir (Filecmd Mkdir) and no-overwrite of existing dir marker
			if err := c.Mkdir("/newdir"); !m.wantWrite {
				assertDenied(t, err, "Mkdir")
				if _, ok := e.object("u/newdir/"); ok {
					t.Fatal("denied Mkdir created marker")
				}
			} else if err != nil {
				t.Fatalf("Mkdir allowed failed: %v", err)
			}
			if err := c.Mkdir("/existingdir"); !(m.wantWrite && m.wantDel) {
				assertDenied(t, err, "Mkdir(/existingdir)")
				if got, ok := e.object("u/existingdir/"); !ok || string(got) != "keep-marker" {
					t.Fatalf("denied Mkdir(/existingdir) changed marker: (%q, %v)", got, ok)
				}
			} else if err != nil {
				t.Fatalf("Mkdir(/existingdir) allowed failed: %v", err)
			}

			// 8. setstat (Filecmd Setstat)
			if err := c.Chmod("/existing.txt", 0o600); !m.wantWrite {
				assertDenied(t, err, "Setstat")
			} else if err != nil {
				t.Fatalf("Setstat allowed failed: %v", err)
			}

			// 9. rm (Filecmd Remove)
			if err := c.Remove("/delme.txt"); !m.wantDel {
				assertDenied(t, err, "Remove")
				if _, ok := e.object("u/delme.txt"); !ok {
					t.Fatal("denied Remove deleted object")
				}
			} else if err != nil {
				t.Fatalf("Remove allowed failed: %v", err)
			} else if _, ok := e.object("u/delme.txt"); ok {
				t.Fatal("Remove left object behind")
			}

			// 10. rmdir (Filecmd Rmdir)
			if err := c.RemoveDirectory("/emptydir"); !m.wantDel {
				assertDenied(t, err, "Rmdir")
				if _, ok := e.object("u/emptydir/"); !ok {
					t.Fatal("denied Rmdir deleted dir marker")
				}
			} else if err != nil {
				t.Fatalf("Rmdir allowed failed: %v", err)
			}

			// 11. rename and posix-rename (require write + delete)
			if err := c.Rename("/ren.txt", "/ren2.txt"); !(m.wantWrite && m.wantDel) {
				assertDenied(t, err, "Rename")
				if _, ok := e.object("u/ren.txt"); !ok {
					t.Fatal("denied Rename removed source")
				}
				if _, ok := e.object("u/ren2.txt"); ok {
					t.Fatal("denied Rename created destination")
				}
			} else if err != nil {
				t.Fatalf("Rename allowed failed: %v", err)
			}
			if err := c.PosixRename("/pren.txt", "/pren2.txt"); !(m.wantWrite && m.wantDel) {
				assertDenied(t, err, "PosixRename")
				if _, ok := e.object("u/pren.txt"); !ok {
					t.Fatal("denied PosixRename removed source")
				}
			} else if err != nil {
				t.Fatalf("PosixRename allowed failed: %v", err)
			}

			closeSess()
			evs := stopAndCollect(t, e, logs)

			wantDenied := func(op string, shouldFail bool) {
				t.Helper()
				var foundFailed bool
				for _, ev := range evs {
					if ev["audit"] == op && ev["result"] == "failed" && strings.Contains(fmt.Sprint(ev["error"]), "permission denied") {
						foundFailed = true
						break
					}
				}
				if foundFailed != shouldFail {
					t.Errorf("audit failed permission-denied %q: found=%v want=%v (events=%v)", op, foundFailed, shouldFail, evs)
				}
			}
			wantDenied(evDownload, !m.wantRead)
			wantDenied(evList, !m.wantRead)
			wantDenied(evStat, !m.wantRead)
			wantDenied(evUpload, !m.wantWrite || !(m.wantWrite && m.wantDel))
			wantDenied(evMkdir, !m.wantWrite || !(m.wantWrite && m.wantDel))
			wantDenied(evSetstat, !m.wantWrite)
			wantDenied(evRemove, !m.wantDel)
			wantDenied(evRmdir, !m.wantDel)
			wantDenied(evRename, !(m.wantWrite && m.wantDel))

			gotMetrics := scrape(t, e.srv)
			wantListFailed, wantStatFailed := 0.0, 0.0
			if !m.wantRead {
				wantListFailed, wantStatFailed = 1, 2
			}
			if got := gotMetrics[series("sftp_s3_operations_total", "op", evList, "result", "failed")]; got != wantListFailed {
				t.Errorf("metric list failed = %v, want %v", got, wantListFailed)
			}
			if got := gotMetrics[series("sftp_s3_operations_total", "op", evStat, "result", "failed")]; got != wantStatFailed {
				t.Errorf("metric stat failed = %v, want %v", got, wantStatFailed)
			}
		})
	}
}

func openSFTP(t *testing.T, e *env, user, pass string) (*sftp.Client, func()) {
	t.Helper()
	conn, err := e.sshDial(user, pass)
	if err != nil {
		t.Fatal(err)
	}
	c, err := sftp.NewClient(conn)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return c, func() {
		c.Close()
		conn.Close()
	}
}

func TestNoOverwriteConcurrentRaceProtectedByIfNoneMatch(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()

	var sawIfNoneMatch atomic.Bool
	var raced atomic.Bool
	var envRef *env
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			if r.Header.Get("If-None-Match") == "*" {
				sawIfNoneMatch.Store(true)
			}
			// Simulate another writer creating the object after our initial HEAD check.
			if r.URL.Path == "/"+testBucket+"/alice/raced.txt" && raced.CompareAndSwap(false, true) {
				envRef.put("alice/raced.txt", []byte("winner"))
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	logs := captureJSON(t)
	e := newEnv(t, func(c *Config) {
		c.drainGrace = 20 * time.Millisecond
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
		c.Users = map[string]User{"alice": {Password: "alice-pw", Permissions: []string{"read", "write"}}}
	})
	envRef = e

	c, closeSess := openSFTP(t, e, "alice", "alice-pw")
	f, err := c.Create("/raced.txt")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	_, _ = f.Write([]byte("loser"))
	if err := f.Close(); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Close = %v, want permission denied on concurrent create with If-None-Match: *", err)
	}
	if !sawIfNoneMatch.Load() {
		t.Fatal("PutObject did not send If-None-Match: *")
	}
	if got, ok := e.object("alice/raced.txt"); !ok || string(got) != "winner" {
		t.Fatalf("alice/raced.txt = (%q, %v), want winner intact", got, ok)
	}

	// Normal new upload without race also carries If-None-Match: * and succeeds.
	sawIfNoneMatch.Store(false)
	f2, err := c.Create("/clean.txt")
	if err != nil {
		t.Fatalf("Create(/clean.txt): %v", err)
	}
	if _, err := f2.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := f2.Close(); err != nil {
		t.Fatalf("Close(/clean.txt): %v", err)
	}
	if !sawIfNoneMatch.Load() {
		t.Fatal("clean upload did not send If-None-Match: *")
	}

	closeSess()
	evs := stopAndCollect(t, e, logs)
	var foundDenied bool
	for _, ev := range evs {
		if ev["audit"] == evUpload && ev["result"] == "failed" && strings.Contains(fmt.Sprint(ev["error"]), "permission denied") {
			foundDenied = true
			break
		}
	}
	if !foundDenied {
		t.Fatalf("expected failed upload audit event with permission denied, got %v", evs)
	}
}

func TestPermissionsReloadAcrossSetUsers(t *testing.T) {
	e := newEnv(t)
	e.put("alice/f.txt", []byte("orig"))

	// Session logged in under full access keeps full permissions across SetUsers.
	oldSess, closeOld := openSFTP(t, e, "alice", "alice-pw")
	defer closeOld()

	perms := []string{"read"}
	if err := e.srv.SetUsers(map[string]User{
		"alice": {Password: "alice-pw", Permissions: perms},
	}); err != nil {
		t.Fatal(err)
	}
	// Mutating the caller's slice after SetUsers must not alter server state.
	perms[0] = "write"

	// Old session can still write & delete.
	if f, err := oldSess.Create("/old-ok.txt"); err != nil {
		t.Fatalf("old session Create: %v", err)
	} else {
		_, _ = f.Write([]byte("ok"))
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := oldSess.Remove("/old-ok.txt"); err != nil {
		t.Fatalf("old session Remove: %v", err)
	}

	// New session gets ["read"] only.
	newSess, closeNew := openSFTP(t, e, "alice", "alice-pw")
	defer closeNew()
	if _, err := newSess.ReadDir("/"); err != nil {
		t.Fatalf("new session ReadDir: %v", err)
	}
	if f, err := newSess.Create("/blocked.txt"); !errors.Is(err, os.ErrPermission) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("new session Create = %v, want permission denied", err)
	}
}

// Verify decodePerms handles encoded tokens round-trip cleanly.
func TestPermsEncodeDecode(t *testing.T) {
	for p := perms(0); p <= permAll; p++ {
		if got := decodePerms(p.encode()); got != p {
			t.Fatalf("decodePerms(%q) = %v, want %v", p.encode(), got, p)
		}
	}
	// SetUsers returns error on invalid permissions while keeping existing users.
	e := newEnv(t)
	if err := e.srv.SetUsers(map[string]User{"alice": {Password: "alice-pw", Permissions: []string{}}}); err == nil {
		t.Fatal("SetUsers accepted empty permissions")
	}
}
