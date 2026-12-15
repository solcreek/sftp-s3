package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/solcreek/sftp-s3/internal/gateway"
)

// Property tests: each states a rule that holds for every input, checks it
// against many generated inputs, and is named after the rule. Fuzz targets
// run their seeds with `go test`; `make fuzz` explores further.

// propRand returns the generator for one property run. A failed run logs its
// seed; PROPERTY_SEED=<seed> replays it.
func propRand(t *testing.T) *rand.Rand {
	t.Helper()
	seed := rand.Uint64()
	if s := os.Getenv("PROPERTY_SEED"); s != "" {
		var err error
		if seed, err = strconv.ParseUint(s, 10, 64); err != nil {
			t.Fatalf("PROPERTY_SEED: %v", err)
		}
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("replay with PROPERTY_SEED=%d", seed)
		}
	})
	return rand.New(rand.NewPCG(seed, seed))
}

func pick[T any](r *rand.Rand, xs ...T) T { return xs[r.IntN(len(xs))] }

// ---------- SFTP_USERS ----------

// Any SFTP_USERS value either fails to load, or loads every entry it holds
// with its credential unchanged: no entry is skipped or cut short.
func FuzzParseUsersDropsNothing(f *testing.F) {
	seedPub, _ := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
	seedKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(seedPub)))
	for _, s := range []string{"alice:pw", "alice:pa,ss", "alice:pw,bob:pw2", "alice:a:b", " alice : pw ",
		"# c\nalice:pw\n\nbob:x,y", "alice:", ":pw", "a.b:pw", "alice:pw,alice:pw2", "alice:$2a$10$x",
		"alice:ssh-ed25519 AAAA", "alice:" + seedKey, "alice:" + seedKey + " a, b\nbob:pw"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		users, err := parseUsers(s)
		if err != nil {
			return
		}
		sep := ","
		if strings.Contains(s, "\n") {
			sep = "\n"
		}
		for _, entry := range strings.Split(s, sep) {
			entry = strings.TrimSpace(entry)
			if entry == "" || strings.HasPrefix(entry, "#") {
				continue
			}
			name, cred, _ := strings.Cut(entry, ":")
			name, cred = strings.TrimSpace(name), strings.TrimSpace(cred)
			u, ok := users[name]
			if !ok {
				t.Fatalf("parseUsers(%q) loaded without the entry %q", s, entry)
			}
			switch credentialKind(cred) {
			case "password":
				if u.Password != cred {
					t.Fatalf("parseUsers(%q): %s's password is %q, want %q", s, name, u.Password, cred)
				}
			case "hash":
				if u.PasswordHash != cred {
					t.Fatalf("parseUsers(%q): %s's hash is %q, want %q", s, name, u.PasswordHash, cred)
				}
			case "key":
				wantKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cred))
				if err != nil {
					t.Fatalf("ParseAuthorizedKey(%q): %v", cred, err)
				}
				if !slices.ContainsFunc(u.Keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), wantKey.Marshal()) }) {
					t.Fatalf("parseUsers(%q): %s is missing key %q", s, name, cred)
				}
			case "bad key":
				t.Fatalf("parseUsers(%q) accepted unreadable key in %q", s, entry)
			}
		}
	})
}

// Users written out in either SFTP_USERS layout load back as written.
func TestPropertyUsersRoundTrip(t *testing.T) {
	r := propRand(t)
	hashBytes, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	hash := string(hashBytes)
	genKey := func() (string, ssh.PublicKey) {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), k
	}
	key1Str, key1 := genKey()
	key2Raw, key2 := genKey()
	key2Str := key2Raw + " user@host, laptop" // comma in comment, valid in newline layout

	const alphabet = "abcXYZ019:#$@!=. -_"
	type wantUser struct {
		password string
		hash     string
		keys     []ssh.PublicKey
		keyLines []string
	}
	for range 1000 {
		multiline := r.IntN(2) == 0
		want := map[string]*wantUser{}
		for range 1 + r.IntN(5) {
			name := pick(r, "alice", "bob", "carol", "d_e", "f-g", "H1")
			u := want[name]
			if u == nil {
				u = &wantUser{}
				want[name] = u
			}
			switch r.IntN(4) {
			case 0, 1:
				if u.password != "" || u.hash != "" {
					continue
				}
				var pw strings.Builder
				for range 1 + r.IntN(12) {
					pw.WriteByte(alphabet[r.IntN(len(alphabet))])
				}
				p := strings.TrimSpace(pw.String())
				if p == "" || credentialKind(p) != "password" {
					continue
				}
				u.password = p
			case 2:
				if u.password != "" || u.hash != "" {
					continue
				}
				u.hash = hash
			default:
				if multiline && r.IntN(2) == 0 {
					u.keys = append(u.keys, key2)
					u.keyLines = append(u.keyLines, key2Str)
				} else {
					u.keys = append(u.keys, key1)
					u.keyLines = append(u.keyLines, key1Str)
				}
			}
		}
		var entries []string
		for _, name := range slices.Sorted(maps.Keys(want)) {
			u := want[name]
			if u.password == "" && u.hash == "" && len(u.keys) == 0 {
				delete(want, name)
				continue
			}
			if u.password != "" {
				entries = append(entries, name+":"+u.password)
			}
			if u.hash != "" {
				entries = append(entries, name+":"+u.hash)
			}
			for _, kl := range u.keyLines {
				entries = append(entries, name+":"+kl)
			}
		}
		if len(entries) == 0 {
			continue
		}
		r.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })
		value := strings.Join(entries, ",")
		if multiline {
			value = "# users\n\n" + strings.Join(entries, "\n  \n") + "\n"
		}
		users, err := parseUsers(value)
		if err != nil {
			t.Fatalf("parseUsers(%q): %v", value, err)
		}
		if len(users) != len(want) {
			t.Fatalf("parseUsers(%q) loaded %d users, want %d", value, len(users), len(want))
		}
		for _, name := range slices.Sorted(maps.Keys(want)) {
			w, got := want[name], users[name]
			if got.Password != w.password || got.PasswordHash != w.hash || len(got.Keys) != len(w.keys) {
				t.Fatalf("parseUsers(%q): %s = %+v, want pw=%q hash=%q %d keys", value, name, got, w.password, w.hash, len(w.keys))
			}
			for i, wk := range w.keys {
				if !slices.ContainsFunc(got.Keys, func(gk ssh.PublicKey) bool { return bytes.Equal(gk.Marshal(), wk.Marshal()) }) {
					t.Fatalf("parseUsers(%q): %s missing key %d", value, name, i)
				}
			}
		}
	}
}

// ---------- import-sftpgo ----------

func testHostSigner(tb testing.TB) ssh.Signer {
	tb.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		tb.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		tb.Fatal(err)
	}
	return signer
}

// Whatever the dump, a successful import is a users file the gateway loads.
func FuzzConvertSFTPGoOutputLoads(f *testing.F) {
	hostKey := testHostSigner(f)
	for _, s := range []string{`{"users":[]}`, `{"users":null}`, `{}`, `[]`,
		`{"users":[{"username":"a","status":1,"password":"$2a$04$abcdefghijklmnopqrstuuO6ixG2ENP5Y6XNbg6oEf8U4PdHQh5Gy","filesystem":{"provider":1,"s3config":{"bucket":"b"}}}]}`,
		`{"users":[{"username":"a","status":1,"password":"$2a$04$abcdefghijklmnopqrstuuO6ixG2ENP5Y6XNbg6oEf8U4PdHQh5Gy","filesystem":{"provider":1,"s3config":{"bucket":"a/b"}}},{"username":"c","status":1,"password":"$2a$04$abcdefghijklmnopqrstuuO6ixG2ENP5Y6XNbg6oEf8U4PdHQh5Gy","filesystem":{"provider":1,"s3config":{"bucket":"b","key_prefix":"a//b/"}}}]}`,
		`{"users":[{"username":"a","status":1,"password":"$2a$04$abcdefghijklmnopqrstuuO6ixG2ENP5Y6XNbg6oEf8U4PdHQh5Gy","filesystem":{"provider":1,"s3config":{"bucket":"b"}}},{"username":"a","status":1,"password":"$2a$04$abcdefghijklmnopqrstuuO6ixG2ENP5Y6XNbg6oEf8U4PdHQh5Gy","filesystem":{"provider":1,"s3config":{"bucket":"b"}}}]}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, dump []byte) {
		out, err := convertSFTPGo(dump, io.Discard)
		if err != nil {
			return
		}
		users, err := parseUsersJSON(out, "", "")
		if err != nil {
			t.Fatalf("import of %q wrote a users file that does not load: %v\n%s", dump, err, out)
		}
		if _, err := gateway.New(gateway.Config{Client: &s3.Client{}, HostKeys: []ssh.Signer{hostKey}, Users: users}); err != nil {
			t.Fatalf("import of %q wrote a users file the gateway refuses: %v\n%s", dump, err, out)
		}
	})
}

// For generated dumps: the users file loads in the gateway; it holds each name
// once; it holds no user SFTPGo kept off SFTP (disabled, expired, SSH denied,
// a second factor or TOTP over SSH); and no credential whose login method
// SFTPGo denied.
func TestPropertyImportedUsersLoadAndKeepSFTPGoDenials(t *testing.T) {
	r := propRand(t)
	hostKey := testHostSigner(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	type user = map[string]any
	pastExp := time.Now().Add(-time.Hour).UnixMilli()
	futureExp := time.Now().Add(time.Hour).UnixMilli()
	for range 500 {
		users := []user{}
		for range r.IntN(6) {
			var denied []string
			for _, m := range []string{"password", "password-over-SSH", "publickey", "keyboard-interactive"} {
				if r.IntN(5) == 0 {
					denied = append(denied, m)
				}
			}
			var keys []string
			for range r.IntN(3) {
				keys = append(keys, pick(r, key, "ssh-ed25519 garbage", "not a key"))
			}
			users = append(users, user{
				"username":        pick(r, "alice", "bob", "carol", "a b", "x/y", ".", "", "d.e"),
				"status":          pick(r, 1, 1, 1, 0),
				"expiration_date": pick(r, int64(0), int64(0), pastExp, futureExp),
				"password":        pick(r, string(hash), string(hash), "", "plain", "$argon2id$v=19$x"),
				"public_keys":     keys,
				"permissions":     pick(r, map[string][]string{"/": {"*"}}, map[string][]string{"/": {"list"}}),
				"filters": map[string]any{
					"denied_login_methods": denied,
					"denied_protocols":     pick(r, []string{}, []string{}, []string{"SSH"}, []string{"FTP"}),
					"two_factor_protocols": pick(r, []string{}, []string{}, []string{"SSH"}),
					"totp_config": map[string]any{
						"enabled":   pick(r, false, false, true),
						"protocols": pick(r, []string{}, []string{"SSH"}, []string{"FTP"}),
					},
				},
				"filesystem": map[string]any{
					"provider": pick(r, 1, 1, 1, 0),
					"s3config": map[string]any{
						"bucket":     pick(r, "b", "b", "other", "", "a/b"),
						"key_prefix": pick(r, "", "p/", "p/q/", "/p/", "p", "p//q/", "p/../q/"),
					},
				},
			})
		}
		dump, _ := json.Marshal(map[string]any{"users": users})

		out, err := convertSFTPGo(dump, io.Discard)
		if err != nil {
			if err.Error() != "no user to import" {
				t.Fatalf("import of %s: %v", dump, err)
			}
			continue
		}
		parsed, err := parseUsersJSON(out, "", "")
		if err != nil {
			t.Fatalf("import of %s wrote a users file that does not load: %v\n%s", dump, err, out)
		}
		if _, err := gateway.New(gateway.Config{Client: &s3.Client{}, HostKeys: []ssh.Signer{hostKey}, Users: parsed}); err != nil {
			t.Fatalf("import of %s wrote a users file the gateway refuses: %v\n%s", dump, err, out)
		}
		var file importedFile
		if err := json.Unmarshal(out, &file); err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, iu := range file.Users {
			if slices.Contains(names, iu.Username) {
				t.Fatalf("import of %s lists %q twice", dump, iu.Username)
			}
			names = append(names, iu.Username)
			// The first entry with the name is the one imported.
			var su user
			for _, u := range users {
				if u["username"] == iu.Username {
					su = u
					break
				}
			}
			filters := su["filters"].(map[string]any)
			denied := filters["denied_login_methods"].([]string)
			totp := filters["totp_config"].(map[string]any)
			switch {
			case su["status"] != 1:
				t.Fatalf("import of %s kept %q, disabled in SFTPGo", dump, iu.Username)
			case su["expiration_date"].(int64) == pastExp:
				t.Fatalf("import of %s kept %q, expired in SFTPGo", dump, iu.Username)
			case slices.Contains(filters["denied_protocols"].([]string), "SSH"):
				t.Fatalf("import of %s kept %q, denied SSH in SFTPGo", dump, iu.Username)
			case slices.Contains(filters["two_factor_protocols"].([]string), "SSH"):
				t.Fatalf("import of %s kept %q, who needs a second factor over SSH", dump, iu.Username)
			case totp["enabled"].(bool) && slices.Contains(totp["protocols"].([]string), "SSH"):
				t.Fatalf("import of %s kept %q, who has TOTP enabled over SSH", dump, iu.Username)
			case iu.PasswordHash != "" && (slices.Contains(denied, "password") || slices.Contains(denied, "password-over-SSH")):
				t.Fatalf("import of %s kept %q's password, denied in SFTPGo", dump, iu.Username)
			case len(iu.PublicKeys) > 0 && slices.Contains(denied, "publickey"):
				t.Fatalf("import of %s kept %q's keys, denied in SFTPGo", dump, iu.Username)
			}
		}
	}
}

// ---------- ban settings ----------

// Every ban duration the environment can set is from 1s to 30 days, the
// range in which the gateway's doubling of repeat bans cannot overflow.
func FuzzBanSettingsStayInRange(f *testing.F) {
	for _, v := range []string{"1s", "10m", "720h", "721h", "0s", "-1s", "999999h", "2562047h", "1ns", "1e3h", "", "x"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		for _, name := range []string{"SFTP_BAN_WINDOW", "SFTP_BAN_DURATION", "SFTP_BAN_MAX_DURATION"} {
			var cfg gateway.Config
			err := loadLoginLimits(func(k string) string {
				if k == name {
					return v
				}
				return ""
			}, &cfg)
			if err != nil {
				continue
			}
			for _, d := range []time.Duration{cfg.BanWindow, cfg.BanDuration, cfg.BanMaxDuration} {
				if d != 0 && (d < time.Second || d > maxBanSetting) {
					t.Fatalf("%s=%q set %v, outside 1s to 30 days", name, v, d)
				}
			}
		}
	})
}
