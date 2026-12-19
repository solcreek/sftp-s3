package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func authorizedKey(t *testing.T, comment string) (string, ssh.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	if comment != "" {
		line += " " + comment
	}
	return line, k
}

const testHash = "$2a$04$J0BzbF3JxL5tOm3m2T6Qzu9H0iJ6q3Bx2jv8vB0b8l3oZ6sOe2hW2"

func TestParseUsersInline(t *testing.T) {
	got, err := parseUsers(" alice:s3cret , bob:pa:ss , carol:" + testHash + ",")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got["alice"].Password != "s3cret" || got["bob"].Password != "pa:ss" ||
		got["carol"].PasswordHash != testHash || got["carol"].Password != "" {
		t.Fatalf("parseUsers = %+v", got)
	}
	if names := plaintextUsers(got); !slices.Equal(names, []string{"alice", "bob"}) {
		t.Fatalf("plaintextUsers = %v", names)
	}
}

func TestParseUsersFile(t *testing.T) {
	k1, pub1 := authorizedKey(t, "dave@laptop, the work one") // a comma in the comment
	k2, pub2 := authorizedKey(t, "")
	file := strings.Join([]string{
		"# users for the gateway",
		"",
		"dave: " + k1,
		"dave:" + k2,
		"dave:" + testHash,
		"erin: no-pty " + k2, // authorized_keys options are accepted (and ignored)
		"  frank:plain pass with spaces  ",
	}, "\n")
	got, err := parseUsers(file)
	if err != nil {
		t.Fatal(err)
	}
	dave := got["dave"]
	if len(dave.Keys) != 2 || dave.PasswordHash != testHash ||
		string(dave.Keys[0].Marshal()) != string(pub1.Marshal()) || string(dave.Keys[1].Marshal()) != string(pub2.Marshal()) {
		t.Fatalf("dave = %+v", dave)
	}
	if len(got["erin"].Keys) != 1 || got["frank"].Password != "plain pass with spaces" || len(got) != 3 {
		t.Fatalf("parseUsers = %+v", got)
	}
}

func TestParseUsersErrors(t *testing.T) {
	key, _ := authorizedKey(t, "")
	for in, want := range map[string]string{
		"":                                "at least one",
		" , ":                             "at least one",
		"# only a comment\n\n":            "at least one",
		"alice":                           "entry 1 is not user:credential",
		"alice:":                          "not user:credential",
		":pw":                             "not user:credential",
		"alice:pa,ss":                     "entry 2 is not user:credential", // comma inside an inline password
		"../evil:pw":                      "may not contain",
		"a.b:pw":                          "may not contain",
		"a b:pw":                          "may not contain",
		"alice:one,alice:2":               `user "alice" has a second password`,
		"alice:one\nalice:" + testHash:    "second password",
		"alice:ssh-ed25519 AAAAnotbase64": "unreadable public key",
		"alice:" + key[:len(key)-4]:       "unreadable public key",
	} {
		_, err := parseUsers(in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("parseUsers(%q) = %v, want error containing %q", in, err, want)
		}
		if err != nil && strings.Contains(in, "one") && strings.Contains(err.Error(), "one") {
			t.Errorf("error %q leaks the password", err)
		}
	}
}

func TestParseUsersJSON(t *testing.T) {
	key, pub := authorizedKey(t, "bob@laptop")
	in := `{"users": [
	  {"username": "alice", "password_hash": "` + testHash + `", "bucket": "alpha", "prefix": ""},
	  {"username": "bob", "public_keys": ["` + key + `"], "permissions": ["read"], "allowed_ips": ["203.0.113.0/24", "2001:db8::1"]},
	  {"username": "carol", "password_hash": "` + testHash + `", "prefix": "in/coming/", "permissions": ["write"]},
	  {"username": "john.doe@example.com", "password_hash": "` + testHash + `", "bucket": "beta", "permissions": ["read", "write"]}
	]}`
	users, err := loadUsers("\n  "+in, "default", "tenants/")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{ // bucket, root
		"alice":                {"alpha", ""},
		"bob":                  {"default", "tenants/bob/"},
		"carol":                {"default", "in/coming/"},
		"john.doe@example.com": {"beta", "tenants/john.doe@example.com/"},
	}
	if len(users) != len(want) {
		t.Fatalf("got %d users, want %d", len(users), len(want))
	}
	for name, w := range want {
		u := users[name]
		if u.Bucket != w[0] || u.Root != w[1] {
			t.Errorf("%s: s3://%s/%s, want s3://%s/%s", name, u.Bucket, u.Root, w[0], w[1])
		}
	}
	wantPerms := map[string][]string{
		"alice":                nil,
		"bob":                  {"read"},
		"carol":                {"write"},
		"john.doe@example.com": {"read", "write"},
	}
	for name, wp := range wantPerms {
		if !slices.Equal(users[name].Permissions, wp) || (users[name].Permissions == nil) != (wp == nil) {
			t.Errorf("%s: permissions = %#v, want %#v", name, users[name].Permissions, wp)
		}
	}
	wantIPs := map[string][]string{
		"alice":                nil,
		"bob":                  {"203.0.113.0/24", "2001:db8::1"},
		"carol":                nil,
		"john.doe@example.com": nil,
	}
	for name, wip := range wantIPs {
		if !slices.Equal(users[name].AllowedIPs, wip) || (users[name].AllowedIPs == nil) != (wip == nil) {
			t.Errorf("%s: allowed_ips = %#v, want %#v", name, users[name].AllowedIPs, wip)
		}
	}
	if users["alice"].PasswordHash != testHash || users["alice"].Password != "" {
		t.Errorf("alice's hash not carried over")
	}
	if b := users["bob"]; len(b.Keys) != 1 || !bytes.Equal(b.Keys[0].Marshal(), pub.Marshal()) || b.PasswordHash != "" {
		t.Errorf("bob: %+v", b)
	}
}

func TestParseUsersJSONErrors(t *testing.T) {
	user := func(fields string) string { return `{"users": [{` + fields + `}]}` }
	h := `"password_hash": "` + testHash + `"`
	for in, want := range map[string]string{
		`{"users": []}`:                 `"users" is empty`,
		`{}`:                            `"users" is empty`,
		`{"users": [}`:                  "users file:",
		`{"users": []} {"users": []}`:   "unexpected data",
		`{"users": [], "groups": []}`:   `unknown field "groups"`,
		user(h + `, "home": "/x"`):      `unknown field "home"`,
		user(h):                         "has no username",
		user(`"username": "..", ` + h):  "may not be",
		user(`"username": "a/b", ` + h): "may not be",
		user(`"username": "a b", ` + h): "may not be",
		user(`"username": "a", "password": "hunter2"`):                            `use "password_hash"`,
		user(`"username": "a", "password_hash": "hunter2"`):                       "not a bcrypt hash",
		user(`"username": "a", "public_keys": ["ssh-ed25519 AAAAnotbase64"]`):     "public key 1 is unreadable",
		user(`"username": "a", "permissions": [], ` + h):                          "must not be empty",
		user(`"username": "a", "permissions": null, ` + h):                        "must not be null",
		user(`"username": "a", "permissions": "read", ` + h):                      "users file:",
		user(`"username": "a", "permissions": ["admin"], ` + h):                   "unknown permission",
		user(`"username": "a", "permissions": ["read", "read"], ` + h):            "duplicate permission",
		user(`"username": "a", "allowed_ips": [], ` + h):                          "must not be empty",
		user(`"username": "a", "allowed_ips": null, ` + h):                        "must not be null",
		user(`"username": "a", "allowed_ips": "203.0.113.1", ` + h):               "users file:",
		user(`"username": "a", "allowed_ips": ["not-an-ip"], ` + h):               "invalid allowed IP",
		`{"users": [{"username": "a", ` + h + `}, {"username": "a", ` + h + `}]}`: "listed twice",
	} {
		_, err := loadUsers(in, "default", "")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("loadUsers(%s) = %v, want error containing %q", in, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error %q leaks the password", err)
		}
	}
	// Without S3_BUCKET, every user must name a bucket.
	if _, err := loadUsers(user(`"username": "a", `+h), "", ""); err == nil || !strings.Contains(err.Error(), "no bucket") {
		t.Errorf("no bucket: err = %v", err)
	}
}
