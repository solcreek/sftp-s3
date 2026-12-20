package gateway

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

// User holds one login's credentials: a password (plaintext or a bcrypt
// hash, at most one of them), public keys, or both.
//
// Bucket and Root say where the user's files live: s3://Bucket/Root, where
// Root is "" for the bucket root or a key prefix ending in "/". Without a
// Bucket the user lives at s3://Config.Bucket/Config.Prefix<name>/.
//
// Permissions restricts what operations the user may perform ("read", "write",
// "delete"). A nil slice grants full access; a non-nil empty slice is invalid.
//
// AllowedIPs restricts logins to matching client IP addresses or CIDR ranges.
// A nil slice allows any IP; a non-nil empty slice is invalid.
type User struct {
	Password     string // plaintext; meant for quick starts
	PasswordHash string // bcrypt ($2a$, $2b$ or $2y$)
	Keys         []ssh.PublicKey
	Bucket       string
	Root         string
	Permissions  []string
	AllowedIPs   []string
}

type perms uint8

const (
	permRead perms = 1 << iota
	permWrite
	permDelete
	permAll = permRead | permWrite | permDelete
)

// ValidatePermissions checks a permission list ("read", "write", "delete").
// A nil slice means full access; an empty non-nil slice, an unknown name, or a
// duplicate entry is rejected.
func ValidatePermissions(list []string) error {
	_, err := parsePerms(list)
	return err
}

func parsePerms(list []string) (perms, error) {
	if list == nil {
		return permAll, nil
	}
	if len(list) == 0 {
		return 0, errors.New("permissions must not be empty (omit for full access)")
	}
	var p perms
	for _, s := range list {
		var bit perms
		switch s {
		case "read":
			bit = permRead
		case "write":
			bit = permWrite
		case "delete":
			bit = permDelete
		default:
			return 0, fmt.Errorf("unknown permission %q (want read, write, or delete)", s)
		}
		if p&bit != 0 {
			return 0, fmt.Errorf("duplicate permission %q", s)
		}
		p |= bit
	}
	return p, nil
}

func (p perms) encode() string {
	var b [3]byte
	n := 0
	if p&permRead != 0 {
		b[n] = 'r'
		n++
	}
	if p&permWrite != 0 {
		b[n] = 'w'
		n++
	}
	if p&permDelete != 0 {
		b[n] = 'd'
		n++
	}
	return string(b[:n])
}

func decodePerms(s string) perms {
	var p perms
	for i := range len(s) {
		switch s[i] {
		case 'r':
			p |= permRead
		case 'w':
			p |= permWrite
		case 'd':
			p |= permDelete
		}
	}
	return p
}

// ValidateAllowedIPs checks a list of allowed IP addresses or CIDR prefixes.
// A nil slice allows any IP; an empty non-nil slice or invalid entry is rejected.
func ValidateAllowedIPs(list []string) error {
	_, err := parseAllowedIPs(list)
	return err
}

func parseAllowedIPs(list []string) ([]netip.Prefix, error) {
	if list == nil {
		return nil, nil
	}
	if len(list) == 0 {
		return nil, errors.New("allowed_ips must not be empty (omit to allow any IP)")
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid allowed CIDR %q: %w", s, err)
			}
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					return nil, fmt.Errorf("invalid allowed CIDR %q: IPv4-mapped IPv6 prefix shorter than /96", s)
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("invalid allowed IP %q", s)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func ipAllowed(allowed []string, remote net.Addr) bool {
	if len(allowed) == 0 {
		return true
	}
	ip, ok := remoteAddrIP(remote)
	if !ok {
		return false
	}
	prefixes, err := parseAllowedIPs(allowed)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Validate reports whether u can be served by a gateway.
func (u User) Validate() error {
	switch {
	case u.Password != "" && u.PasswordHash != "":
		return errors.New("both a password and a password hash")
	case u.Password == "" && u.PasswordHash == "" && len(u.Keys) == 0:
		return errors.New("no password, hash or key")
	}
	if u.PasswordHash != "" {
		if _, err := bcrypt.Cost([]byte(u.PasswordHash)); err != nil {
			return fmt.Errorf("password hash: %w", err)
		}
	}
	switch {
	case u.Bucket == "" && u.Root != "":
		return errors.New("a root without a bucket")
	case strings.Contains(u.Bucket, "/"):
		return fmt.Errorf("bucket %q contains '/'", u.Bucket)
	}
	if err := validRoot(u.Root); err != nil {
		return err
	}
	if err := ValidatePermissions(u.Permissions); err != nil {
		return err
	}
	return ValidateAllowedIPs(u.AllowedIPs)
}

// validRoot accepts "" (the bucket root) or a clean key prefix ending in
// "/", such as "a/b/". Anything else could make two users' trees overlap in
// ways their configuration does not show, or produce keys like "a//b".
func validRoot(root string) error {
	if root == "" {
		return nil
	}
	if !strings.HasSuffix(root, "/") || strings.HasPrefix(root, "/") ||
		path.Clean("/"+root) != "/"+strings.TrimSuffix(root, "/") {
		return fmt.Errorf("prefix %q must be empty or a clean path ending in '/', like \"a/b/\"", root)
	}
	return nil
}

// dummyHash is compared against when the user is unknown or has no
// password, so that a wrong user name costs as much time as a wrong bcrypt
// password and names cannot be probed by timing. (Plaintext passwords are
// for quick starts and skip it.)
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy"), bcrypt.DefaultCost)

// authenticator.users returns the current set; see Server.SetUsers.
type authenticator struct {
	users func() map[string]User
	delay time.Duration       // after a wrong password
	sleep func(time.Duration) // waits for the failure delay; nil means time.Sleep
	// locate gives a user's bucket and root. The callbacks record them in
	// the Permissions they grant, so a session lives where the user set it
	// authenticated against says, even if SetUsers runs during the login.
	locate func(name string, u User) (bucket, root string)
}

func (a authenticator) pause() {
	if a.sleep != nil {
		a.sleep(a.delay)
		return
	}
	time.Sleep(a.delay)
}

func (a authenticator) grant(name string, u User, ext map[string]string) *ssh.Permissions {
	if ext == nil {
		ext = map[string]string{}
	}
	ext[extBucket], ext[extRoot] = a.locate(name, u)
	p, _ := parsePerms(u.Permissions)
	ext[extPerms] = p.encode()
	return &ssh.Permissions{Extensions: ext}
}

// Permissions.Extensions keys set by the authenticator.
const (
	extBucket = "sftp-s3-bucket"
	extRoot   = "sftp-s3-root"
	extPerms  = "sftp-s3-perms"
	extKeyFP  = "pubkey-fp"
	extMethod = "sftp-s3-method" // set when the method is not password or publickey
)

const methodKeyboardInteractive = "keyboard-interactive"

func (a authenticator) password(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
	return a.checkPassword(c, pass, nil)
}

// keyboardInteractive asks one question, the password, as SFTPGo and
// OpenSSH do, and checks the answer exactly as password does. Clients that
// see both methods often prefer this one.
//
// It is offered to every user name, key-only and unknown ones included:
// ssh offers methods per server, not per user, and refusing those names at
// once would reveal which ones have a password.
func (a authenticator) keyboardInteractive(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	answers, err := ask("", "", []string{"Password: "}, []bool{false})
	if err != nil { // also how ssh reports a reply with the wrong number of answers
		a.pause()
		return nil, fmt.Errorf("keyboard-interactive for %q: %w", loggedName(c.User()), err)
	}
	if len(answers) != 1 { // never index past what ssh checked
		a.pause()
		return nil, fmt.Errorf("keyboard-interactive for %q: %d answers to 1 question: %w", loggedName(c.User()), len(answers), errWrongPassword)
	}
	return a.checkPassword(c, []byte(answers[0]), map[string]string{extMethod: methodKeyboardInteractive})
}

// checkPassword grants the login, with ext among its extensions, if pass is
// the user's password.
func (a authenticator) checkPassword(c ssh.ConnMetadata, pass []byte, ext map[string]string) (*ssh.Permissions, error) {
	u, ok := a.users()[c.User()]
	var good bool
	switch {
	case ok && u.PasswordHash != "":
		good = bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), pass) == nil
	case ok && u.Password != "":
		good = subtle.ConstantTimeCompare([]byte(u.Password), pass) == 1
	default:
		bcrypt.CompareHashAndPassword(dummyHash, pass)
	}
	if good {
		// Re-read after password/bcrypt work so a SetUsers reload during
		// verification applies its updated credentials and allowlist.
		cur, curOK := a.users()[c.User()]
		if curOK && cur.PasswordHash == u.PasswordHash && cur.Password == u.Password {
			if !ipAllowed(cur.AllowedIPs, c.RemoteAddr()) {
				a.pause()
				return nil, fmt.Errorf("ip rejected for %q: %w", loggedName(c.User()), errIPNotAllowed)
			}
			return a.grant(c.User(), cur, ext), nil
		}
		ok = curOK
	}
	a.pause()
	reason := errWrongPassword
	if !ok {
		reason = errUnknownUser
	}
	return nil, fmt.Errorf("password rejected for %q: %w", loggedName(c.User()), reason)
}

func keyMatches(keys []ssh.PublicKey, key ssh.PublicKey) bool {
	offered := key.Marshal()
	for _, k := range keys {
		if bytes.Equal(k.Marshal(), offered) {
			return true
		}
	}
	return false
}

// publicKey is not delayed on failure: clients offer every key they hold,
// one after another, and keys cannot be guessed. It only answers whether the
// key could authenticate the user; verifiedPublicKey re-reads the current
// user, key list, and AllowedIPs after signature verification so unsigned probes
// cannot leak IP allowlists and SetUsers reloads take effect immediately.
func (a authenticator) publicKey(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	if u, ok := a.users()[c.User()]; ok && keyMatches(u.Keys, key) {
		return &ssh.Permissions{}, nil
	}
	return nil, fmt.Errorf("key rejected for %q", loggedName(c.User()))
}

// verifiedPublicKey re-checks the current user, key membership, and IP
// allowlist after the client proves possession of the private key, then grants
// the session Permissions from that user snapshot.
func (a authenticator) verifiedPublicKey(c ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
	u, ok := a.users()[c.User()]
	if !ok || !keyMatches(u.Keys, key) {
		return nil, fmt.Errorf("key rejected for %q", loggedName(c.User()))
	}
	if !ipAllowed(u.AllowedIPs, c.RemoteAddr()) {
		return nil, fmt.Errorf("ip rejected for %q: %w", loggedName(c.User()), errIPNotAllowed)
	}
	return a.grant(c.User(), u, map[string]string{extKeyFP: ssh.FingerprintSHA256(key)}), nil
}
