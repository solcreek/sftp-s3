package gateway

import (
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"golang.org/x/crypto/ssh"
)

type nonIPAddr string

func (nonIPAddr) Network() string  { return "custom" }
func (a nonIPAddr) String() string { return string(a) }

func TestValidateAllowedIPs(t *testing.T) {
	for _, valid := range [][]string{
		nil,
		{"127.0.0.1"},
		{"2001:db8::1"},
		{"203.0.113.0/24", "2001:db8::/32"},
		{"::ffff:192.0.2.1", "::ffff:192.0.2.0/120"},
	} {
		if err := ValidateAllowedIPs(valid); err != nil {
			t.Errorf("ValidateAllowedIPs(%v) = %v, want nil", valid, err)
		}
		u := User{Password: "pw", Bucket: "b", AllowedIPs: valid}
		if err := u.Validate(); err != nil {
			t.Errorf("User.Validate(%v) = %v, want nil", valid, err)
		}
	}

	for name, tc := range map[string]struct {
		list []string
		want string
	}{
		"empty":        {[]string{}, "must not be empty"},
		"invalid_ip":   {[]string{"not-an-ip"}, "invalid allowed IP"},
		"zoned_ipv6":   {[]string{"fe80::1%eth0"}, "invalid allowed IP"},
		"invalid_cidr": {[]string{"10.0.0.0/99"}, "invalid allowed CIDR"},
		"short_4in6":   {[]string{"::ffff:10.0.0.0/80"}, "shorter than /96"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateAllowedIPs(tc.list); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateAllowedIPs(%v) = %v, want %q", tc.list, err, tc.want)
			}
			u := User{Password: "pw", Bucket: "b", AllowedIPs: tc.list}
			if err := u.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("User.Validate(%v) = %v, want %q", tc.list, err, tc.want)
			}
		})
	}

	// ipAllowed handles nil, non-IP addresses, and malformed lists safely.
	if !ipAllowed(nil, nil) {
		t.Error("ipAllowed(nil, nil) = false, want true")
	}
	if ipAllowed([]string{"127.0.0.1"}, nil) {
		t.Error("ipAllowed(restricted, nil) = true, want false")
	}
	if ipAllowed([]string{"127.0.0.1"}, nonIPAddr("not-an-ip")) {
		t.Error("ipAllowed(restricted, nonIPAddr) = true, want false")
	}
	if ipAllowed([]string{"not-an-ip"}, tcp("127.0.0.1:1234")) {
		t.Error("ipAllowed(invalid list, tcp) = true, want false")
	}
}

func dialProxyAuth(t *testing.T, addr string, hostPK ssh.PublicKey, user string, auth ssh.AuthMethod, header []byte) (*ssh.Client, error) {
	t.Helper()
	return dialProxyAuths(t, addr, hostPK, user, header, auth)
}

func dialProxyAuths(t *testing.T, addr string, hostPK ssh.PublicKey, user string, header []byte, auths ...ssh.AuthMethod) (*ssh.Client, error) {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if header != nil {
		if _, err := raw.Write(header); err != nil {
			raw.Close()
			return nil, err
		}
	}
	c, chans, reqs, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: ssh.FixedHostKey(hostPK),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		raw.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func TestAllowedIPsEnforcement(t *testing.T) {
	aliceKey := newKey(t)
	logs := captureJSON(t)
	e := newEnv(t, func(c *Config) {
		c.drainGrace = 20 * time.Millisecond
		c.ProxyProtocol = true
		c.Users = map[string]User{
			"alice": {
				Password:   "alice-pw",
				Keys:       []ssh.PublicKey{aliceKey.PublicKey()},
				AllowedIPs: []string{"203.0.113.0/24", "2001:db8::/32"},
			},
			"bob": {Password: "bob-pw"},
		}
	})

	// Matching IPv4 CIDR (password), IPv4 CIDR (keyboard-interactive), and IPv6 CIDR (publickey) succeed.
	c1, err := dialProxyAuth(t, e.addr, e.hostPK, "alice", ssh.Password("alice-pw"), proxyHeader(t, 1, "203.0.113.7:4242"))
	if err != nil {
		t.Fatalf("password from allowed IPv4 CIDR: %v", err)
	}
	c1.Close()

	c2, err := dialProxyAuth(t, e.addr, e.hostPK, "alice", ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
		return []string{"alice-pw"}, nil
	}), proxyHeader(t, 1, "203.0.113.99:4243"))
	if err != nil {
		t.Fatalf("keyboard-interactive from allowed IPv4 CIDR: %v", err)
	}
	c2.Close()

	c3, err := dialProxyAuth(t, e.addr, e.hostPK, "alice", ssh.PublicKeys(aliceKey), proxyHeader(t, 2, "[2001:db8::1234]:4244"))
	if err != nil {
		t.Fatalf("publickey from allowed IPv6 CIDR: %v", err)
	}
	c3.Close()

	// Bob (no AllowedIPs) can log in from anywhere.
	cBob, err := dialProxyAuth(t, e.addr, e.hostPK, "bob", ssh.Password("bob-pw"), proxyHeader(t, 1, "198.51.100.5:9000"))
	if err != nil {
		t.Fatalf("unrestricted bob: %v", err)
	}
	cBob.Close()

	// Non-matching IPv4 & IPv6 are refused across all auth methods.
	for _, tc := range []struct {
		name   string
		auth   ssh.AuthMethod
		header []byte
	}{
		{"password_disallowed_ip", ssh.Password("alice-pw"), proxyHeader(t, 1, "198.51.100.10:1111")},
		{"key_disallowed_ip", ssh.PublicKeys(aliceKey), proxyHeader(t, 2, "[2001:db9::1]:2222")},
		{"wrong_password_disallowed_ip", ssh.Password("wrong"), proxyHeader(t, 1, "198.51.100.11:3333")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if c, err := dialProxyAuth(t, e.addr, e.hostPK, "alice", tc.auth, tc.header); err == nil {
				c.Close()
				t.Fatalf("%s unexpectedly succeeded", tc.name)
			}
		})
	}

	// Verify SetUsers reloads AllowedIPs cleanly without dropping an open session and clones the slice.
	oldSess, err := dialProxyAuth(t, e.addr, e.hostPK, "alice", ssh.Password("alice-pw"), proxyHeader(t, 1, "203.0.113.5:5000"))
	if err != nil {
		t.Fatal(err)
	}
	newAllow := []string{"198.51.100.50"}
	if err := e.srv.SetUsers(map[string]User{
		"alice": {Password: "alice-pw", AllowedIPs: newAllow},
	}); err != nil {
		oldSess.Close()
		t.Fatal(err)
	}
	newAllow[0] = "192.0.2.1" // mutating caller slice must not take effect
	if c, err := dialProxyAuth(t, e.addr, e.hostPK, "alice", ssh.Password("alice-pw"), proxyHeader(t, 1, "203.0.113.5:5001")); err == nil {
		c.Close()
		oldSess.Close()
		t.Fatal("old allowed IP still accepted after SetUsers")
	}
	if c, err := dialProxyAuth(t, e.addr, e.hostPK, "alice", ssh.Password("alice-pw"), proxyHeader(t, 1, "198.51.100.50:5002")); err != nil {
		oldSess.Close()
		t.Fatalf("new allowed IP rejected after SetUsers: %v", err)
	} else {
		c.Close()
	}
	oldSess.Close()

	// Collect events after SetUsers reload tests too.
	evs := stopAndCollect(t, e, logs)
	var ipDeniedCount, wrongPWCount int
	for _, ev := range evs {
		if ev["audit"] != evLoginFailed {
			continue
		}
		switch ev["reason"] {
		case "ip not allowed":
			ipDeniedCount++
		case "wrong password":
			wrongPWCount++
		}
	}
	if ipDeniedCount != 3 {
		t.Errorf("login_failed(ip not allowed) = %d, want 3 (events=%v)", ipDeniedCount, evs)
	}
	if wrongPWCount != 1 {
		t.Errorf("login_failed(wrong password) = %d, want 1", wrongPWCount)
	}
	gotMetrics := scrape(t, e.srv)
	if got := gotMetrics[series("sftp_s3_login_failures_total", "reason", "ip not allowed")]; got != 3 {
		t.Errorf("metric ip not allowed = %v, want 3", got)
	}
}

func TestMaxConnsPerUser(t *testing.T) {
	if _, err := New(Config{
		Client:          &s3.Client{},
		Bucket:          "b",
		HostKeys:        []ssh.Signer{newKey(t)},
		Users:           map[string]User{"alice": {Password: "alice-pw"}},
		MaxConnsPerUser: -1,
	}); err == nil || !strings.Contains(err.Error(), "MaxConnsPerUser") {
		t.Fatalf("negative MaxConnsPerUser: err = %v", err)
	}

	aliceKey := newKey(t)
	logs := captureJSON(t)
	e := newEnv(t, func(c *Config) {
		c.drainGrace = 20 * time.Millisecond
		c.MaxConns = 10
		c.MaxConnsPerUser = 2
		c.BanThreshold = 2 // excess per-user conns must NOT trigger IP ban
		c.Users = map[string]User{
			"alice": {Password: "alice-pw", Keys: []ssh.PublicKey{aliceKey.PublicKey()}},
			"bob":   {Password: "bob-pw"},
		}
	})

	a1, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	a2, err := e.sshDialKey("alice", aliceKey)
	if err != nil {
		a1.Close()
		t.Fatal(err)
	}

	// Exceeding MaxConnsPerUser (even > BanThreshold times) rejects without banning the client IP.
	for range 3 {
		if c, err := e.sshDial("alice", "alice-pw"); err == nil {
			c.Close()
			t.Fatal("alice exceeded MaxConnsPerUser via password")
		}
	}
	if c, err := e.sshDialKey("alice", aliceKey); err == nil {
		c.Close()
		t.Fatal("alice exceeded MaxConnsPerUser via publickey")
	}

	// Another user (bob) is unaffected by alice's per-user cap and by alice's rejected retries.
	b1, err := e.sshDial("bob", "bob-pw")
	if err != nil {
		t.Fatalf("bob blocked when alice at MaxConnsPerUser: %v", err)
	}
	b2, err := e.sshDial("bob", "bob-pw")
	if err != nil {
		t.Fatalf("bob second conn failed: %v", err)
	}

	aliceSlotFree := func() bool {
		e.srv.mu.Lock()
		defer e.srv.mu.Unlock()
		return e.srv.userConns["alice"] < 2
	}

	// Freeing one alice slot allows alice to connect again.
	a1.Close()
	waitForCondition(t, 2*time.Second, aliceSlotFree)
	a3, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatalf("alice could not reconnect after slot freed: %v", err)
	}

	// Concurrent burst when alice has 1 slot left must still enforce the cap.
	a3.Close()
	waitForCondition(t, 2*time.Second, aliceSlotFree)
	var wg sync.WaitGroup
	var okCount int
	var okMu sync.Mutex
	var extra []*ssh.Client
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, err := e.sshDial("alice", "alice-pw"); err == nil {
				okMu.Lock()
				okCount++
				extra = append(extra, c)
				okMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("burst accepted %d connections with 1 slot free, want 1", okCount)
	}
	for _, c := range extra {
		c.Close()
	}

	a2.Close()
	b1.Close()
	b2.Close()
	waitForCondition(t, 2*time.Second, func() bool {
		e.srv.mu.Lock()
		n := len(e.srv.userConns)
		e.srv.mu.Unlock()
		return n == 0
	})

	// Exercise direct post-handshake acquire failure branch when slots fill concurrently.
	if !e.srv.acquireUserConn("alice") || !e.srv.acquireUserConn("alice") {
		t.Fatal("failed to acquire 2 direct userConn slots")
	}
	if e.srv.acquireUserConn("alice") {
		t.Fatal("acquireUserConn succeeded past MaxConnsPerUser")
	}
	e.srv.releaseUserConn("alice")
	e.srv.releaseUserConn("alice")

	evs := stopAndCollect(t, e, logs)
	e.srv.mu.Lock()
	remaining := len(e.srv.userConns)
	e.srv.mu.Unlock()
	if remaining != 0 {
		t.Errorf("userConns map not empty after shutdown: %v", e.srv.userConns)
	}

	var limitFails, bannedFails int
	for _, ev := range evs {
		if ev["audit"] != evLoginFailed {
			continue
		}
		if ev["reason"] == "connection limit" {
			limitFails++
		}
		if ev["reason"] == "banned" {
			bannedFails++
		}
	}
	if limitFails < 4 {
		t.Errorf("login_failed(connection limit) = %d, want >= 4", limitFails)
	}
	if bannedFails != 0 {
		t.Errorf("hitting MaxConnsPerUser triggered IP ban (%d banned failures)", bannedFails)
	}
	gotMetrics := scrape(t, e.srv)
	if got := gotMetrics[series("sftp_s3_login_failures_total", "reason", "connection limit")]; got < 4 {
		t.Errorf("metric connection limit = %v, want >= 4", got)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met before timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type probeSigner struct {
	pub    ssh.PublicKey
	onSign func()
}

func (p *probeSigner) PublicKey() ssh.PublicKey { return p.pub }

func (p *probeSigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	if p.onSign != nil {
		p.onSign()
	}
	return nil, errors.New("probe refused to sign")
}

func TestPublicKeyUnsignedProbeAndAllowlist(t *testing.T) {
	aliceKey := newKey(t)
	e := newEnv(t, func(c *Config) {
		c.drainGrace = 20 * time.Millisecond
		c.ProxyProtocol = true
		c.MaxConnsPerUser = 1
		c.Users = map[string]User{
			"alice": {
				Keys:       []ssh.PublicKey{aliceKey.PublicKey()},
				AllowedIPs: []string{"203.0.113.0/24"},
			},
		}
	})

	// 1. An unsigned key query from a disallowed IP still gets PK_OK (Sign is invoked),
	// so the allowlist is never leaked without proving private-key possession.
	var disallowedProbed bool
	disallowedSigner := &probeSigner{
		pub:    aliceKey.PublicKey(),
		onSign: func() { disallowedProbed = true },
	}
	if c, err := dialProxyAuths(t, e.addr, e.hostPK, "alice", proxyHeader(t, 1, "198.51.100.10:1234"), ssh.PublicKeys(disallowedSigner)); err == nil {
		c.Close()
		t.Fatal("probeSigner unexpectedly authenticated")
	}
	if !disallowedProbed {
		t.Fatal("disallowed IP failed before signature step (PK_OK was withheld, leaking allowlist)")
	}

	// 2. Holding an unsigned PK_OK probe open from an allowed IP does not claim alice's slot.
	signStarted := make(chan struct{})
	releaseSign := make(chan struct{})
	var releaseOnce sync.Once
	closeProbe := func() { releaseOnce.Do(func() { close(releaseSign) }) }
	defer closeProbe()
	holdSigner := &probeSigner{
		pub: aliceKey.PublicKey(),
		onSign: func() {
			close(signStarted)
			<-releaseSign
		},
	}
	probeDone := make(chan error, 1)
	go func() {
		c, err := dialProxyAuths(t, e.addr, e.hostPK, "alice", proxyHeader(t, 1, "203.0.113.5:2222"), ssh.PublicKeys(holdSigner))
		if c != nil {
			c.Close()
		}
		probeDone <- err
	}()
	select {
	case <-signStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("probe did not receive PK_OK before timeout")
	}

	e.srv.mu.Lock()
	held := e.srv.userConns["alice"]
	e.srv.mu.Unlock()
	if held != 0 {
		t.Fatalf("unsigned key offer reserved %d slot(s) before signature verification, want 0", held)
	}

	// A real alice login must still obtain the single slot while the unsigned probe is open.
	realConn, err := dialProxyAuth(t, e.addr, e.hostPK, "alice", ssh.PublicKeys(aliceKey), proxyHeader(t, 1, "203.0.113.6:3333"))
	if err != nil {
		t.Fatalf("real alice login blocked by unsigned probe: %v", err)
	}
	realConn.Close()
	closeProbe()
	<-probeDone
}

func TestEmptyUsernameSlotRelease(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.drainGrace = 20 * time.Millisecond
		c.MaxConnsPerUser = 1
		c.Users = map[string]User{
			"": {Password: "empty-pw"},
		}
	})

	c1, err := e.sshDial("", "empty-pw")
	if err != nil {
		t.Fatalf("first login with empty username failed: %v", err)
	}
	if c2, err := e.sshDial("", "empty-pw"); err == nil {
		c2.Close()
		c1.Close()
		t.Fatal("second concurrent login for empty username exceeded MaxConnsPerUser=1")
	}
	c1.Close()
	waitForCondition(t, 2*time.Second, func() bool {
		e.srv.mu.Lock()
		n := len(e.srv.userConns)
		e.srv.mu.Unlock()
		return n == 0
	})
	c3, err := e.sshDial("", "empty-pw")
	if err != nil {
		t.Fatalf("reconnect after empty username slot release failed: %v", err)
	}
	c3.Close()
}

func TestWrongPasswordThenPublicKeyPolicyDenial(t *testing.T) {
	aliceKey := newKey(t)

	t.Run("ip_not_allowed", func(t *testing.T) {
		logs := captureJSON(t)
		e := newEnv(t, func(c *Config) {
			c.drainGrace = 20 * time.Millisecond
			c.ProxyProtocol = true
			c.Users = map[string]User{
				"alice": {
					Password:   "alice-pw",
					Keys:       []ssh.PublicKey{aliceKey.PublicKey()},
					AllowedIPs: []string{"203.0.113.0/24"},
				},
			}
		})
		if c, err := dialProxyAuths(t, e.addr, e.hostPK, "alice", proxyHeader(t, 1, "198.51.100.10:1111"),
			ssh.Password("wrong"), ssh.PublicKeys(aliceKey)); err == nil {
			c.Close()
			t.Fatal("login from disallowed IP succeeded")
		}
		evs := stopAndCollect(t, e, logs)
		var wrongPW, ipDenied bool
		for _, ev := range evs {
			if ev["audit"] != evLoginFailed {
				continue
			}
			if ev["method"] == "password" && ev["reason"] == "wrong password" {
				wrongPW = true
			}
			if ev["method"] == "publickey" && ev["reason"] == "ip not allowed" {
				ipDenied = true
			}
		}
		if !wrongPW || !ipDenied {
			t.Fatalf("want both wrong password and publickey ip not allowed events, got %v", evs)
		}
		m := scrape(t, e.srv)
		if m[series("sftp_s3_login_failures_total", "reason", "wrong password")] != 1 ||
			m[series("sftp_s3_login_failures_total", "reason", "ip not allowed")] != 1 {
			t.Fatalf("unexpected failure metrics: %v", m)
		}
	})

	t.Run("connection_limit", func(t *testing.T) {
		logs := captureJSON(t)
		e := newEnv(t, func(c *Config) {
			c.drainGrace = 20 * time.Millisecond
			c.MaxConnsPerUser = 1
			c.BanThreshold = 2 // wrongPW (1) + connLimit (must not add fail) stays below threshold
			c.Users = map[string]User{
				"alice": {
					Password: "alice-pw",
					Keys:     []ssh.PublicKey{aliceKey.PublicKey()},
				},
			}
		})
		held, err := e.sshDial("alice", "alice-pw")
		if err != nil {
			t.Fatal(err)
		}
		if c, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
			User:            "alice",
			Auth:            []ssh.AuthMethod{ssh.Password("wrong"), ssh.PublicKeys(aliceKey)},
			HostKeyCallback: ssh.FixedHostKey(e.hostPK),
			Timeout:         5 * time.Second,
		}); err == nil {
			c.Close()
			held.Close()
			t.Fatal("login over MaxConnsPerUser=1 succeeded")
		}
		held.Close()
		waitForCondition(t, 2*time.Second, func() bool {
			e.srv.mu.Lock()
			n := len(e.srv.userConns)
			e.srv.mu.Unlock()
			return n == 0
		})
		// Client must NOT be banned despite wrong password + conn-limit publickey attempt.
		if c, err := e.sshDial("alice", "alice-pw"); err != nil {
			t.Fatalf("client banned after wrong password + connection limit: %v", err)
		} else {
			c.Close()
		}

		evs := stopAndCollect(t, e, logs)
		var wrongPW, connLimit int
		for _, ev := range evs {
			if ev["audit"] != evLoginFailed {
				continue
			}
			if ev["method"] == "password" && ev["reason"] == "wrong password" {
				wrongPW++
			}
			if ev["method"] == "publickey" && ev["reason"] == "connection limit" {
				connLimit++
			}
		}
		if wrongPW != 1 || connLimit != 1 {
			t.Fatalf("wrongPW=%d connLimit=%d, events=%v", wrongPW, connLimit, evs)
		}
	})
}

type reloadPauseSigner struct {
	signer ssh.Signer
	onSign func()
}

func (r *reloadPauseSigner) PublicKey() ssh.PublicKey { return r.signer.PublicKey() }

func (r *reloadPauseSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	if r.onSign != nil {
		r.onSign()
	}
	return r.signer.Sign(rand, data)
}

func TestPublicKeyReloadBetweenOfferAndSign(t *testing.T) {
	aliceKey := newKey(t)
	otherKey := newKey(t)

	runReloadCase := func(t *testing.T, newUser User, wantReason string) {
		t.Helper()
		logs := captureJSON(t)
		e := newEnv(t, func(c *Config) {
			c.drainGrace = 20 * time.Millisecond
			c.ProxyProtocol = true
			c.Users = map[string]User{
				"alice": {
					Keys:       []ssh.PublicKey{aliceKey.PublicKey()},
					AllowedIPs: []string{"203.0.113.0/24"},
				},
			}
		})

		signStarted := make(chan struct{})
		resumeSign := make(chan struct{})
		var resumeOnce sync.Once
		resume := func() { resumeOnce.Do(func() { close(resumeSign) }) }
		defer resume()

		pauseSigner := &reloadPauseSigner{
			signer: aliceKey,
			onSign: func() {
				close(signStarted)
				<-resumeSign
			},
		}

		dialErr := make(chan error, 1)
		go func() {
			c, err := dialProxyAuths(t, e.addr, e.hostPK, "alice", proxyHeader(t, 1, "203.0.113.5:2222"), ssh.PublicKeys(pauseSigner))
			if c != nil {
				c.Close()
			}
			dialErr <- err
		}()

		select {
		case <-signStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("signer was not invoked after PK_OK")
		}

		if err := e.srv.SetUsers(map[string]User{"alice": newUser}); err != nil {
			t.Fatal(err)
		}
		resume()

		if err := <-dialErr; err == nil {
			t.Fatal("login succeeded despite policy change between PK_OK and signature verification")
		}
		evs := stopAndCollect(t, e, logs)
		var matched bool
		for _, ev := range evs {
			if ev["audit"] == evLoginFailed && ev["method"] == "publickey" && ev["reason"] == wantReason {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("want login_failed(method=publickey, reason=%q), got %v", wantReason, evs)
		}
	}

	t.Run("allowlist_tightened", func(t *testing.T) {
		runReloadCase(t, User{
			Keys:       []ssh.PublicKey{aliceKey.PublicKey()},
			AllowedIPs: []string{"198.51.100.0/24"},
		}, "ip not allowed")
	})

	t.Run("key_revoked", func(t *testing.T) {
		runReloadCase(t, User{
			Keys:       []ssh.PublicKey{otherKey.PublicKey()},
			AllowedIPs: []string{"203.0.113.0/24"},
		}, "no accepted key")
	})
}

func TestConnLimitPasswordDelay(t *testing.T) {
	const delay = 200 * time.Millisecond
	aliceKey := newKey(t)

	var sleepMu sync.Mutex
	var sleeps []time.Duration
	e := newEnv(t, func(c *Config) {
		c.drainGrace = 20 * time.Millisecond
		c.AuthFailDelay = delay
		c.MaxConnsPerUser = 1
		c.sleep = func(d time.Duration) {
			sleepMu.Lock()
			sleeps = append(sleeps, d)
			sleepMu.Unlock()
		}
		c.Users = map[string]User{
			"alice": {
				Password: "alice-pw",
				Keys:     []ssh.PublicKey{aliceKey.PublicKey()},
			},
		}
	})

	held, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	takeSleeps := func() []time.Duration {
		sleepMu.Lock()
		defer sleepMu.Unlock()
		out := sleeps
		sleeps = nil
		return out
	}

	if c, err := e.sshDial("alice", "alice-pw"); err == nil {
		c.Close()
		t.Fatal("password login exceeded MaxConnsPerUser=1")
	}
	if got := takeSleeps(); !slices.Equal(got, []time.Duration{delay}) {
		t.Fatalf("password connection-limit sleeps = %v, want [%v]", got, delay)
	}

	if c, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
		User: "alice",
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
			return []string{"alice-pw"}, nil
		})},
		HostKeyCallback: ssh.FixedHostKey(e.hostPK),
		Timeout:         5 * time.Second,
	}); err == nil {
		c.Close()
		t.Fatal("keyboard-interactive login exceeded MaxConnsPerUser=1")
	}
	if got := takeSleeps(); !slices.Equal(got, []time.Duration{delay}) {
		t.Fatalf("keyboard-interactive connection-limit sleeps = %v, want [%v]", got, delay)
	}

	if c, err := e.sshDialKey("alice", aliceKey); err == nil {
		c.Close()
		t.Fatal("publickey login exceeded MaxConnsPerUser=1")
	}
	if got := takeSleeps(); len(got) != 0 {
		t.Fatalf("publickey connection-limit sleeps = %v, want none", got)
	}
}

type keepOpenConn struct {
	net.Conn
}

func (keepOpenConn) Close() error { return nil }

func TestConnLimitClosesConnFreesGlobalSlots(t *testing.T) {
	aliceKey := newKey(t)
	logs := captureJSON(t)
	e := newEnv(t, func(c *Config) {
		c.drainGrace = 20 * time.Millisecond
		c.MaxConns = 3
		c.MaxConnsPerUser = 1
		c.LoginTimeout = 30 * time.Second
		c.Users = map[string]User{
			"alice": {
				Password: "alice-pw",
				Keys:     []ssh.PublicKey{aliceKey.PublicKey()},
			},
			"bob":   {Password: "bob-pw"},
			"carol": {Password: "carol-pw"},
		}
	})

	a1, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer a1.Close()

	// Wrap client TCP connections so ssh.NewClientConn cannot close the client
	// socket on auth failure: if the server did not close its end, it would
	// remain blocked waiting for the next auth attempt and hold s.slots.
	var clientConns []net.Conn
	defer func() {
		for _, raw := range clientConns {
			raw.Close()
		}
	}()
	for name, auth := range map[string]ssh.AuthMethod{
		"password":  ssh.Password("alice-pw"),
		"publickey": ssh.PublicKeys(aliceKey),
	} {
		raw, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		clientConns = append(clientConns, raw)
		sc, chans, reqs, err := ssh.NewClientConn(keepOpenConn{raw}, e.addr, &ssh.ClientConfig{
			User:            "alice",
			Auth:            []ssh.AuthMethod{auth},
			HostKeyCallback: ssh.FixedHostKey(e.hostPK),
			Timeout:         5 * time.Second,
		})
		if err == nil {
			ssh.NewClient(sc, chans, reqs).Close()
			t.Fatalf("%s login exceeded MaxConnsPerUser=1", name)
		}
		_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := raw.Read(make([]byte, 1)); err == nil {
			t.Fatalf("%s connection was not closed by server after connection-limit rejection", name)
		}
	}

	waitForCondition(t, 2*time.Second, func() bool { return len(e.srv.slots) == 1 })

	b1, err := e.sshDial("bob", "bob-pw")
	if err != nil {
		t.Fatalf("bob login blocked by limit-rejected connections: %v", err)
	}
	defer b1.Close()
	c1, err := e.sshDial("carol", "carol-pw")
	if err != nil {
		t.Fatalf("carol login blocked by limit-rejected connections: %v", err)
	}
	defer c1.Close()

	a1.Close()
	b1.Close()
	c1.Close()

	evs := stopAndCollect(t, e, logs)
	var pwLimit, pkLimit int
	for _, ev := range evs {
		if ev["audit"] != evLoginFailed || ev["reason"] != "connection limit" {
			continue
		}
		switch ev["method"] {
		case "password":
			pwLimit++
		case "publickey":
			pkLimit++
		}
	}
	if pwLimit != 1 || pkLimit != 1 {
		t.Fatalf("connection limit audit events pw=%d pk=%d, events=%v", pwLimit, pkLimit, evs)
	}
	m := scrape(t, e.srv)
	if got := m[series("sftp_s3_login_failures_total", "reason", "connection limit")]; got != 2 {
		t.Fatalf("metric connection limit = %v, want 2", got)
	}
}

type addrConnMeta struct {
	connMeta
	remote net.Addr
}

func (m addrConnMeta) RemoteAddr() net.Addr { return m.remote }

func TestCheckPasswordRechecksUserAfterVerify(t *testing.T) {
	initial := map[string]User{
		"alice": {
			Password:   "alice-pw",
			Bucket:     "b",
			Root:       "alice/",
			AllowedIPs: []string{"203.0.113.0/24"},
		},
	}

	for name, tc := range map[string]struct {
		reloaded map[string]User
		wantErr  error
	}{
		"allowlist_tightened": {
			reloaded: map[string]User{
				"alice": {
					Password:   "alice-pw",
					Bucket:     "b",
					Root:       "alice/",
					AllowedIPs: []string{"198.51.100.0/24"},
				},
			},
			wantErr: errIPNotAllowed,
		},
		"password_changed": {
			reloaded: map[string]User{
				"alice": {
					Password:   "new-pw",
					Bucket:     "b",
					Root:       "alice/",
					AllowedIPs: []string{"203.0.113.0/24"},
				},
			},
			wantErr: errWrongPassword,
		},
		"user_removed": {
			reloaded: map[string]User{},
			wantErr:  errUnknownUser,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var calls, pauses int
			a := authenticator{
				users: func() map[string]User {
					calls++
					if calls == 1 {
						return initial
					}
					return tc.reloaded
				},
				delay:  10 * time.Millisecond,
				sleep:  func(time.Duration) { pauses++ },
				locate: func(_ string, u User) (string, string) { return u.Bucket, u.Root },
			}
			meta := addrConnMeta{
				connMeta: connMeta{user: "alice"},
				remote:   tcp("203.0.113.5:2222"),
			}
			if perms, err := a.password(meta, []byte("alice-pw")); perms != nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("password() = (%v, %v), want error %v", perms, err, tc.wantErr)
			}
			if pauses != 1 {
				t.Fatalf("pauses = %d, want 1", pauses)
			}
			if calls != 2 {
				t.Fatalf("users() calls = %d, want 2", calls)
			}
		})
	}
}
