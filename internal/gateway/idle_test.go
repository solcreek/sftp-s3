package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func TestIdleTimeoutDefaults(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	baseCfg := func(idle time.Duration) Config {
		return Config{
			Client:      &s3.Client{},
			Bucket:      "b",
			Users:       map[string]User{"u": {Password: "p"}},
			HostKeys:    []ssh.Signer{signer},
			IdleTimeout: idle,
		}
	}
	srv, err := New(baseCfg(0))
	if err != nil {
		t.Fatal(err)
	}
	if srv.cfg.IdleTimeout != 15*time.Minute {
		t.Fatalf("default IdleTimeout = %v, want 15m", srv.cfg.IdleTimeout)
	}
	if srv.cfg.drainGrace != defaultDrainGrace {
		t.Fatalf("default drainGrace = %v, want %v", srv.cfg.drainGrace, defaultDrainGrace)
	}
	off, err := New(baseCfg(-1))
	if err != nil {
		t.Fatal(err)
	}
	if off.cfg.IdleTimeout >= 0 {
		t.Fatalf("IdleTimeout = %v, want negative (off)", off.cfg.IdleTimeout)
	}
}

func TestIdleSessionClosedAfterTimeout(t *testing.T) {
	const idle = 150 * time.Millisecond
	logs := captureJSON(t)
	e := newEnv(t, func(c *Config) {
		c.IdleTimeout = idle
		c.MaxConns = 1
	})

	start := time.Now()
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

	waitDone := make(chan error, 1)
	go func() { waitDone <- conn.Wait() }()
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("idle SFTP session did not close")
	}
	if took := time.Since(start); took < idle {
		t.Fatalf("idle session closed after %v, before IdleTimeout %v", took, idle)
	}

	// The connection slot must now be free for a subsequent client.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c2, err := e.sshDial("alice", "alice-pw")
		if err == nil {
			c2.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not freed after idle disconnect: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	evs := stopAndCollect(t, e, logs)
	ends := named(evs, evSessionEnd)
	if len(ends) != 2 {
		t.Fatalf("%d session_end events, want 2: %v", len(ends), evs)
	}
	check(t, ends[0], map[string]any{
		"user":        "alice",
		"duration_ms": nil,
		"bytes_in":    0.0,
		"bytes_out":   0.0,
		"reason":      closeReasonIdle,
	})
	var sawIdleClose bool
	for _, rec := range records(t, logs) {
		if rec["msg"] == "closing idle session" && rec["timeout"] == idle.String() {
			sawIdleClose = true
		}
		if rec["msg"] == "sftp session ended" {
			t.Errorf("unexpected noisy SFTP close error on idle timeout: %v", rec)
		}
	}
	if !sawIdleClose {
		t.Fatalf("missing operational idle-close log:\n%s", logs.String())
	}
}

func TestIdleSSHWithoutSFTPClosesAfterTimeout(t *testing.T) {
	const idle = 150 * time.Millisecond
	e := newEnv(t, func(c *Config) { c.IdleTimeout = idle })

	start := time.Now()
	conn, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	done := make(chan error, 1)
	go func() { done <- conn.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("idle SSH connection without SFTP channel did not close")
	}
	if took := time.Since(start); took < idle {
		t.Fatalf("closed after %v, before %v", took, idle)
	}
}

func TestIdleTimeoutDisabledWhenNegative(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.IdleTimeout = -1 })
	c := e.sftp("alice")
	time.Sleep(200 * time.Millisecond)
	if _, err := c.ReadDir("/"); err != nil {
		t.Fatalf("session closed with negative IdleTimeout: %v", err)
	}
}

func TestActiveTransferOutlivesIdleTimeout(t *testing.T) {
	const idle = 150 * time.Millisecond
	e := newEnv(t, func(c *Config) { c.IdleTimeout = idle })
	c := e.sftp("alice")

	// 1. Chunked upload paced over > 2*idle stays open and finishes cleanly.
	f, err := c.Create("streamed-up.bin")
	if err != nil {
		t.Fatal(err)
	}
	var want []byte
	for range 6 {
		chunk := bytes.Repeat([]byte{'u'}, 1024)
		if _, err := f.Write(chunk); err != nil {
			t.Fatalf("upload write failed: %v", err)
		}
		want = append(want, chunk...)
		time.Sleep(60 * time.Millisecond)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("upload close failed: %v", err)
	}
	got, ok := e.object("alice/streamed-up.bin")
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("uploaded object mismatch (ok=%v, len=%d, want=%d)", ok, len(got), len(want))
	}

	// 2. Chunked download paced over > 2*idle stays open and finishes cleanly.
	rf, err := c.Open("streamed-up.bin")
	if err != nil {
		t.Fatal(err)
	}
	var readBuf bytes.Buffer
	buf := make([]byte, 1024)
	for {
		n, err := rf.Read(buf)
		if n > 0 {
			readBuf.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("download read failed: %v", err)
		}
		time.Sleep(60 * time.Millisecond)
	}
	if err := rf.Close(); err != nil {
		t.Fatalf("download close failed: %v", err)
	}
	if !bytes.Equal(readBuf.Bytes(), want) {
		t.Fatalf("downloaded %d bytes, want %d", readBuf.Len(), len(want))
	}

	// 3. Slow S3 PutObject and GetObject outlive IdleTimeout because beginOp pauses the timer.
	const slowIdle = 120 * time.Millisecond
	const s3Delay = 220 * time.Millisecond
	if e.base == "" {
		slowS3Test(t, slowIdle, s3Delay)
	}
}

func slowS3Test(t *testing.T, idle, delay time.Duration) {
	t.Helper()
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()
	var slowMode atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slowMode.Load() && (r.Method == http.MethodPut || r.Method == http.MethodGet) {
			time.Sleep(delay)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	client := s3.New(s3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("test", "test", ""),
	})
	e := newEnv(t, func(c *Config) {
		c.Client = client
		c.Bucket = testBucket
		c.Prefix = ""
		c.IdleTimeout = idle
	})
	c := e.sftp("alice")
	slowMode.Store(true)

	f, err := c.Create("slow.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("slow payload")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("slow S3 PutObject was killed by idle timeout: %v", err)
	}

	rf, err := c.Open("slow.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rf)
	if err != nil {
		t.Fatalf("slow S3 GetObject was killed by idle timeout: %v", err)
	}
	if err := rf.Close(); err != nil {
		t.Fatal(err)
	}
	if string(got) != "slow payload" {
		t.Fatalf("slow GET = %q, want %q", got, "slow payload")
	}
}

func TestKeepaliveRefreshesIdleTimeout(t *testing.T) {
	const idle = 150 * time.Millisecond
	e := newEnv(t, func(c *Config) { c.IdleTimeout = idle })

	conn, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Unknown global request returns ok=false and does not refresh the timer.
	ok, _, err := conn.SendRequest("unknown-req@example.com", true, nil)
	if err != nil {
		t.Fatalf("SendRequest(unknown): %v", err)
	}
	if ok {
		t.Fatal("unknown global request unexpectedly returned ok=true")
	}

	// Global OpenSSH keepalives keep the connection alive past 2*idle.
	for range 5 {
		time.Sleep(65 * time.Millisecond)
		ok, _, err := conn.SendRequest("keepalive@openssh.com", true, nil)
		if err != nil || !ok {
			t.Fatalf("global keepalive failed: ok=%v err=%v", ok, err)
		}
	}

	// Channel keepalive before starting SFTP, and after starting SFTP.
	ch, reqs, err := conn.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	defer ch.Close()

	for range 3 {
		time.Sleep(65 * time.Millisecond)
		ok, err := ch.SendRequest("keepalive@openssh.com", true, nil)
		if err != nil || !ok {
			t.Fatalf("pre-subsystem channel keepalive failed: ok=%v err=%v", ok, err)
		}
	}
	// Trigger subsystem and keepalive on the active SFTP session channel too.
	if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); err != nil || !ok {
		t.Fatalf("subsystem start failed: ok=%v err=%v", ok, err)
	}
	for range 3 {
		time.Sleep(65 * time.Millisecond)
		ok, err := ch.SendRequest("keepalive@openssh.com", true, nil)
		if err != nil || !ok {
			t.Fatalf("in-session channel keepalive failed: ok=%v err=%v", ok, err)
		}
	}

	// Once keepalives stop, the session closes after IdleTimeout.
	waitDone := make(chan error, 1)
	go func() { waitDone <- conn.Wait() }()
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("session did not close after keepalives stopped")
	}
}

func TestStalledTransferTimesOut(t *testing.T) {
	const idle = 150 * time.Millisecond
	logs := captureJSON(t)
	e := newEnv(t, func(c *Config) {
		c.IdleTimeout = idle
		c.MaxConns = 1
	})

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

	f, err := c.Create("stalled.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}

	// Stall without sending further writes or Closing: idle timeout aborts it.
	waitDone := make(chan error, 1)
	go func() { waitDone <- conn.Wait() }()
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("stalled upload session did not time out")
	}

	// Slot is released even after an aborted upload.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c2, err := e.sshDial("alice", "alice-pw")
		if err == nil {
			c2.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not freed after stalled transfer: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	evs := stopAndCollect(t, e, logs)
	up := only(t, evs, evUpload)
	if up["result"] != "failed" {
		t.Fatalf("stalled upload result = %v, want failed", up["result"])
	}
	ends := named(evs, evSessionEnd)
	if len(ends) != 2 {
		t.Fatalf("%d session_end events, want 2: %v", len(ends), evs)
	}
	if ends[0]["reason"] != closeReasonIdle {
		t.Fatalf("session_end reason = %v, want %q", ends[0]["reason"], closeReasonIdle)
	}
	if _, ok := e.object("alice/stalled.bin"); ok {
		t.Fatal("stalled aborted upload left an object in S3")
	}
}

func TestShutdownClosesIdleSessionsPromptly(t *testing.T) {
	logs := captureJSON(t)
	e := newEnv(t, func(c *Config) {
		c.IdleTimeout = time.Hour
		c.LoginTimeout = 30 * time.Second
	})

	// 1. Idle logged-in SFTP session.
	sftpConn, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer sftpConn.Close()
	c, err := sftp.NewClient(sftpConn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// 2. Idle logged-in SSH-only session (no SFTP channel).
	sshConn, err := e.sshDial("bob", "bob-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer sshConn.Close()

	// 3. Pre-login raw TCP connection parked before handshake completes.
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	// Wait until the server registers the raw connection before shutting down.
	deadline := time.Now().Add(2 * time.Second)
	for len(e.srv.slots) < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("slots = %d, want 3", len(e.srv.slots))
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Stop the server without disconnecting any client; it must return promptly.
	done := make(chan struct{})
	go func() {
		e.stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown hung waiting for idle sessions")
	}

	var shutdownLogs int
	for _, rec := range records(t, logs) {
		if rec["msg"] == "closing idle session for shutdown" {
			shutdownLogs++
		}
	}
	if shutdownLogs != 2 {
		t.Fatalf("shutdown idle close logs = %d, want 2 (alice + bob):\n%s", shutdownLogs, logs.String())
	}
}

func TestShutdownWaitsForActiveTransfers(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.IdleTimeout = time.Hour
		c.drainGrace = 50 * time.Millisecond
	})
	e.put("alice/download.bin", []byte("download-payload-bytes"))

	// Idle session that must close promptly when shutdown begins.
	idleConn, err := e.sshDial("bob", "bob-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer idleConn.Close()
	idleClient, err := sftp.NewClient(idleConn)
	if err != nil {
		t.Fatal(err)
	}
	defer idleClient.Close()

	// Active upload session.
	upConn, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()
	upClient, err := sftp.NewClient(upConn)
	if err != nil {
		t.Fatal(err)
	}
	defer upClient.Close()
	fUp, err := upClient.Create("upload.bin")
	if err != nil {
		t.Fatal(err)
	}

	// Active download session.
	downConn, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer downConn.Close()
	downClient, err := sftp.NewClient(downConn)
	if err != nil {
		t.Fatal(err)
	}
	defer downClient.Close()
	fDown, err := downClient.Open("download.bin")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if n, err := fDown.Read(buf); err != nil || n == 0 {
		t.Fatalf("initial download read = %d, %v", n, err)
	}

	// Trigger shutdown by closing the listener.
	stopped := make(chan struct{})
	go func() {
		e.stop()
		close(stopped)
	}()

	// Idle session closes promptly.
	idleDone := make(chan error, 1)
	go func() { idleDone <- idleConn.Wait() }()
	select {
	case <-idleDone:
	case <-time.After(2 * time.Second):
		t.Fatal("idle session did not close promptly on shutdown")
	}

	// Server remains alive past drainGrace while active transfers are open.
	select {
	case <-stopped:
		t.Fatal("shutdown returned while upload and download were still active")
	case <-time.After(120 * time.Millisecond):
	}

	// Finish both transfers while draining.
	if _, err := fUp.Write([]byte("uploaded-while-draining")); err != nil {
		t.Fatalf("upload write during drain: %v", err)
	}
	if err := fUp.Close(); err != nil {
		t.Fatalf("upload close during drain: %v", err)
	}

	rest, err := io.ReadAll(fDown)
	if err != nil {
		t.Fatalf("download read during drain: %v", err)
	}
	if got := string(buf) + string(rest); got != "download-payload-bytes" {
		t.Fatalf("downloaded = %q, want %q", got, "download-payload-bytes")
	}
	if err := fDown.Close(); err != nil {
		t.Fatalf("download close during drain: %v", err)
	}

	// Even without clients explicitly disconnecting, drainGrace closes the
	// finished sessions and shutdown returns promptly.
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not finish after active transfers closed")
	}

	got, ok := e.object("alice/upload.bin")
	if !ok || string(got) != "uploaded-while-draining" {
		t.Fatalf("uploaded object = (%v, %q), want %q", ok, got, "uploaded-while-draining")
	}
}

type mockCloser struct {
	closed atomic.Int32
}

func (m *mockCloser) Close() error {
	m.closed.Add(1)
	return nil
}

func TestConnGuardEdgeCases(t *testing.T) {
	// 1. Nil session receiver helpers are safe no-ops.
	var nilSess *session
	nilSess.touch()
	nilSess.beginOp()
	nilSess.endOp()
	nilSess.beginTransfer()
	nilSess.endTransfer()

	// 2. Register fails once Server is draining.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	srv, err := New(Config{
		Client:   &s3.Client{},
		Bucket:   "b",
		Users:    map[string]User{"u": {Password: "p"}},
		HostKeys: []ssh.Signer{signer},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.beginDrain()
	if srv.register(newConnGuard(&mockCloser{}, time.Minute, time.Second)) {
		t.Fatal("register succeeded while server was draining")
	}

	// 3. activate after drain (not yet closed) closes sc and returns false.
	nc := &mockCloser{}
	sc := &mockCloser{}
	g := newConnGuard(nc, time.Minute, time.Second)
	g.mu.Lock()
	g.draining = true
	g.mu.Unlock()
	if g.activate(sc, slog.Default()) {
		t.Fatal("activate succeeded while draining")
	}
	if sc.closed.Load() != 1 {
		t.Fatalf("sc closed %d times, want 1", sc.closed.Load())
	}

	// 4. activate after already closed returns false without double-closing sc.
	sc2 := &mockCloser{}
	g2 := newConnGuard(nc, time.Minute, time.Second)
	g2.stop()
	if g2.activate(sc2, slog.Default()) {
		t.Fatal("activate succeeded after stop")
	}
	if sc2.closed.Load() != 0 {
		t.Fatalf("sc2 closed %d times, want 0", sc2.closed.Load())
	}

	// 5. Stale timerGen in onTimer is ignored; touch while closed or !loggedIn is a no-op.
	sc3 := &mockCloser{}
	g3 := newConnGuard(nc, 50*time.Millisecond, time.Second)
	g3.touch() // !loggedIn -> no-op
	if !g3.activate(sc3, slog.Default()) {
		t.Fatal("activate failed")
	}
	g3.onTimer(999999, closeReasonIdle) // stale generation
	if sc3.closed.Load() != 0 {
		t.Fatal("stale timer generation closed the connection")
	}

	// 6. idleTimeout < drainGrace clamps shutdown grace to idleTimeout,
	// and touch while draining with 0 transfers does not extend shutdown.
	g4 := newConnGuard(nc, 30*time.Millisecond, time.Second)
	sc4 := &mockCloser{}
	if !g4.activate(sc4, slog.Default()) {
		t.Fatal("activate g4 failed")
	}
	g4.beginOp()
	g4.mu.Lock()
	g4.draining = true
	g4.mu.Unlock()
	g4.endOp() // arms shutdown timer clamped to 30ms (not 1s)
	g4.touch() // must NOT disarm or extend the 30ms shutdown timer
	deadline := time.Now().Add(400 * time.Millisecond)
	for sc4.closed.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("clamped shutdown drain timer did not close connection promptly")
		}
		time.Sleep(5 * time.Millisecond)
	}
	g4.endOp() // already closed -> no-op
}
