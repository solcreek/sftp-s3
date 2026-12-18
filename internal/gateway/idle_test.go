package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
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
	e.s3 = e.srv.cfg.Client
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
	e.s3 = e.srv.cfg.Client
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

	e.s3 = e.srv.cfg.Client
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

	e.s3 = e.srv.cfg.Client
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

func waitForDraining(t *testing.T, e *env) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		ready := !e.srv.Serving() && e.srv.draining.Load()
		if ready {
			e.srv.mu.Lock()
			for g := range e.srv.conns {
				if !g.isDraining() {
					ready = false
					break
				}
			}
			e.srv.mu.Unlock()
		}
		if ready {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("server and guards did not enter draining")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestShutdownRejectsNewTransfersWhileDraining(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.IdleTimeout = time.Hour
		c.drainGrace = 50 * time.Millisecond
	})
	e.put("alice/existing.bin", []byte("existing"))
	c := e.sftp("alice")

	// Keep the session alive with one pre-existing active upload.
	fUp, err := c.Create("active.bin")
	if err != nil {
		t.Fatal(err)
	}

	stopped := make(chan struct{})
	go func() {
		e.stop()
		close(stopped)
	}()
	waitForDraining(t, e)

	if f, err := c.Create("new.bin"); err == nil {
		f.Close()
		t.Fatal("Create succeeded while server was draining")
	}
	if f, err := c.Open("existing.bin"); err == nil {
		f.Close()
		t.Fatal("Open succeeded while server was draining")
	}
	if _, ok := e.object("alice/new.bin"); ok {
		t.Fatal("rejected upload left an object in S3")
	}

	if _, err := fUp.Write([]byte("ok")); err != nil {
		t.Fatalf("pre-existing upload write failed during drain: %v", err)
	}
	if err := fUp.Close(); err != nil {
		t.Fatalf("pre-existing upload close failed during drain: %v", err)
	}

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not complete after active upload closed")
	}
}

func TestShutdownBoundsDrainGraceDespiteRepeatedStats(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.IdleTimeout = time.Hour
		c.drainGrace = 80 * time.Millisecond
	})
	c := e.sftp("alice")

	// Start and close an upload after draining begins so drainGrace is armed.
	f, err := c.Create("done.bin")
	if err != nil {
		t.Fatal(err)
	}

	stopped := make(chan struct{})
	go func() {
		e.stop()
		close(stopped)
	}()
	waitForDraining(t, e)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Polling Stat rapidly must NOT keep extending the grace window or Serve.
	statErr := make(chan error, 1)
	go func() {
		for {
			if _, err := c.Stat("/"); err != nil {
				statErr <- err
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("repeated Stat calls kept shutdown waiting indefinitely")
	}
	select {
	case <-statErr:
	case <-time.After(2 * time.Second):
		t.Fatal("client Stat loop was not terminated")
	}
}

func TestShutdownCancelsStalledMetadataOp(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()
	var blockList atomic.Bool
	inList := make(chan struct{}, 1)
	listCanceled := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if blockList.Load() && r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			select {
			case inList <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			select {
			case listCanceled <- struct{}{}:
			default:
			}
			return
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
		c.IdleTimeout = time.Hour
		c.drainGrace = 80 * time.Millisecond
	})
	c := e.sftp("alice")
	blockList.Store(true)

	readDirErr := make(chan error, 1)
	go func() {
		_, err := c.ReadDir("/")
		readDirErr <- err
	}()

	select {
	case <-inList:
	case <-time.After(2 * time.Second):
		t.Fatal("ReadDir did not reach S3 ListObjectsV2")
	}

	stopped := make(chan struct{})
	go func() {
		e.stop()
		close(stopped)
	}()

	select {
	case <-listCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled metadata S3 call was not canceled on shutdown")
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown hung on stalled metadata handler")
	}
	if err := <-readDirErr; err == nil {
		t.Fatal("stalled ReadDir unexpectedly succeeded")
	}
}

func TestShutdownPreservesGraceAfterRecentTransferClose(t *testing.T) {
	nc := &mockCloser{}
	sc := &mockCloser{}
	g := newConnGuard(nc, nil, time.Minute, 60*time.Millisecond)
	if !g.activate(sc, slog.Default()) {
		t.Fatal("activate failed")
	}

	// Drain arriving right after an SFTP handler (e.g. streamWriter.Close)
	// returned must grant the remaining grace window for the final reply.
	g.beginOp()
	g.endOp()
	g.drain()
	if sc.closed.Load() != 0 {
		t.Fatal("drain closed connection immediately after op ended, bypassing reply grace")
	}
	deadline := time.Now().Add(time.Second)
	for sc.closed.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("remaining reply grace did not close connection")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Drain arriving well after lastOpEnd closes immediately.
	nc2 := &mockCloser{}
	sc2 := &mockCloser{}
	g2 := newConnGuard(nc2, nil, time.Minute, 20*time.Millisecond)
	if !g2.activate(sc2, slog.Default()) {
		t.Fatal("activate g2 failed")
	}
	g2.beginOp()
	g2.endOp()
	g2.mu.Lock()
	g2.lastOpEnd = time.Now().Add(-time.Second)
	g2.mu.Unlock()
	g2.drain()
	if sc2.closed.Load() != 1 {
		t.Fatalf("stale lastOpEnd did not close immediately (closed=%d)", sc2.closed.Load())
	}
}

type mockNetConn struct {
	net.Conn // nil; only Read, Write, and Close are used by activityConn tests
	closed   atomic.Int32
	readFn   func([]byte) (int, error)
	writeFn  func([]byte) (int, error)
}

func (m *mockNetConn) Close() error {
	m.closed.Add(1)
	return nil
}

func (m *mockNetConn) Read(p []byte) (int, error) {
	if m.readFn != nil {
		return m.readFn(p)
	}
	return 0, io.EOF
}

func (m *mockNetConn) Write(p []byte) (int, error) {
	if m.writeFn != nil {
		return m.writeFn(p)
	}
	return len(p), nil
}

type mockChannel struct {
	mockCloser
	writeFn func([]byte) (int, error)
}

func (m *mockChannel) Read([]byte) (int, error) { return 0, io.EOF }
func (m *mockChannel) Write(p []byte) (int, error) {
	if m.writeFn != nil {
		return m.writeFn(p)
	}
	return len(p), nil
}

func TestActivityConnRefreshesIdleDuringSlowIncrementalWrite(t *testing.T) {
	// 1. A slow SSH transport write making incremental progress inside one large
	// sessionChannel.Write (4*40ms = 160ms > 100ms IdleTimeout) refreshes the timer.
	nc := &mockNetConn{}
	g := newConnGuard(nc, nil, 100*time.Millisecond, time.Second)
	if !g.activate(nc, slog.Default()) {
		t.Fatal("activate failed")
	}
	ac := activityConn{Conn: nc, guard: g}
	sess := newSession(slog.Default(), &metrics{}, g)
	slowCh := &mockChannel{
		writeFn: func(p []byte) (int, error) {
			for range 4 {
				time.Sleep(40 * time.Millisecond)
				if _, err := ac.Write([]byte("pkt")); err != nil {
					return 0, err
				}
			}
			return len(p), nil
		},
	}
	sc := sessionChannel{ReadWriteCloser: slowCh, cancel: func() {}, sess: sess}
	if n, err := sc.Write([]byte("payload")); err != nil || n != len("payload") {
		t.Fatalf("slow incremental Write = %d, %v", n, err)
	}
	if nc.closed.Load() != 0 {
		t.Fatal("idle timeout closed actively progressing transport write")
	}
	g.stop()

	// 2. Writes when chanWrites == 0 do not reset IdleTimeout, and a stalled write
	// making no progress times out after IdleTimeout.
	unblock := make(chan struct{})
	stalledNC := &mockNetConn{
		writeFn: func([]byte) (int, error) {
			<-unblock
			return 0, io.ErrClosedPipe
		},
	}
	gStall := newConnGuard(stalledNC, nil, 80*time.Millisecond, time.Second)
	if !gStall.activate(stalledNC, slog.Default()) {
		t.Fatal("activate stalled failed")
	}
	acStall := activityConn{Conn: stalledNC, guard: gStall}
	sessStall := newSession(slog.Default(), &metrics{}, gStall)
	chStall := &mockChannel{
		writeFn: func(p []byte) (int, error) {
			return acStall.Write(p)
		},
	}
	scStall := sessionChannel{ReadWriteCloser: chStall, cancel: func() {}, sess: sessStall}
	writeDone := make(chan error, 1)
	go func() {
		_, err := scStall.Write([]byte("stalled"))
		writeDone <- err
	}()
	deadline := time.Now().Add(time.Second)
	for stalledNC.closed.Load() == 0 {
		if time.Now().After(deadline) {
			close(unblock)
			t.Fatal("stalled channel write was not closed by idle timeout")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(unblock)
	if err := <-writeDone; !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("stalled Write err = %v, want ErrClosedPipe", err)
	}

	// 3. Incremental Read refreshes IdleTimeout when activeTransfers > 0, and
	// does NOT refresh when activeTransfers == 0.
	ncRead := &mockNetConn{
		readFn: func(p []byte) (int, error) {
			return copy(p, "chunk"), nil
		},
	}
	gRead := newConnGuard(ncRead, nil, 100*time.Millisecond, time.Second)
	if !gRead.activate(ncRead, slog.Default()) {
		t.Fatal("activate gRead failed")
	}
	if !gRead.beginTransfer() {
		t.Fatal("beginTransfer failed")
	}
	acRead := activityConn{Conn: ncRead, guard: gRead}
	buf := make([]byte, 8)
	for range 4 {
		time.Sleep(40 * time.Millisecond)
		if n, err := acRead.Read(buf); err != nil || n == 0 {
			t.Fatalf("acRead.Read = %d, %v", n, err)
		}
	}
	if ncRead.closed.Load() != 0 {
		t.Fatal("idle timeout closed active upload transport read")
	}
	gRead.endTransfer()
	for range 4 {
		time.Sleep(40 * time.Millisecond)
		_, _ = acRead.Read(buf)
	}
	if ncRead.closed.Load() == 0 {
		t.Fatal("transport read with no active transfers unexpectedly kept idle connection alive")
	}
}

func TestShutdownCancelsStalledPreOpenHeadObject(t *testing.T) {
	runStalledHead := func(t *testing.T, openFn func(*sftp.Client) error) {
		t.Helper()
		backend := s3mem.New()
		if err := backend.CreateBucket(testBucket); err != nil {
			t.Fatal(err)
		}
		handler := gofakes3.New(backend).Server()
		var blockHead atomic.Bool
		inHead := make(chan struct{}, 1)
		headCanceled := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if blockHead.Load() && r.Method == http.MethodHead {
				select {
				case inHead <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				select {
				case headCanceled <- struct{}{}:
				default:
				}
				return
			}
			handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)

		e := newEnv(t, func(c *Config) {
			c.Client = testS3Client(srv.URL)
			c.Bucket = testBucket
			c.Prefix = ""
			c.IdleTimeout = time.Hour
			c.drainGrace = 80 * time.Millisecond
		})
		c := e.sftp("alice")
		blockHead.Store(true)

		openErr := make(chan error, 1)
		go func() { openErr <- openFn(c) }()
		select {
		case <-inHead:
		case <-time.After(2 * time.Second):
			t.Fatal("open did not reach S3 HeadObject")
		}

		stopped := make(chan struct{})
		go func() {
			e.stop()
			close(stopped)
		}()
		select {
		case <-headCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled pre-open HeadObject was not canceled on shutdown")
		}
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("shutdown hung on stalled pre-open HeadObject")
		}
		if err := <-openErr; err == nil {
			t.Fatal("stalled open unexpectedly succeeded")
		}
	}

	t.Run("download", func(t *testing.T) {
		runStalledHead(t, func(c *sftp.Client) error {
			f, err := c.Open("stalled.bin")
			if f != nil {
				f.Close()
			}
			return err
		})
	})

	t.Run("excl_upload", func(t *testing.T) {
		runStalledHead(t, func(c *sftp.Client) error {
			f, err := c.OpenFile("excl.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
			if f != nil {
				f.Close()
			}
			return err
		})
	})

	t.Run("post_head_draining_rejection_and_early_excl_rejection", func(t *testing.T) {
		backend := s3mem.New()
		if err := backend.CreateBucket(testBucket); err != nil {
			t.Fatal(err)
		}
		handler := gofakes3.New(backend).Server()
		var holdHead atomic.Bool
		inHead := make(chan struct{}, 4)
		releaseHead := make(chan struct{})
		release := sync.OnceFunc(func() { close(releaseHead) })
		defer release()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if holdHead.Load() && r.Method == http.MethodHead {
				inHead <- struct{}{}
				select {
				case <-releaseHead:
				case <-r.Context().Done():
				}
			}
			handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)

		e := newEnv(t, func(c *Config) {
			c.Client = testS3Client(srv.URL)
			c.Bucket = testBucket
			c.Prefix = ""
			c.IdleTimeout = time.Hour
			c.drainGrace = time.Second
		})
		e.put("alice/read.bin", []byte("hi"))
		cKeep := e.sftp("alice")
		fKeep, err := cKeep.Create("keepalive-open.bin")
		if err != nil {
			t.Fatal(err)
		}
		// pkg/sftp dispatches Open sequentially per session, so use two sessions
		// to hold a download HEAD and an excl-upload HEAD open concurrently.
		cRead := e.sftp("alice")
		cExcl := e.sftp("alice")
		holdHead.Store(true)

		readErr := make(chan error, 1)
		go func() {
			f, err := cRead.Open("read.bin")
			if f != nil {
				f.Close()
			}
			readErr <- err
		}()
		exclErr := make(chan error, 1)
		go func() {
			f, err := cExcl.OpenFile("excl.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
			if f != nil {
				f.Close()
			}
			exclErr <- err
		}()
		for range 2 {
			select {
			case <-inHead:
			case <-time.After(2 * time.Second):
				t.Fatal("open did not enter HeadObject")
			}
		}

		stopped := make(chan struct{})
		go func() {
			e.stop()
			close(stopped)
		}()
		waitForDraining(t, e)
		release()

		if err := <-readErr; err == nil {
			t.Fatal("Open succeeded after draining began during HeadObject")
		}
		if err := <-exclErr; err == nil {
			t.Fatal("excl Create succeeded after draining began during HeadObject")
		}
		// Subsequent excl OpenFile on the surviving active session is rejected
		// immediately by isDraining before HeadObject.
		if f, err := cKeep.OpenFile("excl2.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL); err == nil {
			f.Close()
			t.Fatal("excl2 Create succeeded while draining")
		}

		if err := fKeep.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("shutdown did not finish")
		}
	})
}

func TestShutdownKeepsAcceptedRenameAliveAndRejectsNewRenames(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()
	inCopy := make(chan struct{}, 1)
	releaseCopy := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseCopy) })
	defer release()
	var copyCtxErr atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.Header.Get("X-Amz-Copy-Source"), "a.filepart") {
			select {
			case inCopy <- struct{}{}:
			default:
			}
			<-releaseCopy
			if err := r.Context().Err(); err != nil {
				copyCtxErr.Store(err)
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(c *Config) {
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
		c.IdleTimeout = time.Hour
		c.drainGrace = 60 * time.Millisecond
	})
	e.put("alice/a.filepart", []byte("alpha"))
	e.put("alice/b.filepart", []byte("beta"))
	c1 := e.sftp("alice")
	c2 := e.sftp("alice")
	// Keep c2 alive during drain via a pre-existing upload so we can test new
	// Rename rejection on c2 while c1's accepted Rename is blocked in CopyObject.
	fKeep, err := c2.Create("keep.bin")
	if err != nil {
		t.Fatal(err)
	}

	renameErr := make(chan error, 1)
	go func() {
		renameErr <- c1.Rename("a.filepart", "a.txt")
	}()
	select {
	case <-inCopy:
	case <-time.After(2 * time.Second):
		t.Fatal("Rename did not reach S3 CopyObject")
	}

	stopped := make(chan struct{})
	go func() {
		e.stop()
		close(stopped)
	}()
	waitForDraining(t, e)
	time.Sleep(120 * time.Millisecond) // longer than drainGrace: accepted rename stays alive

	if err := c2.Rename("b.filepart", "b.txt"); err == nil {
		t.Fatal("new Rename succeeded while server was draining")
	}
	release()

	if err := <-renameErr; err != nil {
		t.Fatalf("accepted Rename failed during shutdown: %v", err)
	}
	if err := fKeep.Close(); err != nil {
		t.Fatal(err)
	}
	if v := copyCtxErr.Load(); v != nil {
		t.Fatalf("accepted Rename context canceled during shutdown: %v", v)
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not finish after accepted rename completed")
	}
	if body, ok := e.object("alice/a.txt"); !ok || string(body) != "alpha" {
		t.Fatalf("renamed object = (%v, %q), want %q", ok, body, "alpha")
	}
	if _, ok := e.object("alice/a.filepart"); ok {
		t.Fatal("source .filepart key still present after rename")
	}
}

func TestIdleTimeoutCancelsStalledS3UploadAndAbortsMultipart(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()
	inPart := make(chan struct{}, 1)
	partCanceled := make(chan struct{}, 1)
	aborted := make(chan struct{}, 1)
	doneTest := make(chan struct{})
	stopHandlers := sync.OnceFunc(func() { close(doneTest) })
	defer stopHandlers()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Query().Get("partNumber") != "" {
			// Drain the part body first so net/http starts its background read
			// and observes client cancellation on r.Context().
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case inPart <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				select {
				case partCanceled <- struct{}{}:
				default:
				}
			case <-doneTest:
			}
			return
		}
		if r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") != "" {
			handler.ServeHTTP(w, r)
			select {
			case aborted <- struct{}{}:
			default:
			}
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(c *Config) {
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
		c.IdleTimeout = 150 * time.Millisecond
		c.MaxConns = 1
		c.PartSize = 5 << 20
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

	f, err := c.Create("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 32*1024)
	for written := 0; written <= 5<<20; {
		n, err := f.Write(chunk)
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
		written += n
	}

	select {
	case <-inPart:
	case <-time.After(5 * time.Second):
		t.Fatal("multipart upload did not reach S3 UploadPart")
	}

	// Now stall without calling Close: IdleTimeout must cancel the blocked S3
	// UploadPart request, abort the multipart upload, and release the slot.
	select {
	case <-partCanceled:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked UploadPart was not canceled on idle timeout")
	}
	select {
	case <-aborted:
	case <-time.After(5 * time.Second):
		t.Fatal("multipart upload was not aborted after UploadPart cancellation")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		c2, err := e.sshDial("alice", "alice-pw")
		if err == nil {
			c2.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection slot not freed after stalled S3 upload: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := e.object("alice/big.bin"); ok {
		t.Fatal("aborted multipart upload left an object in S3")
	}
}

func TestShutdownPreLoginDoesNotLogAuthFailureOrBan(t *testing.T) {
	logs := captureJSON(t)
	e := newEnv(t, func(c *Config) {
		c.LoginTimeout = 30 * time.Second
		c.BanThreshold = 1
	})

	inAuth := make(chan struct{})
	signalAuth := sync.OnceFunc(func() { close(inAuth) })
	releaseAuth := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseAuth) })
	defer release()

	dialErr := make(chan error, 1)
	go func() {
		_, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
			User:            "alice",
			HostKeyCallback: ssh.FixedHostKey(e.hostPK),
			AuthCallback: func(ctx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
				signalAuth()
				<-releaseAuth
				return ssh.Password("alice-pw"), nil
			},
		})
		dialErr <- err
	}()

	select {
	case <-inAuth:
	case <-time.After(2 * time.Second):
		t.Fatal("client did not enter SSH auth")
	}

	e.stop()
	release()
	if err := <-dialErr; err == nil {
		t.Fatal("pre-login client unexpectedly succeeded during shutdown")
	}

	evs := auditEvents(t, logs)
	if len(named(evs, evLoginFailed)) != 0 {
		t.Fatalf("drain-closed handshake logged login_failed: %v", evs)
	}
	if total, _ := e.srv.bans.counts(); total != 0 {
		t.Fatalf("ban count = %d, want 0", total)
	}
	for _, rec := range records(t, logs) {
		if rec["msg"] == "handshake failed" {
			t.Fatalf("drain-closed handshake logged Info failure: %v", rec)
		}
	}
}

func sendSFTPPacket(t *testing.T, w io.Writer, pktType byte, body []byte) {
	t.Helper()
	var frame bytes.Buffer
	binary.Write(&frame, binary.BigEndian, uint32(1+len(body)))
	frame.WriteByte(pktType)
	frame.Write(body)
	if _, err := w.Write(frame.Bytes()); err != nil {
		t.Fatal(err)
	}
}

func readSFTPPacket(t *testing.T, r io.Reader) (byte, []byte) {
	t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("read packet header: %v", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		t.Fatalf("read packet payload: %v", err)
	}
	return payload[0], payload[1:]
}

func appendSSHString(b []byte, s []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	b = append(b, lenBuf[:]...)
	return append(b, s...)
}

func TestUploadSurvivesHalfCloseAfterFXPClose(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()
	var delayPut atomic.Bool
	inPut := make(chan struct{}, 1)
	putDone := make(chan struct{}, 1)
	var putCtxErr atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delayPut.Load() && r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			select {
			case inPut <- struct{}{}:
			default:
			}
			time.Sleep(150 * time.Millisecond)
			if err := r.Context().Err(); err != nil {
				putCtxErr.Store(err)
				w.WriteHeader(http.StatusRequestTimeout)
				select {
				case putDone <- struct{}{}:
				default:
				}
				return
			}
			r2 := r.Clone(r.Context())
			r2.Body = io.NopCloser(bytes.NewReader(body))
			r2.ContentLength = int64(len(body))
			handler.ServeHTTP(w, r2)
			select {
			case putDone <- struct{}{}:
			default:
			}
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(c *Config) {
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
	})
	conn, err := e.sshDial("alice", "alice-pw")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ch, reqs, err := conn.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	defer ch.Close()
	if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); err != nil || !ok {
		t.Fatalf("sftp subsystem failed: ok=%v err=%v", ok, err)
	}

	// INIT (type 1, version 3)
	var initBody [4]byte
	binary.BigEndian.PutUint32(initBody[:], 3)
	sendSFTPPacket(t, ch, 1, initBody[:])
	if typ, _ := readSFTPPacket(t, ch); typ != 2 {
		t.Fatalf("INIT reply type = %d, want 2 (VERSION)", typ)
	}

	// OPEN (type 3): id=1, path="halfclose.bin", pflags=WRITE|CREAT|TRUNC (0x1a), attrs=0
	var openBody []byte
	openBody = binary.BigEndian.AppendUint32(openBody, 1)
	openBody = appendSSHString(openBody, []byte("halfclose.bin"))
	openBody = binary.BigEndian.AppendUint32(openBody, 0x1a)
	openBody = binary.BigEndian.AppendUint32(openBody, 0)
	sendSFTPPacket(t, ch, 3, openBody)
	typ, data := readSFTPPacket(t, ch)
	if typ != 102 { // SSH_FXP_HANDLE
		t.Fatalf("OPEN reply type = %d, want 102 (HANDLE)", typ)
	}
	hlen := binary.BigEndian.Uint32(data[4:8])
	handle := data[8 : 8+hlen]

	// WRITE (type 6): id=2
	var writeBody []byte
	writeBody = binary.BigEndian.AppendUint32(writeBody, 2)
	writeBody = appendSSHString(writeBody, handle)
	writeBody = binary.BigEndian.AppendUint64(writeBody, 0)
	writeBody = appendSSHString(writeBody, []byte("hello-halfclose"))
	sendSFTPPacket(t, ch, 6, writeBody)
	if typ, data := readSFTPPacket(t, ch); typ != 101 || binary.BigEndian.Uint32(data[4:8]) != 0 {
		t.Fatalf("WRITE reply = (%d, %v)", typ, data)
	}

	// Delay S3 PutObject, send SSH_FXP_CLOSE (type 4), wait until PutObject
	// starts, and immediately half-close.
	delayPut.Store(true)
	var closeBody []byte
	closeBody = binary.BigEndian.AppendUint32(closeBody, 3)
	closeBody = appendSSHString(closeBody, handle)
	sendSFTPPacket(t, ch, 4, closeBody)
	select {
	case <-inPut:
	case <-time.After(2 * time.Second):
		t.Fatal("CLOSE did not reach S3 PutObject")
	}
	if err := ch.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	// pkg/sftp's packetManager may finish closing s.fini right after PutObject
	// before flushing SSH_FXP_STATUS, so either OK status or EOF is valid once
	// PutObject completes without context cancellation.
	var hdr [4]byte
	if _, err := io.ReadFull(ch, hdr[:]); err == nil {
		n := binary.BigEndian.Uint32(hdr[:])
		payload := make([]byte, n)
		if _, err := io.ReadFull(ch, payload); err != nil {
			t.Fatalf("read CLOSE payload: %v", err)
		}
		if payload[0] != 101 || binary.BigEndian.Uint32(payload[5:9]) != 0 {
			t.Fatalf("CLOSE status = (%d, %x), want OK across half-close", payload[0], payload[1:])
		}
	} else if !errors.Is(err, io.EOF) {
		t.Fatalf("read CLOSE reply: %v", err)
	}
	select {
	case <-putDone:
	case <-time.After(2 * time.Second):
		t.Fatal("PutObject did not finish")
	}
	if v := putCtxErr.Load(); v != nil {
		t.Fatalf("PutObject canceled on normal half-close: %v", v)
	}
	if body, ok := e.object("alice/halfclose.bin"); !ok || string(body) != "hello-halfclose" {
		t.Fatalf("uploaded object = (%v, %q), want %q", ok, body, "hello-halfclose")
	}
}

func TestHalfCloseCancelsUnfinishedUpload(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()
	inPart := make(chan struct{}, 1)
	partCanceled := make(chan struct{}, 1)
	aborted := make(chan struct{}, 1)
	doneTest := make(chan struct{})
	stopHandlers := sync.OnceFunc(func() { close(doneTest) })
	defer stopHandlers()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Query().Get("partNumber") != "" {
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case inPart <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				select {
				case partCanceled <- struct{}{}:
				default:
				}
			case <-doneTest:
			}
			return
		}
		if r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") != "" {
			handler.ServeHTTP(w, r)
			select {
			case aborted <- struct{}{}:
			default:
			}
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(c *Config) {
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
		c.IdleTimeout = time.Hour
		c.PartSize = 5 << 20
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

	f, err := c.Create("aborted-halfclose.bin")
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 32*1024)
	for written := 0; written <= 5<<20; {
		n, err := f.Write(chunk)
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
		written += n
	}

	select {
	case <-inPart:
	case <-time.After(5 * time.Second):
		t.Fatal("multipart upload did not reach S3 UploadPart")
	}

	// Close only the SFTP channel (SSH half-close) WITHOUT closing f and
	// while keeping the underlying SSH TCP connection open.
	c.Close()

	select {
	case <-partCanceled:
	case <-time.After(5 * time.Second):
		t.Fatal("unfinished upload was not canceled on SSH channel half-close")
	}
	select {
	case <-aborted:
	case <-time.After(5 * time.Second):
		t.Fatal("multipart upload was not aborted on SSH channel half-close")
	}
	if _, ok := e.object("alice/aborted-halfclose.bin"); ok {
		t.Fatal("aborted half-close upload left an object in S3")
	}
}

func TestShutdownAllowsFinalizationRenameForAdmittedUpload(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.IdleTimeout = time.Hour
		c.drainGrace = 100 * time.Millisecond
	})
	e.put("alice/other.filepart", []byte("other"))
	c := e.sftp("alice")

	f, err := c.Create("report.html.filepart")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("<h1>ok</h1>")); err != nil {
		t.Fatal(err)
	}

	stopped := make(chan struct{})
	go func() {
		e.stop()
		close(stopped)
	}()
	waitForDraining(t, e)

	// Finishing the admitted upload during drain succeeds and enables one
	// finalization rename during drainGrace.
	if err := f.Close(); err != nil {
		t.Fatalf("Close admitted upload during drain: %v", err)
	}
	if err := c.Rename("report.html.filepart", "report.html"); err != nil {
		t.Fatalf("finalization Rename failed during drain: %v", err)
	}
	// Unrelated renames are still rejected.
	if err := c.Rename("other.filepart", "other.txt"); err == nil {
		t.Fatal("unrelated Rename succeeded while draining")
	}

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not complete after finalization rename")
	}
	if body, ok := e.object("alice/report.html"); !ok || string(body) != "<h1>ok</h1>" {
		t.Fatalf("finalized object = (%v, %q), want %q", ok, body, "<h1>ok</h1>")
	}
	if _, ok := e.object("alice/report.html.filepart"); ok {
		t.Fatal("source .filepart still present after finalization rename")
	}
}

func TestClientDisconnectCancelsBlockedRename(t *testing.T) {
	backend := s3mem.New()
	if err := backend.CreateBucket(testBucket); err != nil {
		t.Fatal(err)
	}
	handler := gofakes3.New(backend).Server()
	inCopy := make(chan struct{}, 1)
	copyCanceled := make(chan struct{}, 1)
	doneTest := make(chan struct{})
	stopHandlers := sync.OnceFunc(func() { close(doneTest) })
	defer stopHandlers()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "" {
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case inCopy <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				select {
				case copyCanceled <- struct{}{}:
				default:
				}
			case <-doneTest:
			}
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, func(c *Config) {
		c.Client = testS3Client(srv.URL)
		c.Bucket = testBucket
		c.Prefix = ""
		c.IdleTimeout = time.Hour
	})
	e.put("alice/a.filepart", []byte("alpha"))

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

	renameErr := make(chan error, 1)
	go func() {
		renameErr <- c.Rename("a.filepart", "a.txt")
	}()
	select {
	case <-inCopy:
	case <-time.After(2 * time.Second):
		t.Fatal("Rename did not reach S3 CopyObject")
	}

	conn.Close()
	select {
	case <-copyCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked Rename CopyObject was not canceled on client disconnect")
	}
	if err := <-renameErr; err == nil {
		t.Fatal("Rename unexpectedly succeeded after disconnect")
	}

	stopped := make(chan struct{})
	go func() {
		e.stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown hung after disconnected Rename")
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
	// 1. Nil session receiver helpers are safe no-ops; opCtx falls back when ctx is nil.
	var nilSess *session
	nilSess.touch()
	nilSess.beginOp()
	nilSess.endOp()
	if !nilSess.beginTransfer() {
		t.Fatal("nil session beginTransfer returned false")
	}
	nilSess.endTransfer()
	nilSess.endUpload("x", true)
	if !nilSess.beginRename("x") {
		t.Fatal("nil session beginRename returned false")
	}
	if nilSess.isDraining() {
		t.Fatal("nil session isDraining returned true")
	}
	nilSess.beginChannelWrite()
	nilSess.endChannelWrite()
	if (&userFS{}).opCtx(&sftp.Request{}) == nil {
		t.Fatal("opCtx with nil session ctx returned nil")
	}
	if (&userFS{}).connContext(&sftp.Request{}) == nil {
		t.Fatal("connContext with nil session ctx returned nil")
	}

	// 2. Register fails once Server is draining; serverDraining propagates to guards.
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
	var serverDraining atomic.Bool
	gShared := newConnGuard(&mockCloser{}, &serverDraining, time.Minute, time.Second)
	if gShared.isDraining() {
		t.Fatal("guard unexpectedly draining")
	}
	serverDraining.Store(true)
	if !gShared.isDraining() || gShared.beginTransfer() {
		t.Fatal("shared serverDraining did not block transfer admission")
	}
	srv.beginDrain()
	if srv.register(newConnGuard(&mockCloser{}, nil, time.Minute, time.Second)) {
		t.Fatal("register succeeded while server was draining")
	}

	// 3. activate after drain (not yet closed) closes sc and returns false.
	nc := &mockCloser{}
	sc := &mockCloser{}
	g := newConnGuard(nc, nil, time.Minute, time.Second)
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
	g2 := newConnGuard(nc, nil, time.Minute, time.Second)
	g2.stop()
	if g2.activate(sc2, slog.Default()) {
		t.Fatal("activate succeeded after stop")
	}
	if sc2.closed.Load() != 0 {
		t.Fatalf("sc2 closed %d times, want 0", sc2.closed.Load())
	}

	// 5. onTimer ignores stale generations, idle fires with inFlight > 0, and
	// shutdown fires with transfers > 0.
	sc3 := &mockCloser{}
	g3 := newConnGuard(nc, nil, 50*time.Millisecond, time.Second)
	g3.touch() // !loggedIn -> no-op
	if !g3.activate(sc3, slog.Default()) {
		t.Fatal("activate failed")
	}
	g3.onTimer(999999, closeReasonIdle) // stale generation
	g3.mu.Lock()
	gen := g3.timerGen
	g3.inFlight = 1
	g3.mu.Unlock()
	g3.onTimer(gen, closeReasonIdle)
	g3.mu.Lock()
	g3.inFlight = 0
	g3.transfers = 1
	gen = g3.timerGen
	g3.mu.Unlock()
	g3.onTimer(gen, closeReasonShutdown)
	if sc3.closed.Load() != 0 {
		t.Fatal("timer closed connection despite guard conditions")
	}
	if !g3.beginTransfer() {
		t.Fatal("beginTransfer failed while open and not draining")
	}
	g3.stop()
	if g3.beginTransfer() {
		t.Fatal("beginTransfer succeeded after stop")
	}
	if g3.beginRename("x") {
		t.Fatal("beginRename succeeded after stop")
	}

	// 6. idleTimeout < drainGrace clamps shutdown grace to idleTimeout,
	// armDrainGraceLocked is idempotent, and repeated touch/beginOp/endOp
	// while drainArmed do not disarm or extend shutdown.
	g4 := newConnGuard(nc, nil, 30*time.Millisecond, time.Second)
	sc4 := &mockCloser{}
	if !g4.activate(sc4, slog.Default()) {
		t.Fatal("activate g4 failed")
	}
	g4.beginOp()
	g4.mu.Lock()
	g4.draining = true
	g4.mu.Unlock()
	g4.endOp() // arms shutdown timer clamped to 30ms (not 1s)
	g4.mu.Lock()
	g4.armDrainGraceLocked(time.Second) // idempotent once drainArmed
	g4.mu.Unlock()
	g4.touch()   // must NOT disarm or extend the 30ms shutdown timer
	g4.beginOp() // must NOT disarm the armed shutdown timer
	deadline := time.Now().Add(400 * time.Millisecond)
	for sc4.closed.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("clamped shutdown drain timer did not close connection promptly")
		}
		time.Sleep(5 * time.Millisecond)
	}
	g4.endOp() // already closed -> no-op
}
