package gateway

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultIdleTimeout = 15 * time.Minute
	defaultDrainGrace  = time.Second

	closeReasonIdle     = "idle_timeout"
	closeReasonShutdown = "shutdown"
)

// connGuard tracks one connection's idle timer, active SFTP operations,
// open file transfers, and graceful-shutdown drain state.
type connGuard struct {
	idleTimeout     time.Duration // <= 0 means off
	drainGrace      time.Duration
	serverDraining  *atomic.Bool // optional shared Server.draining flag
	chanWrites      atomic.Int32 // active sessionChannel.Write calls
	activeTransfers atomic.Int32 // active transfers visible to transport reads

	mu             sync.Mutex
	closer         io.Closer
	log            *slog.Logger
	loggedIn       bool
	transfers      int
	inFlight       int
	lastOpEnd      time.Time
	draining       bool
	drainArmed     bool
	closed         bool
	idleTimed      bool // true only when closed by idle timeout (for session_end reason)
	shutdownClosed bool // true when closed by shutdown draining
	finalizable    map[string]struct{}
	timer          *time.Timer
	timerGen       uint64
}

func newConnGuard(nc io.Closer, serverDraining *atomic.Bool, idleTimeout, drainGrace time.Duration) *connGuard {
	return &connGuard{
		closer:         nc,
		serverDraining: serverDraining,
		idleTimeout:    idleTimeout,
		drainGrace:     drainGrace,
	}
}

func (g *connGuard) isDrainingLocked() bool {
	return g.draining || (g.serverDraining != nil && g.serverDraining.Load())
}

func (g *connGuard) isDraining() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.isDrainingLocked()
}

func (g *connGuard) beginChannelWrite() { g.chanWrites.Add(1) }
func (g *connGuard) endChannelWrite()   { g.chanWrites.Add(-1) }

// activate switches the guard from pre-login to logged-in mode using the SSH
// connection and session logger, and arms the idle timer if enabled. It returns
// false if the connection was already closed or draining began concurrently.
func (g *connGuard) activate(sc io.Closer, log *slog.Logger) bool {
	g.mu.Lock()
	if g.closed || g.isDrainingLocked() {
		var closeNow bool
		if !g.closed {
			g.closed = true
			closeNow = true
		}
		g.mu.Unlock()
		if closeNow && sc != nil {
			sc.Close()
		}
		return false
	}
	g.closer = sc
	g.log = log
	g.loggedIn = true
	if g.idleTimeout > 0 {
		g.armTimerLocked(g.idleTimeout, closeReasonIdle)
	}
	g.mu.Unlock()
	return true
}

// stop disarms any pending timer and marks the guard closed. It does not clear
// idleTimed, so session.end can still read why the session ended.
func (g *connGuard) stop() {
	g.mu.Lock()
	g.closed = true
	g.stopTimerLocked()
	g.mu.Unlock()
}

func (g *connGuard) idleTimedOut() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.idleTimed
}

func (g *connGuard) closedByShutdown() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.shutdownClosed
}

// touch refreshes the idle timer for an active logged-in session.
func (g *connGuard) touch() {
	g.mu.Lock()
	if g.closed || !g.loggedIn || g.inFlight > 0 || g.drainArmed {
		g.mu.Unlock()
		return
	}
	if g.idleTimeout > 0 {
		g.armTimerLocked(g.idleTimeout, closeReasonIdle)
	}
	g.mu.Unlock()
}

// beginOp pauses the idle timer while an SFTP handler is running so slow S3
// calls do not cause the connection to time out mid-request. Once the fixed
// shutdown grace timer is armed, handlers can no longer cancel or extend it.
func (g *connGuard) beginOp() {
	g.mu.Lock()
	g.inFlight++
	if !g.closed && !g.drainArmed {
		g.stopTimerLocked()
	}
	g.mu.Unlock()
}

func (g *connGuard) endOp() {
	g.mu.Lock()
	g.inFlight--
	if g.inFlight == 0 {
		g.lastOpEnd = time.Now()
	}
	if g.closed || !g.loggedIn || g.inFlight > 0 || g.drainArmed {
		g.mu.Unlock()
		return
	}
	if g.isDrainingLocked() && g.transfers == 0 {
		g.armDrainGraceLocked(g.drainGrace)
		g.mu.Unlock()
		return
	}
	if g.idleTimeout > 0 {
		g.armTimerLocked(g.idleTimeout, closeReasonIdle)
	}
	g.mu.Unlock()
}

func (g *connGuard) beginTransfer() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.isDrainingLocked() {
		return false
	}
	g.transfers++
	g.activeTransfers.Add(1)
	return true
}

func (g *connGuard) endTransfer() {
	g.mu.Lock()
	g.transfers--
	g.activeTransfers.Add(-1)
	if !g.closed && g.loggedIn && g.isDrainingLocked() && g.transfers == 0 {
		g.armDrainGraceLocked(g.drainGrace)
	}
	g.mu.Unlock()
}

// endUpload completes an active upload and, if draining, allows a single
// follow-up finalization rename of key (for example WinSCP .filepart) within
// drainGrace.
func (g *connGuard) endUpload(key string, ok bool) {
	g.mu.Lock()
	g.transfers--
	g.activeTransfers.Add(-1)
	if !g.closed && g.loggedIn && g.isDrainingLocked() {
		if ok && key != "" {
			if g.finalizable == nil {
				g.finalizable = map[string]struct{}{}
			}
			g.finalizable[key] = struct{}{}
		}
		if g.transfers == 0 {
			g.armDrainGraceLocked(g.drainGrace)
		}
	}
	g.mu.Unlock()
}

// beginRename admits a rename, allowing only a one-shot finalization rename
// for an upload that finished while draining.
func (g *connGuard) beginRename(src string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	if g.isDrainingLocked() {
		if _, ok := g.finalizable[src]; !ok {
			return false
		}
		delete(g.finalizable, src)
		g.drainArmed = false
		g.stopTimerLocked()
	}
	g.transfers++
	g.activeTransfers.Add(1)
	return true
}

// drain starts graceful shutdown on this connection: idle connections (no
// active transfers) are closed immediately unless an SFTP handler is still
// in flight or just finished, in which case a fixed grace window lets any
// final reply go out before closing.
func (g *connGuard) drain() {
	g.mu.Lock()
	g.draining = true
	if g.closed || g.transfers > 0 {
		g.mu.Unlock()
		return
	}
	if g.inFlight > 0 {
		g.armDrainGraceLocked(g.drainGrace)
		g.mu.Unlock()
		return
	}
	if !g.lastOpEnd.IsZero() {
		if rem := g.drainGrace - time.Since(g.lastOpEnd); rem > 0 {
			g.armDrainGraceLocked(rem)
			g.mu.Unlock()
			return
		}
	}
	closer, log, ok := g.markClosedLocked(closeReasonShutdown)
	g.mu.Unlock()
	if ok {
		g.finishClose(closer, log, closeReasonShutdown)
	}
}

func (g *connGuard) armDrainGraceLocked(d time.Duration) {
	if g.drainArmed {
		return
	}
	g.drainArmed = true
	if g.idleTimeout > 0 && g.idleTimeout < d {
		d = g.idleTimeout
	}
	g.armTimerLocked(d, closeReasonShutdown)
}

func (g *connGuard) armTimerLocked(d time.Duration, reason string) {
	g.stopTimerLocked()
	g.timerGen++
	gen := g.timerGen
	g.timer = time.AfterFunc(d, func() { g.onTimer(gen, reason) })
}

func (g *connGuard) stopTimerLocked() {
	g.timerGen++
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
}

func (g *connGuard) onTimer(gen uint64, reason string) {
	g.mu.Lock()
	if g.closed || g.timerGen != gen {
		g.mu.Unlock()
		return
	}
	if reason == closeReasonIdle && g.inFlight > 0 {
		g.mu.Unlock()
		return
	}
	if reason == closeReasonShutdown && g.transfers > 0 {
		g.mu.Unlock()
		return
	}
	closer, log, ok := g.markClosedLocked(reason)
	g.mu.Unlock()
	if ok {
		g.finishClose(closer, log, reason)
	}
}

func (g *connGuard) markClosedLocked(reason string) (io.Closer, *slog.Logger, bool) {
	g.closed = true
	g.stopTimerLocked()
	switch reason {
	case closeReasonIdle:
		g.idleTimed = true
	case closeReasonShutdown:
		g.shutdownClosed = true
	}
	return g.closer, g.log, true
}

func (g *connGuard) finishClose(closer io.Closer, log *slog.Logger, reason string) {
	if log != nil {
		switch reason {
		case closeReasonIdle:
			log.Info("closing idle session", "timeout", g.idleTimeout.String())
		case closeReasonShutdown:
			log.Info("closing idle session for shutdown")
		}
	}
	if closer != nil {
		closer.Close()
	}
}

// handleRequests drains global or channel SSH requests, answering OpenSSH
// keepalive probes and refreshing the session's idle timer on each one.
func handleRequests(reqs <-chan *ssh.Request, sess *session) {
	for req := range reqs {
		ok := req.Type == "keepalive@openssh.com"
		if ok {
			sess.touch()
		}
		if req.WantReply {
			req.Reply(ok, nil)
		}
	}
}

// sessionChannel wraps the SFTP SSH channel to refresh the idle timer on
// packet I/O and cancel the session context on EOF or read error (including an
// SSH half-close via CloseWrite / closing only the SFTP client).
type sessionChannel struct {
	io.ReadWriteCloser
	cancel context.CancelFunc
	sess   *session
}

func (c sessionChannel) Read(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(p)
	if n > 0 {
		c.sess.touch()
	}
	if err != nil {
		c.cancel()
	}
	return n, err
}

// activityConn wraps the underlying net.Conn so incremental SSH transport
// reads (while a transfer is open) and writes (while a session channel Write
// is active) refresh the idle timer.
type activityConn struct {
	net.Conn
	guard *connGuard
}

func (c activityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.guard.activeTransfers.Load() > 0 {
		c.guard.touch()
	}
	return n, err
}

func (c activityConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.guard.chanWrites.Load() > 0 {
		c.guard.touch()
	}
	return n, err
}

func (c sessionChannel) Write(p []byte) (int, error) {
	c.sess.beginChannelWrite()
	defer c.sess.endChannelWrite()
	n, err := c.ReadWriteCloser.Write(p)
	if n > 0 {
		c.sess.touch()
	}
	return n, err
}
