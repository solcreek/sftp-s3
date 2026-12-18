package gateway

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// streamWriter turns WriteAt calls into a sequential stream consumed by an
// upload function running in its own goroutine.
//
// pkg/sftp dispatches writes to a pool of workers, so offsets arrive out of
// order. Chunks ahead of the stream are parked until the gap fills, bounded by
// max bytes; a write behind the stream (true random access) is an error since
// S3 objects cannot be rewritten in place.
type streamWriter struct {
	mu       sync.Mutex
	pw       *io.PipeWriter
	off      int64 // next offset the stream expects
	pending  map[int64][]byte
	buffered int64
	max      int64
	failed   error
	done     chan error
	closed   bool

	// finish, if set, is called once the upload has ended, with the bytes
	// streamed to it and Close's error. onAbort, if set, is called when the
	// transfer aborts on client disconnect before Close.
	finish  func(n int64, err error)
	onAbort func()
	closing atomic.Bool
	sess    *session
}

func newStreamWriter(max int64, upload func(io.Reader) error) *streamWriter {
	pr, pw := io.Pipe()
	w := &streamWriter{pw: pw, pending: map[int64][]byte{}, max: max, done: make(chan error, 1)}
	go func() {
		err := upload(pr)
		pr.CloseWithError(err) // unblock writers if the upload died
		w.done <- err
	}()
	return w
}

func (w *streamWriter) WriteAt(p []byte, off int64) (int, error) {
	w.sess.beginOp()
	defer w.sess.endOp()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed != nil {
		return 0, w.failed
	}
	switch {
	case off < w.off:
		w.failed = fmt.Errorf("random-access write at %d (stream at %d) is not supported", off, w.off)
		return 0, w.failed
	case off > w.off:
		if len(p) == 0 {
			return 0, nil
		}
		prev := w.pending[off] // an earlier write at off, if any
		if len(p) <= len(prev) {
			copy(prev, p) // the rest of the earlier write stays
			return len(p), nil
		}
		grow := int64(len(p) - len(prev))
		if w.buffered+grow > w.max {
			w.failed = fmt.Errorf("out-of-order window exceeded %d bytes", w.max)
			return 0, w.failed
		}
		w.pending[off] = append([]byte(nil), p...) // p is reused by pkg/sftp
		w.buffered += grow
		return len(p), nil
	}
	if err := w.emit(p); err != nil {
		return 0, err
	}
	for { // drain any parked chunks that are now contiguous
		next, ok := w.pending[w.off]
		if !ok {
			break
		}
		delete(w.pending, w.off)
		w.buffered -= int64(len(next))
		if err := w.emit(next); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (w *streamWriter) emit(p []byte) error {
	if _, err := w.pw.Write(p); err != nil {
		w.failed = err
		return err
	}
	w.off += int64(len(p))
	return nil
}

// Close ends the stream and waits for the upload. pkg/sftp reports its error
// as the result of SSH_FXP_CLOSE, so a failed upload is never silently "ok".
func (w *streamWriter) Close() error {
	w.sess.beginOp()
	defer w.sess.endOp()
	w.closing.Store(true)
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	err := w.failed
	if err == nil && len(w.pending) > 0 {
		err = fmt.Errorf("file closed with a hole at offset %d", w.off)
	}
	if err != nil {
		w.pw.CloseWithError(err) // the uploader sees the error and aborts
	} else {
		w.pw.Close()
	}
	n := w.off // final: the stream is closed
	w.mu.Unlock()
	upErr := <-w.done
	if err == nil {
		err = upErr
	}
	if w.finish != nil {
		w.finish(n, err)
	}
	return err
}

// abortIfNotClosing cancels an in-flight upload on SSH channel EOF without
// acquiring w.mu (which a blocked WriteAt may hold), while leaving an
// accepted SSH_FXP_CLOSE untouched.
func (w *streamWriter) abortIfNotClosing() {
	if !w.closing.Load() && w.onAbort != nil {
		w.onAbort()
	}
}

// TransferError is called by pkg/sftp when the client disconnects mid-upload.
func (w *streamWriter) TransferError(err error) {
	w.mu.Lock()
	if w.failed == nil {
		w.failed = fmt.Errorf("transfer aborted: %w", err)
	}
	abort := w.onAbort
	w.mu.Unlock()
	if abort != nil {
		abort()
	}
	w.Close()
}
