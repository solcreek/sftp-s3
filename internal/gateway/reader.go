package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const readWindow = 4 << 20

// s3Reader serves ReadAt from a 4 MiB window fetched with ranged GETs, so the
// 32 KiB reads an SFTP client issues don't each become an S3 request.
type s3Reader struct {
	client *s3.Client
	bucket string
	key    string
	size   int64 // known object size, or < 0 if unknown
	etag   string
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	winOff int64
	win    []byte

	// finish is called once, when the handle closes, with the bytes sent
	// and the first read or transfer error.
	finish func(sent int64, err error)
	sess   *session
	sent   int64
	err    error
	closed bool
}

func newS3Reader(ctx context.Context, client *s3.Client, bucket, key string, size int64, etag string, finish func(int64, error)) *s3Reader {
	c, cancel := context.WithCancel(ctx)
	return &s3Reader{
		client: client, bucket: bucket, key: key,
		size: size, etag: etag, ctx: c, cancel: cancel, finish: finish,
	}
}

func (r *s3Reader) ReadAt(p []byte, off int64) (int, error) {
	r.sess.beginOp()
	defer r.sess.endOp()
	r.mu.Lock()
	defer r.mu.Unlock()
	n, err := r.readAt(p, off)
	r.sent += int64(n)
	if err != nil && err != io.EOF && r.err == nil {
		r.err = err
	}
	return n, err
}

// Close reports the download to finish.
func (r *s3Reader) Close() error {
	r.sess.beginOp()
	defer r.sess.endOp()
	r.cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		r.finish(r.sent, r.err)
	}
	return nil
}

// TransferError is called by pkg/sftp when the client goes away with the
// file still open; Close follows.
func (r *s3Reader) TransferError(err error) {
	r.cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		r.err = fmt.Errorf("transfer aborted: %w", err)
	}
}

// readAt does ReadAt's work; r.mu must be held.
func (r *s3Reader) readAt(p []byte, off int64) (int, error) {
	if r.size >= 0 && off >= r.size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	wantEnd := off + int64(len(p))
	if r.size >= 0 {
		wantEnd = min(wantEnd, r.size)
	}
	if off < r.winOff || wantEnd > r.winOff+int64(len(r.win)) {
		span := max(int64(readWindow), int64(len(p)))
		end := off + span - 1
		if r.size >= 0 {
			end = min(end, r.size-1)
		}
		rng := fmt.Sprintf("bytes=%d-%d", off, end)
		in := &s3.GetObjectInput{Bucket: &r.bucket, Key: &r.key, Range: &rng}
		if r.etag != "" {
			in.IfMatch = &r.etag
		}
		out, err := r.client.GetObject(r.ctx, in)
		if err != nil {
			var re interface{ HTTPStatusCode() int }
			if r.size < 0 && errors.As(err, &re) && re.HTTPStatusCode() == 416 {
				return 0, io.EOF
			}
			return 0, err
		}
		if r.etag != "" && (out.ETag == nil || unquoteETag(*out.ETag) != unquoteETag(r.etag)) {
			out.Body.Close()
			return 0, fmt.Errorf("object changed during download")
		}
		win, err := io.ReadAll(out.Body)
		out.Body.Close()
		if err != nil {
			return 0, err
		}
		r.win, r.winOff = win, off
	}
	n := copy(p, r.win[off-r.winOff:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func unquoteETag(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
