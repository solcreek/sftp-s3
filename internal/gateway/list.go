package gateway

import (
	"context"
	"io"
	"os"
	"path"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// s3Lister implements sftp.ListerAt by fetching ListObjectsV2 pages lazily as
// ListAt advances, bounding buffered entries to a single S3 page.
type s3Lister struct {
	client  *s3.Client
	bucket  string
	prefix  string
	maxKeys int32 // 0 means store default (1000)
	sess    *session
	ctx     context.Context
	cancel  context.CancelFunc

	mu       sync.Mutex
	pg       *s3.ListObjectsV2Paginator
	buf      []os.FileInfo // entries emitted from the current page
	bufOff   int64         // logical offset of buf[0]
	prevDirs map[string]struct{}
	done     bool
	closed   bool
}

func newS3Lister(ctx context.Context, client *s3.Client, bucket, prefix string, maxKeys int32, sess *session) (*s3Lister, error) {
	c, cancel := context.WithCancel(ctx)
	l := &s3Lister{
		client:  client,
		bucket:  bucket,
		prefix:  prefix,
		maxKeys: maxKeys,
		sess:    sess,
		ctx:     c,
		cancel:  cancel,
	}
	l.reset()
	if err := l.nextPage(); err != nil {
		l.cancel()
		return nil, err
	}
	return l, nil
}

// reset rewinds the paginator to offset 0; l.mu must be held (or called during init).
func (l *s3Lister) reset() {
	in := &s3.ListObjectsV2Input{
		Bucket:    &l.bucket,
		Prefix:    &l.prefix,
		Delimiter: aws.String("/"),
	}
	if l.maxKeys > 0 {
		in.MaxKeys = aws.Int32(l.maxKeys)
	}
	l.pg = s3.NewListObjectsV2Paginator(l.client, in)
	l.buf = nil
	l.bufOff = 0
	l.prevDirs = nil
	l.done = false
}

func (l *s3Lister) ListAt(dst []os.FileInfo, off int64) (int, error) {
	l.sess.beginOp()
	defer l.sess.endOp()
	if off < 0 {
		return 0, os.ErrInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, os.ErrClosed
	}
	if len(dst) == 0 {
		if l.done && off >= l.bufOff+int64(len(l.buf)) {
			return 0, io.EOF
		}
		return 0, nil
	}
	if off < l.bufOff {
		l.reset()
	}
	var copied int
	for copied < len(dst) {
		curOff := off + int64(copied)
		for curOff >= l.bufOff+int64(len(l.buf)) {
			if l.done {
				return copied, io.EOF
			}
			if err := l.nextPage(); err != nil {
				// Report zero copied so pkg/sftp does not advance its directory
				// offset over entries it discards on non-EOF errors.
				return 0, err
			}
		}
		copied += copy(dst[copied:], l.buf[curOff-l.bufOff:])
	}
	return copied, nil
}

// nextPage fetches the next ListObjectsV2 page and replaces l.buf; l.mu must be held.
func (l *s3Lister) nextPage() error {
	out, err := l.pg.NextPage(l.ctx)
	if err != nil {
		return mapErr(err)
	}
	l.bufOff += int64(len(l.buf))
	l.buf = nil

	buf := make([]os.FileInfo, 0, len(out.CommonPrefixes)+len(out.Contents))
	var curDirs map[string]struct{}
	addDir := func(key string) {
		name := path.Base(strings.TrimSuffix(key, "/"))
		if curDirs == nil {
			curDirs = map[string]struct{}{}
		}
		if _, ok := curDirs[name]; ok {
			return
		}
		curDirs[name] = struct{}{}
		if _, seen := l.prevDirs[name]; seen {
			return
		}
		buf = append(buf, fileInfo{name: name, dir: true})
	}
	for _, cp := range out.CommonPrefixes {
		addDir(aws.ToString(cp.Prefix))
	}
	for _, o := range out.Contents {
		key := aws.ToString(o.Key)
		switch {
		case key == l.prefix:
			// the listed directory's own marker
		case strings.HasSuffix(key, "/"):
			// A child's "dir/" marker. S3 and MinIO report it as a common
			// prefix, but some S3-compatible stores return it as an object.
			addDir(key)
		default:
			buf = append(buf, fileInfo{name: path.Base(key), size: aws.ToInt64(o.Size), mtime: aws.ToTime(o.LastModified)})
		}
	}
	l.buf = buf
	if len(curDirs) > 0 {
		l.prevDirs = curDirs
	}
	l.done = !l.pg.HasMorePages()
	return nil
}

// Close cancels any in-flight listing request and releases buffered entries.
func (l *s3Lister) Close() error {
	l.sess.beginOp()
	defer l.sess.endOp()
	l.cancel()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	l.buf = nil
	l.prevDirs = nil
	l.pg = nil
	return nil
}
