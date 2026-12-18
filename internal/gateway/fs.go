package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/pkg/sftp"
)

// userFS implements the pkg/sftp request-server handlers for one user,
// confined to keys under root.
type userFS struct {
	client     *s3.Client
	bucket     string
	root       string // "" (the bucket root) or a prefix ending in "/"
	partSize   int64
	maxReorder int64
	sess       *session        // logs the operations as audit events
	ctx        context.Context // canceled on channel EOF/half-close or disconnect
	connCtx    context.Context // canceled only when channel/connection terminates
}

// key maps an SFTP path ("/a/b.txt") to an S3 key ("<root>a/b.txt").
// path.Clean on a rooted path drops any "..", so keys never leave root.
func (u *userFS) key(p string) string {
	return u.root + strings.TrimPrefix(path.Clean("/"+p), "/")
}

// dirKey returns the S3 prefix that represents directory p.
func (u *userFS) dirKey(p string) string {
	k := u.key(p)
	if k != "" && !strings.HasSuffix(k, "/") {
		k += "/"
	}
	return k
}

// contentType returns the type for key's extension, or "" to leave the
// store's default. Go augments its built-in types from the host's MIME database.
func contentType(key string) string { return mime.TypeByExtension(path.Ext(key)) }

const abortMultipartTimeout = 5 * time.Second

var errShuttingDown = errors.New("server is shutting down")

// opCtx returns the session read context (canceled on channel/connection close),
// falling back to r.Context() for direct unit calls without an active session.
func (u *userFS) opCtx(r *sftp.Request) context.Context {
	if u.ctx != nil {
		return u.ctx
	}
	return r.Context()
}

// connContext returns the connection-scoped context (survives SSH half-close
// after SSH_FXP_CLOSE, canceled when the channel/connection closes).
func (u *userFS) connContext(r *sftp.Request) context.Context {
	if u.connCtx != nil {
		return u.connCtx
	}
	return u.opCtx(r)
}

// isRoot reports whether p names the user's root directory, which cannot be
// written, created, removed or renamed: at the bucket root it has no key.
func isRoot(p string) bool { return path.Clean("/"+p) == "/" }

// ---------- uploads ----------

// Filewrite starts an upload. Its upload event is logged once S3 has
// completed or aborted the multipart upload: when the handle is closed, or
// the client goes away. An upload refused at once is logged then.
func (u *userFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	u.sess.beginOp()
	defer u.sess.endOp()
	key := u.key(r.Filepath)
	start := time.Now()
	if isRoot(r.Filepath) {
		u.sess.transfer(evUpload, u.bucket, key, 0, start, sftp.ErrSSHFxPermissionDenied)
		return nil, sftp.ErrSSHFxPermissionDenied
	}
	pflags := r.Pflags()
	if pflags.Append {
		u.sess.transfer(evUpload, u.bucket, key, 0, start, sftp.ErrSSHFxOpUnsupported)
		return nil, sftp.ErrSSHFxOpUnsupported
	}
	excl := pflags.Creat && pflags.Excl
	if excl {
		if u.sess.isDraining() {
			u.sess.transfer(evUpload, u.bucket, key, 0, start, errShuttingDown)
			return nil, errShuttingDown
		}
		_, err := u.client.HeadObject(u.opCtx(r), &s3.HeadObjectInput{Bucket: &u.bucket, Key: &key})
		if err == nil {
			u.sess.transfer(evUpload, u.bucket, key, 0, start, os.ErrExist)
			return nil, os.ErrExist
		}
		if mapErr(err) != os.ErrNotExist {
			u.sess.transfer(evUpload, u.bucket, key, 0, start, err)
			return nil, err
		}
	}
	if !u.sess.beginTransfer() {
		u.sess.transfer(evUpload, u.bucket, key, 0, start, errShuttingDown)
		return nil, errShuttingDown
	}
	up := manager.NewUploader(u.client, func(m *manager.Uploader) {
		m.PartSize = u.partSize
		m.Concurrency = 4
		// The uploader has its own checksum setting that defaults to "always"
		// regardless of the client's; S3-compatible stores such as GCS reject
		// the resulting per-part CRC32 checksums.
		m.RequestChecksumCalculation = u.client.Options().RequestChecksumCalculation
	})
	u.sess.log.Debug("upload start", "bucket", u.bucket, "key", key)
	uploadCtx, cancelUpload := context.WithCancel(u.connContext(r))
	w := newStreamWriter(u.maxReorder, func(body io.Reader) error {
		in := &s3.PutObjectInput{Bucket: &u.bucket, Key: &key, Body: body}
		if excl {
			in.IfNoneMatch = aws.String("*")
		}
		if t := contentType(key); t != "" {
			in.ContentType = &t
		}
		_, err := up.Upload(uploadCtx, in)
		if err != nil && uploadCtx.Err() != nil {
			var mf manager.MultiUploadFailure
			if errors.As(err, &mf) && mf.UploadID() != "" {
				abortCtx, cancel := context.WithTimeout(context.Background(), abortMultipartTimeout)
				defer cancel()
				_, _ = u.client.AbortMultipartUpload(abortCtx, &s3.AbortMultipartUploadInput{
					Bucket: &u.bucket, Key: &key, UploadId: aws.String(mf.UploadID()),
				})
			}
		}
		return err
	})
	w.sess = u.sess
	w.onAbort = cancelUpload
	stopEOF := context.AfterFunc(u.opCtx(r), w.abortIfNotClosing)
	w.finish = func(n int64, err error) {
		stopEOF()
		cancelUpload()
		u.sess.endUpload(key, err == nil)
		u.sess.bytesIn.Add(n)
		u.sess.transfer(evUpload, u.bucket, key, n, start, err)
	}
	return w, nil
}

// ---------- downloads ----------

// Fileread opens a download. Its download event is logged when the handle
// is closed, or at once when the file cannot be opened.
func (u *userFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	u.sess.beginOp()
	defer u.sess.endOp()
	key := u.key(r.Filepath)
	start := time.Now()
	if isRoot(r.Filepath) {
		u.sess.transfer(evDownload, u.bucket, key, 0, start, sftp.ErrSSHFxPermissionDenied)
		return nil, sftp.ErrSSHFxPermissionDenied
	}
	if u.sess.isDraining() {
		u.sess.transfer(evDownload, u.bucket, key, 0, start, errShuttingDown)
		return nil, errShuttingDown
	}
	opCtx := u.opCtx(r)
	head, err := u.client.HeadObject(opCtx, &s3.HeadObjectInput{Bucket: &u.bucket, Key: &key})
	if err != nil {
		err = mapErr(err)
		u.sess.transfer(evDownload, u.bucket, key, 0, start, err)
		return nil, err
	}
	etag := aws.ToString(head.ETag)
	if etag == "" {
		err := fmt.Errorf("store returned no ETag for %q", key)
		u.sess.transfer(evDownload, u.bucket, key, 0, start, err)
		return nil, err
	}
	if !u.sess.beginTransfer() {
		u.sess.transfer(evDownload, u.bucket, key, 0, start, errShuttingDown)
		return nil, errShuttingDown
	}
	size := int64(-1)
	if head.ContentLength != nil {
		size = *head.ContentLength
	}
	rd := newS3Reader(opCtx, u.client, u.bucket, key, size, etag, func(n int64, err error) {
		u.sess.endTransfer()
		u.sess.bytesOut.Add(n)
		u.sess.transfer(evDownload, u.bucket, key, n, start, err)
	})
	rd.sess = u.sess
	return rd, nil
}

// ---------- commands ----------

// Filecmd runs a command and logs it as one audit event.
func (u *userFS) Filecmd(r *sftp.Request) error {
	u.sess.beginOp()
	defer u.sess.endOp()
	err := u.filecmd(r)
	u.logCmd(r, err)
	return err
}

// logCmd logs the audit event of a command that ended with err. Commands
// the gateway does not support (links) change nothing and are not logged.
func (u *userFS) logCmd(r *sftp.Request, err error) {
	var event string
	var attrs []any
	switch r.Method {
	case "Mkdir":
		event, attrs = evMkdir, []any{"key", u.dirKey(r.Filepath)}
	case "Rmdir":
		event, attrs = evRmdir, []any{"key", u.dirKey(r.Filepath)}
	case "Remove":
		event, attrs = evRemove, []any{"key", u.key(r.Filepath)}
	case "Setstat":
		event, attrs = evSetstat, []any{"key", u.key(r.Filepath)}
	case "Rename", "PosixRename":
		event, attrs = evRename, []any{"from", u.key(r.Filepath), "to", u.key(r.Target)}
	default:
		return
	}
	attrs = append([]any{"bucket", u.bucket}, attrs...)
	audit(u.sess.metrics, u.sess.log, event, append(attrs, result(err)...)...)
}

func (u *userFS) filecmd(r *sftp.Request) error {
	ctx := u.opCtx(r)
	switch r.Method {
	case "Setstat":
		return nil // chmod/chown/utimes have no S3 equivalent; accept and ignore
	}
	if isRoot(r.Filepath) || (r.Method == "Rename" || r.Method == "PosixRename") && isRoot(r.Target) {
		return sftp.ErrSSHFxPermissionDenied
	}
	switch r.Method {
	case "Mkdir":
		k := u.dirKey(r.Filepath) // zero-byte "dir/" marker so empty dirs show up
		_, err := u.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &u.bucket, Key: &k, Body: strings.NewReader("")})
		return mapErr(err)
	case "Remove":
		k := u.key(r.Filepath)
		_, err := u.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &u.bucket, Key: &k})
		return mapErr(err)
	case "Rmdir":
		k := u.dirKey(r.Filepath)
		out, err := u.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &u.bucket, Prefix: &k, MaxKeys: aws.Int32(2)})
		if err != nil {
			return mapErr(err)
		}
		for _, o := range out.Contents {
			if *o.Key != k {
				return fmt.Errorf("directory not empty")
			}
		}
		_, err = u.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &u.bucket, Key: &k})
		return mapErr(err)
	case "Rename", "PosixRename":
		// WinSCP/FileZilla upload to "x.filepart" then rename; S3 needs copy+delete.
		// CopyObject handles objects up to 5 GB.
		src, dst := u.key(r.Filepath), u.key(r.Target)
		if !u.sess.beginRename(src) {
			return errShuttingDown
		}
		defer u.sess.endTransfer()
		renameCtx := u.connContext(r)
		if src == dst { // the copy could succeed, and the delete below would remove the file
			_, err := u.client.HeadObject(renameCtx, &s3.HeadObjectInput{Bucket: &u.bucket, Key: &src})
			return mapErr(err)
		}
		in := &s3.CopyObjectInput{Bucket: &u.bucket, Key: &dst, CopySource: aws.String(copySource(u.bucket, src))}
		if err := u.retype(renameCtx, in, src, dst); err != nil {
			return mapErr(err)
		}
		if _, err := u.client.CopyObject(renameCtx, in); err != nil {
			return mapErr(err)
		}
		_, err := u.client.DeleteObject(renameCtx, &s3.DeleteObjectInput{Bucket: &u.bucket, Key: &src})
		return mapErr(err)
	}
	return sftp.ErrSSHFxOpUnsupported
}

// copySource names bucket/key for CopyObject, which takes it URL-encoded.
// Unencoded, a key with "%", "+", "?" or non-ASCII characters names another
// object or none, depending on the store. QueryEscape is used rather than
// PathEscape because PathEscape leaves "+" unencoded, which S3 and gofakes3
// decode as a space.
func copySource(bucket, key string) string {
	segs := strings.Split(bucket+"/"+key, "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
	}
	return strings.Join(segs, "/")
}

// retype makes a rename copy give dst the Content-Type of its extension: a
// plain copy keeps src's, which for "x.html.filepart" is not text/html.
// Replacing it replaces all of src's metadata, so the rest is carried over.
func (u *userFS) retype(ctx context.Context, in *s3.CopyObjectInput, src, dst string) error {
	want := contentType(dst)
	if want == "" {
		return nil
	}
	head, err := u.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &u.bucket, Key: &src})
	if err != nil {
		return err
	}
	if aws.ToString(head.ContentType) == want {
		return nil
	}
	in.MetadataDirective = types.MetadataDirectiveReplace
	in.ContentType = &want
	in.Metadata = head.Metadata
	in.CacheControl = head.CacheControl
	in.ContentDisposition = head.ContentDisposition
	in.ContentEncoding = head.ContentEncoding
	in.ContentLanguage = head.ContentLanguage
	in.WebsiteRedirectLocation = head.WebsiteRedirectLocation
	if t, err := http.ParseTime(aws.ToString(head.ExpiresString)); err == nil {
		in.Expires = &t
	}
	return nil
}

// ---------- listing / stat ----------

func (u *userFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	u.sess.beginOp()
	defer u.sess.endOp()
	ctx := u.opCtx(r)
	switch r.Method {
	case "List":
		return u.list(ctx, r.Filepath)
	case "Stat", "Lstat":
		fi, err := u.stat(ctx, r.Filepath)
		if err != nil {
			return nil, err
		}
		return listerAt{fi}, nil
	}
	return nil, sftp.ErrSSHFxOpUnsupported
}

func (u *userFS) stat(ctx context.Context, p string) (os.FileInfo, error) {
	clean := path.Clean("/" + p)
	if clean == "/" {
		return fileInfo{name: "/", dir: true}, nil
	}
	name := path.Base(clean)
	k := u.key(p)
	if h, err := u.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &u.bucket, Key: &k}); err == nil {
		return fileInfo{name: name, size: aws.ToInt64(h.ContentLength), mtime: aws.ToTime(h.LastModified)}, nil
	}
	dk := u.dirKey(p) // not an object: is it a "directory" (any key under it)?
	out, err := u.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &u.bucket, Prefix: &dk, MaxKeys: aws.Int32(1)})
	if err != nil {
		return nil, mapErr(err)
	}
	if len(out.Contents) > 0 || len(out.CommonPrefixes) > 0 {
		return fileInfo{name: name, dir: true}, nil
	}
	return nil, os.ErrNotExist
}

func (u *userFS) list(ctx context.Context, p string) (sftp.ListerAt, error) {
	dk := u.dirKey(p)
	if path.Clean("/"+p) == "/" {
		dk = u.root
	}
	var items listerAt
	dirs := map[string]bool{}
	addDir := func(key string) {
		name := path.Base(strings.TrimSuffix(key, "/"))
		if !dirs[name] {
			dirs[name] = true
			items = append(items, fileInfo{name: name, dir: true})
		}
	}
	pg := s3.NewListObjectsV2Paginator(u.client, &s3.ListObjectsV2Input{
		Bucket: &u.bucket, Prefix: &dk, Delimiter: aws.String("/")})
	for pg.HasMorePages() {
		out, err := pg.NextPage(ctx)
		if err != nil {
			return nil, mapErr(err)
		}
		for _, cp := range out.CommonPrefixes {
			addDir(*cp.Prefix)
		}
		for _, o := range out.Contents {
			switch {
			case *o.Key == dk:
				// the listed directory's own marker
			case strings.HasSuffix(*o.Key, "/"):
				// A child's "dir/" marker. S3 and MinIO report it as a common
				// prefix, but some S3-compatible stores return it as an object.
				addDir(*o.Key)
			default:
				items = append(items, fileInfo{name: path.Base(*o.Key), size: aws.ToInt64(o.Size), mtime: aws.ToTime(o.LastModified)})
			}
		}
	}
	return items, nil
}

// mapErr turns S3 "not found" errors into os.ErrNotExist, which pkg/sftp
// reports to clients as SSH_FX_NO_SUCH_FILE.
//
// Only some operations model NoSuchKey as a typed error; CopyObject (rename)
// returns it as a generic API error, so the error code is checked too.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var nsk *types.NoSuchKey
	var nf *types.NotFound
	if errors.As(err, &nsk) || errors.As(err, &nf) {
		return os.ErrNotExist
	}
	var api smithy.APIError
	if errors.As(err, &api) && (api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NotFound") {
		return os.ErrNotExist
	}
	return err
}
