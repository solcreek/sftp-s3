package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const (
	maxCopyObjectSize = 5 << 30  // 5 GiB: S3 single CopyObject & part limit
	defaultCopyPart   = 64 << 20 // 64 MiB: server-side copy buffers no data here
	maxMultipartParts = 10_000
	copyConcurrency   = 4
)

func (u *userFS) maxCopySize() int64 {
	if u.copyThreshold > 0 {
		return u.copyThreshold
	}
	return maxCopyObjectSize
}

func (u *userFS) copyPartSizeFor(size int64) int64 {
	part := u.copyPartSize
	if part <= 0 {
		part = max(u.partSize, defaultCopyPart)
	}
	if minPart := (size + maxMultipartParts - 1) / maxMultipartParts; minPart > part {
		part = minPart
	}
	return part
}

func (u *userFS) rename(ctx context.Context, src, dst string) error {
	head, err := u.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &u.bucket, Key: &src})
	if err != nil {
		return mapErr(err)
	}
	if src == dst { // the copy could succeed, and the delete below would remove the file
		return nil
	}
	size := aws.ToInt64(head.ContentLength)
	if size > u.maxCopySize() {
		if err := u.copyMultipart(ctx, src, dst, head, size); err != nil {
			return mapErr(err)
		}
	} else {
		in := &s3.CopyObjectInput{Bucket: &u.bucket, Key: &dst, CopySource: aws.String(copySource(u.bucket, src))}
		applyRetype(in, head, dst)
		if _, err := u.client.CopyObject(ctx, in); err != nil {
			return mapErr(err)
		}
	}
	_, err = u.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &u.bucket, Key: &src})
	return mapErr(err)
}

func (u *userFS) copyMultipart(ctx context.Context, src, dst string, head *s3.HeadObjectOutput, size int64) error {
	etag := aws.ToString(head.ETag)
	if etag == "" {
		return fmt.Errorf("store returned no ETag for %q", src)
	}
	created, err := u.client.CreateMultipartUpload(ctx, multipartCreateInput(u.bucket, dst, head))
	if err != nil {
		return err
	}
	uploadID := aws.ToString(created.UploadId)
	if uploadID == "" {
		return fmt.Errorf("store returned no UploadId for multipart copy of %q", dst)
	}
	completed := false
	defer func() {
		if completed {
			return
		}
		abortCtx, cancel := context.WithTimeout(context.Background(), abortMultipartTimeout)
		defer cancel()
		_, _ = u.client.AbortMultipartUpload(abortCtx, &s3.AbortMultipartUploadInput{
			Bucket:   &u.bucket,
			Key:      &dst,
			UploadId: &uploadID,
		})
	}()

	partSize := u.copyPartSizeFor(size)
	numParts := int((size + partSize - 1) / partSize)
	parts := make([]types.CompletedPart, numParts)

	copyCtx, cancelCopy := context.WithCancel(ctx)
	defer cancelCopy()

	jobs := make(chan int)
	go func() {
		defer close(jobs)
		for i := range numParts {
			select {
			case jobs <- i:
			case <-copyCtx.Done():
				return
			}
		}
	}()

	var (
		errOnce  sync.Once
		firstErr error
		wg       sync.WaitGroup
	)
	recordErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancelCopy()
		})
	}

	source := copySource(u.bucket, src)
	workers := min(copyConcurrency, numParts)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				partNum := int32(i + 1)
				start := int64(i) * partSize
				end := min(start+partSize-1, size-1)
				rng := fmt.Sprintf("bytes=%d-%d", start, end)
				in := &s3.UploadPartCopyInput{
					Bucket:            &u.bucket,
					Key:               &dst,
					UploadId:          &uploadID,
					PartNumber:        &partNum,
					CopySource:        &source,
					CopySourceRange:   &rng,
					CopySourceIfMatch: &etag,
				}
				out, err := u.client.UploadPartCopy(copyCtx, in)
				if err != nil {
					recordErr(err)
					return
				}
				if out.CopyPartResult == nil || aws.ToString(out.CopyPartResult.ETag) == "" {
					recordErr(fmt.Errorf("store returned no ETag for copied part %d of %q", partNum, dst))
					return
				}
				parts[i] = types.CompletedPart{
					PartNumber: aws.Int32(partNum),
					ETag:       out.CopyPartResult.ETag,
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}

	if _, err := u.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          &u.bucket,
		Key:             &dst,
		UploadId:        &uploadID,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	}); err != nil {
		return err
	}
	completed = true
	return nil
}

// copySource names bucket/key for CopyObject and UploadPartCopy, which take it
// URL-encoded. Unencoded, a key with "%", "+", "?" or non-ASCII characters names
// another object or none, depending on the store. QueryEscape is used rather
// than PathEscape because PathEscape leaves "+" unencoded, which S3 and
// gofakes3 decode as a space.
func copySource(bucket, key string) string {
	segs := strings.Split(bucket+"/"+key, "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
	}
	return strings.Join(segs, "/")
}

func parseExpires(head *s3.HeadObjectOutput) *time.Time {
	if t, err := http.ParseTime(aws.ToString(head.ExpiresString)); err == nil {
		return &t
	}
	return nil
}

// applyRetype makes a single CopyObject rename give dst the Content-Type of its
// extension: a plain copy keeps src's, which for "x.html.filepart" is not
// text/html. Replacing it replaces all of src's metadata, so the rest is
// carried over.
func applyRetype(in *s3.CopyObjectInput, head *s3.HeadObjectOutput, dst string) {
	want := contentType(dst)
	if want == "" || aws.ToString(head.ContentType) == want {
		return
	}
	in.MetadataDirective = types.MetadataDirectiveReplace
	in.ContentType = &want
	in.Metadata = head.Metadata
	in.CacheControl = head.CacheControl
	in.ContentDisposition = head.ContentDisposition
	in.ContentEncoding = head.ContentEncoding
	in.ContentLanguage = head.ContentLanguage
	in.WebsiteRedirectLocation = head.WebsiteRedirectLocation
	in.Expires = parseExpires(head)
}

func multipartCreateInput(bucket, dst string, head *s3.HeadObjectOutput) *s3.CreateMultipartUploadInput {
	in := &s3.CreateMultipartUploadInput{
		Bucket:                  &bucket,
		Key:                     &dst,
		Metadata:                head.Metadata,
		CacheControl:            head.CacheControl,
		ContentDisposition:      head.ContentDisposition,
		ContentEncoding:         head.ContentEncoding,
		ContentLanguage:         head.ContentLanguage,
		WebsiteRedirectLocation: head.WebsiteRedirectLocation,
		Expires:                 parseExpires(head),
	}
	if want := contentType(dst); want != "" {
		in.ContentType = &want
	} else if aws.ToString(head.ContentType) != "" {
		in.ContentType = head.ContentType
	}
	return in
}
