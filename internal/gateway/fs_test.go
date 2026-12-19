package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

func TestMapErr(t *testing.T) {
	other := errors.New("throttled")
	tests := []struct {
		name string
		in   error
		want error
	}{
		{"nil", nil, nil},
		{"typed NoSuchKey", fmt.Errorf("op: %w", &types.NoSuchKey{}), os.ErrNotExist},
		{"typed NotFound", fmt.Errorf("op: %w", &types.NotFound{}), os.ErrNotExist},
		{"generic NoSuchKey (CopyObject)", fmt.Errorf("op: %w", &smithy.GenericAPIError{Code: "NoSuchKey"}), os.ErrNotExist},
		{"generic NotFound", &smithy.GenericAPIError{Code: "NotFound"}, os.ErrNotExist},
		{"other API error", &smithy.GenericAPIError{Code: "AccessDenied"}, nil},
		{"non-API error", other, other},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mapErr(tt.in)
			if tt.want == nil && tt.in != nil {
				if got != tt.in {
					t.Fatalf("mapErr(%v) = %v, want it unchanged", tt.in, got)
				}
				return
			}
			if got != tt.want {
				t.Fatalf("mapErr(%v) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsPreconditionFailed(t *testing.T) {
	if !isPreconditionFailed(fmt.Errorf("op: %w", &smithy.GenericAPIError{Code: "PreconditionFailed"})) {
		t.Fatal("expected PreconditionFailed API error to match")
	}
	if isPreconditionFailed(&smithy.GenericAPIError{Code: "AccessDenied"}) {
		t.Fatal("did not expect AccessDenied to match")
	}
}

func TestKeyStaysUnderRoot(t *testing.T) {
	u := &userFS{root: "p/alice/"}
	tests := map[string]string{
		"":                 "p/alice/",
		"/":                "p/alice/",
		"a.txt":            "p/alice/a.txt",
		"/a/b.txt":         "p/alice/a/b.txt",
		"/a/../b.txt":      "p/alice/b.txt",
		"../bob/x":         "p/alice/bob/x",
		"/../../../etc/pw": "p/alice/etc/pw",
		"./a//b/":          "p/alice/a/b",
	}
	for in, want := range tests {
		if got := u.key(in); got != want {
			t.Errorf("key(%q) = %q, want %q", in, got, want)
		}
	}
	if got := u.dirKey("/a"); got != "p/alice/a/" {
		t.Errorf("dirKey(/a) = %q", got)
	}
	if got := u.dirKey("/"); got != "p/alice/" {
		t.Errorf("dirKey(/) = %q", got)
	}
}

// gofakes3 merges the source's headers into a REPLACE copy, so checking the
// inputs applyRetype and multipartCreateInput build shows what a real store keeps.
func TestRetypeCarriesHeadersOver(t *testing.T) {
	headSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("X-Amz-Meta-Owner", "alice")
		h.Set("Cache-Control", "no-cache")
		h.Set("Content-Disposition", "inline")
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Language", "en")
		h.Set("Expires", "Tue, 01 Jan 2030 00:00:00 GMT")
		h.Set("X-Amz-Website-Redirect-Location", "/elsewhere")
	}))
	t.Cleanup(headSrv.Close)
	client := s3.New(s3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(headSrv.URL),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("test", "test", ""),
	})

	head, err := client.HeadObject(context.Background(), &s3.HeadObjectInput{Bucket: aws.String("b"), Key: aws.String("page.html.filepart")})
	if err != nil {
		t.Fatal(err)
	}

	in := &s3.CopyObjectInput{}
	applyRetype(in, head, "page.html")
	if in.MetadataDirective != types.MetadataDirectiveReplace || aws.ToString(in.ContentType) != "text/html; charset=utf-8" {
		t.Fatalf("directive %q, type %q; want REPLACE, text/html", in.MetadataDirective, aws.ToString(in.ContentType))
	}
	got := map[string]string{
		"metadata":    in.Metadata["owner"],
		"cache":       aws.ToString(in.CacheControl),
		"disposition": aws.ToString(in.ContentDisposition),
		"encoding":    aws.ToString(in.ContentEncoding),
		"language":    aws.ToString(in.ContentLanguage),
		"redirect":    aws.ToString(in.WebsiteRedirectLocation),
	}
	want := map[string]string{"metadata": "alice", "cache": "no-cache", "disposition": "inline",
		"encoding": "gzip", "language": "en", "redirect": "/elsewhere"}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
	if in.Expires == nil || !in.Expires.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("Expires = %v, want 2030-01-01", in.Expires)
	}

	plain := &s3.CopyObjectInput{}
	applyRetype(plain, head, "a.unknownext")
	if plain.MetadataDirective != "" {
		t.Fatalf("unknown extension: directive %q; want a plain copy", plain.MetadataDirective)
	}

	mpKnown := multipartCreateInput("b", "page.html", head)
	if aws.ToString(mpKnown.ContentType) != "text/html; charset=utf-8" ||
		mpKnown.Metadata["owner"] != "alice" ||
		aws.ToString(mpKnown.CacheControl) != "no-cache" ||
		aws.ToString(mpKnown.ContentDisposition) != "inline" ||
		aws.ToString(mpKnown.ContentEncoding) != "gzip" ||
		aws.ToString(mpKnown.ContentLanguage) != "en" ||
		aws.ToString(mpKnown.WebsiteRedirectLocation) != "/elsewhere" ||
		mpKnown.Expires == nil || !mpKnown.Expires.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("multipartCreateInput known ext did not carry headers/type: %+v", mpKnown)
	}

	mpUnknown := multipartCreateInput("b", "a.unknownext", head)
	if aws.ToString(mpUnknown.ContentType) != "application/octet-stream" {
		t.Fatalf("multipartCreateInput unknown ext ContentType = %q, want application/octet-stream", aws.ToString(mpUnknown.ContentType))
	}
}
