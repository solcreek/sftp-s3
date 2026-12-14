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

// gofakes3 merges the source's headers into a REPLACE copy, so only the
// request retype builds shows whether a real store would keep them.
func TestRetypeCarriesHeadersOver(t *testing.T) {
	head := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	t.Cleanup(head.Close)
	u := &userFS{bucket: "b", client: s3.New(s3.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(head.URL),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider("test", "test", ""),
	})}

	in := &s3.CopyObjectInput{}
	if err := u.retype(context.Background(), in, "page.html.filepart", "page.html"); err != nil {
		t.Fatal(err)
	}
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
	if err := u.retype(context.Background(), plain, "a.filepart", "a.unknownext"); err != nil || plain.MetadataDirective != "" {
		t.Fatalf("unknown extension: directive %q, err %v; want a plain copy", plain.MetadataDirective, err)
	}
}
