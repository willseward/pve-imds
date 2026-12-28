package diskencryption

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/wyattanderson/pve-imds/internal/identity"
	"github.com/wyattanderson/pve-imds/internal/vmconfig"
)

// fakeResolver knows one interface, tap101i0 with index 1, and the description
// of its VM.
type fakeResolver string

func (f fakeResolver) RecordByName(name string, ifindex int32) (*identity.VMRecord, error) {
	if name != "tap101i0" || ifindex != 1 {
		return nil, errors.New("no such interface")
	}
	return &identity.VMRecord{VMID: 101, Config: &vmconfig.VMConfig{Description: string(f)}}, nil
}

func block(body string) string { return "<!--#disk-encryption\n" + body + "\n-->" }

func TestHandler(t *testing.T) {
	const (
		thpA  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		thpB  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"
		on    = `{"root":true,"threshold":2,"tang":[{"url":"http://a","thp":"` + thpA + `"},{"url":"http://b","thp":"` + thpB + `"}]}`
		certs = "<!--#step-certs\n{\"web\": {\"provisioner\": \"p\", \"names\": [\"a\"]}}\n-->"
	)
	cases := []struct {
		name, desc, header, remote string
		want                       int
		body                       string
	}{
		{"on", block(on), "true", "10.0.0.5:900", http.StatusOK, on},
		{"off", block(`{"root":false}`), "true", "10.0.0.5:900", http.StatusOK, `{"root":false}`},
		{"before another block", block(on) + "\n" + certs, "true", "10.0.0.5:900", http.StatusOK, on},
		{"after another block", certs + "\n" + block(on), "true", "10.0.0.5:900", http.StatusOK, on},
		{"no block", certs, "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"two blocks", block(on) + "\n" + block(on), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"not closed", "<!--#disk-encryption\n" + on, "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"not JSON", block("root: true"), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"root missing", block(`{"threshold":2}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"no Tang servers", block(`{"root":true}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"too few Tang servers", block(`{"root":true,"threshold":2,"tang":[{"url":"http://a","thp":"` + thpA + `"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"no thumbprint", block(`{"root":true,"threshold":1,"tang":[{"url":"http://a"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"same server twice", block(`{"root":true,"threshold":2,"tang":[{"url":"http://a","thp":"` + thpA + `"},{"url":"http://a","thp":"` + thpA + `"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"same key at two URLs", block(`{"root":true,"threshold":2,"tang":[{"url":"http://a","thp":"` + thpA + `"},{"url":"http://a/","thp":"` + thpA + `"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"no threshold", block(`{"root":true,"tang":[{"url":"http://a","thp":"` + thpA + `"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"no URL", block(`{"root":true,"threshold":1,"tang":[{"thp":"` + thpA + `"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"not a URL", block(`{"root":true,"threshold":1,"tang":[{"url":"a:80","thp":"` + thpA + `"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"not a thumbprint", block(`{"root":true,"threshold":1,"tang":[{"url":"http://a","thp":"<thumbprint>"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"root null", block(`{"root":null}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"comment after it", block(on) + "\n<!-- by hand --> a --> b", "true", "10.0.0.5:900", http.StatusOK, on},
		{"after user-data", "<!--#user-data\n#cloud-config\n-->\n" + block(on), "true", "10.0.0.5:900", http.StatusOK, on},
		{"no header", block(on), "", "10.0.0.5:900", http.StatusForbidden, ""},
		{"unprivileged port", block(on), "true", "10.0.0.5:1024", http.StatusForbidden, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc(Pattern, NewHandler(fakeResolver(tc.desc), slog.New(slog.DiscardHandler), "tap101i0", 1))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/pve-imds/disk-encryption", nil)
			req.RemoteAddr = tc.remote
			if tc.header != "" {
				req.Header.Set("Metadata", tc.header)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.body != "" {
				assert.JSONEq(t, tc.body, rec.Body.String())
				assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
				assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			}
		})
	}
}

// A guest gives up on a 4xx and retries a 5xx.
func TestHandlerNotReady(t *testing.T) {
	h := NewHandler(fakeResolver(""), slog.New(slog.DiscardHandler), "tap102i0", 2)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/pve-imds/disk-encryption", nil)
	req.RemoteAddr = "10.0.0.5:900"
	req.Header.Set("Metadata", "true")
	rec := httptest.NewRecorder()
	h(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestDataDisksHandler(t *testing.T) {
	const two = `{"disks":[{"serial":"db-101","mount":"/var/lib/db"},{"serial":"files-101","mount":"/var/lib/files"}]}`
	disks := func(body string) string { return "<!--#data-disks\n" + body + "\n-->" }
	cases := []struct {
		name, desc string
		want       int
		body       string
	}{
		{"two disks", block(`{"root":false}`) + "\n" + disks(two), http.StatusOK, two},
		{"no block", block(`{"root":false}`), http.StatusNotFound, ""},
		{"two blocks", disks(two) + disks(two), http.StatusNotFound, ""},
		{"no disks", disks(`{"disks":[]}`), http.StatusNotFound, ""},
		{"no serial", disks(`{"disks":[{"mount":"/var/lib/db"}]}`), http.StatusNotFound, ""},
		{"no mount", disks(`{"disks":[{"serial":"a"}]}`), http.StatusNotFound, ""},
		{"relative mount", disks(`{"disks":[{"serial":"a","mount":"var"}]}`), http.StatusNotFound, ""},
		{"unclean mount", disks(`{"disks":[{"serial":"a","mount":"/var/../etc"}]}`), http.StatusNotFound, ""},
		{"root mount", disks(`{"disks":[{"serial":"a","mount":"/"}]}`), http.StatusNotFound, ""},
		{"same serial", disks(`{"disks":[{"serial":"a","mount":"/a"},{"serial":"a","mount":"/b"}]}`), http.StatusNotFound, ""},
		{"same mount", disks(`{"disks":[{"serial":"a","mount":"/a"},{"serial":"b","mount":"/a"}]}`), http.StatusNotFound, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc(DataDisksPattern, NewDataDisksHandler(fakeResolver(tc.desc), slog.New(slog.DiscardHandler), "tap101i0", 1))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/pve-imds/data-disks", nil)
			req.RemoteAddr = "10.0.0.5:900"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusForbidden, rec.Code, "without the header")

			req.Header.Set("Metadata", "true")
			rec = httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			if tc.body != "" {
				assert.JSONEq(t, tc.body, rec.Body.String())
			}
		})
	}
}
