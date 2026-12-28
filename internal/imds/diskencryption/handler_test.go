package diskencryption

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/wyattanderson/pve-imds/internal/identity"
	"github.com/wyattanderson/pve-imds/internal/vmconfig"
)

type fakeResolver string

func (f fakeResolver) RecordByName(string, int32) (*identity.VMRecord, error) {
	return &identity.VMRecord{VMID: 101, Config: &vmconfig.VMConfig{Description: string(f)}}, nil
}

func block(body string) string { return "<!--#disk-encryption\n" + body + "\n-->" }

func TestHandler(t *testing.T) {
	const (
		on    = `{"root":true,"threshold":2,"tang":[{"url":"http://a","thp":"x"},{"url":"http://b","thp":"y"}]}`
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
		{"too few Tang servers", block(`{"root":true,"threshold":2,"tang":[{"url":"http://a","thp":"x"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"no thumbprint", block(`{"root":true,"threshold":1,"tang":[{"url":"http://a"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
		{"same server twice", block(`{"root":true,"threshold":2,"tang":[{"url":"http://a","thp":"x"},{"url":"http://a","thp":"x"}]}`), "true", "10.0.0.5:900", http.StatusNotFound, ""},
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
			}
		})
	}
}
