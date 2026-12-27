package imds

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckPrivileged(t *testing.T) {
	cases := []struct {
		header, remote string
		ok             bool
	}{
		{"true", "10.0.0.5:900", true},
		{"", "10.0.0.5:900", false},
		{"true", "10.0.0.5:1024", false},
		{"true", "garbage", false},
	}
	for _, tc := range cases {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("Metadata", tc.header)
		assert.Equal(t, tc.ok, CheckPrivileged(r) == nil, "%+v", tc)
	}
}
