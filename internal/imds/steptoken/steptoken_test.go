package steptoken

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wyattanderson/pve-imds/internal/config"
	"github.com/wyattanderson/pve-imds/internal/identity"
	"github.com/wyattanderson/pve-imds/internal/vmconfig"
)

const testBlock = `<!--#step-certs
{"web": {"provisioner": "server-identity", "names": ["web-1.example.com", "web-1"]},
 "db": {"provisioner": "server-identity", "names": ["db-1.example.com"]},
 "other": {"provisioner": "not-configured", "names": ["x"]}}
-->`

func testConfig(t *testing.T, curve elliptic.Curve) (config.StepTokenConfig, *ecdsa.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, data, 0o600))
		return p
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	plain, err := json.Marshal(jose.JSONWebKey{Key: key, KeyID: "kid-1"})
	require.NoError(t, err)
	enc, err := jose.NewEncrypter(jose.A256GCM,
		jose.Recipient{Algorithm: jose.PBES2_HS256_A128KW, Key: []byte("hunter2"), PBES2Count: 1000}, nil)
	require.NoError(t, err)
	obj, err := enc.Encrypt(plain)
	require.NoError(t, err)
	compact, err := obj.CompactSerialize()
	require.NoError(t, err)

	return config.StepTokenConfig{
		CAURL:  "https://ca.example.com/",
		RootCA: write("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Provisioners: map[string]config.StepProvisionerConfig{"server-identity": {
			KeyFile:      write("key.jwe", []byte(compact+"\n")),
			PasswordFile: write("password", []byte("hunter2\n")),
		}},
	}, &key.PublicKey
}

func TestIssue(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		cfg, pub := testConfig(t, curve)
		issuer, err := New(cfg)
		require.NoError(t, err)

		raw, err := issuer.Issue("server-identity", []string{"web-1.example.com", "web-1"})
		require.NoError(t, err)

		tok, err := josejwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256, jose.ES384})
		require.NoError(t, err)
		assert.Equal(t, "kid-1", tok.Headers[0].KeyID)
		var std josejwt.Claims
		var extra struct {
			SANs []string `json:"sans"`
			SHA  string   `json:"sha"`
		}
		require.NoError(t, tok.Claims(pub, &std, &extra))
		assert.Equal(t, "server-identity", std.Issuer)
		assert.Equal(t, "web-1.example.com", std.Subject)
		assert.Equal(t, josejwt.Audience{"https://ca.example.com/1.0/sign"}, std.Audience)
		assert.Equal(t, []string{"web-1.example.com", "web-1"}, extra.SANs)
		assert.Len(t, extra.SHA, 64)
		assert.Len(t, std.ID, 64)
	}
}

func TestIssue_RejectsBadNames(t *testing.T) {
	cfg, _ := testConfig(t, elliptic.P256())
	issuer, err := New(cfg)
	require.NoError(t, err)
	for _, names := range [][]string{nil, {""}, {"*.example.com"}, {"a b"}, {"ok", "-bad"}} {
		_, err := issuer.Issue("server-identity", names)
		assert.Error(t, err, "%q", names)
	}
}

func TestNew_WrongPasswordFails(t *testing.T) {
	cfg, _ := testConfig(t, elliptic.P256())
	require.NoError(t, os.WriteFile(cfg.Provisioners["server-identity"].PasswordFile, []byte("nope"), 0o600))
	_, err := New(cfg)
	assert.Error(t, err)
}

func TestNew_DisabledWithoutProvisioners(t *testing.T) {
	issuer, err := New(config.StepTokenConfig{})
	require.NoError(t, err)
	assert.Nil(t, issuer)
}

type fakeResolver string

func (f fakeResolver) RecordByName(string, int32) (*identity.VMRecord, error) {
	return &identity.VMRecord{VMID: 101, Config: &vmconfig.VMConfig{Description: string(f)}}, nil
}

func TestHandler(t *testing.T) {
	cfg, _ := testConfig(t, elliptic.P256())
	issuer, err := New(cfg)
	require.NoError(t, err)

	cases := []struct {
		name, desc, cert, header, remote string
		want                             int
	}{
		{"issued", testBlock, "web", "true", "10.0.0.5:900", http.StatusOK},
		{"second certificate, same provisioner", testBlock, "db", "true", "10.0.0.5:900", http.StatusOK},
		{"provisioner not configured", testBlock, "other", "true", "10.0.0.5:900", http.StatusNotFound},
		{"no header", testBlock, "web", "", "10.0.0.5:900", http.StatusForbidden},
		{"unprivileged port", testBlock, "web", "true", "10.0.0.5:1024", http.StatusForbidden},
		{"certificate not granted", testBlock, "client-identity", "true", "10.0.0.5:900", http.StatusNotFound},
		{"no block", "just notes", "web", "true", "10.0.0.5:900", http.StatusNotFound},
		{"two blocks", testBlock + "\n" + testBlock, "web", "true", "10.0.0.5:900", http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc(Pattern, NewHandler(issuer, fakeResolver(tc.desc), slog.New(slog.DiscardHandler), "tap101i0", 1))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/pve-imds/step-token/"+tc.cert, nil)
			req.RemoteAddr = tc.remote
			if tc.header != "" {
				req.Header.Set("Metadata", tc.header)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
		})
	}
}

func TestListHandler(t *testing.T) {
	get := func(desc, remote string) *httptest.ResponseRecorder {
		mux := http.NewServeMux()
		mux.HandleFunc(ListPattern, NewListHandler(fakeResolver(desc), slog.New(slog.DiscardHandler), "tap101i0", 1))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/pve-imds/step-certs", nil)
		req.RemoteAddr = remote
		req.Header.Set("Metadata", "true")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec := get("<!--#step-certs\n{\"web\": {\"provisioner\": \"p\", \"names\": [\"a\"], \"key\": \"rsa-3072\"}}\n-->", "10.0.0.5:900")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"web": {"provisioner": "p", "names": ["a"], "key": "rsa-3072"}}`, rec.Body.String())
	assert.Equal(t, http.StatusNotFound, get("just notes", "10.0.0.5:900").Code)
	assert.Equal(t, http.StatusForbidden, get(testBlock, "10.0.0.5:1024").Code)
}
