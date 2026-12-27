// Package steptoken issues step-ca one-time enrollment tokens to VMs.
//
// A guest asks for a certificate by name; its provisioner and names come only
// from the VM's Proxmox configuration, never from the request.
package steptoken

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"

	"github.com/wyattanderson/pve-imds/internal/config"
)

const tokenTTL = 5 * time.Minute

// maxNames bounds the number of names in one certificate.
const maxNames = 16

var nameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,252}[A-Za-z0-9])?$`)

// ErrUnknownProvisioner is returned for a provisioner that is not configured.
var ErrUnknownProvisioner = errors.New("steptoken: unknown provisioner")

// Issuer signs step-ca tokens. It is safe for concurrent use.
type Issuer struct {
	audience    string
	fingerprint string
	signers     map[string]jose.Signer // keyed by provisioner name
}

// New loads and decrypts every configured provisioner key, so that a bad key or
// password fails at startup. It returns a nil Issuer when no provisioners are
// configured.
func New(cfg config.StepTokenConfig) (*Issuer, error) {
	if len(cfg.Provisioners) == 0 {
		return nil, nil
	}
	if !strings.HasPrefix(cfg.CAURL, "https://") {
		return nil, errors.New("steptoken: ca_url must be an https URL")
	}
	fingerprint, err := rootFingerprint(cfg.RootCA)
	if err != nil {
		return nil, fmt.Errorf("steptoken: root_ca: %w", err)
	}
	is := &Issuer{
		audience:    strings.TrimSuffix(cfg.CAURL, "/") + "/1.0/sign",
		fingerprint: fingerprint,
		signers:     make(map[string]jose.Signer, len(cfg.Provisioners)),
	}
	for name, pc := range cfg.Provisioners {
		signer, err := loadSigner(pc)
		if err != nil {
			return nil, fmt.Errorf("steptoken: provisioner %q: %w", name, err)
		}
		is.signers[name] = signer
	}
	return is, nil
}

func rootFingerprint(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("no CERTIFICATE block in %s", path)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", err
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

func loadSigner(pc config.StepProvisionerConfig) (jose.Signer, error) {
	passwordFile := pc.PasswordFile
	if !filepath.IsAbs(passwordFile) {
		passwordFile = filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), passwordFile)
	}
	password, err := os.ReadFile(passwordFile)
	if err != nil {
		return nil, fmt.Errorf("password: %w", err)
	}
	encrypted, err := os.ReadFile(pc.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("key: %w", err)
	}
	jwe, err := jose.ParseEncryptedCompact(
		strings.TrimSpace(string(encrypted)),
		[]jose.KeyAlgorithm{jose.PBES2_HS256_A128KW, jose.PBES2_HS384_A192KW, jose.PBES2_HS512_A256KW},
		[]jose.ContentEncryption{jose.A128GCM, jose.A256GCM},
	)
	if err != nil {
		return nil, fmt.Errorf("parse encrypted key: %w", err)
	}
	plain, err := jwe.Decrypt(bytes.TrimRight(password, "\r\n"))
	if err != nil {
		return nil, fmt.Errorf("decrypt key: %w", err)
	}
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(plain, &jwk); err != nil {
		return nil, fmt.Errorf("parse key: %w", err)
	}
	key, ok := jwk.Key.(*ecdsa.PrivateKey)
	if !ok || jwk.KeyID == "" {
		return nil, errors.New("key must be an ECDSA private JWK with a kid")
	}
	var alg jose.SignatureAlgorithm
	switch key.Curve {
	case elliptic.P256():
		alg = jose.ES256
	case elliptic.P384():
		alg = jose.ES384
	default:
		return nil, errors.New("key curve must be P-256 or P-384")
	}
	return jose.NewSigner(
		jose.SigningKey{Algorithm: alg, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", jwk.KeyID),
	)
}

// Issue returns a token signed by provisioner that is valid only for names. The
// first name is the certificate subject.
func (is *Issuer) Issue(provisioner string, names []string) (string, error) {
	signer, ok := is.signers[provisioner]
	if !ok {
		return "", ErrUnknownProvisioner
	}
	if len(names) == 0 || len(names) > maxNames {
		return "", fmt.Errorf("steptoken: need 1 to %d names, got %d", maxNames, len(names))
	}
	for _, name := range names {
		if !nameRe.MatchString(name) {
			return "", fmt.Errorf("steptoken: invalid name %q", name)
		}
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	now := time.Now()
	return josejwt.Signed(signer).Claims(josejwt.Claims{
		Issuer:    provisioner,
		Subject:   names[0],
		Audience:  josejwt.Audience{is.audience},
		IssuedAt:  josejwt.NewNumericDate(now),
		NotBefore: josejwt.NewNumericDate(now),
		Expiry:    josejwt.NewNumericDate(now.Add(tokenTTL)),
		ID:        hex.EncodeToString(id),
	}).Claims(map[string]any{
		"sans": names,
		"sha":  is.fingerprint,
	}).Serialize()
}
