// Package config defines the pve-imds configuration structure and defaults.
package config

import (
	"os"
	"time"
)

// JWTSVIDConfig holds configuration for JWT-SVID issuance and JWKS serving.
type JWTSVIDConfig struct {
	// Enabled turns JWT-SVID issuance and JWKS serving on. When false the
	// private key is never read. Default: true.
	Enabled bool `mapstructure:"enabled"`
	// PrivateKeyPath is the path to the node's PEM-encoded RSA private key.
	// When using systemd credentials, set this to
	// /run/credentials/pve-imds.service/pve-ssl.key.
	PrivateKeyPath string `mapstructure:"private_key_path"`
	// TokenTTL is the lifetime of issued JWT-SVIDs. Default: 5 minutes.
	TokenTTL time.Duration `mapstructure:"token_ttl"`
	// NodesDir is the directory containing per-node PVE SSL certificates used
	// to build the JWKS response. Each subdirectory must contain pve-ssl.pem.
	NodesDir string `mapstructure:"nodes_dir"`
	// TrustDomain is the SPIFFE trust domain used in the sub claim, e.g.
	// "pve.example.com". Defaults to the node's hostname.
	TrustDomain string `mapstructure:"trust_domain"`
}

// StepKindConfig describes how to sign tokens for one kind of certificate.
type StepKindConfig struct {
	// Provisioner is the name of the step-ca JWK provisioner.
	Provisioner string `mapstructure:"provisioner"`
	// KeyFile holds the provisioner's encrypted key (compact JWE), as found in
	// the "encryptedKey" field of the CA's /provisioners response.
	KeyFile string `mapstructure:"key_file"`
	// PasswordFile holds the key's password. A relative path is resolved
	// against $CREDENTIALS_DIRECTORY (systemd LoadCredential).
	PasswordFile string `mapstructure:"password_file"`
}

// StepTokenConfig configures the step-ca one-time token endpoint. It is
// disabled when no kinds are configured.
type StepTokenConfig struct {
	// CAURL is the base URL of the step-ca server, e.g. "https://ca.example.com".
	CAURL string `mapstructure:"ca_url"`
	// RootCA is the path to the CA's PEM root certificate.
	RootCA string `mapstructure:"root_ca"`
	// Kinds maps a certificate kind (as requested by the guest) to its signer.
	Kinds map[string]StepKindConfig `mapstructure:"kinds"`
}

// Config holds all pve-imds configuration.
type Config struct {
	// LogLevel is the minimum log level to emit (debug, info, warn, error).
	LogLevel string `mapstructure:"log_level"`
	// FxLogging enables fx lifecycle logging.
	FxLogging bool `mapstructure:"fx_logging"`
	// Emulate selects the IMDS emulation target (ec2, openstack).
	Emulate string `mapstructure:"emulate"`
	// PprofAddr is the address to serve pprof endpoints; disabled if empty.
	PprofAddr string `mapstructure:"pprof_addr"`
	// MetricsAddr is the address to serve Prometheus metrics; disabled if empty.
	MetricsAddr string `mapstructure:"metrics_addr"`
	// JWTSVID holds configuration for JWT-SVID issuance and JWKS serving.
	JWTSVID JWTSVIDConfig `mapstructure:"jwtsvid"`
	// StepToken holds configuration for step-ca token issuance.
	StepToken StepTokenConfig `mapstructure:"step_token"`
}

// Default returns a Config with sensible defaults.
func Default() Config {
	hostname, _ := os.Hostname()
	return Config{
		LogLevel: "info",
		Emulate:  "openstack",
		JWTSVID: JWTSVIDConfig{
			Enabled:        false,
			PrivateKeyPath: "/run/credentials/pve-imds.service/pve-ssl.key",
			TokenTTL:       5 * time.Minute,
			NodesDir:       "/etc/pve/nodes",
			TrustDomain:    hostname,
		},
	}
}
