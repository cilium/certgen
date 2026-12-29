// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package generate

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"log/slog"
	"testing"
	"time"

	"github.com/cloudflare/cfssl/csr"
	"github.com/cloudflare/cfssl/helpers"
)

const (
	usageServerAuth = "server auth"
	testNamespace   = "default"
)

func defaultKeyRequest() *csr.KeyRequest {
	return &csr.KeyRequest{A: algoECDSA, S: 256}
}

// TestCertGenerateRequiresCA verifies generation fails without a usable CA.
func TestCertGenerateRequiresCA(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)
	cert := NewCert("test", time.Hour, []string{usageServerAuth}, "test", testNamespace)

	tests := []struct {
		name string
		ca   *CA
	}{
		{
			name: "nil CA",
			ca:   nil,
		},
		{
			name: "empty CA",
			ca:   &CA{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := cert.Generate(logger, tt.ca, defaultKeyRequest())
			if err == nil {
				t.Fatal("expected error")
			}

			const want = "cannot generate certificate without a loaded or generated CA"
			if err.Error() != want {
				t.Fatalf("unexpected error: got %q want %q", err.Error(), want)
			}
		})
	}
}

// TestCertGenerateWithCA verifies generation succeeds with a CA.
func TestCertGenerateWithCA(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)

	ca, err := NewCA(CAConfig{
		SecretName:      "ca",
		SecretNamespace: testNamespace,
	})
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}

	if err := ca.Generate(logger, "test-ca", time.Hour, defaultKeyRequest()); err != nil {
		t.Fatalf("failed to generate CA: %v", err)
	}

	cert := NewCert("test", time.Hour, []string{usageServerAuth}, "test", testNamespace)
	if err := cert.Generate(logger, ca, defaultKeyRequest()); err != nil {
		t.Fatalf("failed to generate cert: %v", err)
	}

	if len(cert.CertBytes) == 0 {
		t.Fatal("expected generated certificate bytes")
	}

	if len(cert.KeyBytes) == 0 {
		t.Fatal("expected generated key bytes")
	}
}

// TestCertGenerateWithP384 verifies CA and leaf generation with ECDSA P-384.
func TestCertGenerateWithP384(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)

	ca, err := NewCA(CAConfig{
		SecretName:      "ca",
		SecretNamespace: testNamespace,
	})
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}

	p384 := &csr.KeyRequest{A: algoECDSA, S: 384}
	if err := ca.Generate(logger, "test-ca-p384", time.Hour, p384); err != nil {
		t.Fatalf("failed to generate P-384 CA: %v", err)
	}

	// Verify the CA key is P-384
	ecKey, ok := ca.CAKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("expected ECDSA private key for CA")
	}
	if ecKey.Curve != elliptic.P384() {
		t.Fatalf("expected P-384 curve, got %v", ecKey.Curve.Params().Name)
	}

	cert := NewCert("test", time.Hour, []string{usageServerAuth}, "test", testNamespace)
	if err := cert.Generate(logger, ca, p384); err != nil {
		t.Fatalf("failed to generate cert with P-384: %v", err)
	}

	// Verify the leaf key is P-384
	leafKey, err := helpers.ParsePrivateKeyPEM(cert.KeyBytes)
	if err != nil {
		t.Fatalf("failed to parse leaf key: %v", err)
	}
	leafEC, ok := leafKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("expected ECDSA private key for leaf")
	}
	if leafEC.Curve != elliptic.P384() {
		t.Fatalf("expected P-384 curve for leaf, got %v", leafEC.Curve.Params().Name)
	}
}

// TestCertGenerateWithED25519 verifies CA and leaf generation with Ed25519.
func TestCertGenerateWithED25519(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)

	ca, err := NewCA(CAConfig{
		SecretName:      "ca",
		SecretNamespace: testNamespace,
	})
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}

	kr := &csr.KeyRequest{A: algoED25519, S: 256}
	if err := ca.Generate(logger, "test-ca-ed25519", time.Hour, kr); err != nil {
		t.Fatalf("failed to generate Ed25519 CA: %v", err)
	}

	if _, ok := ca.CAKey.(ed25519.PrivateKey); !ok {
		t.Fatalf("expected ed25519.PrivateKey for CA, got %T", ca.CAKey)
	}

	cert := NewCert("test", time.Hour, []string{usageServerAuth}, "test", testNamespace)
	if err := cert.Generate(logger, ca, kr); err != nil {
		t.Fatalf("failed to generate cert with Ed25519: %v", err)
	}

	leafKey, err := helpers.ParsePrivateKeyPEM(cert.KeyBytes)
	if err != nil {
		t.Fatalf("failed to parse leaf key: %v", err)
	}
	if _, ok := leafKey.(ed25519.PrivateKey); !ok {
		t.Fatalf("expected ed25519.PrivateKey for leaf, got %T", leafKey)
	}
}

// TestCertGenerateWithMLDSA65 verifies CA and leaf generation with ML-DSA-65.
func TestCertGenerateWithMLDSA65(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)

	ca, err := NewCA(CAConfig{
		SecretName:      "ca",
		SecretNamespace: testNamespace,
	})
	if err != nil {
		t.Fatalf("failed to create CA: %v", err)
	}

	kr := &csr.KeyRequest{A: algoMLDSA65}
	if err := ca.Generate(logger, "test-ca-mldsa65", time.Hour, kr); err != nil {
		t.Fatalf("failed to generate ML-DSA-65 CA: %v", err)
	}

	if _, ok := ca.CAKey.(*mldsa.PrivateKey); !ok {
		t.Fatalf("expected *mldsa.PrivateKey for CA, got %T", ca.CAKey)
	}

	cert := NewCert("test", time.Hour, []string{usageServerAuth}, "test", testNamespace)
	if err := cert.Generate(logger, ca, kr); err != nil {
		t.Fatalf("failed to generate cert with ML-DSA-65: %v", err)
	}

	leafKey, err := helpers.ParsePrivateKeyPEM(cert.KeyBytes)
	if err != nil {
		t.Fatalf("failed to parse leaf key: %v", err)
	}
	if _, ok := leafKey.(*mldsa.PrivateKey); !ok {
		t.Fatalf("expected *mldsa.PrivateKey for leaf, got %T", leafKey)
	}
}

// TestParseKeyAlgorithm verifies parsing of key algorithm strings.
func TestParseKeyAlgorithm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input   string
		algo    string
		size    int
		wantErr bool
	}{
		{"ecdsa-256", algoECDSA, 256, false},
		{"ecdsa-384", algoECDSA, 384, false},
		{"ecdsa-521", algoECDSA, 521, false},
		{"ECDSA-384", algoECDSA, 384, false},
		{"rsa-2048", algoRSA, 2048, false},
		{"rsa-3072", algoRSA, 3072, false},
		{"rsa-4096", algoRSA, 4096, false},
		{"ed25519", algoED25519, 256, false},
		{"mldsa44", algoMLDSA44, 0, false},
		{"mldsa65", algoMLDSA65, 0, false},
		{"mldsa87", algoMLDSA87, 0, false},
		{"invalid", "", 0, true},
		{"", "", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Parallel()

			kr, err := ParseKeyAlgorithm(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if kr.A != tt.algo || kr.S != tt.size {
				t.Fatalf("got algo=%q size=%d, want algo=%q size=%d", kr.A, kr.S, tt.algo, tt.size)
			}
		})
	}
}
