// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package generate

import (
	"fmt"
	"strings"

	"github.com/cloudflare/cfssl/csr"
)

const (
	algoECDSA   = "ecdsa"
	algoRSA     = "rsa"
	algoED25519 = "ed25519"
	algoMLDSA44 = "mldsa44"
	algoMLDSA65 = "mldsa65"
	algoMLDSA87 = "mldsa87"
)

// ParseKeyAlgorithm parses a key algorithm string and returns the corresponding
// cfssl KeyRequest. Supported values: ecdsa-256, ecdsa-384, ecdsa-521,
// rsa-2048, rsa-3072, rsa-4096, ed25519, mldsa44, mldsa65, mldsa87.
func ParseKeyAlgorithm(algo string) (*csr.KeyRequest, error) {
	switch strings.ToLower(algo) {
	case "ecdsa-256":
		return &csr.KeyRequest{A: algoECDSA, S: 256}, nil
	case "ecdsa-384":
		return &csr.KeyRequest{A: algoECDSA, S: 384}, nil
	case "ecdsa-521":
		return &csr.KeyRequest{A: algoECDSA, S: 521}, nil
	case "rsa-2048":
		return &csr.KeyRequest{A: algoRSA, S: 2048}, nil
	case "rsa-3072":
		return &csr.KeyRequest{A: algoRSA, S: 3072}, nil
	case "rsa-4096":
		return &csr.KeyRequest{A: algoRSA, S: 4096}, nil
	case "ed25519":
		return &csr.KeyRequest{A: algoED25519, S: 256}, nil
	case "mldsa44":
		return &csr.KeyRequest{A: algoMLDSA44}, nil
	case "mldsa65":
		return &csr.KeyRequest{A: algoMLDSA65}, nil
	case "mldsa87":
		return &csr.KeyRequest{A: algoMLDSA87}, nil
	default:
		return nil, fmt.Errorf("unsupported key algorithm %q; supported values: ecdsa-256, ecdsa-384, ecdsa-521, rsa-2048, rsa-3072, rsa-4096, ed25519, mldsa44, mldsa65, mldsa87", algo)
	}
}
