// Copyright (c) 2025 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package pki

import (
	"crypto/x509"
	"testing"
)

func TestKeyUsageFromProto(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   KeyUsage
		want x509.KeyUsage
	}{
		{name: "unspecified", in: KeyUsageUnspecified, want: 0},
		{name: "digital signature", in: KeyUsageDigitalSignature, want: x509.KeyUsageDigitalSignature},
		{name: "content commitment", in: KeyUsageContentCommitment, want: x509.KeyUsageContentCommitment},
		{name: "key encipherment", in: KeyUsageKeyEncipherment, want: x509.KeyUsageKeyEncipherment},
		{name: "data encipherment", in: KeyUsageDataEncipherment, want: x509.KeyUsageDataEncipherment},
		{name: "key agreement", in: KeyUsageKeyAgreement, want: x509.KeyUsageKeyAgreement},
		{name: "cert sign", in: KeyUsageCertSign, want: x509.KeyUsageCertSign},
		{name: "crl sign", in: KeyUsageCRLSign, want: x509.KeyUsageCRLSign},
		{name: "encipher only", in: KeyUsageEncipherOnly, want: x509.KeyUsageEncipherOnly},
		{name: "decipher only", in: KeyUsageDecipherOnly, want: x509.KeyUsageDecipherOnly},
		{name: "raw bitmask passthrough", in: KeyUsage(x509.KeyUsageCertSign | x509.KeyUsageCRLSign), want: x509.KeyUsageCertSign | x509.KeyUsageCRLSign},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := keyUsageFromProto(tt.in); got != tt.want {
				t.Fatalf("keyUsageFromProto(%d) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}
