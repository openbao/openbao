// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGenerateUserCode(t *testing.T) {
	seen := make(map[string]struct{})
	for range 100 {
		code, err := generateUserCode()
		require.NoError(t, err)
		require.Regexp(t, "^["+userCodeCharset+"]{8}$", code)
		require.Equal(t, code, normalizeUserCode(formatUserCode(code)))
		seen[code] = struct{}{}
	}
	require.Greater(t, len(seen), 95)
}

func TestNormalizeUserCode(t *testing.T) {
	tests := map[string]string{
		"BCDF-GHJK":     "BCDFGHJK",
		"bcdf-ghjk":     "BCDFGHJK",
		" bcdf ghjk\n":  "BCDFGHJK",
		"BCDFGHJK":      "BCDFGHJK",
		"AEIOU-0123":    "",
		"":              "",
		"b.c.d.f-g_h_j": "BCDFGHJ",
	}
	for in, want := range tests {
		require.Equal(t, want, normalizeUserCode(in), "input %q", in)
	}
}

func TestFormatUserCode(t *testing.T) {
	require.Equal(t, "BCDF-GHJK", formatUserCode("BCDFGHJK"))
	require.Equal(t, "BCD", formatUserCode("BCD"))
}
