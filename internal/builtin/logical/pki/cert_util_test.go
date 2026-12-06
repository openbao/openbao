// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package pki

import (
	"crypto/x509"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/certutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPki_FetchCertBySerial(t *testing.T) {
	t.Parallel()
	b, storage := CreateBackendWithStorage(t)
	sc := b.makeStorageContext(t.Context(), storage)

	cases := map[string]struct {
		Req    *logical.Request
		Prefix string
		Serial string
	}{
		"valid cert": {
			&logical.Request{
				Storage: storage,
			},
			"certs/",
			"00:00:00:00:00:00:00:00",
		},
		"revoked cert": {
			&logical.Request{
				Storage: storage,
			},
			"revoked/",
			"11:11:11:11:11:11:11:11",
		},
	}

	// Test for colon-based paths in storage
	for name, tc := range cases {
		storageKey := fmt.Sprintf("%s%s", tc.Prefix, tc.Serial)
		err := storage.Put(t.Context(), &logical.StorageEntry{
			Key:   storageKey,
			Value: []byte("some data"),
		})
		require.NoErrorf(t, err, "error writing to storage on %s colon-based storage path: %s", name, err)

		certEntry, err := fetchCertBySerial(sc, tc.Prefix, tc.Serial)
		require.NoErrorf(t, err, "error on %s for colon-based storage path: %s", name, err)

		// Check for non-nil on valid/revoked certs
		if certEntry == nil {
			t.Fatalf("nil on %s for colon-based storage path", name)
		}

		// Ensure that cert serials are converted/updated after fetch
		expectedKey := tc.Prefix + normalizeSerial(tc.Serial)
		se, err := storage.Get(t.Context(), expectedKey)
		require.NoErrorf(t, err, "error on %s for colon-based storage path:%s", name, err)
		if strings.Compare(expectedKey, se.Key) != 0 {
			t.Fatalf("expected: %s, got: %s", expectedKey, certEntry.Key)
		}
	}

	// Reset storage
	storage = &logical.InmemStorage{}

	// Test for hyphen-base paths in storage
	for name, tc := range cases {
		storageKey := tc.Prefix + normalizeSerial(tc.Serial)
		err := storage.Put(t.Context(), &logical.StorageEntry{
			Key:   storageKey,
			Value: []byte("some data"),
		})
		require.NoErrorf(t, err, "error writing to storage on %s hyphen-based storage path: %s", name, err)

		certEntry, err := fetchCertBySerial(sc, tc.Prefix, tc.Serial)
		if err != nil || certEntry == nil {
			t.Fatalf("error on %s for hyphen-based storage path: err: %v, entry: %v", name, err, certEntry)
		}
	}
}

// Demonstrate that multiple OUs in the name are handled in an
// order-preserving way.
func TestPki_MultipleOUs(t *testing.T) {
	t.Parallel()
	var b backend
	fields := addCACommonFields(map[string]*framework.FieldSchema{})

	apiData := &framework.FieldData{
		Schema: fields,
		Raw: map[string]any{
			"cn":  "example.com",
			"ttl": 3600,
		},
	}
	input := &inputBundle{
		apiData: apiData,
		role: &roleEntry{
			MaxTTL: 3600,
			OU:     []string{"Z", "E", "V"},
		},
	}
	cb, _, err := generateCreationBundle(&b, input, nil, nil)
	require.NoError(t, err)

	expected := []string{"Z", "E", "V"}
	actual := cb.Params.Subject.OrganizationalUnit

	if !reflect.DeepEqual(expected, actual) {
		t.Fatalf("Expected %v, got %v", expected, actual)
	}
}

func TestPki_PermitFQDNs(t *testing.T) {
	t.Parallel()
	var b backend
	fields := addCACommonFields(map[string]*framework.FieldSchema{})

	cases := map[string]struct {
		input            *inputBundle
		expectedDnsNames []string
		expectedEmails   []string
	}{
		"base valid case": {
			input: &inputBundle{
				apiData: &framework.FieldData{
					Schema: fields,
					Raw: map[string]any{
						"common_name": "example.com",
						"ttl":         3600,
					},
				},
				role: &roleEntry{
					AllowAnyName:     true,
					MaxTTL:           3600,
					EnforceHostnames: true,
				},
			},
			expectedDnsNames: []string{"example.com"},
			expectedEmails:   []string{},
		},
		"case insensitivity validation": {
			input: &inputBundle{
				apiData: &framework.FieldData{
					Schema: fields,
					Raw: map[string]any{
						"common_name": "Example.Net",
						"alt_names":   "eXaMPLe.COM",
						"ttl":         3600,
					},
				},
				role: &roleEntry{
					AllowedDomains:   []string{"example.net", "EXAMPLE.COM"},
					AllowBareDomains: true,
					MaxTTL:           3600,
				},
			},
			expectedDnsNames: []string{"Example.Net", "eXaMPLe.COM"},
			expectedEmails:   []string{},
		},
		"case email as AllowedDomain with bare domains": {
			input: &inputBundle{
				apiData: &framework.FieldData{
					Schema: fields,
					Raw: map[string]any{
						"common_name": "test@testemail.com",
						"ttl":         3600,
					},
				},
				role: &roleEntry{
					AllowedDomains:   []string{"test@testemail.com"},
					AllowBareDomains: true,
					MaxTTL:           3600,
				},
			},
			expectedDnsNames: []string{},
			expectedEmails:   []string{"test@testemail.com"},
		},
		"case email common name with bare domains": {
			input: &inputBundle{
				apiData: &framework.FieldData{
					Schema: fields,
					Raw: map[string]any{
						"common_name": "test@testemail.com",
						"ttl":         3600,
					},
				},
				role: &roleEntry{
					AllowedDomains:   []string{"testemail.com"},
					AllowBareDomains: true,
					MaxTTL:           3600,
				},
			},
			expectedDnsNames: []string{},
			expectedEmails:   []string{"test@testemail.com"},
		},
	}

	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			cb, _, err := generateCreationBundle(&b, testCase.input, nil, nil)
			require.NoError(t, err)

			actualDnsNames := cb.Params.DNSNames

			if !reflect.DeepEqual(testCase.expectedDnsNames, actualDnsNames) {
				t.Fatalf("Expected dns names %v, got %v", testCase.expectedDnsNames, actualDnsNames)
			}

			actualEmails := cb.Params.EmailAddresses

			if !reflect.DeepEqual(testCase.expectedEmails, actualEmails) {
				t.Fatalf("Expected email addresses %v, got %v", testCase.expectedEmails, actualEmails)
			}
		})
	}
}

func TestPki_getCertificateNotBefore_NotBefore_TTL_EdgeCases(t *testing.T) {
	t.Parallel()

	now := time.Now()
	schema := map[string]*framework.FieldSchema{
		"not_before": {Type: framework.TypeString},
	}
	newInput := func(role *roleEntry, raw map[string]any) *inputBundle {
		return &inputBundle{
			role:    role,
			apiData: &framework.FieldData{Raw: raw, Schema: schema},
		}
	}
	roleWith := func(bound notBeforeBound) *roleEntry {
		return &roleEntry{
			NotBeforeBound:    bound.String(),
			NotBeforeDuration: 2 * time.Hour,
		}
	}

	testTable := []struct {
		name         string
		ib           *inputBundle
		assertResult func(t *testing.T, result time.Time, err error)
	}{
		{
			name: "permit_empty_not_before_is_omitted",
			ib:   newInput(roleWith(PermitNotBeforeBound), map[string]any{"not_before": ""}),
			assertResult: func(t *testing.T, result time.Time, err error) {
				require.NoError(t, err)
				assert.True(t, result.IsZero())
			},
		},
		{
			name: "permit_not_before_is_used",
			ib:   newInput(roleWith(PermitNotBeforeBound), map[string]any{"not_before": now.Add(-time.Hour).Format(time.RFC3339)}),
			assertResult: func(t *testing.T, result time.Time, err error) {
				require.NoError(t, err)
				assert.WithinDuration(t, now.Add(-time.Hour), result, time.Second)
			},
		},
		{
			name: "duration_empty_not_before_is_omitted",
			ib:   newInput(roleWith(DurationNotBeforeBound), map[string]any{"not_before": ""}),
			assertResult: func(t *testing.T, result time.Time, err error) {
				require.NoError(t, err)
				assert.True(t, result.IsZero())
			},
		},
		{
			name: "duration_recent_not_before_is_used",
			ib:   newInput(roleWith(DurationNotBeforeBound), map[string]any{"not_before": now.Add(-time.Hour).Format(time.RFC3339)}),
			assertResult: func(t *testing.T, result time.Time, err error) {
				require.NoError(t, err)
				assert.WithinDuration(t, now.Add(-time.Hour), result, time.Second)
			},
		},
		{
			name: "duration_older_than_allowed_is_rejected",
			ib:   newInput(roleWith(DurationNotBeforeBound), map[string]any{"not_before": now.Add(-3 * time.Hour).Format(time.RFC3339)}),
			assertResult: func(t *testing.T, result time.Time, err error) {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "not_before_bound is set to duration")
			},
		},
		{
			name: "forbid_empty_not_before_is_omitted",
			ib:   newInput(roleWith(ForbidNotBeforeBound), map[string]any{"not_before": ""}),
			assertResult: func(t *testing.T, result time.Time, err error) {
				require.NoError(t, err)
				assert.True(t, result.IsZero())
			},
		},
		{
			name: "forbid_not_before_is_rejected",
			ib:   newInput(roleWith(ForbidNotBeforeBound), map[string]any{"not_before": now.Add(-time.Hour).Format(time.RFC3339)}),
			assertResult: func(t *testing.T, result time.Time, err error) {
				require.Error(t, err)
				assert.Equal(t, "not_before_bound is set to forbid. not_before cannot be provided.", err.Error())
				assert.True(t, result.IsZero())
			},
		},
		{
			name: "role_not_before_wins_over_empty_request",
			ib: newInput(&roleEntry{
				NotBefore:      "2024-12-31T23:59:59Z",
				NotBeforeBound: PermitNotBeforeBound.String(),
			}, map[string]any{"not_before": ""}),
			assertResult: func(t *testing.T, result time.Time, err error) {
				require.NoError(t, err)
				assert.Equal(t, "2024-12-31 23:59:59 +0000 UTC", result.String())
			},
		},
	}

	for _, tc := range testTable {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, err := getCertificateNotBefore(tc.ib)
			tc.assertResult(t, result, err)
		})
	}
}

func TestPki_getCertificateNotBefore(t *testing.T) {
	data := inputBundle{
		role: &roleEntry{
			NotBefore: "2024-12-31T23:59:59Z",
		},
		apiData: &framework.FieldData{},
	}

	expectedNotBefore := "2024-12-31 23:59:59 +0000 UTC"

	notBefore, err := getCertificateNotBefore(&data)
	require.NoError(t, err)

	if expectedNotBefore != notBefore.String() {
		t.Fatalf("Expected Not Before %v, got %v", expectedNotBefore, notBefore)
	}
}

func TestPki_getCertificateNotAfter_PastDate(t *testing.T) {
	t.Parallel()

	b, _ := CreateBackendWithStorage(t)

	// Create a CA certificate with NotAfter in the future
	now := time.Now()
	caCert := &x509.Certificate{
		NotBefore: now.Add(-48 * time.Hour),
		NotAfter:  now.Add(-24 * time.Hour),
	}

	// Test case for past NotAfter date
	data := &inputBundle{
		role: &roleEntry{
			MaxTTL:        24 * time.Hour,
			TTL:           0,
			NotAfterBound: "permit",
		},
		apiData: &framework.FieldData{
			Raw: map[string]any{
				"not_after": now.Add(-1 * time.Hour).Format(time.RFC3339),
				"ttl":       0,
			},
			Schema: map[string]*framework.FieldSchema{
				"not_after": {Type: framework.TypeString},
				"ttl":       {Type: framework.TypeDurationSecond},
				"format":    {Type: framework.TypeString},
			},
		},
	}

	caBundle := &certutil.CAInfoBundle{
		ParsedCertBundle: certutil.ParsedCertBundle{
			Certificate: caCert,
		},
		LeafNotAfterBehavior: certutil.TruncateNotAfterBehavior,
	}

	// Test that we get an error when NotAfter is in the past
	result, warnings, err := getCertificateNotAfter(b, data, caBundle)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cannot satisfy request, as NotAfter date")
	require.True(t, time.Time{}.Equal(result))
	require.Empty(t, warnings)
}

func TestPki_getCertificateNotAfter(t *testing.T) {
	t.Parallel()

	b, _ := CreateBackendWithStorage(t)

	now := time.Now()
	// Expired CA: only used where the request's not_after is itself in the past.
	expiredCA := &certutil.CAInfoBundle{
		Certificate: &x509.Certificate{
			NotBefore: now.Add(-48 * time.Hour),
			NotAfter:  now.Add(-24 * time.Hour),
		},
		LeafNotAfterBehavior: certutil.TruncateNotAfterBehavior,
	}
	// Valid CA: success cases must not be truncated to the CA's expiry.
	validCA := &certutil.CAInfoBundle{
		Certificate: &x509.Certificate{
			NotBefore: now.Add(-48 * time.Hour),
			NotAfter:  now.Add(365 * 24 * time.Hour),
		},
		LeafNotAfterBehavior: certutil.TruncateNotAfterBehavior,
	}

	schema := map[string]*framework.FieldSchema{
		"not_after": {Type: framework.TypeString},
		"ttl":       {Type: framework.TypeDurationSecond},
	}
	newInput := func(role *roleEntry, raw map[string]any) *inputBundle {
		return &inputBundle{
			role:    role,
			apiData: &framework.FieldData{Raw: raw, Schema: schema},
		}
	}
	roleWith := func(bound notAfterBound) *roleEntry {
		return &roleEntry{
			MaxTTL:        24 * time.Hour,
			NotAfterBound: bound.String(),
		}
	}

	testTable := []struct {
		name         string
		ib           *inputBundle
		cb           *certutil.CAInfoBundle
		assertResult func(t *testing.T, result time.Time, warnings []string, err error)
	}{
		{
			name: "error_on_expired_not_after",
			ib: newInput(roleWith(PermitNotAfterBound), map[string]any{
				"not_after": now.Add(-1 * time.Hour).Format(time.RFC3339),
				"ttl":       0,
			}),
			cb: expiredCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.Error(t, err)
				require.Contains(t, err.Error(), "cannot satisfy request, as NotAfter date")
				assert.True(t, result.IsZero())
				assert.Empty(t, warnings)
			},
		},
		{
			name: "permit_empty_not_after_uses_default_ttl",
			ib:   newInput(roleWith(PermitNotAfterBound), map[string]any{"not_after": "", "ttl": 0}),
			cb:   validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.NoError(t, err)
				assert.WithinDuration(t, now.Add(24*time.Hour), result, time.Minute)
				assert.Empty(t, warnings)
			},
		},
		{
			name: "permit_empty_not_after_with_ttl_uses_ttl",
			ib:   newInput(roleWith(PermitNotAfterBound), map[string]any{"not_after": "", "ttl": "1h"}),
			cb:   validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.NoError(t, err)
				assert.WithinDuration(t, now.Add(time.Hour), result, time.Minute)
				assert.Empty(t, warnings)
			},
		},
		{
			name: "permit_not_after_with_ttl_is_rejected",
			ib: newInput(roleWith(PermitNotAfterBound), map[string]any{
				"not_after": now.Add(30 * time.Minute).Format(time.RFC3339),
				"ttl":       "1h",
			}),
			cb: validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.Error(t, err)
				require.Contains(t, err.Error(), "Either ttl or not_after should be provided")
				assert.True(t, result.IsZero())
			},
		},
		{
			name: "forbid_empty_not_after_uses_ttl",
			ib:   newInput(roleWith(ForbidNotAfterBound), map[string]any{"not_after": "", "ttl": "1h"}),
			cb:   validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.NoError(t, err)
				assert.WithinDuration(t, now.Add(time.Hour), result, time.Minute)
			},
		},
		{
			name: "forbid_not_after_is_rejected",
			ib: newInput(roleWith(ForbidNotAfterBound), map[string]any{
				"not_after": now.Add(30 * time.Minute).Format(time.RFC3339),
				"ttl":       0,
			}),
			cb: validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.Error(t, err)
				assert.Equal(t, "not_after_bound is set to forbid. not_after cannot be provided.", err.Error())
				assert.True(t, result.IsZero())
			},
		},
		{
			name: "ttl_limited_empty_not_after_uses_default_ttl",
			ib:   newInput(roleWith(TTLNotAfterBound), map[string]any{"not_after": "", "ttl": 0}),
			cb:   validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.NoError(t, err)
				assert.WithinDuration(t, now.Add(24*time.Hour), result, time.Minute)
			},
		},
		{
			name: "ttl_limited_not_after_within_ttl_is_used",
			ib: newInput(roleWith(TTLNotAfterBound), map[string]any{
				"not_after": now.Add(30 * time.Minute).Format(time.RFC3339),
				"ttl":       0,
			}),
			cb: validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.NoError(t, err)
				assert.WithinDuration(t, now.Add(30*time.Minute), result, time.Second)
			},
		},
		{
			name: "ttl_limited_not_after_beyond_ttl_is_rejected",
			ib: newInput(roleWith(TTLNotAfterBound), map[string]any{
				"not_after": now.Add(48 * time.Hour).Format(time.RFC3339),
				"ttl":       0,
			}),
			cb: validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "not_after_bound is set to ttl-limited")
				assert.True(t, result.IsZero())
			},
		},
		{
			name: "timestamp_bound_empty_not_after_uses_default_ttl",
			ib: newInput(&roleEntry{
				MaxTTL:        24 * time.Hour,
				NotAfterBound: now.Add(48 * time.Hour).Format(time.RFC3339),
			}, map[string]any{"not_after": "", "ttl": 0}),
			cb: validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.NoError(t, err)
				assert.WithinDuration(t, now.Add(24*time.Hour), result, time.Minute)
			},
		},
		{
			name: "timestamp_bound_not_after_beyond_timestamp_is_rejected",
			ib: newInput(&roleEntry{
				MaxTTL:        24 * time.Hour,
				NotAfterBound: now.Add(48 * time.Hour).Format(time.RFC3339),
			}, map[string]any{
				"not_after": now.Add(72 * time.Hour).Format(time.RFC3339),
				"ttl":       0,
			}),
			cb: validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "maximum timestamp")
				assert.True(t, result.IsZero())
			},
		},
		{
			name: "role_not_after_wins_over_empty_request",
			ib: newInput(&roleEntry{
				MaxTTL:        24 * time.Hour,
				NotAfter:      now.Add(2 * time.Hour).Format(time.RFC3339),
				NotAfterBound: PermitNotAfterBound.String(),
			}, map[string]any{"not_after": "", "ttl": 0}),
			cb: validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.NoError(t, err)
				require.WithinDuration(t, now.Add(2*time.Hour), result, time.Second)
			},
		},
		{
			name: "invalid_not_after_is_rejected",
			ib:   newInput(roleWith(PermitNotAfterBound), map[string]any{"not_after": "tomorrow", "ttl": 0}),
			cb:   validCA,
			assertResult: func(t *testing.T, result time.Time, warnings []string, err error) {
				require.Error(t, err)
				assert.True(t, result.IsZero())
			},
		},
	}

	for _, tc := range testTable {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, warnings, err := getCertificateNotAfter(b, tc.ib, tc.cb)
			tc.assertResult(t, result, warnings, err)
		})
	}
}
