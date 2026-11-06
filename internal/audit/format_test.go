// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package audit

import (
	"context"
	"io"
	"testing"

	"github.com/openbao/openbao/sdk/v2/helper/salt"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testingFormatWriter struct {
	salt         *salt.Salt
	lastRequest  *AuditRequestEntry
	lastResponse *AuditResponseEntry
}

func (fw *testingFormatWriter) WriteRequest(_ io.Writer, entry *AuditRequestEntry) error {
	fw.lastRequest = entry
	return nil
}

func (fw *testingFormatWriter) WriteResponse(_ io.Writer, entry *AuditResponseEntry) error {
	fw.lastResponse = entry
	return nil
}

func (fw *testingFormatWriter) Salt(ctx context.Context) (*salt.Salt, error) {
	if fw.salt != nil {
		return fw.salt, nil
	}
	var err error
	fw.salt, err = salt.NewSalt(ctx, nil, nil)
	if err != nil {
		return nil, err
	}
	return fw.salt, nil
}

// hashExpectedValueForComparison replicates enough of the audit HMAC process on a piece of expected data in a test,
// so that we can use assert.Equal to compare the expected and output values.
func (fw *testingFormatWriter) hashExpectedValueForComparison(t *testing.T, input map[string]any) map[string]any {
	t.Helper()
	// Copy input before modifying, since we may re-use the same data in another test
	copiedAsMap, err := getUnmarshaledCopy(input)
	if err != nil {
		panic(err)
	}

	salter, err := fw.Salt(t.Context())
	if err != nil {
		panic(err)
	}

	err = hashMap(salter.GetIdentifiedHMAC, copiedAsMap, nil, false)
	if err != nil {
		panic(err)
	}

	return fixupElidedTestData(copiedAsMap)
}

func TestFormatRequestErrors(t *testing.T) {
	config := FormatterConfig{}
	formatter := AuditFormatter{
		AuditFormatWriter: &testingFormatWriter{},
	}

	if err := formatter.FormatRequest(t.Context(), io.Discard, config, &logical.LogInput{}); err == nil {
		t.Fatal("expected error due to nil request")
	}

	in := &logical.LogInput{
		Request: &logical.Request{},
	}
	if err := formatter.FormatRequest(t.Context(), nil, config, in); err == nil {
		t.Fatal("expected error due to nil writer")
	}
}

func TestFormatResponseErrors(t *testing.T) {
	config := FormatterConfig{}
	formatter := AuditFormatter{
		AuditFormatWriter: &testingFormatWriter{},
	}

	if err := formatter.FormatResponse(t.Context(), io.Discard, config, &logical.LogInput{}); err == nil {
		t.Fatal("expected error due to nil request")
	}

	in := &logical.LogInput{
		Request: &logical.Request{},
	}
	if err := formatter.FormatResponse(t.Context(), nil, config, in); err == nil {
		t.Fatal("expected error due to nil writer")
	}
}

func TestFormatResponseForwarding(t *testing.T) {
	tests := []struct {
		name           string
		input          *logical.LogInput
		wantForwarding bool
		wantForwarded  bool
		wantErr        string
		wantDataKey    string
	}{
		{
			name:           "standby forward error",
			input:          &logical.LogInput{Request: &logical.Request{}, OuterErr: logical.ErrPerfStandbyPleaseForward},
			wantForwarding: true,
		},
		{
			name:           "standby read-only response",
			input:          &logical.LogInput{Request: &logical.Request{}, Response: &logical.Response{Data: map[string]any{"error": logical.ErrReadOnly.Error()}}},
			wantForwarding: true,
		},
		{
			name:          "active forward error",
			input:         &logical.LogInput{Request: &logical.Request{ForwardedFrom: "standby-node"}, OuterErr: logical.ErrPerfStandbyPleaseForward},
			wantForwarded: true,
			wantErr:       logical.ErrPerfStandbyPleaseForward.Error(),
		},
		{
			name:    "other error",
			input:   &logical.LogInput{Request: &logical.Request{}, OuterErr: logical.ErrPermissionDenied},
			wantErr: logical.ErrPermissionDenied.Error(),
		},
		{
			name:        "success",
			input:       &logical.LogInput{Request: &logical.Request{}, Response: &logical.Response{Data: map[string]any{"foo": "bar"}}},
			wantDataKey: "foo",
		},
		{
			name:          "forwarded success",
			input:         &logical.LogInput{Request: &logical.Request{ForwardedFrom: "standby-node"}},
			wantForwarded: true,
		},
	}

	configs := []struct {
		name string
		cfg  FormatterConfig
	}{
		{name: "hmac", cfg: FormatterConfig{}},
		{name: "raw", cfg: FormatterConfig{Raw: true}},
	}
	for _, config := range configs {
		for _, tc := range tests {
			t.Run(config.name+"/"+tc.name, func(t *testing.T) {
				tfw := testingFormatWriter{}
				formatter := AuditFormatter{&tfw}
				err := formatter.FormatResponse(namespace.RootContext(t.Context()), io.Discard, config.cfg, tc.input)
				require.NoError(t, err)
				require.Equal(t, tc.wantForwarding, tfw.lastResponse.Forwarding)
				require.Equal(t, tc.wantForwarded, tfw.lastResponse.Forwarded)
				require.Equal(t, tc.wantErr, tfw.lastResponse.Error)
				require.NotNil(t, tfw.lastResponse.Response)
				if tc.wantDataKey == "" {
					require.Empty(t, tfw.lastResponse.Response.Data)
				} else {
					require.Contains(t, tfw.lastResponse.Response.Data, tc.wantDataKey)
				}
			})
		}
	}
}

func TestElideListResponses(t *testing.T) {
	tfw := testingFormatWriter{}
	formatter := AuditFormatter{&tfw}
	ctx := namespace.RootContext(t.Context())

	type test struct {
		name         string
		inputData    map[string]any
		expectedData map[string]any
	}

	tests := []test{
		{
			"nil data",
			nil,
			nil,
		},
		{
			"Normal list (keys only)",
			map[string]any{
				"keys": []string{"foo", "bar", "baz"},
			},
			map[string]any{
				"keys": 3,
			},
		},
		{
			"Enhanced list (has key_info)",
			map[string]any{
				"keys": []string{"foo", "bar", "baz", "quux"},
				"key_info": map[string]any{
					"foo":  "alpha",
					"bar":  "beta",
					"baz":  "gamma",
					"quux": "delta",
				},
			},
			map[string]any{
				"keys":     4,
				"key_info": 4,
			},
		},
		{
			"Unconventional other values in a list response are not touched",
			map[string]any{
				"keys":           []string{"foo", "bar"},
				"something_else": "baz",
			},
			map[string]any{
				"keys":           2,
				"something_else": "baz",
			},
		},
		{
			"Conventional values in a list response are not elided if their data types are unconventional",
			map[string]any{
				"keys": map[string]any{
					"You wouldn't expect keys to be a map": nil,
				},
				"key_info": []string{
					"You wouldn't expect key_info to be a slice",
				},
			},
			map[string]any{
				"keys": map[string]any{
					"You wouldn't expect keys to be a map": nil,
				},
				"key_info": []any{
					"You wouldn't expect key_info to be a slice",
				},
			},
		},
	}
	oneInterestingTestCase := tests[2]

	formatResponse := func(
		t *testing.T,
		config FormatterConfig,
		operation logical.Operation,
		inputData map[string]any,
	) {
		err := formatter.FormatResponse(ctx, io.Discard, config, &logical.LogInput{
			Request:  &logical.Request{Operation: operation},
			Response: &logical.Response{Data: inputData},
		})
		require.Nil(t, err)
	}

	t.Run("Default case", func(t *testing.T) {
		config := FormatterConfig{ElideListResponses: true}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				formatResponse(t, config, logical.ListOperation, tc.inputData)
				assert.Equal(t, tfw.hashExpectedValueForComparison(t, tc.expectedData), tfw.lastResponse.Response.Data)
			})
		}
	})

	t.Run("When Operation is not list, eliding does not happen", func(t *testing.T) {
		config := FormatterConfig{ElideListResponses: true}
		tc := oneInterestingTestCase
		formatResponse(t, config, logical.ReadOperation, tc.inputData)
		assert.Equal(t, tfw.hashExpectedValueForComparison(t, fixupInputData(tc.inputData)),
			tfw.lastResponse.Response.Data)
	})

	t.Run("When ElideListResponses is false, eliding does not happen", func(t *testing.T) {
		config := FormatterConfig{ElideListResponses: false}
		tc := oneInterestingTestCase
		formatResponse(t, config, logical.ListOperation, tc.inputData)
		assert.Equal(t, tfw.hashExpectedValueForComparison(t, fixupInputData(tc.inputData)),
			tfw.lastResponse.Response.Data)
	})

	t.Run("When Raw is true, eliding still happens", func(t *testing.T) {
		config := FormatterConfig{ElideListResponses: true, Raw: true}
		tc := oneInterestingTestCase
		formatResponse(t, config, logical.ListOperation, tc.inputData)
		assert.Equal(t, tc.expectedData, tfw.lastResponse.Response.Data)
	})
}

func fixupInputData(inputData map[string]any) map[string]any {
	// json marshalling/unmarshalling converts []string's into []any
	// this method returns a copy of the input data with that transformation
	// so it can be checked against the results
	newSlice := make([]any, len(inputData["keys"].([]string)))
	for i, v := range inputData["keys"].([]string) {
		newSlice[i] = v
	}
	return map[string]any{
		"keys":     newSlice,
		"key_info": inputData["key_info"],
	}
}

// Because the elided real data doesn't get unmarshaled, it doesn't
// get converted to floats. But when the elided test-data is hashed
// by the tfw.hashExpectedValueForComparison() method, that method
// doesn't handle elision and the elided ints get converted to floats.
//
// This func corrects the issue with tfw.hashExpectedValueForComparison(),
// by converting the floats back to ints.
func fixupElidedTestData(inputData map[string]any) map[string]any {
	for k, v := range inputData {
		if k == "keys" || k == "key_info" {
			if f, ok := v.(float64); ok {
				inputData[k] = int(f)
			}
		}
	}
	return inputData
}
