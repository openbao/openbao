// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMetricFilterConfigs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		configFile            string
		expectedFilterDefault *bool
		expectedPrefixFilter  []string
	}{
		{
			"./test-fixtures/telemetry/valid_prefix_filter.hcl",
			nil,
			[]string{"-vault.expire", "-vault.audit", "+vault.expire.num_irrevocable_leases"},
		},
		{
			"./test-fixtures/telemetry/filter_default_override.hcl",
			new(false),
			[]string(nil),
		},
	}
	t.Run("validate metric filter configs", func(t *testing.T) {
		t.Parallel()

		for _, tc := range cases {
			config, err := LoadConfigFile(tc.configFile, nil)
			require.NoError(t, err)

			assert.Equal(t, tc.expectedFilterDefault, config.Telemetry.FilterDefault)
			assert.Equal(t, tc.expectedPrefixFilter, config.Telemetry.PrefixFilter)
		}
	})
}

func TestOTelConfig(t *testing.T) {
	t.Parallel()

	type otelConfig struct {
		enabled  bool
		endpoint string
		interval time.Duration
		caCert   string
	}

	testCases := []struct {
		file        string
		expectedErr string
		expected    otelConfig
	}{
		{
			file:        "disabled_invalid.hcl",
			expectedErr: "otlp_export_interval must be positive",
		},
		{
			file: "enabled.hcl",
			expected: otelConfig{
				enabled:  true,
				endpoint: "https://localhost:4317",
				interval: 30 * time.Second,
				caCert:   "/test/ca.pem",
			},
		},
		{
			file:        "missing_endpoint.hcl",
			expectedErr: "otlp_endpoint is required",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()

			configPath := filepath.Join("test-fixtures/telemetry/otel", tc.file)
			cfg, err := LoadConfigFile(configPath, nil)

			if tc.expectedErr != "" {
				require.ErrorContains(t, err, tc.expectedErr)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, cfg)
			require.NotNil(t, cfg.Telemetry)
			require.Empty(t, cfg.Validate(configPath))

			got := otelConfig{
				enabled:  cfg.Telemetry.OTelEnabled,
				endpoint: cfg.Telemetry.OTLPEndpoint,
				interval: cfg.Telemetry.OTLPExportInterval,
				caCert:   cfg.Telemetry.OTLPCACertFile,
			}

			require.Equal(t, tc.expected, got)
			require.Nil(t, cfg.Telemetry.OTLPExportIntervalRaw)
		})
	}
}
