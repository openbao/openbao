// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func setupCoreMetrics(t *testing.T) (*coreMetrics, *sdkmetric.ManualReader) {
	t.Helper()

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() {
		require.NoError(t, provider.Shutdown(context.Background()))
	})

	metrics, err := newCoreMetrics(provider)
	require.NoError(t, err)
	require.NotNil(t, metrics)

	return metrics, reader
}

func collectCoreMetric(t *testing.T, reader *sdkmetric.ManualReader, name string) metricdata.Metrics {
	t.Helper()

	var collected metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &collected))

	for _, scope := range collected.ScopeMetrics {
		if scope.Scope.Name != otelMeterName {
			continue
		}

		for _, metric := range scope.Metrics {
			if metric.Name == name {
				return metric
			}
		}
	}

	t.Fatalf("metric %q was not collected in scope %q", name, otelMeterName)
	return metricdata.Metrics{}
}

func TestOTelCoreMetrics_RequestDuration(t *testing.T) {
	t.Parallel()

	metrics, reader := setupCoreMetrics(t)
	start := time.Now().Add(-500 * time.Millisecond)

	minDuration := time.Since(start).Seconds()
	metrics.recordRequestDuration(t.Context(), start)
	maxDuration := time.Since(start).Seconds()

	got := collectCoreMetric(t, reader, "openbao.core.request.duration")

	histogram, ok := got.Data.(metricdata.Histogram[float64])
	require.True(t, ok, "expected float64 histogram, got %T", got.Data)
	require.Len(t, histogram.DataPoints, 1)

	point := histogram.DataPoints[0]
	require.Equal(t, uint64(1), point.Count)
	require.Equal(t, requestDurationBuckets, point.Bounds)
	require.GreaterOrEqual(t, point.Sum, minDuration)
	require.LessOrEqual(t, point.Sum, maxDuration)
}

func TestOTelCoreMetrics_Disabled(t *testing.T) {
	t.Parallel()

	metrics, err := newCoreMetrics(nil)
	require.NoError(t, err)
	require.Nil(t, metrics)

	require.NotPanics(t, func() {
		metrics.recordRequestDuration(t.Context(), time.Now())
	})
}
