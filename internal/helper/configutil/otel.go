// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package configutil

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/go-secure-stdlib/tlsutil"
	"github.com/hashicorp/go-uuid"
	"github.com/openbao/openbao/v2/internal/version"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"google.golang.org/grpc/credentials"
)

const (
	serviceName = "openbao"
)

func NewOTelResource(ctx context.Context) (*resource.Resource, error) {
	instanceID, err := uuid.GenerateUUID()
	if err != nil {
		return nil, fmt.Errorf("error generating service instance ID: %w", err)
	}

	return resource.New(
		ctx,
		resource.WithTelemetrySDK(),
		resource.WithHost(),
		resource.WithAttributes(
			semconv.ServiceName(serviceName),
			semconv.ServiceVersion(version.GetVersion().VersionNumber()),
			semconv.ServiceInstanceID(instanceID),
		),
	)
}

// NewMeterProvider creates an OTLP/gRPC metrics pipeline.
func NewMeterProvider(ctx context.Context, res *resource.Resource, endpoint string, exportInterval time.Duration, cert string) (*sdkmetric.MeterProvider, error) {
	options := []otlpmetricgrpc.Option{
		otlpmetricgrpc.WithEndpointURL(endpoint),
	}

	if cert != "" {
		tlsConfig, err := tlsutil.LoadClientTLSConfig(cert, "", "")
		if err != nil {
			return nil, fmt.Errorf("error loading OTLP CA certificate: %w", err)
		}

		options = append(options, otlpmetricgrpc.WithTLSCredentials(credentials.NewTLS(tlsConfig)))
	}

	exporter, err := otlpmetricgrpc.New(ctx, options...)
	if err != nil {
		return nil, fmt.Errorf("error creating OTLP metrics exporter: %w", err)
	}

	reader := sdkmetric.NewPeriodicReader(
		exporter,
		sdkmetric.WithInterval(exportInterval),
	)

	return sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(reader),
	), nil
}
