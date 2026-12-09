telemetry {
  otel_enabled         = true
  otlp_endpoint        = "https://localhost:4317"
  otlp_protocol        = "grpc"
  otlp_export_interval = "30s"
  otlp_ca_cert_file    = "/test/ca.pem"
}