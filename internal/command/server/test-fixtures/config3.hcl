# Copyright (c) HashiCorp, Inc.
# SPDX-License-Identifier: MPL-2.0

disable_cache = true
log_requests_level = "Basic"

ui = true

api_addr = "top_level_api_addr"
cluster_addr = "top_level_cluster_addr"

listener "tcp" {
  address = "127.0.0.1:443"
}

storage "raft" {
  advertise_addr = "foo"
  max_entry_size = 1000
}

ha_storage "raft" {
  bar = "baz"
  advertise_addr = "snafu"
  disable_clustering = "true"
  max_entry_size = 1000
}

service_registration "kubernetes" {
  pod_name = "pod_1"
}

telemetry {
  statsd_address = "bar"
  circonus_api_token = "baz"
  metrics_prefix = "pfx"
  usage_gauge_period = "5m"
  maximum_gauge_cardinality = 100
}

seal "awskms" {
  region     = "us-east-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

max_lease_ttl = "30d"
default_lease_ttl = "365d"
cluster_name = "testcluster"
pid_file = "./pidfile"
raw_storage_endpoint = true
disable_sealwrap = true
