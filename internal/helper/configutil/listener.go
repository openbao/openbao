// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package configutil

import (
	"errors"
	"fmt"
	"maps"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/go-multierror"
	"github.com/hashicorp/go-secure-stdlib/parseutil"
	"github.com/hashicorp/go-secure-stdlib/tlsutil"
	"github.com/hashicorp/go-sockaddr"
	"github.com/hashicorp/go-sockaddr/template"
	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
)

type ListenerTelemetry struct {
	UnusedKeys                      UnusedKeyMap `hcl:",unusedKeyPositions"`
	UnauthenticatedMetricsAccess    bool         `hcl:"-"`
	UnauthenticatedMetricsAccessRaw any          `hcl:"unauthenticated_metrics_access,alias:UnauthenticatedMetricsAccess"`
	DisallowMetrics                 bool         `hcl:"-"`
	DisallowMetricsRaw              any          `hcl:"disallow_metrics,alias:DisallowMetrics"`
	MetricsOnly                     bool         `hcl:"-"`
	MetricsOnlyRaw                  any          `hcl:"metrics_only,alias:MetricsOnly"`
	MetricsPath                     string       `hcl:"metrics_path,alias:MetricsPath"`
}

type ListenerProfiling struct {
	UnusedKeys                    UnusedKeyMap `hcl:",unusedKeyPositions"`
	UnauthenticatedPProfAccess    bool         `hcl:"-"`
	UnauthenticatedPProfAccessRaw any          `hcl:"unauthenticated_pprof_access,alias:UnauthenticatedPProfAccessRaw"`
}

type ListenerInFlightRequestLogging struct {
	UnusedKeys                       UnusedKeyMap `hcl:",unusedKeyPositions"`
	UnauthenticatedInFlightAccess    bool         `hcl:"-"`
	UnauthenticatedInFlightAccessRaw any          `hcl:"unauthenticated_in_flight_requests_access,alias:unauthenticatedInFlightAccessRaw"`
}

// Listener is the listener configuration for the server.
type Listener struct {
	UnusedKeys UnusedKeyMap `hcl:",unusedKeyPositions"`
	RawConfig  map[string]any

	Type       string
	Purpose    []string `hcl:"-"`
	PurposeRaw any      `hcl:"purpose"`
	Role       string   `hcl:"role"`

	Address                  string        `hcl:"address"`
	ClusterAddress           string        `hcl:"cluster_address"`
	MaxRequestSize           int64         `hcl:"-"`
	MaxRequestSizeRaw        any           `hcl:"max_request_size"`
	MaxRequestJsonMemory     int64         `hcl:"-"`
	MaxRequestJsonMemoryRaw  any           `hcl:"max_request_json_memory"`
	MaxRequestJsonStrings    int64         `hcl:"-"`
	MaxRequestJsonStringsRaw any           `hcl:"max_request_json_strings"`
	MaxRequestDuration       time.Duration `hcl:"-"`
	MaxRequestDurationRaw    any           `hcl:"max_request_duration"`
	RequireRequestHeader     bool          `hcl:"-"`
	RequireRequestHeaderRaw  any           `hcl:"require_request_header"`

	ConsistencyFallbackBehavior     string        `hcl:"consistency_fallback_behavior"`
	ConsistencyMissingHeaderForward bool          `hcl:"consistency_missing_header_forward"`
	ConsistencyMaxIndexWait         time.Duration `hcl:"-"`
	ConsistencyMaxIndexWaitRaw      any           `hcl:"consistency_max_index_wait"`

	TLSDisable                       bool          `hcl:"-"`
	TLSDisableRaw                    any           `hcl:"tls_disable"`
	TLSCertGetter                    any           `hcl:"-"`
	TLSCertFile                      string        `hcl:"tls_cert_file"`
	TLSKeyFile                       string        `hcl:"tls_key_file"`
	TLSMinVersion                    string        `hcl:"tls_min_version"`
	TLSMaxVersion                    string        `hcl:"tls_max_version"`
	TLSCipherSuites                  []uint16      `hcl:"-"`
	TLSCipherSuitesRaw               string        `hcl:"tls_cipher_suites"`
	TLSKeyExchangePreferences        []string      `hcl:"tls_key_exchange_preferences"`
	TLSRequireAndVerifyClientCert    bool          `hcl:"-"`
	TLSRequireAndVerifyClientCertRaw any           `hcl:"tls_require_and_verify_client_cert"`
	TLSClientCAFile                  string        `hcl:"tls_client_ca_file"`
	TLSDisableClientCerts            bool          `hcl:"-"`
	TLSDisableClientCertsRaw         any           `hcl:"tls_disable_client_certs"`
	TLSAutoReload                    bool          `hcl:"-"`
	TLSAutoReloadRaw                 any           `hcl:"tls_auto_reload"`
	TLSAutoReloadInterval            time.Duration `hcl:"-"`
	TLSAutoReloadIntervalRaw         any           `hcl:"tls_auto_reload_interval"`

	TLSACMECachePath               string   `hcl:"tls_acme_cache_path"`
	TLSACMECADirectory             string   `hcl:"tls_acme_ca_directory"`
	TLSACMETestCADirectory         string   `hcl:"tls_acme_test_ca_directory"`
	TLSACMECARoot                  string   `hcl:"tls_acme_ca_root"`
	TLSACMEEABKeyId                string   `hcl:"tls_acme_eab_key_id"`
	TLSACMEEABMacKey               string   `hcl:"tls_acme_eab_mac_key"`
	TLSACMEKeyType                 string   `hcl:"tls_acme_key_type"`
	TLSACMEEmail                   string   `hcl:"tls_acme_email"`
	TLSACMEDomains                 []string `hcl:"tls_acme_domains"`
	TLSACMEDisableHttpChallenge    bool     `hcl:"-"`
	TLSACMEDisableHttpChallengeRaw any      `hcl:"tls_acme_disable_http_challenge"`
	TLSACMEDisableAlpnChallenge    bool     `hcl:"-"`
	TLSACMEDisableAlpnChallengeRaw any      `hcl:"tls_acme_disable_alpn_challenge"`
	TLSACMEHttpChallengePort       int      `hcl:"tls_acme_http_challenge_port"`
	TLSACMEAlpnChallengePort       int      `hcl:"tls_acme_alpn_challenge_port"`
	TLSACMEChallengeHost           string   `hcl:"tls_acme_challenge_host"`

	HTTPReadTimeout          time.Duration `hcl:"-"`
	HTTPReadTimeoutRaw       any           `hcl:"http_read_timeout"`
	HTTPReadHeaderTimeout    time.Duration `hcl:"-"`
	HTTPReadHeaderTimeoutRaw any           `hcl:"http_read_header_timeout"`
	HTTPWriteTimeout         time.Duration `hcl:"-"`
	HTTPWriteTimeoutRaw      any           `hcl:"http_write_timeout"`
	HTTPIdleTimeout          time.Duration `hcl:"-"`
	HTTPIdleTimeoutRaw       any           `hcl:"http_idle_timeout"`

	ProxyProtocolBehavior           string                        `hcl:"proxy_protocol_behavior"`
	ProxyProtocolAuthorizedAddrs    []*sockaddr.SockAddrMarshaler `hcl:"-"`
	ProxyProtocolAuthorizedAddrsRaw any                           `hcl:"proxy_protocol_authorized_addrs,alias:ProxyProtocolAuthorizedAddrs"`

	XForwardedForAuthorizedAddrs        []*sockaddr.SockAddrMarshaler `hcl:"-"`
	XForwardedForAuthorizedAddrsRaw     any                           `hcl:"x_forwarded_for_authorized_addrs,alias:XForwardedForAuthorizedAddrs"`
	XForwardedForHopSkips               int64                         `hcl:"-"`
	XForwardedForHopSkipsRaw            any                           `hcl:"x_forwarded_for_hop_skips,alias:XForwardedForHopSkips"`
	XForwardedForRejectNotPresent       bool                          `hcl:"-"`
	XForwardedForRejectNotPresentRaw    any                           `hcl:"x_forwarded_for_reject_not_present,alias:XForwardedForRejectNotPresent"`
	XForwardedForRejectNotAuthorized    bool                          `hcl:"-"`
	XForwardedForRejectNotAuthorizedRaw any                           `hcl:"x_forwarded_for_reject_not_authorized,alias:XForwardedForRejectNotAuthorized"`

	// This is different from upstream by using array of strings to allow easier ordering of processing.
	// Internally all certs are passed as headers that are base64 encoded DER.
	// Available decoders: PEM, URL, RFC9440
	XForwardedForClientCertHeader              string   `hcl:"x_forwarded_for_client_cert_header,alias:XForwardedForClientCertHeader"`
	XForwardedForClientCertDecoders            []string `hcl:"x_forwarded_for_client_cert_decoders,alias:XForwardedForClientCertificateProcessing"`
	XForwardedForClientCertKeepNotForwarded    bool     `hcl:"-"`
	XForwardedForClientCertKeepNotForwardedRaw any      `hcl:"x_forwarded_for_client_cert_keep_not_forwarded,alias:XForwardedForClientCertKeepNotForwarded"`
	XForwardedForClientCertKeepUnauthorized    bool     `hcl:"-"`
	XForwardedForClientCertKeepUnauthorizedRaw any      `hcl:"x_forwarded_for_client_cert_keep_unauthorized,alias:XForwardedForClientCertKeepUnauthorized"`

	SocketMode  string `hcl:"socket_mode"`
	SocketUser  string `hcl:"socket_user"`
	SocketGroup string `hcl:"socket_group"`

	AgentAPI *AgentAPI `hcl:"agent_api"`

	ProxyAPI *ProxyAPI `hcl:"proxy_api"`

	Telemetry              ListenerTelemetry              `hcl:"telemetry"`
	Profiling              ListenerProfiling              `hcl:"profiling"`
	InFlightRequestLogging ListenerInFlightRequestLogging `hcl:"inflight_requests_logging"`

	// RandomPort is used only for some testing purposes
	RandomPort bool `hcl:"-"`

	CorsEnabledRaw          any      `hcl:"cors_enabled"`
	CorsEnabled             bool     `hcl:"-"`
	CorsAllowedOrigins      []string `hcl:"cors_allowed_origins"`
	CorsAllowedHeaders      []string `hcl:"-"`
	CorsAllowedHeadersRaw   []string `hcl:"cors_allowed_headers,alias:cors_allowed_headers"`
	CorsAllowCredentialsRaw any      `hcl:"cors_allow_credentials,alias:cors_allow_credentials"`
	CorsAllowCredentials    bool     `hcl:"-"`

	// Custom Http response headers
	CustomResponseHeaders    map[string]map[string]string `hcl:"-"`
	CustomResponseHeadersRaw any                          `hcl:"custom_response_headers"`

	// Whether to enable handling the unauthenticated rekey endpoints
	// (via /sys/rekey/* and /sys/rekey-recovery-key/*) on this particular
	// listener.
	//
	// This defaults to true, i.e., requests are not served; in the future
	// to enable handling the unauthenticated rekey endpoints the
	// `disable_unauthed_rekey_endpoints` value has to be set to false.
	DisableUnauthedRekeyEndpoints    *bool `hcl:"-"`
	DisableUnauthedRekeyEndpointsRaw any   `hcl:"disable_unauthed_rekey_endpoints"`

	// Whether to enable handling the unauthenticated generate-root endpoints
	// (via /sys/generate-root/*) on this particular listener.
	//
	// This defaults to true, i.e., requests are not served; to enable handling
	// the unauthenticated generate-root endpoints the
	// `disable_unauthed_generate_root_endpoints` value has to be set to false.
	DisableUnauthedGenerateRootEndpoints    *bool `hcl:"-"`
	DisableUnauthedGenerateRootEndpointsRaw any   `hcl:"disable_unauthed_generate_root_endpoints"`

	// Settings for listeners of type "kmip", which serve KMIP 1.0-1.4
	// (TTLV over mutual TLS) backed by a Transit mount.
	KMIPTransitMount string `hcl:"kmip_transit_mount"`
	KMIPAuthMount    string `hcl:"kmip_auth_mount"`
	KMIPAuthRole     string `hcl:"kmip_auth_role"`
	KMIPNamespace    string `hcl:"kmip_namespace"`
}

// AgentAPI allows users to select which parts of the Agent API they want enabled.
type AgentAPI struct {
	EnableQuit bool `hcl:"enable_quit"`
}

// ProxyAPI allows users to select which parts of the Vault Proxy API they want enabled.
type ProxyAPI struct {
	EnableQuit bool `hcl:"enable_quit"`
}

func (l *Listener) GoString() string {
	return fmt.Sprintf("*%#v", *l)
}

func (l *Listener) Validate(path string) []ConfigError {
	results := append(ValidateUnusedFields(l.UnusedKeys, path), ValidateUnusedFields(l.Telemetry.UnusedKeys, path)...)
	return append(results, ValidateUnusedFields(l.Profiling.UnusedKeys, path)...)
}

func (l *Listener) Sanitized() map[string]any {
	if l == nil {
		return nil
	}

	var cleanCfg map[string]any
	if l.RawConfig != nil {
		cleanCfg = make(map[string]any, len(l.RawConfig))
		maps.Copy(cleanCfg, l.RawConfig)
		delete(cleanCfg, "tls_acme_eab_mac_key")
	}

	sanitizedListener := map[string]any{
		"type":   l.Type,
		"config": cleanCfg,
	}
	return sanitizedListener
}

func ParseListeners(result *SharedConfig, list *ast.ObjectList) error {
	var err error
	result.Listeners = make([]*Listener, 0, len(list.Items))
	for i, item := range list.Items {
		var l Listener
		if err := hcl.DecodeObject(&l, item.Val); err != nil {
			return multierror.Prefix(err, fmt.Sprintf("listeners.%d:", i))
		}
		if rendered, err := ParseSingleIPTemplate(l.Address); err != nil {
			return multierror.Prefix(err, fmt.Sprintf("listeners.%d:", i))
		} else {
			l.Address = rendered
		}
		if rendered, err := ParseSingleIPTemplate(l.ClusterAddress); err != nil {
			return multierror.Prefix(err, fmt.Sprintf("listeners.%d:", i))
		} else {
			l.ClusterAddress = rendered
		}
		if rendered, err := ParseSingleIPTemplate(l.TLSACMEChallengeHost); err != nil {
			return multierror.Prefix(err, fmt.Sprintf("listeners.%d:", i))
		} else {
			l.TLSACMEChallengeHost = rendered
		}

		// Hacky way, for now, to get the values we want for sanitizing
		var m map[string]any
		if err := hcl.DecodeObject(&m, item.Val); err != nil {
			return multierror.Prefix(err, fmt.Sprintf("listeners.%d:", i))
		}
		l.RawConfig = m

		// Base values
		{
			switch {
			case l.Type != "":
			case len(item.Keys) == 1:
				l.Type = strings.ToLower(item.Keys[0].Token.Value().(string))
			default:
				return multierror.Prefix(errors.New("listener type must be specified"), fmt.Sprintf("listeners.%d:", i))
			}

			l.Type = strings.ToLower(l.Type)
			switch l.Type {
			case "tcp", "kmip", "unix":
				result.found(l.Type, l.Type)
			default:
				return multierror.Prefix(fmt.Errorf("unsupported listener type %q", l.Type), fmt.Sprintf("listeners.%d:", i))
			}

			if l.PurposeRaw != nil {
				if l.Purpose, err = parseutil.ParseCommaStringSlice(l.PurposeRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("unable to parse 'purpose' in listener type %q: %w", l.Type, err), fmt.Sprintf("listeners.%d:", i))
				}
				for i, v := range l.Purpose {
					l.Purpose[i] = strings.ToLower(v)
				}

				l.PurposeRaw = nil
			}

			switch l.Role {
			case "default", "metrics_only", "":
				result.found(l.Type, l.Type)
			default:
				return multierror.Prefix(fmt.Errorf("unsupported listener role %q", l.Role), fmt.Sprintf("listeners.%d:", i))
			}
		}

		// Request Parameters
		{
			if l.MaxRequestSizeRaw != nil {
				if l.MaxRequestSize, err = parseutil.ParseInt(l.MaxRequestSizeRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing max_request_size: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.MaxRequestSizeRaw = nil
			}

			if l.MaxRequestDurationRaw != nil {
				if l.MaxRequestDuration, err = parseutil.ParseDurationSecond(l.MaxRequestDurationRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing max_request_duration: %w", err), fmt.Sprintf("listeners.%d", i))
				}
				if l.MaxRequestDuration < 0 {
					return multierror.Prefix(errors.New("max_request_duration cannot be negative"), fmt.Sprintf("listeners.%d", i))
				}

				l.MaxRequestDurationRaw = nil
			}

			if l.RequireRequestHeaderRaw != nil {
				if l.RequireRequestHeader, err = parseutil.ParseBool(l.RequireRequestHeaderRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for require_request_header: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.RequireRequestHeaderRaw = nil
			}

			if l.MaxRequestJsonMemoryRaw != nil {
				if l.MaxRequestJsonMemory, err = parseutil.ParseInt(l.MaxRequestJsonMemoryRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing max_request_json_memory: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.MaxRequestJsonMemoryRaw = nil
			}

			if l.MaxRequestJsonStringsRaw != nil {
				if l.MaxRequestJsonStrings, err = parseutil.ParseInt(l.MaxRequestJsonStringsRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing max_request_json_strings: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.MaxRequestJsonStringsRaw = nil
			}

			if l.ConsistencyMaxIndexWaitRaw != nil {
				if l.ConsistencyMaxIndexWait, err = parseutil.ParseDurationSecond(l.ConsistencyMaxIndexWaitRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing consistency_max_index_wait: %w", err), fmt.Sprintf("listeners.%d", i))
				}
				if l.ConsistencyMaxIndexWait < 0 {
					return multierror.Prefix(errors.New("consistency_max_index_wait cannot be negative"), fmt.Sprintf("listeners.%d", i))
				}

				l.ConsistencyMaxIndexWaitRaw = nil
			}

		}

		// TLS Parameters
		{
			if l.TLSDisableRaw != nil {
				if l.TLSDisable, err = parseutil.ParseBool(l.TLSDisableRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for tls_disable: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.TLSDisableRaw = nil
			}

			if l.TLSCipherSuitesRaw != "" {
				if l.TLSCipherSuites, err = tlsutil.ParseCiphers(l.TLSCipherSuitesRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for tls_cipher_suites: %w", err), fmt.Sprintf("listeners.%d", i))
				}
			}

			if l.TLSRequireAndVerifyClientCertRaw != nil {
				if l.TLSRequireAndVerifyClientCert, err = parseutil.ParseBool(l.TLSRequireAndVerifyClientCertRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for tls_require_and_verify_client_cert: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.TLSRequireAndVerifyClientCertRaw = nil
			}

			if l.TLSDisableClientCertsRaw != nil {
				if l.TLSDisableClientCerts, err = parseutil.ParseBool(l.TLSDisableClientCertsRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for tls_disable_client_certs: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.TLSDisableClientCertsRaw = nil
			}

			if l.TLSAutoReloadRaw != nil {
				if l.TLSAutoReload, err = parseutil.ParseBool(l.TLSAutoReloadRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for tls_auto_reload: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.TLSAutoReloadRaw = nil
			}

			if l.TLSAutoReloadIntervalRaw != nil {
				if l.TLSAutoReloadInterval, err = parseutil.ParseDurationSecond(l.TLSAutoReloadIntervalRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing tls_auto_reload_interval: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				if l.TLSAutoReloadInterval < 5*time.Second {
					return multierror.Prefix(fmt.Errorf("tls_auto_reload_interval must be at least 5s"), fmt.Sprintf("listeners.%d", i))
				}

				l.TLSAutoReloadIntervalRaw = nil
			} else if l.TLSAutoReload {
				l.TLSAutoReloadInterval = 30 * time.Second
			}

			if l.TLSAutoReload && l.TLSCertFile == "" {
				return multierror.Prefix(fmt.Errorf("tls_auto_reload requires tls_cert_file"), fmt.Sprintf("listeners.%d", i))
			}
		}

		// HTTP timeouts
		{
			if l.HTTPReadTimeoutRaw != nil {
				if l.HTTPReadTimeout, err = parseutil.ParseDurationSecond(l.HTTPReadTimeoutRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing http_read_timeout: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.HTTPReadTimeoutRaw = nil
			}

			if l.HTTPReadHeaderTimeoutRaw != nil {
				if l.HTTPReadHeaderTimeout, err = parseutil.ParseDurationSecond(l.HTTPReadHeaderTimeoutRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing http_read_header_timeout: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.HTTPReadHeaderTimeoutRaw = nil
			}

			if l.HTTPWriteTimeoutRaw != nil {
				if l.HTTPWriteTimeout, err = parseutil.ParseDurationSecond(l.HTTPWriteTimeoutRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing http_write_timeout: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.HTTPWriteTimeoutRaw = nil
			}

			if l.HTTPIdleTimeoutRaw != nil {
				if l.HTTPIdleTimeout, err = parseutil.ParseDurationSecond(l.HTTPIdleTimeoutRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing http_idle_timeout: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.HTTPIdleTimeoutRaw = nil
			}
		}

		// Proxy Protocol config
		{
			if l.ProxyProtocolAuthorizedAddrsRaw != nil {
				if l.ProxyProtocolAuthorizedAddrs, err = parseutil.ParseAddrs(l.ProxyProtocolAuthorizedAddrsRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing proxy_protocol_authorized_addrs: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				switch l.ProxyProtocolBehavior {
				case "allow_authorized", "deny_authorized":
					if len(l.ProxyProtocolAuthorizedAddrs) == 0 {
						return multierror.Prefix(errors.New("proxy_protocol_behavior set to allow or deny only authorized addresses but no proxy_protocol_authorized_addrs value"), fmt.Sprintf("listeners.%d", i))
					}
				}

				l.ProxyProtocolAuthorizedAddrsRaw = nil
			}
		}

		// X-Forwarded-For config
		{
			if l.XForwardedForAuthorizedAddrsRaw != nil {
				if l.XForwardedForAuthorizedAddrs, err = parseutil.ParseAddrs(l.XForwardedForAuthorizedAddrsRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing x_forwarded_for_authorized_addrs: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.XForwardedForAuthorizedAddrsRaw = nil
			}

			if l.XForwardedForHopSkipsRaw != nil {
				if l.XForwardedForHopSkips, err = parseutil.ParseInt(l.XForwardedForHopSkipsRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("error parsing x_forwarded_for_hop_skips: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				if l.XForwardedForHopSkips < 0 {
					return multierror.Prefix(fmt.Errorf("x_forwarded_for_hop_skips cannot be negative but set to %d", l.XForwardedForHopSkips), fmt.Sprintf("listeners.%d", i))
				}

				l.XForwardedForHopSkipsRaw = nil
			}

			if l.XForwardedForRejectNotAuthorizedRaw != nil {
				if l.XForwardedForRejectNotAuthorized, err = parseutil.ParseBool(l.XForwardedForRejectNotAuthorizedRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for x_forwarded_for_reject_not_authorized: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.XForwardedForRejectNotAuthorizedRaw = nil
			}

			if l.XForwardedForRejectNotPresentRaw != nil {
				if l.XForwardedForRejectNotPresent, err = parseutil.ParseBool(l.XForwardedForRejectNotPresentRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for x_forwarded_for_reject_not_present: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.XForwardedForRejectNotPresentRaw = nil
			}

			if l.XForwardedForClientCertKeepNotForwardedRaw != nil {
				if l.XForwardedForClientCertKeepNotForwarded, err = parseutil.ParseBool(l.XForwardedForClientCertKeepNotForwardedRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for x_forwarded_for_client_cert_keep_not_forwarded: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.XForwardedForClientCertKeepNotForwardedRaw = nil
			}

			if l.XForwardedForClientCertKeepUnauthorizedRaw != nil {
				if l.XForwardedForClientCertKeepUnauthorized, err = parseutil.ParseBool(l.XForwardedForClientCertKeepUnauthorizedRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for x_forwarded_for_client_cert_keep_unauthorized: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.XForwardedForClientCertKeepUnauthorizedRaw = nil
			}
		}

		// Telemetry
		{
			if l.Telemetry.UnauthenticatedMetricsAccessRaw != nil {
				if l.Telemetry.UnauthenticatedMetricsAccess, err = parseutil.ParseBool(l.Telemetry.UnauthenticatedMetricsAccessRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for telemetry.unauthenticated_metrics_access: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.Telemetry.UnauthenticatedMetricsAccessRaw = nil
			}

			if l.Telemetry.DisallowMetricsRaw != nil {
				if l.Telemetry.DisallowMetrics, err = parseutil.ParseBool(l.Telemetry.DisallowMetricsRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for telemetry.disallow_metrics: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.Telemetry.DisallowMetricsRaw = nil
			}

			if l.Telemetry.MetricsOnlyRaw != nil {
				if l.Telemetry.MetricsOnly, err = parseutil.ParseBool(l.Telemetry.MetricsOnlyRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for telemetry.metrics_only: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.Telemetry.MetricsOnlyRaw = nil
			}
		}

		// Profiling
		{
			if l.Profiling.UnauthenticatedPProfAccessRaw != nil {
				if l.Profiling.UnauthenticatedPProfAccess, err = parseutil.ParseBool(l.Profiling.UnauthenticatedPProfAccessRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for profiling.unauthenticated_pprof_access: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.Profiling.UnauthenticatedPProfAccessRaw = nil
			}
		}

		// InFlight Request logging
		{
			if l.InFlightRequestLogging.UnauthenticatedInFlightAccessRaw != nil {
				if l.InFlightRequestLogging.UnauthenticatedInFlightAccess, err = parseutil.ParseBool(l.InFlightRequestLogging.UnauthenticatedInFlightAccessRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for inflight_requests_logging.unauthenticated_in_flight_requests_access: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.InFlightRequestLogging.UnauthenticatedInFlightAccessRaw = ""
			}
		}

		// CORS
		{
			if l.CorsEnabledRaw != nil {
				if l.CorsEnabled, err = parseutil.ParseBool(l.CorsEnabledRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for cors_enabled: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.CorsEnabledRaw = nil
			}

			if slices.Contains(l.CorsAllowedOrigins, "*") && len(l.CorsAllowedOrigins) > 1 {
				return multierror.Prefix(errors.New("cors_allowed_origins must only contain a wildcard or only non-wildcard values"), fmt.Sprintf("listeners.%d", i))
			}

			if len(l.CorsAllowedHeadersRaw) > 0 {
				for _, header := range l.CorsAllowedHeadersRaw {
					l.CorsAllowedHeaders = append(l.CorsAllowedHeaders, textproto.CanonicalMIMEHeaderKey(header))
				}
			}

			if l.CorsAllowCredentialsRaw != nil {
				if l.CorsAllowCredentials, err = parseutil.ParseBool(l.CorsAllowCredentialsRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for cors_allow_credentials: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.CorsAllowCredentialsRaw = nil
			}
		}

		// HTTP Headers
		{
			// if CustomResponseHeadersRaw is nil, we still need to set the default headers
			customHeadersMap, err := ParseCustomResponseHeaders(l.CustomResponseHeadersRaw)
			if err != nil {
				return multierror.Prefix(fmt.Errorf("failed to parse custom_response_headers: %w", err), fmt.Sprintf("listeners.%d", i))
			}
			l.CustomResponseHeaders = customHeadersMap
			l.CustomResponseHeadersRaw = nil
		}

		// ACME configuration validation
		{
			if l.TLSACMEEABKeyId != "" || l.TLSACMEEABMacKey != "" {
				if l.TLSACMEEABKeyId == "" || l.TLSACMEEABMacKey == "" {
					return multierror.Prefix(errors.New("both tls_acme_eab_key_id and tls_acme_eab_mac_key must be provided to use external account bindings"), fmt.Sprintf("listeners.%d", i))
				}
			}

			if l.TLSACMEDisableHttpChallengeRaw != nil {
				if l.TLSACMEDisableHttpChallenge, err = parseutil.ParseBool(l.TLSACMEDisableHttpChallengeRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for tls_acme_disable_http_challenge: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.TLSACMEDisableHttpChallengeRaw = nil
			}

			if l.TLSACMEDisableAlpnChallengeRaw != nil {
				if l.TLSACMEDisableAlpnChallenge, err = parseutil.ParseBool(l.TLSACMEDisableAlpnChallengeRaw); err != nil {
					return multierror.Prefix(fmt.Errorf("invalid value for tls_acme_disable_alpn_challenge: %w", err), fmt.Sprintf("listeners.%d", i))
				}

				l.TLSACMEDisableAlpnChallengeRaw = nil
			}
		}

		// Unauthed Rekey
		if l.DisableUnauthedRekeyEndpointsRaw != nil {
			value, err := parseutil.ParseBool(l.DisableUnauthedRekeyEndpointsRaw)
			if err != nil {
				return multierror.Prefix(fmt.Errorf("invalid value for disable_unauthed_rekey_endpoints: %w", err), fmt.Sprintf("listeners.%d", i))
			}

			l.DisableUnauthedRekeyEndpoints = &value
			l.DisableUnauthedRekeyEndpointsRaw = nil
		} else {
			disabled := true
			l.DisableUnauthedRekeyEndpoints = &disabled
		}

		// Unauthed Generate Root
		if l.DisableUnauthedGenerateRootEndpointsRaw != nil {
			value, err := parseutil.ParseBool(l.DisableUnauthedGenerateRootEndpointsRaw)
			if err != nil {
				return multierror.Prefix(fmt.Errorf("invalid value for disable_unauthed_generate_root_endpoints: %w", err), fmt.Sprintf("listeners.%d", i))
			}

			l.DisableUnauthedGenerateRootEndpoints = &value
			l.DisableUnauthedGenerateRootEndpointsRaw = nil
		} else {
			disabled := true
			l.DisableUnauthedGenerateRootEndpoints = &disabled
		}

		// Validate forwarded certificate decoders. This list must be kept
		// in sync with the http handler implementation.
		for _, decoder := range l.XForwardedForClientCertDecoders {
			switch decoder {
			case "RFC9440", "URL", "PEM", "Envoy":
			default:
				return multierror.Prefix(fmt.Errorf("invalid value for x_forwarded_for_client_cert_decoders: %v", decoder), fmt.Sprintf("listeners.%d", i))
			}
		}

		// KMIP Parameters validation
		{
			l.Type = strings.ToLower(l.Type)
			if l.Type == "kmip" {
				if l.TLSDisableRaw != nil {
					if disable, err := parseutil.ParseBool(l.TLSDisableRaw); err != nil || disable {
						return multierror.Prefix(errors.New("kmip listeners require TLS; tls_disable is not allowed"), fmt.Sprintf("listeners.%d:", i))
					}
				}
				if l.TLSDisableClientCertsRaw != nil {
					if disable, err := parseutil.ParseBool(l.TLSDisableClientCertsRaw); err != nil || disable {
						return multierror.Prefix(errors.New("kmip listeners authenticate with client certificates; tls_disable_client_certs is not allowed"), fmt.Sprintf("listeners.%d:", i))
					}
				}
				if l.ClusterAddress != "" {
					return multierror.Prefix(errors.New("cluster_address is not supported on kmip listeners"), fmt.Sprintf("listeners.%d:", i))
				}
			}
		}

		result.Listeners = append(result.Listeners, &l)
	}

	return nil
}

// ParseSingleIPTemplate is used as a helper function to parse out a single IP
// address from a config parameter.
// If the input doesn't appear to contain the 'template' format,
// it will return the specified input unchanged.
func ParseSingleIPTemplate(ipTmpl string) (string, error) {
	r := regexp.MustCompile("{{.*?}}")
	if !r.MatchString(ipTmpl) {
		return ipTmpl, nil
	}

	out, err := template.Parse(ipTmpl)
	if err != nil {
		return "", fmt.Errorf("unable to parse address template %q: %v", ipTmpl, err)
	}

	ips := strings.Split(out, " ")
	switch len(ips) {
	case 0:
		return "", errors.New("no addresses found, please configure one")
	case 1:
		return strings.TrimSpace(ips[0]), nil
	default:
		return "", fmt.Errorf("multiple addresses found (%q), please configure one", out)
	}
}
