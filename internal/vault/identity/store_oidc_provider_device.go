// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/go-secure-stdlib/base62"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
)

// pathOIDCDeviceAuthorization implements the device authorization endpoint.
// See https://www.rfc-editor.org/rfc/rfc8628#section-3.1
func (i *IdentityStore) pathOIDCDeviceAuthorization(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return tokenResponse(nil, ErrTokenServerError, err.Error())
	}

	// Get the OIDC provider
	name := d.Get("name").(string)
	provider, err := i.getOIDCProvider(ctx, req.Storage, name)
	if err != nil {
		return tokenResponse(nil, ErrTokenServerError, err.Error())
	}
	if provider == nil {
		return tokenResponse(nil, ErrTokenInvalidRequest, "provider not found")
	}

	// Authenticate the client. Errors are returned as specified for the token
	// endpoint, see https://www.rfc-editor.org/rfc/rfc8628#section-3.2
	client, errCode, errDesc := i.authenticateClient(ctx, req, d, provider)
	if errCode != "" {
		return tokenResponse(nil, errCode, errDesc)
	}
	if !client.isFlowAllowed(DeviceCode) {
		return tokenResponse(nil, ErrAuthUnauthorizedClient, "client is not authorized to use the device authorization grant")
	}

	scopes := validateScopes(d, provider)
	if scopes == nil {
		return tokenResponse(nil, ErrTokenInvalidRequest,
			fmt.Sprintf("scope parameter must contain the %q value", openIDScope))
	}

	deviceCode, err := base62.Random(deviceCodeLength)
	if err != nil {
		return tokenResponse(nil, ErrTokenServerError, err.Error())
	}

	entry := &deviceCodeCacheEntry{
		provider:   name,
		clientID:   client.ClientID,
		deviceCode: deviceCode,
		scopes:     scopes,
		expiresAt:  time.Now().Add(deviceCodeLifetime),
		status:     deviceCodePending,
		interval:   devicePollInterval,
	}

	// Generate a user code that isn't in use already
	for attempt := 0; ; attempt++ {
		if attempt >= 5 {
			return tokenResponse(nil, ErrTokenServerError, "failed to generate a unique user code")
		}
		userCode, err := generateUserCode()
		if err != nil {
			return tokenResponse(nil, ErrTokenServerError, err.Error())
		}
		_, exists, err := i.oidcDeviceCodeCache.Get(ns, userCodeKeyPrefix+userCode)
		if err != nil {
			return tokenResponse(nil, ErrTokenServerError, err.Error())
		}
		if !exists {
			entry.userCode = userCode
			break
		}
	}

	if err := i.oidcDeviceCodeCache.Set(ns, deviceCodeKeyPrefix+deviceCode, entry); err != nil {
		return tokenResponse(nil, ErrTokenServerError, err.Error())
	}
	if err := i.oidcDeviceCodeCache.Set(ns, userCodeKeyPrefix+entry.userCode, entry); err != nil {
		return tokenResponse(nil, ErrTokenServerError, err.Error())
	}

	verificationURI := strings.Replace(provider.effectiveIssuer, "/v1/", "/ui/vault/", 1) + "/device"
	displayUserCode := formatUserCode(entry.userCode)

	return tokenResponse(map[string]any{
		"device_code":               deviceCode,
		"user_code":                 displayUserCode,
		"verification_uri":          verificationURI,
		"verification_uri_complete": verificationURI + "?user_code=" + url.QueryEscape(displayUserCode),
		"expires_in":                int64(deviceCodeLifetime.Seconds()),
		"interval":                  int64(devicePollInterval.Seconds()),
	}, "", "")
}

// generateUserCode returns a random user code of userCodeLength characters
// from userCodeCharset.
func generateUserCode() (string, error) {
	max := big.NewInt(int64(len(userCodeCharset)))
	var sb strings.Builder
	sb.Grow(userCodeLength)
	for range userCodeLength {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		sb.WriteByte(userCodeCharset[n.Int64()])
	}
	return sb.String(), nil
}

// normalizeUserCode upper-cases a user code and strips characters that aren't
// part of userCodeCharset, such as dashes.
func normalizeUserCode(code string) string {
	var sb strings.Builder
	for _, r := range strings.ToUpper(code) {
		if strings.ContainsRune(userCodeCharset, r) {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// formatUserCode formats a normalized user code for display, like BCDF-GHJK.
func formatUserCode(code string) string {
	if len(code) <= 4 {
		return code
	}
	return code[:len(code)/2] + "-" + code[len(code)/2:]
}
