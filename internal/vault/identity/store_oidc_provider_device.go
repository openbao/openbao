// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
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

// deviceVerification lets an end-user inspect, approve, or deny a pending
// device authorization request by its user code.
// See https://www.rfc-editor.org/rfc/rfc8628#section-3.3
func (i *IdentityStore) deviceVerification(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	ns, err := namespace.FromContext(ctx)
	if err != nil {
		return authResponse("", "", ErrAuthServerError, err.Error(), "")
	}

	userCode := normalizeUserCode(d.Get("user_code").(string))
	if userCode == "" {
		return authResponse("", "", ErrAuthInvalidUserCode, "user_code is invalid or expired", "")
	}

	entryRaw, ok, err := i.oidcDeviceCodeCache.Get(ns, userCodeKeyPrefix+userCode)
	if err != nil {
		return authResponse("", "", ErrAuthServerError, err.Error(), "")
	}
	if !ok {
		return authResponse("", "", ErrAuthInvalidUserCode, "user_code is invalid or expired", "")
	}
	entry, ok := entryRaw.(*deviceCodeCacheEntry)
	if !ok {
		return authResponse("", "", ErrAuthServerError, "invalid device code cache entry", "")
	}

	// The user code must have been issued by the provider of this request
	name := d.Get("name").(string)
	if entry.provider != name {
		return authResponse("", "", ErrAuthInvalidUserCode, "user_code is invalid or expired", "")
	}

	entry.mu.Lock()
	defer entry.mu.Unlock()

	if entry.status != deviceCodePending || time.Now().After(entry.expiresAt) {
		return authResponse("", "", ErrAuthInvalidUserCode, "user_code is invalid or expired", "")
	}

	provider, err := i.getOIDCProvider(ctx, req.Storage, name)
	if err != nil {
		return authResponse("", "", ErrAuthServerError, err.Error(), "")
	}
	if provider == nil {
		return authResponse("", "", ErrAuthInvalidRequest, "provider not found", "")
	}

	// Re-validate the client as its configuration may have changed since
	// the device authorization request was made.
	client, err := i.clientByID(ctx, req.Storage, entry.clientID)
	if err != nil {
		return authResponse("", "", ErrAuthServerError, err.Error(), "")
	}
	if client == nil {
		return authResponse("", "", ErrAuthInvalidClientID, "client with client_id not found", "")
	}
	if !provider.allowedClientID(client.ClientID) {
		return authResponse("", "", ErrAuthUnauthorizedClient, "client is not authorized to use the provider", "")
	}
	if !client.isFlowAllowed(DeviceCode) {
		return authResponse("", "", ErrAuthUnauthorizedClient, "client is not authorized to use the device authorization grant", "")
	}

	// Validate that there is an identity entity associated with the request
	if req.EntityID == "" {
		return authResponse("", "", ErrAuthAccessDenied, "identity entity must be associated with the request", "")
	}
	entity, err := i.MemDBEntityByID(ctx, req.EntityID, false)
	if err != nil {
		return authResponse("", "", ErrAuthServerError, err.Error(), "")
	}
	if entity == nil {
		return authResponse("", "", ErrAuthAccessDenied, "identity entity associated with the request not found", "")
	}

	// Validate that the entity is a member of the client's assignments
	isMember, err := i.entityHasAssignment(ctx, req.Storage, entity, client.Assignments)
	if err != nil {
		return authResponse("", "", ErrAuthServerError, err.Error(), "")
	}
	if !isMember {
		return authResponse("", "", ErrAuthAccessDenied, "identity entity not authorized by client assignment", "")
	}

	approveRaw, decided := d.GetOk("approve")
	switch {
	case !decided:
		// Return the details of the request for the end-user to review
	case approveRaw.(bool):
		entry.status = deviceCodeApproved
		entry.entityID = entity.GetID()
	default:
		entry.status = deviceCodeDenied
	}

	status := "pending"
	switch entry.status {
	case deviceCodeApproved:
		status = "approved"
	case deviceCodeDenied:
		status = "denied"
	}

	body, err := json.Marshal(map[string]any{
		"client_name": client.Name,
		"client_id":   client.ClientID,
		"scopes":      append([]string{openIDScope}, entry.scopes...),
		"user_code":   formatUserCode(entry.userCode),
		"expires_in":  int64(time.Until(entry.expiresAt).Seconds()),
		"status":      status,
	})
	if err != nil {
		return nil, err
	}

	return &logical.Response{
		Data: map[string]any{
			logical.HTTPStatusCode:  http.StatusOK,
			logical.HTTPRawBody:     body,
			logical.HTTPContentType: "application/json",
		},
	}, nil
}

// deviceCodeFlow implements the token request of the device authorization grant.
// See https://www.rfc-editor.org/rfc/rfc8628#section-3.4
func (i *IdentityStore) deviceCodeFlow(ctx context.Context, req *logical.Request, d *framework.FieldData, ns *namespace.Namespace, name string, client *Client, key *NamedKey, provider *provider) (*logical.Response, error) {
	deviceCode := d.Get("device_code").(string)
	if deviceCode == "" {
		return tokenResponse(nil, ErrTokenInvalidRequest, "device_code parameter is required")
	}

	entryRaw, ok, err := i.oidcDeviceCodeCache.Get(ns, deviceCodeKeyPrefix+deviceCode)
	if err != nil {
		return tokenResponse(nil, ErrTokenServerError, err.Error())
	}
	if !ok {
		return tokenResponse(nil, ErrTokenInvalidGrant, "device code is invalid or expired")
	}
	entry, ok := entryRaw.(*deviceCodeCacheEntry)
	if !ok {
		return tokenResponse(nil, ErrTokenServerError, "invalid device code cache entry")
	}

	// Ensure the device code was issued to the authenticated client by the provider
	if entry.clientID != client.ClientID {
		return tokenResponse(nil, ErrTokenInvalidGrant, "device code was not issued to the client")
	}
	if entry.provider != name {
		return tokenResponse(nil, ErrTokenInvalidGrant, "device code was not issued by the provider")
	}

	entry.mu.Lock()
	defer entry.mu.Unlock()

	now := time.Now()
	if now.After(entry.expiresAt) {
		i.deleteDeviceCodeEntry(ns, entry)
		return tokenResponse(nil, ErrTokenExpiredToken, "device code has expired")
	}

	switch entry.status {
	case deviceCodePending:
		// Clients polling too fast must add 5 seconds to their interval.
		// See https://www.rfc-editor.org/rfc/rfc8628#section-3.5
		tooFast := !entry.lastPolledAt.IsZero() && now.Sub(entry.lastPolledAt) < entry.interval
		entry.lastPolledAt = now
		if tooFast {
			entry.interval += devicePollInterval
			return tokenResponse(nil, ErrTokenSlowDown, "polling too frequently, increase the interval by 5 seconds")
		}
		return tokenResponse(nil, ErrTokenAuthorizationPending, "the authorization request is still pending")
	case deviceCodeDenied:
		i.deleteDeviceCodeEntry(ns, entry)
		return tokenResponse(nil, ErrTokenAccessDenied, "the authorization request was denied")
	case deviceCodeApproved:
		// The device code is single use
		entry.status = deviceCodeConsumed
		i.deleteDeviceCodeEntry(ns, entry)
	default:
		return tokenResponse(nil, ErrTokenInvalidGrant, "device code is invalid or expired")
	}

	entity, errCode, errDesc := i.assignedEntityForTokenRequest(ctx, req.Storage, entry.entityID, client)
	if errCode != "" {
		return tokenResponse(nil, errCode, errDesc)
	}

	return i.issueEndUserTokens(ctx, req, ns, name, client, key, provider, entity, endUserTokenParams{
		grantType: DeviceCode,
		scopes:    entry.scopes,
	})
}

func (i *IdentityStore) deleteDeviceCodeEntry(ns *namespace.Namespace, entry *deviceCodeCacheEntry) {
	_ = i.oidcDeviceCodeCache.Delete(ns, deviceCodeKeyPrefix+entry.deviceCode)
	_ = i.oidcDeviceCodeCache.Delete(ns, userCodeKeyPrefix+entry.userCode)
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
