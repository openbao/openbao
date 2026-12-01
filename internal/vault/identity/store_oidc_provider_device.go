// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-secure-stdlib/base62"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"zgo.at/zcache/v2"
)

// DeviceAuthorizationLimits limits the pending device authorization requests.
// The endpoint doesn't require an OpenBao token, so without limits anyone
// could fill the memory of the active node. A limit of 0 disables it.
type DeviceAuthorizationLimits struct {
	MaxPendingPerClient    int
	MaxPendingPerNamespace int
}

// DefaultDeviceAuthorizationLimits returns the default limits.
func DefaultDeviceAuthorizationLimits() DeviceAuthorizationLimits {
	return DeviceAuthorizationLimits{
		MaxPendingPerClient:    1000,
		MaxPendingPerNamespace: 10000,
	}
}

// devicePendingCounter counts the device authorization requests held in
// memory per client and per namespace.
type devicePendingCounter struct {
	mu     sync.Mutex
	counts map[string]int
}

func devicePendingClientKey(namespaceID, clientID string) string {
	return namespaceID + ":client:" + clientID
}

func devicePendingNamespaceKey(namespaceID string) string {
	return namespaceID + ":namespace"
}

// initDeviceCodeCache creates the cache of pending device authorization
// requests. Entries are kept for retention and removed after expiry within
// cleanupInterval.
func (i *IdentityStore) initDeviceCodeCache(retention, cleanupInterval time.Duration) {
	i.oidcDevicePending = &devicePendingCounter{counts: make(map[string]int)}
	i.oidcDeviceCodeCache = NewOIDCCache(retention, cleanupInterval)
	i.oidcDeviceCodeCache.c.OnEvicted(func(key string, value any) {
		entry, ok := value.(*deviceCodeCacheEntry)
		// Entries are stored under both codes, so only release for the device code key
		if ok && key == "v0:"+entry.namespaceID+":"+deviceCodeKeyPrefix+entry.deviceCode {
			i.releaseDeviceCode(entry.namespaceID, entry.clientID)
		}
	})
}

// reserveDeviceCode reserves a slot for a new device authorization request of
// the client. It returns false if a limit is reached.
func (i *IdentityStore) reserveDeviceCode(namespaceID, clientID string) bool {
	limits := i.DeviceAuthorizationLimits
	clientKey := devicePendingClientKey(namespaceID, clientID)
	namespaceKey := devicePendingNamespaceKey(namespaceID)

	p := i.oidcDevicePending
	p.mu.Lock()
	defer p.mu.Unlock()

	if limits.MaxPendingPerClient > 0 && p.counts[clientKey] >= limits.MaxPendingPerClient {
		return false
	}
	if limits.MaxPendingPerNamespace > 0 && p.counts[namespaceKey] >= limits.MaxPendingPerNamespace {
		return false
	}
	p.counts[clientKey]++
	p.counts[namespaceKey]++
	return true
}

// releaseDeviceCode releases a slot reserved with reserveDeviceCode.
func (i *IdentityStore) releaseDeviceCode(namespaceID, clientID string) {
	p := i.oidcDevicePending
	p.mu.Lock()
	defer p.mu.Unlock()

	for _, key := range []string{devicePendingClientKey(namespaceID, clientID), devicePendingNamespaceKey(namespaceID)} {
		if p.counts[key] <= 1 {
			delete(p.counts, key)
		} else {
			p.counts[key]--
		}
	}
}

// DeviceVerificationLimits limits how many invalid user codes may be submitted
// to the authorization endpoint, so that pending device authorization requests
// can't be found by guessing user codes. See RFC 8628 section 5.1.
// A limit of 0 disables it.
type DeviceVerificationLimits struct {
	// MaxFailuresPerEntity is the number of invalid user codes a single
	// entity may submit within EntityWindow.
	MaxFailuresPerEntity uint32
	EntityWindow         time.Duration

	// MaxFailuresPerNamespace caps the invalid user codes submitted by all
	// entities of a namespace within NamespaceWindow. It limits attackers
	// that control many entities.
	MaxFailuresPerNamespace uint32
	NamespaceWindow         time.Duration
}

// DefaultDeviceVerificationLimits returns the default limits. The per-entity
// limit matches the defaults of the user lockout for failed logins.
func DefaultDeviceVerificationLimits() DeviceVerificationLimits {
	return DeviceVerificationLimits{
		MaxFailuresPerEntity:    5,
		EntityWindow:            15 * time.Minute,
		MaxFailuresPerNamespace: 100,
		NamespaceWindow:         time.Minute,
	}
}

func newDeviceVerificationFailureCache() *zcache.Cache[string, uint32] {
	// Every entry is added with the duration of its window
	return zcache.New[string, uint32](zcache.NoExpiration, 5*time.Minute)
}

func deviceVerificationEntityKey(ns *namespace.Namespace, entityID string) string {
	return ns.ID + ":entity:" + entityID
}

func deviceVerificationNamespaceKey(ns *namespace.Namespace) string {
	return ns.ID + ":namespace"
}

// reserveDeviceVerificationAttempt counts an attempt before its user code is
// checked, so that concurrent requests can't exceed the limits. It returns how
// long to wait if a limit is reached, or a function to refund the attempt.
func (i *IdentityStore) reserveDeviceVerificationAttempt(ns *namespace.Namespace, entityID string) (refund func(), wait time.Duration) {
	limits := i.DeviceVerificationLimits
	counters := []struct {
		key    string
		limit  uint32
		window time.Duration
	}{
		{deviceVerificationEntityKey(ns, entityID), limits.MaxFailuresPerEntity, limits.EntityWindow},
		{deviceVerificationNamespaceKey(ns), limits.MaxFailuresPerNamespace, limits.NamespaceWindow},
	}

	cache := i.oidcDeviceVerificationFailures
	var reserved []string
	refund = func() {
		for _, key := range reserved {
			cache.Modify(key, func(n uint32) uint32 { return n - min(n, 1) })
		}
	}

	for _, c := range counters {
		if c.limit == 0 {
			continue
		}
		// Start a window if there is none; this fails if one is running
		_ = cache.AddWithExpire(c.key, 0, c.window)
		attempts, ok := cache.Modify(c.key, func(n uint32) uint32 { return n + 1 })
		if !ok {
			// The window ended right after it was started
			continue
		}
		reserved = append(reserved, c.key)
		if attempts > c.limit {
			refund()
			_, expires, _ := cache.GetWithExpire(c.key)
			return nil, max(time.Until(expires), time.Second)
		}
	}
	return refund, 0
}

// flushDeviceVerificationFailures removes the failure counters of a namespace.
func (i *IdentityStore) flushDeviceVerificationFailures(ns *namespace.Namespace) {
	prefix := ns.ID + ":"
	i.oidcDeviceVerificationFailures.DeleteFunc(func(key string, _ zcache.Item[uint32]) (bool, bool) {
		return strings.HasPrefix(key, prefix), false
	})
}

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
		return tokenResponse(nil, ErrTokenUnauthorizedClient, "client is not authorized to use the device authorization grant")
	}
	// Don't let end-users approve requests that can't be redeemed
	if _, errCode, errDesc := i.clientSigningKey(ctx, req.Storage, client); errCode != "" {
		return tokenResponse(nil, errCode, errDesc)
	}

	scopes := validateScopes(d, provider)
	if scopes == nil {
		return tokenResponse(nil, ErrTokenInvalidRequest,
			fmt.Sprintf("scope parameter must contain the %q value", openIDScope))
	}

	if !i.reserveDeviceCode(ns.ID, client.ClientID) {
		return tokenResponse(nil, ErrTokenTemporarilyUnavailable,
			"too many pending device authorization requests, try again later")
	}
	// Once the entry is stored under its device code, removing it from the
	// cache releases the reservation. Until then, release it on failure.
	stored := false
	defer func() {
		if !stored {
			i.releaseDeviceCode(ns.ID, client.ClientID)
		}
	}()

	deviceCode, err := base62.Random(deviceCodeLength)
	if err != nil {
		return tokenResponse(nil, ErrTokenServerError, err.Error())
	}

	entry := &deviceCodeCacheEntry{
		namespaceID: ns.ID,
		provider:    name,
		clientID:    client.ClientID,
		deviceCode:  deviceCode,
		scopes:      scopes,
		expiresAt:   time.Now().Add(deviceCodeLifetime),
		status:      deviceCodePending,
		interval:    devicePollInterval,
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
	stored = true
	if err := i.oidcDeviceCodeCache.Set(ns, userCodeKeyPrefix+entry.userCode, entry); err != nil {
		i.deleteDeviceCodeEntry(ns, entry)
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

	// Validate that there is an identity entity associated with the request.
	// Verification attempts are limited per entity.
	if req.EntityID == "" {
		return authResponse("", "", ErrAuthAccessDenied, "identity entity must be associated with the request", "")
	}

	// Decisions require an update, so they can't be made with GET requests
	if _, ok := d.Raw["approve"]; ok && req.Operation != logical.UpdateOperation {
		return authResponse("", "", ErrAuthInvalidRequest, "approve requires an update (POST) request", "")
	}

	refundAttempt, wait := i.reserveDeviceVerificationAttempt(ns, req.EntityID)
	if wait > 0 {
		return authResponse("", "", ErrAuthTooManyAttempts,
			fmt.Sprintf("too many invalid user codes, try again in %d seconds", int(math.Ceil(wait.Seconds()))), "")
	}
	// Only unknown user codes count as failed attempts
	isGuess := false
	defer func() {
		if !isGuess {
			refundAttempt()
		}
	}()
	unknownUserCode := func() (*logical.Response, error) {
		isGuess = true
		return authResponse("", "", ErrAuthInvalidUserCode, "user_code is invalid or expired", "")
	}

	userCode := normalizeUserCode(d.Get("user_code").(string))
	if userCode == "" {
		return unknownUserCode()
	}

	entryRaw, ok, err := i.oidcDeviceCodeCache.Get(ns, userCodeKeyPrefix+userCode)
	if err != nil {
		return authResponse("", "", ErrAuthServerError, err.Error(), "")
	}
	if !ok {
		return unknownUserCode()
	}
	entry, ok := entryRaw.(*deviceCodeCacheEntry)
	if !ok {
		return authResponse("", "", ErrAuthServerError, "invalid device code cache entry", "")
	}

	// The user code must have been issued by the provider of this request
	name := d.Get("name").(string)
	if entry.provider != name {
		return unknownUserCode()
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
	if _, errCode, errDesc := i.clientSigningKey(ctx, req.Storage, client); errCode == ErrTokenServerError {
		return authResponse("", "", ErrAuthServerError, errDesc, "")
	} else if errCode != "" {
		return authResponse("", "", ErrAuthUnauthorizedClient, errDesc, "")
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
		tooFast := pollsTooFast(entry.lastPolledAt, now, entry.interval)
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

// pollsTooFast returns true if a poll at now came too soon after the previous
// one at last, allowing for devicePollIntervalTolerance.
func pollsTooFast(last, now time.Time, interval time.Duration) bool {
	return !last.IsZero() && now.Sub(last) < interval-devicePollIntervalTolerance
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
