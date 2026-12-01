// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	ident "github.com/openbao/openbao/v2/internal/vault/identity"
	"github.com/stretchr/testify/require"
)

const userCodeRegex = "^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$"

type deviceAuthResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
	Error                   string `json:"error"`
	ErrorDescription        string `json:"error_description"`
}

type deviceVerifyResponse struct {
	ClientName       string   `json:"client_name"`
	ClientID         string   `json:"client_id"`
	Scopes           []string `json:"scopes"`
	UserCode         string   `json:"user_code"`
	Status           string   `json:"status"`
	Error            string   `json:"error"`
	ErrorDescription string   `json:"error_description"`
}

type deviceTokenResponse struct {
	TokenType        string `json:"token_type"`
	AccessToken      string `json:"access_token"`
	IDToken          string `json:"id_token"`
	ExpiresIn        int64  `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type oidcDeviceTest struct {
	t            *testing.T
	ctx          context.Context
	c            *Core
	s            logical.Storage
	entityID     string
	clientID     string
	clientSecret string
	vaultToken   string
}

func setupOIDCDeviceTest(t *testing.T, enableDeviceCode bool) *oidcDeviceTest {
	c, _, _ := TestCoreUnsealed(t)
	ctx := namespace.RootContext(t.Context())
	s := new(logical.InmemStorage)

	entityID, _, _, clientID, clientSecret := setupOIDCCommon(t, c, s)

	resp, err := c.identityStore.HandleRequest(ctx, &logical.Request{
		Storage:   s,
		Path:      "oidc/client/test-client",
		Operation: logical.UpdateOperation,
		Data: map[string]any{
			"device_code": enableDeviceCode,
		},
	})
	expectSuccess(t, resp, err)

	te := &logical.TokenEntry{
		Path:         "test",
		Policies:     []string{"default"},
		TTL:          time.Hour * 24,
		CreationTime: time.Now().Unix(),
	}
	testMakeTokenDirectly(t, ctx, c.tokenStore, te)

	return &oidcDeviceTest{
		t:            t,
		ctx:          ctx,
		c:            c,
		s:            s,
		entityID:     entityID,
		clientID:     clientID,
		clientSecret: clientSecret,
		vaultToken:   te.ID,
	}
}

func (o *oidcDeviceTest) handle(req *logical.Request, out any) int {
	o.t.Helper()
	resp, err := o.c.identityStore.HandleRequest(o.ctx, req)
	expectSuccess(o.t, resp, err)
	require.NotNil(o.t, resp.Data[logical.HTTPRawBody])
	require.NoError(o.t, json.Unmarshal(resp.Data[logical.HTTPRawBody].([]byte), out))
	return resp.Data[logical.HTTPStatusCode].(int)
}

func (o *oidcDeviceTest) deviceAuthorize(clientID, clientSecret string) (deviceAuthResponse, int) {
	o.t.Helper()
	var out deviceAuthResponse
	status := o.handle(&logical.Request{
		Storage:   o.s,
		Path:      "oidc/provider/test-provider/device",
		Operation: logical.UpdateOperation,
		Headers: map[string][]string{
			"Authorization": {basicAuthHeader(clientID, clientSecret)},
		},
		Data: map[string]any{
			"scope": "openid test-scope",
		},
	}, &out)
	return out, status
}

func (o *oidcDeviceTest) verify(provider, userCode string, approve *bool) (deviceVerifyResponse, int) {
	o.t.Helper()
	return o.verifyAs(o.entityID, provider, userCode, approve)
}

func (o *oidcDeviceTest) verifyAs(entityID, provider, userCode string, approve *bool) (deviceVerifyResponse, int) {
	o.t.Helper()
	data := map[string]any{"user_code": userCode}
	if approve != nil {
		data["approve"] = *approve
	}
	var out deviceVerifyResponse
	status := o.handle(&logical.Request{
		Storage:     o.s,
		Path:        "oidc/provider/" + provider + "/authorize",
		Operation:   logical.UpdateOperation,
		EntityID:    entityID,
		ClientToken: o.vaultToken,
		Data:        data,
	}, &out)
	return out, status
}

func (o *oidcDeviceTest) token(deviceCode string) (deviceTokenResponse, int) {
	o.t.Helper()
	var out deviceTokenResponse
	status := o.handle(&logical.Request{
		Storage:   o.s,
		Path:      "oidc/provider/test-provider/token",
		Operation: logical.UpdateOperation,
		Headers: map[string][]string{
			"Authorization": {basicAuthHeader(o.clientID, o.clientSecret)},
		},
		Data: map[string]any{
			"grant_type":  string(ident.DeviceCode),
			"device_code": deviceCode,
		},
	}, &out)
	return out, status
}

func boolPtr(b bool) *bool { return &b }

func TestOIDC_Path_OIDC_Device_Authorization_Grant(t *testing.T) {
	o := setupOIDCDeviceTest(t, true)

	// Request a device code
	auth, status := o.deviceAuthorize(o.clientID, o.clientSecret)
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, auth.Error)
	require.Regexp(t, authCodeRegex, auth.DeviceCode)
	require.Regexp(t, userCodeRegex, auth.UserCode)
	require.Equal(t, "/ui/vault/identity/oidc/provider/test-provider/device", auth.VerificationURI)
	require.Equal(t, auth.VerificationURI+"?user_code="+auth.UserCode, auth.VerificationURIComplete)
	require.Equal(t, int64(600), auth.ExpiresIn)
	require.Equal(t, int64(5), auth.Interval)

	// Poll before the user acted
	tok, status := o.token(auth.DeviceCode)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, ident.ErrTokenAuthorizationPending, tok.Error)

	// Polling faster than the interval must slow the client down
	tok, _ = o.token(auth.DeviceCode)
	require.Equal(t, ident.ErrTokenSlowDown, tok.Error)

	// Look up the pending request using a sloppily entered user code
	sloppyCode := " " + strings.ToLower(strings.ReplaceAll(auth.UserCode, "-", " ")) + " "
	verify, status := o.verify("test-provider", sloppyCode, nil)
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, verify.Error)
	require.Equal(t, "pending", verify.Status)
	require.Equal(t, "test-client", verify.ClientName)
	require.Equal(t, o.clientID, verify.ClientID)
	require.Equal(t, []string{"openid", "test-scope"}, verify.Scopes)
	require.Equal(t, auth.UserCode, verify.UserCode)

	// Approve the request
	verify, status = o.verify("test-provider", auth.UserCode, boolPtr(true))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "approved", verify.Status)

	// The user code can't be used again
	verify, _ = o.verify("test-provider", auth.UserCode, boolPtr(true))
	require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error)

	// Exchange the device code for tokens
	tok, status = o.token(auth.DeviceCode)
	require.Equal(t, http.StatusOK, status)
	require.Empty(t, tok.Error)
	require.Equal(t, "Bearer", tok.TokenType)
	require.NotEmpty(t, tok.AccessToken)
	require.Equal(t, int64(86400), tok.ExpiresIn)

	parts := strings.Split(tok.IDToken, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	claims := make(map[string]any)
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.Equal(t, o.entityID, claims["sub"])
	require.Equal(t, o.clientID, claims["aud"])
	require.NotEmpty(t, claims["at_hash"])
	require.NotContains(t, claims, "c_hash")
	require.NotContains(t, claims, "nonce")
	// Claims from the test-scope template
	require.Equal(t, "test-entity", claims["name"])

	// The device code is single use
	tok, _ = o.token(auth.DeviceCode)
	require.Equal(t, ident.ErrTokenInvalidGrant, tok.Error)
}

func TestOIDC_Path_OIDC_Device_Authorization_Grant_Denied(t *testing.T) {
	o := setupOIDCDeviceTest(t, true)

	auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
	require.Empty(t, auth.Error)

	verify, status := o.verify("test-provider", auth.UserCode, boolPtr(false))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "denied", verify.Status)

	tok, status := o.token(auth.DeviceCode)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, ident.ErrTokenAccessDenied, tok.Error)

	// The request is gone afterwards
	tok, _ = o.token(auth.DeviceCode)
	require.Equal(t, ident.ErrTokenInvalidGrant, tok.Error)
	verify, _ = o.verify("test-provider", auth.UserCode, nil)
	require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error)
}

func TestOIDC_Path_OIDC_Device_Authorization_Grant_NotEnabled(t *testing.T) {
	o := setupOIDCDeviceTest(t, false)

	auth, status := o.deviceAuthorize(o.clientID, o.clientSecret)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, ident.ErrTokenUnauthorizedClient, auth.Error)

	tok, _ := o.token("some-device-code")
	require.Equal(t, ident.ErrTokenUnauthorizedClient, tok.Error)
}

func TestOIDC_Path_OIDC_Device_Authorization_Grant_Errors(t *testing.T) {
	o := setupOIDCDeviceTest(t, true)

	t.Run("wrong client secret", func(t *testing.T) {
		auth, status := o.deviceAuthorize(o.clientID, "wrong-secret")
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, ident.ErrTokenInvalidClient, auth.Error)
	})

	t.Run("missing openid scope", func(t *testing.T) {
		var out deviceAuthResponse
		o.handle(&logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/test-provider/device",
			Operation: logical.UpdateOperation,
			Headers: map[string][]string{
				"Authorization": {basicAuthHeader(o.clientID, o.clientSecret)},
			},
			Data: map[string]any{"scope": "test-scope"},
		}, &out)
		require.Equal(t, ident.ErrTokenInvalidRequest, out.Error)
	})

	t.Run("missing device_code", func(t *testing.T) {
		tok, _ := o.token("")
		require.Equal(t, ident.ErrTokenInvalidRequest, tok.Error)
	})

	t.Run("unknown device_code", func(t *testing.T) {
		tok, _ := o.token("does-not-exist")
		require.Equal(t, ident.ErrTokenInvalidGrant, tok.Error)
	})

	t.Run("client not allowed to use its signing key", func(t *testing.T) {
		// A request made while the client may still use the key
		pending, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, pending.Error)

		setKeyClients := func(clientIDs []string) {
			resp, err := o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
				Storage:   o.s,
				Path:      "oidc/key/test-key",
				Operation: logical.UpdateOperation,
				Data:      map[string]any{"allowed_client_ids": clientIDs},
			})
			expectSuccess(t, resp, err)
		}
		setKeyClients([]string{"some-other-client"})
		t.Cleanup(func() { setKeyClients([]string{"*"}) })

		auth, status := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, ident.ErrTokenInvalidClient, auth.Error)

		// Pending requests can't be approved either
		verify, _ := o.verify("test-provider", pending.UserCode, boolPtr(true))
		require.Equal(t, ident.ErrAuthUnauthorizedClient, verify.Error)
	})

	t.Run("decisions require an update request", func(t *testing.T) {
		auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, auth.Error)

		var verify deviceVerifyResponse
		status := o.handle(&logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/test-provider/authorize",
			Operation: logical.ReadOperation,
			EntityID:  o.entityID,
			Data:      map[string]any{"user_code": auth.UserCode, "approve": true},
		}, &verify)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, ident.ErrAuthInvalidRequest, verify.Error)

		// Looking up the request with a read request still works
		status = o.handle(&logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/test-provider/authorize",
			Operation: logical.ReadOperation,
			EntityID:  o.entityID,
			Data:      map[string]any{"user_code": auth.UserCode},
		}, &verify)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "pending", verify.Status, "the request was not decided")
	})

	t.Run("unknown user_code", func(t *testing.T) {
		verify, status := o.verify("test-provider", "BBBB-BBBB", nil)
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error)
	})

	t.Run("user_code of another provider", func(t *testing.T) {
		auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, auth.Error)

		resp, err := o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/other-provider",
			Operation: logical.CreateOperation,
			Data:      map[string]any{"allowed_client_ids": []string{o.clientID}},
		})
		expectSuccess(t, resp, err)

		verify, _ := o.verify("other-provider", auth.UserCode, boolPtr(true))
		require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error)
	})

	t.Run("entity not in client assignment", func(t *testing.T) {
		auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, auth.Error)

		resp, err := o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
			Storage:   o.s,
			Path:      "oidc/assignment/test-assignment",
			Operation: logical.UpdateOperation,
			Data: map[string]any{
				"entity_ids": []string{},
				"group_ids":  []string{},
			},
		})
		expectSuccess(t, resp, err)
		t.Cleanup(func() {
			resp, err := o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
				Storage:   o.s,
				Path:      "oidc/assignment/test-assignment",
				Operation: logical.UpdateOperation,
				Data:      map[string]any{"entity_ids": []string{o.entityID}},
			})
			expectSuccess(t, resp, err)
		})

		verify, _ := o.verify("test-provider", auth.UserCode, boolPtr(true))
		require.Equal(t, ident.ErrAuthAccessDenied, verify.Error)

		tok, _ := o.token(auth.DeviceCode)
		require.Equal(t, ident.ErrTokenAuthorizationPending, tok.Error)
	})

	t.Run("device code issued to another client", func(t *testing.T) {
		resp, err := o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
			Storage:   o.s,
			Path:      "oidc/client/public-client",
			Operation: logical.CreateOperation,
			Data: map[string]any{
				"key":         "test-key",
				"assignments": []string{"test-assignment"},
				"client_type": "public",
				"device_code": true,
			},
		})
		expectSuccess(t, resp, err)
		resp, err = o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
			Storage:   o.s,
			Path:      "oidc/client/public-client",
			Operation: logical.ReadOperation,
		})
		expectSuccess(t, resp, err)
		publicClientID := resp.Data["client_id"].(string)
		require.Equal(t, true, resp.Data["device_code"])

		resp, err = o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/test-provider",
			Operation: logical.UpdateOperation,
			Data:      map[string]any{"allowed_client_ids": []string{o.clientID, publicClientID}},
		})
		expectSuccess(t, resp, err)

		// Public clients authenticate with their client ID only
		var auth deviceAuthResponse
		o.handle(&logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/test-provider/device",
			Operation: logical.UpdateOperation,
			Data: map[string]any{
				"client_id": publicClientID,
				"scope":     "openid",
			},
		}, &auth)
		require.Empty(t, auth.Error)

		verify, _ := o.verify("test-provider", auth.UserCode, boolPtr(true))
		require.Equal(t, "approved", verify.Status)

		// The confidential client can't redeem the public client's device code
		tok, _ := o.token(auth.DeviceCode)
		require.Equal(t, ident.ErrTokenInvalidGrant, tok.Error)

		// The public client can
		var pubTok deviceTokenResponse
		status := o.handle(&logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/test-provider/token",
			Operation: logical.UpdateOperation,
			Data: map[string]any{
				"client_id":   publicClientID,
				"grant_type":  string(ident.DeviceCode),
				"device_code": auth.DeviceCode,
			},
		}, &pubTok)
		require.Equal(t, http.StatusOK, status)
		require.NotEmpty(t, pubTok.IDToken)
	})
}

func TestOIDC_Path_OIDC_Device_Authorization_Grant_VerificationLimits(t *testing.T) {
	const unknownCode = "BBBB-BBBB"

	t.Run("entity is blocked after too many invalid user codes", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceVerificationLimits = ident.DeviceVerificationLimits{
			MaxFailuresPerEntity: 3,
			EntityWindow:         time.Hour,
		}

		auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, auth.Error)

		for range 3 {
			verify, status := o.verify("test-provider", unknownCode, nil)
			require.Equal(t, http.StatusBadRequest, status)
			require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error)
		}

		verify, status := o.verify("test-provider", unknownCode, nil)
		require.Equal(t, http.StatusTooManyRequests, status)
		require.Equal(t, ident.ErrAuthTooManyAttempts, verify.Error)
		require.Contains(t, verify.ErrorDescription, "try again in")

		// A valid code is rejected as well while the entity is blocked
		verify, status = o.verify("test-provider", auth.UserCode, boolPtr(true))
		require.Equal(t, http.StatusTooManyRequests, status)
		require.Equal(t, ident.ErrAuthTooManyAttempts, verify.Error)

		// The pending request is unaffected
		tok, _ := o.token(auth.DeviceCode)
		require.Equal(t, ident.ErrTokenAuthorizationPending, tok.Error)
	})

	t.Run("entity can verify again after the window", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceVerificationLimits = ident.DeviceVerificationLimits{
			MaxFailuresPerEntity: 1,
			EntityWindow:         time.Second,
		}

		auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, auth.Error)

		o.verify("test-provider", unknownCode, nil)
		verify, _ := o.verify("test-provider", auth.UserCode, nil)
		require.Equal(t, ident.ErrAuthTooManyAttempts, verify.Error)

		time.Sleep(1100 * time.Millisecond)
		verify, status := o.verify("test-provider", auth.UserCode, boolPtr(true))
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "approved", verify.Status)
	})

	t.Run("valid user codes don't count", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceVerificationLimits = ident.DeviceVerificationLimits{
			MaxFailuresPerEntity: 1,
			EntityWindow:         time.Hour,
		}

		auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, auth.Error)

		for range 5 {
			verify, status := o.verify("test-provider", auth.UserCode, nil)
			require.Equal(t, http.StatusOK, status)
			require.Equal(t, "pending", verify.Status)
		}
	})

	t.Run("decided user codes don't count", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceVerificationLimits = ident.DeviceVerificationLimits{
			MaxFailuresPerEntity: 1,
			EntityWindow:         time.Hour,
		}

		auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, auth.Error)
		verify, _ := o.verify("test-provider", auth.UserCode, boolPtr(true))
		require.Equal(t, "approved", verify.Status)

		// Submitting the decided code again from a second tab
		for range 3 {
			verify, _ = o.verify("test-provider", auth.UserCode, boolPtr(true))
			require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error)
		}

		// Unknown codes still count
		verify, _ = o.verify("test-provider", unknownCode, nil)
		require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error)
		verify, _ = o.verify("test-provider", unknownCode, nil)
		require.Equal(t, ident.ErrAuthTooManyAttempts, verify.Error)
	})

	t.Run("concurrent attempts can't exceed the limit", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceVerificationLimits = ident.DeviceVerificationLimits{
			MaxFailuresPerEntity: 3,
			EntityWindow:         time.Hour,
		}

		const attempts = 20
		errs := make(chan string, attempts)
		var wg sync.WaitGroup
		for range attempts {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
					Storage:   o.s,
					Path:      "oidc/provider/test-provider/authorize",
					Operation: logical.UpdateOperation,
					EntityID:  o.entityID,
					Data:      map[string]any{"user_code": unknownCode},
				})
				if err != nil || resp == nil {
					errs <- fmt.Sprintf("request failed: %v", err)
					return
				}
				var out deviceVerifyResponse
				if err := json.Unmarshal(resp.Data[logical.HTTPRawBody].([]byte), &out); err != nil {
					errs <- err.Error()
					return
				}
				errs <- out.Error
			}()
		}
		wg.Wait()
		close(errs)

		counts := map[string]int{}
		for e := range errs {
			counts[e]++
		}
		require.Equal(t, map[string]int{
			ident.ErrAuthInvalidUserCode: 3,
			ident.ErrAuthTooManyAttempts: attempts - 3,
		}, counts)
	})

	t.Run("limits are per entity", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceVerificationLimits = ident.DeviceVerificationLimits{
			MaxFailuresPerEntity: 1,
			EntityWindow:         time.Hour,
		}
		otherEntityID := o.createEntity("other-entity")

		o.verifyAs(otherEntityID, "test-provider", unknownCode, nil)
		verify, _ := o.verifyAs(otherEntityID, "test-provider", unknownCode, nil)
		require.Equal(t, ident.ErrAuthTooManyAttempts, verify.Error)

		verify, _ = o.verify("test-provider", unknownCode, nil)
		require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error, "other entities are not blocked")
	})

	t.Run("namespace limit caps failures across entities", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceVerificationLimits = ident.DeviceVerificationLimits{
			MaxFailuresPerEntity:    100,
			EntityWindow:            time.Hour,
			MaxFailuresPerNamespace: 2,
			NamespaceWindow:         time.Hour,
		}
		otherEntityID := o.createEntity("other-entity")

		o.verify("test-provider", unknownCode, nil)
		o.verifyAs(otherEntityID, "test-provider", unknownCode, nil)

		verify, status := o.verify("test-provider", unknownCode, nil)
		require.Equal(t, http.StatusTooManyRequests, status)
		require.Equal(t, ident.ErrAuthTooManyAttempts, verify.Error)
		verify, _ = o.verifyAs(otherEntityID, "test-provider", unknownCode, nil)
		require.Equal(t, ident.ErrAuthTooManyAttempts, verify.Error)
	})

	t.Run("limits of 0 are disabled", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceVerificationLimits = ident.DeviceVerificationLimits{}

		for range 20 {
			verify, _ := o.verify("test-provider", unknownCode, nil)
			require.Equal(t, ident.ErrAuthInvalidUserCode, verify.Error)
		}
	})
}

func (o *oidcDeviceTest) createEntity(name string) string {
	o.t.Helper()
	resp, err := o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
		Storage:   o.s,
		Path:      "entity",
		Operation: logical.UpdateOperation,
		Data:      map[string]any{"name": name},
	})
	expectSuccess(o.t, resp, err)
	return resp.Data["id"].(string)
}

func TestOIDC_Path_OIDC_Device_Authorization_Grant_PendingLimits(t *testing.T) {
	t.Run("pending requests are limited per client", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceAuthorizationLimits = ident.DeviceAuthorizationLimits{MaxPendingPerClient: 2}

		first, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, first.Error)
		second, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, second.Error)

		auth, status := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Equal(t, http.StatusTooManyRequests, status)
		require.Equal(t, ident.ErrTokenTemporarilyUnavailable, auth.Error)

		// Finishing a request frees its slot
		o.verify("test-provider", first.UserCode, boolPtr(false))
		tok, _ := o.token(first.DeviceCode)
		require.Equal(t, ident.ErrTokenAccessDenied, tok.Error)

		auth, status = o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Equal(t, http.StatusOK, status)
		require.Empty(t, auth.Error)

		// Redeeming a device code frees its slot as well
		o.verify("test-provider", second.UserCode, boolPtr(true))
		tok, _ = o.token(second.DeviceCode)
		require.Empty(t, tok.Error)

		auth, status = o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Equal(t, http.StatusOK, status)
		require.Empty(t, auth.Error)
	})

	t.Run("pending requests are limited per namespace", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceAuthorizationLimits = ident.DeviceAuthorizationLimits{MaxPendingPerNamespace: 1}

		resp, err := o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
			Storage:   o.s,
			Path:      "oidc/client/public-client",
			Operation: logical.CreateOperation,
			Data: map[string]any{
				"key":         "test-key",
				"assignments": []string{"test-assignment"},
				"client_type": "public",
				"device_code": true,
			},
		})
		expectSuccess(t, resp, err)
		resp, err = o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
			Storage:   o.s,
			Path:      "oidc/client/public-client",
			Operation: logical.ReadOperation,
		})
		expectSuccess(t, resp, err)
		publicClientID := resp.Data["client_id"].(string)
		resp, err = o.c.identityStore.HandleRequest(o.ctx, &logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/test-provider",
			Operation: logical.UpdateOperation,
			Data:      map[string]any{"allowed_client_ids": []string{o.clientID, publicClientID}},
		})
		expectSuccess(t, resp, err)

		auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
		require.Empty(t, auth.Error)

		var publicAuth deviceAuthResponse
		status := o.handle(&logical.Request{
			Storage:   o.s,
			Path:      "oidc/provider/test-provider/device",
			Operation: logical.UpdateOperation,
			Data:      map[string]any{"client_id": publicClientID, "scope": "openid"},
		}, &publicAuth)
		require.Equal(t, http.StatusTooManyRequests, status)
		require.Equal(t, ident.ErrTokenTemporarilyUnavailable, publicAuth.Error)
	})

	t.Run("limits of 0 are disabled", func(t *testing.T) {
		o := setupOIDCDeviceTest(t, true)
		o.c.identityStore.DeviceAuthorizationLimits = ident.DeviceAuthorizationLimits{}

		for range 20 {
			auth, _ := o.deviceAuthorize(o.clientID, o.clientSecret)
			require.Empty(t, auth.Error)
		}
	})
}
