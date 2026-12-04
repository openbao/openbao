// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/openbao/openbao/api/v2"
	"github.com/stretchr/testify/require"
)

// TestOIDC_Device_Authorization_Grant tests the device authorization grant
// over HTTP like a real OAuth client. The client requests go to a standby
// node to test forwarding to the node holding the pending request.
func TestOIDC_Device_Authorization_Grant(t *testing.T) {
	cluster := setupOIDCTestCluster(t, 2)
	defer cluster.Cleanup()
	active := cluster.Cores[0].Client
	standby := cluster.Cores[1].Client

	// Enable userpass auth and create a user
	err := active.Sys().EnableAuthWithOptions("userpass", &api.EnableAuthOptions{
		Type: "userpass",
	})
	require.NoError(t, err)
	_, err = active.Logical().Write("auth/userpass/users/end-user", map[string]any{
		"password": testPassword,
	})
	require.NoError(t, err)

	// Create a public client that opts into the device authorization grant
	_, err = active.Logical().Write("identity/oidc/client/device", map[string]any{
		"assignments": []string{"allow_all"},
		"client_type": "public",
		"device_code": true,
	})
	require.NoError(t, err)
	resp, err := active.Logical().Read("identity/oidc/client/device")
	require.NoError(t, err)
	clientID := resp.Data["client_id"].(string)

	// Log in as the end-user
	resp, err = active.Logical().Write("auth/userpass/login/end-user", map[string]any{
		"password": testPassword,
	})
	require.NoError(t, err)
	userClient, err := active.Clone()
	require.NoError(t, err)
	userClient.SetToken(resp.Auth.ClientToken)
	entityID := resp.Auth.EntityID

	// The discovery document advertises the device authorization endpoint
	var discovery struct {
		Issuer             string   `json:"issuer"`
		DeviceAuthEndpoint string   `json:"device_authorization_endpoint"`
		GrantTypes         []string `json:"grant_types_supported"`
	}
	decodeRawRequest(t, active, http.MethodGet,
		"/v1/identity/oidc/provider/default/.well-known/openid-configuration",
		nil, &discovery)
	require.Equal(t, discovery.Issuer+"/device", discovery.DeviceAuthEndpoint)
	require.Contains(t, discovery.GrantTypes, "urn:ietf:params:oauth:grant-type:device_code")

	// Request a device code
	var deviceAuth struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	status := postForm(t, standby, "/v1/identity/oidc/provider/default/device", url.Values{
		"client_id": {clientID},
		"scope":     {"openid"},
	}, &deviceAuth)
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, deviceAuth.DeviceCode)
	require.NotEmpty(t, deviceAuth.UserCode)

	tokenParams := url.Values{
		"client_id":   {clientID},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceAuth.DeviceCode},
	}

	// The request is pending until the user approves it
	var tokenErr struct {
		Error string `json:"error"`
	}
	status = postForm(t, standby, "/v1/identity/oidc/provider/default/token", tokenParams, &tokenErr)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "authorization_pending", tokenErr.Error)

	// The end-user approves the request using their OpenBao token
	req := userClient.NewRequest(http.MethodPost, "/v1/identity/oidc/provider/default/authorize")
	require.NoError(t, req.SetJSONBody(map[string]any{
		"user_code": deviceAuth.UserCode,
		"approve":   true,
	}))
	r, err := userClient.RawRequest(req)
	require.NoError(t, err)
	var verify struct {
		Status   string `json:"status"`
		ClientID string `json:"client_id"`
	}
	require.NoError(t, json.NewDecoder(r.Body).Decode(&verify))
	r.Body.Close() //nolint:errcheck
	require.Equal(t, "approved", verify.Status)
	require.Equal(t, clientID, verify.ClientID)

	// The client obtains its tokens
	var tokens struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	status = postForm(t, standby, "/v1/identity/oidc/provider/default/token", tokenParams, &tokens)
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, tokens.AccessToken)

	parts := strings.Split(tokens.IDToken, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.Equal(t, discovery.Issuer, claims["iss"])
	require.Equal(t, entityID, claims["sub"])
	require.Equal(t, clientID, claims["aud"])

	// The access token can be used at the userinfo endpoint
	httpReq, err := http.NewRequest(http.MethodGet, active.Address()+"/v1/identity/oidc/provider/default/userinfo", nil)
	require.NoError(t, err)
	httpReq.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	httpResp, err := active.CloneConfig().HttpClient.Do(httpReq)
	require.NoError(t, err)
	defer httpResp.Body.Close() //nolint:errcheck
	require.Equal(t, http.StatusOK, httpResp.StatusCode)
	var userinfo map[string]any
	require.NoError(t, json.NewDecoder(httpResp.Body).Decode(&userinfo))
	require.Equal(t, entityID, userinfo["sub"])

	// The device code is single use
	status = postForm(t, standby, "/v1/identity/oidc/provider/default/token", tokenParams, &tokenErr)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", tokenErr.Error)
}

// postForm sends an unauthenticated, form-encoded POST request.
func postForm(t *testing.T, client *api.Client, path string, params url.Values, v any) int {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, client.Address()+path, strings.NewReader(params.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.CloneConfig().HttpClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close() //nolint:errcheck

	require.NoError(t, json.NewDecoder(resp.Body).Decode(v))
	return resp.StatusCode
}
