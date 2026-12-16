// Copyright (c) 2025 OpenBao contributors
// SPDX-License-Identifier: BUSL-1.1

package jwtauth

import (
	"context"
	"sync"
	"testing"
	"time"

	sqjwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestLogin_ConcurrentConfigRewrites races logins against repeated config
// writes: pathLogin reads b.cachedConfig while reset() (called on every
// config write) nils it under the backend lock, so an unlocked read let a
// concurrent reconfiguration turn into a nil-pointer panic inside
// NewProviderConfig (openbao/openbao#4703). Under the race detector the
// unsynchronized read/write pair fails this test even when no panic
// happens; with the guarded read both sides take the lock. Login outcomes
// during the churn are not asserted — a login that lands mid-rewrite may
// legitimately fail; the invariant under test is that it never panics and
// never races.
func TestLogin_ConcurrentConfigRewrites(t *testing.T) {
	t.Parallel()

	b, storage := setupBackend(t, testConfig{audience: true})

	// The same claims the successful login case uses.
	cl := sqjwt.Claims{
		Subject:   "r3qXcK2bix9eFECzsU3Sbmh0K16fatW6@clients",
		Issuer:    "https://team-vault.auth0.com/",
		Audience:  []string{"https://vault.plugin.auth.jwt.test"},
		NotBefore: sqjwt.NewNumericDate(time.Now().Add(-5 * time.Second)),
	}
	privateCl := struct {
		User   string   `json:"https://vault/user"`
		Groups []string `json:"https://vault/groups"`
	}{
		"jeff",
		[]string{"foo", "bar"},
	}
	jwtData, _ := getTestJWT(t, ecdsaPrivKey, cl, privateCl)

	configData := map[string]any{
		"bound_issuer":           "https://team-vault.auth0.com/",
		"jwt_validation_pubkeys": ecdsaPubKey,
	}

	ctx := context.Background()

	login := func() {
		req := &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "login",
			Storage:   storage,
			Data: map[string]any{
				"role": "plugin-test",
				"jwt":  jwtData,
			},
			Connection: &logical.Connection{RemoteAddr: "127.0.0.1"},
		}
		//nolint:errcheck // outcome during the churn is not the invariant
		_, _ = b.HandleRequest(ctx, req)
	}

	rewriteConfig := func() {
		req := &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      configPath,
			Storage:   storage,
			Data:      configData,
		}
		//nolint:errcheck // a failed rewrite only shrinks the race window
		_, _ = b.HandleRequest(ctx, req)
	}

	const writers = 2
	const loginsPerWriter = 50

	var wg sync.WaitGroup
	wg.Add(writers + 1)
	go func() {
		defer wg.Done()
		for i := 0; i < loginsPerWriter; i++ {
			rewriteConfig()
		}
	}()
	for w := 0; w < writers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < loginsPerWriter; i++ {
				login()
			}
		}()
	}
	wg.Wait()

	// After the churn settles the backend must serve logins again.
	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "login",
		Storage:   storage,
		Data: map[string]any{
			"role": "plugin-test",
			"jwt":  jwtData,
		},
		Connection: &logical.Connection{RemoteAddr: "127.0.0.1"},
	}
	resp, err := b.HandleRequest(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	if resp.IsError() {
		t.Fatalf("login after rewrites must succeed, got: %s", resp.Error().Error())
	}
}
