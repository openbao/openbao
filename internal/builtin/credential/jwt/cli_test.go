// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package jwtauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/openbao/openbao/api/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseHelp(t *testing.T) {
	tests := []struct {
		name    string
		err     string
		summary string
		detail  string
	}{
		{
			err:     "",
			summary: "",
			detail:  "",
		},
		{
			err:     "No error text",
			summary: "",
			detail:  "",
		},
		{
			err:     "Errors: * This is an error.",
			summary: "Login error",
			detail:  "This is an error.",
		},
		{
			err:     "Errors: * OpenBao login failed. Because of reasons.",
			summary: "OpenBao login failed.",
			detail:  "Because of reasons.",
		},
		{
			err:     "Errors: * Token verification failed. Because of reasons.",
			summary: "Token verification failed.",
			detail:  "Because of reasons.",
		},
		{
			err:     "Errors: * No response from provider. Because of reasons.",
			summary: "No response from provider.",
			detail:  "Because of reasons.",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s, d := parseError(errors.New(test.err))
			if s != test.summary {
				t.Fatalf("expected summary: %q, got: %q", test.summary, s)
			}
			if d != test.detail {
				t.Fatalf("expected detail: %q, got: %q", test.detail, d)
			}
		})
	}
}

func TestCallbackHandler_FormPost(t *testing.T) {
	const (
		mount     = "oidc"
		namespace = "test-ns"
		nonce     = "test-nonce"
		state     = "test-state"
		code      = "test-code"
		idToken   = "test-id-token"
		wantToken = "test-token"
		errMsg    = "Expired or missing OAuth state."
	)

	newServer := func(t *testing.T, postOK, getOK bool) *httptest.Server {
		t.Helper()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/v1/auth/oidc/oidc/callback", r.URL.Path)
			assert.Equal(t, namespace, r.Header.Get(api.NamespaceHeaderName))

			switch r.Method {
			case http.MethodPost:
				assert.NoError(t, r.ParseForm())
				assert.Equal(t, state, r.Form.Get("state"))
				assert.Equal(t, code, r.Form.Get("code"))
				assert.Equal(t, idToken, r.Form.Get("id_token"))
				assert.Equal(t, nonce, r.Form.Get("client_nonce"))

				w.Header().Set("Content-Type", "text/html")
				if postOK {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("<html><body>ok</body></html>"))
				} else {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte("<html><body>error</body></html>"))
				}
			case http.MethodGet:
				q := r.URL.Query()
				assert.Equal(t, state, q.Get("state"))
				assert.Equal(t, code, q.Get("code"))
				assert.Empty(t, q.Get("id_token"))
				assert.Equal(t, nonce, q.Get("client_nonce"))

				w.Header().Set("Content-Type", "application/json")
				if getOK {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"auth":{"client_token":"` + wantToken + `"}}`))
				} else {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"errors":["` + errMsg + `"]}`))
				}
			default:
				assert.Failf(t, "unexpected method", "got %s", r.Method)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	newClient := func(t *testing.T, srv *httptest.Server, trustCA bool) *api.Client {
		t.Helper()
		cfg := api.DefaultConfig()
		cfg.Address = srv.URL
		if trustCA {
			cfg.HttpClient = srv.Client()
		}
		client, err := api.NewClient(cfg)
		require.NoError(t, err)
		client.SetNamespace(namespace)
		return client
	}

	runCallback := func(client *api.Client) (loginResp, *httptest.ResponseRecorder) {
		form := url.Values{
			"state":    {state},
			"code":     {code},
			"id_token": {idToken},
		}
		req := httptest.NewRequest(http.MethodPost, "/oidc/callback", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()

		doneCh := make(chan loginResp, 1)
		callbackHandler(client, mount, nonce, doneCh)(rec, req)
		return <-doneCh, rec
	}

	assertSuccess := func(t *testing.T, res loginResp, rec *httptest.ResponseRecorder) {
		t.Helper()
		require.NoError(t, res.err)
		require.NotNil(t, res.secret)
		require.NotNil(t, res.secret.Auth)
		require.Equal(t, wantToken, res.secret.Auth.ClientToken)
		require.Equal(t, http.StatusOK, rec.Code)
	}

	t.Run("success", func(t *testing.T) {
		srv := newServer(t, true, true)
		client := newClient(t, srv, true)

		res, rec := runCallback(client)
		assertSuccess(t, res, rec)
	})

	t.Run("post error ignored when get succeeds", func(t *testing.T) {
		srv := newServer(t, false, true)
		client := newClient(t, srv, true)

		res, rec := runCallback(client)
		assertSuccess(t, res, rec)
	})

	t.Run("api error on callback", func(t *testing.T) {
		srv := newServer(t, false, false)
		client := newClient(t, srv, true)

		res, _ := runCallback(client)

		require.ErrorContains(t, res.err, errMsg)
		require.Nil(t, res.secret)
	})

	t.Run("untrusted server certificate", func(t *testing.T) {
		srv := newServer(t, true, true)
		client := newClient(t, srv, false)

		res, _ := runCallback(client)

		require.ErrorContains(t, res.err, "certificate")
		require.Nil(t, res.secret)
	})
}
