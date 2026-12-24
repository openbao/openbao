// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package database

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/openbao/openbao/api/v2"
	v5 "github.com/openbao/openbao/sdk/v2/database/dbplugin/v5"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/helper/dbtxn"
	"github.com/openbao/openbao/sdk/v2/helper/pluginutil"
	postgreshelper "github.com/openbao/openbao/sdk/v2/helper/testhelpers/postgresql"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/queue"
	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	dbUser                = "vaultstatictest"
	dbUserDefaultPassword = "password"
)

func TestBackend_StaticRole_Rotate_basic(t *testing.T) {
	cluster, sys := getCluster(t)
	defer cluster.Cleanup()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys

	lb, err := Factory(t.Context(), config)
	require.NoError(t, err)
	b, ok := lb.(*databaseBackend)
	if !ok {
		t.Fatal("could not convert to db backend")
	}
	defer b.Cleanup(t.Context())

	cleanup, connURL := postgreshelper.PrepareTestContainer(t, "")
	defer cleanup()

	// create the database user
	createTestPGUser(t, connURL, dbUser, dbUserDefaultPassword, testRoleStaticCreate)

	verifyPgConn(t, dbUser, dbUserDefaultPassword, connURL)

	// Configure a connection
	data := map[string]any{
		"connection_url":    connURL,
		"plugin_name":       "postgresql-database-plugin",
		"verify_connection": false,
		"allowed_roles":     []string{"*"},
		"name":              "plugin-test",
	}

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/plugin-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err := b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	data = map[string]any{
		"name":                "plugin-role-test",
		"db_name":             "plugin-test",
		"rotation_statements": testRoleStaticUpdate,
		"username":            dbUser,
		"rotation_period":     "5400s",
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "static-roles/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}

	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	// Read the creds
	data = map[string]any{}
	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "static-creds/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}

	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	username := resp.Data["username"].(string)
	password := resp.Data["password"].(string)
	if username == "" || password == "" {
		t.Fatalf("empty username (%s) or password (%s)", username, password)
	}

	// Verify username/password
	verifyPgConn(t, dbUser, password, connURL)

	// Re-read the creds, verifying they aren't changing on read
	data = map[string]any{}
	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "static-creds/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	if username != resp.Data["username"].(string) || password != resp.Data["password"].(string) {
		t.Fatal("expected re-read username/password to match, but didn't")
	}

	// Trigger rotation
	data = map[string]any{"name": "plugin-role-test"}
	req = &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "rotate-role/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	if resp != nil {
		t.Fatalf("Expected empty response from rotate-role: (%#v)", resp)
	}

	// Re-Read the creds
	data = map[string]any{}
	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "static-creds/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	newPassword := resp.Data["password"].(string)
	if password == newPassword {
		t.Fatalf("expected passwords to differ, got (%s)", newPassword)
	}

	// Verify new username/password
	verifyPgConn(t, username, newPassword, connURL)
}

// Sanity check to make sure we don't allow an attempt of rotating credentials
// for non-static accounts, which doesn't make sense anyway, but doesn't hurt to
// verify we return an error
func TestBackend_StaticRole_Rotate_NonStaticError(t *testing.T) {
	cluster, sys := getCluster(t)
	defer cluster.Cleanup()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys

	lb, err := Factory(t.Context(), config)
	require.NoError(t, err)
	b, ok := lb.(*databaseBackend)
	if !ok {
		t.Fatal("could not convert to db backend")
	}
	defer b.Cleanup(t.Context())

	cleanup, connURL := postgreshelper.PrepareTestContainer(t, "")
	defer cleanup()

	// create the database user
	createTestPGUser(t, connURL, dbUser, dbUserDefaultPassword, testRoleStaticCreate)

	// Configure a connection
	data := map[string]any{
		"connection_url":    connURL,
		"plugin_name":       "postgresql-database-plugin",
		"verify_connection": false,
		"allowed_roles":     []string{"*"},
		"name":              "plugin-test",
	}

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/plugin-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err := b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	data = map[string]any{
		"name":                  "plugin-role-test",
		"db_name":               "plugin-test",
		"creation_statements":   testRoleStaticCreate,
		"rotation_statements":   testRoleStaticUpdate,
		"revocation_statements": defaultRevocationSQL,
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "roles/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}

	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	// Read the creds
	data = map[string]any{}
	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	username := resp.Data["username"].(string)
	password := resp.Data["password"].(string)
	if username == "" || password == "" {
		t.Fatalf("empty username (%s) or password (%s)", username, password)
	}

	// Verify username/password
	verifyPgConn(t, dbUser, dbUserDefaultPassword, connURL)
	// Trigger rotation
	data = map[string]any{"name": "plugin-role-test"}
	req = &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "rotate-role/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	// expect resp to be an error
	resp, _ = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if !resp.IsError() {
		t.Fatal("expected error rotating non-static role")
	}

	if resp.Error().Error() != "no static role found for role name" {
		t.Fatalf("wrong error message: %s", err)
	}
}

func TestBackend_StaticRole_Revoke_user(t *testing.T) {
	cluster, sys := getCluster(t)
	defer cluster.Cleanup()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys

	lb, err := Factory(t.Context(), config)
	require.NoError(t, err)
	b, ok := lb.(*databaseBackend)
	if !ok {
		t.Fatal("could not convert to db backend")
	}
	defer b.Cleanup(t.Context())

	cleanup, connURL := postgreshelper.PrepareTestContainer(t, "")
	defer cleanup()

	// create the database user
	createTestPGUser(t, connURL, dbUser, dbUserDefaultPassword, testRoleStaticCreate)

	// Configure a connection
	data := map[string]any{
		"connection_url":    connURL,
		"plugin_name":       "postgresql-database-plugin",
		"verify_connection": false,
		"allowed_roles":     []string{"*"},
		"name":              "plugin-test",
	}

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/plugin-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err := b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	testCases := map[string]struct {
		revoke          *bool
		expectVerifyErr bool
	}{
		// Default case: user does not specify, Vault leaves the database user
		// untouched, and the final connection check passes because the user still
		// exists
		"unset": {},
		// Revoke on delete. The final connection check should fail because the user
		// no longer exists
		"revoke": {
			revoke:          newBoolPtr(true),
			expectVerifyErr: true,
		},
		// Revoke false, final connection check should still pass
		"persist": {
			revoke: newBoolPtr(false),
		},
	}
	for k, tc := range testCases {
		t.Run(k, func(t *testing.T) {
			data = map[string]any{
				"name":                "plugin-role-test",
				"db_name":             "plugin-test",
				"rotation_statements": testRoleStaticUpdate,
				"username":            dbUser,
				"rotation_period":     "5400s",
			}
			if tc.revoke != nil {
				data["revoke_user_on_delete"] = *tc.revoke
			}

			req = &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "static-roles/plugin-role-test",
				Storage:   config.StorageView,
				Data:      data,
			}

			resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("err:%s resp:%#v\n", err, resp)
			}

			// Read the creds
			data = map[string]any{}
			req = &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "static-creds/plugin-role-test",
				Storage:   config.StorageView,
				Data:      data,
			}

			resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("err:%s resp:%#v\n", err, resp)
			}

			username := resp.Data["username"].(string)
			password := resp.Data["password"].(string)
			if username == "" || password == "" {
				t.Fatalf("empty username (%s) or password (%s)", username, password)
			}

			// Verify username/password
			verifyPgConn(t, username, password, connURL)

			// delete the role, expect the default where the user is not destroyed
			// Read the creds
			req = &logical.Request{
				Operation: logical.DeleteOperation,
				Path:      "static-roles/plugin-role-test",
				Storage:   config.StorageView,
			}

			resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("err:%s resp:%#v\n", err, resp)
			}

			// Verify new username/password still work
			verifyPgConn(t, username, password, connURL)
		})
	}
}

func createTestPGUser(t *testing.T, connURL string, username, password, query string) {
	t.Helper()
	log.Printf("[TRACE] Creating test user")

	db, err := sql.Open("pgx", connURL)
	require.NoError(t, err)
	defer db.Close()

	// Start a transaction
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() {
		_ = tx.Rollback()
	}()

	m := map[string]string{
		"name":     username,
		"password": password,
	}
	if err := dbtxn.ExecuteTxQueryDirect(ctx, tx, m, query); err != nil {
		t.Fatal(err)
	}
	// Commit the transaction
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func verifyPgConn(t *testing.T, username, password, connURL string) {
	t.Helper()
	cURL := strings.Replace(connURL, "postgres:secret", username+":"+password, 1)
	db, err := sql.Open("pgx", cURL)
	require.NoError(t, err)
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
}

// WAL testing
//
// First scenario, WAL contains a role name that does not exist.
func TestBackend_Static_QueueWAL_discard_role_not_found(t *testing.T) {
	cluster, sys := getCluster(t)
	defer cluster.Cleanup()

	ctx := t.Context()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys

	_, err := framework.PutWAL(ctx, config.StorageView, staticWALKey, &setCredentialsWAL{
		RoleName: "doesnotexist",
	})
	require.NoError(t, err)

	assertWALCount(t, config.StorageView, 1, staticWALKey)

	b, err := Factory(ctx, config)
	require.NoError(t, err)
	defer b.Cleanup(ctx)

	time.Sleep(5 * time.Second)
	bd := b.(*databaseBackend)
	if bd.credRotationQueue == nil {
		t.Fatal("database backend had no credential rotation queue")
	}

	// Verify empty queue
	if bd.credRotationQueue.Len() != 0 {
		t.Fatalf("expected zero queue items, got: %d", bd.credRotationQueue.Len())
	}

	assertWALCount(t, config.StorageView, 0, staticWALKey)
}

// Second scenario, WAL contains a role name that does exist, but the role's
// LastVaultRotation is greater than the WAL has
func TestBackend_Static_QueueWAL_discard_role_newer_rotation_date(t *testing.T) {
	cluster, sys := getCluster(t)
	defer cluster.Cleanup()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys

	ctx := namespace.RootContext(t.Context())
	roleName := "test-discard-by-date"
	lb, err := Factory(ctx, config)
	require.NoError(t, err)
	b, ok := lb.(*databaseBackend)
	if !ok {
		t.Fatal("could not convert to db backend")
	}

	cleanup, connURL := postgreshelper.PrepareTestContainer(t, "")
	defer cleanup()

	// create the database user
	createTestPGUser(t, connURL, dbUser, dbUserDefaultPassword, testRoleStaticCreate)

	// Configure a connection
	data := map[string]any{
		"connection_url":    connURL,
		"plugin_name":       "postgresql-database-plugin",
		"verify_connection": false,
		"allowed_roles":     []string{"*"},
		"name":              "plugin-test",
	}

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/plugin-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err := b.HandleRequest(ctx, req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	// Save Now() to make sure rotation time is after this, as well as the WAL
	// time
	roleTime := time.Now()

	// Create role
	data = map[string]any{
		"name":                roleName,
		"db_name":             "plugin-test",
		"rotation_statements": testRoleStaticUpdate,
		"username":            dbUser,
		// Low value here, to make sure the backend rotates this password at least
		// once before we compare it to the WAL
		"rotation_period": "10s",
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "static-roles/" + roleName,
		Storage:   config.StorageView,
		Data:      data,
	}

	resp, err = b.HandleRequest(ctx, req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	// Allow the first rotation to occur, setting LastVaultRotation
	time.Sleep(time.Second * 11)

	// Cleanup the backend, then create a WAL for the role with a
	// LastVaultRotation of 1 hour ago, so that when we recreate the backend the
	// WAL will be read but discarded
	b.Cleanup(ctx)
	b = nil
	time.Sleep(time.Second)

	// Make a fake WAL entry with an older time
	oldRotationTime := roleTime.Add(time.Hour * -1)
	walPassword := "somejunkpassword"
	_, err = framework.PutWAL(ctx, config.StorageView, staticWALKey, &setCredentialsWAL{
		RoleName:          roleName,
		NewPassword:       walPassword,
		LastVaultRotation: oldRotationTime,
		Username:          dbUser,
	})
	require.NoError(t, err)

	assertWALCount(t, config.StorageView, 1, staticWALKey)

	// Reload backend
	lb, err = Factory(ctx, config)
	require.NoError(t, err)
	b, ok = lb.(*databaseBackend)
	if !ok {
		t.Fatal("could not convert to db backend")
	}
	defer b.Cleanup(ctx)

	// Allow enough time for populateQueue to work after boot
	time.Sleep(time.Second * 10)

	// PopulateQueue should have processed the entry
	assertWALCount(t, config.StorageView, 0, staticWALKey)

	// Read the role
	data = map[string]any{}
	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "static-roles/" + roleName,
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err = b.HandleRequest(ctx, req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	lastVaultRotation := resp.Data["last_vault_rotation"].(time.Time)
	if !lastVaultRotation.After(oldRotationTime) {
		t.Fatal("last vault rotation time not greater than WAL time")
	}

	if !lastVaultRotation.After(roleTime) {
		t.Fatal("last vault rotation time not greater than role creation time")
	}

	// Grab password to verify it didn't change
	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "static-creds/" + roleName,
		Storage:   config.StorageView,
	}
	resp, err = b.HandleRequest(ctx, req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	password := resp.Data["password"].(string)
	if password == walPassword {
		t.Fatal("expected password to not be changed by WAL, but was")
	}
}

// Helper to assert the number of WAL entries is what we expect
func assertWALCount(t *testing.T, s logical.Storage, expected int, key string) {
	t.Helper()

	var count int
	ctx := t.Context()
	keys, err := framework.ListWAL(ctx, s)
	require.NoError(t, err)

	// Loop through WAL keys and process any rotation ones
	for _, k := range keys {
		walEntry, _ := framework.GetWAL(ctx, s, k)
		if walEntry == nil {
			continue
		}

		if walEntry.Kind != key {
			continue
		}
		count++
	}
	if expected != count {
		t.Fatalf("WAL count mismatch, expected (%d), got (%d)", expected, count)
	}
}

//
// End WAL testing
//

type userCreator func(t *testing.T, username, password string)

func TestBackend_StaticRole_Rotations_PostgreSQL(t *testing.T) {
	cleanup, connURL := postgreshelper.PrepareTestContainer(t, "13.4-buster")
	defer cleanup()
	uc := userCreator(func(t *testing.T, username, password string) {
		createTestPGUser(t, connURL, username, password, testRoleStaticCreate)
	})
	testBackend_StaticRole_Rotations(t, uc, map[string]any{
		"connection_url": connURL,
		"plugin_name":    "postgresql-database-plugin",
	})
}

func testBackend_StaticRole_Rotations(t *testing.T, createUser userCreator, opts map[string]any) {
	// We need to set this value for the plugin to run, but it doesn't matter what we set it to.
	oldToken := api.ReadBaoVariable(pluginutil.PluginUnwrapTokenEnv)
	os.Setenv(pluginutil.PluginUnwrapTokenEnv, "...")
	defer func() {
		if oldToken != "" {
			os.Setenv(pluginutil.PluginUnwrapTokenEnv, oldToken)
		} else {
			os.Unsetenv(pluginutil.PluginUnwrapTokenEnv)
		}
	}()

	cluster, sys := getCluster(t)
	defer cluster.Cleanup()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys
	// Change background task interval to 1s to give more margin
	// for it to successfully run during the sleeps below.
	config.Config[queueTickIntervalKey] = "1"

	// Rotation ticker starts running in Factory call
	b, err := Factory(t.Context(), config)
	require.NoError(t, err)
	defer b.Cleanup(t.Context())

	// allow initQueue to finish
	bd := b.(*databaseBackend)
	if bd.credRotationQueue == nil {
		t.Fatal("database backend had no credential rotation queue")
	}

	// Configure a connection
	data := map[string]any{
		"verify_connection": false,
		"allowed_roles":     []string{"*"},
	}
	maps.Copy(data, opts)

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/plugin-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err := b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	testCases := []string{"10", "20", "100"}
	// Create database users ahead
	for _, tc := range testCases {
		createUser(t, "statictest"+tc, "test")
	}

	// create three static roles with different rotation periods
	for _, tc := range testCases {
		roleName := "plugin-static-role-" + tc
		data = map[string]any{
			"name":            roleName,
			"db_name":         "plugin-test",
			"username":        "statictest" + tc,
			"rotation_period": tc,
		}

		req = &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "static-roles/" + roleName,
			Storage:   config.StorageView,
			Data:      data,
		}

		resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("err:%s resp:%#v\n", err, resp)
		}
	}

	// verify the queue has 3 items in it
	if bd.credRotationQueue.Len() != 3 {
		t.Fatalf("expected 3 items in the rotation queue, got: (%d)", bd.credRotationQueue.Len())
	}

	// List the roles
	data = map[string]any{}
	req = &logical.Request{
		Operation: logical.ListOperation,
		Path:      "static-roles/",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	keys := resp.Data["keys"].([]string)
	if len(keys) != 3 {
		t.Fatalf("expected 3 roles, got: (%d)", len(keys))
	}

	// capture initial passwords, before the periodic function is triggered
	pws := make(map[string][]string, 0)
	pws = capturePasswords(t, b, config, testCases, pws)

	// sleep to make sure the periodic func has time to actually run
	time.Sleep(15 * time.Second)
	pws = capturePasswords(t, b, config, testCases, pws)

	// sleep more, this should allow both sr10 and sr20 to rotate
	time.Sleep(10 * time.Second)
	pws = capturePasswords(t, b, config, testCases, pws)

	// verify all pws are as they should
	pass := true
	for k, v := range pws {
		if len(v) < 3 {
			t.Fatalf("expected to find 3 passwords for (%s), only found (%d)", k, len(v))
		}
		switch k {
		case "plugin-static-role-10":
			// expect all passwords to be different
			if v[0] == v[1] || v[1] == v[2] || v[0] == v[2] {
				pass = false
			}
		case "plugin-static-role-20":
			// expect the first two to be equal, but different from the third
			if v[0] != v[1] || v[0] == v[2] {
				pass = false
			}
		case "plugin-static-role-100":
			// expect all passwords to be equal
			if v[0] != v[1] || v[1] != v[2] {
				pass = false
			}
		default:
			t.Fatalf("unexpected password key: %v", k)
		}
	}
	if !pass {
		t.Fatalf("password rotations did not match expected: %#v", pws)
	}
}

// Demonstrates a bug fix for the credential rotation not releasing locks
func TestBackend_StaticRole_LockRegression(t *testing.T) {
	cluster, sys := getCluster(t)
	defer cluster.Cleanup()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys

	lb, err := Factory(t.Context(), config)
	require.NoError(t, err)
	b, ok := lb.(*databaseBackend)
	if !ok {
		t.Fatal("could not convert to db backend")
	}
	defer b.Cleanup(t.Context())

	cleanup, connURL := postgreshelper.PrepareTestContainer(t, "")
	defer cleanup()

	// Configure a connection
	data := map[string]any{
		"connection_url":    connURL,
		"plugin_name":       "postgresql-database-plugin",
		"verify_connection": false,
		"allowed_roles":     []string{"*"},
		"name":              "plugin-test",
	}

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/plugin-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err := b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	createTestPGUser(t, connURL, dbUser, dbUserDefaultPassword, testRoleStaticCreate)
	data = map[string]any{
		"name":                "plugin-role-test",
		"db_name":             "plugin-test",
		"rotation_statements": testRoleStaticUpdate,
		"username":            dbUser,
		"rotation_period":     "7s",
	}
	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "static-roles/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}

	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}
	for range 25 {
		req = &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "static-roles/plugin-role-test",
			Storage:   config.StorageView,
			Data:      data,
		}

		resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("err:%s resp:%#v\n", err, resp)
		}

		// sleeping is needed to trigger the deadlock, otherwise things are
		// processed too quickly to trigger the rotation lock on so few roles
		time.Sleep(500 * time.Millisecond)
	}
}

func TestBackend_StaticRole_PanicOnNilRole(t *testing.T) {
	b, storage, mockDB := getBackend(t)
	defer b.Cleanup(t.Context())
	configureDBMount(t, storage)

	// A nested key causes storage.List to return "missing/", but
	// storage.Get on that prefix returns nil.
	entry, err := logical.StorageEntryJSON(databaseStaticRolePath+"missing/role", &roleEntry{})
	require.NoError(t, err)
	require.NoError(t, storage.Put(t.Context(), entry))

	// Checking role.StaticAccount == nil panic.
	entry, err = logical.StorageEntryJSON(databaseStaticRolePath+"incomplete", &roleEntry{})
	require.NoError(t, err)
	require.NoError(t, storage.Put(t.Context(), entry))

	createRole(t, b, storage, mockDB, "valid")

	b.credRotationQueue = queue.New()
	b.populateQueue(t.Context(), storage)

	require.Equal(t, 1, b.credRotationQueue.Len())

	item, err := b.popFromRotationQueue()
	require.NoError(t, err)
	require.NotNil(t, item)
	require.Equal(t, "valid", item.Key)
}

func TestBackend_StaticRole_Rotate_Invalid_Role(t *testing.T) {
	cluster, sys := getCluster(t)
	defer cluster.Cleanup()

	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	config.System = sys

	lb, err := Factory(t.Context(), config)
	require.NoError(t, err)
	b, ok := lb.(*databaseBackend)
	if !ok {
		t.Fatal("could not convert to db backend")
	}
	defer b.Cleanup(t.Context())

	cleanup, connURL := postgreshelper.PrepareTestContainer(t, "")
	defer cleanup()

	// create the database user
	createTestPGUser(t, connURL, dbUser, dbUserDefaultPassword, testRoleStaticCreate)

	verifyPgConn(t, dbUser, dbUserDefaultPassword, connURL)

	// Configure a connection
	data := map[string]any{
		"connection_url":    connURL,
		"plugin_name":       "postgresql-database-plugin",
		"verify_connection": false,
		"allowed_roles":     []string{"*"},
		"name":              "plugin-test",
	}

	req := &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/plugin-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err := b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	data = map[string]any{
		"name":                "plugin-role-test",
		"db_name":             "plugin-test",
		"rotation_statements": testRoleStaticUpdate,
		"username":            dbUser,
		"rotation_period":     "5400s",
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "static-roles/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}

	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	// Pop manually key to emulate a queue without existing key
	b.credRotationQueue.PopByKey("plugin-role-test")

	// Make sure queue is empty
	if b.credRotationQueue.Len() != 0 {
		t.Fatalf("expected queue length to be 0 but is %d", b.credRotationQueue.Len())
	}

	// Trigger rotation
	data = map[string]any{"name": "plugin-role-test"}
	req = &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "rotate-role/plugin-role-test",
		Storage:   config.StorageView,
		Data:      data,
	}
	resp, err = b.HandleRequest(namespace.RootContext(t.Context()), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	// Check if key is in queue
	if b.credRotationQueue.Len() != 1 {
		t.Fatalf("expected queue length to be 1 but is %d", b.credRotationQueue.Len())
	}
}

func TestRollsPasswordForwardsUsingWAL(t *testing.T) {
	ctx := t.Context()
	b, storage, mockDB := getBackend(t)
	defer b.Cleanup(ctx)
	configureDBMount(t, storage)
	createRole(t, b, storage, mockDB, "hashicorp")

	role, err := b.StaticRole(ctx, storage, "hashicorp")
	require.NoError(t, err)
	oldPassword := role.StaticAccount.Password

	generateWALFromFailedRotation(t, b, storage, mockDB, "hashicorp")

	walIDs := requireWALs(t, storage, 1)
	wal, err := b.findStaticWAL(ctx, storage, walIDs[0])
	require.NoError(t, err)
	role, err = b.StaticRole(ctx, storage, "hashicorp")
	require.NoError(t, err)
	// Role's password should still be the WAL's old password
	if role.StaticAccount.Password != oldPassword {
		t.Fatal(role.StaticAccount.Password, oldPassword)
	}

	rotateRole(t, b, storage, mockDB, "hashicorp")

	role, err = b.StaticRole(ctx, storage, "hashicorp")
	require.NoError(t, err)
	if role.StaticAccount.Password != wal.NewPassword {
		t.Fatal("role password", role.StaticAccount.Password, "WAL new password", wal.NewPassword)
	}
	// WAL should be cleared by the successful rotate
	requireWALs(t, storage, 0)
}

func TestStoredWALsCorrectlyProcessed(t *testing.T) {
	const walNewPassword = "new-password-from-wal"
	for _, tc := range []struct {
		name              string
		shouldRotate      bool
		wal               *setCredentialsWAL
		sinceLastRotation time.Duration
	}{
		{
			"WAL is kept and used for roll forward",
			true,
			&setCredentialsWAL{
				RoleName:          "hashicorp",
				Username:          "hashicorp",
				NewPassword:       walNewPassword,
				LastVaultRotation: time.Now().Add(time.Hour),
			},
			24 * time.Hour,
		},
		{
			"zero-time WAL is discarded on load",
			false,
			&setCredentialsWAL{
				RoleName:          "hashicorp",
				Username:          "hashicorp",
				NewPassword:       walNewPassword,
				LastVaultRotation: time.Time{},
			},
			time.Minute,
		},
		{
			"empty-password WAL is kept but a new password is generated",
			true,
			&setCredentialsWAL{
				RoleName:          "hashicorp",
				Username:          "hashicorp",
				NewPassword:       "",
				LastVaultRotation: time.Now().Add(time.Hour),
			},
			24 * time.Hour,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			config := logical.TestBackendConfig()
			storage := &logical.InmemStorage{}
			config.StorageView = storage
			b := Backend(config)
			defer b.Cleanup(ctx)
			mockDB := setupMockDB(b)
			if err := b.Setup(ctx, config); err != nil {
				t.Fatal(err)
			}
			b.credRotationQueue = queue.New()
			configureDBMount(t, config.StorageView)
			createRole(t, b, config.StorageView, mockDB, "hashicorp")
			role, err := b.StaticRole(ctx, config.StorageView, "hashicorp")
			require.NoError(t, err)
			// force last rotation `sinceLastRotation` in the past and
			// next rotation according to `createRole` `rotation_period` of 24 hours
			role.StaticAccount.LastVaultRotation = time.Now().Add(-tc.sinceLastRotation)
			role.StaticAccount.NextVaultRotation = time.Now().Add(-tc.sinceLastRotation + 24*time.Hour)
			input := &setStaticAccountInput{
				RoleName: "hashicorp",
				Role:     role,
			}
			mockDB.On("UpdateUser", mock.Anything, mock.Anything).
				Return(v5.UpdateUserResponse{}, nil).
				Once()
			_, err = b.setStaticAccount(ctx, storage, input)
			require.NoError(t, err)
			role, err = b.StaticRole(ctx, config.StorageView, "hashicorp")
			require.NoError(t, err)
			initialPassword := role.StaticAccount.Password

			// Set up a WAL for our test case
			framework.PutWAL(ctx, config.StorageView, staticWALKey, tc.wal)
			requireWALs(t, config.StorageView, 1)
			// Reset the rotation queue to simulate startup memory state
			b.credRotationQueue = queue.New()

			// Now finish the startup process by populating the queue, which should discard the WAL
			b.initQueue(ctx, config, consts.ReplicationUnknown)

			if tc.shouldRotate {
				requireWALs(t, storage, 1)
			} else {
				requireWALs(t, storage, 0)
			}

			// Run one tick
			mockDB.On("UpdateUser", mock.Anything, mock.Anything).
				Return(v5.UpdateUserResponse{}, nil).
				Once()
			b.rotateCredentials(ctx, storage)
			requireWALs(t, storage, 0)

			role, err = b.StaticRole(ctx, storage, "hashicorp")
			require.NoError(t, err)
			item, err := b.popFromRotationQueueByKey("hashicorp")
			require.NoError(t, err)

			if tc.shouldRotate {
				if tc.wal.NewPassword != "" {
					// Should use WAL's new_password field
					if role.StaticAccount.Password != walNewPassword {
						t.Fatal()
					}
				} else {
					// Should rotate but ignore WAL's new_password field
					if role.StaticAccount.Password == initialPassword {
						t.Fatal()
					}
					if role.StaticAccount.Password == walNewPassword {
						t.Fatal()
					}
				}
			} else {
				// Ensure the role was not promoted for early rotation
				if item.Priority < time.Now().Add(time.Hour).Unix() {
					t.Fatal("priority should be for about a week away, but was", item.Priority)
				}
				if role.StaticAccount.Password != initialPassword {
					t.Fatal("password should not have been rotated yet")
				}
			}
		})
	}
}

func TestDeletesOlderWALsOnLoad(t *testing.T) {
	ctx := t.Context()
	b, storage, mockDB := getBackend(t)
	defer b.Cleanup(ctx)
	configureDBMount(t, storage)
	createRole(t, b, storage, mockDB, "hashicorp")

	// Create 4 WALs, with a clear winner for most recent.
	wal := &setCredentialsWAL{
		RoleName:          "hashicorp",
		Username:          "hashicorp",
		NewPassword:       "some-new-password",
		LastVaultRotation: time.Now(),
	}
	for range 3 {
		_, err := framework.PutWAL(ctx, storage, staticWALKey, wal)
		require.NoError(t, err)
	}
	time.Sleep(2 * time.Second)
	// We expect this WAL to have the latest createdAt timestamp
	walID, err := framework.PutWAL(ctx, storage, staticWALKey, wal)
	require.NoError(t, err)
	requireWALs(t, storage, 4)

	walMap, err := b.loadStaticWALs(ctx, storage)
	require.NoError(t, err)
	if len(walMap) != 1 || walMap["hashicorp"] == nil || walMap["hashicorp"].walID != walID {
		t.Fatal()
	}
	requireWALs(t, storage, 1)
}

func generateWALFromFailedRotation(t *testing.T, b *databaseBackend, storage logical.Storage, mockDB *mockNewDatabase, roleName string) {
	t.Helper()
	mockDB.On("UpdateUser", mock.Anything, mock.Anything).
		Return(v5.UpdateUserResponse{}, errors.New("forced error")).
		Once()
	_, err := b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "rotate-role/" + roleName,
		Storage:   storage,
	})
	if err == nil {
		t.Fatal("expected error")
	}
}

func rotateRole(t *testing.T, b *databaseBackend, storage logical.Storage, mockDB *mockNewDatabase, roleName string) {
	t.Helper()
	mockDB.On("UpdateUser", mock.Anything, mock.Anything).
		Return(v5.UpdateUserResponse{}, nil).
		Once()
	resp, err := b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "rotate-role/" + roleName,
		Storage:   storage,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatal(resp, err)
	}
}

// returns a slice of the WAL IDs in storage
func requireWALs(t *testing.T, storage logical.Storage, expectedCount int) []string {
	t.Helper()
	wals, err := storage.List(t.Context(), "wal/")
	require.NoError(t, err)
	if len(wals) != expectedCount {
		t.Fatal("expected WALs", expectedCount, "got", len(wals))
	}

	return wals
}

func getBackend(t *testing.T) (*databaseBackend, logical.Storage, *mockNewDatabase) {
	t.Helper()
	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	// Create and init the backend ourselves instead of using a Factory because
	// the factory function kicks off threads that cause racy tests.
	b := Backend(config)
	if err := b.Setup(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	b.credRotationQueue = queue.New()
	b.populateQueue(t.Context(), config.StorageView)

	mockDB := setupMockDB(b)

	return b, config.StorageView, mockDB
}

func setupMockDB(b *databaseBackend) *mockNewDatabase {
	mockDB := &mockNewDatabase{}
	mockDB.On("Initialize", mock.Anything, mock.Anything).Return(v5.InitializeResponse{}, nil)
	mockDB.On("Close").Return(nil)
	mockDB.On("Type").Return("mock", nil)
	dbw := databaseVersionWrapper{
		v5: mockDB,
	}

	dbi := &dbPluginInstance{
		database: dbw,
		id:       "foo-id",
		name:     "mockV5",
	}
	b.connections["mockv5"] = dbi

	return mockDB
}

// configureDBMount puts config directly into storage to avoid the DB engine's
// plugin init code paths, allowing us to use a manually populated mock DB object.
func configureDBMount(t *testing.T, storage logical.Storage) {
	t.Helper()
	entry, err := logical.StorageEntryJSON("config/mockv5", &DatabaseConfig{
		AllowedRoles: []string{"*"},
	})
	require.NoError(t, err)

	err = storage.Put(t.Context(), entry)
	require.NoError(t, err)
}

// capturePasswords captures the current passwords at the time of calling, and
// returns a map of username / passwords building off of the input map
func capturePasswords(t *testing.T, b logical.Backend, config *logical.BackendConfig, testCases []string, pws map[string][]string) map[string][]string {
	new := make(map[string][]string, 0)
	for _, tc := range testCases {
		// Read the role
		roleName := "plugin-static-role-" + tc
		req := &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "static-creds/" + roleName,
			Storage:   config.StorageView,
		}
		resp, err := b.HandleRequest(namespace.RootContext(t.Context()), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("err:%s resp:%#v\n", err, resp)
		}

		username := resp.Data["username"].(string)
		password := resp.Data["password"].(string)
		if username == "" || password == "" {
			t.Fatalf("expected both username/password for (%s), got (%s), (%s)", roleName, username, password)
		}
		new[roleName] = append(new[roleName], password)
	}

	for k, v := range new {
		pws[k] = append(pws[k], v...)
	}

	return pws
}

func newBoolPtr(b bool) *bool {
	v := b
	return &v
}

//
// rotation_schedule and rotation_window testing
//

// TestMain makes rotation schedules without a time zone (no CRON_TZ= or TZ=
// prefix) fall back to UTC instead of the local time zone of the machine
// running the tests, so that results do not depend on it nor on its DST clock
// changes.
func TestMain(m *testing.M) {
	time.Local = time.UTC
	os.Exit(m.Run())
}

// dailyScheduleAt returns a cron expression firing every day at the hour and
// minute of the given time, along with that occurrence.
func dailyScheduleAt(at time.Time) (string, time.Time) {
	occurrence := at.Truncate(time.Minute)
	return fmt.Sprintf("%d %d * * *", occurrence.Minute(), occurrence.Hour()), occurrence
}

// allowRotations lets the mock database accept any number of password changes,
// so that tests can assert on how many of them actually happened.
func allowRotations(mockDB *mockNewDatabase) {
	mockDB.On("UpdateUser", mock.Anything, mock.Anything).
		Return(v5.UpdateUserResponse{}, nil).
		Maybe()
}

// writeStaticRole creates or updates a static role on the mock database and
// returns the raw response, leaving it to the caller to decide what to expect.
func writeStaticRole(t *testing.T, b *databaseBackend, storage logical.Storage, op logical.Operation, roleName string, data map[string]any) (*logical.Response, error) {
	t.Helper()
	reqData := map[string]any{
		"username": roleName,
		"db_name":  "mockv5",
	}
	maps.Copy(reqData, data)

	return b.HandleRequest(t.Context(), &logical.Request{
		Operation: op,
		Path:      "static-roles/" + roleName,
		Storage:   storage,
		Data:      reqData,
	})
}

func requireWriteStaticRole(t *testing.T, b *databaseBackend, storage logical.Storage, op logical.Operation, roleName string, data map[string]any) {
	t.Helper()
	resp, err := writeStaticRole(t, b, storage, op, roleName, data)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}
}

func readStaticPath(t *testing.T, b *databaseBackend, storage logical.Storage, path string) map[string]any {
	t.Helper()
	resp, err := b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      path,
		Storage:   storage,
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	return resp.Data
}

func requireStaticAccount(t *testing.T, b *databaseBackend, storage logical.Storage, roleName string) *staticAccount {
	t.Helper()
	role, err := b.StaticRole(t.Context(), storage, roleName)
	require.NoError(t, err)
	require.NotNil(t, role)

	return role.StaticAccount
}

// rotationPriority returns the priority of the role in the rotation queue,
// which is the Unix time of its next rotation.
func rotationPriority(t *testing.T, b *databaseBackend, roleName string) int64 {
	t.Helper()
	item, err := b.popFromRotationQueueByKey(roleName)
	require.NoError(t, err)
	require.NoError(t, b.pushItem(item))

	return item.Priority
}

// setRotationTimes rewrites the last and next rotation times of a role, both in
// storage and in the rotation queue, as if the role had been waiting since then.
func setRotationTimes(t *testing.T, b *databaseBackend, storage logical.Storage, roleName string, last, next time.Time) {
	t.Helper()
	role, err := b.StaticRole(t.Context(), storage, roleName)
	require.NoError(t, err)
	require.NotNil(t, role)

	role.StaticAccount.LastVaultRotation = last
	role.StaticAccount.NextVaultRotation = next
	entry, err := logical.StorageEntryJSON(databaseStaticRolePath+roleName, role)
	require.NoError(t, err)
	require.NoError(t, storage.Put(t.Context(), entry))

	item, err := b.popFromRotationQueueByKey(roleName)
	require.NoError(t, err)
	item.Priority = next.Unix()
	require.NoError(t, b.pushItem(item))
}

func TestStaticRole_RotationSchedule_Validation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		data         map[string]any
		wantSchedule string
		wantErr      bool
	}{
		{
			name:         "standard 5 fields",
			data:         map[string]any{"rotation_schedule": "0 0 * * SAT"},
			wantSchedule: "0 0 * * SAT",
		},
		{
			name:         "surrounding spaces are trimmed",
			data:         map[string]any{"rotation_schedule": "  0 0 * * SAT  "},
			wantSchedule: "0 0 * * SAT",
		},
		{
			name:         "leading seconds field",
			data:         map[string]any{"rotation_schedule": "30 0 0 * * SAT"},
			wantSchedule: "30 0 0 * * SAT",
		},
		{
			name:         "descriptor",
			data:         map[string]any{"rotation_schedule": "@daily"},
			wantSchedule: "@daily",
		},
		{
			name:         "every descriptor",
			data:         map[string]any{"rotation_schedule": "@every 12h"},
			wantSchedule: "@every 12h",
		},
		{
			name:         "CRON_TZ prefix",
			data:         map[string]any{"rotation_schedule": "CRON_TZ=Asia/Tokyo 30 04 * * *"},
			wantSchedule: "CRON_TZ=Asia/Tokyo 30 04 * * *",
		},
		{
			name:         "TZ prefix",
			data:         map[string]any{"rotation_schedule": "TZ=Asia/Tokyo 30 04 * * *"},
			wantSchedule: "TZ=Asia/Tokyo 30 04 * * *",
		},
		{
			name:         "schedule with minimum window",
			data:         map[string]any{"rotation_schedule": "0 0 * * SAT", "rotation_window": "1h"},
			wantSchedule: "0 0 * * SAT",
		},
		{
			name:         "schedule window shorter than min interval",
			data:         map[string]any{"rotation_schedule": "0 */2 * * *", "rotation_window": "1h59m"},
			wantSchedule: "0 */2 * * *",
		},
		{
			// Without time zone, 02:30 falls back to UTC, which has no DST
			name:         "schedule window without time zone",
			data:         map[string]any{"rotation_schedule": "30 2 * * *", "rotation_window": "2h"},
			wantSchedule: "30 2 * * *",
		},
		{
			name: "period with window",
			data: map[string]any{"rotation_period": "2h", "rotation_window": "1h"},
		},
		{
			name:    "neither period nor schedule",
			data:    map[string]any{},
			wantErr: true,
		},
		{
			name:    "window alone",
			data:    map[string]any{"rotation_window": "1h"},
			wantErr: true,
		},
		{
			name:    "both period and schedule",
			data:    map[string]any{"rotation_period": "2h", "rotation_schedule": "0 0 * * SAT"},
			wantErr: true,
		},
		{
			name:    "empty schedule",
			data:    map[string]any{"rotation_schedule": "   "},
			wantErr: true,
		},
		{
			name:    "not a cron expression",
			data:    map[string]any{"rotation_schedule": "every saturday"},
			wantErr: true,
		},
		{
			name:    "too many fields",
			data:    map[string]any{"rotation_schedule": "0 0 0 * * SAT 2026"},
			wantErr: true,
		},
		{
			name:    "out of range field",
			data:    map[string]any{"rotation_schedule": "0 25 * * *"},
			wantErr: true,
		},
		{
			name:    "unknown time zone",
			data:    map[string]any{"rotation_schedule": "CRON_TZ=Nowhere/Land 0 0 * * *"},
			wantErr: true,
		},
		{
			name:    "schedule occurring more often than queue tick",
			data:    map[string]any{"rotation_schedule": "*/4 * * * * *"},
			wantErr: true,
		},
		{
			name:    "period shorter than queue tick",
			data:    map[string]any{"rotation_period": "4s"},
			wantErr: true,
		},
		{
			name:    "schedule window below minimum",
			data:    map[string]any{"rotation_schedule": "0 0 * * SAT", "rotation_window": "30m"},
			wantErr: true,
		},
		{
			name:    "schedule with negative window",
			data:    map[string]any{"rotation_schedule": "0 0 * * SAT", "rotation_window": -3600},
			wantErr: true,
		},
		{
			name:    "schedule window equal to min interval",
			data:    map[string]any{"rotation_schedule": "0 */2 * * *", "rotation_window": "2h"},
			wantErr: true,
		},
		{
			name:    "schedule window longer than min interval",
			data:    map[string]any{"rotation_schedule": "0 */2 * * *", "rotation_window": "3h"},
			wantErr: true,
		},
		{
			// 02:30 happens twice, one hour apart, when Paris clocks go back
			name:    "schedule window longer than min interval across DST",
			data:    map[string]any{"rotation_schedule": "CRON_TZ=Europe/Paris 30 2 * * *", "rotation_window": "2h"},
			wantErr: true,
		},
		{
			name:    "period window below minimum",
			data:    map[string]any{"rotation_period": "2h", "rotation_window": "30m"},
			wantErr: true,
		},
		{
			name:    "period window equal to period",
			data:    map[string]any{"rotation_period": "2h", "rotation_window": "2h"},
			wantErr: true,
		},
		{
			name:    "period window longer than period",
			data:    map[string]any{"rotation_period": "2h", "rotation_window": "3h"},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			b, storage, mockDB := getBackend(t)
			defer b.Cleanup(ctx)
			configureDBMount(t, storage)
			allowRotations(mockDB)

			resp, err := writeStaticRole(t, b, storage, logical.CreateOperation, "testrolename", tc.data)
			if tc.wantErr {
				if err == nil && (resp == nil || !resp.IsError()) {
					t.Fatalf("expected an error, got resp:%#v", resp)
				}

				// A rejected role must leave nothing behind
				role, err := b.StaticRole(ctx, storage, "testrolename")
				require.NoError(t, err)
				require.Nil(t, role)
				require.Equal(t, 0, b.credRotationQueue.Len())
				mockDB.AssertNumberOfCalls(t, "UpdateUser", 0)
				return
			}
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("err:%s resp:%#v\n", err, resp)
			}

			data := readStaticPath(t, b, storage, "static-roles/testrolename")
			if tc.wantSchedule != "" {
				require.Equal(t, tc.wantSchedule, data["rotation_schedule"])
				require.NotContains(t, data, "rotation_period")
			} else {
				require.NotContains(t, data, "rotation_schedule")
				require.Contains(t, data, "rotation_period")
			}
			require.Equal(t, 1, b.credRotationQueue.Len())
			mockDB.AssertNumberOfCalls(t, "UpdateUser", 1)
		})
	}
}

// Roles report the parameters they were created with, as well as a next
// rotation time matching both the schedule and the rotation queue.
func TestStaticRole_RotationSchedule_Read(t *testing.T) {
	ctx := t.Context()
	b, storage, mockDB := getBackend(t)
	defer b.Cleanup(ctx)
	configureDBMount(t, storage)
	allowRotations(mockDB)

	start := time.Now()
	schedule, occurrence := dailyScheduleAt(start.Add(12 * time.Hour))

	requireWriteStaticRole(t, b, storage, logical.CreateOperation, "scheduled", map[string]any{
		"rotation_schedule": schedule,
		"rotation_window":   "2h",
	})
	requireWriteStaticRole(t, b, storage, logical.CreateOperation, "scheduled-no-window", map[string]any{
		"rotation_schedule": schedule,
	})
	requireWriteStaticRole(t, b, storage, logical.CreateOperation, "periodic", map[string]any{
		"rotation_period": "4h",
		"rotation_window": "1h",
	})
	requireWriteStaticRole(t, b, storage, logical.CreateOperation, "periodic-no-window", map[string]any{
		"rotation_period": "4h",
	})

	for _, roleName := range []string{"scheduled", "scheduled-no-window"} {
		for _, path := range []string{"static-roles/", "static-creds/"} {
			data := readStaticPath(t, b, storage, path+roleName)
			require.Equal(t, schedule, data["rotation_schedule"], path+roleName)
			require.NotContains(t, data, "rotation_period", path+roleName)
			if roleName == "scheduled" {
				require.Equal(t, (2 * time.Hour).Seconds(), data["rotation_window"], path+roleName)
			} else {
				require.NotContains(t, data, "rotation_window", path+roleName)
			}

			last := data["last_vault_rotation"].(time.Time)
			require.False(t, last.Before(start), path+roleName)
			require.False(t, last.After(time.Now()), path+roleName)
			next := data["next_vault_rotation"].(time.Time)
			require.True(t, next.Equal(occurrence), "%s: next rotation %s, expected %s", path+roleName, next, occurrence)
		}

		ttl := readStaticPath(t, b, storage, "static-creds/"+roleName)["ttl"].(float64)
		require.Greater(t, ttl, (11 * time.Hour).Seconds())
		require.LessOrEqual(t, ttl, (12 * time.Hour).Seconds())

		require.Equal(t, occurrence.Unix(), rotationPriority(t, b, roleName))
	}

	for _, roleName := range []string{"periodic", "periodic-no-window"} {
		var next time.Time
		for _, path := range []string{"static-roles/", "static-creds/"} {
			data := readStaticPath(t, b, storage, path+roleName)
			require.Equal(t, (4 * time.Hour).Seconds(), data["rotation_period"], path+roleName)
			require.NotContains(t, data, "rotation_schedule", path+roleName)
			if roleName == "periodic" {
				require.Equal(t, time.Hour.Seconds(), data["rotation_window"], path+roleName)
			} else {
				require.NotContains(t, data, "rotation_window", path+roleName)
			}

			// The next rotation is one period after the last one, give or
			// take the sub-second part of the last rotation time.
			last := data["last_vault_rotation"].(time.Time)
			next = data["next_vault_rotation"].(time.Time)
			require.WithinDuration(t, last.Add(4*time.Hour), next, time.Second, path+roleName)
		}

		require.Equal(t, next.Unix(), rotationPriority(t, b, roleName))
	}

	// A restart rebuilds the queue from storage with the same rotation times
	b.credRotationQueue = queue.New()
	b.populateQueue(ctx, storage)
	require.Equal(t, 4, b.credRotationQueue.Len())
	for _, roleName := range []string{"scheduled", "scheduled-no-window", "periodic", "periodic-no-window"} {
		next := requireStaticAccount(t, b, storage, roleName).NextVaultRotation
		require.Equal(t, next.Unix(), rotationPriority(t, b, roleName), roleName)
	}

	// Nothing is due yet
	b.rotateCredentials(ctx, storage)
	mockDB.AssertNumberOfCalls(t, "UpdateUser", 4)
}

// Updating a role switches between rotation_period and rotation_schedule and
// reschedules the next rotation, without rotating the password.
func TestStaticRole_RotationSchedule_Update(t *testing.T) {
	ctx := t.Context()
	b, storage, mockDB := getBackend(t)
	defer b.Cleanup(ctx)
	configureDBMount(t, storage)
	allowRotations(mockDB)

	requireWriteStaticRole(t, b, storage, logical.CreateOperation, "testrolename", map[string]any{
		"rotation_period": "24h",
	})
	created := requireStaticAccount(t, b, storage, "testrolename")

	requireUntouched := func(t *testing.T) {
		t.Helper()
		account := requireStaticAccount(t, b, storage, "testrolename")
		require.Equal(t, created.Password, account.Password)
		require.True(t, created.LastVaultRotation.Equal(account.LastVaultRotation))
		mockDB.AssertNumberOfCalls(t, "UpdateUser", 1)
	}

	// The steps below build on each other
	var schedule string
	var occurrence time.Time

	t.Run("period to schedule", func(t *testing.T) {
		schedule, occurrence = dailyScheduleAt(time.Now().Add(12 * time.Hour))
		requireWriteStaticRole(t, b, storage, logical.UpdateOperation, "testrolename", map[string]any{
			"rotation_schedule": schedule,
			"rotation_window":   "2h",
		})
		data := readStaticPath(t, b, storage, "static-roles/testrolename")
		require.Equal(t, schedule, data["rotation_schedule"])
		require.NotContains(t, data, "rotation_period")
		require.Equal(t, (2 * time.Hour).Seconds(), data["rotation_window"])
		next := data["next_vault_rotation"].(time.Time)
		require.True(t, next.Equal(occurrence), "next rotation %s, expected %s", next, occurrence)
		require.Equal(t, occurrence.Unix(), rotationPriority(t, b, "testrolename"))
		requireUntouched(t)
	})

	t.Run("schedule alone keeps the window", func(t *testing.T) {
		schedule, occurrence = dailyScheduleAt(time.Now().Add(6 * time.Hour))
		requireWriteStaticRole(t, b, storage, logical.UpdateOperation, "testrolename", map[string]any{
			"rotation_schedule": schedule,
		})
		data := readStaticPath(t, b, storage, "static-roles/testrolename")
		require.Equal(t, schedule, data["rotation_schedule"])
		require.Equal(t, (2 * time.Hour).Seconds(), data["rotation_window"])
		next := data["next_vault_rotation"].(time.Time)
		require.True(t, next.Equal(occurrence), "next rotation %s, expected %s", next, occurrence)
		require.Equal(t, occurrence.Unix(), rotationPriority(t, b, "testrolename"))
		requireUntouched(t)
	})

	t.Run("window alone keeps the schedule", func(t *testing.T) {
		requireWriteStaticRole(t, b, storage, logical.UpdateOperation, "testrolename", map[string]any{
			"rotation_window": "1h",
		})
		data := readStaticPath(t, b, storage, "static-roles/testrolename")
		require.Equal(t, schedule, data["rotation_schedule"])
		require.NotContains(t, data, "rotation_period")
		require.Equal(t, time.Hour.Seconds(), data["rotation_window"])
		next := data["next_vault_rotation"].(time.Time)
		require.True(t, next.Equal(occurrence), "next rotation %s, expected %s", next, occurrence)
		require.Equal(t, occurrence.Unix(), rotationPriority(t, b, "testrolename"))
		requireUntouched(t)
	})

	t.Run("invalid updates leave the role as it was", func(t *testing.T) {
		before := readStaticPath(t, b, storage, "static-roles/testrolename")
		priority := rotationPriority(t, b, "testrolename")

		for _, tc := range []struct {
			name string
			data map[string]any
		}{
			{"both period and schedule", map[string]any{"rotation_period": "2h", "rotation_schedule": "0 0 * * SAT"}},
			{"empty schedule", map[string]any{"rotation_schedule": ""}},
			{"invalid schedule", map[string]any{"rotation_schedule": "every saturday"}},
			{"window below minimum", map[string]any{"rotation_window": "30m"}},
			{"period below window", map[string]any{"rotation_period": "1h"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resp, err := writeStaticRole(t, b, storage, logical.UpdateOperation, "testrolename", tc.data)
				if err == nil && (resp == nil || !resp.IsError()) {
					t.Errorf("expected an error, got resp:%#v", resp)
				}
				require.Equal(t, before, readStaticPath(t, b, storage, "static-roles/testrolename"))
				require.Equal(t, priority, rotationPriority(t, b, "testrolename"))
				requireUntouched(t)
			})
		}
	})

	t.Run("schedule to period", func(t *testing.T) {
		requireWriteStaticRole(t, b, storage, logical.UpdateOperation, "testrolename", map[string]any{
			"rotation_period": "4h",
		})
		data := readStaticPath(t, b, storage, "static-roles/testrolename")
		require.Equal(t, (4 * time.Hour).Seconds(), data["rotation_period"])
		require.NotContains(t, data, "rotation_schedule")
		require.Equal(t, time.Hour.Seconds(), data["rotation_window"])
		next := data["next_vault_rotation"].(time.Time)
		require.WithinDuration(t, created.LastVaultRotation.Add(4*time.Hour), next, time.Second)
		require.Equal(t, next.Unix(), rotationPriority(t, b, "testrolename"))
		requireUntouched(t)
	})

	t.Run("zero window removes the restriction", func(t *testing.T) {
		requireWriteStaticRole(t, b, storage, logical.UpdateOperation, "testrolename", map[string]any{
			"rotation_window": 0,
		})
		data := readStaticPath(t, b, storage, "static-roles/testrolename")
		require.Equal(t, (4 * time.Hour).Seconds(), data["rotation_period"])
		require.NotContains(t, data, "rotation_window")
		requireUntouched(t)
	})
}

// The periodic function rotates a scheduled role each time its schedule fires.
func TestStaticRole_RotationSchedule_Rotates(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	b, storage, mockDB := getBackend(t)
	defer b.Cleanup(ctx)
	configureDBMount(t, storage)
	allowRotations(mockDB)

	// Every 5 seconds, using the optional seconds field
	requireWriteStaticRole(t, b, storage, logical.CreateOperation, "testrolename", map[string]any{
		"rotation_schedule": "*/5 * * * * *",
	})

	previous := requireStaticAccount(t, b, storage, "testrolename")
	for range 2 {
		require.True(t, previous.NextVaultRotation.After(previous.LastVaultRotation))
		require.LessOrEqual(t, previous.NextVaultRotation.Sub(previous.LastVaultRotation), 5*time.Second)
		require.Zero(t, previous.NextVaultRotation.Second()%5)
		require.Equal(t, previous.NextVaultRotation.Unix(), rotationPriority(t, b, "testrolename"))

		var rotated *staticAccount
		require.Eventually(t, func() bool {
			b.rotateCredentials(ctx, storage)
			rotated = requireStaticAccount(t, b, storage, "testrolename")
			return rotated.Password != previous.Password
		}, 11*time.Second, 100*time.Millisecond)

		// Not rotated before the schedule fired
		// rotated.LastVaultRotation >= previous.NextVaultRotation
		require.False(t, rotated.LastVaultRotation.Compare(previous.NextVaultRotation) == -1,
			"rotated at %s, before the scheduled %s", rotated.LastVaultRotation, previous.NextVaultRotation)
		previous = rotated
	}
	mockDB.AssertNumberOfCalls(t, "UpdateUser", 3)
}

// A rotation that is due only happens within rotation_window of its scheduled
// time. Past that, the role waits for the next scheduled time.
func TestStaticRole_RotationWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		// period is the rotation_period. Zero makes the role use a daily
		// rotation_schedule instead.
		period time.Duration
		window time.Duration
		// overdue is how long ago the rotation was scheduled
		overdue    time.Duration
		wantRotate bool
	}{
		{name: "schedule without window", overdue: 2 * time.Hour, wantRotate: true},
		{name: "schedule within window", window: time.Hour, overdue: 10 * time.Minute, wantRotate: true},
		{name: "schedule within longer window", window: 3 * time.Hour, overdue: 2 * time.Hour, wantRotate: true},
		{name: "schedule past window", window: time.Hour, overdue: 2 * time.Hour, wantRotate: false},
		{name: "period without window", period: 4 * time.Hour, overdue: 2 * time.Hour, wantRotate: true},
		{name: "period within window", period: 4 * time.Hour, window: time.Hour, overdue: 10 * time.Minute, wantRotate: true},
		{name: "period past window", period: 4 * time.Hour, window: time.Hour, overdue: 2 * time.Hour, wantRotate: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			b, storage, mockDB := getBackend(t)
			defer b.Cleanup(ctx)
			configureDBMount(t, storage)
			allowRotations(mockDB)

			data := map[string]any{"rotation_window": int(tc.window.Seconds())}
			interval := tc.period
			scheduled := time.Now().Add(-tc.overdue)
			if tc.period != 0 {
				data["rotation_period"] = int(tc.period.Seconds())
			} else {
				data["rotation_schedule"], scheduled = dailyScheduleAt(scheduled)
				interval = 24 * time.Hour
			}
			requireWriteStaticRole(t, b, storage, logical.CreateOperation, "testrolename", data)
			created := requireStaticAccount(t, b, storage, "testrolename")

			// Pretend the role was last rotated one interval before the
			// rotation that is now overdue.
			previous := scheduled.Add(-interval)
			setRotationTimes(t, b, storage, "testrolename", previous, scheduled)

			start := time.Now()
			b.rotateCredentials(ctx, storage)
			end := time.Now()

			account := requireStaticAccount(t, b, storage, "testrolename")
			priority := rotationPriority(t, b, "testrolename")
			require.Greater(t, priority, end.Unix(), "role must be queued for a future rotation")

			if !tc.wantRotate {
				mockDB.AssertNumberOfCalls(t, "UpdateUser", 1)
				require.Equal(t, created.Password, account.Password, "password was rotated outside of its window")
				require.True(t, account.LastVaultRotation.Equal(previous),
					"last rotation %s, expected it to remain %s", account.LastVaultRotation, previous)
				if tc.period == 0 {
					require.Equal(t, scheduled.Add(interval).Unix(), priority)
				} else {
					require.LessOrEqual(t, priority, end.Add(interval).Unix())
				}
				return
			}

			mockDB.AssertNumberOfCalls(t, "UpdateUser", 2)
			require.NotEqual(t, created.Password, account.Password, "password was not rotated")
			require.False(t, account.LastVaultRotation.Before(start))
			require.False(t, account.LastVaultRotation.After(end))
			if tc.period == 0 {
				next := scheduled.Add(interval)
				require.True(t, account.NextVaultRotation.Equal(next),
					"next rotation %s, expected %s", account.NextVaultRotation, next)
			} else {
				// periodic scheduling keeps alignment to the originally intended rotation, even it did happen later in the window
				require.WithinDuration(t, account.LastVaultRotation.Add(interval-tc.overdue), account.NextVaultRotation, time.Second)
			}
			require.Equal(t, account.NextVaultRotation.Unix(), priority)

			// The role is not rotated again until then
			b.rotateCredentials(ctx, storage)
			mockDB.AssertNumberOfCalls(t, "UpdateUser", 2)
		})
	}
}
