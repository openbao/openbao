// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package kv

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-test/deep"
	"github.com/stretchr/testify/require"

	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/helper/logging"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
)

func getBackend(t *testing.T) (logical.Backend, logical.Storage) {
	config := &logical.BackendConfig{
		Logger:      logging.NewVaultLogger(log.Trace),
		System:      &logical.StaticSystemView{},
		StorageView: &logical.InmemStorage{},
		BackendUUID: "test",
	}

	b, err := VersionedKVFactory(t.Context(), config)
	require.NoError(t, err)

	// Wait for the upgrade to finish.
	select {
	case <-b.(*versionedKVBackend).upgrading:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout expired waiting for upgrade")
	}

	return b, config.StorageView
}

// getKeySet will produce a set of the keys that exist in m
func getKeySet(m map[string]any) map[string]struct{} {
	set := make(map[string]struct{})

	for k := range m {
		set[k] = struct{}{}
	}

	return set
}

// expectedMetadataKeys produces a deterministic set of expected
// metadata keys to ensure consistent shape across all endpoints
func expectedMetadataKeys() map[string]struct{} {
	return map[string]struct{}{
		"version":         {},
		"created_time":    {},
		"deletion_time":   {},
		"destroyed":       {},
		"custom_metadata": {},
	}
}

func TestVersionedKV_Data_Put(t *testing.T) {
	b, storage := getBackend(t)

	customMetadata := map[string]string{
		"foo": "abc",
		"bar": "def",
	}

	metadata := map[string]any{
		"custom_metadata": customMetadata,
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      metadata,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("metadata CreateOperation request failed, err: %s, resp %#v", err, resp)
	}

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data CreateOperation request failed, err: %s, resp %#v", err, resp)
	}

	if diff := deep.Equal(getKeySet(resp.Data), expectedMetadataKeys()); len(diff) > 0 {
		t.Fatalf("metadata map keys mismatch, diff: %#v", diff)
	}

	if resp.Data["version"] != uint64(1) {
		t.Fatalf("expected version to be 1, resp: %#v", resp)
	}

	if diff := deep.Equal(resp.Data["custom_metadata"], customMetadata); len(diff) > 0 {
		t.Fatalf("custom_metadata map mismatch, diff: %#v", diff)
	}

	data = map[string]any{
		"data": map[string]any{
			"bar": "baz1",
		},
		"options": map[string]any{
			"cas": float64(1),
		},
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data CreateOperation request failed, err: %s, resp %#v", err, resp)
	}

	if diff := deep.Equal(getKeySet(resp.Data), expectedMetadataKeys()); len(diff) > 0 {
		t.Fatalf("metadata map keys mismatch, diff: %#v", diff)
	}

	if resp.Data["version"] != uint64(2) {
		t.Fatalf("expected version to be 2, resp: %#v", resp)
	}

	if diff := deep.Equal(resp.Data["custom_metadata"], customMetadata); len(diff) > 0 {
		t.Fatalf("custom_metadata map mismatch, diff: %#v", diff)
	}
}

func TestVersionedKV_Data_Put_ZeroCas(t *testing.T) {
	b, storage := getBackend(t)

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
		"options": map[string]any{
			"cas": float64(0),
		},
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err == nil || (resp != nil && !resp.IsError()) {
		t.Fatalf("CreateOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	expectedSubStr := "check-and-set parameter did not match"

	if errorMsg, ok := resp.Data["error"]; !ok || !strings.Contains(errorMsg.(string), expectedSubStr) {
		t.Fatalf("expected check-and-set validation error, resp: %#v\n", resp)
	}
}

func TestVersionedKV_Data_Get(t *testing.T) {
	b, storage := getBackend(t)

	req := &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "data/foo",
		Storage:   storage,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data ReadOperation request failed, err: %s, resp %#v", err, resp)
	}

	if resp != nil {
		t.Fatalf("expected nil resp for data ReadOperation resp: %#v", resp)
	}

	customMetadata := map[string]string{
		"foo": "abc",
		"bar": "def",
	}

	metadata := map[string]any{
		"custom_metadata": customMetadata,
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      metadata,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("metadata CreateOperation request failed, err: %s, resp %#v", err, resp)
	}

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data CreateOperation request failed, err: %s, resp %#v", err, resp)
	}

	if resp.Data["version"] != uint64(1) {
		t.Fatalf("epxected version to be 1, resp: %#v", resp)
	}

	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "data/foo",
		Storage:   storage,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	if !reflect.DeepEqual(resp.Data["data"], data["data"]) {
		t.Fatalf("Bad response: %#v", resp)
	}

	if _, ok := resp.Data["metadata"]; !ok {
		t.Fatalf("data ReadOperation resp did not include metadata field, resp: %#v", resp)
	}

	respMetadata := resp.Data["metadata"].(map[string]any)

	if diff := deep.Equal(getKeySet(respMetadata), expectedMetadataKeys()); len(diff) > 0 {
		t.Fatalf("metadata map keys mismatch, diff: %#v\n", diff)
	}

	if respMetadata["version"].(uint64) != uint64(1) {
		t.Fatalf("expected version to be 1, resp: %#v", resp)
	}

	parsed, err := time.Parse(time.RFC3339Nano, respMetadata["created_time"].(string))
	require.NoErrorf(t, err, "failed to parse created_time: %#v", respMetadata["created_time"])

	if !parsed.After(time.Now().Add(-1*time.Minute)) || !parsed.Before(time.Now()) {
		t.Fatalf("invalid created_time value: %#v", respMetadata["created_time"])
	}

	if diff := deep.Equal(respMetadata["custom_metadata"], customMetadata); len(diff) > 0 {
		t.Fatalf("custom_metadata mismatch, diff: %#v\n", diff)
	}
}

func TestVersionedKV_Data_Delete(t *testing.T) {
	b, storage := getBackend(t)

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	if resp.Data["version"] != uint64(1) {
		t.Fatalf("Bad response: %#v", resp)
	}

	req = &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "data/foo",
		Storage:   storage,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "data/foo",
		Storage:   storage,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	var httpResp logical.HTTPResponse
	err = json.Unmarshal([]byte(resp.Data["http_raw_body"].(string)), &httpResp)
	require.NoError(t, err)

	if uint64(httpResp.Data["metadata"].(map[string]any)["version"].(float64)) != uint64(1) {
		t.Fatalf("Bad response: %#v", resp)
	}

	parsed, err := time.Parse(time.RFC3339Nano, httpResp.Data["metadata"].(map[string]any)["deletion_time"].(string))
	require.NoError(t, err)

	if !parsed.After(time.Now().Add(-1*time.Minute)) || !parsed.Before(time.Now()) {
		t.Fatalf("Bad response: %#v", resp)
	}

	// Read the key metadata directly to verify it was refreshed by the delete.
	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "metadata/foo",
		Storage:   storage,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("err:%s resp:%#v\n", err, resp)
	}

	updatedTime, err := time.Parse(time.RFC3339Nano, resp.Data["updated_time"].(string))
	if err != nil {
		t.Fatal(err)
	}

	if !updatedTime.After(time.Now().Add(-1*time.Minute)) || !updatedTime.Before(time.Now()) {
		t.Fatalf("Bad response: %#v", resp)
	}
}

func TestVersionedKV_Data_Put_CleanupOldVersions(t *testing.T) {
	b, storage := getBackend(t)

	// Write 10 versions
	for i := range 10 {
		data := map[string]any{
			"data": map[string]any{
				"bar": "baz",
			},
		}

		req := &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "data/foo",
			Storage:   storage,
			Data:      data,
		}

		resp, err := b.HandleRequest(t.Context(), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("data CreateOperation request failed - err:%s resp:%#v\n", err, resp)
		}

		expectedVersion := uint64(i + 1)
		if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
			t.Fatalf("expected version %d but received %d, resp: %#v", actualVersion, expectedVersion, resp)
		}
	}

	// lower max versions
	data := map[string]any{
		"max_versions": 2,
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("metadata CreateOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	// write another version
	data = map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data CreateOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	expectedVersion := uint64(11)
	if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
		t.Fatalf("expected version %d but received %d, resp: %#v", actualVersion, expectedVersion, resp)
	}

	// Make sure versions 1-9 were cleaned up.
	for i := 1; i <= 9; i++ {
		versionKey, err := b.(*versionedKVBackend).getVersionKey(t.Context(), "foo", uint64(i), storage)
		require.NoErrorf(t, err, "error getting version key for version %d, err: %#v\n", i, err)

		v, err := storage.Get(t.Context(), versionKey)
		require.NoErrorf(t, err, "error getting entry for key %s, err: %#v\n", versionKey, err)

		if v != nil {
			t.Fatalf("version not cleaned up %d", i)
		}
	}
}

func TestVersionedKV_Data_Patch_CleanupOldVersions(t *testing.T) {
	b, storage := getBackend(t)

	// Write 10 versions
	for i := range 10 {
		data := map[string]any{
			"data": map[string]any{
				"bar": "baz",
			},
		}

		req := &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "data/foo",
			Storage:   storage,
			Data:      data,
		}

		resp, err := b.HandleRequest(t.Context(), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("data CreateOperation request failed - err:%s resp:%#v\n", err, resp)
		}

		expectedVersion := uint64(i + 1)
		if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
			t.Fatalf("expected version %d but received %d, resp: %#v", actualVersion, expectedVersion, resp)
		}
	}

	// lower max versions
	data := map[string]any{
		"max_versions": 2,
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("metadata CreateOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	// write another version
	data = map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data PatchOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	expectedVersion := uint64(11)
	if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
		t.Fatalf("expected version %d but received %d, resp: %#v", actualVersion, expectedVersion, resp)
	}

	// Make sure versions 1-9 were cleaned up.
	for i := 1; i <= 9; i++ {
		versionKey, err := b.(*versionedKVBackend).getVersionKey(t.Context(), "foo", uint64(i), storage)
		require.NoErrorf(t, err, "error getting version key for version %d, err: %#v\n", i, err)

		v, err := storage.Get(t.Context(), versionKey)
		require.NoErrorf(t, err, "error getting entry for key %s, err: %#v\n", versionKey, err)

		if v != nil {
			t.Fatalf("version not cleaned up %d", i)
		}
	}
}

func TestVersionedKV_Reload_Policy(t *testing.T) {
	b, storage := getBackend(t)

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	// Write 10 versions
	for i := range 10 {

		req := &logical.Request{
			Operation: logical.CreateOperation,
			Path:      fmt.Sprintf("data/%d", i),
			Storage:   storage,
			Data:      data,
		}

		resp, err := b.HandleRequest(t.Context(), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("err:%s resp:%#v\n", err, resp)
		}
	}

	config := &logical.BackendConfig{
		Logger:      logging.NewVaultLogger(log.Trace),
		System:      &logical.StaticSystemView{},
		StorageView: storage,
		BackendUUID: "test",
	}

	b, err := VersionedKVFactory(t.Context(), config)
	require.NoError(t, err)

	// Read values back out
	for i := range 10 {
		req := &logical.Request{
			Operation: logical.ReadOperation,
			Path:      fmt.Sprintf("data/%d", i),
			Storage:   storage,
		}

		resp, err := b.HandleRequest(t.Context(), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("err:%s resp:%#v\n", err, resp)
		}

		if !reflect.DeepEqual(resp.Data["data"], data["data"]) {
			t.Fatalf("Bad response: %#v", resp)
		}

	}
}

func TestVersionedKV_Patch_NotFound(t *testing.T) {
	b, storage := getBackend(t)

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req := &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("PatchOperation failed - err:%s resp:%#v", err, resp)
	}

	if resp.Data["http_status_code"] != 404 {
		t.Fatalf("expected 404 response for PatchOperation: resp:%#v", resp)
	}

	metadata := map[string]any{
		"max_versions": 5,
	}

	// A patch request should not be allowed if a metadata entry
	// exists but a data entry does not
	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      metadata,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || resp != nil {
		t.Fatalf("metadata CreateOperation request failed - err:%s resp:%#v", err, resp)
	}

	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("PatchOperation failed - err:%s resp:%#v", err, resp)
	}

	if resp.Data["http_status_code"] != 404 {
		t.Fatalf("expected 404 response for PatchOperation: resp:%#v", resp)
	}
}

func TestVersionedKV_Patch_CASValidation(t *testing.T) {
	b, storage := getBackend(t)

	config := map[string]any{
		"cas_required": true,
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data:      config,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for config failed - err:%s resp:%#v\n", err, resp)
	}

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
		"options": map[string]any{
			"cas": 0,
		},
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for data failed - err:%s resp:%#v\n", err, resp)
	}

	if resp.Data["version"] != uint64(1) {
		t.Fatalf("Version 1 was not created - err:%s resp:%#v\n", err, resp)
	}

	data = map[string]any{
		"data": map[string]any{
			"bar": "baz1",
		},
	}

	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)

	// Resp should be error since cas value was not provided but is required
	if err == nil || (resp != nil && !resp.IsError()) {
		t.Fatalf("expected PatchOperation to fail - err:%s resp:%#v\n", err, resp)
	}

	expectedSubStr := "check-and-set parameter required for this call"

	if errorMsg, ok := resp.Data["error"]; !ok || !strings.Contains(errorMsg.(string), expectedSubStr) {
		t.Fatalf("expected check-and-set validation error, resp: %#v\n", resp)
	}

	data = map[string]any{
		"data": map[string]any{
			"bar": "baz1",
		},
		"options": map[string]any{
			"cas": float64(2),
		},
	}

	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)

	// Resp should be error since cas value does not match current version
	if err == nil || (resp != nil && !resp.IsError()) {
		t.Fatalf("expected PatchOperation to fail - err:%s resp:%#v\n", err, resp)
	}

	expectedSubStr = "check-and-set parameter did not match"

	if errorMsg, ok := resp.Data["error"]; !ok || !strings.Contains(errorMsg.(string), expectedSubStr) {
		t.Fatalf("expected check-and-set validation error, resp: %#v\n", resp)
	}
}

func TestVersionedKV_Patch_NoData(t *testing.T) {
	b, storage := getBackend(t)
	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	require.NoErrorf(t, err, "CreateOperation request failed - err:%s resp:%#v\n", err, resp)

	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
	}

	resp, err = b.HandleRequest(t.Context(), req)

	expectedError := logical.ErrInvalidRequest
	if err == nil || err != expectedError {
		t.Fatalf("expected PatchOperation to fail with %#v error but received %#v error\n", err, expectedError)
	}

	if resp == nil || resp.Data == nil {
		t.Fatalf("expected PatchOperation to have resp data: %#v\n", resp)
	}

	expectedRespError := "no data provided"

	if errorRaw, ok := resp.Data["error"]; ok && errorRaw.(string) != expectedRespError {
		t.Fatalf("Expected resp error to be %s but received %s", expectedRespError, errorRaw.(string))
	}
}

func TestVersionedKV_Patch_Success(t *testing.T) {
	b, storage := getBackend(t)

	customMetadata := map[string]string{
		"foo": "abc",
		"bar": "def",
	}

	metadata := map[string]any{
		"custom_metadata": customMetadata,
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      metadata,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("metadata CreateOperation request failed, err: %s, resp %#v", err, resp)
	}

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
			"quux": map[string]any{
				"quuz": []string{"1", "2", "3"},
			},
		},
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data CreateOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	if diff := deep.Equal(getKeySet(resp.Data), expectedMetadataKeys()); len(diff) > 0 {
		t.Fatalf("metadata map keys mismatch, diff: %#v", diff)
	}

	if resp.Data["version"] != uint64(1) {
		t.Fatalf("expected version to be 1, resp: %#v", resp)
	}

	data = map[string]any{
		"data": map[string]any{
			"abc": float64(123),
			"quux": map[string]any{
				"def":  float64(456),
				"quuz": []string{"1", "2", "3", "4"},
			},
		},
		"options": map[string]any{
			"cas": float64(1),
		},
	}

	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)

	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data PatchOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	if diff := deep.Equal(getKeySet(resp.Data), expectedMetadataKeys()); len(diff) > 0 {
		t.Fatalf("metadata map keys mismatch, diff: %#v", diff)
	}

	if resp.Data["version"] != uint64(2) {
		t.Fatalf("expected version to be 2, resp: %#v", resp)
	}

	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "data/foo",
		Storage:   storage,
	}

	resp, err = b.HandleRequest(t.Context(), req)

	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("data ReadOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	expectedData := map[string]any{
		"bar": "baz",
		"abc": float64(123),
		"quux": map[string]any{
			"def":  float64(456),
			"quuz": []any{"1", "2", "3", "4"},
		},
	}

	if diff := deep.Equal(resp.Data["data"], expectedData); len(diff) > 0 {
		t.Fatalf("secret data mismatch, diff: %#v\n", diff)
	}
}

func TestVersionedKV_Patch_CurrentVersionDeleted(t *testing.T) {
	b, storage := getBackend(t)

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	req = &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("DeleteOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "data/foo",
		Storage:   storage,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("ReadOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	// Use of logical.RespondWithStatusCode in handler will
	// serialize the JSON response body as a string
	respBody := map[string]any{}

	if rawRespBody, ok := resp.Data[logical.HTTPRawBody]; ok {
		err = json.Unmarshal([]byte(rawRespBody.(string)), &respBody)
		require.NoError(t, err)
	}

	respDataRaw, ok := respBody["data"]
	if !ok {
		t.Fatalf("No data provided in response, resp: %#v\n", resp)
	}

	respData := respDataRaw.(map[string]any)

	respMetadataRaw, ok := respData["metadata"]
	if !ok {
		t.Fatalf("No metadata provided in response, resp: %#v\n", resp)
	}

	respMetadata := respMetadataRaw.(map[string]any)

	if respMetadata["deletion_time"] == "" {
		t.Fatalf("Expected deletion_time to be set, resp:%#v\n", resp)
	}

	data["quux"] = "quuz"

	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("PatchOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	// Use of logical.RespondWithStatusCode in handler will
	// serialize the JSON response body as a string
	respBody = map[string]any{}

	if rawRespBody, ok := resp.Data[logical.HTTPRawBody]; ok {
		err = json.Unmarshal([]byte(rawRespBody.(string)), &respBody)
		require.NoError(t, err)
	}

	respDataRaw, ok = respBody["data"]
	if !ok {
		t.Fatalf("No data provided in response, resp: %#v\n", resp)
	}

	respData = respDataRaw.(map[string]any)

	// Unlike the ReadOperation handler, the PatchOperation handler
	// does not ever return secret data. Thus, the secret metadata is
	// returned as top-level keys in the response.
	if resp.Data["http_status_code"] != 404 ||
		respData["version"] != float64(1) ||
		respData["deletion_time"] == "" {
		t.Fatalf("Expected 404 status code for deleted version: resp:%#v\n", resp)
	}
}

func TestVersionedKV_Patch_CurrentVersionDestroyed(t *testing.T) {
	b, storage := getBackend(t)

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz",
		},
	}

	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	versionsToDestroy := map[string]any{
		"versions": []int{1},
	}

	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "destroy/foo",
		Storage:   storage,
		Data:      versionsToDestroy,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("DeleteOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	req = &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "data/foo",
		Storage:   storage,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("ReadOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	// Use of logical.RespondWithStatusCode in handler will
	// serialize the JSON response body as a string
	respBody := map[string]any{}

	if rawRespBody, ok := resp.Data[logical.HTTPRawBody]; ok {
		err = json.Unmarshal([]byte(rawRespBody.(string)), &respBody)
		require.NoError(t, err)
	}

	respDataRaw, ok := respBody["data"]
	if !ok {
		t.Fatalf("No data provided in response, resp: %#v\n", resp)
	}

	respData := respDataRaw.(map[string]any)

	respMetadataRaw, ok := respData["metadata"]
	if !ok {
		t.Fatalf("No metadata provided in response, resp: %#v\n", resp)
	}

	respMetadata := respMetadataRaw.(map[string]any)

	if respMetadata["destroyed"] == nil || !respMetadata["destroyed"].(bool) {
		t.Fatalf("Expected version to be destroyed, resp:%#v\n", resp)
	}

	data["quux"] = "quuz"

	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}

	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("PatchOperation request failed - err:%s resp:%#v\n", err, resp)
	}

	// Use of logical.RespondWithStatusCode in handler will
	// serialize the JSON response body as a string
	respBody = map[string]any{}

	if rawRespBody, ok := resp.Data[logical.HTTPRawBody]; ok {
		err = json.Unmarshal([]byte(rawRespBody.(string)), &respBody)
		require.NoError(t, err)
	}

	respDataRaw, ok = respBody["data"]
	if !ok {
		t.Fatalf("No data provided in response, resp: %#v\n", resp)
	}

	respData = respDataRaw.(map[string]any)

	// Unlike the ReadOperation handler, the PatchOperation handler
	// does not ever return secret data. Thus, the secret metadata is
	// returned as top-level keys in the response.
	if resp.Data["http_status_code"] != 404 ||
		respData["version"] != float64(1) ||
		(respData["destroyed"] == nil || !respData["destroyed"].(bool)) {
		t.Fatalf("Expected 404 status code for destroyed version: resp:%#v\n", resp)
	}
}

func TestVersionedKV_Data_Put_CleanupOldVersions_EntryLowerThanMount(t *testing.T) {
	b, storage := getBackend(t)

	config := map[string]any{
		"max_versions": 5,
	}
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data:      config,
	}
	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for config failed - err:%s resp:%#v\n", err, resp)
	}

	for i := range 5 {
		data := map[string]any{
			"data": map[string]any{
				"bar": fmt.Sprintf("baz%d", i),
			},
		}

		req = &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "data/foo",
			Storage:   storage,
			Data:      data,
		}

		resp, err = b.HandleRequest(t.Context(), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("CreateOperation request for data failed - err:%s resp:%#v\n", err, resp)
		}

		expectedVersion := uint64(i + 1)
		if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
			t.Fatalf("expected version %d but received %d, resp: %#v\n", expectedVersion, actualVersion, resp)
		}
	}

	// lower max_versions on the specific entry metadata (lower than mount limit)
	metadata := map[string]any{
		"max_versions": 2,
	}
	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      metadata,
	}
	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for metadata failed - err:%s resp:%#v\n", err, resp)
	}

	// Write another version to trigger cleanup logic
	data := map[string]any{
		"data": map[string]any{
			"bar": "baz6",
		},
	}
	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}
	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for data failed - err:%s resp:%#v\n", err, resp)
	}

	expectedVersion := uint64(6)
	if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
		t.Fatalf("expected version %d but received %d, resp: %#v", expectedVersion, actualVersion, resp)
	}

	for i := 1; i <= 6; i++ {
		versionKey, err := b.(*versionedKVBackend).getVersionKey(t.Context(), "foo", uint64(i), storage)
		if err != nil {
			t.Fatalf("error getting version key for version %d, err: %#v\n", i, err)
		}

		v, err := storage.Get(t.Context(), versionKey)
		if err != nil {
			t.Fatalf("error getting entry for key %s, err: %#v\n", versionKey, err)
		}

		// because max_versions is 2, only versions 5 and 6 should exist
		if i <= 4 {
			if v != nil {
				t.Fatalf("version %d not cleaned up, it should have been deleted because of entry-level max_versions", i)
			}
		} else {
			if v == nil {
				t.Fatalf("version %d was unexpectedly deleted, it should have been kept", i)
			}
		}
	}
}

func TestVersionedKV_Data_Put_CleanupOldVersions_EntryGreaterThanMount(t *testing.T) {
	b, storage := getBackend(t)

	config := map[string]any{
		"max_versions": 2,
	}
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data:      config,
	}
	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for config failed - err:%s resp:%#v\n", err, resp)
	}

	metadata := map[string]any{
		"max_versions": 5,
	}
	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      metadata,
	}
	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for metadata failed - err:%s resp:%#v\n", err, resp)
	}

	for i := range 6 {
		data := map[string]any{
			"data": map[string]any{
				"bar": fmt.Sprintf("baz%d", i),
			},
		}

		req = &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "data/foo",
			Storage:   storage,
			Data:      data,
		}

		resp, err = b.HandleRequest(t.Context(), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("CreateOperation request for data failed - err:%s resp:%#v\n", err, resp)
		}

		expectedVersion := uint64(i + 1)
		if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
			t.Fatalf("expected version %d but received %d, resp: %#v\n", expectedVersion, actualVersion, resp)
		}
	}

	for i := 1; i <= 6; i++ {
		versionKey, err := b.(*versionedKVBackend).getVersionKey(t.Context(), "foo", uint64(i), storage)
		if err != nil {
			t.Fatalf("error getting version key for version %d, err: %#v\n", i, err)
		}

		v, err := storage.Get(t.Context(), versionKey)
		if err != nil {
			t.Fatalf("error getting entry for key %s, err: %#v\n", versionKey, err)
		}

		if i <= 1 {
			if v != nil {
				t.Fatalf("version %d not cleaned up, it should have been deleted because of entry-level max_versions", i)
			}
		} else {
			if v == nil {
				t.Fatalf("version %d was unexpectedly deleted, it should have been kept", i)
			}
		}
	}
}

func TestVersionedKV_Data_Patch_CleanupOldVersions_EntryLowerThanMount(t *testing.T) {
	b, storage := getBackend(t)

	config := map[string]any{
		"max_versions": 5,
	}
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data:      config,
	}
	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for config failed - err:%s resp:%#v\n", err, resp)
	}

	for i := range 5 {
		data := map[string]any{
			"data": map[string]any{
				"bar": fmt.Sprintf("baz%d", i),
			},
		}

		req = &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "data/foo",
			Storage:   storage,
			Data:      data,
		}

		resp, err = b.HandleRequest(t.Context(), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("CreateOperation request for data failed - err:%s resp:%#v\n", err, resp)
		}

		expectedVersion := uint64(i + 1)
		if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
			t.Fatalf("expected version %d but received %d, resp: %#v\n", expectedVersion, actualVersion, resp)
		}
	}

	metadata := map[string]any{
		"max_versions": 2,
	}
	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      metadata,
	}
	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for metadata failed - err:%s resp:%#v\n", err, resp)
	}

	data := map[string]any{
		"data": map[string]any{
			"bar": "baz6",
		},
	}
	req = &logical.Request{
		Operation: logical.PatchOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}
	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("PatchOperation request for data failed - err:%s resp:%#v\n", err, resp)
	}

	expectedVersion := uint64(6)
	if actualVersion := resp.Data["version"]; actualVersion != expectedVersion {
		t.Fatalf("expected version %d but received %d, resp: %#v", expectedVersion, actualVersion, resp)
	}

	for i := 1; i <= 6; i++ {
		versionKey, err := b.(*versionedKVBackend).getVersionKey(t.Context(), "foo", uint64(i), storage)
		if err != nil {
			t.Fatalf("error getting version key for version %d, err: %#v\n", i, err)
		}

		v, err := storage.Get(t.Context(), versionKey)
		if err != nil {
			t.Fatalf("error getting entry for key %s, err: %#v\n", versionKey, err)
		}

		// because max_versions is 2, only versions 5 and 6 should exist
		if i <= 4 {
			if v != nil {
				t.Fatalf("version %d not cleaned up, it should have been deleted because of entry-level max_versions", i)
			}
		} else {
			if v == nil {
				t.Fatalf("version %d was unexpectedly deleted, it should have been kept", i)
			}
		}
	}
}

func TestVersionedKV_Data_Patch_CleanupOldVersions_EntryGreaterThanMount(t *testing.T) {
	b, storage := getBackend(t)

	config := map[string]any{
		"max_versions": 2,
	}
	req := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data:      config,
	}
	resp, err := b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for config failed - err:%s resp:%#v\n", err, resp)
	}

	metadata := map[string]any{
		"max_versions": 5,
	}
	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "metadata/foo",
		Storage:   storage,
		Data:      metadata,
	}
	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for metadata failed - err:%s resp:%#v\n", err, resp)
	}

	// Create initial version 1 via Put (Patch requires existing data)
	data := map[string]any{
		"data": map[string]any{
			"bar": "baz0",
		},
	}
	req = &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      data,
	}
	resp, err = b.HandleRequest(t.Context(), req)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("CreateOperation request for data failed - err:%s resp:%#v\n", err, resp)
	}

	for i := 1; i < 6; i++ {
		data := map[string]any{
			"data": map[string]any{
				"bar": fmt.Sprintf("baz%d", i),
			},
		}

		req = &logical.Request{
			Operation: logical.PatchOperation,
			Path:      "data/foo",
			Storage:   storage,
			Data:      data,
		}

		resp, err = b.HandleRequest(t.Context(), req)
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("PatchOperation request for data failed - err:%s resp:%#v\n", err, resp)
		}

		expectedVersion := uint64(i + 1)
		actualVersion, ok := resp.Data["version"].(uint64)
		if !ok || actualVersion != expectedVersion {
			t.Fatalf("expected version %d but received %d, resp: %#v\n", expectedVersion, actualVersion, resp)
		}
	}

	for i := 1; i <= 6; i++ {
		versionKey, err := b.(*versionedKVBackend).getVersionKey(t.Context(), "foo", uint64(i), storage)
		if err != nil {
			t.Fatalf("error getting version key for version %d, err: %#v\n", i, err)
		}

		v, err := storage.Get(t.Context(), versionKey)
		if err != nil {
			t.Fatalf("error getting entry for key %s, err: %#v\n", versionKey, err)
		}

		if i <= 1 {
			if v != nil {
				t.Fatalf("version %d not cleaned up, it should have been deleted because of entry-level max_versions", i)
			}
		} else {
			if v == nil {
				t.Fatalf("version %d was unexpectedly deleted, it should have been kept", i)
			}
		}
	}
}

// TestVersionedKV_FailedFirstWrite_SaltPersisted is a regression test for
// https://github.com/openbao/openbao/issues/4331.
func TestVersionedKV_FailedFirstWrite_SaltPersisted(t *testing.T) {
	// Transactional storage with a small value size limit to trigger write failure
	inm, err := inmem.NewInmem(map[string]string{"max_value_size": "4096"}, logging.NewVaultLogger(log.Trace))
	require.NoError(t, err)
	storage := logical.NewLogicalStorage(inm)

	// newBackend creates a backend on the shared storage, as core does on
	// mount and unseal.
	newBackend := func() logical.Backend {
		config := &logical.BackendConfig{
			Logger:      logging.NewVaultLogger(log.Trace),
			System:      &logical.StaticSystemView{},
			StorageView: storage,
			BackendUUID: "testUUID",
		}

		b, err := VersionedKVFactory(t.Context(), config)
		require.NoError(t, err)
		require.NoError(t, b.Initialize(t.Context(), &logical.InitializationRequest{Storage: storage}))

		select {
		case <-b.(*versionedKVBackend).upgrading:
		case <-time.After(10 * time.Second):
			t.Fatal("timeout expired waiting for upgrade")
		}

		return b
	}

	b := newBackend()

	// Write fails because value size exceeded
	invalidReq := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      map[string]any{"data": map[string]any{"value": strings.Repeat("X", 5000)}},
	}
	validReq := &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "data/foo",
		Storage:   storage,
		Data:      map[string]any{"data": map[string]any{"value": "good"}},
	}
	_, err = b.HandleRequest(t.Context(), invalidReq)
	require.Error(t, err)

	// A retry succeeds.
	resp, err := b.HandleRequest(t.Context(), validReq)
	require.NoError(t, err)
	require.False(t, resp.IsError(), "unexpected error response: %#v", resp)

	// After a restart, the data must still be readable.
	b = newBackend()
	resp, err = b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "data/foo",
		Storage:   storage,
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.False(t, resp.IsError(), "unexpected error response: %#v", resp)
	require.Equal(t, map[string]any{"value": "good"}, resp.Data["data"])
}

// lockCheckingStorage fails the test if a read transaction is opened while
// the key's lock is free, i.e. before the read took it.
type lockCheckingStorage struct {
	logical.TransactionalStorage
	t     *testing.T
	lock  *locksutil.LockEntry
	reads int
}

func (s *lockCheckingStorage) BeginReadOnlyTx(ctx context.Context) (logical.Transaction, error) {
	s.reads++
	if s.lock.TryLock() {
		s.lock.Unlock()
		s.t.Error("read transaction opened before the key lock")
	}
	return s.TransactionalStorage.BeginReadOnlyTx(ctx)
}

func TestVersionedKV_ReadTakesKeyLockFirst(t *testing.T) {
	for _, path := range []string{"data/foo", "subkeys/foo"} {
		t.Run(path, func(t *testing.T) {
			b, _ := getBackend(t)

			phys, err := inmem.NewInmem(nil, logging.NewVaultLogger(log.Trace))
			require.NoError(t, err)

			storage := &lockCheckingStorage{
				TransactionalStorage: logical.NewLogicalStorage(phys).(logical.TransactionalStorage),
				t:                    t,
				lock:                 locksutil.LockForKey(b.(*versionedKVBackend).locks, "foo"),
			}

			resp, err := b.HandleRequest(t.Context(), &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "data/foo",
				Storage:   storage,
				Data:      map[string]any{"data": map[string]any{"bar": "baz"}},
			})
			require.NoError(t, err)
			require.False(t, resp != nil && resp.IsError(), "write failed: %#v", resp)

			resp, err = b.HandleRequest(t.Context(), &logical.Request{
				Operation: logical.ReadOperation,
				Path:      path,
				Storage:   storage,
			})
			require.NoError(t, err)
			require.False(t, resp != nil && resp.IsError(), "read failed: %#v", resp)
			require.Positive(t, storage.reads)
		})
	}
}
