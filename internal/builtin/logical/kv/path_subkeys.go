// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package kv

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"google.golang.org/protobuf/proto"
)

func pathSubkeys(b *versionedKVBackend) *framework.Path {
	return &framework.Path{
		Pattern: "subkeys/" + framework.MatchAllRegex("path"),
		Fields: map[string]*framework.FieldSchema{
			"path": {
				Type:        framework.TypeString,
				Description: "Location of the secret.",
			},
			"depth": {
				Type:        framework.TypeInt,
				Description: "The maximum depth to traverse. No limit will be imposed if not provided or if 0.",
			},
			"version": {
				Type:        framework.TypeInt,
				Description: "Specifies which version to retrieve. If not provided, the current version will be used.",
			},
		},

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.upgradeCheck(b.pathSubkeysRead()),
			},
		},

		HelpSynopsis:    subkeysHelpSyn,
		HelpDescription: subkeysHelpDesc,
	}
}

// removeValues recursively walks the provided secret data represented as a
// map. All leaf nodes (i.e. empty maps and non-map values) will be replaced
// with nil in an effort to remove all values. The resulting structure will
// provide all subkeys with nesting fully intact. The modifications are made
// to the input in-place. maxDepth will denote how deep to traverse. A maxDepth
// of 0 is the equivalent of no limit.
func removeValues(input map[string]any, maxDepth int) {
	var walk func(any, int)

	walk = func(in any, depth int) {
		val := reflect.ValueOf(in)

		if val.IsValid() && val.Kind() == reflect.Map {
			for _, k := range val.MapKeys() {
				v := val.MapIndex(k)

				if v.IsValid() {
					m := in.(map[string]any)

					switch t := v.Interface().(type) {
					case map[string]any:
						// Only continue walking if we have not reached max depth
						// and the underlying map has at least 1 key. The key is
						// otherwise treated as a leaf node and thus set to nil.
						// Setting to nil if the max depth is reached is crucial in
						// that it prevents leaking secret data as the input map is
						// being modified in-place
						if currentDepth := depth + 1; (maxDepth == 0 || currentDepth <= maxDepth) && len(t) > 0 {
							walk(t, currentDepth)
						} else {
							m[k.String()] = nil
						}
					default:
						m[k.String()] = nil
					}
				}
			}
		}
	}

	walk(input, 1)
}

// pathSubkeysRead handles ReadOperation requests for a specified path. Subkeys
// that exist within the entry specified by the provided path will be retrieved.
// This is done by stripping the secret data by replacing all underlying values of
// leaf keys with null.
func (b *versionedKVBackend) pathSubkeysRead() framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
		key := data.Get("path").(string)

		// Lock before the transaction, same as writes, or reads and writes can deadlock.
		lock := locksutil.LockForKey(b.locks, key)
		lock.RLock()
		defer lock.RUnlock()

		// Create a read-only transaction if we can. We do not need to commit
		// this as we're not writing to storage.
		if txnStorage, ok := req.Storage.(logical.TransactionalStorage); ok {
			txn, err := txnStorage.BeginReadOnlyTx(ctx)
			if err != nil {
				return nil, err
			}

			defer txn.Rollback(ctx) //nolint:errcheck
			req.Storage = txn
		}

		depth := data.Get("depth").(int)

		meta, err := b.getKeyMetadata(ctx, req.Storage, key)
		if err != nil {
			return nil, err
		}
		if meta == nil {
			return nil, nil
		}

		versionNum := meta.CurrentVersion
		versionParam := data.Get("version").(int)

		if versionParam > 0 {
			versionNum = uint64(versionParam)
		}

		versionMetadata := meta.Versions[versionNum]
		if versionMetadata == nil {
			return nil, nil
		}

		resp := &logical.Response{
			Data: map[string]any{
				"subkeys": nil,
				"metadata": map[string]any{
					"version":         versionNum,
					"created_time":    ptypesTimestampToString(versionMetadata.CreatedTime),
					"deletion_time":   ptypesTimestampToString(versionMetadata.DeletionTime),
					"destroyed":       versionMetadata.Destroyed,
					"custom_metadata": meta.CustomMetadata,
				},
			},
		}

		if versionMetadata.DeletionTime != nil {
			if err := versionMetadata.DeletionTime.CheckValid(); err != nil {
				return nil, err
			}
			deletionTime := versionMetadata.DeletionTime.AsTime()

			if deletionTime.Before(time.Now()) {
				return logical.RespondWithStatusCode(resp, req, http.StatusNotFound)
			}
		}

		if versionMetadata.Destroyed {
			return logical.RespondWithStatusCode(resp, req, http.StatusNotFound)
		}

		versionKey, err := b.getVersionKey(ctx, key, versionNum, req.Storage)
		if err != nil {
			return nil, err
		}

		raw, err := req.Storage.Get(ctx, versionKey)
		if err != nil {
			return nil, err
		}
		if raw == nil {
			return nil, errors.New("could not find version data")
		}

		version := &Version{}
		if err := proto.Unmarshal(raw.Value, version); err != nil {
			return nil, err
		}

		versionData := map[string]any{}
		if err := json.Unmarshal(version.Data, &versionData); err != nil {
			return nil, err
		}

		removeValues(versionData, depth)
		resp.Data["subkeys"] = versionData

		return resp, nil
	}
}

const (
	subkeysHelpSyn  = `Read the structure of a secret entry from the Key-Value store with the values removed.`
	subkeysHelpDesc = `
This endpoint provides the subkeys within a secret entry that exists at the requested path.
The secret entry at this path will be retrieved and stripped of all data by replacing
underlying values of leaf keys (i.e. non-map keys or map keys with no underlying subkeys) with null.

The "version" parameter specifies which version of the secret to read when
generating the subkeys structure. If not provided, the current version will be used.

The "depth" parameter specifies the deepest nesting level to provide in the output.
The default value 0 will not impose any limit. If non-zero, keys that reside at the
specified depth value will be artificially treated as leaves and will thus be null
even if further underlying subkeys exist.
`
)
