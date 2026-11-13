// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package userpass

import (
	"context"
	"errors"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/policyutil"
	"github.com/openbao/openbao/sdk/v2/helper/tokenutil"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func pathUserPolicies(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "users/" + usernamePathRegex() + "/policies$",

		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: operationPrefixUserpass,
			OperationVerb:   "update",
			OperationSuffix: "policies",
		},

		Fields: map[string]*framework.FieldSchema{
			"username": {
				Type:        framework.TypeString,
				Description: "Username for this user.",
			},
			"policies": {
				Type:              framework.TypeCommaStringSlice,
				Description:       tokenutil.DeprecationText("token_policies"),
				Deprecated:        true,
				Replacement:       "token_policies",
				DirectReplacement: true,
			},
			"token_policies": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Comma-separated list of policies",
				DisplayAttrs: &framework.DisplayAttributes{
					Description: "A list of policies that will apply to the generated token for this user.",
				},
				Canonicalizer: func(_ context.Context, policiesRaw any) (any, error) {
					return policyutil.ParsePolicies(policiesRaw)
				},
			},
		},

		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ResolvePathOperation: &framework.PathOperation{
				Callback: b.pathUserResolvePath("/policies"),
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathUserPoliciesUpdate,
			},
		},

		HelpSynopsis:    pathUserPoliciesHelpSyn,
		HelpDescription: pathUserPoliciesHelpDesc,
	}
}

func (b *backend) pathUserPoliciesUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	txRollback, err := logical.StartTxStorage(ctx, req)
	if err != nil {
		return nil, err
	}
	defer txRollback()

	username, err := getUsername(d)
	if err != nil {
		return logical.ErrorResponse(err.Error()), logical.ErrInvalidRequest
	}

	userEntry, err := b.user(ctx, req.Storage, username)
	if err != nil {
		return nil, err
	}
	if userEntry == nil {
		return nil, errors.New("username does not exist")
	}

	policiesRaw, ok := d.GetOk("token_policies")
	if !ok {
		policiesRaw, ok = d.GetOk("policies")
		if ok {
			userEntry.Policies, err = policyutil.ParsePolicies(policiesRaw)
			if err != nil {
				return nil, err
			}

			userEntry.TokenPolicies = userEntry.Policies
		}
	} else {
		userEntry.TokenPolicies, err = policyutil.ParsePolicies(policiesRaw)
		if err != nil {
			return nil, err
		}

		_, ok = d.GetOk("policies")
		if ok {
			userEntry.Policies = userEntry.TokenPolicies
		} else {
			userEntry.Policies = nil
		}
	}

	if err := b.setUser(ctx, req.Storage, username, userEntry); err != nil {
		return nil, err
	}

	if err := logical.EndTxStorage(ctx, req); err != nil {
		return nil, err
	}

	return nil, nil
}

const pathUserPoliciesHelpSyn = `
Update the policies associated with the username.
`

const pathUserPoliciesHelpDesc = `
This endpoint allows updating the policies associated with the username.
`
