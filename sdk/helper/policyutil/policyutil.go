// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package policyutil

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/go-secure-stdlib/strutil"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	AddDefaultPolicy      = true
	DoNotAddDefaultPolicy = false
)

// ParsePolicies parses a comma-delimited list of policies.
// The resulting collection will have no duplicate elements.
// If 'root' policy was present in the list of policies, then
// all other policies will be ignored, the result will contain
// just the 'root'. In cases where 'root' is not present, if
// 'default' policy is not already present, it will be added.
func ParsePolicies(policiesRaw any) ([]string, error) {
	if policiesRaw == nil {
		return []string{"default"}, nil
	}

	var policies []string
	switch pols := policiesRaw.(type) {
	case string:
		if pols == "" {
			return []string{}, nil
		}
		policies = strings.Split(pols, ",")
	case []string:
		policies = pols
	}

	return SanitizePolicies(policies, false)
}

// SanitizeName returns the fully canonicalized policy name or an error
// if the policy name contains path traversal elements.
func SanitizeName(name string) (string, error) {
	name = strings.ToLower(name)

	// Only perform sanitization 5 times: after this, return an error
	// saying the values differed too much.
	for range 5 {
		next, err := logical.SafeClean(strings.TrimSpace(name))
		if err != nil {
			return "", err
		}

		if name == next {
			return name, nil
		}

		name = next
	}

	return "", errors.New("error sanitizing name: too much redundancy")
}

// SanitizePolicies performs the common input validation tasks
// which are performed on the list of policies across Vault.
// The resulting collection will have no duplicate elements.
// If 'root' policy was present in the list of policies, then
// all other policies will be ignored, the result will contain
// just the 'root'. In cases where 'root' is not present, if
// 'default' policy is not already present, it will be added
// if addDefault is set to true.
func SanitizePolicies(policies []string, addDefault bool) ([]string, error) {
	var err error
	defaultFound := false
	for i, p := range policies {
		policies[i], err = SanitizeName(p)
		if err != nil {
			return nil, fmt.Errorf("policy %d: %w", i, err)
		}

		// Eliminate unnamed policies.
		if policies[i] == "" {
			continue
		}

		// If 'root' policy is present, ignore all other policies.
		if policies[i] == "root" {
			policies = []string{"root"}
			defaultFound = true
			break
		}
		if policies[i] == "default" {
			defaultFound = true
		}
	}

	// Always add 'default' except only if the policies contain 'root'.
	if addDefault && (len(policies) == 0 || !defaultFound) {
		policies = append(policies, "default")
	}

	return strutil.RemoveDuplicates(policies, true), nil
}

// EquivalentPolicies checks whether the given policy sets are equivalent, as in,
// they contain the same values. The benefit of this method is that it leaves
// the "default" policy out of its comparisons as it may be added later by core
// after a set of policies has been saved by a backend.
func EquivalentPolicies(a, b []string) bool {
	switch {
	case a == nil && b == nil:
		return true
	case a == nil && len(b) == 1 && b[0] == "default":
		return true
	case b == nil && len(a) == 1 && a[0] == "default":
		return true
	case a == nil || b == nil:
		return false
	}

	// First we'll build maps to ensure unique values and filter default
	mapA := map[string]bool{}
	mapB := map[string]bool{}
	for _, keyA := range a {
		if keyA == "default" {
			continue
		}
		mapA[keyA] = true
	}
	for _, keyB := range b {
		if keyB == "default" {
			continue
		}
		mapB[keyB] = true
	}

	// Now we'll build our checking slices
	var sortedA, sortedB []string
	for keyA := range mapA {
		sortedA = append(sortedA, keyA)
	}
	for keyB := range mapB {
		sortedB = append(sortedB, keyB)
	}
	sort.Strings(sortedA)
	sort.Strings(sortedB)

	// Finally, compare
	if len(sortedA) != len(sortedB) {
		return false
	}

	for i := range sortedA {
		if sortedA[i] != sortedB[i] {
			return false
		}
	}

	return true
}

// A canonicalizer for policies which doesn't treat root specially and doesn't
// try to add default. This is useful for allow/deny lists of policies, such
// as in token store.
func CanonicalizeGlobs(_ context.Context, policiesRaw any) (any, error) {
	if policiesRaw == nil {
		return []string{}, nil
	}

	var policies []string
	switch pols := policiesRaw.(type) {
	case string:
		if pols == "" {
			return []string{}, nil
		}
		policies = strings.Split(pols, ",")
	case []string:
		policies = pols
	}

	var sanitized []string
	for i, p := range policies {
		policy, err := SanitizeName(p)
		if err != nil {
			return nil, fmt.Errorf("policy %d: %w", i, err)
		}

		if policy == "" {
			continue
		}

		sanitized = append(sanitized, policy)
	}

	return strutil.RemoveDuplicates(sanitized, true), nil
}
