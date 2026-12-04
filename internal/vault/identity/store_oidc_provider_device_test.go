// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"maps"
	"testing"
	"time"

	"github.com/openbao/openbao/v2/internal/helper/namespace"
	"github.com/stretchr/testify/require"
)

func TestGenerateUserCode(t *testing.T) {
	seen := make(map[string]struct{})
	for range 100 {
		code, err := generateUserCode()
		require.NoError(t, err)
		require.Regexp(t, "^["+userCodeCharset+"]{8}$", code)
		require.Equal(t, code, normalizeUserCode(formatUserCode(code)))
		seen[code] = struct{}{}
	}
	require.Greater(t, len(seen), 95)
}

func TestNormalizeUserCode(t *testing.T) {
	tests := map[string]string{
		"BCDF-GHJK":     "BCDFGHJK",
		"bcdf-ghjk":     "BCDFGHJK",
		" bcdf ghjk\n":  "BCDFGHJK",
		"BCDFGHJK":      "BCDFGHJK",
		"AEIOU-0123":    "",
		"":              "",
		"b.c.d.f-g_h_j": "BCDFGHJ",
	}
	for in, want := range tests {
		require.Equal(t, want, normalizeUserCode(in), "input %q", in)
	}
}

func TestFormatUserCode(t *testing.T) {
	require.Equal(t, "BCDF-GHJK", formatUserCode("BCDFGHJK"))
	require.Equal(t, "BCD", formatUserCode("BCD"))
}

func newTestDeviceStore(t *testing.T, retention, cleanupInterval time.Duration) *IdentityStore {
	t.Helper()
	i := &IdentityStore{DeviceAuthorizationLimits: DeviceAuthorizationLimits{MaxPendingPerClient: 2}}
	i.initDeviceCodeCache(retention, cleanupInterval)
	return i
}

// storeTestDeviceCode stores a device authorization request the way the
// device authorization endpoint does and returns it.
func storeTestDeviceCode(t *testing.T, i *IdentityStore, ns *namespace.Namespace, clientID, code string) *deviceCodeCacheEntry {
	t.Helper()
	require.True(t, i.reserveDeviceCode(ns.ID, clientID))
	entry := &deviceCodeCacheEntry{namespaceID: ns.ID, clientID: clientID, deviceCode: code, userCode: "U" + code}
	require.NoError(t, i.oidcDeviceCodeCache.Set(ns, deviceCodeKeyPrefix+entry.deviceCode, entry))
	require.NoError(t, i.oidcDeviceCodeCache.Set(ns, userCodeKeyPrefix+entry.userCode, entry))
	return entry
}

func pendingCounts(i *IdentityStore) map[string]int {
	i.oidcDevicePending.mu.Lock()
	defer i.oidcDevicePending.mu.Unlock()
	return maps.Clone(i.oidcDevicePending.counts)
}

func TestDevicePendingCounter_Delete(t *testing.T) {
	i := newTestDeviceStore(t, time.Hour, time.Hour)
	ns := namespace.RootNamespace

	a := storeTestDeviceCode(t, i, ns, "client", "A")
	storeTestDeviceCode(t, i, ns, "client", "B")
	require.False(t, i.reserveDeviceCode(ns.ID, "client"), "client limit reached")
	require.True(t, i.reserveDeviceCode(ns.ID, "other-client"), "other clients aren't affected")
	i.releaseDeviceCode(ns.ID, "other-client")

	// Removing both keys of an entry releases its slot exactly once
	i.deleteDeviceCodeEntry(ns, a)
	require.Equal(t, map[string]int{
		devicePendingClientKey(ns.ID, "client"): 1,
		devicePendingNamespaceKey(ns.ID):        1,
	}, pendingCounts(i))
	require.True(t, i.reserveDeviceCode(ns.ID, "client"), "slot is available again")
}

func TestDevicePendingCounter_Expiry(t *testing.T) {
	i := newTestDeviceStore(t, 50*time.Millisecond, 10*time.Millisecond)
	ns := namespace.RootNamespace

	storeTestDeviceCode(t, i, ns, "client", "A")
	storeTestDeviceCode(t, i, ns, "client", "B")
	require.False(t, i.reserveDeviceCode(ns.ID, "client"))

	require.Eventually(t, func() bool { return len(pendingCounts(i)) == 0 },
		time.Second, 10*time.Millisecond, "expired entries release their slots")
	require.True(t, i.reserveDeviceCode(ns.ID, "client"))
}

func TestDevicePendingCounter_Flush(t *testing.T) {
	i := newTestDeviceStore(t, time.Hour, time.Hour)
	ns := namespace.RootNamespace
	other := &namespace.Namespace{ID: "other", Path: "other/"}

	storeTestDeviceCode(t, i, ns, "client", "A")
	storeTestDeviceCode(t, i, other, "client", "B")

	require.NoError(t, i.oidcDeviceCodeCache.Flush(other))
	require.Equal(t, map[string]int{
		devicePendingClientKey(ns.ID, "client"): 1,
		devicePendingNamespaceKey(ns.ID):        1,
	}, pendingCounts(i), "only the flushed namespace is released")
}

func TestPollsTooFast(t *testing.T) {
	last := time.Now()
	interval := 5 * time.Second

	require.False(t, pollsTooFast(time.Time{}, last, interval), "first poll")
	require.True(t, pollsTooFast(last, last, interval), "immediate poll")
	require.True(t, pollsTooFast(last, last.Add(3*time.Second), interval), "poll well before the interval")
	require.False(t, pollsTooFast(last, last.Add(4500*time.Millisecond), interval), "poll shortened by network delay")
	require.False(t, pollsTooFast(last, last.Add(interval), interval), "poll after the interval")
	require.True(t, pollsTooFast(last, last.Add(8*time.Second), 10*time.Second), "poll before an increased interval")
}
