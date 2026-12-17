// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package quotas

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/helper/logging"
	"github.com/openbao/openbao/v2/internal/helper/metricsutil"
	"github.com/sethvargo/go-limiter/httplimit"
	"github.com/stretchr/testify/require"
)

type clientResult struct {
	atomicNumAllow *atomic.Int32
	atomicNumFail  *atomic.Int32
}

func TestNewRateLimitQuota(t *testing.T) {
	testCases := []struct {
		name      string
		rlq       *RateLimitQuota
		expectErr bool
	}{
		{"valid rate", NewRateLimitQuota("test-rate-limiter", "qa", "/foo/bar", "", "", 16.7, time.Second, 0, false), false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rlq.initialize(logging.NewVaultLogger(log.Trace), metricsutil.BlackholeSink())
			require.Equal(t, tc.expectErr, err != nil, err)
			if err == nil {
				require.Nil(t, tc.rlq.close(t.Context()))
			}
		})
	}
}

func TestRateLimitQuota_Close(t *testing.T) {
	rlq := NewRateLimitQuota("test-rate-limiter", "qa", "/foo/bar", "", "", 16.7, time.Second, time.Minute, false)
	require.NoError(t, rlq.initialize(logging.NewVaultLogger(log.Trace), metricsutil.BlackholeSink()))
	require.NoError(t, rlq.close(t.Context()))

	time.Sleep(time.Second) // allow enough time for purgeClientsLoop to receive on closeCh
	require.False(t, rlq.getPurgeBlocked(), "expected blocked client purging to be disabled after explicit close")
}

func TestRateLimitQuota_Allow(t *testing.T) {
	rlq := &RateLimitQuota{
		Name:          "test-rate-limiter",
		Type:          TypeRateLimit,
		NamespacePath: "qa",
		MountPath:     "/foo/bar",
		Rate:          16.7,

		// override values to lower durations for testing purposes
		purgeInterval: 10 * time.Second,
		staleAge:      10 * time.Second,
	}

	require.NoError(t, rlq.initialize(logging.NewVaultLogger(log.Trace), metricsutil.BlackholeSink()))
	defer func() {
		_ = rlq.close(t.Context())
	}()
	var wg sync.WaitGroup

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	reqFunc := func(addr string, atomicNumAllow, atomicNumFail *atomic.Int32) {
		defer wg.Done()

		for ctx.Err() == nil {
			resp, err := rlq.allow(t.Context(), &Request{ClientAddress: addr})
			if err != nil {
				return
			}

			if resp.Allowed {
				atomicNumAllow.Add(1)
			} else {
				atomicNumFail.Add(1)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	results := make(map[string]*clientResult)

	start := time.Now()

	for i := range 5 {
		wg.Add(1)

		addr := fmt.Sprintf("127.0.0.%d", i)
		cr, ok := results[addr]
		if !ok {
			results[addr] = &clientResult{
				atomicNumAllow: &atomic.Int32{},
				atomicNumFail:  &atomic.Int32{},
			}
			cr = results[addr]
		}

		go reqFunc(addr, cr.atomicNumAllow, cr.atomicNumFail)
	}

	wg.Wait()

	// evaluate the ideal RPS as (ceil(RPS) + (RPS * totalSeconds))
	elapsed := time.Since(start)
	ideal := math.Ceil(rlq.Rate) + (rlq.Rate * float64(elapsed) / float64(time.Second))

	for addr, cr := range results {
		numAllow := cr.atomicNumAllow.Load()
		numFail := cr.atomicNumFail.Load()

		// ensure there were some failed requests for the namespace
		require.NotZerof(t, numFail, "expected some requests to fail; addr: %s, numSuccess: %d, numFail: %d, elapsed: %s", addr, numAllow, numFail, elapsed)

		// ensure that we should never get more requests than allowed for the namespace
		want := int32(ideal + 1)
		require.Falsef(t, numAllow > want, "too many successful requests; addr: %s, want: %d, numSuccess: %d, numFail: %d, elapsed: %s", addr, want, numAllow, numFail, elapsed)
	}
}

func TestRateLimitQuota_Allow_WithBlock(t *testing.T) {
	rlq := &RateLimitQuota{
		Name:          "test-rate-limiter",
		Type:          TypeRateLimit,
		NamespacePath: "qa",
		MountPath:     "/foo/bar",
		Rate:          16.7,
		Interval:      5 * time.Second,
		BlockInterval: 10 * time.Second,

		// override values to lower durations for testing purposes
		purgeInterval: 10 * time.Second,
		staleAge:      10 * time.Second,
	}

	require.NoError(t, rlq.initialize(logging.NewVaultLogger(log.Trace), metricsutil.BlackholeSink()))
	defer func() {
		_ = rlq.close(t.Context())
	}()
	require.True(t, rlq.getPurgeBlocked())

	var wg sync.WaitGroup

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	reqFunc := func(addr string, atomicNumAllow, atomicNumFail *atomic.Int32) {
		defer wg.Done()

		for ctx.Err() == nil {
			resp, err := rlq.allow(ctx, &Request{ClientAddress: addr})
			if err != nil {
				return
			}

			if resp.Allowed {
				atomicNumAllow.Add(1)
			} else {
				atomicNumFail.Add(1)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	results := make(map[string]*clientResult)

	for i := range 5 {
		wg.Add(1)

		addr := fmt.Sprintf("127.0.0.%d", i)
		cr, ok := results[addr]
		if !ok {
			results[addr] = &clientResult{
				atomicNumAllow: &atomic.Int32{},
				atomicNumFail:  &atomic.Int32{},
			}
			cr = results[addr]
		}

		go reqFunc(addr, cr.atomicNumAllow, cr.atomicNumFail)
	}

	wg.Wait()

	for _, cr := range results {
		numAllow := cr.atomicNumAllow.Load()
		numFail := cr.atomicNumFail.Load()

		// Since blocking is enabled, each client should only have 'rate' successful
		// requests, whereas all subsequent requests fail.
		require.Equal(t, int32(17), numAllow, "Expected 17 got %d allows with %d failures", numAllow, numFail)
		require.NotZero(t, numFail)
	}

	func() {
		timeout := time.After(rlq.purgeInterval * 2)
		ticker := time.Tick(time.Second)
		for {
			select {
			case <-timeout:
				require.Failf(t, "timeout exceeded waiting for blocked clients to be purged", "num blocked: %d", rlq.numBlockedClients())

			case <-ticker:
				if rlq.numBlockedClients() == 0 {
					return
				}
			}
		}
	}()
}

func TestRateLimitQuota_Update(t *testing.T) {
	qm, err := NewManager(logging.NewVaultLogger(log.Trace), metricsutil.BlackholeSink(), false)
	require.NoError(t, err)
	synctest.Test(t, func(t *testing.T) {
		quota := NewRateLimitQuota("quota1", "", "", "", "", 10, time.Second, 0, false)
		require.NoError(t, qm.SetQuota(t.Context(), TypeRateLimit.String(), quota))
		require.NoError(t, qm.SetQuota(t.Context(), TypeRateLimit.String(), quota))
		require.Nil(t, quota.close(t.Context()))
		synctest.Wait()
	})
}

func TestRateLimitQuota_Allow_GroupByNone(t *testing.T) {
	rlq := &RateLimitQuota{
		Name:          "test-rate-limiter-collective",
		Type:          TypeRateLimit,
		NamespacePath: "qa",
		MountPath:     "/foo/bar",
		Rate:          2,
		Interval:      time.Hour,
		GroupBy:       GroupByNone,

		// override values to lower durations for testing purposes
		purgeInterval: 10 * time.Second,
		staleAge:      10 * time.Second,
	}

	require.NoError(t, rlq.initialize(logging.NewVaultLogger(log.Trace), metricsutil.BlackholeSink()))
	defer func() {
		_ = rlq.close(t.Context())
	}()

	// With GroupByNone, all matching requests share a single collective
	// bucket regardless of the client address: two requests from different
	// addresses exhaust the bucket and a third address is denied too.
	for _, addr := range []string{"10.0.0.1", "10.0.0.2"} {
		resp, err := rlq.allow(t.Context(), &Request{ClientAddress: addr})
		require.NoError(t, err)
		require.Truef(t, resp.Allowed, "expected request from %s to be allowed", addr)
	}

	resp, err := rlq.allow(t.Context(), &Request{ClientAddress: "10.0.0.3"})
	require.NoError(t, err)
	require.False(t, resp.Allowed, "expected request from a third address to be denied by the collective bucket")
}

func TestRateLimitQuota_Allow_GroupByNone_WithBlock(t *testing.T) {
	rlq := &RateLimitQuota{
		Name:          "test-rate-limiter-collective-block",
		Type:          TypeRateLimit,
		NamespacePath: "qa",
		MountPath:     "/foo/bar",
		Rate:          1,
		Interval:      time.Hour,
		BlockInterval: time.Minute,
		GroupBy:       GroupByNone,

		// override values to lower durations for testing purposes
		purgeInterval: 10 * time.Second,
		staleAge:      10 * time.Second,
	}

	require.NoError(t, rlq.initialize(logging.NewVaultLogger(log.Trace), metricsutil.BlackholeSink()))
	defer func() {
		_ = rlq.close(t.Context())
	}()
	require.True(t, rlq.getPurgeBlocked())

	resp, err := rlq.allow(t.Context(), &Request{ClientAddress: "10.0.0.1"})
	require.NoError(t, err)
	require.True(t, resp.Allowed)

	// The next request exhausts the collective bucket and blocks the shared
	// key, so a third address is denied by the block rather than getting a
	// fresh per-address bucket.
	resp, err = rlq.allow(t.Context(), &Request{ClientAddress: "10.0.0.2"})
	require.NoError(t, err)
	require.False(t, resp.Allowed)
	require.Equal(t, 1, rlq.numBlockedClients())

	resp, err = rlq.allow(t.Context(), &Request{ClientAddress: "10.0.0.3"})
	require.NoError(t, err)
	require.False(t, resp.Allowed)
	require.NotEmpty(t, resp.Headers[httplimit.HeaderRetryAfter])
}

func TestRateLimitQuota_Allow_GroupByIp(t *testing.T) {
	for _, groupBy := range []GroupBy{"", GroupByIp} {
		t.Run("group_by="+string(groupBy), func(t *testing.T) {
			rlq := &RateLimitQuota{
				Name:          "test-rate-limiter-per-address",
				Type:          TypeRateLimit,
				NamespacePath: "qa",
				MountPath:     "/foo/bar",
				Rate:          1,
				Interval:      time.Hour,
				GroupBy:       groupBy,

				// override values to lower durations for testing purposes
				purgeInterval: 10 * time.Second,
				staleAge:      10 * time.Second,
			}

			require.NoError(t, rlq.initialize(logging.NewVaultLogger(log.Trace), metricsutil.BlackholeSink()))
			defer func() {
				_ = rlq.close(t.Context())
			}()

			// The default and explicit per-address grouping both give every
			// client its own bucket.
			for _, addr := range []string{"10.0.0.1", "10.0.0.2"} {
				resp, err := rlq.allow(t.Context(), &Request{ClientAddress: addr})
				require.NoError(t, err)
				require.Truef(t, resp.Allowed, "expected first request from %s to be allowed", addr)
			}

			resp, err := rlq.allow(t.Context(), &Request{ClientAddress: "10.0.0.1"})
			require.NoError(t, err)
			require.False(t, resp.Allowed, "expected second request from the same address to be denied")
		})
	}
}
