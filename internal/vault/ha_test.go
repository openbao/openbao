// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	testingintf "github.com/mitchellh/go-testing-interface"
	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/openbao/openbao/v2/internal/physical/inmem"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGrabLockOrStopped is a non-deterministic test to detect deadlocks in the
// grabLockOrStopped function. This test starts a bunch of workers which
// continually lock/unlock and rlock/runlock the same RWMutex. Each worker also
// starts a goroutine which closes the stop channel 1/2 the time, which races
// with acquisition of the lock.
func TestGrabLockOrStop(t *testing.T) {
	// Stop the test early if we deadlock.
	const (
		workers      = 100
		testDuration = time.Second
		testTimeout  = 10 * testDuration
	)
	done := make(chan struct{})
	defer close(done)
	lockCount := atomic.Uint32{}
	go func() {
		select {
		case <-done:
		case <-time.After(testTimeout):
			panic(fmt.Sprintf("deadlock after %d lock count",
				lockCount.Load()))
		}
	}()

	// lock is locked/unlocked and rlocked/runlocked concurrently.
	var lock sync.RWMutex
	start := time.Now()

	// workerWg is used to wait until all workers exit.
	var workerWg sync.WaitGroup
	workerWg.Add(workers)

	// Start a bunch of worker goroutines.
	for g := range workers {
		go func() {
			defer workerWg.Done()
			for time.Since(start) < testDuration {
				stop := make(chan struct{})

				// closerWg waits until the closer goroutine exits before we do
				// another iteration. This makes sure goroutines don't pile up.
				var closerWg sync.WaitGroup
				closerWg.Go(func() {
					// Close the stop channel half the time.
					if rand.Int()%2 == 0 {
						close(stop)
					}
				})

				// Half the goroutines lock/unlock and the other half rlock/runlock.
				if g%2 == 0 {
					if !grabLockOrStop(lock.Lock, lock.Unlock, stop) {
						lock.Unlock()
					}
				} else {
					if !grabLockOrStop(lock.RLock, lock.RUnlock, stop) {
						lock.RUnlock()
					}
				}

				closerWg.Wait()

				// This lets us know how many lock/unlock and rlock/runlock have
				// happened if there's a deadlock.
				lockCount.Add(1)
			}
		}()
	}
	workerWg.Wait()
}

func TestCoreRestart(t *testing.T) {
	t.Parallel()

	t.Run("active", func(t *testing.T) {
		t.Skip("there is a data-race in waitForLeadership: https://github.com/openbao/openbao/blob/5a93ec0549a88516a8a15e96ef74dadac8ed506f/vault/ha.go#L676-L687")
		testCoreRestart(t, 0)
	})
	t.Run("standby", func(t *testing.T) {
		testCoreRestart(t, 1)
	})
}

func testCoreRestart(t *testing.T, core int) {
	t.Parallel()

	c := NewTestCluster(t, &CoreConfig{}, &TestClusterOptions{
		NumCores: 2,
	})

	c.Start()
	defer c.Cleanup()

	TestWaitActive(t, c.Cores[0].Core)

	c.Cores[core].stateLock.RLock()
	activeContextDone := c.Cores[core].activeContext.Load().Done()
	c.Cores[core].stateLock.RUnlock()

	// trigger the restart
	c.Cores[core].Restart()

	// wait until the active context is cancelled
	select {
	case <-activeContextDone:
	case <-time.NewTimer(10 * time.Second).C:
		t.Fatal("timeout while waiting for context to be cancelled")
	}

	// a new context should be started
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		c.Cores[core].stateLock.RLock()
		defer c.Cores[core].stateLock.RUnlock()
		require.NotNil(t, c.Cores[core].activeContext.Load())
		require.Nil(t, c.Cores[core].activeContext.Load().Err())
	}, 10*time.Second, 10*time.Millisecond)
}

type testGRPCInvalidationBackend struct {
	physical.Backend
	physical.HABackend
}

var _ physical.ReplicationIndexBackend = (*testGRPCInvalidationBackend)(nil)

func (t *testGRPCInvalidationBackend) AppliedReplicationIndex(ctx context.Context) (string, error) {
	return "1", nil
}

func (t *testGRPCInvalidationBackend) GreaterEqualReplicationIndex(ctx context.Context, left, right string) (bool, error) {
	return left >= right, nil
}

func TestReadEnabledStandbyRecoversLeaderAddressAfterFailure(t *testing.T) {
	t.Parallel()

	inm, err := inmem.NewInmemHA(nil, hclog.NewNullLogger())
	require.NoError(t, err)
	shared := &testGRPCInvalidationBackend{
		Backend:   inm,
		HABackend: inm.(physical.HABackend),
	}

	c := NewTestCluster(t, &CoreConfig{}, &TestClusterOptions{
		NumCores: 2,
		PhysicalFactory: func(t testingintf.T, coreIdx int, logger hclog.Logger, conf map[string]any) *PhysicalBackendBundle {
			return &PhysicalBackendBundle{
				Backend:   shared,
				HABackend: shared,
			}
		},
	})

	c.Start()
	defer c.Cleanup()

	TestWaitActive(t, c.Cores[0].Core)

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		require.True(collect, c.Cores[1].StandbyReadsEnabled())
	}, 10*time.Second, 10*time.Millisecond)

	c.Cores[0].stateLock.RLock()
	leaderUUID := c.Cores[0].leaderUUID
	c.Cores[0].stateLock.RUnlock()

	leaderKey := fmt.Sprintf("core/leader/%s", leaderUUID)
	savedEntry, err := inm.Get(context.Background(), leaderKey)
	require.NoError(t, err)
	require.NotNil(t, savedEntry)

	// 1. Simulate losing the leader
	err = inm.Delete(context.Background(), leaderKey)
	require.NoError(t, err)

	c.Cores[1].clearForwardingClients()
	_, leaderAddr, _, err := c.Cores[1].Leader()
	require.NoError(t, err)
	require.Equal(t, "", leaderAddr)

	// 2. Simulate a new entry being saved
	err = inm.Put(context.Background(), savedEntry)
	require.NoError(t, err)

	// 3. Attempt to renable as a read enabled standby
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var retry atomic.Bool
	retry.Store(true)
	stop, shouldRetry := c.Cores[1].runReadEnabledStandby(ctx, cancel, make(chan struct{}), &retry)
	require.False(t, stop)
	require.True(t, shouldRetry)

	// 4. Eventually the leader will recover
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		_, primaryLeaderAddr, _, err := c.Cores[0].Leader()
		require.NoError(collect, err)
		_, standbyLeaderAddr, _, err := c.Cores[1].Leader()
		require.NoError(collect, err)
		require.Equal(collect, primaryLeaderAddr, standbyLeaderAddr)
	}, 10*time.Second, 10*time.Millisecond)
}
