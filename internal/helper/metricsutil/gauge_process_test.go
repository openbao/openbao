// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package metricsutil

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	log "github.com/hashicorp/go-hclog"
	metrics "github.com/hashicorp/go-metrics/compat"
	"github.com/stretchr/testify/require"
)

type SimulatedCollector struct {
	numCalls atomic.Uint32
}

func newSimulatedCollector() *SimulatedCollector {
	return &SimulatedCollector{}
}

func (s *SimulatedCollector) EmptyCollectionFunction(ctx context.Context) ([]GaugeLabelValues, error) {
	s.numCalls.Add(1)
	return []GaugeLabelValues{}, nil
}

func TestGauge_Creation(t *testing.T) {
	c := newSimulatedCollector()
	sink := BlackholeSink()
	sink.GaugeInterval = 33 * time.Minute

	key := []string{"example", "count"}
	labels := []Label{{Name: "gauge", Value: "test"}}

	p := sink.NewGaugeCollectionProcess(
		key,
		labels,
		c.EmptyCollectionFunction,
		log.Default(),
	)

	if !reflect.DeepEqual(p.key, key) {
		t.Errorf("Key not initialized, got %v but expected %v",
			p.key, key)
	}

	if !reflect.DeepEqual(p.labels, labels) {
		t.Errorf("Labels not initialized, got %v but expected %v",
			p.key, key)
	}

	if p.originalInterval != sink.GaugeInterval || p.currentInterval != sink.GaugeInterval {
		t.Errorf("Intervals not initialized, got %v and %v, expected %v",
			p.originalInterval, p.currentInterval, sink.GaugeInterval)
	}
}

func TestGauge_StartDelay(t *testing.T) {
	// Work through an entire startup sequence, up to collecting
	// the first batch of gauges.
	synctest.Test(t, func(t *testing.T) {
		c := newSimulatedCollector()
		sink := BlackholeSink()
		sink.GaugeInterval = 1 * time.Second

		p := newGaugeCollectionProcess(
			[]string{"example", "count"},
			[]Label{{Name: "gauge", Value: "test"}},
			c.EmptyCollectionFunction,
			sink,
			sink.GaugeInterval,
			sink.MaxGaugeCardinality,
			log.Default(),
		)

		go p.runWithDelay(250 * time.Millisecond)
		defer p.Stop()

		// Wait for 250ms+interval-1ns and check that the collector still hasn’t run.
		synctest.Sleep(250*time.Millisecond + sink.GaugeInterval - time.Nanosecond)
		require.Equal(t, uint32(0), c.numCalls.Load())

		// Wait for 1ns and check that it has run exactly once.
		synctest.Sleep(1 * time.Nanosecond)
		require.Equal(t, uint32(1), c.numCalls.Load())
	})
}

func TestGauge_StoppedDuringInitialDelay(t *testing.T) {
	// Stop the process before it gets into its main loop.
	synctest.Test(t, func(t *testing.T) {
		c := newSimulatedCollector()
		sink := BlackholeSink()
		sink.GaugeInterval = 2 * time.Hour

		p := newGaugeCollectionProcess(
			[]string{"example", "count"},
			[]Label{{Name: "gauge", Value: "test"}},
			c.EmptyCollectionFunction,
			sink,
			sink.GaugeInterval,
			sink.MaxGaugeCardinality,
			log.Default(),
		)
		go p.runWithDelay(150 * time.Millisecond)
		synctest.Wait()

		p.Stop()
		synctest.Wait()

		select {
		case <-p.stopped:
		default:
			t.Fatal("Run did not exit after stop call")
		}
	})
}

func TestGauge_StoppedAfterInitialDelay(t *testing.T) {
	// Stop the process during its main loop.
	synctest.Test(t, func(t *testing.T) {
		c := newSimulatedCollector()
		sink := BlackholeSink()
		sink.GaugeInterval = 2 * time.Hour

		p := newGaugeCollectionProcess(
			[]string{"example", "count"},
			[]Label{{Name: "gauge", Value: "test"}},
			c.EmptyCollectionFunction,
			sink,
			sink.GaugeInterval,
			sink.MaxGaugeCardinality,
			log.Default(),
		)
		go p.Run()

		synctest.Sleep(sink.GaugeInterval - 1*time.Nanosecond)
		callsBeforeInterval := c.numCalls.Load()

		synctest.Sleep(sink.GaugeInterval)
		callsAfterInterval := c.numCalls.Load()

		p.Stop()
		synctest.Wait()

		require.Equal(t, uint32(0), callsBeforeInterval)
		require.Equal(t, uint32(1), callsAfterInterval)

		select {
		case <-p.stopped:
		default:
			t.Fatal("Run did not exit after stop call")
		}
	})
}

func TestGauge_Backoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := BlackholeSink()
		sink.GaugeInterval = 1 * time.Second

		f := func(ctx context.Context) ([]GaugeLabelValues, error) {
			time.Sleep(15 * time.Millisecond)
			return []GaugeLabelValues{}, nil
		}

		p := newGaugeCollectionProcess(
			[]string{"example", "count"},
			[]Label{{Name: "gauge", Value: "test"}},
			f,
			sink,
			sink.GaugeInterval,
			sink.MaxGaugeCardinality,
			log.Default(),
		)
		// Do not run, we'll just going to call an internal function.
		p.collectAndFilterGauges()

		require.Equal(t, 2*p.originalInterval, p.currentInterval)
	})
}

func TestGauge_RestartTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSimulatedCollector()
		sink := BlackholeSink()
		sink.GaugeInterval = 2 * time.Hour

		p := newGaugeCollectionProcess(
			[]string{"example", "count"},
			[]Label{{Name: "gauge", Value: "test"}},
			c.EmptyCollectionFunction,
			sink,
			sink.GaugeInterval,
			sink.MaxGaugeCardinality,
			log.Default(),
		)

		startTime := time.Now()
		p.resetTicker()
		ticker := p.ticker

		synctest.Sleep(p.originalInterval)
		select {
		case tickAt := <-p.ticker.C:
			require.Equal(t, p.originalInterval, tickAt.Sub(startTime))
		default:
			t.Fatal("ticker did not fire")
		}

		p.currentInterval = 4 * p.originalInterval
		p.resetTicker()
		resetTime := time.Now()

		synctest.Sleep(p.originalInterval)

		select {
		case <-ticker.C:
			t.Fatal("old ticker fired after reset")
		default:
		}

		synctest.Sleep(p.currentInterval - p.originalInterval)

		select {
		case tickAt := <-p.ticker.C:
			require.Equal(t, p.currentInterval, tickAt.Sub(resetTime))
		default:
			t.Fatal("new ticker did not fire")
		}
	})
}

func makeLabels(numLabels int) []GaugeLabelValues {
	values := make([]GaugeLabelValues, numLabels)
	for i := range values {
		values[i].Labels = []Label{
			{Name: "test", Value: "true"},
			{Name: "which", Value: fmt.Sprintf("%v", i)},
		}
		values[i].Value = float32(i + 1)
	}
	return values
}

func TestGauge_InterruptedStreaming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Long bucket time == low chance of crossing interval
		inmemSink := metrics.NewInmemSink(
			1000000*time.Hour,
			2000000*time.Hour,
		)

		sink := NewClusterMetricSink("test", inmemSink)
		sink.MaxGaugeCardinality = 500
		sink.GaugeInterval = 2 * time.Hour

		p := newGaugeCollectionProcess(
			[]string{"example", "count"},
			[]Label{{Name: "gauge", Value: "test"}},
			nil, // shouldn't be called
			sink,
			sink.GaugeInterval,
			sink.MaxGaugeCardinality,
			log.Default(),
		)

		// We'll queue up at least two batches; only one will be sent
		// unless we give a ticker.
		values := makeLabels(75)
		done := make(chan struct{})
		go func() {
			p.streamGaugesToSink(values)
			close(done)
		}()

		synctest.Wait()
		p.Stop()
		synctest.Wait()

		select {
		case <-done:
		default:
			t.Fatal("stream did not exit after stopping")
		}

		// If we start close to the end of an interval, metrics will
		// be split across two buckets.
		intervals := inmemSink.Data()
		if len(intervals) > 1 {
			t.Skip("Detected interval crossing.")
		}

		require.Len(t, intervals[0].Gauges, batchSize)
	})
}

func TestGauge_MaximumMeasurements(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Long bucket time == low chance of crossing interval
		inmemSink := metrics.NewInmemSink(
			1000000*time.Hour,
			2000000*time.Hour,
		)

		sink := NewClusterMetricSink("test", inmemSink)
		sink.MaxGaugeCardinality = 100
		sink.GaugeInterval = 2 * time.Hour

		// Create a report larger than the default limit
		excessGauges := 20
		values := makeLabels(sink.MaxGaugeCardinality + excessGauges)
		rand.Shuffle(len(values), func(i, j int) {
			values[i], values[j] = values[j], values[i]
		})

		f := func(ctx context.Context) ([]GaugeLabelValues, error) {
			return values, nil
		}

		p := newGaugeCollectionProcess(
			[]string{"example", "count"},
			[]Label{{Name: "gauge", Value: "test"}},
			f,
			sink,
			sink.GaugeInterval,
			sink.MaxGaugeCardinality,
			log.Default(),
		)

		start := time.Now()
		p.collectAndFilterGauges()
		require.Equal(t, 150*time.Millisecond, time.Since(start))

		intervals := inmemSink.Data()
		if len(intervals) > 1 {
			t.Skip("Detected interval crossing.")
		}

		require.Len(t, intervals[0].Gauges, sink.MaxGaugeCardinality)
		for _, v := range intervals[0].Gauges {
			require.GreaterOrEqual(t, v.Value, float32(excessGauges+1))
		}
	})
}

func TestGauge_MeasurementError(t *testing.T) {
	inmemSink := metrics.NewInmemSink(
		1000000*time.Hour,
		2000000*time.Hour,
	)
	sink := NewClusterMetricSink("test", inmemSink)
	sink.MaxGaugeCardinality = 500
	sink.GaugeInterval = 2 * time.Hour

	// Create a small report so we don't have to deal with batching.
	numGauges := 10
	values := make([]GaugeLabelValues, numGauges)
	for i := range values {
		values[i].Labels = []Label{
			{Name: "test", Value: "true"},
			{Name: "which", Value: fmt.Sprintf("%v", i)},
		}
		values[i].Value = float32(i + 1)
	}

	f := func(ctx context.Context) ([]GaugeLabelValues, error) {
		return values, errors.New("test error")
	}

	p := newGaugeCollectionProcess(
		[]string{"example", "count"},
		[]Label{{Name: "gauge", Value: "test"}},
		f,
		sink,
		sink.GaugeInterval,
		sink.MaxGaugeCardinality,
		log.Default(),
	)
	p.collectAndFilterGauges()

	// We should see no data in the sink.
	intervals := inmemSink.Data()
	if len(intervals) > 1 {
		t.Skip("Detected interval crossing.")
	}

	require.Empty(t, intervals[0].Gauges)
}
