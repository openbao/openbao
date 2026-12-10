package upgrade

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
	"github.com/openbao/openbao/sdk/v2/helper/testcluster"
	"github.com/openbao/openbao/sdk/v2/helper/testcluster/docker"
	"github.com/openbao/openbao/sdk/v2/helper/testhelpers/upgrade"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const staticSealConfig = "../../../command/server/test-fixtures/static-seal.hcl"

func TestUpgrade_Scenarios(t *testing.T) {
	binary := api.ReadBaoVariable("BAO_BINARY")
	if binary == "" {
		t.Skip("only running docker test when $BAO_BINARY present")
	}

	scenarios, err := upgrade.LoadScenariosFromDir("scenarios")
	if err != nil {
		t.Fatalf("failed to load scenarios: %v", err)
	}

	for _, scenario := range scenarios {
		t.Run(scenario.Name, func(t *testing.T) {
			runUpgradeScenario(t, scenario, binary)
		})
	}
}

func runUpgradeScenario(t *testing.T, scenario *upgrade.ScenarioConfig, binary string) {
	opts := scenarioDockerOptions(t, scenario)
	cluster := docker.NewTestDockerCluster(t, opts)
	t.Cleanup(cluster.Cleanup)
	nodes := cluster.Nodes()
	client := nodes[0].APIClient()

	runScenarioChecks(t, cluster, scenario.Before)

	switch scenario.UpgradeMode {
	case upgrade.UpgradeModeInPlace:
		if len(cluster.ClusterNodes) != 1 {
			t.Fatalf("in-place upgrade mode currently supports exactly one node, got %d", len(cluster.ClusterNodes))
		}
	case upgrade.UpgradeModeRolling:
		// nodes upgraded below, one at a time.
	default:
		t.Fatalf("unsupported upgrade mode %q", scenario.UpgradeMode)
	}

	// Create some data to test persistence.
	err := client.Sys().Mount("kv", &api.MountInput{
		Type: "kv",
		Options: map[string]string{
			"version": "2",
		},
	})
	require.NoError(t, err, "failed to mount kv")

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		_, err = client.KVv2("kv").Put(t.Context(), "a/key", map[string]any{
			"value": "known-value",
		})
		require.NoError(collect, err, "failed writing k/v key")
	}, 10*time.Second, 100*time.Millisecond)

	// Upgrade one by one
	opts.VaultBinary = binary
	for index, node := range cluster.ClusterNodes {
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()

			err := node.Upgrade(ctx, opts)
			require.NoError(t, err, "failed upgrading node %v", index)
		}()

		runScenarioChecks(t, cluster, scenario.AfterNode)
	}

	// Find active leader.
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	activeIdx, err := testcluster.WaitForActiveNode(ctx, cluster)
	require.NoError(t, err)

	client = nodes[activeIdx].APIClient()

	// Ensure we can read the secret.
	value, err := client.KVv2("kv").Get(t.Context(), "a/key")
	require.NoError(t, err, "failed reading k/v key")
	require.Equal(t, value.Data["value"], "known-value")

	runScenarioChecks(t, cluster, scenario.After)
}

func scenarioDockerOptions(t *testing.T, scenario *upgrade.ScenarioConfig) *docker.DockerClusterOptions {
	// TODO (P5): Binary seems to be replaced on run, cannot run Before-/AfterUpgrade-Checks

	opts := &docker.DockerClusterOptions{
		ImageRepo: "quay.io/openbao/openbao",
		// We're replacing the binary anyway, so we're not too particular about
		// the docker image version tag.
		ImageTag: "latest",
		ClusterOptions: testcluster.ClusterOptions{
			NumCores: scenario.Nodes,
			VaultNodeConfig: &testcluster.VaultNodeConfig{
				LogLevel: "TRACE",
			},
		},
	}

	switch scenario.Storage {
	case "raft":
		// TODO (P5): is raft by default?
	case "pebbledb":
		opts.Storage = docker.PebbleStorage{}
	case "postgresql":
		opts.Storage = docker.NewPostgreSQLStorage(t, opts.NetworkName)
	default:
		t.Fatalf("scenario %q uses unsupported storage %q", scenario.Name, scenario.Storage)
	}

	switch scenario.Seal {
	case "shamir":
		// TODO (P5): how to use shamir?
	case "auto-unseal", "static":
		opts.CopyFromTo = map[string]string{
			staticSealConfig: "/openbao/config/static-seal.hcl",
		}
	default:
		t.Fatalf("scenario %q uses unsupported seal %q", scenario.Name, scenario.Seal)
	}

	return opts
}

func runScenarioChecks(t *testing.T, dc *docker.DockerCluster, checks []string) {
	for _, check := range checks {
		// TODO (P5): implement real check
		fmt.Printf("Run check: %s\n", check)
	}
}
