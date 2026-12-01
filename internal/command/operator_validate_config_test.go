// Copyright (c) 2025 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

//go:build !race

package command

import (
	"io"
	"path"
	"testing"

	"github.com/hashicorp/cli"
	"github.com/openbao/openbao/v2/internal/vault/diagnose"
)

func testOperatorValidateConfigCommand(tb testing.TB) *OperatorValidateConfigCommand {
	tb.Helper()

	ui := cli.NewMockUi()
	return &OperatorValidateConfigCommand{
		diagnose: diagnose.New(io.Discard),
		BaseCommand: &BaseCommand{
			UI: ui,
		},
	}
}

func TestOperatorValidateConfigCommand_Run(t *testing.T) {
	t.Parallel()

	test := func(filename string, expected diagnose.Result) {
		t.Run(filename, func(t *testing.T) {
			t.Parallel()
			cmd := testOperatorValidateConfigCommand(t)

			cmd.Run([]string{"-config", path.Join("./server/test-fixtures/", filename)})
			result := cmd.diagnose.Finalize(t.Context())

			if err := compareResult(&expected, result); err != nil {
				t.Fatalf("Did not find expected test results: %v", err)
			}
		})
	}

	test("./file/not.found", diagnose.Result{
		Name:    "Validate Config",
		Status:  diagnose.ErrorStatus,
		Message: "no such file or directory",
	})
}
