// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package framework

import (
	"testing"

	"github.com/go-test/deep"
	"github.com/stretchr/testify/require"
)

func TestPath_Regex(t *testing.T) {
	tests := []struct {
		pattern   string
		input     string
		pathMatch bool
		captures  map[string]string
	}{
		{
			pattern:   "a/b/" + GenericNameRegex("val"),
			input:     "a/b/foo",
			pathMatch: true,
			captures:  map[string]string{"val": "foo"},
		},
		{
			pattern:   "a/b/" + GenericNameRegex("val"),
			input:     "a/b/foo/more",
			pathMatch: false,
			captures:  nil,
		},
		{
			pattern:   "a/b/" + GenericNameRegex("val"),
			input:     "a/b/abc-.123",
			pathMatch: true,
			captures:  map[string]string{"val": "abc-.123"},
		},
		{
			pattern:   "a/b/" + GenericNameRegex("val") + "/c/d",
			input:     "a/b/foo/c/d",
			pathMatch: true,
			captures:  map[string]string{"val": "foo"},
		},
		{
			pattern:   "a/b/" + GenericNameRegex("val") + "/c/d",
			input:     "a/b/foo/c/d/e",
			pathMatch: false,
			captures:  nil,
		},
		{
			pattern:   "a/b" + OptionalParamRegex("val"),
			input:     "a/b",
			pathMatch: true,
			captures:  map[string]string{"val": ""},
		},
		{
			pattern:   "a/b" + OptionalParamRegex("val"),
			input:     "a/b/foo",
			pathMatch: true,
			captures:  map[string]string{"val": "foo"},
		},
		{
			pattern:   "foo/" + MatchAllRegex("val"),
			input:     "foos/ball",
			pathMatch: false,
			captures:  nil,
		},
		{
			pattern:   "foos/" + MatchAllRegex("val"),
			input:     "foos/ball",
			pathMatch: true,
			captures:  map[string]string{"val": "ball"},
		},
		{
			pattern:   "foos/ball/" + MatchAllRegex("val"),
			input:     "foos/ball/with/more/stuff/at_the/end",
			pathMatch: true,
			captures:  map[string]string{"val": "with/more/stuff/at_the/end"},
		},
		{
			pattern:   MatchAllRegex("val"),
			input:     "foos/ball/with/more/stuff/at_the/end",
			pathMatch: true,
			captures:  map[string]string{"val": "foos/ball/with/more/stuff/at_the/end"},
		},
	}

	for i, test := range tests {
		b := Backend{
			Paths: []*Path{{Pattern: test.pattern}},
		}
		path, captures := b.route(test.input)
		pathMatch := path != nil
		if pathMatch != test.pathMatch {
			t.Fatalf("[%d] unexpected path match result (%s): expected %t, actual %t", i, test.pattern, test.pathMatch, pathMatch)
		}
		if diff := deep.Equal(captures, test.captures); diff != nil {
			t.Fatal(diff)
		}
	}
}

func TestPathValueAfterSegment(t *testing.T) {
	tests := []struct {
		path    string
		segment string
		prefix  string
		value   string
		suffix  string
	}{
		{"", "non-empty", "", "", ""},
		{"non-empty", "non-empty", "non-empty", "", ""},
		{"non-empty/", "non-empty", "non-empty/", "", ""},
		{"non-empty/value", "non-empty", "non-empty/", "value", ""},
		{"non-empty/value/", "non-empty", "non-empty/", "value", "/"},
		{"non-empty/value/ending", "non-empty", "non-empty/", "value", "/ending"},
		{"non-empty/value/ending/more", "non-empty", "non-empty/", "value", "/ending/more"},
		{"prefix/non-empty", "non-empty", "prefix/non-empty", "", ""},
		{"prefix/non-empty/", "non-empty", "prefix/non-empty/", "", ""},
		{"prefix/non-empty/value", "non-empty", "prefix/non-empty/", "value", ""},
		{"prefix/non-empty/value/", "non-empty", "prefix/non-empty/", "value", "/"},
		{"prefix/non-empty/value/ending", "non-empty", "prefix/non-empty/", "value", "/ending"},
		{"prefix/non-empty/value/ending/more", "non-empty", "prefix/non-empty/", "value", "/ending/more"},
		{"empty//value/ending", "empty", "empty/", "", "/value/ending"},
		{"prefix/empty//value/ending", "empty", "prefix/empty/", "", "/value/ending"},
		{"prefix/non-empty/value/ending", "empty", "prefix/non-empty/value/ending", "", ""},
		{"prefix/non-empty/value///ending", "non-empty", "prefix/non-empty/", "value", "///ending"},
	}
	for i, test := range tests {
		actualPrefix, actualValue, actualSuffix := PathValueAfterSegment(test.path, test.segment)
		require.Equal(t, test.prefix, actualPrefix, "prefix - [%d]: path=%v, segment=%v -> prefix=%v, value=%v, suffix=%v", i, test.path, test.segment, actualPrefix, actualValue, actualSuffix)
		require.Equal(t, test.value, actualValue, "value - [%d]: path=%v, segment=%v -> prefix=%v, value=%v, suffix=%v", i, test.path, test.segment, actualPrefix, actualValue, actualSuffix)
		require.Equal(t, test.suffix, actualSuffix, "suffix - [%d]: path=%v, segment=%v -> prefix=%v, value=%v, suffix=%v", i, test.path, test.segment, actualPrefix, actualValue, actualSuffix)
	}
}
