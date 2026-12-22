// Copyright 2026 The Kumi Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package util

import (
	"testing"
	"unicode/utf8"
)

func TestCutStringNeverSplitsACharacter(t *testing.T) {
	for _, tc := range []struct {
		text string
		size int
		want string
	}{
		{"short", 10, "short"},
		{"exact", 5, "exact"},
		{"abcdef", 3, "abc"},
		{"senha inválida", 10, "senha inv"},
		{"áé", 1, ""},
		{"日本語", 7, "日本"},
	} {
		got := CutString(tc.text, tc.size)
		if got != tc.want || !utf8.ValidString(got) {
			t.Errorf("CutString(%q, %d) = %q, want %q", tc.text, tc.size, got, tc.want)
		}
	}
}
