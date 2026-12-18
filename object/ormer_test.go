// Copyright 2026 The Casdoor Authors. All Rights Reserved.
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

package object

import "testing"

func TestKumiPostgresDataSourceNameKeepsTheOptionsAfterTheDatabase(t *testing.T) {
	cases := map[string]string{
		"user=kagi password=p host=localhost port=5432 sslmode=disable dbname=kagi search_path=casdoor": "user=kagi password=p host=localhost port=5432 sslmode=disable dbname=postgres search_path=casdoor",
		"user=kagi dbname=kagi": "user=kagi dbname=postgres",
		"user=kagi":             "user=kagi",
	}
	for in, want := range cases {
		if got := refineDataSourceNameForPostgres(in); got != want {
			t.Fatalf("refineDataSourceNameForPostgres(%q) = %q, want %q", in, got, want)
		}
	}
}
