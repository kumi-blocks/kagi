// Copyright 2023 The casbin Authors. All Rights Reserved.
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
	"net/http/httptest"
	"testing"
)

// TestClientIpTrustsNoProxyByDefault follows ADR 32: without trustedProxies, a caller on a private network does not
// pick its IP with X-Forwarded-For.
func TestClientIpTrustsNoProxyByDefault(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.1.2.3:5555"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")

	t.Setenv("trustedProxies", "")
	if got := GetClientIpFromRequest(req); got != "10.1.2.3" {
		t.Fatalf("no trusted proxy: %q", got)
	}
	t.Setenv("trustedProxies", "10.1.0.0/16")
	if got := GetClientIpFromRequest(req); got != "203.0.113.7" {
		t.Fatalf("trusted proxy: %q", got)
	}
	t.Setenv("trustedProxies", "192.0.2.1")
	if got := GetClientIpFromRequest(req); got != "10.1.2.3" {
		t.Fatalf("another proxy: %q", got)
	}
}
