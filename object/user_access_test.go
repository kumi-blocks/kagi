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

package object

import (
	"slices"
	"testing"
	"time"

	"github.com/kumi-blocks/kagi/kumi"
)

func TestKumiLegacyPropertiesMoveToTheEmptyColumns(t *testing.T) {
	user := &User{
		Profiles: []string{"viewer"},
		Properties: map[string]string{
			legacyProfilesProperty: "tenant-admin", legacyExtraScopesProperty: "kura:ledgers:write", kumi.ScopesClaim: "kagi:users:read kura:ledgers:write",
			legacyTemporaryPasswordProperty: "2026-12-21T10:00:00Z", legacyActivatedProperty: "2026-12-18T10:00:00Z", "oauth_Custom_id": "x",
		},
	}
	if !moveLegacyProperties(user) {
		t.Fatal("the properties were not moved")
	}
	if !slices.Equal(user.Profiles, []string{"viewer"}) {
		t.Fatalf("a column with a value was overwritten: %v", user.Profiles)
	}
	if !slices.Equal(user.ExtraScopes, []string{"kura:ledgers:write"}) || !slices.Equal(user.EffectiveScopes, []string{"kagi:users:read", "kura:ledgers:write"}) ||
		user.TemporaryPasswordExpiresAt != "2026-12-21T10:00:00Z" || user.ActivatedAt != "2026-12-18T10:00:00Z" {
		t.Fatalf("user = %+v", user)
	}
	if len(user.Properties) != 1 || user.Properties["oauth_Custom_id"] != "x" {
		t.Fatalf("properties = %v", user.Properties)
	}
	if moveLegacyProperties(user) {
		t.Fatal("a second pass has nothing to move")
	}
}

func TestKumiLegacyTokenClaimsLeaveTheApplication(t *testing.T) {
	application := &Application{
		TokenFields: []string{"Properties." + kumi.ScopesClaim, "DisplayName"},
		TokenAttributes: []*JwtItem{
			{Name: kumi.TenantClaim, Value: kumiTestTenant}, {Name: "name", Category: "Existing Field", Value: "DisplayName"}, {Name: kumi.ScopesClaim, Value: "kura:ledgers:read"},
		},
	}
	if !dropLegacyTokenClaims(application) {
		t.Fatal("the claims were not dropped")
	}
	if len(application.TokenAttributes) != 1 || application.TokenAttributes[0].Name != "name" || !slices.Equal(application.TokenFields, []string{"DisplayName"}) {
		t.Fatalf("attributes = %+v, fields = %v", application.TokenAttributes, application.TokenFields)
	}
	if dropLegacyTokenClaims(application) {
		t.Fatal("a second pass has nothing to drop")
	}
}

func TestKumiTemporaryPasswordIsAColumnUntilItsFirstChange(t *testing.T) {
	user := &User{TemporaryPasswordExpiresAt: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}
	if err := checkKumiTemporaryPassword(user, "en"); err == nil {
		t.Fatal("an expired temporary password signed in")
	}
	user.TemporaryPasswordExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if err := checkKumiTemporaryPassword(user, "en"); err != nil {
		t.Fatal(err)
	}
	if columns := CompleteKumiTemporaryPassword(user); !slices.Equal(columns, []string{"temporary_password_expires_at", "activated_at"}) {
		t.Fatalf("columns = %v", columns)
	}
	if _, err := time.Parse(time.RFC3339, user.ActivatedAt); err != nil || user.TemporaryPasswordExpiresAt != "" {
		t.Fatalf("user = %+v", user)
	}
	if columns := CompleteKumiTemporaryPassword(user); columns != nil {
		t.Fatalf("a password of the person's own completes nothing: %v", columns)
	}
}
