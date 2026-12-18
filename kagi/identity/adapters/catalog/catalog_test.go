package catalog

import (
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func TestLoadEmbeddedCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	admin, ok := c.FindProfile(domain.ProfileTenantAdmin)
	if !ok {
		t.Fatal("tenant-admin profile missing")
	}
	for _, s := range admin.Scopes {
		if s == "kagi:tenants:write" {
			t.Fatal("tenant-admin must not manage other tenants")
		}
	}
	if err := c.ValidateScopes([]string{"kagi:users:mfa", "kagi:idps:write", "kagi:audit:read", "kura:ledgers:read"}); err != nil {
		t.Fatal(err)
	}
	if err := c.ValidateScopes([]string{"kagi:roles:read"}); !errs.HasCode(err, domain.ErrScopeNotInCatalog) {
		t.Fatalf("dropped scope accepted: %v", err)
	}
	if got := c.ListAudiences([]string{"kura:ledgers:read", "nagare:deliveries:read", "kura:holds:read"}); len(got) != 2 || got[0] != "kura" || got[1] != "nagare" {
		t.Fatalf("audiences = %v", got)
	}
}

func TestAuditorOnlyReadsAndVerifiesTheTrail(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ValidateScopes([]string{"kiroku:audit:read", "kiroku:audit:verify", "kiroku:exports:write", "kiroku:settings:write"}); err != nil {
		t.Fatal(err)
	}
	auditor, ok := c.FindProfile("auditor")
	if !ok {
		t.Fatal("auditor profile missing")
	}
	if !slices.Equal(auditor.Scopes, []string{"kanri:tenant:read", "kiroku:audit:read", "kiroku:audit:verify"}) {
		t.Fatalf("auditor scopes = %v", auditor.Scopes)
	}
	if got := c.ListAudiences(auditor.Scopes); !slices.Equal(got, []string{"kanri", "kiroku"}) {
		t.Fatalf("auditor audiences = %v", got)
	}
}

// TestTenantAdminReadsTheTrailButNeitherExportsNorConfiguresIt follows ADR 25: verifying is reading, exporting and
// changing what goes to the trail are granted scope by scope.
func TestTenantAdminReadsTheTrailButNeitherExportsNorConfiguresIt(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := c.FindProfile(domain.ProfileTenantAdmin)
	for _, scope := range []string{"kiroku:audit:read", "kiroku:audit:verify"} {
		if !slices.Contains(admin.Scopes, scope) {
			t.Errorf("tenant-admin lacks %s", scope)
		}
	}
	for _, scope := range []string{"kiroku:exports:write", "kiroku:settings:write"} {
		if slices.Contains(admin.Scopes, scope) {
			t.Errorf("tenant-admin has %s", scope)
		}
	}
	if got := c.ListAudiences(admin.Scopes); !slices.Contains(got, "kiroku") {
		t.Fatalf("tenant-admin audiences = %v", got)
	}
}

// TestTenantAdminReadsTheEventStream follows ADR 32 phase 1: the Nagare guards its stream with nagare:events:read, so
// the catalog must have it and the tenant-admin must hold it.
func TestTenantAdminReadsTheEventStream(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ValidateScopes([]string{"nagare:events:read"}); err != nil {
		t.Fatal(err)
	}
	admin, _ := c.FindProfile(domain.ProfileTenantAdmin)
	if !slices.Contains(admin.Scopes, "nagare:events:read") {
		t.Fatal("tenant-admin lacks nagare:events:read")
	}
	if got := c.ListAudiences([]string{"nagare:events:read"}); !slices.Equal(got, []string{"nagare"}) {
		t.Fatalf("audiences = %v", got)
	}
}

func TestParseRejectsBrokenCatalogs(t *testing.T) {
	cases := map[string]string{
		"yaml":          "modules: [",
		"no block":      "modules: [{module: a, scopes: [{name: 'a:b:read'}]}]",
		"duplicate":     "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}, {name: 'a:b:read'}]}]",
		"unknown scope": "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}]}]\nprofiles: [{name: tenant-admin, scopes: ['a:c:read']}]",
		"no admin":      "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}]}]\nprofiles: [{name: other, scopes: ['a:b:read']}]",
	}
	for name, data := range cases {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestMoneyPermissionsAreInTheCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range auth.MoneyPermissions {
		if err := c.ValidateScopes([]string{string(p)}); err != nil {
			t.Errorf("money permission %s: %v", p, err)
		}
	}
}
