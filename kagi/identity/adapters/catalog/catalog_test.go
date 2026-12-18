package catalog

import (
	"slices"
	"strings"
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

// TestTenantAdminHoldsEveryScopeButThePlatformOnes follows ADR 32 section 2.4: the Kiroku exception is gone, so the
// tenant-admin exports and configures the trail too, and the profile is a rule over the catalog.
func TestTenantAdminHoldsEveryScopeButThePlatformOnes(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := c.FindProfile(domain.ProfileTenantAdmin)
	if admin.Rule == nil || admin.PlatformOnly {
		t.Fatalf("tenant-admin = %+v", admin)
	}
	for _, m := range c.ListModules(true) {
		for _, s := range m.Scopes {
			if held := slices.Contains(admin.Scopes, s.Name); held == s.PlatformOnly {
				t.Errorf("%s: held = %v, platform only = %v", s.Name, held, s.PlatformOnly)
			}
		}
	}
	for _, scope := range []string{"kiroku:exports:write", "kiroku:settings:write", "kura:transactions:reverse", "kagi:users:status", "kagi:profiles:write", "kagi:allowlist:write"} {
		if !slices.Contains(admin.Scopes, scope) {
			t.Errorf("tenant-admin lacks %s", scope)
		}
	}
}

func TestViewerReadsEveryModuleOfTheTenant(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	viewer, ok := c.FindProfile("viewer")
	if !ok || viewer.PlatformOnly {
		t.Fatalf("viewer = %+v", viewer)
	}
	for _, scope := range viewer.Scopes {
		if !strings.HasSuffix(scope, ":read") {
			t.Errorf("viewer has %s", scope)
		}
	}
	for _, scope := range []string{"kura:ledgers:read", "kiroku:audit:read", "kagi:users:read", "kagi:allowlist:read", "kanri:tenant:read", "nagare:events:read"} {
		if !slices.Contains(viewer.Scopes, scope) {
			t.Errorf("viewer lacks %s", scope)
		}
	}
	if slices.Contains(viewer.Scopes, "kagi:keys:read") || slices.Contains(viewer.Scopes, "kiroku:audit:verify") {
		t.Fatalf("viewer = %v", viewer.Scopes)
	}
}

func TestPlatformProfilesHoldOnlyPlatformScopes(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	operator, _ := c.FindProfile(domain.ProfilePlatformOperator)
	platformViewer, ok := c.FindProfile("platform-viewer")
	if !ok {
		t.Fatal("platform-viewer profile missing")
	}
	if !slices.Equal(platformViewer.Scopes, []string{"kagi:keys:read", "kanri:licenses:read", "kanri:plans:read", "kanri:tenants:read"}) {
		t.Fatalf("platform-viewer = %v", platformViewer.Scopes)
	}
	if len(operator.Scopes) != 11 || !operator.PlatformOnly || !platformViewer.PlatformOnly {
		t.Fatalf("platform-operator = %v", operator.Scopes)
	}
	if got := c.ListProfiles(false); slices.ContainsFunc(got, func(p domain.Profile) bool { return p.PlatformOnly }) {
		t.Fatalf("customer profiles = %v", got)
	}
}

// TestRenamedScopesAreTakenForOneVersion follows ADR 32 section 2.6.
func TestRenamedScopesAreTakenForOneVersion(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Version() != 2 {
		t.Fatalf("version = %d", c.Version())
	}
	if got := c.ResolveScopes([]string{"kura:balances:write", "kura:transactions:write"}); !slices.Equal(got, []string{"kura:limits:write", "kura:transactions:write"}) {
		t.Fatalf("resolved = %v", got)
	}
	got := c.MigrateScopes([]string{"kura:balances:write", "kura:transactions:write", "kagi:users:write", "kagi:roles:read"})
	want := []string{"kagi:users:status", "kagi:users:write", "kura:limits:write", "kura:transactions:reverse", "kura:transactions:write"}
	if !slices.Equal(got, want) {
		t.Fatalf("migrated = %v", got)
	}
	if renames := c.ListRenames(); len(renames) != 1 || !slices.Equal(renames["kura:balances:write"], []string{"kura:limits:write"}) {
		t.Fatalf("renames = %v", renames)
	}
}

func TestMarksOfTheCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kura:transactions:write", "kura:transactions:reverse", "kura:holds:write"} {
		if s, _ := c.FindScope(name); !s.Money {
			t.Errorf("%s is not money", name)
		}
	}
	for _, name := range []string{"kura:limits:write", "kura:fees:write", "kiroku:exports:write", "kiroku:settings:write", "kagi:profiles:write", "kagi:policies:write", "kagi:allowlist:write", "kagi:users:mfa", "kanri:tenants:lifecycle", "kagi:tenants:onboard"} {
		if s, _ := c.FindScope(name); !s.StepUp {
			t.Errorf("%s has no step-up", name)
		}
	}
	for _, m := range c.ListModules(true) {
		for _, s := range m.Scopes {
			if s.Separated {
				t.Errorf("%s is separated, the mark starts empty", s.Name)
			}
		}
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
		"empty rule":    "modules: [{module: a, block: a, scopes: [{name: 'a:b:read'}]}]\nprofiles: [{name: tenant-admin, include: {modules: [z]}}]",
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
