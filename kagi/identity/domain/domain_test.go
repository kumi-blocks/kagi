package domain

import (
	"slices"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

func TestApplyStatusKeepsTheNewestVersion(t *testing.T) {
	tenant := Tenant{Status: StatusActive, StatusVersion: 3}
	if _, changed := tenant.ApplyStatus(StatusSuspended, 2); changed {
		t.Fatal("older version applied")
	}
	if _, changed := tenant.ApplyStatus(StatusActive, 3); changed {
		t.Fatal("same status and version is not a change")
	}
	next, changed := tenant.ApplyStatus(StatusSuspended, 4)
	if !changed || next.Status != StatusSuspended || next.StatusVersion != 4 {
		t.Fatalf("next = %+v", next)
	}
	if _, ok := ParseStatus("deleted"); ok {
		t.Fatal("unknown status parsed")
	}
}

func TestTenantIsUsableOnlyWhenProvisionedAndActive(t *testing.T) {
	now := time.Now()
	cases := []struct {
		tenant Tenant
		usable bool
	}{
		{Tenant{Status: StatusActive}, false},
		{Tenant{Status: StatusActive, ProvisionedAt: &now}, true},
		{Tenant{Status: StatusSuspended, ProvisionedAt: &now}, false},
	}
	for _, c := range cases {
		if c.tenant.IsUsable() != c.usable {
			t.Errorf("%+v usable = %v", c.tenant, !c.usable)
		}
	}
}

func TestUserIsLockedWithinTheLockout(t *testing.T) {
	lockout := Lockout{MaxFailedSignins: 5, Duration: 15 * time.Minute}
	last := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	user := User{FailedSignins: 5, LastFailedSigninAt: last}
	if !user.IsLocked(lockout, last.Add(14*time.Minute)) {
		t.Fatal("want locked within the lockout")
	}
	if user.IsLocked(lockout, last.Add(15*time.Minute)) {
		t.Fatal("want unlocked after the lockout")
	}
	if (User{FailedSignins: 4, LastFailedSigninAt: last}).IsLocked(lockout, last) {
		t.Fatal("under the limit")
	}
	if user.IsLocked(Lockout{}, last) {
		t.Fatal("no lockout policy")
	}
}

func TestNamesInTheIdentityProvider(t *testing.T) {
	tenantID := ids.NewV7()
	app := BuildM2MApp(tenantID, "abc", "x", "s", []string{"b", "a", "a"})
	if app.Name() != tenantID.String()+"-abc" || app.ClientID() != tenantID.String()+".abc" || !slices.Equal(app.Scopes, []string{"a", "b"}) {
		t.Fatalf("app = %+v", app)
	}
	if id, ok := ReadAppID(tenantID, app.Name()); !ok || id != "abc" {
		t.Fatalf("read app id = %q %v", id, ok)
	}
	if _, ok := ReadAppID(ids.NewV7(), app.Name()); ok {
		t.Fatal("another tenant's app read")
	}
	if BuildConsoleAppName(tenantID) != tenantID.String()+"-console" {
		t.Fatal("console name")
	}
	p := IdentityProvider{TenantID: tenantID, Name: "okta"}
	if name, ok := ReadProviderName(tenantID, p.ProviderKey()); !ok || name != "okta" {
		t.Fatalf("provider name = %q", name)
	}
}

func TestCatalogComputesEffectiveScopesAndAudiences(t *testing.T) {
	c, err := NewCatalog(
		[]Module{{Name: "ledger", Block: "kura", Scopes: []ScopeEntry{{Name: "ledger:a:read"}, {Name: "ledger:b:read"}}}, {Name: "kagi", Block: "kagi", Scopes: []ScopeEntry{{Name: "kagi:users:read"}}}},
		[]Profile{{Name: ProfileTenantAdmin, Scopes: []string{"kagi:users:read"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	got := c.ComputeEffectiveScopes([]string{ProfileTenantAdmin, "gone"}, []string{"ledger:b:read", " ", "ledger:a:read"})
	if !slices.Equal(got, []string{"kagi:users:read", "ledger:a:read", "ledger:b:read"}) {
		t.Fatalf("effective = %v", got)
	}
	if aud := c.ListAudiences(got); !slices.Equal(aud, []string{"kagi", "kura"}) {
		t.Fatalf("audiences = %v", aud)
	}
	if err = c.ValidateProfiles([]string{"gone"}); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if len(c.ListModules()) != 2 || len(c.ListProfiles()) != 1 {
		t.Fatal("lists")
	}
}
