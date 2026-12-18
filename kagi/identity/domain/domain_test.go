package domain

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

func TestApplyStateKeepsTheNewestVersion(t *testing.T) {
	tenant := Tenant{Status: StatusActive, Products: []string{"kura"}, Version: 3}
	_, changed, err := tenant.ApplyState(StatusSuspended, nil, 2)
	var stale *StaleVersionError
	if changed || !errors.As(err, &stale) || stale.AppliedVersion != 3 || !errs.HasCode(err, ErrTenantVersionBehind) {
		t.Fatalf("older version: changed = %v, err = %v", changed, err)
	}
	if next, changed, err := tenant.ApplyState(StatusSuspended, nil, 3); changed || err != nil || next.Status != StatusActive {
		t.Fatalf("the applied version changes nothing: %+v %v %v", next, changed, err)
	}
	next, changed, err := tenant.ApplyState(StatusClosed, []string{"nagare", "kura", "nagare"}, 4)
	if !changed || err != nil || next.Status != StatusClosed || next.Version != 4 || !slices.Equal(next.Products, []string{"kura", "nagare"}) {
		t.Fatalf("next = %+v, %v", next, err)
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
		[]Module{{Name: "kura", Block: "kura", Scopes: []ScopeEntry{{Name: "kura:a:read"}, {Name: "kura:b:read"}}}, {Name: "kagi", Block: "kagi", Scopes: []ScopeEntry{{Name: "kagi:users:read"}}}},
		[]Profile{{Name: ProfileTenantAdmin, Scopes: []string{"kagi:users:read"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	got := c.ComputeEffectiveScopes([]string{ProfileTenantAdmin, "gone"}, []string{"kura:b:read", " ", "kura:a:read"}, false)
	if !slices.Equal(got, []string{"kagi:users:read", "kura:a:read", "kura:b:read"}) {
		t.Fatalf("effective = %v", got)
	}
	if aud := c.ListAudiences(got); !slices.Equal(aud, []string{"kagi", "kura"}) {
		t.Fatalf("audiences = %v", aud)
	}
	if err = c.ValidateProfiles([]string{"gone"}); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if len(c.ListModules(false)) != 2 || len(c.ListProfiles(false)) != 1 {
		t.Fatal("lists")
	}
}
