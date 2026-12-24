package domain

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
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
	same, changed, err := tenant.ApplyState(StatusSuspended, nil, 3)
	if changed || err != nil || same.Status != StatusActive {
		t.Fatalf("the applied version changes nothing: %+v %v %v", same, changed, err)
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

func TestEachTypeOfProviderTakesOnlyItsFields(t *testing.T) {
	readFields := func(err error) []string {
		var e *errs.Error
		if !errors.As(err, &e) {
			return nil
		}
		var names []string
		for _, f := range e.Fields() {
			names = append(names, f.Field)
		}
		return names
	}
	cases := []struct {
		provider       IdentityProvider
		secretRequired bool
		want           []string
	}{
		{IdentityProvider{Type: ProviderTypeOIDC, Issuer: "https://idp.test", ClientID: "c", ClientSecret: "s"}, true, nil},
		{IdentityProvider{Type: ProviderTypeOIDC, ClientID: "c"}, true, []string{"issuer", "client_secret"}},
		{IdentityProvider{Type: ProviderTypeOIDC, Issuer: "https://idp.test", ClientID: "c"}, false, nil},
		{IdentityProvider{Type: ProviderTypeOIDC, Issuer: "https://idp.test", ClientID: "c", DirectoryID: "d"}, false, []string{"directory_id"}},
		{IdentityProvider{Type: ProviderTypeGoogle, ClientID: "g", Issuer: "https://accounts.google.com"}, false, []string{"issuer"}},
		{IdentityProvider{Type: ProviderTypeMicrosoft, ClientID: "m", ClientSecret: "s", DirectoryID: "8c6a1f2e-9d3b-4c5a-a1e2-3f4b5c6d7e8f"}, true, nil},
		{IdentityProvider{Type: ProviderTypeMicrosoft, ClientID: "m", ClientSecret: "s"}, true, []string{"directory_id"}},
		{IdentityProvider{Type: ProviderTypeMicrosoft, ClientID: "m", ClientSecret: "s", DirectoryID: "contoso.onmicrosoft.com"}, true, []string{"directory_id"}},
		{IdentityProvider{Type: ProviderTypeMicrosoft, DirectoryID: "8c6a1f2e-9d3b-4c5a-a1e2-3f4b5c6d7e8f"}, true, []string{"client_id", "client_secret"}},
		{IdentityProvider{Type: "saml", ClientID: "c"}, true, []string{"type"}},
	}
	for _, c := range cases {
		err := c.provider.CheckFields(c.secretRequired)
		if got := readFields(err); !slices.Equal(got, c.want) || (c.want == nil) != (err == nil) {
			t.Fatalf("%+v: fields = %v, err = %v, want %v", c.provider, got, err, c.want)
		}
	}
	kinds := ListIdentityProviderKinds()
	kinds[0].Fields[0].Name = "changed"
	if ListIdentityProviderKinds()[0].Fields[0].Name != "issuer" || len(kinds) != 3 {
		t.Fatal("the list of types is shared")
	}
}

func buildTenantScope(name string) ScopeEntry {
	return ScopeEntry{Name: name, Callers: []auth.Caller{auth.CallerPerson, auth.CallerApp}, Tenant: auth.ReachOwn}
}

func buildPlatformScope(name string) ScopeEntry {
	return ScopeEntry{Name: name, Callers: []auth.Caller{auth.CallerOperator}, Tenant: auth.ReachInstallation}
}

func TestCatalogComputesEffectiveScopesAndAudiences(t *testing.T) {
	c, err := NewCatalog(
		[]Module{{Name: "kura", Block: "kura", Scopes: []ScopeEntry{buildTenantScope("kura:a:read"), buildTenantScope("kura:b:read")}}, {Name: "kagi", Block: "kagi", Scopes: []ScopeEntry{buildTenantScope("kagi:users:read")}}},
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

func TestProfileRulesExpandOverTheCatalog(t *testing.T) {
	money, separated := buildTenantScope("kura:a:write"), buildTenantScope("kura:a:reverse")
	money.Money, separated.Separated = true, true
	c, err := NewCatalog(
		[]Module{
			{Name: "kura", Block: "kura", Scopes: []ScopeEntry{buildTenantScope("kura:a:read"), money, separated}},
			{Name: "kanri", Block: "kanri", Scopes: []ScopeEntry{buildPlatformScope("kanri:t:read"), buildPlatformScope("kanri:t:write")}},
		},
		[]Profile{
			{Name: ProfileTenantAdmin, Rule: &ProfileRule{Modules: []string{"*"}, ExcludeMarks: []string{MarkPlatformOnly, MarkSeparated}}},
			{Name: "viewer", Rule: &ProfileRule{Actions: []string{ActionRead}, ExcludeMarks: []string{MarkPlatformOnly}}},
			{Name: "ops", Rule: &ProfileRule{Marks: []string{MarkPlatformOnly}, Actions: []string{ActionRead}}},
			{Name: "money", Scopes: []string{"kura:a:read"}, Rule: &ProfileRule{Marks: []string{MarkMoney}}},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		ProfileTenantAdmin: {"kura:a:read", "kura:a:write"},
		"viewer":           {"kura:a:read"},
		"ops":              {"kanri:t:read"},
		"money":            {"kura:a:read", "kura:a:write"},
	}
	for name, scopes := range want {
		p, _ := c.FindProfile(name)
		if !slices.Equal(p.Scopes, scopes) {
			t.Errorf("%s = %v", name, p.Scopes)
		}
	}
	if ops, _ := c.FindProfile("ops"); !ops.PlatformOnly {
		t.Fatal("a profile with a platform-only scope is platform-only")
	}
}

func TestEveryPersonHoldsTheBaseline(t *testing.T) {
	baseline := buildTenantScope("kanri:tenant:read")
	baseline.Baseline = true
	c, err := NewCatalog(
		[]Module{{Name: "kanri", Block: "kanri", Scopes: []ScopeEntry{baseline, buildPlatformScope("kanri:tenants:read")}}, {Name: "kura", Block: "kura", Scopes: []ScopeEntry{buildTenantScope("kura:a:read")}}},
		[]Profile{{Name: ProfileTenantAdmin, Rule: &ProfileRule{ExcludeMarks: []string{MarkPlatformOnly}}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if admin, _ := c.FindProfile(ProfileTenantAdmin); !slices.Equal(admin.Scopes, []string{"kura:a:read"}) {
		t.Fatalf("a rule takes the baseline: %v", admin.Scopes)
	}
	if got := c.ComputeEffectiveScopes(nil, nil, false); !slices.Equal(got, []string{"kanri:tenant:read"}) {
		t.Fatalf("no profile = %v", got)
	}
	if got := NewProfileSet(c, nil).ComputeEffectiveScopes([]string{ProfileTenantAdmin}, nil, false); !slices.Equal(got, []string{"kanri:tenant:read", "kura:a:read"}) {
		t.Fatalf("tenant-admin = %v", got)
	}
	if err = c.CheckNotBaseline([]string{"kura:a:read", "kanri:tenant:read"}); err == nil {
		t.Fatal("baseline granted")
	}
	if err = c.CheckHeld([]string{"kanri:tenant:read"}, nil); err != nil {
		t.Fatalf("the baseline blocks a grant: %v", err)
	}
	if err = c.CheckHeld([]string{"kura:a:read"}, nil); err == nil {
		t.Fatal("a scope not held granted")
	}
}

func TestAScopeGoesOnlyToWhoItTakes(t *testing.T) {
	own := func(name string, callers ...auth.Caller) ScopeEntry {
		return ScopeEntry{Name: name, Callers: callers, Tenant: auth.ReachOwn}
	}
	scopes := []ScopeEntry{
		own("a:both:read", auth.CallerPerson, auth.CallerApp),
		own("a:people:write", auth.CallerPerson),
		{Name: "a:keys:read", Callers: []auth.Caller{auth.CallerOperator}, Tenant: auth.ReachInstallation},
		{Name: "a:tenants:apply", Callers: []auth.Caller{"service:kanri"}, Tenant: auth.ReachCustomers},
	}
	profiles := []Profile{
		{Name: ProfileTenantAdmin, Rule: &ProfileRule{ExcludeMarks: []string{MarkPlatformOnly}}},
		{Name: "ops", Rule: &ProfileRule{Marks: []string{MarkPlatformOnly}}},
	}
	c, err := NewCatalog([]Module{{Name: "a", Block: "a", Scopes: scopes}}, profiles)
	if err != nil {
		t.Fatal(err)
	}
	all := []string{"a:both:read", "a:gone:read", "a:keys:read", "a:people:write", "a:tenants:apply"}
	for name, tc := range map[string]struct {
		holder Holder
		want   []string
	}{
		"a person":               {BuildPersonHolder(false), []string{"a:both:read", "a:people:write"}},
		"an operator":            {BuildPersonHolder(true), []string{"a:both:read", "a:keys:read", "a:people:write"}},
		"an app":                 {BuildAppHolder(false), []string{"a:both:read"}},
		"an app of the platform": {BuildAppHolder(true), []string{"a:both:read"}},
		"the Kanri":              {Holder{Caller: "service:kanri", Platform: true}, []string{"a:tenants:apply"}},
	} {
		if got := c.KeepHeldBy(all, tc.holder); !slices.Equal(got, tc.want) {
			t.Errorf("%s holds %v, want %v", name, got, tc.want)
		}
	}
	if ops, _ := c.FindProfile("ops"); !slices.Equal(ops.Scopes, []string{"a:keys:read"}) {
		t.Fatalf("a profile has a scope no person holds: %v", ops.Scopes)
	}
	if _, err = NewCatalog([]Module{{Name: "a", Block: "a", Scopes: []ScopeEntry{{Name: "a:old:read"}}}}, nil); err == nil || !strings.Contains(err.Error(), "declare callers") {
		t.Fatalf("a scope that does not say who takes it: %v", err)
	}
}
