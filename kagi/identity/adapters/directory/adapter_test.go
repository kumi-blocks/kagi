package directory

import (
	"slices"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

var tenantID = mustParseID("0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f")

func TestM2MAppRoundTripsThroughTheApplication(t *testing.T) {
	app := domain.BuildM2MApp(tenantID, "payments", "Payments", "secret", []string{"kura:write", "kura:read"})
	app.CreatedAt = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	o := &object.Application{Owner: adminOwner, Name: app.Name(), Organization: tenantID.String(), CreatedTime: formatTime(app.CreatedAt)}

	applyApp(o, app)

	if !slices.Equal(o.GrantTypes, []string{"client_credentials"}) || o.DisableSignin {
		t.Fatalf("grants = %v, disabled = %v", o.GrantTypes, o.DisableSignin)
	}
	for _, attribute := range o.TokenAttributes {
		if attribute.Name == kumi.TenantClaim || attribute.Name == kumi.ScopesClaim {
			t.Fatalf("the tenant and the scopes are columns, not a token attribute: %+v", attribute)
		}
	}
	if len(o.Scopes) != 2 || o.Scopes[0].Name != "kura:read" || o.Scopes[1].Name != "kura:write" {
		t.Fatalf("scopes = %+v", o.Scopes)
	}
	got, ok := parseApp(tenantID, o)
	if !ok || got.AppID != "payments" || got.Kind != domain.AppKindM2M || !slices.Equal(got.Scopes, app.Scopes) || !got.Enabled || !got.CreatedAt.Equal(app.CreatedAt) {
		t.Fatalf("app = %+v, %v", got, ok)
	}
}

func TestServiceAppRoundTripsThroughTheApplication(t *testing.T) {
	const jwks = "https://kanri.kumi.test/.well-known/jwks.json"
	app := domain.BuildServiceApp(tenantID, domain.Service{Name: "kanri", DisplayName: "Kanri"}, jwks, []string{"kagi:tenants:apply"})
	m2m := domain.BuildM2MApp(tenantID, "kanri", "Kanri", "s", app.Scopes)
	o := &object.Application{Owner: adminOwner, Name: app.Name(), ClientId: app.ClientID(), Organization: tenantID.String()}
	applyApp(o, m2m)

	applyApp(o, app)

	got, ok := parseApp(tenantID, o)
	if !ok || !got.IsSameService(app) || o.KumiService != "kanri" || !slices.Equal(o.GrantTypes, []string{"client_credentials"}) {
		t.Fatalf("app = %+v, %v, service = %q, grants = %v", got, ok, o.KumiService, o.GrantTypes)
	}

	applyApp(o, m2m)
	if got, _ = parseApp(tenantID, o); got.Kind != domain.AppKindM2M || o.KumiService != "" {
		t.Fatalf("an M2M app kept the service: %+v, %q", got, o.KumiService)
	}
}

// TestAConnectionRoundTripsAndNoOtherAppBecomesOne reads a connection only from the columns Kagi writes: neither the id nor
// the tag of an app makes one.
func TestAConnectionRoundTripsAndNoOtherAppBecomesOne(t *testing.T) {
	const jwks = "https://kura.kumi.test/.well-known/jwks.json"
	app := domain.BuildConnectionApp(tenantID, domain.Service{Name: "kura", DisplayName: "Kura"}, jwks, []string{"mamori:decisions:write"})
	o := &object.Application{Owner: adminOwner, Name: app.Name(), ClientId: app.ClientID(), Organization: tenantID.String()}

	applyApp(o, app)

	got, ok := parseApp(tenantID, o)
	if !ok || !got.IsSameService(app) || o.KumiService != "kura" || !o.KumiConnection || !slices.Equal(o.GrantTypes, []string{"client_credentials"}) {
		t.Fatalf("app = %+v, %v, application = %+v", got, ok, o)
	}

	applyApp(o, domain.BuildM2MApp(tenantID, "kura-connection", "Kura", "s", app.Scopes))
	if got, _ = parseApp(tenantID, o); got.Kind != domain.AppKindM2M || o.KumiService != "" || o.KumiConnection {
		t.Fatalf("an M2M app of the same id is a connection: %+v", got)
	}
	o.Tags = []string{tagConnection}
	if got, ok = parseApp(tenantID, o); ok {
		t.Fatalf("the tag alone made %+v", got)
	}
}

func TestDisabledAppKeepsItsGrantsAndLosesSignin(t *testing.T) {
	app := domain.BuildM2MApp(tenantID, "payments", "Payments", "secret", []string{"kura:read"})
	app.Enabled = false
	o := &object.Application{Owner: adminOwner, Name: app.Name(), Organization: tenantID.String()}

	applyApp(o, app)

	if !o.DisableSignin || !slices.Equal(o.GrantTypes, []string{"client_credentials"}) {
		t.Fatalf("disabled = %v, grants = %v", o.DisableSignin, o.GrantTypes)
	}
}

func TestParseAppIgnoresAnotherTenantsApplication(t *testing.T) {
	other := mustParseID("1c6f3a2b-7d2e-4b8f-a011-3a7c9d4e5f60")
	o := &object.Application{Name: domain.BuildAppName(other, "payments"), Organization: other.String(), Tags: []string{tagM2M}}
	if _, ok := parseApp(tenantID, o); ok {
		t.Fatal("another tenant's app was read")
	}
}

func TestOrganizationFollowsTheTenantStatus(t *testing.T) {
	o := &object.Organization{}
	applyOrganization(o, domain.Organization{TenantID: tenantID, DisplayName: "acme", MFARequired: true, Enabled: false})
	if !o.DisableSignin || len(o.MfaItems) != 1 || o.MfaItems[0].Rule != "Required" {
		t.Fatalf("organization = %+v", o)
	}
}

func TestUserAndProviderAreReadOnlyForTheirTenant(t *testing.T) {
	userID := mustParseID("01990000-0000-7000-8000-000000000009")
	u := &object.User{
		Owner: tenantID.String(), Name: "ana", Id: userID.String(), EffectiveScopes: []string{"kura:read"}, Profiles: []string{"tenant-admin"},
		Properties: map[string]string{kumi.ScopesClaim: "kura:write"},
	}
	user, ok := parseUser(tenantID, u)
	if !ok || user.ID != userID || !slices.Equal(user.EffectiveScopes, []string{"kura:read"}) || !slices.Equal(user.Profiles, []string{"tenant-admin"}) {
		t.Fatalf("user = %+v, %v", user, ok)
	}
	if _, ok = parseUser(mustParseID("1c6f3a2b-7d2e-4b8f-a011-3a7c9d4e5f60"), u); ok {
		t.Fatal("another tenant's user was read")
	}

	provider := domain.IdentityProvider{TenantID: tenantID, Name: "okta", Type: domain.ProviderTypeOIDC, Issuer: "https://idp.test", ClientID: "c", TokenURL: "https://idp.test/token"}
	p := &object.Provider{Name: provider.ProviderKey(), ClientSecret: "kept"}
	applyProvider(p, provider)
	if p.ClientSecret != "kept" || p.IssuerUrl != "https://idp.test" || p.Type != "Custom" || p.CustomTokenUrl != "https://idp.test/token" {
		t.Fatalf("provider = %+v", p)
	}
	got, ok := parseProvider(tenantID, p)
	if !ok || got.Name != "okta" || got.ClientID != "c" || got.Type != domain.ProviderTypeOIDC {
		t.Fatalf("provider = %+v, %v", got, ok)
	}
}

func TestProviderTypesAreTheEnginesOwnProviders(t *testing.T) {
	p := &object.Provider{Name: domain.BuildProviderKey(tenantID, "corp"), CustomTokenUrl: "https://old.test/token", IssuerUrl: "https://old.test"}
	applyProvider(p, domain.IdentityProvider{TenantID: tenantID, Name: "corp", Type: domain.ProviderTypeMicrosoft, ClientID: "m", ClientSecret: "s", DirectoryID: "contoso.onmicrosoft.com"})
	if p.Type != "AzureAD" || p.Domain != "contoso.onmicrosoft.com" || p.CustomTokenUrl != "" || p.IssuerUrl != "" || p.ClientSecret != "s" {
		t.Fatalf("microsoft = %+v", p)
	}
	if got, ok := parseProvider(tenantID, p); !ok || got.Type != domain.ProviderTypeMicrosoft || got.DirectoryID != "contoso.onmicrosoft.com" {
		t.Fatalf("microsoft = %+v, %v", got, ok)
	}

	applyProvider(p, domain.IdentityProvider{TenantID: tenantID, Name: "corp", Type: domain.ProviderTypeGoogle, ClientID: "g"})
	if p.Type != "Google" || p.Domain != "" || p.ClientSecret != "s" {
		t.Fatalf("google = %+v", p)
	}
	if got, ok := parseProvider(tenantID, p); !ok || got.Type != domain.ProviderTypeGoogle {
		t.Fatalf("google = %+v, %v", got, ok)
	}

	p.Type = "GitHub"
	if _, ok := parseProvider(tenantID, p); ok {
		t.Fatal("a provider of a type Kagi does not federate was read")
	}
}

func TestAccessAndTemporaryPasswordAreColumnsOfTheUser(t *testing.T) {
	expiresAt := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	u := &object.User{Owner: tenantID.String(), Name: "ana", Id: "01990000-0000-7000-8000-000000000009", Properties: map[string]string{"kept": "x"}}
	applyAccess(u, domain.User{Profiles: []string{"viewer"}, Scopes: []string{"kura:ledgers:write"}, EffectiveScopes: []string{"kanri:tenant:read", "kura:ledgers:write"}})
	u.TemporaryPasswordExpiresAt = formatTime(expiresAt)
	if len(u.Properties) != 1 {
		t.Fatalf("properties = %v", u.Properties)
	}
	user, ok := parseUser(tenantID, u)
	if !ok || !slices.Equal(user.Profiles, []string{"viewer"}) || !slices.Equal(user.Scopes, []string{"kura:ledgers:write"}) ||
		!slices.Equal(user.EffectiveScopes, []string{"kanri:tenant:read", "kura:ledgers:write"}) || !user.TemporaryPasswordExpiresAt.Equal(expiresAt) || !user.ActivatedAt.IsZero() {
		t.Fatalf("user = %+v, %v", user, ok)
	}

	applyAccess(u, domain.User{})
	if u.Profiles == nil || u.ExtraScopes == nil || u.EffectiveScopes == nil {
		t.Fatal("an emptied grant must be written, not skipped as a nil column")
	}
}

func mustParseID(s string) ids.UUID {
	id, err := ids.Parse(s)
	if err != nil {
		panic(err)
	}
	return id
}

// TestTheTenantKeepsItsSecondFactorChoice follows ADR 32: a new organization requires the second factor, a later
// provisioning keeps what the tenant chose, and the platform tenant is always set back to required.
func TestTheTenantKeepsItsSecondFactorChoice(t *testing.T) {
	org := domain.Organization{TenantID: tenantID, MinPasswordLength: 12, MFARequired: true, Enabled: true}
	o := &object.Organization{}
	applyOrganization(o, org)
	if !o.IsMfaRequired() {
		t.Fatal("a new organization requires the second factor")
	}
	o.MfaItems = buildMfaItems(domain.MFAPolicyOptional)
	applyOrganization(o, org)
	if o.IsMfaRequired() {
		t.Fatal("the tenant's choice was overwritten")
	}
	org.MFALocked = true
	applyOrganization(o, org)
	if !o.IsMfaRequired() || len(o.MfaItems) != 1 || o.MfaItems[0].Name != "app" {
		t.Fatalf("locked = %+v", o.MfaItems)
	}
}
