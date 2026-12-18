package casdoor

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

// tagM2M marks the M2M apps Kagi manages. The console carries no tag: Casdoor lets only users whose tag is in
// the application's tags sign in to it.
const (
	tagM2M        = "kumi:m2m"
	tenantClaim   = "tid"
	nameClaim     = "name"
	staticValue   = "Static Value"
	existingField = "Existing Field"
	refreshHours  = 8
	privateKeyJWT = "private_key_jwt"
)

func (a *Admin) FindApp(_ context.Context, tenantID ids.UUID, appID string) (domain.App, error) {
	app, err := object.GetApplication(buildID(domain.BuildAppName(tenantID, appID)))
	if err != nil {
		return domain.App{}, err
	}
	if app != nil {
		if parsed, ok := parseApp(tenantID, app); ok {
			return parsed, nil
		}
	}
	return domain.App{}, errs.Newf(errs.NotFound, "app %s not found", appID)
}

func (a *Admin) ListApps(_ context.Context, tenantID ids.UUID) ([]domain.App, error) {
	list, err := object.GetOrganizationApplications(adminOwner, tenantID.String())
	if err != nil {
		return nil, err
	}
	apps := make([]domain.App, 0, len(list))
	for _, app := range list {
		if parsed, ok := parseApp(tenantID, app); ok {
			apps = append(apps, parsed)
		}
	}
	return apps, nil
}

func (a *Admin) AddApp(_ context.Context, app domain.App) error {
	existing, err := object.GetApplication(buildID(app.Name()))
	if err != nil {
		return err
	}
	if existing != nil {
		return errs.Newf(errs.Conflict, "app %s already exists", app.AppID)
	}
	created := &object.Application{
		Owner:              adminOwner,
		Name:               app.Name(),
		CreatedTime:        formatTime(app.CreatedAt),
		Organization:       app.TenantID.String(),
		ClientId:           app.ClientID(),
		ClientSecret:       app.ClientSecret,
		Cert:               a.certName,
		TokenFormat:        "JWT-Custom",
		TokenSigningMethod: "ES256",
		ExpireInHours:      kumi.MaxAccessTokenHours,
	}
	if app.Kind == domain.AppKindConsole {
		created.RefreshExpireInHours = refreshHours
		created.EnablePassword = true
		created.EnableSignUp = true
		created.DisableSelfSignup = true
		created.EnableAutoSignin = true
		created.TokenFields = []string{"Properties." + kumi.ScopesClaim}
		created.SigninMethods = []*object.SigninMethod{{Name: "Password", DisplayName: "Password", Rule: "All"}}
	}
	applyApp(created, app)
	object.SetKumiPasswordRecovery(created, false)
	_, err = object.AddApplication(created, lang)
	return err
}

func (a *Admin) UpdateApp(_ context.Context, app domain.App) error {
	existing, err := object.GetApplication(buildID(app.Name()))
	if err != nil {
		return err
	}
	if existing == nil {
		return errs.Newf(errs.NotFound, "app %s not found", app.AppID)
	}
	applyApp(existing, app)
	if app.ClientSecret != "" {
		existing.ClientSecret = app.ClientSecret
	}
	_, err = object.UpdateApplication(existing.GetId(), existing, true, lang, nil)
	return err
}

func (a *Admin) DeleteApp(_ context.Context, tenantID ids.UUID, appID string) error {
	existing, err := object.GetApplication(buildID(domain.BuildAppName(tenantID, appID)))
	if err != nil {
		return err
	}
	if existing == nil || existing.Organization != tenantID.String() {
		return errs.Newf(errs.NotFound, "app %s not found", appID)
	}
	_, err = object.DeleteApplication(existing)
	return err
}

// applyApp writes Kagi's fields. A disabled app keeps its grants: the fork refuses tokens for an application or
// an organization with sign-in disabled in every grant.
func applyApp(o *object.Application, app domain.App) {
	tags := []string{tagM2M}
	grants := []string{"client_credentials"}
	if app.Kind == domain.AppKindConsole {
		tags, grants = []string{}, []string{"authorization_code", "refresh_token"}
		o.RedirectUris = orEmpty(app.RedirectURIs)
		o.FailedSigninLimit = app.Lockout.MaxFailedSignins
		o.FailedSigninFrozenTime = int(app.Lockout.Duration.Minutes())
		o.Providers = append(buildProviderItems(app.TenantID, app.Providers), listMessagingItems(o.Providers)...)
		if app.ClientJWKSURI != "" {
			applyClientKeys(o, app.ClientJWKSURI)
		}
	}
	o.DisplayName = app.DisplayName
	o.Tags = tags
	o.GrantTypes = grants
	o.DisableSignin = !app.Enabled
	attributes := []*object.JwtItem{{Name: tenantClaim, Category: staticValue, Value: app.TenantID.String(), Type: "String"}}
	if app.EmitsName {
		attributes = append(attributes, &object.JwtItem{Name: nameClaim, Category: existingField, Value: "DisplayName", Type: "String"})
	}
	if app.Kind == domain.AppKindM2M {
		scopes := make([]*object.ScopeItem, 0, len(app.Scopes))
		for _, s := range app.Scopes {
			scopes = append(scopes, &object.ScopeItem{Name: s, DisplayName: s, Description: s})
		}
		o.Scopes = scopes
		attributes = append(attributes, &object.JwtItem{Name: kumi.ScopesClaim, Category: staticValue, Value: strings.Join(app.Scopes, " "), Type: "String"})
		if app.DisplayName != "" {
			attributes = append(attributes, &object.JwtItem{Name: nameClaim, Category: staticValue, Value: app.DisplayName, Type: "String"})
		}
	}
	o.TokenAttributes = attributes
}

// applyClientKeys trusts the keys at jwksURI for the client's private_key_jwt assertion, whose issuer and subject are
// the client id, as the fork's dynamic registration does; the other federated credentials stay.
func applyClientKeys(o *object.Application, jwksURI string) {
	credentials := []*object.FederatedCredential{}
	for _, c := range o.FederatedCredentials {
		if c != nil && c.Issuer != o.ClientId {
			credentials = append(credentials, c)
		}
	}
	o.FederatedCredentials = append(credentials, &object.FederatedCredential{Issuer: o.ClientId, Subject: o.ClientId, JwksUri: jwksURI})
	o.TokenEndpointAuthMethod = privateKeyJWT
}

func readClientJWKSURI(o *object.Application) string {
	if o.TokenEndpointAuthMethod != privateKeyJWT {
		return ""
	}
	for _, c := range o.FederatedCredentials {
		if c != nil && c.Issuer == o.ClientId && c.Subject == o.ClientId {
			return c.JwksUri
		}
	}
	return ""
}

func listMessagingItems(items []*object.ProviderItem) []*object.ProviderItem {
	var kept []*object.ProviderItem
	for _, item := range items {
		if kumi.IsMessagingProviderName(item.Name) {
			kept = append(kept, item)
		}
	}
	return kept
}

func buildProviderItems(tenantID ids.UUID, names []string) []*object.ProviderItem {
	items := make([]*object.ProviderItem, 0, len(names))
	for _, name := range names {
		items = append(items, &object.ProviderItem{
			Owner: adminOwner, Name: domain.BuildProviderKey(tenantID, name), CanSignUp: true, CanSignIn: true, Rule: "None",
		})
	}
	return items
}

// parseApp answers false for an application that is not one of the tenant's Kagi apps.
func parseApp(tenantID ids.UUID, o *object.Application) (domain.App, bool) {
	appID, ok := domain.ReadAppID(tenantID, o.Name)
	if !ok || o.Organization != tenantID.String() {
		return domain.App{}, false
	}
	app := domain.App{TenantID: tenantID, AppID: appID, DisplayName: o.DisplayName, Enabled: !o.DisableSignin}
	switch {
	case appID == domain.ConsoleAppID:
		app.Kind = domain.AppKindConsole
	case slices.Contains(o.Tags, tagM2M):
		app.Kind = domain.AppKindM2M
	default:
		return domain.App{}, false
	}
	app.RedirectURIs = o.RedirectUris
	for _, item := range o.Providers {
		if name, ok := domain.ReadProviderName(tenantID, item.Name); ok {
			app.Providers = append(app.Providers, name)
		}
	}
	for _, attr := range o.TokenAttributes {
		switch {
		case attr.Name == kumi.ScopesClaim:
			app.Scopes = domain.NormalizeScopes(strings.Fields(attr.Value))
		case attr.Name == nameClaim && attr.Category == existingField:
			app.EmitsName = true
		}
	}
	if app.Kind == domain.AppKindConsole {
		app.ClientJWKSURI = readClientJWKSURI(o)
	}
	app.Lockout.MaxFailedSignins = o.FailedSigninLimit
	app.Lockout.Duration = time.Duration(o.FailedSigninFrozenTime) * time.Minute
	app.CreatedAt = parseTime(o.CreatedTime)
	return app, true
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
