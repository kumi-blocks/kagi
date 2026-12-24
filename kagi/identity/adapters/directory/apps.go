package directory

import (
	"context"
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

// tagM2M, tagService and tagConnection mark the M2M apps, the apps of the services and the connections Kagi manages. The console carries no tag: the
// engine lets only users whose tag is in the application's tags sign in to it.
const (
	tagM2M        = "kumi:m2m"
	tagService    = "kumi:service"
	tagConnection = "kumi:connection"
	nameClaim     = "name"
	staticValue   = "Static Value"
	existingField = "Existing Field"
	refreshHours  = 8
	// keepClientSecret makes the engine leave the stored secret, which a rotation may change at the same time.
	keepClientSecret = "***"
)

func (d *Directory) FindApp(_ context.Context, tenantID ids.UUID, appID string) (domain.App, error) {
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

func (d *Directory) ListApps(_ context.Context, tenantID ids.UUID) ([]domain.App, error) {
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

func (d *Directory) AddApp(_ context.Context, app domain.App) error {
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
		Cert:               d.certName,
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
		created.SigninMethods = []*object.SigninMethod{{Name: "Password", DisplayName: "Password", Rule: "All"}}
	}
	applyApp(created, app)
	object.SetKumiPasswordRecovery(created, false)
	_, err = object.AddApplication(created, lang)
	return err
}

func (d *Directory) UpdateApp(_ context.Context, app domain.App) error {
	existing, err := object.GetApplication(buildID(app.Name()))
	if err != nil {
		return err
	}
	if existing == nil {
		return errs.Newf(errs.NotFound, "app %s not found", app.AppID)
	}
	applyApp(existing, app)
	existing.ClientSecret = keepClientSecret
	if app.ClientSecret != "" {
		existing.ClientSecret = app.ClientSecret
	}
	_, err = object.UpdateApplication(existing.GetId(), existing, true, lang, nil)
	return err
}

func (d *Directory) DeleteApp(_ context.Context, tenantID ids.UUID, appID string) error {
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

func (d *Directory) RotateAppSecret(_ context.Context, app domain.App, secret string, previousUntil time.Time) error {
	found, err := object.RotateApplicationSecret(buildID(app.Name()), secret, previousUntil)
	return checkAppFound(app, found, err)
}

func (d *Directory) EndPreviousAppSecret(_ context.Context, app domain.App) error {
	found, err := object.EndPreviousApplicationSecret(buildID(app.Name()))
	return checkAppFound(app, found, err)
}

func checkAppFound(app domain.App, found bool, err error) error {
	if err == nil && !found {
		return errs.Newf(errs.NotFound, "app %s not found", app.AppID)
	}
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
			object.SetPrivateKeyJwtCredential(o, app.ClientJWKSURI)
		}
	}
	o.KumiService, o.KumiConnection = "", false
	switch app.Kind {
	case domain.AppKindService:
		tags = []string{tagService}
		o.KumiService = app.Service
		object.SetPrivateKeyJwtCredential(o, app.ClientJWKSURI)
	case domain.AppKindConnection:
		tags = []string{tagConnection}
		o.KumiService, o.KumiConnection = app.Service, true
		object.SetPrivateKeyJwtCredential(o, app.ClientJWKSURI)
	}
	o.DisplayName = app.DisplayName
	o.Tags = tags
	o.GrantTypes = grants
	o.DisableSignin = !app.Enabled
	attributes := []*object.JwtItem{}
	if app.EmitsName {
		attributes = append(attributes, &object.JwtItem{Name: nameClaim, Category: existingField, Value: "DisplayName", Type: "String"})
	}
	if app.Kind != domain.AppKindConsole {
		scopes := make([]*object.ScopeItem, 0, len(app.Scopes))
		for _, s := range app.Scopes {
			scopes = append(scopes, &object.ScopeItem{Name: s, DisplayName: s, Description: s})
		}
		o.Scopes = scopes
		if app.DisplayName != "" {
			attributes = append(attributes, &object.JwtItem{Name: nameClaim, Category: staticValue, Value: app.DisplayName, Type: "String"})
		}
	}
	o.TokenAttributes = attributes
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
	if app.Kind, app.Service, ok = readAppKind(appID, o); !ok {
		return domain.App{}, false
	}
	app.RedirectURIs = o.RedirectUris
	for _, item := range o.Providers {
		if name, ok := domain.ReadProviderName(tenantID, item.Name); ok {
			app.Providers = append(app.Providers, name)
		}
	}
	if app.Kind != domain.AppKindConsole {
		names := make([]string, 0, len(o.Scopes))
		for _, s := range o.Scopes {
			names = append(names, s.Name)
		}
		app.Scopes = domain.NormalizeScopes(names)
	}
	app.EmitsName = slices.ContainsFunc(o.TokenAttributes, func(attr *object.JwtItem) bool {
		return attr.Name == nameClaim && attr.Category == existingField
	})
	if app.Kind != domain.AppKindM2M {
		app.ClientJWKSURI = object.GetPrivateKeyJwtJwksUri(o)
	}
	app.Lockout.MaxFailedSignins = o.FailedSigninLimit
	app.Lockout.Duration = time.Duration(o.FailedSigninFrozenTime) * time.Minute
	app.CreatedAt = parseTime(o.CreatedTime)
	app.PreviousSecretExpiresAt = o.ReadPreviousSecretExpiry()
	return app, true
}

// readAppKind answers the kind and, of a connection or a service, the service it is of.
func readAppKind(appID string, o *object.Application) (domain.AppKind, string, bool) {
	switch {
	case appID == domain.ConsoleAppID:
		return domain.AppKindConsole, "", true
	case o.KumiConnection && o.KumiService != "" && appID == domain.BuildConnectionAppID(o.KumiService):
		return domain.AppKindConnection, o.KumiService, true
	case !o.KumiConnection && o.KumiService != "" && o.KumiService == appID:
		return domain.AppKindService, o.KumiService, true
	case slices.Contains(o.Tags, tagM2M):
		return domain.AppKindM2M, "", true
	}
	return "", "", false
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
