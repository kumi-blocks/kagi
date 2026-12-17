package contract

import (
	"slices"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
	"github.com/kumi-blocks/kagi/kagi/platform/contractkit"

	identityrest "github.com/kumi-blocks/kagi/kagi/api/gen/go/identity/v1/rest"
)

func ToAccessRevoked(r domain.Revocation) identityrest.AccessRevoked {
	return identityrest.AccessRevoked{
		TenantId:  contractkit.ToID(r.TenantID),
		Subject:   contractkit.ToOptional(r.Subject),
		ClientId:  contractkit.ToOptional(r.ClientID),
		NotBefore: r.NotBefore.UTC(),
	}
}

func ToKeyRotated(r domain.KeyRotation) identityrest.KeyRotated {
	return identityrest.KeyRotated{
		TenantId:    contractkit.ToID(r.TenantID),
		Kid:         r.KID,
		PreviousKid: r.PreviousKID,
		ActivatesAt: r.ActivatesAt.UTC(),
	}
}

func ToUser(v query.UserView) identityrest.User {
	federated := v.Federated
	return identityrest.User{
		UserId:          contractkit.ToID(v.ID),
		Username:        v.Username,
		DisplayName:     contractkit.ToOptional(v.DisplayName),
		Email:           contractkit.ToOptional(v.Email),
		Enabled:         v.Enabled,
		Locked:          v.Locked,
		MfaEnrolled:     v.MFAEnrolled,
		Federated:       &federated,
		Profiles:        orEmpty(v.Profiles),
		Scopes:          orEmpty(v.Scopes),
		EffectiveScopes: orEmpty(v.EffectiveScopes),
		CreatedAt:       contractkit.ToTimestamp(v.CreatedAt),
	}
}

func ToApp(app domain.App, catalog *domain.Catalog) identityrest.App {
	return identityrest.App{
		AppId:     app.AppID,
		Name:      app.DisplayName,
		ClientId:  app.ClientID(),
		Scopes:    orEmpty(app.Scopes),
		Audiences: orEmpty(catalog.ListAudiences(app.Scopes)),
		CreatedAt: contractkit.ToTimestamp(app.CreatedAt),
	}
}

func ToAppWithSecret(app domain.App, catalog *domain.Catalog) identityrest.AppWithSecret {
	a := ToApp(app, catalog)
	return identityrest.AppWithSecret{
		AppId: a.AppId, Name: a.Name, ClientId: a.ClientId, Scopes: a.Scopes, Audiences: a.Audiences, CreatedAt: a.CreatedAt,
		ClientSecret: app.ClientSecret,
	}
}

func ToIdentityProvider(p domain.IdentityProvider) identityrest.IdentityProvider {
	return identityrest.IdentityProvider{
		Name:             p.Name,
		DisplayName:      contractkit.ToOptional(p.DisplayName),
		Issuer:           p.Issuer,
		ClientId:         p.ClientID,
		AuthorizationUrl: p.AuthorizationURL,
		TokenUrl:         p.TokenURL,
		UserinfoUrl:      p.UserinfoURL,
		CreatedAt:        contractkit.ToTimestamp(p.CreatedAt),
	}
}

func FromIdentityProvider(req identityrest.IdentityProviderRequest) domain.IdentityProvider {
	return domain.IdentityProvider{
		Name:             req.Name,
		DisplayName:      contractkit.FromOptional(req.DisplayName),
		Issuer:           req.Issuer,
		ClientID:         req.ClientId,
		ClientSecret:     contractkit.FromOptional(req.ClientSecret),
		AuthorizationURL: req.AuthorizationUrl,
		TokenURL:         req.TokenUrl,
		UserinfoURL:      req.UserinfoUrl,
	}
}

func ToAuditEntry(e domain.AuditEntry) identityrest.AuditEntry {
	out := identityrest.AuditEntry{
		Id:        contractkit.ToID(e.ID),
		Action:    e.Action,
		Result:    identityrest.AuditEntryResult(e.Result),
		ErrorCode: contractkit.ToOptional(e.ErrorCode),
		CreatedAt: contractkit.ToTimestamp(e.CreatedAt),
	}
	out.Actor.Subject, out.Actor.ClientId = e.Actor.Subject, contractkit.ToOptional(e.Actor.ClientID)
	out.Target.Type, out.Target.Id = identityrest.AuditEntryTargetType(e.TargetType), e.TargetID
	out.Origin.Channel, out.Origin.Ip = identityrest.AuditEntryOriginChannel(e.Actor.Channel), contractkit.ToOptional(e.Actor.IP)
	return out
}

func ToScopeCatalog(c *domain.Catalog) identityrest.ScopeCatalog {
	var out identityrest.ScopeCatalog
	for _, m := range c.ListModules() {
		module := struct {
			Block  string `json:"block"`
			Module string `json:"module"`
			Scopes []struct {
				Description string             `json:"description"`
				Name        identityrest.Scope `json:"name"`
			} `json:"scopes"`
		}{Block: m.Block, Module: m.Name}
		for _, s := range m.Scopes {
			module.Scopes = append(module.Scopes, struct {
				Description string             `json:"description"`
				Name        identityrest.Scope `json:"name"`
			}{Description: s.Description, Name: s.Name})
		}
		out.Modules = append(out.Modules, module)
	}
	for _, p := range c.ListProfiles() {
		out.Profiles = append(out.Profiles, struct {
			Description string                   `json:"description"`
			Name        identityrest.ProfileName `json:"name"`
			Scopes      []identityrest.Scope     `json:"scopes"`
		}{Description: p.Description, Name: p.Name, Scopes: orEmpty(p.Scopes)})
	}
	return out
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return slices.Clone(values)
}
