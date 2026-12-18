package directory

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

func (d *Directory) FindIdentityProvider(_ context.Context, tenantID ids.UUID, name string) (domain.IdentityProvider, error) {
	provider, err := object.GetProvider(buildID(domain.BuildProviderKey(tenantID, name)))
	if err != nil {
		return domain.IdentityProvider{}, err
	}
	if provider != nil {
		if parsed, ok := parseProvider(tenantID, provider); ok {
			return parsed, nil
		}
	}
	return domain.IdentityProvider{}, errs.Newf(errs.NotFound, "identity provider %s not found", name)
}

// ListIdentityProviders reads the providers of every tenant, which share the admin owner, and keeps the tenant's.
func (d *Directory) ListIdentityProviders(_ context.Context, tenantID ids.UUID) ([]domain.IdentityProvider, error) {
	list, err := object.GetProviders(adminOwner)
	if err != nil {
		return nil, err
	}
	providers := make([]domain.IdentityProvider, 0, len(list))
	for _, p := range list {
		if parsed, ok := parseProvider(tenantID, p); ok {
			providers = append(providers, parsed)
		}
	}
	return providers, nil
}

func (d *Directory) AddIdentityProvider(_ context.Context, provider domain.IdentityProvider) error {
	existing, err := object.GetProvider(buildID(provider.ProviderKey()))
	if err != nil {
		return err
	}
	if existing != nil {
		return errs.Newf(errs.Conflict, "identity provider %s already exists", provider.Name)
	}
	created := &object.Provider{Owner: adminOwner, Name: provider.ProviderKey(), CreatedTime: formatTime(provider.CreatedAt), Category: "OAuth"}
	applyProvider(created, provider)
	_, err = object.AddProvider(created)
	return err
}

// UpdateIdentityProvider keeps the stored client secret when the provider has none.
func (d *Directory) UpdateIdentityProvider(_ context.Context, provider domain.IdentityProvider) error {
	existing, err := object.GetProvider(buildID(provider.ProviderKey()))
	if err != nil {
		return err
	}
	if existing == nil {
		return errs.Newf(errs.NotFound, "identity provider %s not found", provider.Name)
	}
	applyProvider(existing, provider)
	_, err = object.UpdateProvider(existing.GetId(), existing)
	return err
}

func (d *Directory) DeleteIdentityProvider(_ context.Context, tenantID ids.UUID, name string) error {
	existing, err := object.GetProvider(buildID(domain.BuildProviderKey(tenantID, name)))
	if err != nil {
		return err
	}
	if existing == nil {
		return errs.Newf(errs.NotFound, "identity provider %s not found", name)
	}
	_, err = object.DeleteProvider(existing)
	return err
}

// providerTypes are the engine's own providers of each type: Custom with the endpoints of the issuer's discovery,
// Google, and AzureAD, whose Domain is the customer's directory ("common" when empty).
var providerTypes = map[domain.IdentityProviderType]string{
	domain.ProviderTypeOIDC: "Custom", domain.ProviderTypeGoogle: "Google", domain.ProviderTypeMicrosoft: "AzureAD",
}

func applyProvider(o *object.Provider, p domain.IdentityProvider) {
	o.Type = providerTypes[p.Type]
	o.DisplayName = p.DisplayName
	o.ClientId = p.ClientID
	o.IssuerUrl, o.ProviderUrl, o.Domain = "", "", ""
	o.CustomAuthUrl, o.CustomTokenUrl, o.CustomUserInfoUrl, o.Scopes, o.UserMapping = "", "", "", "", nil
	switch p.Type {
	case domain.ProviderTypeOIDC:
		o.IssuerUrl, o.ProviderUrl = p.Issuer, p.Issuer
		o.CustomAuthUrl, o.CustomTokenUrl, o.CustomUserInfoUrl = p.AuthorizationURL, p.TokenURL, p.UserinfoURL
		o.Scopes = "openid profile email"
		o.UserMapping = map[string]string{"id": "sub", "username": "preferred_username", "displayName": "name", "email": "email", "avatarUrl": "picture"}
	case domain.ProviderTypeMicrosoft:
		o.Domain = p.DirectoryID
	}
	if p.ClientSecret != "" {
		o.ClientSecret = p.ClientSecret
	}
}

func readProviderType(o *object.Provider) (domain.IdentityProviderType, bool) {
	for t, engineType := range providerTypes {
		if engineType == o.Type {
			return t, true
		}
	}
	return "", false
}

func parseProvider(tenantID ids.UUID, o *object.Provider) (domain.IdentityProvider, bool) {
	name, ok := domain.ReadProviderName(tenantID, o.Name)
	if !ok {
		return domain.IdentityProvider{}, false
	}
	providerType, ok := readProviderType(o)
	if !ok {
		return domain.IdentityProvider{}, false
	}
	return domain.IdentityProvider{
		TenantID:         tenantID,
		Name:             name,
		Type:             providerType,
		DisplayName:      o.DisplayName,
		Issuer:           o.IssuerUrl,
		ClientID:         o.ClientId,
		DirectoryID:      o.Domain,
		AuthorizationURL: o.CustomAuthUrl,
		TokenURL:         o.CustomTokenUrl,
		UserinfoURL:      o.CustomUserInfoUrl,
		CreatedAt:        parseTime(o.CreatedTime),
	}, true
}
