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
	created := &object.Provider{
		Owner: adminOwner, Name: provider.ProviderKey(), CreatedTime: formatTime(provider.CreatedAt),
		Category: "OAuth", Type: "Custom", Scopes: "openid profile email",
		UserMapping: map[string]string{"id": "sub", "username": "preferred_username", "displayName": "name", "email": "email", "avatarUrl": "picture"},
	}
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

func applyProvider(o *object.Provider, p domain.IdentityProvider) {
	o.DisplayName = p.DisplayName
	o.IssuerUrl = p.Issuer
	o.ProviderUrl = p.Issuer
	o.ClientId = p.ClientID
	o.CustomAuthUrl = p.AuthorizationURL
	o.CustomTokenUrl = p.TokenURL
	o.CustomUserInfoUrl = p.UserinfoURL
	if p.ClientSecret != "" {
		o.ClientSecret = p.ClientSecret
	}
}

func parseProvider(tenantID ids.UUID, o *object.Provider) (domain.IdentityProvider, bool) {
	name, ok := domain.ReadProviderName(tenantID, o.Name)
	if !ok {
		return domain.IdentityProvider{}, false
	}
	return domain.IdentityProvider{
		TenantID:         tenantID,
		Name:             name,
		DisplayName:      o.DisplayName,
		Issuer:           o.IssuerUrl,
		ClientID:         o.ClientId,
		AuthorizationURL: o.CustomAuthUrl,
		TokenURL:         o.CustomTokenUrl,
		UserinfoURL:      o.CustomUserInfoUrl,
		CreatedAt:        parseTime(o.CreatedTime),
	}, true
}
