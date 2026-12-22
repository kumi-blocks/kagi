package command

import (
	"context"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type IdentityProviderInput struct {
	Actor    domain.Actor
	Provider domain.IdentityProvider
}

type CreateIdentityProvider struct{ d Deps }

func NewCreateIdentityProvider(d Deps) *CreateIdentityProvider { return &CreateIdentityProvider{d: d} }

// Execute adds the provider and attaches it to the tenant's console, where its users sign in and sign up.
func (uc *CreateIdentityProvider) Execute(ctx context.Context, in IdentityProviderInput) (provider domain.IdentityProvider, err error) {
	ctx, span := startSpan(ctx, "create_identity_provider")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionProviderCreated, targetType: domain.TargetIdentityProvider, targetID: in.Provider.Name}
	provider, err = uc.createProvider(ctx, in)
	return provider, uc.d.finish(ctx, c, err, nil)
}

func (uc *CreateIdentityProvider) createProvider(ctx context.Context, in IdentityProviderInput) (domain.IdentityProvider, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.IdentityProvider{}, err
	}
	if err = uc.d.checkSignInChange(ctx, tenantID, in.Actor); err != nil {
		return domain.IdentityProvider{}, err
	}
	provider, err := discoverEndpoints(ctx, uc.d, in.Provider, true)
	if err != nil {
		return domain.IdentityProvider{}, err
	}
	provider.TenantID = tenantID
	provider.CreatedAt = uc.d.Clock.Now()
	if err = uc.d.Directory.AddIdentityProvider(ctx, provider); err != nil {
		return domain.IdentityProvider{}, err
	}
	if err = attachProvider(ctx, uc.d, provider, true); err != nil {
		return domain.IdentityProvider{}, err
	}
	provider.ClientSecret = ""
	return provider, nil
}

type ReplaceIdentityProvider struct{ d Deps }

func NewReplaceIdentityProvider(d Deps) *ReplaceIdentityProvider {
	return &ReplaceIdentityProvider{d: d}
}

// Execute replaces the provider, of the same type or another; without a client secret it keeps the current one.
func (uc *ReplaceIdentityProvider) Execute(ctx context.Context, in IdentityProviderInput) (provider domain.IdentityProvider, err error) {
	ctx, span := startSpan(ctx, "replace_identity_provider")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionProviderUpdated, targetType: domain.TargetIdentityProvider, targetID: in.Provider.Name}
	current, err := findProviderForChange(ctx, uc.d, in.Actor, in.Provider.Name)
	if err == nil {
		provider, err = discoverEndpoints(ctx, uc.d, in.Provider, false)
	}
	if err == nil {
		provider.TenantID, provider.CreatedAt = current.TenantID, current.CreatedAt
		err = uc.d.Directory.UpdateIdentityProvider(ctx, provider)
		provider.ClientSecret = ""
	}
	return provider, uc.d.finish(ctx, c, err, nil)
}

type DeleteIdentityProviderInput struct {
	Actor domain.Actor
	Name  string
}

type DeleteIdentityProvider struct{ d Deps }

func NewDeleteIdentityProvider(d Deps) *DeleteIdentityProvider {
	return &DeleteIdentityProvider{d: d}
}

// Execute detaches the provider from the console, deletes it and, with it, the links of the tenant's people to its
// accounts (ADR 34 point 2).
func (uc *DeleteIdentityProvider) Execute(ctx context.Context, in DeleteIdentityProviderInput) (err error) {
	ctx, span := startSpan(ctx, "delete_identity_provider")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionProviderDeleted, targetType: domain.TargetIdentityProvider, targetID: in.Name}
	provider, err := findProviderForChange(ctx, uc.d, in.Actor, in.Name)
	if err == nil {
		err = attachProvider(ctx, uc.d, provider, false)
	}
	if err == nil {
		err = uc.d.Directory.DeleteIdentityProvider(ctx, provider.TenantID, provider.Name)
	}
	if err == nil {
		err = uc.relaxSSOPolicy(ctx, provider.TenantID, &c)
	}
	return uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		if uc.d.FederatedIdentities == nil {
			return nil
		}
		_, err := uc.d.FederatedIdentities.DeleteProviderFederatedIdentities(ctx, in.Name)
		return err
	})
}

// discoverEndpoints checks the fields of the provider's type and, for an oidc provider, takes the endpoints of the
// issuer's discovery document: the admin gives the issuer, never the endpoints.
func discoverEndpoints(ctx context.Context, d Deps, provider domain.IdentityProvider, secretRequired bool) (domain.IdentityProvider, error) {
	if err := provider.CheckFields(secretRequired); err != nil {
		return domain.IdentityProvider{}, err
	}
	provider.AuthorizationURL, provider.TokenURL, provider.UserinfoURL = "", "", ""
	if provider.Type != domain.ProviderTypeOIDC {
		return provider, nil
	}
	endpoints, err := d.Discovery.Discover(ctx, provider.Issuer)
	if err != nil {
		return domain.IdentityProvider{}, err
	}
	provider.AuthorizationURL, provider.TokenURL, provider.UserinfoURL = endpoints.AuthorizationURL, endpoints.TokenURL, endpoints.UserinfoURL
	return provider, nil
}

// findProviderForChange answers the provider to a caller who may change how the tenant signs in.
func findProviderForChange(ctx context.Context, d Deps, actor domain.Actor, name string) (domain.IdentityProvider, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.IdentityProvider{}, err
	}
	if err = d.checkSignInChange(ctx, tenantID, actor); err != nil {
		return domain.IdentityProvider{}, err
	}
	return d.Directory.FindIdentityProvider(ctx, tenantID, name)
}

// attachProvider adds the provider to, or removes it from, the console's sign-in options.
func attachProvider(ctx context.Context, d Deps, provider domain.IdentityProvider, attach bool) error {
	console, err := d.Directory.FindApp(ctx, provider.TenantID, domain.ConsoleAppID)
	if err != nil {
		return err
	}
	has := slices.Contains(console.Providers, provider.Name)
	switch {
	case attach && !has:
		console.Providers = append(console.Providers, provider.Name)
	case !attach && has:
		console.Providers = slices.DeleteFunc(console.Providers, func(p string) bool { return p == provider.Name })
	default:
		return nil
	}
	return d.Directory.UpdateApp(ctx, console)
}

// relaxSSOPolicy turns a required SSO policy back to optional when the console has no provider left (ADR 34 point 4):
// the people without the emergency mark then need a new password, by recovery or a temporary one.
func (uc *DeleteIdentityProvider) relaxSSOPolicy(ctx context.Context, tenantID ids.UUID, c *change) error {
	required, err := uc.d.readSSORequired(ctx, tenantID)
	if err != nil || !required {
		return err
	}
	_, left, err := uc.d.findConsoleProvider(ctx, tenantID)
	if err != nil || left {
		return err
	}
	c.details = map[string]any{"sso_policy": string(domain.SSOPolicyOptional)}
	return uc.d.Directory.SaveSSOPolicy(ctx, tenantID, domain.SSOPolicyOptional)
}
