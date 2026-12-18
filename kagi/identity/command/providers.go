package command

import (
	"context"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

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
	provider, err = uc.createProvider(ctx, in.Provider)
	return provider, uc.d.finish(ctx, c, err, nil)
}

func (uc *CreateIdentityProvider) createProvider(ctx context.Context, provider domain.IdentityProvider) (domain.IdentityProvider, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.IdentityProvider{}, err
	}
	if provider.ClientSecret == "" {
		return domain.IdentityProvider{}, errs.New(errs.ValidationFailed, "the request has invalid fields").
			WithFields(errs.FieldError{Field: "client_secret", Code: errs.InvalidField.Code, Message: "client_secret is required"})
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

// Execute replaces the provider; without a client secret it keeps the current one.
func (uc *ReplaceIdentityProvider) Execute(ctx context.Context, in IdentityProviderInput) (provider domain.IdentityProvider, err error) {
	ctx, span := startSpan(ctx, "replace_identity_provider")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionProviderUpdated, targetType: domain.TargetIdentityProvider, targetID: in.Provider.Name}
	current, err := findProvider(ctx, uc.d, in.Provider.Name)
	if err == nil {
		provider = in.Provider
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

func (uc *DeleteIdentityProvider) Execute(ctx context.Context, in DeleteIdentityProviderInput) (err error) {
	ctx, span := startSpan(ctx, "delete_identity_provider")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionProviderDeleted, targetType: domain.TargetIdentityProvider, targetID: in.Name}
	provider, err := findProvider(ctx, uc.d, in.Name)
	if err == nil {
		err = attachProvider(ctx, uc.d, provider, false)
	}
	if err == nil {
		err = uc.d.Directory.DeleteIdentityProvider(ctx, provider.TenantID, provider.Name)
	}
	return uc.d.finish(ctx, c, err, nil)
}

func findProvider(ctx context.Context, d Deps, name string) (domain.IdentityProvider, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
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
