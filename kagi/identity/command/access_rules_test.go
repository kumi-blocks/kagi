package command_test

import (
	"context"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

// seedAdmin is a person of the tenant with every scope of the tenant-admin.
func seedAdmin(env identitytest.Env, tenantID ids.UUID) domain.Actor {
	id := ids.NewV7()
	effective := env.Deps.Catalog.ComputeEffectiveScopes([]string{domain.ProfileTenantAdmin}, nil, false)
	env.Directory.Users[id] = domain.User{ID: id, TenantID: tenantID, Username: "admin-" + id.String(), Enabled: true, Profiles: []string{domain.ProfileTenantAdmin}, EffectiveScopes: effective}
	return domain.Actor{Subject: id.String(), ClientID: "tid.console", TenantID: tenantID, Caller: auth.CallerPerson, Channel: domain.ChannelAPI, MFA: true}
}

func TestAnAppDoesNotGetAScopeThatTakesOnlyPeople(t *testing.T) {
	env := newEnv()
	create := command.NewCreateApp(env.Deps)
	for _, scope := range []string{"kagi:idps:write", "kagi:messaging:write", "kagi:users:mfa"} {
		if _, err := create.Execute(tenantCtx(), command.CreateAppInput{Actor: admin, Name: "erp", Scopes: []string{scope}}); !errs.HasCode(err, domain.ErrScopeCallerRefused) {
			t.Errorf("%s = %v", scope, err)
		}
	}
	for _, scope := range []string{"kagi:tenants:apply", "kagi:tenants:invite"} {
		if _, err := create.Execute(platformCtx(), command.CreateAppInput{Actor: operator, Name: "erp", Scopes: []string{scope}}); !errs.HasCode(err, domain.ErrScopeCallerRefused) {
			t.Errorf("%s in the platform = %v", scope, err)
		}
	}
	if len(env.Directory.Apps) != 0 {
		t.Fatalf("apps = %v", env.Directory.Apps)
	}
}

func TestAnAppGrantsOnlyWhatItHolds(t *testing.T) {
	env := newEnv()
	held := domain.BuildM2MApp(identitytest.TenantID, "erp", "ERP", "s", []string{"kagi:users:write", "kura:ledgers:read", "kagi:idps:write"})
	env.Directory.Apps[held.Name()] = held
	app := domain.Actor{Subject: held.ClientID(), ClientID: held.ClientID(), TenantID: identitytest.TenantID, Caller: auth.CallerApp, Channel: domain.ChannelAPI}
	create := func(username, scope string) error {
		_, err := command.NewCreateUser(env.Deps).Execute(tenantCtx(), command.CreateUserInput{
			Actor: app, Username: username, Password: "correct horse battery", Scopes: []string{scope},
		})
		return err
	}
	if err := create("ana", "kura:ledgers:read"); err != nil {
		t.Fatal(err)
	}
	if err := create("bia", "kura:holds:write"); !errs.HasCode(err, domain.ErrScopeNotHeld) {
		t.Fatalf("a scope it lacks = %v", err)
	}
	if err := create("bia", "kagi:idps:write"); !errs.HasCode(err, domain.ErrScopeNotHeld) {
		t.Fatalf("a stored scope that takes only people = %v", err)
	}
}

// TestChangingHowAPersonSignsInTakesTheirScopes follows the rule 9 of ADR 42.
func TestChangingHowAPersonSignsInTakesTheirScopes(t *testing.T) {
	env := newEnv()
	support := seedSupport(env)
	target := createUser(t, env)
	env.Links.Links = append(env.Links.Links, domain.FederatedIdentity{TenantID: identitytest.TenantID, UserID: target.ID, ProviderName: "okta"})
	changes := map[string]func(actor domain.Actor) error{
		"mfa reset": func(actor domain.Actor) error {
			_, err := command.NewResetUserMFA(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: actor, UserID: target.ID})
			return err
		},
		"enable": func(actor domain.Actor) error {
			_, err := command.NewEnableUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: actor, UserID: target.ID})
			return err
		},
		"emergency access": func(actor domain.Actor) error {
			_, err := command.NewUpdateUserBreakGlass(env.Deps).Execute(tenantCtx(), command.UpdateUserBreakGlassInput{Actor: actor, UserID: target.ID, BreakGlass: true})
			return err
		},
		"unlink": func(actor domain.Actor) error {
			return command.NewUnlinkFederatedIdentity(env.Deps).Execute(tenantCtx(), command.UnlinkFederatedIdentityInput{Actor: actor, UserID: target.ID, ProviderName: "okta"})
		},
	}
	for name, change := range changes {
		if err := change(support); !errs.HasCode(err, domain.ErrScopeNotHeld) {
			t.Errorf("%s by the support = %v", name, err)
		}
		if err := change(admin); err != nil {
			t.Errorf("%s by the admin = %v", name, err)
		}
	}
	if _, err := command.NewUnlockUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: support, UserID: target.ID}); err != nil {
		t.Errorf("the support unlocks everybody: %v", err)
	}
	if _, err := command.NewDisableUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: support, UserID: target.ID}); err != nil {
		t.Errorf("the support disables everybody: %v", err)
	}
}

// TestOnlyAWholeTenantAdminChangesHowTheTenantSignsIn follows the rule 10 of ADR 42.
func TestOnlyAWholeTenantAdminChangesHowTheTenantSignsIn(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	partial := seedAdmin(env, identitytest.TenantID)
	partialID, _ := ids.Parse(partial.Subject)
	person := env.Directory.Users[partialID]
	person.EffectiveScopes = slices.DeleteFunc(slices.Clone(person.EffectiveScopes), func(s string) bool { return s == "kura:transactions:write" })
	env.Directory.Users[partialID] = person
	adminApp := env.Directory.Apps[domain.BuildAppName(identitytest.TenantID, domain.AdminAppID)]
	app := domain.Actor{Subject: adminApp.ClientID(), ClientID: adminApp.ClientID(), TenantID: identitytest.TenantID, Caller: auth.CallerApp, Channel: domain.ChannelAPI}

	changes := map[string]func(actor domain.Actor) error{
		"identity provider": func(actor domain.Actor) error {
			_, err := command.NewCreateIdentityProvider(env.Deps).Execute(tenantCtx(), command.IdentityProviderInput{
				Actor: actor, Provider: domain.IdentityProvider{Name: "google", Type: domain.ProviderTypeGoogle, ClientID: "g", ClientSecret: "s"},
			})
			return err
		},
		"domain": func(actor domain.Actor) error {
			_, err := command.NewClaimIdentityDomain(env.Deps).Execute(tenantCtx(), command.IdentityDomainInput{Actor: actor, Domain: "acme.com"})
			return err
		},
		"email provider": func(actor domain.Actor) error {
			_, err := command.NewSaveMessagingProvider(env.Deps).Execute(tenantCtx(), command.SaveMessagingProviderInput{Actor: actor, Provider: domain.MessagingProvider{
				Channel: domain.ChannelEmail, Email: domain.EmailSettings{Host: "smtp.acme.com", Port: 587, FromAddress: "no-reply@acme.com"},
			}})
			return err
		},
		"second factor": func(actor domain.Actor) error {
			_, err := command.NewUpdateMFAPolicy(env.Deps).Execute(tenantCtx(), command.UpdateMFAPolicyInput{Actor: actor, Policy: domain.MFAPolicyRequired})
			return err
		},
		"sso": func(actor domain.Actor) error {
			_, err := command.NewUpdateSignInPolicy(env.Deps).Execute(tenantCtx(), command.UpdateSignInPolicyInput{Actor: actor, SSO: domain.SSOPolicyOptional})
			return err
		},
	}
	for name, change := range changes {
		if err := change(app); !errs.HasCode(err, errs.InsufficientScope) {
			t.Errorf("%s by an app = %v", name, err)
		}
		if err := change(partial); !errs.HasCode(err, domain.ErrScopeNotHeld) {
			t.Errorf("%s by who lacks a scope = %v", name, err)
		}
		if err := change(admin); err != nil {
			t.Errorf("%s by the admin = %v", name, err)
		}
	}
}

// TestTheStoredGrantsFollowTheCatalog follows ADR 42 rule 7 for what was granted before the scopes said who takes them.
func TestTheStoredGrantsFollowTheCatalog(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.PlatformID)
	provision(t, env, identitytest.TenantID)
	person := env.Directory.Users[operatorID]
	person.Scopes = []string{"kagi:tenants:onboard", "kagi:tenants:write", "kura:retired:read"}
	env.Directory.Users[operatorID] = person
	env.Directory.Profiles[identitytest.TenantID] = map[string]domain.TenantProfile{
		"brand": {Name: "brand", Scopes: []string{"kagi:branding:read", "kagi:branding:write"}},
	}
	app := domain.BuildM2MApp(identitytest.TenantID, "erp", "ERP", "s", []string{"kagi:idps:write", "kagi:idps:read", "kagi:branding:read", "kanri:extensions:write", "kanri:tenant_licenses:read"})
	env.Directory.Apps[app.Name()] = app
	platformApp := domain.BuildM2MApp(identitytest.PlatformID, "ops", "Ops", "s", []string{"kagi:keys:write", "kagi:tenants:write", "kagi:users:read"})
	env.Directory.Apps[platformApp.Name()] = platformApp
	adminName := domain.BuildAppName(identitytest.PlatformID, domain.AdminAppID)
	platformAdmin := env.Directory.Apps[adminName]
	adminScopes := platformAdmin.Scopes
	platformAdmin.Scopes = append(slices.Clone(adminScopes), "kanri:tenants:read", "kanri:plans:read", "kanri:licenses:read", "kanri:registry:write")
	env.Directory.Apps[adminName] = platformAdmin
	env.Store.Audit = nil

	migrate := command.NewMigrateGrants(env.Deps)
	if updated, err := migrate.Execute(context.Background()); err != nil || updated != 5 {
		t.Fatalf("updated = %d, %v, audit = %v", updated, err, env.Store.ListActions())
	}
	for name, c := range map[string]struct{ got, want []string }{
		"operator":            {env.Directory.Users[operatorID].Scopes, []string{"kagi:domains:release", "kagi:tenants:invite", "kura:retired:read"}},
		"profile":             {env.Directory.Profiles[identitytest.TenantID]["brand"].Scopes, []string{"kagi:branding:write"}},
		"app of a customer":   {env.Directory.Apps[app.Name()].Scopes, []string{"kagi:idps:read", "kanri:tenant_licenses:read"}},
		"admin app of ours":   {env.Directory.Apps[adminName].Scopes, adminScopes},
		"app of the platform": {env.Directory.Apps[platformApp.Name()].Scopes, []string{"kagi:users:read"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", name, c.got, c.want)
		}
	}
	if len(env.Store.Audit) != 5 || env.Store.Audit[0].Actor.Channel != domain.ChannelWorker {
		t.Fatalf("audit = %+v", env.Store.Audit)
	}
	if updated, err := migrate.Execute(context.Background()); err != nil || updated != 0 {
		t.Fatalf("again: updated = %d, %v", updated, err)
	}
}
