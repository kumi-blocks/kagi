package command_test

import (
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

// seedSupport is a person of the tenant who manages people and apps and reads ledgers, but moves no money.
func seedSupport(env identitytest.Env) domain.Actor {
	id := ids.NewV7()
	scopes := []string{"kagi:apps:write", "kagi:users:write", "kura:ledgers:read"}
	env.Directory.Users[id] = domain.User{ID: id, TenantID: identitytest.TenantID, Username: "support", Scopes: scopes, EffectiveScopes: scopes}
	return domain.Actor{Subject: id.String(), ClientID: "tid.console", Caller: auth.CallerPerson, Channel: domain.ChannelAPI, MFA: true}
}

// TestNoCallerGrantsAProductScopeItDoesNotHold follows ADR 32 section 2.5: the rule holds for every scope, so an
// admin without money creates no person and no app that moves money.
func TestNoCallerGrantsAProductScopeItDoesNotHold(t *testing.T) {
	env := newEnv()
	support := seedSupport(env)

	_, err := command.NewCreateUser(env.Deps).Execute(tenantCtx(), command.CreateUserInput{
		Actor: support, Username: "ana", Password: "correct horse battery", Scopes: []string{"kura:transactions:write"},
	})
	if !errs.HasCode(err, domain.ErrScopeNotHeld) {
		t.Fatalf("create user = %v", err)
	}
	_, err = command.NewCreateUser(env.Deps).Execute(tenantCtx(), command.CreateUserInput{
		Actor: support, Username: "ana", Password: "correct horse battery", Profiles: []string{"viewer"},
	})
	if !errs.HasCode(err, domain.ErrScopeNotHeld) {
		t.Fatalf("a profile with scopes the caller lacks = %v", err)
	}
	if _, err = command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: support, Name: "erp", Scopes: []string{"kura:holds:write"}}); !errs.HasCode(err, domain.ErrScopeNotHeld) {
		t.Fatalf("create app = %v", err)
	}
	app, err := command.NewCreateApp(env.Deps).Execute(tenantCtx(), command.CreateAppInput{Actor: support, Name: "reader", Scopes: []string{"kura:ledgers:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = command.NewReplaceAppScopes(env.Deps).Execute(tenantCtx(), command.ReplaceAppScopesInput{Actor: support, AppID: app.AppID, Scopes: []string{"kura:ledgers:read", "kiroku:exports:write"}}); !errs.HasCode(err, domain.ErrScopeNotHeld) {
		t.Fatalf("replace app scopes = %v", err)
	}
}

func TestKeepingAScopeTheTargetHasIsNotGrantingIt(t *testing.T) {
	env := newEnv()
	support := seedSupport(env)
	user := createUser(t, env)

	updated, err := command.NewUpdateUserAccess(env.Deps).Execute(tenantCtx(), command.UpdateUserAccessInput{
		Actor: support, UserID: user.ID, Profiles: []string{domain.ProfileTenantAdmin}, Scopes: []string{"kura:ledgers:read"},
	})
	if err != nil {
		t.Fatalf("keeping tenant-admin = %v", err)
	}
	if len(updated.EffectiveScopes) != len(user.EffectiveScopes) {
		t.Fatalf("effective = %v", updated.EffectiveScopes)
	}
	_, err = command.NewUpdateUserAccess(env.Deps).Execute(tenantCtx(), command.UpdateUserAccessInput{
		Actor: support, UserID: user.ID, Profiles: []string{domain.ProfileTenantAdmin}, Scopes: []string{"kura:ledgers:read", "kagi:keys:read"},
	})
	if !errs.HasCode(err, domain.ErrScopePlatformOnly) {
		t.Fatalf("platform-only scope = %v", err)
	}
}
