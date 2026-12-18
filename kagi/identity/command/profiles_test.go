package command_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func withMFA(actor domain.Actor) domain.Actor {
	actor.MFA = true
	return actor
}

func createProfile(t *testing.T, env identitytest.Env, name string, scopes ...string) domain.TenantProfile {
	t.Helper()
	p, err := command.NewCreateProfile(env.Deps).Execute(tenantCtx(), command.ProfileInput{Actor: withMFA(admin), Name: name, Description: "ops", Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCreateProfileStoresItAndAudits(t *testing.T) {
	env := newEnv()
	p := createProfile(t, env, "ledger-reader", "kura:ledgers:read", "kura:accounts:read")

	stored := env.Directory.Profiles[identitytest.TenantID]["ledger-reader"]
	if !slices.Equal(stored.Scopes, []string{"kura:accounts:read", "kura:ledgers:read"}) || p.CreatedAt.IsZero() {
		t.Fatalf("profile = %+v", stored)
	}
	last := env.Store.Audit[len(env.Store.Audit)-1]
	if last.Action != domain.ActionProfileCreated || last.TargetType != domain.TargetProfile || last.TargetID != "ledger-reader" {
		t.Fatalf("audit = %+v", last)
	}
}

func TestCreateProfileRefusals(t *testing.T) {
	env := newEnv()
	uc := command.NewCreateProfile(env.Deps)
	cases := map[string]struct {
		in   command.ProfileInput
		code errs.Definition
	}{
		"bad name":       {command.ProfileInput{Actor: withMFA(admin), Name: "Ops Team", Scopes: []string{"kura:ledgers:read"}}, errs.ValidationFailed},
		"system name":    {command.ProfileInput{Actor: withMFA(admin), Name: "viewer", Scopes: []string{"kura:ledgers:read"}}, errs.Conflict},
		"no scope":       {command.ProfileInput{Actor: withMFA(admin), Name: "empty"}, errs.ValidationFailed},
		"unknown scope":  {command.ProfileInput{Actor: withMFA(admin), Name: "ops", Scopes: []string{"kagi:roles:read"}}, domain.ErrScopeNotInCatalog},
		"platform scope": {command.ProfileInput{Actor: withMFA(admin), Name: "ops", Scopes: []string{"kanri:tenants:read"}}, domain.ErrScopePlatformOnly},
		"baseline scope": {command.ProfileInput{Actor: withMFA(admin), Name: "ops", Scopes: []string{"kura:ledgers:read", "kanri:tenant:read"}}, errs.ValidationFailed},
		"no mfa":         {command.ProfileInput{Actor: admin, Name: "ops", Scopes: []string{"kura:ledgers:read"}}, domain.ErrMFARequired},
		"not held":       {command.ProfileInput{Actor: withMFA(seedSupport(env)), Name: "ops", Scopes: []string{"kura:transactions:write"}}, domain.ErrScopeNotHeld},
	}
	for name, c := range cases {
		if _, err := uc.Execute(tenantCtx(), c.in); !errs.HasCode(err, c.code) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(env.Directory.Profiles[identitytest.TenantID]) != 0 {
		t.Fatal("a refused profile was stored")
	}
}

// TestProfilesTakeOnlyContractedProducts follows ADR 26 part A: once Kagi knows the products, a profile takes only
// scopes of contracted ones, plus Kagi's and the Kanri's.
func TestProfilesTakeOnlyContractedProducts(t *testing.T) {
	env := newEnv()
	env.Store.Tenants[identitytest.TenantID] = domain.Tenant{ID: identitytest.TenantID, Status: domain.StatusActive, Products: []string{"kura"}, Version: 3}
	uc := command.NewCreateProfile(env.Deps)

	_, err := uc.Execute(tenantCtx(), command.ProfileInput{Actor: withMFA(admin), Name: "events", Scopes: []string{"nagare:events:read"}})
	if !errs.HasCode(err, errs.ModuleNotContracted) {
		t.Fatalf("uncontracted product = %v", err)
	}
	if _, err = uc.Execute(tenantCtx(), command.ProfileInput{Actor: withMFA(admin), Name: "ops", Scopes: []string{"kura:ledgers:read", "kagi:users:read"}}); err != nil {
		t.Fatal(err)
	}
}

func TestCreateProfileStopsAtTheLimit(t *testing.T) {
	env := newEnv()
	env.Deps.Settings.MaxProfiles = 2
	createProfile(t, env, "one", "kura:ledgers:read")
	createProfile(t, env, "two", "kura:ledgers:read")
	_, err := command.NewCreateProfile(env.Deps).Execute(tenantCtx(), command.ProfileInput{Actor: withMFA(admin), Name: "three", Scopes: []string{"kura:ledgers:read"}})
	if !errs.HasCode(err, errs.QuotaExceeded) {
		t.Fatalf("over the limit = %v", err)
	}
}

func TestPeopleGetATenantProfileAndItsChanges(t *testing.T) {
	env := newEnv()
	createProfile(t, env, "ops", "kura:ledgers:read")
	user, err := command.NewCreateUser(env.Deps).Execute(tenantCtx(), command.CreateUserInput{
		Actor: admin, Username: "ana", Password: "correct horse battery", Profiles: []string{"ops"}, Scopes: []string{"kagi:users:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(user.EffectiveScopes, []string{"kagi:users:read", "kanri:tenant:read", "kura:ledgers:read"}) {
		t.Fatalf("effective = %v", user.EffectiveScopes)
	}

	p, err := command.NewReplaceProfile(env.Deps).Execute(tenantCtx(), command.ProfileInput{Actor: withMFA(admin), Name: "ops", Scopes: []string{"kura:accounts:read"}})
	if err != nil || p.RecomputePending {
		t.Fatalf("replace = %+v, %v", p, err)
	}
	if got := env.Directory.Users[user.ID].EffectiveScopes; !slices.Equal(got, []string{"kagi:users:read", "kanri:tenant:read", "kura:accounts:read"}) {
		t.Fatalf("recomputed = %v", got)
	}
	if env.Directory.Profiles[identitytest.TenantID]["ops"].RecomputePending {
		t.Fatal("pending mark left after the recompute")
	}
	if _, err = command.NewReplaceProfile(env.Deps).Execute(tenantCtx(), command.ProfileInput{Actor: withMFA(admin), Name: "tenant-admin", Scopes: []string{"kura:accounts:read"}}); !errs.HasCode(err, errs.Conflict) {
		t.Fatalf("replace a system profile = %v", err)
	}
}

func TestAFailedRecomputeStaysPendingUntilTheWorker(t *testing.T) {
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	createProfile(t, env, "ops", "kura:ledgers:read")
	userID := ids.NewV7()
	env.Directory.Users[userID] = domain.User{ID: userID, TenantID: identitytest.TenantID, Username: "ana", Enabled: true, Profiles: []string{"ops"}, EffectiveScopes: []string{"kura:ledgers:read"}}

	env.Directory.Fail("UpdateUserAccess", errors.New("directory down"))
	if _, err := command.NewReplaceProfile(env.Deps).Execute(tenantCtx(), command.ProfileInput{Actor: withMFA(admin), Name: "ops", Scopes: []string{"kura:accounts:read"}}); err != nil {
		t.Fatalf("the change is saved even when the recompute fails: %v", err)
	}
	if !env.Directory.Profiles[identitytest.TenantID]["ops"].RecomputePending {
		t.Fatal("profile not pending")
	}
	if err := command.NewRecomputePendingProfiles(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := env.Directory.Users[userID].EffectiveScopes; !slices.Equal(got, []string{"kanri:tenant:read", "kura:accounts:read"}) || env.Directory.Profiles[identitytest.TenantID]["ops"].RecomputePending {
		t.Fatalf("after the worker = %v", got)
	}
}

func TestDeleteProfileRefusesOneInUse(t *testing.T) {
	env := newEnv()
	createProfile(t, env, "ops", "kura:ledgers:read")
	for i := range 2 {
		id := ids.NewV7()
		env.Directory.Users[id] = domain.User{ID: id, TenantID: identitytest.TenantID, Username: fmt.Sprint("p", i), Profiles: []string{"ops"}}
	}
	uc := command.NewDeleteProfile(env.Deps)

	err := uc.Execute(tenantCtx(), command.DeleteProfileInput{Actor: withMFA(admin), Name: "ops"})
	var inUse *domain.ProfileInUseError
	if !errors.As(err, &inUse) || inUse.UsersCount != 2 || !errs.HasCode(err, domain.ErrProfileInUse) {
		t.Fatalf("delete in use = %v", err)
	}
	for id, u := range env.Directory.Users {
		if slices.Contains(u.Profiles, "ops") {
			delete(env.Directory.Users, id)
		}
	}
	if err = uc.Execute(tenantCtx(), command.DeleteProfileInput{Actor: admin, Name: "ops"}); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("delete without mfa = %v", err)
	}
	if err = uc.Execute(tenantCtx(), command.DeleteProfileInput{Actor: withMFA(admin), Name: "ops"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := env.Directory.Profiles[identitytest.TenantID]["ops"]; ok {
		t.Fatal("profile not deleted")
	}
	if err = uc.Execute(tenantCtx(), command.DeleteProfileInput{Actor: withMFA(admin), Name: "viewer"}); !errs.HasCode(err, errs.Conflict) {
		t.Fatalf("delete a system profile = %v", err)
	}
}

// TestTheLastTenantAdminKeepsTheProfile follows ADR 32 point 4.
func TestTheLastTenantAdminKeepsTheProfile(t *testing.T) {
	env := newEnv()
	only := env.Directory.Users[adminID]
	update := command.NewUpdateUserAccess(env.Deps)

	_, err := update.Execute(tenantCtx(), command.UpdateUserAccessInput{Actor: admin, UserID: adminID, Scopes: []string{"kagi:users:read"}})
	if !errs.HasCode(err, domain.ErrLastTenantAdmin) {
		t.Fatalf("take the last tenant-admin = %v", err)
	}
	if _, err = command.NewDisableUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: admin, UserID: adminID}); !errs.HasCode(err, domain.ErrLastTenantAdmin) {
		t.Fatalf("disable the last tenant-admin = %v", err)
	}
	if !env.Directory.Users[adminID].Enabled || !slices.Equal(env.Directory.Users[adminID].Profiles, only.Profiles) {
		t.Fatal("the last tenant-admin changed")
	}

	other := createUser(t, env)
	if _, err = command.NewDisableUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: admin, UserID: other.ID}); err != nil {
		t.Fatalf("another admin remains: %v", err)
	}
	if _, err = update.Execute(tenantCtx(), command.UpdateUserAccessInput{Actor: admin, UserID: adminID, Scopes: []string{"kagi:users:read"}}); !errs.HasCode(err, domain.ErrLastTenantAdmin) {
		t.Fatalf("a disabled admin does not count: %v", err)
	}
}
