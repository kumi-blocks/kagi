package command_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

var admin = domain.Actor{Subject: "admin-subject", ClientID: "tid.console", Channel: domain.ChannelAPI, IP: "10.0.0.1"}

func tenantCtx() context.Context {
	return identitytest.WithTenant(context.Background(), identitytest.TenantID)
}

func createUser(t *testing.T, env identitytest.Env) domain.User {
	t.Helper()
	user, err := command.NewCreateUser(env.Deps).Execute(tenantCtx(), command.CreateUserInput{
		Actor: admin, Username: "maria", Password: "correct horse battery", Profiles: []string{domain.ProfileTenantAdmin}, Scopes: []string{"ledger:ledgers:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func TestCreateUserStoresEffectiveScopesAndAudits(t *testing.T) {
	env := identitytest.NewEnv()
	user := createUser(t, env)

	stored := env.Casdoor.Users[user.ID]
	if !slices.Contains(stored.EffectiveScopes, "kagi:users:mfa") || !slices.Contains(stored.EffectiveScopes, "ledger:ledgers:read") {
		t.Fatalf("effective scopes = %v", stored.EffectiveScopes)
	}
	if slices.Contains(stored.EffectiveScopes, "kagi:tenants:write") {
		t.Fatal("tenant-admin must not grant kagi:tenants:write")
	}
	if user.Password != "" {
		t.Fatal("the answer must not carry the password")
	}
	entry := env.Store.Audit[0]
	if entry.Action != domain.ActionUserCreated || entry.Result != domain.ResultSuccess || entry.TargetID != user.ID.String() || entry.TenantID != identitytest.TenantID || entry.Actor != admin {
		t.Fatalf("audit = %+v", entry)
	}
}

func TestCreateUserRefusesWeakPasswordAndUnknownScopes(t *testing.T) {
	env := identitytest.NewEnv()
	uc := command.NewCreateUser(env.Deps)

	_, err := uc.Execute(tenantCtx(), command.CreateUserInput{Actor: admin, Username: "a", Password: "short"})
	if !errs.HasCode(err, domain.ErrPasswordPolicyViolation) {
		t.Fatalf("weak password: %v", err)
	}
	_, err = uc.Execute(tenantCtx(), command.CreateUserInput{Actor: admin, Username: "a", Password: "long enough password", Scopes: []string{"kagi:roles:read"}})
	if !errs.HasCode(err, domain.ErrScopeNotInCatalog) {
		t.Fatalf("unknown scope: %v", err)
	}
	_, err = uc.Execute(tenantCtx(), command.CreateUserInput{Actor: admin, Username: "a", Password: "long enough password", Profiles: []string{"nobody"}})
	if !errs.HasCode(err, errs.ValidationFailed) {
		t.Fatalf("unknown profile: %v", err)
	}
	if len(env.Casdoor.Users) != 0 {
		t.Fatal("no user must be created")
	}
	want := []string{"user.created:failure", "user.created:failure", "user.created:failure"}
	if got := env.Store.ListActions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v", got)
	}
	if env.Store.Audit[0].ErrorCode != string(domain.ErrPasswordPolicyViolation.Code) {
		t.Fatalf("error code = %s", env.Store.Audit[0].ErrorCode)
	}
}

func TestCreateUserAuditsConflictFromIdentityProvider(t *testing.T) {
	env := identitytest.NewEnv()
	createUser(t, env)
	_, err := command.NewCreateUser(env.Deps).Execute(tenantCtx(), command.CreateUserInput{Actor: admin, Username: "maria", Password: "correct horse battery"})
	if !errs.HasCode(err, errs.Conflict) {
		t.Fatalf("err = %v", err)
	}
	if got := env.Store.Audit[1]; got.Result != domain.ResultFailure || got.ErrorCode != string(errs.Conflict.Code) {
		t.Fatalf("audit = %+v", got)
	}
}

func TestUpdateUserAccessRecomputesScopes(t *testing.T) {
	env := identitytest.NewEnv()
	user := createUser(t, env)
	updated, err := command.NewUpdateUserAccess(env.Deps).Execute(tenantCtx(), command.UpdateUserAccessInput{
		Actor: admin, UserID: user.ID, Profiles: nil, Scopes: []string{"webhooks:deliveries:read", "ledger:holds:read", "ledger:holds:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ledger:holds:read", "webhooks:deliveries:read"}
	if !slices.Equal(updated.EffectiveScopes, want) || !slices.Equal(env.Casdoor.Users[user.ID].EffectiveScopes, want) {
		t.Fatalf("scopes = %v / %v", updated.EffectiveScopes, env.Casdoor.Users[user.ID].EffectiveScopes)
	}
}

func TestUserActionsOnMissingUserAreNotFound(t *testing.T) {
	env := identitytest.NewEnv()
	missing := ids.NewV7()
	_, err := command.NewUnlockUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: admin, UserID: missing})
	if !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("err = %v", err)
	}
	_, err = command.NewUpdateUserAccess(env.Deps).Execute(tenantCtx(), command.UpdateUserAccessInput{Actor: admin, UserID: missing})
	if !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("err = %v", err)
	}
	if len(env.Store.Revocations) != 0 {
		t.Fatal("no revocation on failure")
	}
}

func TestDisableUserRevokesItsTokens(t *testing.T) {
	env := identitytest.NewEnv()
	user := createUser(t, env)
	env.Clock.Set(identitytest.Start.Add(1500e6))
	disabled, err := command.NewDisableUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: admin, UserID: user.ID})
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled || env.Casdoor.Users[user.ID].Enabled {
		t.Fatal("user still enabled")
	}
	rev := env.Store.Revocations[0]
	if rev.TenantID != identitytest.TenantID || rev.Subject != user.ID.String() || rev.ClientID != "" {
		t.Fatalf("revocation = %+v", rev)
	}
	if want := identitytest.Start.Add(2e9); !rev.NotBefore.Equal(want) {
		t.Fatalf("not_before = %s, want the next whole second %s", rev.NotBefore, want)
	}
}

func TestUnlockUserClearsFailedSignins(t *testing.T) {
	env := identitytest.NewEnv()
	user := createUser(t, env)
	stored := env.Casdoor.Users[user.ID]
	stored.FailedSignins = 5
	env.Casdoor.Users[user.ID] = stored
	if _, err := command.NewUnlockUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: admin, UserID: user.ID}); err != nil {
		t.Fatal(err)
	}
	if env.Casdoor.Users[user.ID].FailedSignins != 0 {
		t.Fatal("still locked")
	}
}

func TestResetUserMFA(t *testing.T) {
	env := identitytest.NewEnv()
	user := createUser(t, env)
	stored := env.Casdoor.Users[user.ID]
	stored.MFAEnrolled = true
	env.Casdoor.Users[user.ID] = stored
	uc := command.NewResetUserMFA(env.Deps)

	self := admin
	self.Subject = user.ID.String()
	_, err := uc.Execute(tenantCtx(), command.UserActionInput{Actor: self, UserID: user.ID})
	if !errs.HasCode(err, domain.ErrSelfMfaReset) {
		t.Fatalf("self reset: %v", err)
	}
	if !env.Casdoor.Users[user.ID].MFAEnrolled || len(env.Store.Revocations) != 0 {
		t.Fatal("a refused reset must change nothing")
	}

	if _, err = uc.Execute(tenantCtx(), command.UserActionInput{Actor: admin, UserID: user.ID}); err != nil {
		t.Fatal(err)
	}
	if env.Casdoor.Users[user.ID].MFAEnrolled {
		t.Fatal("mfa not cleared")
	}
	if len(env.Store.Revocations) != 1 || env.Store.Revocations[0].Subject != user.ID.String() {
		t.Fatalf("revocations = %+v", env.Store.Revocations)
	}
	want := []string{"user.created:success", "user.mfa_reset:failure", "user.mfa_reset:success"}
	if got := env.Store.ListActions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v", got)
	}
}

func TestChangeIsNotRecordedWhenTheTransactionFails(t *testing.T) {
	env := identitytest.NewEnv()
	user := createUser(t, env)
	env.Store.FailWrites = errors.New("database down")
	_, err := command.NewDisableUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: admin, UserID: user.ID})
	if err == nil {
		t.Fatal("want the database error")
	}
	if len(env.Store.Revocations) != 0 {
		t.Fatal("revocation written outside a committed transaction")
	}
}

func TestUseCasesNeedATenant(t *testing.T) {
	env := identitytest.NewEnv()
	_, err := command.NewCreateApp(env.Deps).Execute(context.Background(), command.CreateAppInput{Actor: admin, Name: "x"})
	if !errs.HasCode(err, errs.TenantNotResolved) {
		t.Fatalf("err = %v", err)
	}
}
