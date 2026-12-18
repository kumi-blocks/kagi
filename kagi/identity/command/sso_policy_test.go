package command_test

import (
	"context"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

var (
	mariaID = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0xa0, 0x02}
	stepped = domain.Actor{Subject: adminID.String(), ClientID: "tid.console", Channel: domain.ChannelAPI, IP: "10.0.0.1", MFA: true}
)

// newPolicyEnv is a tenant with SSO, the admin with the emergency mark and the second factor, and maria without it.
func newPolicyEnv(t *testing.T, ana identitytest.SignInPerson) signInEnv {
	t.Helper()
	env := newSSOEnv(t, ana)
	env.Directory.Users[adminID] = domain.User{
		ID: adminID, TenantID: identitytest.TenantID, Username: "admin", Enabled: true, MFAEnrolled: true, BreakGlass: true,
		Profiles: []string{domain.ProfileTenantAdmin},
	}
	env.Directory.Users[mariaID] = domain.User{ID: mariaID, TenantID: identitytest.TenantID, Username: "maria", Enabled: true}
	return env
}

func (e signInEnv) requireSSO(t *testing.T) {
	t.Helper()
	_, err := command.NewUpdateSignInPolicy(e.Deps).Execute(tenantCtx(), command.UpdateSignInPolicyInput{Actor: stepped, SSO: domain.SSOPolicyRequired})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUpdateSignInPolicyRequiresSSOAndClearsThePasswordsWithoutTheMark(t *testing.T) {
	env := newPolicyEnv(t, identitytest.SignInPerson{})
	uc := command.NewUpdateSignInPolicy(env.Deps)

	_, err := uc.Execute(tenantCtx(), command.UpdateSignInPolicyInput{Actor: admin, SSO: domain.SSOPolicyRequired})
	expectCode(t, err, domain.ErrMFARequired)
	env.requireSSO(t)

	if env.Directory.SSOPolicies[identitytest.TenantID] != domain.SSOPolicyRequired || !slices.Equal(env.Directory.ClearedPasswords, []ids.UUID{mariaID}) {
		t.Fatalf("policy = %v, cleared = %v", env.Directory.SSOPolicies, env.Directory.ClearedPasswords)
	}
	if env.countAudit(domain.ActionUserPasswordCleared, domain.ResultSuccess) != 1 || env.countAudit(domain.ActionSSOPolicyUpdated, domain.ResultSuccess) != 1 {
		t.Fatalf("audit = %v", env.Store.ListActions())
	}
}

func TestUpdateSignInPolicyRefusesRequiredWithoutAWayIn(t *testing.T) {
	cases := map[string]func(env signInEnv){
		"no emergency access": func(env signInEnv) { delete(env.Directory.Users, adminID) },
		"emergency without mfa": func(env signInEnv) {
			u := env.Directory.Users[adminID]
			u.MFAEnrolled = false
			env.Directory.Users[adminID] = u
		},
		"no provider on console": func(env signInEnv) {
			env.Directory.Apps[domain.BuildConsoleAppName(identitytest.TenantID)] = domain.App{}
		},
		"no verified domain": func(env signInEnv) { delete(env.Store.Domains, identitytest.TenantID) },
	}
	for name, breakIt := range cases {
		env := newPolicyEnv(t, identitytest.SignInPerson{})
		breakIt(env)
		_, err := command.NewUpdateSignInPolicy(env.Deps).Execute(tenantCtx(), command.UpdateSignInPolicyInput{Actor: stepped, SSO: domain.SSOPolicyRequired})
		if err == nil || len(env.Directory.ClearedPasswords) != 0 {
			t.Fatalf("%s: err = %v, cleared = %v", name, err, env.Directory.ClearedPasswords)
		}
		expectCode(t, err, domain.ErrSSOPolicyLocked)
	}
}

func TestSSORequiredRefusesThePasswordAndLetsTheEmergencyAccessInWithTheSecondFactor(t *testing.T) {
	env := newPolicyEnv(t, identitytest.SignInPerson{})
	env.requireSSO(t)
	_, err := env.signIn(anaEmail, anaPassword, browser)
	expectCode(t, err, domain.ErrSignInFailed)

	env = newPolicyEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true, BreakGlass: true}})
	env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	env.requireSSO(t)
	step, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	if step.Next != domain.SignInStageMFA || env.countAudit(domain.ActionSignInBreakGlass, domain.ResultSuccess) != 1 {
		t.Fatalf("step = %+v, audit = %v", step, env.Store.ListActions())
	}
}

func TestDiscoverSignInHidesThePasswordWhenTheTenantRequiresSSO(t *testing.T) {
	env := newPolicyEnv(t, identitytest.SignInPerson{})
	env.requireSSO(t)

	options, err := command.NewDiscoverSignIn(env.Deps).Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: anaEmail})
	if err != nil {
		t.Fatal(err)
	}
	if options.Password || options.SSO == nil {
		t.Fatalf("options = %+v", options)
	}
}

func TestSSORequiredSendsTheResetLinkOnlyToTheEmergencyAccess(t *testing.T) {
	for _, breakGlass := range []bool{false, true} {
		env := newResetEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{BreakGlass: breakGlass}})
		env.Store.Domains[identitytest.TenantID] = map[string]domain.TenantDomain{"acme.test": {Domain: "acme.test", Status: domain.DomainVerified}}
		env.Directory.SSOPolicies[identitytest.TenantID] = domain.SSOPolicyRequired

		if err := env.requestReset(anaEmail, browser); err != nil {
			t.Fatal(err)
		}
		skipped := env.countAudit(domain.ActionPasswordResetSkip, domain.ResultSuccess)
		if (len(env.Mailer.Sent) == 1) != breakGlass || (skipped == 1) == breakGlass {
			t.Fatalf("break glass %v: sent = %d, skipped = %d", breakGlass, len(env.Mailer.Sent), skipped)
		}
	}
}

func TestTheLastEmergencyAccessOfATenantThatRequiresSSOIsKept(t *testing.T) {
	env := newPolicyEnv(t, identitytest.SignInPerson{})
	env.requireSSO(t)

	_, err := command.NewUpdateUserBreakGlass(env.Deps).Execute(tenantCtx(), command.UpdateUserBreakGlassInput{Actor: stepped, UserID: adminID})
	expectCode(t, err, domain.ErrLastBreakGlass)
	maria := env.Directory.Users[mariaID]
	maria.Profiles = []string{domain.ProfileTenantAdmin}
	env.Directory.Users[mariaID] = maria
	_, err = command.NewDisableUser(env.Deps).Execute(tenantCtx(), command.UserActionInput{Actor: stepped, UserID: adminID})
	expectCode(t, err, domain.ErrLastBreakGlass)

	if _, err = command.NewUpdateUserBreakGlass(env.Deps).Execute(tenantCtx(), command.UpdateUserBreakGlassInput{Actor: stepped, UserID: mariaID, BreakGlass: true}); err != nil {
		t.Fatal(err)
	}
	if !env.Directory.Users[mariaID].BreakGlass {
		t.Fatal("mark not saved")
	}
}

func TestDeletingTheLastProviderTurnsSSOBackToOptional(t *testing.T) {
	env := newPolicyEnv(t, identitytest.SignInPerson{})
	env.requireSSO(t)

	err := command.NewDeleteIdentityProvider(env.Deps).Execute(tenantCtx(), command.DeleteIdentityProviderInput{Actor: stepped, Name: ssoProvider})
	if err != nil {
		t.Fatal(err)
	}
	if env.Directory.SSOPolicies[identitytest.TenantID] != domain.SSOPolicyOptional {
		t.Fatalf("policy = %v", env.Directory.SSOPolicies)
	}
}
