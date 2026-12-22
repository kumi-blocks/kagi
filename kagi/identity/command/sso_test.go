package command_test

import (
	"context"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const (
	ssoIssuer   = "https://idp.acme.test"
	ssoProvider = "acme-idp"
)

func newSSOEnv(t *testing.T, ana identitytest.SignInPerson) signInEnv {
	t.Helper()
	env := newSignInEnv(t, ana)
	env.Store.Domains[identitytest.TenantID] = map[string]domain.TenantDomain{
		"acme.test": {TenantID: identitytest.TenantID, Domain: "acme.test", Status: domain.DomainVerified},
	}
	env.Directory.Providers[domain.BuildProviderKey(identitytest.TenantID, ssoProvider)] = domain.IdentityProvider{
		TenantID: identitytest.TenantID, Name: ssoProvider, Type: domain.ProviderTypeOIDC, DisplayName: "Acme", Issuer: ssoIssuer,
	}
	env.Directory.Apps[domain.BuildConsoleAppName(identitytest.TenantID)] = domain.App{
		TenantID: identitytest.TenantID, AppID: domain.ConsoleAppID, Providers: []string{ssoProvider},
	}
	return env
}

func (e signInEnv) startSSO(t *testing.T, email string) command.SSOStart {
	t.Helper()
	return e.startSSOWith(t, command.StartSsoSignInInput{Client: browser, Email: email, CodeChallenge: challenge, Nonce: "nonce-1", DPoPJkt: consoleJkt})
}

func (e signInEnv) startSSOWith(t *testing.T, in command.StartSsoSignInInput) command.SSOStart {
	t.Helper()
	start, err := command.NewStartSsoSignIn(e.Deps).Execute(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return start
}

func (e signInEnv) finishSSO(start command.SSOStart, code string) (command.SignInStep, error) {
	return command.NewFinishSsoSignIn(e.Deps).Execute(context.Background(), command.FinishSsoSignInInput{
		Client: browser, FlowToken: start.FlowToken, State: start.State, Code: code,
	})
}

func (e signInEnv) countReason(reason domain.SSOReason) int {
	n := 0
	for _, entry := range e.Store.Audit {
		if entry.Action == domain.ActionSignInFailed && entry.Details["reason"] == string(reason) {
			n++
		}
	}
	return n
}

func anaClaims(subject, email string) domain.FederatedClaims {
	return domain.FederatedClaims{Issuer: ssoIssuer, Subject: subject, Email: email, EmailVerified: true}
}

func TestDiscoverSignInAnswersTheProviderOfTheVerifiedDomain(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	uc := command.NewDiscoverSignIn(env.Deps)

	for _, email := range []string{anaEmail, "nobody@acme.test"} {
		options, err := uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: email})
		if err != nil {
			t.Fatal(err)
		}
		if options.SSO == nil || options.SSO.Name != ssoProvider || options.SSO.DisplayName != "Acme" {
			t.Fatalf("%s: options = %+v", email, options)
		}
	}
	options, err := uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: "ana@other.test"})
	if err != nil || options.SSO != nil {
		t.Fatalf("options = %+v, err = %v", options, err)
	}
}

func TestStartSsoSignInRefusesADomainWithoutSSO(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	_, err := command.NewStartSsoSignIn(env.Deps).Execute(context.Background(), command.StartSsoSignInInput{
		Client: browser, Email: "ana@other.test", CodeChallenge: challenge, Nonce: "nonce-1", DPoPJkt: consoleJkt,
	})
	expectCode(t, err, domain.ErrSSOUnavailable)
}

func TestSsoSignInLinksAnInvitedPersonAndBindsTheCodeToTheConsoleKey(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	env.SSO.Claims["code-1"] = anaClaims("sub-ana", anaEmail)

	start := env.startSSO(t, anaEmail)
	step, err := env.finishSSO(start, "code-1")
	if err != nil {
		t.Fatal(err)
	}
	if step.Next != domain.SignInStageDone || step.Code.Code == "" {
		t.Fatalf("step = %+v", step)
	}
	issued := env.SignIn.Codes[len(env.SignIn.Codes)-1]
	if issued.DPoPJkt != consoleJkt || issued.SecondFactor || issued.FirstFactor != domain.FirstFactorFederated {
		t.Fatalf("code request = %+v", issued)
	}
	if len(env.Links.Links) != 1 || env.Links.Links[0].UserID != anaID || env.Links.Links[0].Subject != "sub-ana" {
		t.Fatalf("links = %+v", env.Links.Links)
	}
	if env.countAudit(domain.ActionUserSSOLinked, domain.ResultSuccess) != 1 || env.countAudit(domain.ActionSignInSucceeded, domain.ResultSuccess) != 1 {
		t.Fatal("link or sign-in not audited")
	}
	_, err = env.finishSSO(start, "code-1")
	expectCode(t, err, domain.ErrFlowExpired)
}

func TestSsoSignInAsksTheSecondFactorWhenThePolicyRequiresIt(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
	env.SSO.Claims["code-1"] = anaClaims("sub-ana", anaEmail)

	step, err := env.finishSSO(env.startSSO(t, anaEmail), "code-1")
	if err != nil {
		t.Fatal(err)
	}
	if step.Next != domain.SignInStageMFA {
		t.Fatalf("step = %+v", step)
	}
	result, err := env.verify(step.FlowToken, identitytest.Passcode, "")
	if err != nil {
		t.Fatal(err)
	}
	issued := env.SignIn.Codes[len(env.SignIn.Codes)-1]
	if result.Code.Code == "" || !issued.SecondFactor || issued.FirstFactor != domain.FirstFactorFederated || issued.DPoPJkt != consoleJkt {
		t.Fatalf("code request = %+v", issued)
	}
}

// TestStepUpThroughSSOAsksKagisSecondFactor follows ADR 40: the provider may answer with the session it already has, so
// only Kagi's own second factor proves a recent one, also with the tenant's turned off.
func TestStepUpThroughSSOAsksKagisSecondFactor(t *testing.T) {
	for enrolled, want := range map[bool]domain.SignInStage{true: domain.SignInStageMFA, false: domain.SignInStageMFASetup} {
		env := newSSOEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: enrolled}})
		env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
		env.SSO.Claims["code-1"] = anaClaims("sub-ana", anaEmail)

		common, err := env.finishSSO(env.startSSO(t, anaEmail), "code-1")
		if err != nil || common.Next != domain.SignInStageDone {
			t.Fatalf("common sign-in = %+v, %v", common, err)
		}
		start := env.startSSOWith(t, command.StartSsoSignInInput{
			Client: browser, Email: anaEmail, CodeChallenge: challenge, Nonce: "nonce-1", DPoPJkt: consoleJkt, StepUp: true,
		})
		step, err := env.finishSSO(start, "code-1")
		if err != nil {
			t.Fatal(err)
		}
		if step.Next != want || step.Code.Code != "" || len(env.SignIn.Codes) != 1 {
			t.Fatalf("enrolled %v: step = %+v, codes = %d", enrolled, step, len(env.SignIn.Codes))
		}
	}
}

func TestSsoSignInRefusesAPersonWhoWasNotInvited(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	env.SSO.Claims["code-1"] = anaClaims("sub-bia", "bia@acme.test")

	_, err := env.finishSSO(env.startSSO(t, "bia@acme.test"), "code-1")
	expectCode(t, err, domain.ErrSignInFailed)
	if len(env.Links.Links) != 0 || env.countReason(domain.SSOReasonNoPerson) != 1 {
		t.Fatalf("links = %+v, audit = %+v", env.Links.Links, env.Store.Audit)
	}
}

func TestSsoSignInRefusesAnEmailTheProviderDoesNotConfirm(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	claims := anaClaims("sub-ana", anaEmail)
	claims.EmailVerified = false
	env.SSO.Claims["code-1"] = claims

	_, err := env.finishSSO(env.startSSO(t, anaEmail), "code-1")
	expectCode(t, err, domain.ErrSignInFailed)
	if env.countReason(domain.SSOReasonEmailUnverified) != 1 {
		t.Fatalf("audit = %+v", env.Store.Audit)
	}
}

func TestSsoSignInFindsALinkedPersonAfterTheEmailChangedAtTheProvider(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	env.SSO.Claims["code-1"] = anaClaims("sub-ana", anaEmail)
	env.SSO.Claims["code-2"] = anaClaims("sub-ana", "ana.souza@elsewhere.test")

	if _, err := env.finishSSO(env.startSSO(t, anaEmail), "code-1"); err != nil {
		t.Fatal(err)
	}
	step, err := env.finishSSO(env.startSSO(t, anaEmail), "code-2")
	if err != nil {
		t.Fatal(err)
	}
	if step.Next != domain.SignInStageDone || env.Links.Links[0].LastEmail != "ana.souza@elsewhere.test" || env.Links.Links[0].EmailAtLink != anaEmail {
		t.Fatalf("step = %+v, links = %+v", step, env.Links.Links)
	}
	if env.countAudit(domain.ActionUserSSOEmail, domain.ResultSuccess) != 1 {
		t.Fatal("email change not audited")
	}
}

func TestSsoSignInRefusesTheProvidersErrorAndAnInvalidToken(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})

	start := env.startSSO(t, anaEmail)
	_, err := command.NewFinishSsoSignIn(env.Deps).Execute(context.Background(), command.FinishSsoSignInInput{
		Client: browser, FlowToken: start.FlowToken, State: start.State, Error: "access_denied",
	})
	expectCode(t, err, domain.ErrSignInFailed)
	_, err = env.finishSSO(env.startSSO(t, anaEmail), "forged")
	expectCode(t, err, domain.ErrSignInFailed)
	if env.countReason(domain.SSOReasonIdPError) != 1 || env.countReason(domain.SSOReasonIdPTokenInvalid) != 1 {
		t.Fatalf("audit = %+v", env.Store.Audit)
	}
}

func TestFinishSsoSignInTakesOnlyTheStateOfItsFlow(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	env.SSO.Claims["code-1"] = anaClaims("sub-ana", anaEmail)

	start := env.startSSO(t, anaEmail)
	forged := start
	forged.State = "another-state"
	_, err := env.finishSSO(forged, "code-1")
	expectCode(t, err, domain.ErrFlowExpired)
	if len(env.SSO.Exchanges) != 0 {
		t.Fatal("the code was redeemed with a wrong state")
	}
}

func TestDeleteIdentityProviderRemovesItsLinks(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	env.SSO.Claims["code-1"] = anaClaims("sub-ana", anaEmail)
	if _, err := env.finishSSO(env.startSSO(t, anaEmail), "code-1"); err != nil {
		t.Fatal(err)
	}

	err := command.NewDeleteIdentityProvider(env.Deps).Execute(tenantCtx(), command.DeleteIdentityProviderInput{
		Actor: seedAdmin(env.Env, identitytest.TenantID), Name: ssoProvider,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Links.Links) != 0 {
		t.Fatalf("links = %+v", env.Links.Links)
	}
}

func TestCreateUserWithTheSSOCredentialNeedsTheProviderOfTheEmailsDomain(t *testing.T) {
	env := newSSOEnv(t, identitytest.SignInPerson{})
	uc := command.NewCreateUser(env.Deps)

	user, err := uc.Execute(tenantCtx(), command.CreateUserInput{
		Actor: admin, Username: "bia", Email: "bia@acme.test", InitialCredential: command.InitialCredentialSSO,
	})
	if err != nil {
		t.Fatal(err)
	}
	if user.Password != "" || !user.TemporaryPasswordExpiresAt.IsZero() || len(env.Store.Credentials) != 0 {
		t.Fatalf("user = %+v", user)
	}
	for _, in := range []command.CreateUserInput{
		{Actor: admin, Username: "caio", Email: "caio@other.test", InitialCredential: command.InitialCredentialSSO},
		{Actor: admin, Username: "caio", Email: "caio@acme.test", Password: "long enough password", InitialCredential: command.InitialCredentialSSO},
	} {
		_, err = uc.Execute(tenantCtx(), in)
		expectCode(t, err, errs.ValidationFailed)
	}
}
