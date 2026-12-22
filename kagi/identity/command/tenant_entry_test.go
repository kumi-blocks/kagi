package command_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

// newOnboardedEnv has ana onboarded by the platform, with her temporary password, in a tenant with SSO.
func newOnboardedEnv(t *testing.T) signInEnv {
	t.Helper()
	env := newSSOEnv(t, identitytest.SignInPerson{MustChange: true})
	expiresAt := env.Clock.Now().Add(env.Deps.Settings.TemporaryPasswordTTL)
	env.Directory.Users[anaID] = domain.User{
		ID: anaID, TenantID: identitytest.TenantID, Username: "ana", Email: anaEmail, Enabled: true,
		Profiles: []string{domain.ProfileTenantAdmin}, TemporaryPasswordExpiresAt: expiresAt,
	}
	env.Store.Credentials[anaID] = domain.InitialCredential{
		TenantID: identitytest.TenantID, UserID: anaID, IssuedByTenant: identitytest.PlatformID, IssuedBySubject: operator.Subject,
		IssuedAt: env.Clock.Now(), ExpiresAt: expiresAt,
	}
	return env
}

func (e signInEnv) createAnother() error {
	_, err := command.NewCreateOnboardingPerson(e.Deps).Execute(platformCtx(), command.CreateOnboardingPersonInput{
		Actor: operator, TenantID: identitytest.TenantID, Username: "bia", Email: "bia@acme.test", Profile: domain.ProfileTenantAdmin,
	})
	return err
}

func (e signInEnv) reissue() error {
	_, err := command.NewReissueTemporaryPassword(e.Deps).Execute(platformCtx(), onboardedAna)
	return err
}

func (e signInEnv) cancel() error {
	_, err := command.NewCancelOnboarding(e.Deps).Execute(platformCtx(), onboardedAna)
	return err
}

var onboardedAna = command.OnboardingActionInput{Actor: operator, TenantID: identitytest.TenantID, UserID: anaID}

func (e signInEnv) enterByPassword(t *testing.T) {
	t.Helper()
	step, err := e.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	step, err = command.NewChangeSignInPassword(e.Deps).Execute(context.Background(), command.ChangeSignInPasswordInput{
		Client: browser, FlowToken: step.FlowToken, NewPassword: "a new long passphrase",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = command.NewStartMfaSetup(e.Deps).Execute(context.Background(), command.StartMfaSetupInput{Client: browser, FlowToken: step.FlowToken, Type: domain.TotpMethod}); err != nil {
		t.Fatal(err)
	}
	if e.Store.Tenants[identitytest.TenantID].IsEntered() {
		t.Fatal("the tenant is entered before the sign-in ended")
	}
	if _, err = command.NewConfirmMfaSetup(e.Deps).Execute(context.Background(), command.ConfirmMfaSetupInput{Client: browser, FlowToken: step.FlowToken, Passcode: identitytest.Passcode}); err != nil {
		t.Fatal(err)
	}
}

func (e signInEnv) enterBySSO(t *testing.T) {
	t.Helper()
	e.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	e.SSO.Claims["code-1"] = anaClaims("sub-ana", anaEmail)
	step, err := e.finishSSO(e.startSSO(t, anaEmail), "code-1")
	if err != nil || step.Next != domain.SignInStageDone {
		t.Fatalf("step = %+v, %v", step, err)
	}
}

func (e signInEnv) expectOnboardingEnded(t *testing.T) {
	t.Helper()
	users := len(e.Directory.Users)
	for action, attempt := range map[string]func() error{
		domain.ActionOnboardingCreated: e.createAnother, domain.ActionOnboardingReissued: e.reissue, domain.ActionOnboardingCancelled: e.cancel,
	} {
		e.Store.Audit = nil
		if err := attempt(); !errs.HasCode(err, domain.ErrTenantEntered) {
			t.Errorf("%s = %v, want %s", action, err, domain.ErrTenantEntered.Code)
		}
		if len(e.Store.Audit) != 2 || e.Store.Audit[0].TenantID != identitytest.TenantID || e.Store.Audit[1].TenantID != identitytest.PlatformID {
			t.Fatalf("%s: audit = %+v", action, e.Store.Audit)
		}
		for _, entry := range e.Store.Audit {
			if entry.Action != action || entry.Result != domain.ResultFailure || entry.ErrorCode != string(domain.ErrTenantEntered.Code) {
				t.Errorf("%s: audit = %+v", action, entry)
			}
		}
	}
	if len(e.Directory.Users) != users || len(e.Store.Revocations) != 0 {
		t.Errorf("a refused onboarding changed the tenant: %d people, revocations %+v", len(e.Directory.Users), e.Store.Revocations)
	}
}

// TestTheFirstEntryEndsTheOnboardingForGood follows ADR 42 section 5: by password or by SSO, and whatever becomes of
// the person or of the tenant afterwards.
func TestTheFirstEntryEndsTheOnboardingForGood(t *testing.T) {
	for name, enter := range map[string]func(signInEnv, *testing.T){"by password": signInEnv.enterByPassword, "by SSO": signInEnv.enterBySSO} {
		t.Run(name, func(t *testing.T) {
			env := newOnboardedEnv(t)
			enter(env, t)
			entered := env.Store.Tenants[identitytest.TenantID].EnteredAt
			if entered == nil || !entered.Equal(env.Clock.Now()) {
				t.Fatalf("entered at %v", entered)
			}
			env.expectOnboardingEnded(t)

			user := env.Directory.Users[anaID]
			user.Enabled = false
			env.Directory.Users[anaID] = user
			env.expectOnboardingEnded(t)
			delete(env.Directory.Users, anaID)
			env.expectOnboardingEnded(t)

			mustApplyState(t, env.Env, domain.StatusSuspended, 1)
			mustApplyState(t, env.Env, domain.StatusActive, 2)
			env.Store.Revocations = nil
			env.expectOnboardingEnded(t)
		})
	}
}

func TestAPersonWhoEnteredOnlyBySSOIsActivated(t *testing.T) {
	env := newOnboardedEnv(t)
	list := func() domain.Onboarding {
		t.Helper()
		onboardings := query.NewOnboardings(env.Deps.Tenants, env.Deps.InitialCredentials, env.Deps.Directory, identitytest.PlatformID, env.Clock)
		result, err := onboardings.ListOnboardings(platformCtx(), query.ListOnboardingsInput{Actor: operator, TenantID: identitytest.TenantID, Page: page.Request{Limit: 10}})
		if err != nil || len(result.Items) != 1 {
			t.Fatalf("onboardings = %+v, %v", result.Items, err)
		}
		return result.Items[0]
	}
	if got := list(); got.Status != domain.OnboardingPending {
		t.Fatalf("before = %+v", got)
	}
	env.Clock.Advance(time.Hour)
	entered := env.Clock.Now()
	env.enterBySSO(t)
	env.Clock.Advance(time.Hour)
	if got := list(); got.Status != domain.OnboardingActivated || !got.User.ActivatedAt.Equal(entered) || got.User.Email != "" {
		t.Fatalf("after = %+v", got)
	}
}

// TestASignInFromBeforeTheRecordEndsTheOnboarding covers a sign-in Kagi did not record on the tenant, which only the
// engine knows.
func TestASignInFromBeforeTheRecordEndsTheOnboarding(t *testing.T) {
	env := newOnboardedEnv(t)
	env.Directory.SignedIn[identitytest.TenantID] = true
	env.expectOnboardingEnded(t)
}

func TestAnUnansweredEngineRefusesTheOnboarding(t *testing.T) {
	env := newOnboardedEnv(t)
	down := errors.New("engine down")
	env.Directory.Fail("HasSignedIn", down)
	if err := env.createAnother(); !errors.Is(err, down) {
		t.Fatalf("err = %v", err)
	}
	if len(env.Directory.Users) != 1 {
		t.Fatalf("people = %+v", env.Directory.Users)
	}
}

// TestASignInThatDoesNotEndEntersNothing keeps the onboarding open while nobody got a code of the console.
func TestASignInThatDoesNotEndEntersNothing(t *testing.T) {
	env := newOnboardedEnv(t)
	if _, err := env.signIn(anaEmail, "not the password", browser); !errs.HasCode(err, domain.ErrSignInFailed) {
		t.Fatalf("err = %v", err)
	}
	if _, err := env.signIn(anaEmail, anaPassword, browser); err != nil {
		t.Fatal(err)
	}
	env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	env.SSO.Claims["code-1"] = anaClaims("sub-ana", anaEmail)
	down := errors.New("engine down")
	env.SignIn.FailCode = down
	if _, err := env.finishSSO(env.startSSO(t, anaEmail), "code-1"); !errors.Is(err, down) {
		t.Fatalf("err = %v", err)
	}
	if env.Store.Tenants[identitytest.TenantID].IsEntered() || env.Store.Credentials[anaID].EnteredAt != nil {
		t.Fatal("a sign-in without a code entered the tenant")
	}
	if err := env.createAnother(); err != nil {
		t.Fatal(err)
	}
}

func TestACancelledPersonDoesNotFinishTheSignInUnderWay(t *testing.T) {
	env := newOnboardedEnv(t)
	step, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	if err = env.cancel(); err != nil {
		t.Fatal(err)
	}
	env.ana.Disabled = true
	_, err = command.NewChangeSignInPassword(env.Deps).Execute(context.Background(), command.ChangeSignInPasswordInput{
		Client: browser, FlowToken: step.FlowToken, NewPassword: "a new long passphrase",
	})
	expectCode(t, err, domain.ErrFlowExpired)
	if env.Store.Tenants[identitytest.TenantID].IsEntered() {
		t.Fatal("a cancelled person entered the tenant")
	}
}

// TestTheFirstSignInWaitsForTheOnboardingUnderWay starts a step of ana's first sign-in while the platform's change
// still holds the tenant: the step ends only after it, so neither overwrites the other.
func TestTheFirstSignInWaitsForTheOnboardingUnderWay(t *testing.T) {
	newPassword := func(env signInEnv, token string) error {
		_, err := command.NewChangeSignInPassword(env.Deps).Execute(context.Background(), command.ChangeSignInPasswordInput{
			Client: browser, FlowToken: token, NewPassword: "a new long passphrase",
		})
		return err
	}
	passcode := func(env signInEnv, token string) error {
		_, err := env.verify(token, identitytest.Passcode, "")
		return err
	}
	for name, step := range map[string]struct {
		mustChange bool
		run        func(signInEnv, string) error
		entered    bool
	}{
		"the change of the password": {mustChange: true, run: newPassword},
		"the entry":                  {run: passcode, entered: true},
	} {
		t.Run(name, func(t *testing.T) {
			env := newOnboardedEnv(t)
			env.ana.MustChange, env.ana.Account.MFAEnrolled = step.mustChange, true
			opened, err := env.signIn(anaEmail, anaPassword, browser)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			env.Store.FailAudit = func(entry domain.AuditEntry) error {
				if entry.Action != domain.ActionOnboardingCreated || entry.TenantID != identitytest.TenantID || entry.Result != domain.ResultSuccess {
					return nil
				}
				go func() { done <- step.run(env, opened.FlowToken) }()
				select {
				case err := <-done:
					t.Errorf("the sign-in went on during the onboarding: %v", err)
				case <-time.After(50 * time.Millisecond):
				}
				return nil
			}
			if err = env.createAnother(); err != nil {
				t.Fatal(err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
			if got := env.Store.Tenants[identitytest.TenantID].IsEntered(); got != step.entered {
				t.Fatalf("entered = %v", got)
			}
			err = env.createAnother()
			if step.entered != errs.HasCode(err, domain.ErrTenantEntered) {
				t.Fatalf("after the sign-in = %v", err)
			}
		})
	}
}

func TestAnEntryIsOfItsTenantOnly(t *testing.T) {
	env := newOnboardedEnv(t)
	provisioned := env.Clock.Now()
	other := ids.NewV7()
	env.Store.Tenants[other] = domain.Tenant{ID: other, Status: domain.StatusActive, ProvisionedAt: &provisioned}
	env.enterBySSO(t)
	_, err := command.NewCreateOnboardingPerson(env.Deps).Execute(platformCtx(), command.CreateOnboardingPersonInput{
		Actor: operator, TenantID: other, Username: "caio", Email: "caio@other.test", Profile: domain.ProfileTenantAdmin,
	})
	if err != nil {
		t.Fatal(err)
	}
}
