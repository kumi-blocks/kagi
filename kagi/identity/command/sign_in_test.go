package command_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const (
	anaEmail    = "ana@acme.test"
	anaPassword = "correct horse battery"
	challenge   = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	consoleJkt  = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
)

var (
	anaID   = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0xa0, 0x01}
	browser = domain.SignInClient{IP: "198.51.100.7", UserAgent: "Firefox"}
)

type signInEnv struct {
	identitytest.Env
	ana *identitytest.SignInPerson
}

func newSignInEnv(t *testing.T, ana identitytest.SignInPerson) signInEnv {
	t.Helper()
	env := identitytest.NewEnv()
	provisioned := identitytest.Start
	env.Store.Tenants[identitytest.TenantID] = domain.Tenant{ID: identitytest.TenantID, Status: domain.StatusActive, ProvisionedAt: &provisioned}
	ana.Account = domain.SignInAccount{TenantID: identitytest.TenantID, UserID: anaID, MFAEnrolled: ana.Account.MFAEnrolled, BreakGlass: ana.Account.BreakGlass}
	ana.Email, ana.Password = anaEmail, anaPassword
	return signInEnv{Env: env, ana: env.SignIn.AddPerson(ana)}
}

func (e signInEnv) signIn(email, password string, client domain.SignInClient) (command.SignInStep, error) {
	return command.NewSignInWithPassword(e.Deps).Execute(context.Background(), command.SignInWithPasswordInput{
		Client: client, Email: email, Password: password, CodeChallenge: challenge, Nonce: "nonce-1", DPoPJkt: consoleJkt,
	})
}

// stepUp signs ana in to answer a product's challenge for a recent second factor.
func (e signInEnv) stepUp() (command.SignInStep, error) {
	return command.NewSignInWithPassword(e.Deps).Execute(context.Background(), command.SignInWithPasswordInput{
		Client: browser, Email: anaEmail, Password: anaPassword, CodeChallenge: challenge, Nonce: "nonce-1", DPoPJkt: consoleJkt, StepUp: true,
	})
}

func (e signInEnv) verify(token, passcode, recovery string) (command.SignInResult, error) {
	return command.NewVerifySignInMfa(e.Deps).Execute(context.Background(), command.VerifySignInMfaInput{
		Client: browser, FlowToken: token, Passcode: passcode, RecoveryCode: recovery,
	})
}

func (e signInEnv) countAudit(action string, result domain.Result) int {
	n := 0
	for _, entry := range e.Store.Audit {
		if entry.Action == action && entry.Result == result {
			n++
		}
	}
	return n
}

func expectCode(t *testing.T, err error, def errs.Definition) {
	t.Helper()
	if !errs.HasCode(err, def) {
		t.Fatalf("error = %v, want %s", err, def.Code)
	}
}

func TestDiscoverSignInAnswersTheSameForAKnownAndAnUnknownEmail(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{})
	uc := command.NewDiscoverSignIn(env.Deps)

	known, err := uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: anaEmail})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: "ghost@acme.test"})
	if err != nil {
		t.Fatal(err)
	}
	if known != unknown || !known.Password || known.Passkey {
		t.Fatalf("known = %+v, unknown = %+v", known, unknown)
	}
}

func TestSignInAsksNoContractedModule(t *testing.T) {
	for name, products := range map[string][]string{"only kiroku": {"kiroku"}, "nothing": {}} {
		t.Run(name, func(t *testing.T) {
			env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
			tenant := env.Store.Tenants[identitytest.TenantID]
			tenant.Products, tenant.Version = products, 1
			env.Store.Tenants[identitytest.TenantID] = tenant
			step, err := env.signIn(anaEmail, anaPassword, browser)
			if err != nil || step.Next != domain.SignInStageMFA {
				t.Fatalf("step = %+v, %v", step, err)
			}
		})
	}
}

func TestDiscoverSignInLimitsTheBrowserIP(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{})
	uc := command.NewDiscoverSignIn(env.Deps)
	limit := env.Deps.Settings.SignIn.DiscoverAttempts

	for i := range limit {
		if _, err := uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: fmt.Sprintf("p%d@acme.test", i)}); err != nil {
			t.Fatal(err)
		}
	}
	_, err := uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: anaEmail})
	expectCode(t, err, domain.ErrSignInLocked)
	other := domain.SignInClient{IP: "198.51.100.8"}
	if _, err = uc.Execute(context.Background(), command.DiscoverSignInInput{Client: other, Email: anaEmail}); err != nil {
		t.Fatalf("another IP: %v", err)
	}
	env.Clock.Advance(env.Deps.Settings.SignIn.DiscoverWindow + time.Second)
	if _, err = uc.Execute(context.Background(), command.DiscoverSignInInput{Client: browser, Email: anaEmail}); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestSignInRefusesAWrongPasswordAndAnUnknownEmailWithOneError(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})

	_, wrong := env.signIn(anaEmail, "not the password", browser)
	_, unknown := env.signIn("ghost@acme.test", anaPassword, browser)

	expectCode(t, wrong, domain.ErrSignInFailed)
	expectCode(t, unknown, domain.ErrSignInFailed)
	if wrong.Error() != unknown.Error() {
		t.Fatalf("wrong password %q, unknown email %q", wrong, unknown)
	}
	if got := env.countAudit(domain.ActionSignInFailed, domain.ResultFailure); got != 1 {
		t.Fatalf("failed sign-ins audited = %d, want only the known person's", got)
	}
	entry := env.Store.Audit[0]
	if entry.TenantID != identitytest.TenantID || entry.Actor.IP != browser.IP || entry.Actor.ClientID != domain.ConsoleClientID || entry.ErrorCode != string(domain.ErrSignInFailed.Code) {
		t.Fatalf("audit = %+v", entry)
	}
}

func TestSignInRefusesADisabledAndARepeatedEmailAsAWrongPassword(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Disabled: true})
	_, err := env.signIn(anaEmail, anaPassword, browser)
	expectCode(t, err, domain.ErrSignInFailed)

	env.SignIn.AddPerson(identitytest.SignInPerson{
		Account: domain.SignInAccount{TenantID: identitytest.PlatformID, UserID: adminID}, Email: "Bia@acme.test", Password: anaPassword,
	})
	env.SignIn.AddPerson(identitytest.SignInPerson{
		Account: domain.SignInAccount{TenantID: identitytest.TenantID, UserID: operatorID}, Email: "bia@acme.test", Password: anaPassword,
	})
	_, err = env.signIn("bia@acme.test", anaPassword, browser)
	expectCode(t, err, domain.ErrSignInFailed)
	if got := env.countAudit(domain.ActionSignInAmbiguous, domain.ResultFailure); got != 2 {
		t.Fatalf("ambiguous email audited %d times, want once per tenant", got)
	}
}

func TestSignInLocksAnEmailAfterItsFailuresEvenWithTheRightPassword(t *testing.T) {
	for _, email := range []string{anaEmail, "ghost@acme.test"} {
		t.Run(email, func(t *testing.T) {
			env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
			limits := env.Deps.Settings.SignIn
			for range limits.EmailFailures {
				ip := domain.SignInClient{IP: ids.NewV7().String()}
				_, err := env.signIn(email, "not the password", ip)
				expectCode(t, err, domain.ErrSignInFailed)
			}
			_, err := env.signIn(email, anaPassword, domain.SignInClient{IP: "203.0.113.9"})
			expectCode(t, err, domain.ErrSignInLocked)
			if _, err = env.signIn(" "+email+" ", anaPassword, browser); !errs.HasCode(err, domain.ErrSignInLocked) {
				t.Fatalf("the email with spaces escaped the lock: %v", err)
			}
			wantAudits := 0
			if email == anaEmail {
				wantAudits = 2
			}
			if got := env.countAudit(domain.ActionSignInLocked, domain.ResultFailure); got != wantAudits {
				t.Fatalf("locks audited = %d, want %d", got, wantAudits)
			}
			env.Clock.Advance(limits.EmailWindow + time.Second)
			_, err = env.signIn(email, anaPassword, browser)
			if email == anaEmail && err != nil {
				t.Fatalf("after the window: %v", err)
			}
		})
	}
}

func TestSignInClearsTheEmailFailuresAfterTheRightPassword(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
	limits := env.Deps.Settings.SignIn
	for range limits.EmailFailures - 1 {
		_, _ = env.signIn(anaEmail, "not the password", browser)
	}
	if _, err := env.signIn(anaEmail, anaPassword, browser); err != nil {
		t.Fatal(err)
	}
	_, err := env.signIn(anaEmail, "not the password", browser)
	expectCode(t, err, domain.ErrSignInFailed)
	if _, err = env.signIn(anaEmail, anaPassword, browser); err != nil {
		t.Fatalf("the failures before the right password still counted: %v", err)
	}
}

func TestSignInLocksTheBrowserIP(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
	limits := env.Deps.Settings.SignIn
	for i := range limits.IPAttempts {
		_, _ = env.signIn(fmt.Sprintf("p%d@acme.test", i), "x", browser)
	}
	_, err := env.signIn(anaEmail, anaPassword, browser)
	expectCode(t, err, domain.ErrSignInLocked)
	if _, err = env.signIn(anaEmail, anaPassword, domain.SignInClient{IP: "198.51.100.8"}); err != nil {
		t.Fatalf("another IP: %v", err)
	}
}

func TestSignInTellsAnExpiredTemporaryPasswordOnlyAfterTheRightPassword(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{MustChange: true, TemporaryExpired: true})

	_, err := env.signIn(anaEmail, "not the password", browser)
	expectCode(t, err, domain.ErrSignInFailed)
	_, err = env.signIn(anaEmail, anaPassword, browser)
	expectCode(t, err, domain.ErrTemporaryPasswordExpiry)
	if len(env.SignIns.Flows) != 0 {
		t.Fatal("an expired temporary password opened a flow")
	}
	failures, _ := env.SignIns.CountSignInAttempts(context.Background(), domain.SignInKeyEmail, domain.HashSignInKey(anaEmail), time.Time{}, true)
	if failures != 1 {
		t.Fatalf("email failures = %d, want only the wrong password", failures)
	}
}

func TestSignInRefusesATenantThatIsNotActive(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
	tenant := env.Store.Tenants[identitytest.TenantID]
	tenant.Status = domain.StatusSuspended
	env.Store.Tenants[identitytest.TenantID] = tenant

	_, err := env.signIn(anaEmail, anaPassword, browser)
	expectCode(t, err, domain.ErrTenantUnavailable)
	if len(env.SignIns.Flows) != 0 {
		t.Fatal("a suspended tenant opened a flow")
	}
}

func TestSignInChangesTheTemporaryPasswordThenEnrolsTheSecondFactor(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{MustChange: true})
	ctx := context.Background()

	step, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	if step.Next != domain.SignInStagePasswordChange || step.FlowToken == "" {
		t.Fatalf("step = %+v", step)
	}
	token := step.FlowToken
	_, err = command.NewStartMfaSetup(env.Deps).Execute(ctx, command.StartMfaSetupInput{Client: browser, FlowToken: token, Type: domain.TotpMethod})
	expectCode(t, err, domain.ErrFlowExpired)

	change := command.NewChangeSignInPassword(env.Deps)
	_, err = change.Execute(ctx, command.ChangeSignInPasswordInput{Client: browser, FlowToken: token, NewPassword: "short"})
	expectCode(t, err, domain.ErrPasswordPolicyViolation)
	_, err = change.Execute(ctx, command.ChangeSignInPasswordInput{Client: browser, FlowToken: token, NewPassword: anaPassword})
	expectCode(t, err, domain.ErrPasswordPolicyViolation)
	step, err = change.Execute(ctx, command.ChangeSignInPasswordInput{Client: browser, FlowToken: token, NewPassword: "a brand new passphrase"})
	if err != nil {
		t.Fatal(err)
	}
	if step.Next != domain.SignInStageMFASetup || step.FlowToken != token {
		t.Fatalf("step after the change = %+v", step)
	}
	if env.ana.Password != "a brand new passphrase" || env.countAudit(domain.ActionSignInPassword, domain.ResultSuccess) != 1 {
		t.Fatal("the password change was not applied and audited")
	}

	confirm := command.NewConfirmMfaSetup(env.Deps)
	_, err = confirm.Execute(ctx, command.ConfirmMfaSetupInput{Client: browser, FlowToken: token, Passcode: identitytest.Passcode})
	expectCode(t, err, errs.ValidationFailed)
	setup, err := command.NewStartMfaSetup(env.Deps).Execute(ctx, command.StartMfaSetupInput{Client: browser, FlowToken: token, Type: domain.TotpMethod})
	if err != nil {
		t.Fatal(err)
	}
	if setup.Secret == "" || setup.OtpauthURL == "" {
		t.Fatalf("setup = %+v", setup)
	}
	_, err = confirm.Execute(ctx, command.ConfirmMfaSetupInput{Client: browser, FlowToken: token, Passcode: "000000"})
	expectCode(t, err, domain.ErrMfaFailed)
	result, err := confirm.Execute(ctx, command.ConfirmMfaSetupInput{Client: browser, FlowToken: token, Passcode: identitytest.Passcode})
	if err != nil {
		t.Fatal(err)
	}
	if result.Code.Code == "" || result.Code.ClientID != identitytest.TenantID.String()+".console" || len(result.RecoveryCodes) != 1 {
		t.Fatalf("result = %+v", result)
	}
	req := env.SignIn.Codes[0]
	if req.CodeChallenge != challenge || req.Nonce != "nonce-1" || req.DPoPJkt != consoleJkt || req.FirstFactor != domain.FirstFactorPassword || req.ClientIP != browser.IP || req.TTL != time.Minute {
		t.Fatalf("code request = %+v", req)
	}
	if !env.ana.Account.MFAEnrolled || env.countAudit(domain.ActionSignInMFAEnrolled, domain.ResultSuccess) != 1 || env.countAudit(domain.ActionSignInSucceeded, domain.ResultSuccess) != 1 {
		t.Fatal("the enrolment or the sign-in was not audited")
	}
	_, err = confirm.Execute(ctx, command.ConfirmMfaSetupInput{Client: browser, FlowToken: token, Passcode: identitytest.Passcode})
	expectCode(t, err, domain.ErrFlowExpired)
}

func TestSignInOfAnEnrolledPersonGoesToTheSecondFactor(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})

	step, err := env.signIn(" ANA@acme.test ", anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	if step.Next != domain.SignInStageMFA {
		t.Fatalf("step = %+v", step)
	}
	_, err = env.verify(step.FlowToken, identitytest.Passcode, identitytest.Passcode)
	expectCode(t, err, errs.ValidationFailed)
	result, err := env.verify(step.FlowToken, identitytest.Passcode, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Code.Code == "" || len(result.RecoveryCodes) != 0 {
		t.Fatalf("result = %+v", result)
	}
	_, err = env.verify(step.FlowToken, identitytest.Passcode, "")
	expectCode(t, err, domain.ErrFlowExpired)
}

func TestVerifySignInMfaTakesARecoveryCodeOnce(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}, RecoveryCodes: []string{"recovery-1"}})

	step, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = env.verify(step.FlowToken, "", "recovery-1"); err != nil {
		t.Fatal(err)
	}
	step, err = env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.verify(step.FlowToken, "", "recovery-1")
	expectCode(t, err, domain.ErrMfaFailed)
}

func TestVerifySignInMfaKeepsTheFlowOfAPasscodeAlreadyUsed(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})

	step, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	repeated := env.Deps.Settings.SignIn.FlowMFAAttempts + 1
	for range repeated {
		_, err = env.verify(step.FlowToken, identitytest.UsedPasscode, "")
		expectCode(t, err, domain.ErrMfaCodeUsed)
	}
	if got := env.countAudit(domain.ActionSignInFailed, domain.ResultFailure); got != repeated {
		t.Fatalf("used codes audited = %d, want %d", got, repeated)
	}
	if _, err = env.verify(step.FlowToken, identitytest.Passcode, ""); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySignInMfaEndsTheFlowAfterTooManyWrongCodes(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})

	step, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	for range env.Deps.Settings.SignIn.FlowMFAAttempts {
		_, err = env.verify(step.FlowToken, "000000", "")
		expectCode(t, err, domain.ErrMfaFailed)
	}
	_, err = env.verify(step.FlowToken, identitytest.Passcode, "")
	expectCode(t, err, domain.ErrFlowExpired)
	if got := env.countAudit(domain.ActionSignInFailed, domain.ResultFailure); got != env.Deps.Settings.SignIn.FlowMFAAttempts {
		t.Fatalf("wrong codes audited = %d", got)
	}
}

func TestSignInFlowExpires(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})

	step, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	env.Clock.Advance(env.Deps.Settings.SignIn.FlowTTL)
	_, err = env.verify(step.FlowToken, identitytest.Passcode, "")
	expectCode(t, err, domain.ErrFlowExpired)
	_, err = env.verify("a token never issued", identitytest.Passcode, "")
	expectCode(t, err, domain.ErrFlowExpired)
}

func TestPurgeSignInsDeletesExpiredFlowsAndOldAttempts(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
	if _, err := env.signIn(anaEmail, anaPassword, browser); err != nil {
		t.Fatal(err)
	}
	env.Clock.Advance(env.Deps.Settings.PasswordReset.EmailWindow + time.Second)
	if err := command.NewPurgeSignIns(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.SignIns.Flows) != 0 || len(env.SignIns.Attempts) != 0 {
		t.Fatalf("flows = %d, attempts = %d", len(env.SignIns.Flows), len(env.SignIns.Attempts))
	}
}

// TestSignInEndsAtThePasswordWhenTheTenantTurnedTheSecondFactorOff follows ADR 32: no code is asked, also of who
// enrolled one, and the token's amr has the password only.
func TestSignInEndsAtThePasswordWhenTheTenantTurnedTheSecondFactorOff(t *testing.T) {
	for _, enrolled := range []bool{false, true} {
		env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: enrolled}})
		env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional

		step, err := env.signIn(anaEmail, anaPassword, browser)
		if err != nil {
			t.Fatal(err)
		}
		if step.Next != domain.SignInStageDone || step.FlowToken != "" || step.Code.Code == "" {
			t.Fatalf("enrolled %v: step = %+v", enrolled, step)
		}
		issued := env.SignIn.Codes[len(env.SignIn.Codes)-1]
		if issued.SecondFactor || issued.CodeChallenge != challenge {
			t.Fatalf("code request = %+v", issued)
		}
		if env.countAudit(domain.ActionSignInSucceeded, domain.ResultSuccess) != 1 {
			t.Fatal("sign-in not audited")
		}
	}
}

// TestStepUpSignInAsksTheSecondFactorWithTheTenantsTurnedOff follows ADR 40: the sign-in that answers a product's
// challenge never ends at the password, and who has no second factor enrols one.
func TestStepUpSignInAsksTheSecondFactorWithTheTenantsTurnedOff(t *testing.T) {
	for enrolled, want := range map[bool]domain.SignInStage{true: domain.SignInStageMFA, false: domain.SignInStageMFASetup} {
		env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: enrolled}})
		env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional

		step, err := env.stepUp()
		if err != nil {
			t.Fatal(err)
		}
		if step.Next != want || step.Code.Code != "" || len(env.SignIn.Codes) != 0 {
			t.Fatalf("enrolled %v: step = %+v, codes = %d", enrolled, step, len(env.SignIn.Codes))
		}
	}
}

// TestALiveSessionDoesNotAnswerAStepUp signs in twice with the second factor: the person who has just proved it proves
// it again, and the flow of the first sign-in ends nothing more.
func TestALiveSessionDoesNotAnswerAStepUp(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
	env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	first, err := env.stepUp()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = env.verify(first.FlowToken, identitytest.Passcode, ""); err != nil {
		t.Fatal(err)
	}

	second, err := env.stepUp()
	if err != nil {
		t.Fatal(err)
	}
	if second.Next != domain.SignInStageMFA || second.Code.Code != "" || len(env.SignIn.Codes) != 1 {
		t.Fatalf("step = %+v, codes = %d", second, len(env.SignIn.Codes))
	}
	_, err = env.verify(first.FlowToken, identitytest.Passcode, "")
	expectCode(t, err, domain.ErrFlowExpired)
	if _, err = env.verify(second.FlowToken, identitytest.Passcode, ""); err != nil {
		t.Fatal(err)
	}
	if len(env.SignIn.Codes) != 2 || !env.SignIn.Codes[1].SecondFactor {
		t.Fatalf("codes = %+v", env.SignIn.Codes)
	}
}

func TestStepUpSignInKeepsAskingAfterThePasswordChange(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{MustChange: true})
	env.Directory.MFAPolicies[identitytest.TenantID] = domain.MFAPolicyOptional
	step, err := env.stepUp()
	if err != nil {
		t.Fatal(err)
	}
	step, err = command.NewChangeSignInPassword(env.Deps).Execute(context.Background(), command.ChangeSignInPasswordInput{
		Client: browser, FlowToken: step.FlowToken, NewPassword: "a brand new passphrase",
	})
	if err != nil {
		t.Fatal(err)
	}
	if step.Next != domain.SignInStageMFASetup || len(env.SignIn.Codes) != 0 {
		t.Fatalf("step = %+v", step)
	}
}
