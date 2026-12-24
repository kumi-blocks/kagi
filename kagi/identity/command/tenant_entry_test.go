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

// newInvitedEnv has ana, who accepted the platform's invitation and did not enter yet, in a tenant with SSO.
func newInvitedEnv(t *testing.T) signInEnv {
	t.Helper()
	env := newSSOEnv(t, identitytest.SignInPerson{})
	env.Mailer.Sends = true
	accepted := env.Clock.Now()
	env.Directory.Users[anaID] = domain.User{
		ID: anaID, TenantID: identitytest.TenantID, Username: "ana", Email: anaEmail, Enabled: true, Profiles: []string{domain.ProfileTenantAdmin},
	}
	env.Store.Invitations[anaID] = domain.Invitation{
		ID: anaID, TenantID: identitytest.TenantID, Username: "ana", DisplayName: "Ana", Email: anaEmail, TokenHash: []byte("used"),
		SentBy: operator.Subject, SentAt: accepted, ExpiresAt: accepted.Add(env.Deps.Settings.Invitation.TTL), AcceptedAt: &accepted,
	}
	return env
}

func (e signInEnv) inviteAnother() error {
	_, err := invite(e.Env)
	return err
}

func (e signInEnv) resendToAna() error {
	_, err := resend(e.Env, anaID)
	return err
}

func (e signInEnv) cancelAna() error {
	_, err := cancel(e.Env, anaID)
	return err
}

func (e signInEnv) enterByPassword(t *testing.T) {
	t.Helper()
	step, err := e.signIn(anaEmail, anaPassword, browser)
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

func (e signInEnv) expectInvitationsEnded(t *testing.T) {
	t.Helper()
	users := len(e.Directory.Users)
	for action, attempt := range map[string]func() error{
		domain.ActionInvitationSent: e.inviteAnother, domain.ActionInvitationResent: e.resendToAna, domain.ActionInvitationCancelled: e.cancelAna,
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
		t.Errorf("a refused invitation changed the tenant: %d people, revocations %+v", len(e.Directory.Users), e.Store.Revocations)
	}
}

// TestTheFirstEntryEndsTheInvitationsForGood follows ADR 42 section 5: by password or by SSO, and whatever becomes of
// the person or of the tenant afterwards.
func TestTheFirstEntryEndsTheInvitationsForGood(t *testing.T) {
	for name, enter := range map[string]func(signInEnv, *testing.T){"by password": signInEnv.enterByPassword, "by SSO": signInEnv.enterBySSO} {
		t.Run(name, func(t *testing.T) {
			env := newInvitedEnv(t)
			enter(env, t)
			entered := env.Store.Tenants[identitytest.TenantID].EnteredAt
			if entered == nil || !entered.Equal(env.Clock.Now()) {
				t.Fatalf("entered at %v", entered)
			}
			env.expectInvitationsEnded(t)

			user := env.Directory.Users[anaID]
			user.Enabled = false
			env.Directory.Users[anaID] = user
			env.expectInvitationsEnded(t)
			delete(env.Directory.Users, anaID)
			env.expectInvitationsEnded(t)

			mustApplyState(t, env.Env, domain.StatusSuspended, 1)
			mustApplyState(t, env.Env, domain.StatusActive, 2)
			env.Store.Revocations = nil
			env.expectInvitationsEnded(t)
		})
	}
}

func TestTheListForgetsThePersonOnceSomeoneEntered(t *testing.T) {
	env := newInvitedEnv(t)
	list := func() (query.TenantInvitations, query.InvitationView) {
		t.Helper()
		invitations := query.NewInvitations(env.Deps.Tenants, env.Deps.Invitations, env.Deps.Settings.IsPlatform, env.Clock)
		result, err := invitations.ListInvitations(platformCtx(), query.ListInvitationsInput{TenantID: identitytest.TenantID, Page: page.Request{Limit: 10}})
		if err != nil || len(result.Items) != 1 {
			t.Fatalf("invitations = %+v, %v", result.Items, err)
		}
		return result, result.Items[0]
	}
	if result, got := list(); got.Status != domain.InvitationAccepted || got.Email != anaEmail || got.DisplayName != "Ana" || result.EnteredAt != nil {
		t.Fatalf("before = %+v", got)
	}
	env.Clock.Advance(time.Hour)
	entered := env.Clock.Now()
	env.enterBySSO(t)
	if result, got := list(); got.Status != domain.InvitationAccepted || got.Username != "ana" || got.Email != "" || got.DisplayName != "" ||
		result.EnteredAt == nil || !result.EnteredAt.Equal(entered) {
		t.Fatalf("after = %+v", got)
	}
}

func TestAnInvitationNobodyUsedIsClosedByAnEntry(t *testing.T) {
	now := identitytest.Start
	done := now.Add(-time.Hour)
	open := domain.Invitation{SentAt: done, ExpiresAt: now.Add(time.Hour)}
	awaiting := domain.Invitation{ExpiresAt: now.Add(time.Hour)}
	expired, accepted, cancelled := open, open, open
	expired.ExpiresAt, accepted.AcceptedAt, cancelled.AcceptedAt, cancelled.CancelledAt = now, &done, &done, &done
	for _, tc := range []struct {
		invitation    domain.Invitation
		before, after domain.InvitationStatus
	}{
		{open, domain.InvitationPending, domain.InvitationClosed},
		{awaiting, domain.InvitationAwaiting, domain.InvitationClosed},
		{expired, domain.InvitationExpired, domain.InvitationClosed},
		{accepted, domain.InvitationAccepted, domain.InvitationAccepted},
		{cancelled, domain.InvitationCancelled, domain.InvitationCancelled},
	} {
		if before, after := tc.invitation.ReadStatus(false, now), tc.invitation.ReadStatus(true, now); before != tc.before || after != tc.after {
			t.Errorf("%+v: before %s, after %s", tc.invitation, before, after)
		}
	}
}

// TestASignInFromBeforeTheRecordEndsTheInvitations covers a sign-in Kagi did not record on the tenant, which only the
// engine knows.
func TestASignInFromBeforeTheRecordEndsTheInvitations(t *testing.T) {
	env := newInvitedEnv(t)
	env.Directory.SignedIn[identitytest.TenantID] = true
	env.expectInvitationsEnded(t)
}

func TestAnUnansweredEngineRefusesTheInvitation(t *testing.T) {
	env := newInvitedEnv(t)
	down := errors.New("engine down")
	env.Directory.Fail("HasSignedIn", down)
	if err := env.inviteAnother(); !errors.Is(err, down) {
		t.Fatalf("err = %v", err)
	}
	if len(env.Directory.Users) != 1 {
		t.Fatalf("people = %+v", env.Directory.Users)
	}
}

// TestASignInThatDoesNotEndEntersNothing keeps the invitations open while nobody got a code of the console.
func TestASignInThatDoesNotEndEntersNothing(t *testing.T) {
	env := newInvitedEnv(t)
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
	if env.Store.Tenants[identitytest.TenantID].IsEntered() {
		t.Fatal("a sign-in without a code entered the tenant")
	}
	if err := env.inviteAnother(); err != nil {
		t.Fatal(err)
	}
}

func TestACancelledPersonDoesNotFinishTheSignInUnderWay(t *testing.T) {
	env := newInvitedEnv(t)
	env.ana.Account.MFAEnrolled = true
	step, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	if err = env.cancelAna(); err != nil {
		t.Fatal(err)
	}
	env.ana.Disabled = true
	_, err = env.verify(step.FlowToken, identitytest.Passcode, "")
	expectCode(t, err, domain.ErrFlowExpired)
	if env.Store.Tenants[identitytest.TenantID].IsEntered() {
		t.Fatal("a cancelled person entered the tenant")
	}
}

// TestTheFirstSignInWaitsForTheInvitationUnderWay ends ana's first sign-in while the platform's change still holds the
// tenant: the entry waits for it, and she is no longer there when it goes on.
func TestTheFirstSignInWaitsForTheInvitationUnderWay(t *testing.T) {
	env := newInvitedEnv(t)
	env.ana.Account.MFAEnrolled = true
	opened, err := env.signIn(anaEmail, anaPassword, browser)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	env.Store.FailAudit = func(entry domain.AuditEntry) error {
		if entry.Action != domain.ActionInvitationSent || entry.TenantID != identitytest.TenantID || entry.Result != domain.ResultSuccess {
			return nil
		}
		go func() {
			_, verifyErr := env.verify(opened.FlowToken, identitytest.Passcode, "")
			done <- verifyErr
		}()
		select {
		case verifyErr := <-done:
			t.Errorf("the sign-in went on during the invitation: %v", verifyErr)
		case <-time.After(50 * time.Millisecond):
		}
		env.SignIn.RemovePerson(anaID)
		return nil
	}
	if err = env.inviteAnother(); err != nil {
		t.Fatal(err)
	}
	expectCode(t, <-done, domain.ErrFlowExpired)
	if env.Store.Tenants[identitytest.TenantID].IsEntered() {
		t.Fatal("a removed person entered the tenant")
	}
}

func TestAnEntryIsOfItsTenantOnly(t *testing.T) {
	env := newInvitedEnv(t)
	provisioned := env.Clock.Now()
	other := ids.NewV7()
	env.Store.Tenants[other] = domain.Tenant{ID: other, Status: domain.StatusActive, ProvisionedAt: &provisioned}
	env.enterBySSO(t)
	if _, err := inviteAs(env.Env, other, "caio", "caio@other.test"); err != nil {
		t.Fatal(err)
	}
}
