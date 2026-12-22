package command_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const (
	biaEmail    = "bia@acme.test"
	biaPassword = "a long passphrase of bia"
)

func invite(env identitytest.Env) (domain.Invitation, error) {
	return inviteAs(env, identitytest.TenantID, "bia", biaEmail)
}

func inviteAs(env identitytest.Env, tenantID ids.UUID, username, email string) (domain.Invitation, error) {
	return command.NewInviteFirstAdmin(env.Deps).Execute(platformCtx(), command.InviteFirstAdminInput{
		Actor: operator, TenantID: tenantID, Username: username, Email: email,
	})
}

func resend(env identitytest.Env, id ids.UUID) (domain.Invitation, error) {
	return command.NewResendInvitation(env.Deps).Execute(platformCtx(), buildInvitationAction(id))
}

func cancel(env identitytest.Env, id ids.UUID) (domain.Invitation, error) {
	return command.NewCancelInvitation(env.Deps).Execute(platformCtx(), buildInvitationAction(id))
}

func buildInvitationAction(id ids.UUID) command.InvitationActionInput {
	return command.InvitationActionInput{Actor: operator, TenantID: identitytest.TenantID, InvitationID: id}
}

func accept(env identitytest.Env, token, password string) error {
	return command.NewAcceptInvitation(env.Deps).Execute(context.Background(), command.AcceptInvitationInput{Client: browser, Token: token, NewPassword: password})
}

func mustInvite(t *testing.T, env identitytest.Env) (domain.Invitation, string) {
	t.Helper()
	invitation, err := invite(env)
	if err != nil {
		t.Fatal(err)
	}
	return invitation, readInvitationToken(t, env)
}

// readInvitationToken answers the token of the last link sent, as the console reads it from the page's fragment.
func readInvitationToken(t *testing.T, env identitytest.Env) string {
	t.Helper()
	if len(env.Mailer.Sent) == 0 {
		t.Fatal("no invitation sent")
	}
	_, token, ok := strings.Cut(env.Mailer.Sent[len(env.Mailer.Sent)-1].Text, "https://console.kumi.test/accept-invitation#token=")
	if !ok {
		t.Fatalf("no link in %q", env.Mailer.Sent[len(env.Mailer.Sent)-1].Text)
	}
	return strings.Fields(token)[0]
}

// countInvited is how many people the invitations created: the tenant has the admin and the platform the operator.
func countInvited(env identitytest.Env) int {
	n := 0
	for id := range env.Directory.Users {
		if id != adminID && id != operatorID {
			n++
		}
	}
	return n
}

func newInvitationEnv(t *testing.T) identitytest.Env {
	t.Helper()
	env := newEnv()
	env.Mailer.Sends = true
	provision(t, env, identitytest.TenantID)
	env.Store.Audit = nil
	return env
}

// checkBothTrails expects the last change in the customer's trail, as an operator's, and in the platform's, as its own.
func checkBothTrails(t *testing.T, env identitytest.Env, action string, result domain.Result, targetID string) {
	t.Helper()
	if len(env.Store.Audit) != 2 {
		t.Fatalf("%s: audit = %+v", action, env.Store.Audit)
	}
	own, platform := env.Store.Audit[0], env.Store.Audit[1]
	if own.TenantID != identitytest.TenantID || own.Action != action || own.Result != result || own.TargetType != domain.TargetUser ||
		own.TargetID != targetID || !own.ByOperator || own.Actor != operator {
		t.Errorf("%s in the customer's trail = %+v", action, own)
	}
	if platform.TenantID != identitytest.PlatformID || platform.Action != action || platform.Result != result || platform.TargetType != domain.TargetTenant ||
		platform.TargetID != identitytest.TenantID.String() || platform.ByOperator || platform.ErrorCode != own.ErrorCode {
		t.Errorf("%s in the platform's trail = %+v", action, platform)
	}
	env.Store.Audit = nil
}

func TestTheInvitationsAuditInBothTrails(t *testing.T) {
	env := newInvitationEnv(t)
	invitation, _ := mustInvite(t, env)
	id := invitation.ID.String()
	checkBothTrails(t, env, domain.ActionInvitationSent, domain.ResultSuccess, id)
	if _, err := resend(env, invitation.ID); err != nil {
		t.Fatal(err)
	}
	checkBothTrails(t, env, domain.ActionInvitationResent, domain.ResultSuccess, id)
	if _, err := cancel(env, invitation.ID); err != nil {
		t.Fatal(err)
	}
	checkBothTrails(t, env, domain.ActionInvitationCancelled, domain.ResultSuccess, id)
	if _, err := cancel(env, invitation.ID); !errs.HasCode(err, domain.ErrInvitationClosed) {
		t.Fatalf("cancelled twice = %v", err)
	}
	checkBothTrails(t, env, domain.ActionInvitationCancelled, domain.ResultFailure, id)
	if _, err := resend(env, invitation.ID); !errs.HasCode(err, domain.ErrInvitationClosed) {
		t.Fatalf("resent after the cancellation = %v", err)
	}
	checkBothTrails(t, env, domain.ActionInvitationResent, domain.ResultFailure, id)
}

func TestTheInvitedPersonBecomesTheAdminWithThePasswordTheyChose(t *testing.T) {
	env := newInvitationEnv(t)
	invitation, token := mustInvite(t, env)
	sent := env.Mailer.Sent[0]
	if sent.To != biaEmail || !strings.Contains(sent.HTML, token) || !strings.Contains(sent.Text, "72 hours") {
		t.Fatalf("message = %+v", sent)
	}
	if countInvited(env) != 0 {
		t.Fatal("the person exists before they accept")
	}
	env.Store.Audit = nil
	if err := accept(env, token, "short"); !errs.HasCode(err, domain.ErrPasswordPolicyViolation) {
		t.Fatalf("a short password = %v", err)
	}
	if err := accept(env, token, biaPassword); err != nil {
		t.Fatal(err)
	}
	person := env.Directory.Users[invitation.ID]
	if person.TenantID != identitytest.TenantID || person.Username != "bia" || person.Email != biaEmail || !person.Enabled ||
		!person.TemporaryPasswordExpiresAt.IsZero() || !slices.Equal(person.Profiles, []string{domain.ProfileTenantAdmin}) ||
		!slices.Contains(person.EffectiveScopes, "kagi:users:write") || slices.Contains(person.EffectiveScopes, "kagi:tenants:onboard") {
		t.Fatalf("person = %+v", person)
	}
	if env.Store.Tenants[identitytest.TenantID].IsEntered() {
		t.Fatal("accepting entered the tenant")
	}
	for i, want := range []domain.Result{domain.ResultFailure, domain.ResultSuccess} {
		entry := env.Store.Audit[i]
		if entry.TenantID != identitytest.TenantID || entry.Action != domain.ActionInvitationAccepted || entry.Result != want ||
			entry.Actor.Subject != invitation.ID.String() || entry.Actor.IP != browser.IP || entry.ByOperator {
			t.Errorf("entry = %+v", entry)
		}
	}
	if err := accept(env, token, "another long passphrase"); !errs.HasCode(err, domain.ErrInvitationExpired) {
		t.Fatalf("the link worked twice: %v", err)
	}
	if _, err := resend(env, invitation.ID); !errs.HasCode(err, domain.ErrInvitationClosed) {
		t.Fatalf("resent after they accepted = %v", err)
	}
}

func TestALinkStopsWorking(t *testing.T) {
	for name, end := range map[string]func(*testing.T, identitytest.Env, domain.Invitation){
		"when it expires": func(_ *testing.T, env identitytest.Env, _ domain.Invitation) { env.Clock.Advance(72 * time.Hour) },
		"with a new one of the same invitation": func(t *testing.T, env identitytest.Env, i domain.Invitation) {
			if _, err := resend(env, i.ID); err != nil {
				t.Fatal(err)
			}
		},
		"with a new invitation": func(t *testing.T, env identitytest.Env, _ domain.Invitation) { mustInvite(t, env) },
		"when it is cancelled": func(t *testing.T, env identitytest.Env, i domain.Invitation) {
			if _, err := cancel(env, i.ID); err != nil {
				t.Fatal(err)
			}
		},
		"when anyone enters the tenant": func(t *testing.T, env identitytest.Env, _ domain.Invitation) {
			err := env.Store.RunInTx(tenantCtx(), func(ctx context.Context) error {
				return env.Store.RecordEntry(ctx, identitytest.TenantID, anaID, env.Clock.Now())
			})
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newInvitationEnv(t)
			invitation, token := mustInvite(t, env)
			end(t, env, invitation)
			if err := accept(env, token, biaPassword); !errs.HasCode(err, domain.ErrInvitationExpired) {
				t.Fatalf("err = %v", err)
			}
			if countInvited(env) != 0 {
				t.Fatalf("people = %+v", env.Directory.Users)
			}
		})
	}
}

func TestATokenNobodySentIsNotAudited(t *testing.T) {
	env := newInvitationEnv(t)
	if err := accept(env, "never-issued", biaPassword); !errs.HasCode(err, domain.ErrInvitationExpired) {
		t.Fatalf("err = %v", err)
	}
	if len(env.Store.Audit) != 0 {
		t.Fatalf("audit = %+v", env.Store.Audit)
	}
}

func TestAnExpiredInvitationIsSentAgain(t *testing.T) {
	env := newInvitationEnv(t)
	invitation, _ := mustInvite(t, env)
	env.Clock.Advance(100 * time.Hour)
	again, err := resend(env, invitation.ID)
	if err != nil || again.ID != invitation.ID || !again.ExpiresAt.Equal(env.Clock.Now().Add(72*time.Hour)) {
		t.Fatalf("again = %+v, %v", again, err)
	}
	if err = accept(env, readInvitationToken(t, env), biaPassword); err != nil {
		t.Fatal(err)
	}
}

// TestATenantHasOneInvitation invites again while a person accepted and did not enter: the same email is free again,
// the former person is gone with their tokens, and both trails tell it.
func TestATenantHasOneInvitation(t *testing.T) {
	env := newInvitationEnv(t)
	former, token := mustInvite(t, env)
	if err := accept(env, token, biaPassword); err != nil {
		t.Fatal(err)
	}
	env.Store.Audit = nil
	current, token := mustInvite(t, env)
	if env.Store.Invitations[former.ID].CancelledAt == nil || env.Store.Invitations[current.ID].CancelledAt != nil {
		t.Fatalf("invitations = %+v", env.Store.Invitations)
	}
	if countInvited(env) != 0 {
		t.Fatalf("people = %+v", env.Directory.Users)
	}
	if len(env.Store.Revocations) != 1 || env.Store.Revocations[0].Subject != former.ID.String() {
		t.Fatalf("revocations = %+v", env.Store.Revocations)
	}
	want := []string{"invitation.cancelled:success", "invitation.cancelled:success", "invitation.sent:success", "invitation.sent:success"}
	if got := env.Store.ListActions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v", got)
	}
	if err := accept(env, token, biaPassword); err != nil {
		t.Fatal(err)
	}
}

func TestCancellingRemovesWhoAcceptedAndDidNotEnter(t *testing.T) {
	env := newInvitationEnv(t)
	invitation, token := mustInvite(t, env)
	if err := accept(env, token, biaPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := cancel(env, invitation.ID); err != nil {
		t.Fatal(err)
	}
	if countInvited(env) != 0 || len(env.Store.Revocations) != 1 {
		t.Fatalf("people = %+v, revocations = %+v", env.Directory.Users, env.Store.Revocations)
	}
}

func TestAnInvitationNobodyCouldReceiveIsNotMade(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(identitytest.Env)
		want    errs.Definition
	}{
		"without an email provider": {func(env identitytest.Env) { env.Mailer.Sends = false }, domain.ErrInvitationEmailOff},
		"a refused message":         {func(env identitytest.Env) { env.Mailer.Fail = errors.New("550 refused") }, domain.ErrMessagingDelivery},
		"an email of another tenant": {func(env identitytest.Env) {
			env.Directory.Users[anaID] = domain.User{ID: anaID, TenantID: identitytest.PlatformID, Username: "ana", Email: "caio@acme.test"}
		}, domain.ErrEmailUnavailable},
		"a username of the tenant": {func(env identitytest.Env) {
			env.Directory.Users[anaID] = domain.User{ID: anaID, TenantID: identitytest.TenantID, Username: "caio"}
		}, errs.Conflict},
	} {
		t.Run(name, func(t *testing.T) {
			env := newInvitationEnv(t)
			former, token := mustInvite(t, env)
			if err := accept(env, token, biaPassword); err != nil {
				t.Fatal(err)
			}
			env.Store.Audit = nil
			tc.prepare(env)
			if _, err := inviteAs(env, identitytest.TenantID, "caio", "caio@acme.test"); !errs.HasCode(err, tc.want) {
				t.Fatalf("err = %v, want %s", err, tc.want.Code)
			}
			if len(env.Store.Invitations) != 1 || env.Store.Invitations[former.ID].CancelledAt != nil || env.Directory.Users[former.ID].Username != "bia" {
				t.Fatalf("the former invitation changed: %+v, people %+v", env.Store.Invitations, env.Directory.Users)
			}
			want := []string{"invitation.sent:failure", "invitation.sent:failure"}
			if got := env.Store.ListActions(); !slices.Equal(got, want) || env.Store.Audit[0].ErrorCode != string(tc.want.Code) {
				t.Fatalf("audit = %+v", env.Store.Audit)
			}
		})
	}
}

// TestTheTrailsKeepNoLink reads every entry of an invitation, from the operator's side and from the person's.
func TestTheTrailsKeepNoLink(t *testing.T) {
	env := newInvitationEnv(t)
	_, token := mustInvite(t, env)
	if err := accept(env, token, biaPassword); err != nil {
		t.Fatal(err)
	}
	for _, entry := range env.Store.Audit {
		if text := fmt.Sprintf("%+v", entry); strings.Contains(text, token) || strings.Contains(text, biaPassword) || strings.Contains(text, biaEmail) {
			t.Errorf("entry = %s", text)
		}
	}
	for _, invitation := range env.Store.Invitations {
		if strings.Contains(fmt.Sprintf("%+v %s", invitation, invitation.TokenHash), token) {
			t.Errorf("invitation = %+v", invitation)
		}
	}
}

func TestAnInvitationOfASuspendedTenantWaits(t *testing.T) {
	env := newInvitationEnv(t)
	_, token := mustInvite(t, env)
	mustApplyState(t, env, domain.StatusSuspended, 1)
	if err := accept(env, token, biaPassword); !errs.HasCode(err, domain.ErrTenantUnavailable) {
		t.Fatalf("err = %v", err)
	}
	mustApplyState(t, env, domain.StatusActive, 2)
	if err := accept(env, token, biaPassword); err != nil {
		t.Fatal(err)
	}
}

// TestAnAcceptThatFailedHalfwayWorksAgain fails the database after the engine already has the person.
func TestAnAcceptThatFailedHalfwayWorksAgain(t *testing.T) {
	env := newInvitationEnv(t)
	invitation, token := mustInvite(t, env)
	down := errors.New("trail down")
	env.Store.FailAudit = func(entry domain.AuditEntry) error {
		if entry.Result == domain.ResultSuccess {
			return down
		}
		return nil
	}
	if err := accept(env, token, biaPassword); !errors.Is(err, down) {
		t.Fatalf("err = %v", err)
	}
	env.Store.FailAudit = nil
	if err := accept(env, token, biaPassword); err != nil {
		t.Fatal(err)
	}
	if countInvited(env) != 1 || env.Store.Invitations[invitation.ID].AcceptedAt == nil {
		t.Fatalf("people = %+v, invitations = %+v", env.Directory.Users, env.Store.Invitations)
	}
}

// TestTheInvitationKeepsNothingWhenOneTrailFails follows ADR 41 section 7: the invitation and the two entries are one
// transaction, so the customer's trail never has one the platform's lacks.
func TestTheInvitationKeepsNothingWhenOneTrailFails(t *testing.T) {
	for name, trail := range map[string]ids.UUID{"the platform's": identitytest.PlatformID, "the customer's": identitytest.TenantID} {
		t.Run(name, func(t *testing.T) {
			env := newInvitationEnv(t)
			down := errors.New("trail down")
			env.Store.FailAudit = func(entry domain.AuditEntry) error {
				if entry.TenantID == trail && entry.Result == domain.ResultSuccess {
					return down
				}
				return nil
			}
			if _, err := invite(env); !errors.Is(err, down) {
				t.Fatalf("err = %v", err)
			}
			if len(env.Store.Invitations) != 0 {
				t.Fatalf("invitations = %+v", env.Store.Invitations)
			}
			want := []string{"invitation.sent:failure", "invitation.sent:failure"}
			if got := env.Store.ListActions(); !slices.Equal(got, want) || env.Store.Audit[0].TenantID == env.Store.Audit[1].TenantID {
				t.Fatalf("audit = %+v", env.Store.Audit)
			}
		})
	}
}

// TestOnlyThePlatformActingInAnotherTenantIsAnOperator covers every change the platform makes in a customer tenant, and
// what is not one: the customer's own changes, the platform's in itself and Kagi's workers (ADR 41 section 6).
func TestOnlyThePlatformActingInAnotherTenantIsAnOperator(t *testing.T) {
	env := newEnv()
	env.Mailer.Sends = true
	mustApplyState(t, env, domain.StatusActive, 1, "kiroku")
	if _, err := invite(env); err != nil {
		t.Fatal(err)
	}
	claimDomain(t, env, tenantCtx(), "acme.com")
	release := command.ReleaseTenantDomainInput{Actor: operator, TenantID: identitytest.TenantID, Domain: "acme.com"}
	if err := command.NewReleaseTenantDomain(env.Deps).Execute(platformCtx(), release); err != nil {
		t.Fatal(err)
	}
	if err := command.NewReleaseTenantDomain(env.Deps).Execute(platformCtx(), release); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("released twice = %v", err)
	}
	mustApplyState(t, env, domain.StatusSuspended, 2, "kiroku")
	createUser(t, env)
	provision(t, env, identitytest.PlatformID)
	if _, err := command.NewCreateUser(env.Deps).Execute(platformCtx(), command.CreateUserInput{Actor: operator, Username: "colleague", Password: "correct horse battery"}); err != nil {
		t.Fatal(err)
	}

	byOperator := map[string]bool{}
	for _, entry := range env.Store.Audit {
		want := entry.TenantID == identitytest.TenantID && (entry.Actor == operator || entry.Actor == kanri)
		if entry.ByOperator != want {
			t.Errorf("by operator = %v in %+v", entry.ByOperator, entry)
		}
		if entry.ByOperator {
			byOperator[entry.Action+":"+string(entry.Result)] = true
		}
	}
	for _, want := range []string{
		"tenant.provisioned:success", "tenant.activated:success", "tenant.products_updated:success", "tenant.suspended:success",
		"invitation.sent:success", "domain.released:success", "domain.released:failure",
	} {
		if !byOperator[want] {
			t.Errorf("%s is not an operator's: %v", want, byOperator)
		}
	}
}
