package command_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const (
	contactEmail     = "contact@acme.test"
	recoveryPassword = "correct horse battery"
)

// newRecoveryEnv has a tenant whose only admin is adminID.
func newRecoveryEnv(t *testing.T) identitytest.Env {
	t.Helper()
	env := newInvitationEnv(t)
	person := env.Directory.Users[adminID]
	person.Enabled, person.MFAEnrolled, person.Email = true, true, "admin@acme.test"
	person.Profiles = []string{domain.ProfileTenantAdmin}
	env.Directory.Users[adminID] = person
	return env
}

func saveContact(t *testing.T, env identitytest.Env, email string) {
	t.Helper()
	if _, err := command.NewSaveRecoveryContact(env.Deps).Execute(tenantCtx(), command.SaveRecoveryContactInput{Actor: admin, Email: email}); err != nil {
		t.Fatal(err)
	}
	env.Mailer.Sent = nil
}

func startRecovery(env identitytest.Env) (domain.Recovery, error) {
	return command.NewStartRecovery(env.Deps).Execute(platformCtx(), command.StartRecoveryInput{Actor: operator, TenantID: identitytest.TenantID})
}

func startRecoveryLink(t *testing.T, env identitytest.Env) string {
	t.Helper()
	if _, err := startRecovery(env); err != nil {
		t.Fatal(err)
	}
	last := env.Mailer.Sent[len(env.Mailer.Sent)-1]
	_, token, found := strings.Cut(last.Text, "#token=")
	if !found || last.To != contactEmail {
		t.Fatalf("message = %+v", last)
	}
	return strings.Fields(token)[0]
}

func acceptRecovery(env identitytest.Env, token string) error {
	return command.NewAcceptRecovery(env.Deps).Execute(context.Background(), command.AcceptRecoveryInput{Client: browser, Token: token, NewPassword: recoveryPassword})
}

func listRecipients(env identitytest.Env) []string {
	to := make([]string, 0, len(env.Mailer.Sent))
	for _, message := range env.Mailer.Sent {
		to = append(to, message.To)
	}
	slices.Sort(to)
	return to
}

func TestThePlatformHasNoWayInWithoutAContact(t *testing.T) {
	env := newRecoveryEnv(t)
	if _, err := startRecovery(env); !errs.HasCode(err, domain.ErrNoRecoveryContact) || len(env.Mailer.Sent) != 0 || len(env.Store.Recoveries) != 0 {
		t.Fatalf("err = %v, sent = %+v", err, env.Mailer.Sent)
	}
}

func TestARecoveryWaitsAndTurnsTheFormerAdminsOff(t *testing.T) {
	env := newRecoveryEnv(t)
	saveContact(t, env, contactEmail)
	token := startRecoveryLink(t, env)
	if to := listRecipients(env); !slices.Equal(to, []string{"admin@acme.test", contactEmail}) {
		t.Fatalf("told = %v", to)
	}
	if _, err := startRecovery(env); !errs.HasCode(err, errs.Conflict) {
		t.Fatalf("a second one = %v", err)
	}
	env.Clock.Advance(domain.RecoveryWait - time.Second)
	if err := acceptRecovery(env, token); !errs.HasCode(err, domain.ErrRecoveryWaiting) || !env.Directory.Users[adminID].Enabled {
		t.Fatalf("before the wait = %v", err)
	}
	env.Clock.Advance(time.Second)
	if err := acceptRecovery(env, token); err != nil {
		t.Fatal(err)
	}
	if env.Directory.Users[adminID].Enabled {
		t.Error("the former admin still gets in")
	}
	var recovered domain.User
	for _, u := range env.Directory.Users {
		if u.Email == contactEmail {
			recovered = u
		}
	}
	if !recovered.Enabled || recovered.MFAEnrolled || !slices.Equal(recovered.Profiles, []string{domain.ProfileTenantAdmin}) {
		t.Errorf("recovered = %+v", recovered)
	}
	if len(env.Store.RecoveryContacts) != 0 {
		t.Error("the contact stays after it was used")
	}
	if err := acceptRecovery(env, token); !errs.HasCode(err, domain.ErrRecoveryExpired) {
		t.Errorf("the link again = %v", err)
	}
}

func TestAPersonWithTheContactsEmailStartsOver(t *testing.T) {
	env := newRecoveryEnv(t)
	person := env.Directory.Users[adminID]
	person.Email = contactEmail
	env.Directory.Users[adminID] = person
	saveContact(t, env, contactEmail)
	token := startRecoveryLink(t, env)
	env.Clock.Advance(domain.RecoveryWait)
	if err := acceptRecovery(env, token); err != nil {
		t.Fatal(err)
	}
	if got := env.Directory.Users[adminID]; !got.Enabled || got.MFAEnrolled || got.Username != person.Username {
		t.Fatalf("person = %+v", got)
	}
}

func TestARecoveryLinkStopsWorking(t *testing.T) {
	for name, stop := range map[string]func(t *testing.T, env identitytest.Env) error{
		"an admin cancels it": func(_ *testing.T, env identitytest.Env) error {
			return command.NewCancelRecovery(env.Deps).Execute(tenantCtx(), admin)
		},
		"the contact changes": func(t *testing.T, env identitytest.Env) error {
			saveContact(t, env, "other@acme.test")
			return nil
		},
		"the contact is removed": func(_ *testing.T, env identitytest.Env) error {
			return command.NewDeleteRecoveryContact(env.Deps).Execute(tenantCtx(), admin)
		},
		"the tenant is suspended and comes back": func(_ *testing.T, env identitytest.Env) error {
			if _, err := applyState(env, domain.StatusSuspended, 10, "kura"); err != nil {
				return err
			}
			_, err := applyState(env, domain.StatusActive, 11, "kura")
			return err
		},
		"it expires": func(_ *testing.T, env identitytest.Env) error {
			env.Clock.Advance(env.Deps.Settings.Invitation.TTL)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newRecoveryEnv(t)
			saveContact(t, env, contactEmail)
			token := startRecoveryLink(t, env)
			if err := stop(t, env); err != nil {
				t.Fatal(err)
			}
			env.Clock.Advance(domain.RecoveryWait)
			if err := acceptRecovery(env, token); !errs.HasCode(err, domain.ErrRecoveryExpired) || !env.Directory.Users[adminID].Enabled {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestAClosedTenantForgetsItsContact(t *testing.T) {
	env := newRecoveryEnv(t)
	saveContact(t, env, contactEmail)
	if _, err := applyState(env, domain.StatusClosed, 10, "kura"); err != nil {
		t.Fatal(err)
	}
	if len(env.Store.RecoveryContacts) != 0 {
		t.Fatalf("contacts = %+v", env.Store.RecoveryContacts)
	}
}

func TestOnlyWhoHoldsTheWholeTenantAdminSetsTheContact(t *testing.T) {
	env := newRecoveryEnv(t)
	person := env.Directory.Users[adminID]
	person.EffectiveScopes = []string{"kagi:recovery:write"}
	env.Directory.Users[adminID] = person
	app := domain.Actor{Subject: "app", ClientID: identitytest.TenantID.String() + ".erp", TenantID: identitytest.TenantID, Caller: auth.CallerApp, Channel: domain.ChannelAPI}
	for name, attempt := range map[string]struct {
		actor domain.Actor
		want  errs.Definition
	}{"a person without it": {admin, domain.ErrScopeNotHeld}, "an app": {app, errs.InsufficientScope}} {
		_, err := command.NewSaveRecoveryContact(env.Deps).Execute(tenantCtx(), command.SaveRecoveryContactInput{Actor: attempt.actor, Email: contactEmail})
		if !errs.HasCode(err, attempt.want) || len(env.Store.RecoveryContacts) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAChangedContactWarnsTheFormerOneAndTheAdmins(t *testing.T) {
	env := newRecoveryEnv(t)
	saveContact(t, env, contactEmail)
	if _, err := command.NewSaveRecoveryContact(env.Deps).Execute(tenantCtx(), command.SaveRecoveryContactInput{Actor: admin, Email: "other@acme.test"}); err != nil {
		t.Fatal(err)
	}
	if to := listRecipients(env); !slices.Equal(to, []string{"admin@acme.test", contactEmail, "other@acme.test"}) {
		t.Fatalf("told = %v", to)
	}
}

func TestARecoveryDoesNotStartWhenNobodyIsWarned(t *testing.T) {
	env := newRecoveryEnv(t)
	saveContact(t, env, contactEmail)
	env.Mailer.Fail = context.DeadlineExceeded
	if _, err := startRecovery(env); !errs.HasCode(err, domain.ErrMessagingDelivery) {
		t.Fatalf("err = %v", err)
	}
}
