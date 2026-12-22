package command_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const operatorScope = "kagi:tenants:invite"

// newTwoOperatorEnv asks for a second operator, and has two confirmed ones.
func newTwoOperatorEnv(t *testing.T) (identitytest.Env, domain.Actor) {
	t.Helper()
	env := newInvitationEnv(t)
	env.Deps.Settings.SecondOperatorOff = false
	provision(t, env, identitytest.PlatformID)
	first := env.Directory.Users[operatorID]
	first.Enabled, first.MFAEnrolled = true, true
	env.Directory.Users[operatorID] = first
	return env, seedOperator(env, "bruno")
}

func seedOperator(env identitytest.Env, username string) domain.Actor {
	id := ids.NewV7()
	profiles := []string{domain.ProfileTenantAdmin, domain.ProfilePlatformOperator}
	env.Directory.Users[id] = domain.User{
		ID: id, TenantID: identitytest.PlatformID, Username: username, Enabled: true, MFAEnrolled: true, Profiles: profiles,
		EffectiveScopes: env.Deps.Catalog.ComputeEffectiveScopes(profiles, nil, true),
	}
	return buildOperator(id)
}

func buildOperator(id ids.UUID) domain.Actor {
	return domain.Actor{Subject: id.String(), ClientID: "platform.console", TenantID: identitytest.PlatformID, Caller: auth.CallerOperator, Channel: domain.ChannelAPI, MFA: true}
}

func addColleague(t *testing.T, env identitytest.Env, by domain.Actor, profiles, scopes []string) domain.User {
	t.Helper()
	user, err := command.NewCreateUser(env.Deps).Execute(platformCtx(), command.CreateUserInput{
		Actor: by, Username: "carla", Password: "correct horse battery", Profiles: profiles, Scopes: scopes,
	})
	if err != nil {
		t.Fatal(err)
	}
	stored := env.Directory.Users[user.ID]
	stored.MFAEnrolled = true
	env.Directory.Users[user.ID] = stored
	return stored
}

func readRequest(t *testing.T, env identitytest.Env, userID ids.UUID) domain.OperatorRequest {
	t.Helper()
	request := env.Store.Operators[userID].Request
	if request == nil {
		t.Fatalf("no request for %s", userID)
	}
	return *request
}

func confirmOperator(env identitytest.Env, by domain.Actor, requestID ids.UUID) error {
	_, err := command.NewConfirmOperator(env.Deps).Execute(platformCtx(), command.ConfirmOperatorInput{Actor: by, RequestID: requestID})
	return err
}

func isOperator(env identitytest.Env, userID ids.UUID) bool {
	return slices.Contains(env.Directory.Users[userID].EffectiveScopes, operatorScope)
}

// TestNoWayOfGivingOperatorAccessWorksAlone goes through every write that can give a person an operator scope.
func TestNoWayOfGivingOperatorAccessWorksAlone(t *testing.T) {
	updateAccess := func(t *testing.T, env identitytest.Env, id ids.UUID, profiles, scopes []string) {
		if _, err := command.NewUpdateUserAccess(env.Deps).Execute(platformCtx(), command.UpdateUserAccessInput{Actor: operator, UserID: id, Profiles: profiles, Scopes: scopes}); err != nil {
			t.Fatal(err)
		}
	}
	for name, give := range map[string]func(t *testing.T, env identitytest.Env) ids.UUID{
		"a new person": func(t *testing.T, env identitytest.Env) ids.UUID {
			return addColleague(t, env, operator, []string{domain.ProfilePlatformOperator}, nil).ID
		},
		"the profile": func(t *testing.T, env identitytest.Env) ids.UUID {
			id := addColleague(t, env, operator, nil, nil).ID
			updateAccess(t, env, id, []string{domain.ProfilePlatformOperator}, nil)
			return id
		},
		"a loose scope": func(t *testing.T, env identitytest.Env) ids.UUID {
			id := addColleague(t, env, operator, nil, nil).ID
			updateAccess(t, env, id, nil, []string{operatorScope})
			return id
		},
		"a profile that changed": func(t *testing.T, env identitytest.Env) ids.UUID {
			in := command.ProfileInput{Actor: operator, Name: "support", Scopes: []string{"kagi:users:read"}}
			if _, err := command.NewCreateProfile(env.Deps).Execute(platformCtx(), in); err != nil {
				t.Fatal(err)
			}
			id := addColleague(t, env, operator, []string{"support"}, nil).ID
			in.Scopes = append(in.Scopes, operatorScope)
			if _, err := command.NewReplaceProfile(env.Deps).Execute(platformCtx(), in); err != nil {
				t.Fatal(err)
			}
			return id
		},
	} {
		t.Run(name, func(t *testing.T) {
			env, second := newTwoOperatorEnv(t)
			id := give(t, env)
			if isOperator(env, id) {
				t.Fatal("in force without a second operator")
			}
			if _, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background()); err != nil || isOperator(env, id) {
				t.Fatalf("in force after a start: %v", err)
			}
			request := readRequest(t, env, id)
			if err := confirmOperator(env, operator, request.ID); !errs.HasCode(err, domain.ErrNotConfirmable) || isOperator(env, id) {
				t.Fatalf("confirmed by who asked = %v", err)
			}
			if err := confirmOperator(env, second, request.ID); err != nil || !isOperator(env, id) {
				t.Fatalf("confirmed by the second = %v, %v", err, env.Directory.Users[id].EffectiveScopes)
			}
			if _, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background()); err != nil || !isOperator(env, id) {
				t.Fatalf("lost at the next start: %v", err)
			}
		})
	}
}

func TestAnAccountOfTheSamePersonDoesNotConfirm(t *testing.T) {
	env, _ := newTwoOperatorEnv(t)
	other := addColleague(t, env, operator, []string{domain.ProfileTenantAdmin, domain.ProfilePlatformOperator}, nil)
	request := readRequest(t, env, other.ID)
	if err := confirmOperator(env, buildOperator(other.ID), request.ID); err == nil || isOperator(env, other.ID) {
		t.Fatalf("the person confirmed themselves: %v", err)
	}
	env.Clock.Set(env.Clock.Now().Add(domain.ConfirmationTTL))
	in := command.UpdateUserAccessInput{Actor: buildOperator(other.ID), UserID: other.ID, Profiles: other.Profiles}
	if _, err := command.NewUpdateUserAccess(env.Deps).Execute(platformCtx(), in); err != nil {
		t.Fatal(err)
	}
	if again := readRequest(t, env, other.ID); again.ID != request.ID {
		t.Fatalf("who does not hold the scopes asked for them: %+v", again)
	}
	if err := confirmOperator(env, operator, request.ID); !errs.HasCode(err, domain.ErrNotConfirmable) || isOperator(env, other.ID) {
		t.Fatalf("who asked confirmed an expired request: %v", err)
	}
}

func TestARequestThatGrewKeepsWhoAskedOut(t *testing.T) {
	env, second := newTwoOperatorEnv(t)
	person := addColleague(t, env, operator, nil, []string{operatorScope})
	seen := readRequest(t, env, person.ID)
	in := command.UpdateUserAccessInput{Actor: second, UserID: person.ID, Scopes: []string{operatorScope, "kagi:keys:write"}}
	if _, err := command.NewUpdateUserAccess(env.Deps).Execute(platformCtx(), in); err != nil {
		t.Fatal(err)
	}
	if err := confirmOperator(env, second, seen.ID); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("a request that changed was confirmed: %v", err)
	}
	grown := readRequest(t, env, person.ID)
	for _, actor := range []domain.Actor{operator, second} {
		if err := confirmOperator(env, actor, grown.ID); !errs.HasCode(err, domain.ErrNotConfirmable) {
			t.Fatalf("%s confirmed what they asked for: %v", actor.Subject, err)
		}
	}
	if err := confirmOperator(env, seedOperator(env, "duda"), grown.ID); err != nil || !isOperator(env, person.ID) {
		t.Fatalf("a third operator = %v", err)
	}
}

// TestAnOperatorWithAnotherWayInIsConfirmedAgain covers the account that comes back and the one whose factor another
// person cleared.
func TestAnOperatorWithAnotherWayInIsConfirmedAgain(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, env identitytest.Env, id ids.UUID){
		"restored": func(t *testing.T, env identitytest.Env, id ids.UUID) {
			in := command.UserActionInput{Actor: operator, UserID: id}
			if _, err := command.NewDisableUser(env.Deps).Execute(platformCtx(), in); err != nil {
				t.Fatal(err)
			}
			if _, err := command.NewEnableUser(env.Deps).Execute(platformCtx(), in); err != nil {
				t.Fatal(err)
			}
		},
		"new second factor": func(t *testing.T, env identitytest.Env, id ids.UUID) {
			if _, err := command.NewResetUserMFA(env.Deps).Execute(platformCtx(), command.UserActionInput{Actor: operator, UserID: id}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			env, second := newTwoOperatorEnv(t)
			third := seedOperator(env, "duda")
			id, _ := ids.Parse(second.Subject)
			change(t, env, id)
			if isOperator(env, id) {
				t.Fatal("still an operator")
			}
			request := readRequest(t, env, id)
			if err := confirmOperator(env, operator, request.ID); !errs.HasCode(err, domain.ErrNotConfirmable) {
				t.Fatalf("confirmed by who asked = %v", err)
			}
			if name == "new second factor" {
				if err := confirmOperator(env, third, request.ID); !errs.HasCode(err, domain.ErrOperatorNotReady) {
					t.Fatalf("confirmed without a second factor = %v", err)
				}
				person := env.Directory.Users[id]
				person.MFAEnrolled = true
				env.Directory.Users[id] = person
			}
			if err := confirmOperator(env, third, request.ID); err != nil || !isOperator(env, id) {
				t.Fatalf("confirmed = %v", err)
			}
		})
	}
}

// TestTheOperatorsOfTheConfigurationNeedNobody keeps an installation of one operator open, and its first two from
// waiting for each other.
func TestTheOperatorsOfTheConfigurationNeedNobody(t *testing.T) {
	env := identitytest.NewEnv()
	env.Deps.Settings.SecondOperatorOff = false
	provision(t, env, identitytest.PlatformID)
	for _, name := range []string{"ana", "bruno"} {
		in := command.BootstrapAdminInput{Username: name, Email: name + "@kumi.test", Password: "correct horse battery"}
		if created, err := command.NewBootstrapAdmin(env.Deps).Execute(context.Background(), in); err != nil || !created {
			t.Fatalf("%s: %v, %v", name, created, err)
		}
	}
	if confirmed, err := command.NewReconcileOperators(env.Deps).Execute(context.Background()); err != nil || confirmed != 2 {
		t.Fatalf("confirmed = %d, %v", confirmed, err)
	}
}

func TestWhoWasConfirmedAloneWaitsOnceTheInstallationAsks(t *testing.T) {
	env, second := newTwoOperatorEnv(t)
	env.Deps.Settings.SecondOperatorOff = true
	person := addColleague(t, env, operator, []string{domain.ProfilePlatformOperator}, nil)
	if !isOperator(env, person.ID) || !env.Store.Operators[person.ID].Alone {
		t.Fatalf("one person = %+v", env.Store.Operators[person.ID])
	}
	env.Deps.Settings.SecondOperatorOff = false
	if _, err := command.NewReconcileOperators(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := command.NewReconcileProfiles(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	secondID, _ := ids.Parse(second.Subject)
	if isOperator(env, person.ID) || !isOperator(env, operatorID) || !isOperator(env, secondID) {
		t.Fatal("only who was confirmed alone waits")
	}
	request := readRequest(t, env, person.ID)
	if err := confirmOperator(env, operator, request.ID); !errs.HasCode(err, domain.ErrNotConfirmable) {
		t.Fatalf("confirmed by who gave it = %v", err)
	}
	if err := confirmOperator(env, second, request.ID); err != nil || !isOperator(env, person.ID) {
		t.Fatalf("confirmed = %v", err)
	}
}

func TestAnInvitationGoesOutWhenAnotherOperatorConfirms(t *testing.T) {
	env, second := newTwoOperatorEnv(t)
	env.Store.Audit = nil
	confirm := func(by domain.Actor, id ids.UUID) (domain.Invitation, error) {
		in := buildInvitationAction(id)
		in.Actor = by
		return command.NewConfirmInvitation(env.Deps).Execute(platformCtx(), in)
	}
	asked, err := invite(env)
	if err != nil || asked.IsSent() || len(env.Mailer.Sent) != 0 {
		t.Fatalf("asked = %+v, %v, mail = %d", asked, err, len(env.Mailer.Sent))
	}
	checkBothTrails(t, env, domain.ActionInvitationRequested, domain.ResultSuccess, asked.ID.String())
	if _, err = resend(env, asked.ID); !errs.HasCode(err, domain.ErrNotConfirmable) {
		t.Fatalf("sent again before the confirmation = %v", err)
	}
	if _, err = confirm(operator, asked.ID); !errs.HasCode(err, domain.ErrNotConfirmable) || len(env.Mailer.Sent) != 0 {
		t.Fatalf("confirmed by who asked = %v", err)
	}
	env.Clock.Set(env.Clock.Now().Add(domain.ConfirmationTTL))
	if _, err = confirm(second, asked.ID); !errs.HasCode(err, domain.ErrNotConfirmable) || len(env.Mailer.Sent) != 0 {
		t.Fatalf("confirmed an expired request = %v", err)
	}
	again, err := invite(env)
	if err != nil {
		t.Fatal(err)
	}
	env.Clock.Set(env.Clock.Now().Add(time.Hour))
	sent, err := confirm(second, again.ID)
	if err != nil || !sent.IsSent() || sent.RequestedBy != operator.Subject || sent.SentBy != second.Subject || len(env.Mailer.Sent) != 1 {
		t.Fatalf("sent = %+v, %v", sent, err)
	}
	if _, err = confirm(second, again.ID); !errs.HasCode(err, domain.ErrInvitationClosed) {
		t.Fatalf("confirmed twice = %v", err)
	}
	if err = accept(env, readInvitationToken(t, env), biaPassword); err != nil {
		t.Fatal(err)
	}
}
