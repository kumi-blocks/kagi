package command_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func onboard(env identitytest.Env, profile string) (domain.Onboarding, error) {
	return command.NewCreateOnboardingPerson(env.Deps).Execute(platformCtx(), command.CreateOnboardingPersonInput{
		Actor: operator, TenantID: identitytest.TenantID, Username: "bia", Email: "bia@acme.test", Profile: profile,
	})
}

func newOnboardingEnv(t *testing.T) identitytest.Env {
	t.Helper()
	env := newEnv()
	provision(t, env, identitytest.TenantID)
	env.Store.Audit = nil
	return env
}

// checkBothTrails expects the last change in the customer's trail, as an operator's, and in the platform's, as its own.
func checkBothTrails(t *testing.T, env identitytest.Env, action string, result domain.Result, targetType domain.TargetType, targetID string) {
	t.Helper()
	if len(env.Store.Audit) != 2 {
		t.Fatalf("%s: audit = %+v", action, env.Store.Audit)
	}
	own, platform := env.Store.Audit[0], env.Store.Audit[1]
	if own.TenantID != identitytest.TenantID || own.Action != action || own.Result != result || own.TargetType != targetType ||
		own.TargetID != targetID || !own.ByOperator || own.Actor != operator {
		t.Errorf("%s in the customer's trail = %+v", action, own)
	}
	if platform.TenantID != identitytest.PlatformID || platform.Action != action || platform.Result != result || platform.TargetType != domain.TargetTenant ||
		platform.TargetID != identitytest.TenantID.String() || platform.ByOperator || platform.ErrorCode != own.ErrorCode {
		t.Errorf("%s in the platform's trail = %+v", action, platform)
	}
	env.Store.Audit = nil
}

func TestOnboardingAuditsInBothTrails(t *testing.T) {
	env := newOnboardingEnv(t)
	created, err := onboard(env, domain.ProfileTenantAdmin)
	if err != nil {
		t.Fatal(err)
	}
	userID := created.User.ID.String()
	checkBothTrails(t, env, domain.ActionOnboardingCreated, domain.ResultSuccess, domain.TargetUser, userID)

	in := command.OnboardingActionInput{Actor: operator, TenantID: identitytest.TenantID, UserID: created.User.ID}
	if _, err = command.NewReissueTemporaryPassword(env.Deps).Execute(platformCtx(), in); err != nil {
		t.Fatal(err)
	}
	checkBothTrails(t, env, domain.ActionOnboardingReissued, domain.ResultSuccess, domain.TargetUser, userID)
	if _, err = command.NewCancelOnboarding(env.Deps).Execute(platformCtx(), in); err != nil {
		t.Fatal(err)
	}
	checkBothTrails(t, env, domain.ActionOnboardingCancelled, domain.ResultSuccess, domain.TargetUser, userID)
	if _, err = command.NewCancelOnboarding(env.Deps).Execute(platformCtx(), in); !errs.HasCode(err, domain.ErrOnboardingClosed) {
		t.Fatalf("cancelled twice = %v", err)
	}
	checkBothTrails(t, env, domain.ActionOnboardingCancelled, domain.ResultFailure, domain.TargetUser, userID)
}

// TestOnboardingKeepsNothingWhenOneTrailFails follows ADR 41 section 7: the credential and the two entries are one
// transaction, so the customer's trail never has an onboarding the platform's lacks.
func TestOnboardingKeepsNothingWhenOneTrailFails(t *testing.T) {
	for name, trail := range map[string]ids.UUID{"the platform's": identitytest.PlatformID, "the customer's": identitytest.TenantID} {
		t.Run(name, func(t *testing.T) {
			env := newOnboardingEnv(t)
			down := errors.New("trail down")
			env.Store.FailAudit = func(entry domain.AuditEntry) error {
				if entry.TenantID == trail && entry.Result == domain.ResultSuccess {
					return down
				}
				return nil
			}
			if _, err := onboard(env, domain.ProfileTenantAdmin); !errors.Is(err, down) {
				t.Fatalf("err = %v", err)
			}
			if len(env.Store.Credentials) != 0 {
				t.Fatalf("credentials = %+v", env.Store.Credentials)
			}
			want := []string{"onboarding.person_created:failure", "onboarding.person_created:failure"}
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
	mustApplyState(t, env, domain.StatusActive, 1, "kiroku")
	if _, err := command.NewCreateAdminApp(env.Deps).Execute(platformCtx(), command.CreateAdminAppInput{Actor: operator, TenantID: identitytest.TenantID, Name: "Acme"}); err != nil {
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
		"tenant.admin_app_created:success", "domain.released:success", "domain.released:failure",
	} {
		if !byOperator[want] {
			t.Errorf("%s is not an operator's: %v", want, byOperator)
		}
	}
}
