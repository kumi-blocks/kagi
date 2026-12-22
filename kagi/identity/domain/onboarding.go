package domain

import (
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

const ProfileAuditor = "auditor"

// OnboardingProfiles are the profiles the platform gives the people it onboards into a customer tenant (ADR 29
// point B); never a platform profile.
var OnboardingProfiles = []string{ProfileTenantAdmin, ProfileAuditor}

func IsOnboardingProfile(profile string) bool { return slices.Contains(OnboardingProfiles, profile) }

type OnboardingStatus string

const (
	OnboardingPending   OnboardingStatus = "pending"
	OnboardingExpired   OnboardingStatus = "expired"
	OnboardingActivated OnboardingStatus = "activated"
	OnboardingCancelled OnboardingStatus = "cancelled"
)

// InitialCredential is a temporary password Kagi issued to a person, and who asked for it: the tenant itself or the
// platform (ADR 29). The identity provider keeps whether the person changed it.
type InitialCredential struct {
	TenantID        ids.UUID
	UserID          ids.UUID
	IssuedByTenant  ids.UUID
	IssuedBySubject string
	IssuedAt        time.Time
	ExpiresAt       time.Time
	CancelledAt     *time.Time
	// EnteredAt is when the person first entered the tenant, by password or by SSO.
	EnteredAt *time.Time
}

// Onboarding is a person the platform onboarded into a customer tenant, with its credential's status. While Kagi
// answers a temporary password it issued, User.Password carries it.
type Onboarding struct {
	Credential InitialCredential
	User       User
	Status     OnboardingStatus
}

// ReadStatus reads the credential with its user; a user the identity provider no longer has counts as cancelled.
func (c InitialCredential) ReadStatus(user User, found bool, now time.Time) OnboardingStatus {
	switch {
	case c.CancelledAt != nil || !found:
		return OnboardingCancelled
	case !c.ReadActivatedAt(user).IsZero() || user.TemporaryPasswordExpiresAt.IsZero():
		return OnboardingActivated
	case !now.Before(c.ExpiresAt):
		return OnboardingExpired
	default:
		return OnboardingPending
	}
}

// ReadActivatedAt is when the person changed the temporary password or, without that, first entered by SSO.
func (c InitialCredential) ReadActivatedAt(user User) time.Time {
	if user.ActivatedAt.IsZero() && c.EnteredAt != nil {
		return *c.EnteredAt
	}
	return user.ActivatedAt
}

// CheckOpen allows reissuing or cancelling only until the person's first sign-in.
func (c InitialCredential) CheckOpen(user User, now time.Time) error {
	status := c.ReadStatus(user, true, now)
	if status != OnboardingPending && status != OnboardingExpired {
		return errs.Newf(ErrOnboardingClosed, "the onboarding of user %s is %s", c.UserID, status)
	}
	return nil
}

// CheckPlatformOperator lets only a person or app of the platform tenant whose token proves MFA act on another
// tenant's onboarding.
func CheckPlatformOperator(caller, platform ids.UUID, actor Actor) error {
	if caller != platform {
		return errs.New(errs.InsufficientScope, "only the platform tenant onboards people into other tenants")
	}
	if !actor.MFA {
		return errs.New(ErrMFARequired, "onboarding needs a token with amr mfa")
	}
	return nil
}
