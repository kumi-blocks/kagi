package domain

import (
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
)

var (
	ErrScopeNotInCatalog       = errcodes.ScopeNotInCatalog
	ErrPasswordPolicyViolation = errcodes.PasswordPolicyViolation
	ErrSelfMfaReset            = errcodes.SelfMfaReset
	ErrRecoveryWithoutProvider = errcodes.RecoveryWithoutProvider
	ErrKeyProviderCannotRotate = errcodes.KeyProviderCannotRotate
	ErrMessagingDelivery       = errcodes.MessagingDeliveryFailed
	ErrTenantVersionBehind     = errcodes.TenantVersionBehind
	ErrScopePlatformOnly       = errcodes.ScopePlatformOnly
	ErrScopeNotHeld            = errcodes.ScopeNotHeld
	ErrMFARequired             = errcodes.MFARequired
	ErrOnboardingClosed        = errcodes.OnboardingClosed
	ErrSignInFailed            = errcodes.SignInFailed
	ErrTemporaryPasswordExpiry = errcodes.TemporaryPasswordExpiry
	ErrSignInLocked            = errcodes.SignInLocked
	ErrMfaFailed               = errcodes.MfaFailed
	ErrFlowExpired             = errcodes.FlowExpired
	ErrTenantUnavailable       = errcodes.TenantUnavailable
	ErrEmailUnavailable        = errcodes.EmailUnavailable
)

// StaleVersionError refuses a tenant state older than the one Kagi applied; the caller gets AppliedVersion back.
type StaleVersionError struct {
	TenantID       ids.UUID
	AppliedVersion int64
}

func (e *StaleVersionError) Error() string { return e.Unwrap().Error() }

func (e *StaleVersionError) Unwrap() error {
	return errs.Newf(ErrTenantVersionBehind, "tenant %s already applied version %d", e.TenantID, e.AppliedVersion)
}
