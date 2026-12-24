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
	ErrInvitationClosed        = errcodes.InvitationClosed
	ErrSignInFailed            = errcodes.SignInFailed
	ErrTemporaryPasswordExpiry = errcodes.TemporaryPasswordExpiry
	ErrSignInLocked            = errcodes.SignInLocked
	ErrMfaFailed               = errcodes.MfaFailed
	ErrMfaCodeUsed             = errcodes.MfaCodeUsed
	ErrFlowExpired             = errcodes.FlowExpired
	ErrTenantUnavailable       = errcodes.TenantUnavailable
	ErrEmailUnavailable        = errcodes.EmailUnavailable
	ErrLastTenantAdmin         = errcodes.LastTenantAdmin
	ErrProfileInUse            = errcodes.ProfileInUse
	ErrMFAPolicyLocked         = errcodes.MFAPolicyLocked
	ErrIPNotAllowed            = errcodes.IPNotAllowed
	ErrAllowlistLocksOut       = errcodes.AllowlistLocksOut
	ErrIssuerDiscovery         = errcodes.IssuerDiscoveryFailed
	ErrLogoUploadOff           = errcodes.LogoUploadOff
	ErrLogoTypeUnsupported     = errcodes.LogoTypeUnsupported
	ErrLogoTooLarge            = errcodes.LogoTooLarge
	ErrLogoDimensions          = errcodes.LogoDimensionsInvalid
	ErrDomainTaken             = errcodes.DomainTaken
	ErrDomainRefused           = errcodes.DomainRefused
	ErrDomainUnverified        = errcodes.DomainUnverified
	ErrResetLinkExpired        = errcodes.ResetLinkExpired
	ErrSSOUnavailable          = errcodes.SSOUnavailable
	ErrIdPTokenInvalid         = errcodes.IdPTokenInvalid
	ErrSSOPolicyLocked         = errcodes.SSOPolicyLocked
	ErrLastBreakGlass          = errcodes.LastBreakGlass
	ErrTenantEntered           = errcodes.TenantEntered
	ErrInvitationEmailOff      = errcodes.InvitationEmailOff
	ErrInvitationExpired       = errcodes.InvitationExpired
	ErrScopeCallerRefused      = errcodes.ScopeCallerRefused
	ErrNotConfirmable          = errcodes.NotConfirmable
	ErrOperatorNotReady        = errcodes.OperatorNotReady
	ErrNoRecoveryContact       = errcodes.NoRecoveryContact
	ErrRecoveryUnavailable     = errcodes.RecoveryUnavailable
	ErrRecoveryWaiting         = errcodes.RecoveryWaiting
	ErrRecoveryExpired         = errcodes.RecoveryExpired
)

// ProfileInUseError refuses to delete a profile people have; the caller gets how many.
type ProfileInUseError struct {
	Name       string
	UsersCount int
}

func (e *ProfileInUseError) Error() string { return e.Unwrap().Error() }

func (e *ProfileInUseError) Unwrap() error {
	return errs.Newf(ErrProfileInUse, "%d people have the profile %s", e.UsersCount, e.Name)
}

// StaleVersionError refuses a tenant state older than the one Kagi applied; the caller gets AppliedVersion back.
type StaleVersionError struct {
	TenantID       ids.UUID
	AppliedVersion int64
}

func (e *StaleVersionError) Error() string { return e.Unwrap().Error() }

func (e *StaleVersionError) Unwrap() error {
	return errs.Newf(ErrTenantVersionBehind, "tenant %s already applied version %d", e.TenantID, e.AppliedVersion)
}
