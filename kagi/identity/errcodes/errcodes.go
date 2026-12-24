// Package errcodes is Kagi's error catalog, written in Go (ADR 10, ADR 14): the source of the codes, of the OpenAPI
// responses and of the docs catalog.
package errcodes

import "github.com/kumi-blocks/libs/kumi-core/go/errs"

var (
	ScopeNotInCatalog       = errs.Define("KAGI-0003", "scope_not_in_catalog", 400, 3, "Scope not in the catalog")
	PasswordPolicyViolation = errs.Define("KAGI-0004", "password_policy_violation", 400, 3, "Password does not meet the login policy")
	SelfMfaReset            = errs.Define("KAGI-0005", "self_mfa_reset", 403, 7, "Cannot reset the caller's own MFA")
	RecoveryWithoutProvider = errs.Define("KAGI-0006", "recovery_without_provider", 409, 9, "Password recovery needs the installation's email provider")
	KeyProviderCannotRotate = errs.Define("KAGI-0007", "key_provider_cannot_rotate", 409, 9, "The key provider does not rotate")
	MessagingDeliveryFailed = errs.Define("KAGI-0008", "messaging_delivery_failed", 502, 14, "The messaging provider refused the message")
	TenantVersionBehind     = errs.Define("KAGI-0009", "tenant_version_behind", 409, 9, "The tenant already has a newer version")
	ScopePlatformOnly       = errs.Define("KAGI-0010", "scope_platform_only", 403, 7, "Scope or profile only for the platform tenant")
	ScopeNotHeld            = errs.Define("KAGI-0011", "scope_not_held", 403, 7, "Scope or profile the caller does not hold")
	MFARequired             = errs.Define("KAGI-0012", "mfa_required", 403, 7, "Multi-factor authentication required")
	InvitationClosed        = errs.Define("KAGI-0013", "invitation_closed", 409, 9, "The invitation was already accepted or cancelled")
	SignInFailed            = errs.Define("KAGI-0014", "sign_in_failed", 401, 16, "The email or the password is wrong")
	TemporaryPasswordExpiry = errs.Define("KAGI-0015", "temporary_password_expired", 403, 7, "The temporary password expired; ask whoever registered you for a new one")
	SignInLocked            = errs.Define("KAGI-0016", "sign_in_locked", 429, 8, "Too many sign-in attempts; try again later")
	MfaFailed               = errs.Define("KAGI-0017", "mfa_failed", 401, 16, "The code is wrong")
	FlowExpired             = errs.Define("KAGI-0018", "flow_expired", 401, 16, "The sign-in expired; start again")
	TenantUnavailable       = errs.Define("KAGI-0019", "tenant_unavailable", 403, 7, "The organization is not available")
	EmailUnavailable        = errs.Define("KAGI-0020", "email_unavailable", 409, 9, "The email is not available")
	LastTenantAdmin         = errs.Define("KAGI-0021", "last_tenant_admin", 409, 9, "The last active tenant-admin keeps the profile")
	ProfileInUse            = errs.Define("KAGI-0022", "profile_in_use", 409, 9, "People have the profile")
	MFAPolicyLocked         = errs.Define("KAGI-0023", "mfa_policy_locked", 409, 9, "The second factor cannot be turned off in this tenant")
	IPNotAllowed            = errs.Define("KAGI-0024", "ip_not_allowed", 403, 7, "The IP is not in the tenant's allowlist")
	AllowlistLocksOut       = errs.Define("KAGI-0025", "allowlist_locks_out", 409, 9, "The allowlist leaves out the caller's own IP")
	IssuerDiscoveryFailed   = errs.Define("KAGI-0026", "issuer_discovery_failed", 400, 3, "The issuer does not answer a valid OpenID discovery document")
	LogoUploadOff           = errs.Define("KAGI-0027", "logo_upload_off", 409, 9, "Logo upload is off: the installation has no branding bucket")
	LogoTypeUnsupported     = errs.Define("KAGI-0028", "logo_type_unsupported", 415, 3, "The logo must be a PNG, JPEG or WebP image")
	LogoTooLarge            = errs.Define("KAGI-0029", "logo_too_large", 413, 3, "The logo is larger than 512 KiB")
	LogoDimensionsInvalid   = errs.Define("KAGI-0030", "logo_dimensions_invalid", 400, 3, "The logo must be from 32x32 to 1024x1024 pixels")
	ResetLinkExpired        = errs.Define("KAGI-0031", "reset_link_expired", 401, 16, "The reset link expired or was already used; ask for a new one")
	DomainTaken             = errs.Define("KAGI-0040", "domain_taken", 409, 9, "Another tenant of the installation verified the domain")
	DomainRefused           = errs.Define("KAGI-0041", "domain_refused", 400, 3, "The domain is a public email domain or a public suffix")
	DomainUnverified        = errs.Define("KAGI-0042", "domain_unverified", 409, 9, "The domain does not answer the TXT record of its challenge")
	SSOUnavailable          = errs.Define("KAGI-0043", "sso_unavailable", 409, 9, "The email's domain has no single sign-on")
	SSOPolicyLocked         = errs.Define("KAGI-0045", "sso_policy_locked", 409, 9, "SSO can be required only with a provider on the console, a verified domain and an active tenant-admin with the emergency access and the second factor")
	LastBreakGlass          = errs.Define("KAGI-0046", "last_break_glass", 409, 9, "The person is the last emergency access of a tenant that requires SSO")
	TenantEntered           = errs.Define("KAGI-0047", "tenant_entered", 409, 9, "Someone already entered the tenant: from then on its own admin manages its people")
	InvitationEmailOff      = errs.Define("KAGI-0048", "invitation_email_off", 409, 9, "The installation has no email provider to send the invitation")
	InvitationExpired       = errs.Define("KAGI-0049", "invitation_expired", 401, 16, "The invitation expired, was cancelled or was already used; ask whoever invited you for a new one")
	ScopeCallerRefused      = errs.Define("KAGI-0050", "scope_caller_refused", 403, 7, "The scope is not for this kind of caller")
	NotConfirmable          = errs.Define("KAGI-0051", "not_confirmable", 409, 9, "Another operator confirms the request before it expires")
	OperatorNotReady        = errs.Define("KAGI-0052", "operator_not_ready", 409, 9, "The person signs in and registers their own second factor before anyone confirms them")
	NoRecoveryContact       = errs.Define("KAGI-0053", "no_recovery_contact", 409, 9, "The tenant has no recovery contact: the platform cannot recover its access")
	RecoveryUnavailable     = errs.Define("KAGI-0054", "recovery_unavailable", 409, 9, "The installation's configuration recovers this tenant, not a recovery contact")
	RecoveryWaiting         = errs.Define("KAGI-0055", "recovery_waiting", 409, 9, "The recovery link does not work yet: the admins of the organization still have time to cancel it")
	RecoveryExpired         = errs.Define("KAGI-0056", "recovery_expired", 401, 16, "The recovery expired, was cancelled or was already used")
	MfaCodeUsed             = errs.Define("KAGI-0057", "mfa_code_used", 401, 16, "The code was already used; wait for the next one")
	// IDPTokenInvalid stays inside Kagi: the sign-in answers sign_in_failed and audits the reason.
	IDPTokenInvalid = errs.Define("KAGI-0044", "idp_token_invalid", 502, 14, "The identity provider refused the code or answered an id token that fails its checks")
)

// ListCatalog is every code Kagi answers besides the chain ones; the contract test fails when one of them is not
// declared by any route.
func ListCatalog() []errs.Definition {
	return []errs.Definition{
		ScopeNotInCatalog, PasswordPolicyViolation, SelfMfaReset, RecoveryWithoutProvider, KeyProviderCannotRotate,
		MessagingDeliveryFailed, TenantVersionBehind, ScopePlatformOnly, ScopeNotHeld, MFARequired, InvitationClosed,
		SignInFailed, TemporaryPasswordExpiry, SignInLocked, MfaFailed, FlowExpired, TenantUnavailable, EmailUnavailable, LastTenantAdmin, ProfileInUse, MFAPolicyLocked, IPNotAllowed, AllowlistLocksOut, IssuerDiscoveryFailed,
		LogoUploadOff, LogoTypeUnsupported, LogoTooLarge, LogoDimensionsInvalid, ResetLinkExpired, DomainTaken, DomainRefused, DomainUnverified,
		SSOUnavailable, SSOPolicyLocked, LastBreakGlass, TenantEntered, InvitationEmailOff, InvitationExpired, ScopeCallerRefused, NotConfirmable, OperatorNotReady,
		NoRecoveryContact, RecoveryUnavailable, RecoveryWaiting, RecoveryExpired, MfaCodeUsed,
		errs.NotFound, errs.Conflict, errs.InvalidCursor,
	}
}
