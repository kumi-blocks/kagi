package domain

import (
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

type TargetType string

const (
	TargetTenant           TargetType = "tenant"
	TargetUser             TargetType = "user"
	TargetApp              TargetType = "app"
	TargetIdentityProvider TargetType = "identity_provider"
	TargetSigningKey       TargetType = "signing_key"
	TargetMessaging        TargetType = "messaging_provider"
	TargetLoginSettings    TargetType = "login_settings"
	TargetProfile          TargetType = "profile"
	TargetDomain           TargetType = "domain"
)

type Channel string

const (
	ChannelAPI    Channel = "api"
	ChannelEvent  Channel = "event"
	ChannelWorker Channel = "worker"
)

type Result string

const (
	ResultSuccess Result = "success"
	ResultFailure Result = "failure"
)

const (
	ActionTenantProvisioned      = "tenant.provisioned"
	ActionTenantSuspended        = "tenant.suspended"
	ActionTenantActivated        = "tenant.activated"
	ActionTenantDeactivated      = "tenant.deactivated"
	ActionTenantClosed           = "tenant.closed"
	ActionTenantPurged           = "tenant.purged"
	ActionTenantProducts         = "tenant.products_updated"
	ActionUserCreated            = "user.created"
	ActionUserAccessUpdated      = "user.access_updated"
	ActionUserScopesRecompute    = "user.scopes_recomputed"
	ActionUserUnlocked           = "user.unlocked"
	ActionUserDisabled           = "user.disabled"
	ActionUserEnabled            = "user.enabled"
	ActionUserMFAReset           = "user.mfa_reset"
	ActionProfileCreated         = "profile.created"
	ActionProfileUpdated         = "profile.updated"
	ActionProfileDeleted         = "profile.deleted"
	ActionAppCreated             = "app.created"
	ActionAppScopesUpdated       = "app.scopes_updated"
	ActionAppSecretRotated       = "app.secret_rotated"
	ActionAppSecretEnded         = "app.previous_secret_ended"
	ActionAppDeleted             = "app.deleted"
	ActionConsoleUpdated         = "console.trust_updated"
	ActionServiceUpdated         = "service.trust_updated"
	ActionServiceDisabled        = "service.disabled"
	ActionConnectionCreated      = "connection.created"
	ActionConnectionUpdated      = "connection.updated"
	ActionConnectionDeleted      = "connection.deleted"
	ActionProviderCreated        = "identity_provider.created"
	ActionProviderUpdated        = "identity_provider.updated"
	ActionProviderDeleted        = "identity_provider.deleted"
	ActionKeyPrepublished        = "signing_key.prepublished"
	ActionKeyActivated           = "signing_key.activated"
	ActionKeyRotationAsked       = "signing_key.rotation_requested"
	ActionMessagingSaved         = "messaging_provider.saved"
	ActionMessagingDeleted       = "messaging_provider.deleted"
	ActionMessagingTested        = "messaging_provider.tested"
	ActionRecoveryUpdated        = "password_recovery.updated"
	ActionBrandingUpdated        = "branding.updated"
	ActionPolicyUpdated          = "password_policy.updated"
	ActionMFAPolicyUpdated       = "mfa_policy.updated"
	ActionSSOPolicyUpdated       = "sso_policy.updated"
	ActionUserBreakGlass         = "user.break_glass_updated"
	ActionUserPasswordCleared    = "user.password_cleared"
	ActionSignInBreakGlass       = "signin.break_glass"
	ActionPasswordResetSkip      = "signin.password_reset_skipped"
	ActionAllowlistUpdated       = "allowlist.updated"
	ActionSystemUpdated          = "system_settings.updated"
	ActionOperatorRequested      = "operator.requested"
	ActionOperatorConfirmed      = "operator.confirmed"
	ActionInvitationRequested    = "invitation.requested"
	ActionInvitationSent         = "invitation.sent"
	ActionInvitationResent       = "invitation.resent"
	ActionInvitationCancelled    = "invitation.cancelled"
	ActionInvitationAccepted     = "invitation.accepted"
	ActionRecoveryContactSaved   = "recovery_contact.saved"
	ActionRecoveryContactDeleted = "recovery_contact.deleted"
	ActionRecoveryStarted        = "recovery.started"
	ActionRecoveryCancelled      = "recovery.cancelled"
	ActionRecoveryAccepted       = "recovery.accepted"
	ActionOnboardingCancelled    = "onboarding.cancelled"
	ActionSignInSucceeded        = "signin.succeeded"
	ActionSignInFailed           = "signin.failed"
	ActionSignInLocked           = "signin.locked"
	ActionSignInPassword         = "signin.password_changed"
	ActionSignInMFAEnrolled      = "signin.mfa_enrolled"
	ActionSignInAmbiguous        = "signin.ambiguous_email"
	ActionDomainClaimed          = "domain.claimed"
	ActionDomainVerified         = "domain.verified"
	ActionDomainLost             = "domain.lost"
	ActionDomainDeleted          = "domain.deleted"
	ActionDomainReleased         = "domain.released"
	ActionPasswordResetAsked     = "signin.password_reset_requested"
	ActionPasswordReset          = "signin.password_reset"
	ActionUserSSOLinked          = "user.sso_linked"
	ActionUserSSOUnlinked        = "user.sso_unlinked"
	ActionUserSSOEmail           = "user.sso_email_changed"
)

// Actor is who asked for a change: the caller's token, or a system subject for events and workers.
type Actor struct {
	Subject  string
	ClientID string
	// TenantID is the tenant of the caller's token; a worker or an event has none.
	TenantID ids.UUID
	// Caller is the kind of caller the token says (ADR 42); a worker or an event has none.
	Caller  auth.Caller
	Channel Channel
	IP      string
	// Label is the display name of the caller, from its token's name claim (ADR 27). It is personal data: it goes
	// only in the audit fact, which Kiroku keeps erasable, never in Kagi's audit_log.
	Label string
	// MFA says the caller's token proves a second factor (amr mfa).
	MFA bool
}

const SubjectKagi = "kagi"

func BuildSystemActor(subject string, channel Channel) Actor {
	return Actor{Subject: subject, Channel: channel}
}

// AuditEntry never holds a secret (ADR-0031 §6, KUM-91).
type AuditEntry struct {
	ID         ids.UUID
	TenantID   ids.UUID
	Actor      Actor
	Action     string
	TargetType TargetType
	TargetID   string
	Result     Result
	ErrorCode  string
	// Details go only in the audit fact, never in Kagi's audit_log, and never hold personal data.
	Details map[string]any
	// ByOperator says a token of the platform tenant acted in this customer tenant. It goes only in the audit fact,
	// which Kiroku then keeps even for a tenant that turned the trail off (ADR 41 section 6).
	ByOperator bool
	CreatedAt  time.Time
}
