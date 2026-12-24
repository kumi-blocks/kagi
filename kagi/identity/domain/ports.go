package domain

import (
	"context"
	"io"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"
)

type UnitOfWork interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context) error) error
}

type TenantRepository interface {
	GetTenant(ctx context.Context, id ids.UUID) (Tenant, error)
	// SaveTenant inserts the tenant or overwrites its status, products, version and provisioning time, and keeps
	// EnteredAt, which only RecordEntry writes.
	SaveTenant(ctx context.Context, tenant Tenant) error
	// LockTenant reads the tenant for update; a missing tenant is NotFound.
	LockTenant(ctx context.Context, id ids.UUID) (Tenant, error)
	// RecordEntry keeps the first time a person entered the tenant, and the first time userID did in the credential
	// Kagi issued to it. The first entry of a tenant waits for whoever holds LockTenant.
	RecordEntry(ctx context.Context, tenantID, userID ids.UUID, at time.Time) error
	// ListProvisionedTenants answers, in id order after the given one, the provisioned tenants.
	ListProvisionedTenants(ctx context.Context, after ids.UUID, limit int) ([]Tenant, error)
	// ListPurgeableTenants answers the closed tenants not purged yet that were closed before closedBefore.
	ListPurgeableTenants(ctx context.Context, closedBefore time.Time, limit int) ([]Tenant, error)
}

type AuditRepository interface {
	RecordAudit(ctx context.Context, entry AuditEntry) error
	// ListAudit answers the tenant's entries, newest first.
	ListAudit(ctx context.Context, req page.Request) ([]AuditEntry, error)
}

// InitialCredentialRepository keeps the temporary passwords Kagi issued and who asked for them; RLS keeps each
// tenant's own.
type InitialCredentialRepository interface {
	// SaveInitialCredential inserts the credential or overwrites its issue, expiry and cancellation, and keeps
	// EnteredAt, which only TenantRepository.RecordEntry writes.
	SaveInitialCredential(ctx context.Context, credential InitialCredential) error
	// FindInitialCredential answers NotFound when Kagi issued none to the user.
	FindInitialCredential(ctx context.Context, userID ids.UUID) (InitialCredential, error)
	// ListInitialCredentials answers the credentials the tenant issuedBy asked for, newest user first.
	ListInitialCredentials(ctx context.Context, issuedBy ids.UUID, req page.Request) ([]InitialCredential, error)
}

// InvitationRepository keeps the platform's invitations of the first admins; RLS keeps each tenant's own.
type InvitationRepository interface {
	// SaveInvitation inserts the invitation or overwrites its link, its acceptance and its cancellation.
	SaveInvitation(ctx context.Context, invitation Invitation) error
	FindInvitation(ctx context.Context, id ids.UUID) (Invitation, error)
	// FindCurrentInvitation answers the one invitation of the tenant that is not cancelled, or NotFound.
	FindCurrentInvitation(ctx context.Context) (Invitation, error)
	// FindInvitationByToken looks in every tenant: who opens the link says no tenant.
	FindInvitationByToken(ctx context.Context, tokenHash []byte) (Invitation, error)
	// ListInvitations answers the invitations of the tenant, newest first.
	ListInvitations(ctx context.Context, req page.Request) ([]Invitation, error)
}

// OperatorRepository keeps what a second operator confirmed of the people of the platform tenant, and the open requests.
type OperatorRepository interface {
	// LockOperators serializes the changes of operator access until the transaction ends.
	LockOperators(ctx context.Context) error
	FindOperatorAccess(ctx context.Context, userID ids.UUID) (OperatorAccess, error)
	// FindOperatorRequest answers the access whose request has the id, expired or not, or NotFound.
	FindOperatorRequest(ctx context.Context, requestID ids.UUID) (OperatorAccess, error)
	ListOperatorAccess(ctx context.Context) ([]OperatorAccess, error)
	SaveOperatorAccess(ctx context.Context, access OperatorAccess) error
}

// ActorNameRepository keeps what Kagi last published of the name of each person and app (ADR 27); RLS keeps each
// tenant's own. The writes go to the outbox in the same transaction.
type ActorNameRepository interface {
	// PublishActorName publishes a name that is new or changed and answers whether it did; a forgotten actor gets none.
	PublishActorName(ctx context.Context, name ActorName, at time.Time) (bool, error)
	// ForgetActorName erases the name for good, also of an actor that had none; the id is never named again.
	ForgetActorName(ctx context.Context, tenantID ids.UUID, actorID string, at time.Time) error
	// ListPublishedNames answers the label by actor id, empty for a forgotten one.
	ListPublishedNames(ctx context.Context) (map[string]string, error)
}

type EventRecorder interface {
	RecordRevocation(ctx context.Context, revocation Revocation) error
	RecordKeyRotation(ctx context.Context, rotation KeyRotation) error
}

// SigningKeyState is when Kagi published a key version in the JWKS and when it made it sign.
type SigningKeyState struct {
	Ring        string
	KID         string
	PublishedAt time.Time
	ActivatedAt *time.Time
}

type SigningKeyRepository interface {
	// LockSigningRing serializes the rotation of the ring among the replicas until the transaction ends.
	LockSigningRing(ctx context.Context, ring string) error
	FindSigningKey(ctx context.Context, ring, kid string) (SigningKeyState, bool, error)
	SaveSigningKey(ctx context.Context, state SigningKeyState) error
	ListSigningKeys(ctx context.Context, ring string) ([]SigningKeyState, error)
}

// SigningCert is the cert of the identity provider that keeps its key in the key port (ADR-0031 §4): KeyReference
// signs, PreviousKeyID is only published.
type SigningCert struct {
	Name          string
	KeyReference  string
	PreviousKeyID string
}

// Directory is the people, the apps and the tenant settings the identity engine keeps (ADR 31 decision 3); every
// call is idempotent or says NotFound or Conflict through kumi-core errs.
type Directory interface {
	EnsureOrganization(ctx context.Context, org Organization) error
	SetOrganizationEnabled(ctx context.Context, tenantID ids.UUID, enabled bool) error

	FindApp(ctx context.Context, tenantID ids.UUID, appID string) (App, error)
	ListApps(ctx context.Context, tenantID ids.UUID) ([]App, error)
	AddApp(ctx context.Context, app App) error
	UpdateApp(ctx context.Context, app App) error
	DeleteApp(ctx context.Context, tenantID ids.UUID, appID string) error
	// RotateAppSecret changes the secret of the app; the one it replaces still works until previousUntil, and a zero time
	// ends it at once. A secret from an earlier rotation ends in any case.
	RotateAppSecret(ctx context.Context, app App, secret string, previousUntil time.Time) error
	EndPreviousAppSecret(ctx context.Context, app App) error

	FindUser(ctx context.Context, tenantID, userID ids.UUID) (User, error)
	ListUsers(ctx context.Context, tenantID ids.UUID) ([]User, error)
	// ListActorNames answers the name of the people and the apps of the tenant that have one.
	ListActorNames(ctx context.Context, tenantID ids.UUID) ([]ActorName, error)
	// HasSignedIn says the engine keeps a sign-in of a person of the tenant, enabled or not.
	HasSignedIn(ctx context.Context, tenantID ids.UUID) (bool, error)
	// AddUser with TemporaryPasswordExpiresAt makes the first sign-in change the password.
	AddUser(ctx context.Context, user User) error
	// CheckUserAvailable refuses a username another person of the tenant has or an email another person of any tenant
	// has; except is the person whose own do not count.
	CheckUserAvailable(ctx context.Context, tenantID ids.UUID, username, email string, except ids.UUID) error
	// DeleteUser removes the person and ends their sessions and tokens; one that does not exist is no error.
	DeleteUser(ctx context.Context, tenantID, userID ids.UUID) error
	UpdateUserAccess(ctx context.Context, user User) error
	UnlockUser(ctx context.Context, user User) error
	DisableUser(ctx context.Context, user User) error
	EnableUser(ctx context.Context, user User) error
	ResetUserMFA(ctx context.Context, user User) error

	ListProfiles(ctx context.Context, tenantID ids.UUID) ([]TenantProfile, error)
	FindProfile(ctx context.Context, tenantID ids.UUID, name string) (TenantProfile, error)
	// AddProfile answers Conflict for a name the tenant already has.
	AddProfile(ctx context.Context, tenantID ids.UUID, profile TenantProfile) error
	UpdateProfile(ctx context.Context, tenantID ids.UUID, profile TenantProfile) error
	DeleteProfile(ctx context.Context, tenantID ids.UUID, name string) error

	FindIdentityProvider(ctx context.Context, tenantID ids.UUID, name string) (IdentityProvider, error)
	ListIdentityProviders(ctx context.Context, tenantID ids.UUID) ([]IdentityProvider, error)
	AddIdentityProvider(ctx context.Context, provider IdentityProvider) error
	// UpdateIdentityProvider keeps the current client secret when the provider has none.
	UpdateIdentityProvider(ctx context.Context, provider IdentityProvider) error
	DeleteIdentityProvider(ctx context.Context, tenantID ids.UUID, name string) error

	FindSigningCert(ctx context.Context, name string) (SigningCert, error)
	AddSigningCert(ctx context.Context, cert SigningCert) error
	UpdateSigningCert(ctx context.Context, cert SigningCert) error

	FindMessagingProvider(ctx context.Context, tenantID ids.UUID, channel MessagingChannel) (MessagingProvider, error)
	// SaveMessagingProvider creates or replaces the provider and keeps the stored secrets the provider leaves empty.
	SaveMessagingProvider(ctx context.Context, provider MessagingProvider) error
	DeleteMessagingProvider(ctx context.Context, tenantID ids.UUID, channel MessagingChannel) error
	SendTestMessage(ctx context.Context, tenantID ids.UUID, channel MessagingChannel, to string) error

	FindPasswordRecovery(ctx context.Context, tenantID ids.UUID) (PasswordRecovery, error)
	SavePasswordRecovery(ctx context.Context, tenantID ids.UUID, recovery PasswordRecovery) error
	FindBranding(ctx context.Context, tenantID ids.UUID) (Branding, error)
	// SaveBranding leaves the logos as they are; only SaveLogo changes them.
	SaveBranding(ctx context.Context, tenantID ids.UUID, branding Branding) error
	// SaveLogo points the variant at the logo, or at none when logo is nil.
	SaveLogo(ctx context.Context, tenantID ids.UUID, variant LogoVariant, logo *Logo) error
	FindSystemSettings(ctx context.Context, tenantID ids.UUID) (SystemSettings, error)
	SaveSystemSettings(ctx context.Context, tenantID ids.UUID, settings SystemSettings) error
	FindIPAllowlist(ctx context.Context, tenantID ids.UUID) (IPAllowlist, error)
	SaveIPAllowlist(ctx context.Context, tenantID ids.UUID, allowlist IPAllowlist) error
	FindMFAPolicy(ctx context.Context, tenantID ids.UUID) (MFAPolicy, error)
	SaveMFAPolicy(ctx context.Context, tenantID ids.UUID, policy MFAPolicy) error
	FindSSOPolicy(ctx context.Context, tenantID ids.UUID) (SSOPolicy, error)
	SaveSSOPolicy(ctx context.Context, tenantID ids.UUID, policy SSOPolicy) error
	SaveUserBreakGlass(ctx context.Context, user User) error
	// ClearUserPassword makes the person's password unusable, with a random one nobody is told.
	ClearUserPassword(ctx context.Context, user User) error
	FindPasswordPolicy(ctx context.Context, tenantID ids.UUID) (PasswordPolicy, error)
	SavePasswordPolicy(ctx context.Context, tenantID ids.UUID, policy PasswordPolicy) error
	// CheckPassword answers why the password breaks the tenant's policy, or "" when it does not.
	CheckPassword(ctx context.Context, tenantID ids.UUID, username, password string) (string, error)
}

// IssuerEndpoints are the endpoints an OpenID provider's discovery document answers.
type IssuerEndpoints struct {
	AuthorizationURL string
	TokenURL         string
	UserinfoURL      string
}

// DomainRepository keeps the tenant's claimed domains, under RLS. SaveTenantDomain answers ErrDomainTaken when
// another tenant already verified the domain.
type DomainRepository interface { //nolint:revive // of the internet domain a tenant proves it owns
	ListTenantDomains(ctx context.Context) ([]TenantDomain, error)
	FindTenantDomain(ctx context.Context, domain string) (TenantDomain, error)
	AddTenantDomain(ctx context.Context, domain TenantDomain) error
	SaveTenantDomain(ctx context.Context, domain TenantDomain) error
	DeleteTenantDomain(ctx context.Context, domain string) error
	// FindVerifiedDomainTenant reads, outside any tenant, which tenant verified the domain; NotFound when none did.
	FindVerifiedDomainTenant(ctx context.Context, domain string) (ids.UUID, error)
}

// DNSResolver reads the TXT records of a name; a name without them answers none and no error.
type DNSResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// IssuerDiscovery reads <issuer>/.well-known/openid-configuration. It answers ErrIssuerDiscovery when the issuer does
// not answer, answers no endpoints or names another issuer (OpenID Connect Discovery 1.0, section 4.3).
type IssuerDiscovery interface {
	Discover(ctx context.Context, issuer string) (IssuerEndpoints, error)
}

// LogoStore keeps the tenants' logo files in the branding bucket, each under its tenant's prefix (ADR 33 decision 4).
type LogoStore interface {
	// PutLogo never overwrites: a key already there holds the same file, as the key carries its sha256.
	PutLogo(ctx context.Context, tenantID ids.UUID, logo SanitizedLogo) error
	OpenLogo(ctx context.Context, tenantID ids.UUID, key string) (io.ReadCloser, error)
	// DeleteLogo does not fail on a key that is gone.
	DeleteLogo(ctx context.Context, tenantID ids.UUID, key string) error
	// DeleteTenantLogos removes every file under the tenant's logo prefix and answers how many.
	DeleteTenantLogos(ctx context.Context, tenantID ids.UUID) (int, error)
}
