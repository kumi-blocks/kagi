package domain

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// The console's sign-in through the tenant's identity provider (ADR 34): the email's verified domain finds the tenant
// and its provider, the provider sends the browser back to the console's BFF, and Kagi checks the id token and finds
// the person, who must exist before, by the immutable subject or, the first time, by a verified email.

const (
	SignInStageSSO SignInStage = "sso"
	// FirstFactorFederated is the first factor of a sign-in through the tenant's provider: amr fed (ADR 16 D4).
	FirstFactorFederated = "fed"
	// SSOCallbackPath is where the providers send the browser back, under the console's origin (ADR 34 point 1).
	SSOCallbackPath = "/bff/sso/callback"
)

// SSORequest is the authorization request to the tenant's provider: its state, nonce and PKCE verifier are Kagi's,
// the verifier sealed by Kagi's key port, as the TOTP secret of an enrolment.
type SSORequest struct {
	AuthorizeURL   string
	State          string
	Nonce          string
	SealedVerifier []byte
}

// SSOExchange is what the finish of a sign-in through a provider sends to it: the code the browser brought back and
// what the flow kept of the request.
type SSOExchange struct {
	Provider       IdentityProvider
	Domain         string
	Nonce          string
	SealedVerifier []byte
	Code           string
}

// FederatedClaims are the claims of the provider's verified id token that the sign-in reads; the userinfo answer
// never sets them (ADR 34 point 2). Subject is the oid of a Microsoft directory and the sub of the others.
type FederatedClaims struct {
	Issuer            string
	Subject           string
	Email             string
	EmailVerified     bool
	HostedDomain      string
	DirectoryID       string
	PreferredUsername string
}

// SSOAuthority talks to the tenant's provider for a console sign-in, with the client secret only the identity
// provider keeps. A code the provider refuses or an id token that fails its checks is ErrIDPTokenInvalid.
type SSOAuthority interface {
	StartSSO(ctx context.Context, provider IdentityProvider, loginHint string) (SSORequest, error)
	FinishSSO(ctx context.Context, exchange SSOExchange) (FederatedClaims, error)
}

// FederatedIdentity links a person to the immutable subject of a provider's account (ADR 34 point 2).
type FederatedIdentity struct {
	TenantID     ids.UUID
	UserID       ids.UUID
	ProviderName string
	Issuer       string
	Subject      string
	EmailAtLink  string
	LastEmail    string
	LinkedAt     time.Time
	LastSeenAt   time.Time
}

// FederatedIdentityRepository keeps the links under RLS. AddFederatedIdentity answers Conflict when the subject is
// already linked, in any tenant, or the person already has a link of the provider.
type FederatedIdentityRepository interface {
	FindFederatedIdentity(ctx context.Context, issuer, subject string) (FederatedIdentity, error)
	AddFederatedIdentity(ctx context.Context, identity FederatedIdentity) error
	// SaveFederatedIdentitySeen keeps the last email and when the link last signed in.
	SaveFederatedIdentitySeen(ctx context.Context, identity FederatedIdentity) error
	ListFederatedIdentities(ctx context.Context, userID ids.UUID) ([]FederatedIdentity, error)
	// ListFederatedUsers answers which of the people have a link.
	ListFederatedUsers(ctx context.Context, userIDs []ids.UUID) ([]ids.UUID, error)
	DeleteFederatedIdentity(ctx context.Context, userID ids.UUID, providerName string) error
	// DeleteProviderFederatedIdentities removes the links of a provider and answers how many.
	DeleteProviderFederatedIdentities(ctx context.Context, providerName string) (int, error)
}

// SSOReason is why a sign-in through the provider was refused, kept in the tenant's audit and never told to the
// browser, which sees sign_in_failed (ADR 34 point 8).
type SSOReason string

const (
	SSOReasonNone             SSOReason = ""
	SSOReasonIDPError         SSOReason = "idp_error"
	SSOReasonIDPTokenInvalid  SSOReason = "idp_token_invalid"
	SSOReasonEmailUnverified  SSOReason = "sso_email_unverified"
	SSOReasonDomainUnverified SSOReason = "sso_domain_unverified"
	SSOReasonNoPerson         SSOReason = "sso_no_person"
	SSOReasonLinkConflict     SSOReason = "sso_link_conflict"
	SSOReasonDisabled         SSOReason = "sso_person_disabled"
)

// CheckFirstLink answers the normalized email a first sign-in may find the person by, or why it may not: the email
// must be confirmed by the provider as its type does it and be in a domain the tenant verified (ADR 34 point 2).
// Google needs email_verified and the hd of the email's domain; Microsoft, whose email claim proves nothing, the
// domain of the UPN (preferred_username), the directory being checked with the id token; oidc needs email_verified.
func CheckFirstLink(providerType IdentityProviderType, claims FederatedClaims, verifiedDomains []string) (string, SSOReason) {
	email := NormalizeEmail(claims.Email)
	domain := ReadEmailDomain(email)
	if domain == "" {
		return "", SSOReasonEmailUnverified
	}
	switch providerType {
	case ProviderTypeGoogle:
		if !claims.EmailVerified || !strings.EqualFold(claims.HostedDomain, domain) {
			return "", SSOReasonEmailUnverified
		}
	case ProviderTypeMicrosoft:
		if claims.DirectoryID == "" || ReadEmailDomain(NormalizeEmail(claims.PreferredUsername)) != domain {
			return "", SSOReasonEmailUnverified
		}
	default:
		if !claims.EmailVerified {
			return "", SSOReasonEmailUnverified
		}
	}
	for _, verified := range verifiedDomains {
		if verified == domain {
			return email, SSOReasonNone
		}
	}
	return "", SSOReasonDomainUnverified
}

// ReadEmailDomain answers the domain of an email, lower case, or "" when it has none.
func ReadEmailDomain(email string) string {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(email[at+1:]))
}

// SSOPolicy says whether the tenant's people sign in only through its identity provider (ADR 34 point 4).
type SSOPolicy string

const (
	SSOPolicyOptional SSOPolicy = "optional"
	SSOPolicyRequired SSOPolicy = "required"
)

// CanBeBreakGlass answers whether the person keeps the tenant's sign-in when it requires SSO: active, a tenant-admin
// and with the second factor, which the emergency access always asks.
func (u User) CanBeBreakGlass() bool {
	return u.BreakGlass && u.Enabled && u.MFAEnrolled && slices.Contains(u.Profiles, ProfileTenantAdmin)
}
