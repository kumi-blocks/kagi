package domain_test

import (
	"testing"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func TestCheckFirstLinkNeedsAnEmailTheProviderConfirmsInAVerifiedDomain(t *testing.T) {
	verified := []string{"acme.test"}
	cases := []struct {
		name     string
		provider domain.IdentityProviderType
		claims   domain.FederatedClaims
		email    string
		reason   domain.SSOReason
	}{
		{"google with hd", domain.ProviderTypeGoogle, domain.FederatedClaims{Email: "Ana@Acme.test", EmailVerified: true, HostedDomain: "acme.test"}, "ana@acme.test", domain.SSOReasonNone},
		{"google without hd", domain.ProviderTypeGoogle, domain.FederatedClaims{Email: "ana@acme.test", EmailVerified: true}, "", domain.SSOReasonEmailUnverified},
		{"google unverified", domain.ProviderTypeGoogle, domain.FederatedClaims{Email: "ana@acme.test", HostedDomain: "acme.test"}, "", domain.SSOReasonEmailUnverified},
		{"microsoft upn", domain.ProviderTypeMicrosoft, domain.FederatedClaims{Email: "ana@acme.test", DirectoryID: "tid", PreferredUsername: "ana@acme.test"}, "ana@acme.test", domain.SSOReasonNone},
		{"microsoft upn of another domain", domain.ProviderTypeMicrosoft, domain.FederatedClaims{Email: "ana@acme.test", DirectoryID: "tid", PreferredUsername: "ana@other.test"}, "", domain.SSOReasonEmailUnverified},
		{"microsoft without directory", domain.ProviderTypeMicrosoft, domain.FederatedClaims{Email: "ana@acme.test", PreferredUsername: "ana@acme.test"}, "", domain.SSOReasonEmailUnverified},
		{"oidc verified", domain.ProviderTypeOIDC, domain.FederatedClaims{Email: "ana@acme.test", EmailVerified: true}, "ana@acme.test", domain.SSOReasonNone},
		{"oidc unverified", domain.ProviderTypeOIDC, domain.FederatedClaims{Email: "ana@acme.test"}, "", domain.SSOReasonEmailUnverified},
		{"oidc domain not verified", domain.ProviderTypeOIDC, domain.FederatedClaims{Email: "ana@other.test", EmailVerified: true}, "", domain.SSOReasonDomainUnverified},
		{"no email", domain.ProviderTypeOIDC, domain.FederatedClaims{EmailVerified: true}, "", domain.SSOReasonEmailUnverified},
	}
	for _, c := range cases {
		email, reason := domain.CheckFirstLink(c.provider, c.claims, verified)
		if email != c.email || reason != c.reason {
			t.Errorf("%s: got %q %q, want %q %q", c.name, email, reason, c.email, c.reason)
		}
	}
}
