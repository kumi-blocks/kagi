package directory

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/idp"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// IssuerDiscovery reads an issuer's discovery document through the engine's OIDC discovery, from the Internet only
// unless the installation allows private networks (development and tests).
type IssuerDiscovery struct {
	allowPrivateNetworks bool
}

func NewIssuerDiscovery(allowPrivateNetworks bool) *IssuerDiscovery {
	return &IssuerDiscovery{allowPrivateNetworks: allowPrivateNetworks}
}

func (d *IssuerDiscovery) Discover(_ context.Context, issuer string) (domain.IssuerEndpoints, error) {
	discovery, err := idp.GetOidcDiscoveryByAdmin(issuer, d.allowPrivateNetworks)
	if err != nil {
		return domain.IssuerEndpoints{}, errs.Newf(domain.ErrIssuerDiscovery, "the issuer %s: %v", issuer, err).
			WithFields(errs.FieldError{Field: "issuer", Code: domain.ErrIssuerDiscovery.Code, Message: err.Error()})
	}
	return domain.IssuerEndpoints{
		AuthorizationURL: discovery.AuthorizationEndpoint, TokenURL: discovery.TokenEndpoint, UserinfoURL: discovery.UserinfoEndpoint,
	}, nil
}
