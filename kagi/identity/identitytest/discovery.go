package identitytest

import (
	"context"
	"sync"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Discovery is an issuer discovery that knows the issuers of Issuers and refuses the others.
type Discovery struct {
	mu      sync.Mutex
	Issuers map[string]domain.IssuerEndpoints
}

func NewDiscovery() *Discovery { return &Discovery{Issuers: map[string]domain.IssuerEndpoints{}} }

func (d *Discovery) Discover(_ context.Context, issuer string) (domain.IssuerEndpoints, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	endpoints, ok := d.Issuers[issuer]
	if !ok {
		return domain.IssuerEndpoints{}, errs.Newf(domain.ErrIssuerDiscovery, "the issuer %s does not answer", issuer).
			WithFields(errs.FieldError{Field: "issuer", Code: domain.ErrIssuerDiscovery.Code, Message: "the issuer does not answer"})
	}
	return endpoints, nil
}
