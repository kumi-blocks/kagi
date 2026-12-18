package query

import (
	"context"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Domains reads the email domains the tenant claimed.
type Domains struct {
	repository domain.DomainRepository
}

func NewDomains(repository domain.DomainRepository) *Domains { return &Domains{repository: repository} }

// ListIdentityDomains answers the tenant's domains in name order, with the TXT record each one needs.
func (q *Domains) ListIdentityDomains(ctx context.Context) (domains []domain.TenantDomain, err error) {
	ctx, span := startSpan(ctx, "list_identity_domains")
	defer func() { endSpan(span, err) }()

	if _, err = readTenantID(ctx); err != nil {
		return nil, err
	}
	return q.repository.ListTenantDomains(ctx)
}
