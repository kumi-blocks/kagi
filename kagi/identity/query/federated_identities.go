package query

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// FederatedIdentities reads the links of the tenant's people to their provider's accounts (ADR 34 point 2).
type FederatedIdentities struct {
	directory  domain.Directory
	repository domain.FederatedIdentityRepository
}

func NewFederatedIdentities(directory domain.Directory, repository domain.FederatedIdentityRepository) *FederatedIdentities {
	return &FederatedIdentities{directory: directory, repository: repository}
}

// ListFederatedIdentities answers the person's links, with the email the provider last answered, which the console
// shows when it differs from the person's.
func (q *FederatedIdentities) ListFederatedIdentities(ctx context.Context, userID ids.UUID) (links []domain.FederatedIdentity, err error) {
	ctx, span := startSpan(ctx, "list_federated_identities")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = q.directory.FindUser(ctx, tenantID, userID); err != nil {
		return nil, err
	}
	links, err = q.repository.ListFederatedIdentities(ctx, userID)
	if links == nil {
		links = []domain.FederatedIdentity{}
	}
	return links, err
}
