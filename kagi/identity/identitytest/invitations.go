package identitytest

import (
	"bytes"
	"context"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func (s *Store) SaveInvitation(ctx context.Context, invitation domain.Invitation) error {
	return s.write(ctx, func() { s.Invitations[invitation.ID] = invitation })
}

func (s *Store) FindInvitation(ctx context.Context, id ids.UUID) (domain.Invitation, error) {
	return s.findInvitation(ctx, func(i domain.Invitation) bool { return i.ID == id })
}

func (s *Store) FindCurrentInvitation(ctx context.Context) (domain.Invitation, error) {
	return s.findInvitation(ctx, func(i domain.Invitation) bool { return i.CancelledAt == nil })
}

func (s *Store) FindInvitationByToken(_ context.Context, tokenHash []byte) (domain.Invitation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range s.Invitations {
		if bytes.Equal(i.TokenHash, tokenHash) {
			return i, nil
		}
	}
	return domain.Invitation{}, errs.New(errs.NotFound, "invitation not found")
}

func (s *Store) ListInvitations(ctx context.Context, req page.Request) ([]domain.Invitation, error) {
	list, err := s.listInvitations(ctx, func(i domain.Invitation) bool {
		return req.After == nil || i.ID.String() < req.After.ID.String()
	})
	if len(list) > req.FetchLimit() {
		list = list[:req.FetchLimit()]
	}
	return list, err
}

func (s *Store) findInvitation(ctx context.Context, matches func(domain.Invitation) bool) (domain.Invitation, error) {
	list, err := s.listInvitations(ctx, matches)
	if err != nil {
		return domain.Invitation{}, err
	}
	if len(list) == 0 {
		return domain.Invitation{}, errs.New(errs.NotFound, "invitation not found")
	}
	return list[0], nil
}

func (s *Store) listInvitations(ctx context.Context, matches func(domain.Invitation) bool) ([]domain.Invitation, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []domain.Invitation
	for _, i := range s.Invitations {
		if i.TenantID == t.ID && matches(i) {
			list = append(list, i)
		}
	}
	slices.SortFunc(list, func(a, b domain.Invitation) int { return compare(b.ID.String(), a.ID.String()) })
	return list, nil
}
