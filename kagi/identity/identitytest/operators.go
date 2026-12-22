package identitytest

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func (s *Store) LockOperators(context.Context) error { return nil }

func (s *Store) FindOperatorAccess(ctx context.Context, userID ids.UUID) (domain.OperatorAccess, error) {
	return s.findOperatorAccess(ctx, func(a domain.OperatorAccess) bool { return a.UserID == userID })
}

func (s *Store) FindOperatorRequest(ctx context.Context, requestID ids.UUID) (domain.OperatorAccess, error) {
	return s.findOperatorAccess(ctx, func(a domain.OperatorAccess) bool { return a.Request != nil && a.Request.ID == requestID })
}

func (s *Store) findOperatorAccess(ctx context.Context, matches func(domain.OperatorAccess) bool) (domain.OperatorAccess, error) {
	list, err := s.ListOperatorAccess(ctx)
	if err != nil {
		return domain.OperatorAccess{}, err
	}
	for _, a := range list {
		if matches(a) {
			return a, nil
		}
	}
	return domain.OperatorAccess{}, errs.New(errs.NotFound, "operator request not found")
}

func (s *Store) ListOperatorAccess(ctx context.Context) ([]domain.OperatorAccess, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []domain.OperatorAccess
	for _, a := range s.Operators {
		if a.TenantID == t.ID {
			list = append(list, a)
		}
	}
	return list, nil
}

func (s *Store) SaveOperatorAccess(ctx context.Context, access domain.OperatorAccess) error {
	return s.write(ctx, func() { s.Operators[access.UserID] = access })
}
