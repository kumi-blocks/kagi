package identitytest

import (
	"bytes"
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func (s *Store) FindRecoveryContact(ctx context.Context) (domain.RecoveryContact, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return domain.RecoveryContact{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	contact, ok := s.RecoveryContacts[t.ID]
	if !ok {
		return domain.RecoveryContact{}, errs.New(errs.NotFound, "the tenant has no recovery contact")
	}
	return contact, nil
}

func (s *Store) SaveRecoveryContact(ctx context.Context, contact domain.RecoveryContact) error {
	return s.write(ctx, func() { s.RecoveryContacts[contact.TenantID] = contact })
}

func (s *Store) DeleteRecoveryContact(ctx context.Context) error {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return err
	}
	return s.write(ctx, func() { delete(s.RecoveryContacts, t.ID) })
}

func (s *Store) FindLastRecovery(ctx context.Context) (domain.Recovery, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return domain.Recovery{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var last domain.Recovery
	for _, r := range s.Recoveries {
		if r.TenantID == t.ID && r.ID.String() > last.ID.String() {
			last = r
		}
	}
	if last.TenantID != t.ID {
		return domain.Recovery{}, errs.New(errs.NotFound, "recovery not found")
	}
	return last, nil
}

func (s *Store) SaveRecovery(ctx context.Context, recovery domain.Recovery) error {
	return s.write(ctx, func() { s.Recoveries[recovery.ID] = recovery })
}

func (s *Store) FindRecoveryByToken(_ context.Context, tokenHash []byte) (domain.Recovery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.Recoveries {
		if bytes.Equal(r.TokenHash, tokenHash) {
			return r, nil
		}
	}
	return domain.Recovery{}, errs.New(errs.NotFound, "recovery not found")
}
