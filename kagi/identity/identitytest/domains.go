package identitytest

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func (s *Store) ListTenantDomains(ctx context.Context) ([]domain.TenantDomain, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := slices.Collect(maps.Values(s.Domains[t.ID]))
	slices.SortFunc(list, func(a, b domain.TenantDomain) int { return strings.Compare(a.Domain, b.Domain) })
	return list, nil
}

func (s *Store) FindTenantDomain(ctx context.Context, name string) (domain.TenantDomain, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return domain.TenantDomain{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.Domains[t.ID][name]
	if !ok {
		return domain.TenantDomain{}, errs.Newf(errs.NotFound, "domain %s not found", name)
	}
	return d, nil
}

func (s *Store) AddTenantDomain(ctx context.Context, d domain.TenantDomain) error {
	if _, err := s.FindTenantDomain(ctx, d.Domain); err == nil {
		return errs.Newf(errs.Conflict, "the tenant already claimed %s", d.Domain)
	}
	return s.write(ctx, func() { s.putDomain(d) })
}

// SaveTenantDomain refuses, as the unique index does, a domain another tenant already verified.
func (s *Store) SaveTenantDomain(ctx context.Context, d domain.TenantDomain) error {
	current, err := s.FindTenantDomain(ctx, d.Domain)
	if err != nil {
		return err
	}
	if d.Status == domain.DomainVerified && s.isVerifiedElsewhere(d) {
		return errs.Newf(domain.ErrDomainTaken, "another tenant verified %s", d.Domain)
	}
	d.TenantID, d.Token, d.CreatedAt = current.TenantID, current.Token, current.CreatedAt
	return s.write(ctx, func() { s.putDomain(d) })
}

func (s *Store) DeleteTenantDomain(ctx context.Context, name string) error {
	current, err := s.FindTenantDomain(ctx, name)
	if err != nil {
		return err
	}
	return s.write(ctx, func() { delete(s.Domains[current.TenantID], name) })
}

func (s *Store) putDomain(d domain.TenantDomain) {
	if s.Domains[d.TenantID] == nil {
		s.Domains[d.TenantID] = map[string]domain.TenantDomain{}
	}
	s.Domains[d.TenantID][d.Domain] = d
}

func (s *Store) isVerifiedElsewhere(d domain.TenantDomain) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tenantID, domains := range s.Domains {
		if other, ok := domains[d.Domain]; ok && tenantID != d.TenantID && other.Status == domain.DomainVerified {
			return true
		}
	}
	return false
}

// DNS answers the TXT records of Records; Err fails every lookup.
type DNS struct {
	mu      sync.Mutex
	Records map[string][]string
	Err     error
}

func NewDNS() *DNS { return &DNS{Records: map[string][]string{}} }

func (d *DNS) SetTXT(name string, values ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Records[name] = values
}

func (d *DNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Err != nil {
		return nil, d.Err
	}
	return slices.Clone(d.Records[name]), nil
}
