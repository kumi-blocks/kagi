package identitytest

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// SSO is the tenant's provider: StartSSO answers a request with a fixed state, and FinishSSO answers the claims put
// under a code, or ErrIdPTokenInvalid for any other code.
type SSO struct {
	mu        sync.Mutex
	Claims    map[string]domain.FederatedClaims
	Started   []domain.IdentityProvider
	Exchanges []domain.SSOExchange
	next      int
}

var _ domain.SSOAuthority = (*SSO)(nil)

func NewSSO() *SSO { return &SSO{Claims: map[string]domain.FederatedClaims{}} }

// SSOState is the state of the n-th request, from 1.
func SSOState(n int) string { return "state-" + strings.Repeat("s", n) }

func (s *SSO) StartSSO(_ context.Context, provider domain.IdentityProvider, loginHint string) (domain.SSORequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	s.Started = append(s.Started, provider)
	state := SSOState(s.next)
	return domain.SSORequest{
		AuthorizeURL: "https://idp.test/authorize?state=" + state + "&login_hint=" + loginHint, State: state, Nonce: "idp-nonce",
		SealedVerifier: []byte("sealed-verifier"),
	}, nil
}

func (s *SSO) FinishSSO(_ context.Context, exchange domain.SSOExchange) (domain.FederatedClaims, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Exchanges = append(s.Exchanges, exchange)
	claims, ok := s.Claims[exchange.Code]
	if !ok {
		return domain.FederatedClaims{}, errs.New(domain.ErrIdPTokenInvalid, "unknown code")
	}
	return claims, nil
}

// FederatedIdentities keeps the links in memory, with the unique subject of the installation and RLS by tenant.
type FederatedIdentities struct {
	mu    sync.Mutex
	Links []domain.FederatedIdentity
	// Reads counts the calls of ListFederatedUsers.
	Reads int
}

var _ domain.FederatedIdentityRepository = (*FederatedIdentities)(nil)

func (r *FederatedIdentities) FindFederatedIdentity(ctx context.Context, issuer, subject string) (domain.FederatedIdentity, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return domain.FederatedIdentity{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.Links {
		if l.TenantID == t.ID && l.Issuer == issuer && l.Subject == subject {
			return l, nil
		}
	}
	return domain.FederatedIdentity{}, errs.New(errs.NotFound, "not linked")
}

func (r *FederatedIdentities) AddFederatedIdentity(ctx context.Context, fi domain.FederatedIdentity) error {
	if _, err := tenancy.Require(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.Links {
		if (l.Issuer == fi.Issuer && l.Subject == fi.Subject) || (l.TenantID == fi.TenantID && l.ProviderName == fi.ProviderName && l.UserID == fi.UserID) {
			return errs.New(errs.Conflict, "already linked")
		}
	}
	r.Links = append(r.Links, fi)
	return nil
}

func (r *FederatedIdentities) SaveFederatedIdentitySeen(ctx context.Context, fi domain.FederatedIdentity) error {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, l := range r.Links {
		if l.TenantID == t.ID && l.Issuer == fi.Issuer && l.Subject == fi.Subject {
			r.Links[i].LastEmail, r.Links[i].LastSeenAt = fi.LastEmail, fi.LastSeenAt
		}
	}
	return nil
}

func (r *FederatedIdentities) ListFederatedIdentities(ctx context.Context, userID ids.UUID) ([]domain.FederatedIdentity, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var list []domain.FederatedIdentity
	for _, l := range r.Links {
		if l.TenantID == t.ID && l.UserID == userID {
			list = append(list, l)
		}
	}
	return list, nil
}

func (r *FederatedIdentities) ListFederatedUsers(ctx context.Context, userIDs []ids.UUID) ([]ids.UUID, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Reads++
	var list []ids.UUID
	for _, l := range r.Links {
		if l.TenantID == t.ID && slices.Contains(userIDs, l.UserID) && !slices.Contains(list, l.UserID) {
			list = append(list, l.UserID)
		}
	}
	return list, nil
}

func (r *FederatedIdentities) DeleteFederatedIdentity(ctx context.Context, userID ids.UUID, providerName string) error {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	before := len(r.Links)
	r.Links = slices.DeleteFunc(r.Links, func(l domain.FederatedIdentity) bool {
		return l.TenantID == t.ID && l.UserID == userID && l.ProviderName == providerName
	})
	if len(r.Links) == before {
		return errs.New(errs.NotFound, "not linked")
	}
	return nil
}

func (r *FederatedIdentities) DeleteProviderFederatedIdentities(ctx context.Context, providerName string) (int, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	before := len(r.Links)
	r.Links = slices.DeleteFunc(r.Links, func(l domain.FederatedIdentity) bool { return l.TenantID == t.ID && l.ProviderName == providerName })
	return before - len(r.Links), nil
}

func (s *Store) FindVerifiedDomainTenant(_ context.Context, name string) (ids.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tenantID, domains := range s.Domains {
		if d, ok := domains[name]; ok && d.Status == domain.DomainVerified {
			return tenantID, nil
		}
	}
	return ids.Nil, errs.Newf(errs.NotFound, "no tenant verified %s", name)
}

func (r *SignIns) ConsumeSignInState(ctx context.Context, idHash, stateHash []byte, now time.Time) (domain.SignInFlow, error) {
	if _, err := tenancy.Require(ctx); err != nil {
		return domain.SignInFlow{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	flow, ok := r.Flows[string(idHash)]
	if !ok || !now.Before(flow.ExpiresAt) || flow.Stage != domain.SignInStageSSO || flow.IdPStateHash == nil || !bytes.Equal(flow.IdPStateHash, stateHash) {
		return domain.SignInFlow{}, errs.New(errs.NotFound, "no flow with the state")
	}
	flow.IdPStateHash = nil
	r.Flows[string(idHash)] = flow
	return flow, nil
}
