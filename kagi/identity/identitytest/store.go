package identitytest

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Store is an in-memory database: a transaction applies its writes only when fn succeeds. Like the real
// outbox and RLS, writes need a tenant in the context.
type Store struct {
	mu          sync.Mutex
	locks       map[ids.UUID]*sync.Mutex
	Tenants     map[ids.UUID]domain.Tenant
	Audit       []domain.AuditEntry
	Revocations []domain.Revocation
	Rotations   []domain.KeyRotation
	// Names are the labels published by tenant and actor id, empty for a forgotten one.
	Names       map[ids.UUID]map[string]string
	Keys        map[string]domain.SigningKeyState
	Credentials map[ids.UUID]domain.InitialCredential
	Invitations map[ids.UUID]domain.Invitation
	Operators   map[ids.UUID]domain.OperatorAccess
	// RecoveryContacts are by tenant.
	RecoveryContacts map[ids.UUID]domain.RecoveryContact
	Recoveries       map[ids.UUID]domain.Recovery
	// Domains are the claimed domains by tenant and name.
	Domains    map[ids.UUID]map[string]domain.TenantDomain
	FailWrites error
	// FailAudit, when set, answers the error of an audit entry.
	FailAudit func(domain.AuditEntry) error
}

var (
	_ domain.UnitOfWork                  = (*Store)(nil)
	_ domain.TenantRepository            = (*Store)(nil)
	_ domain.AuditRepository             = (*Store)(nil)
	_ domain.EventRecorder               = (*Store)(nil)
	_ domain.ActorNameRepository         = (*Store)(nil)
	_ domain.SigningKeyRepository        = (*Store)(nil)
	_ domain.InitialCredentialRepository = (*Store)(nil)
	_ domain.InvitationRepository        = (*Store)(nil)
	_ domain.OperatorRepository          = (*Store)(nil)
	_ domain.RecoveryRepository          = (*Store)(nil)
	_ domain.DomainRepository            = (*Store)(nil)
)

func NewStore() *Store {
	return &Store{
		Tenants: map[ids.UUID]domain.Tenant{}, Keys: map[string]domain.SigningKeyState{}, Credentials: map[ids.UUID]domain.InitialCredential{},
		Domains: map[ids.UUID]map[string]domain.TenantDomain{}, locks: map[ids.UUID]*sync.Mutex{}, Invitations: map[ids.UUID]domain.Invitation{},
		Operators: map[ids.UUID]domain.OperatorAccess{}, RecoveryContacts: map[ids.UUID]domain.RecoveryContact{}, Recoveries: map[ids.UUID]domain.Recovery{},
		Names: map[ids.UUID]map[string]string{},
	}
}

type txKey struct{}

type pending struct {
	writes []func()
	locked []ids.UUID
}

// scopedTx is the open transaction and the tenant whose rows it may write, as the row level security of the real one.
type scopedTx struct {
	*pending
	tenantID ids.UUID
}

func (s *Store) RunInTx(ctx context.Context, fn func(ctx context.Context) error) error {
	tenant, err := tenancy.Require(ctx)
	if err != nil {
		return err
	}
	if current, ok := ctx.Value(txKey{}).(scopedTx); ok {
		return fn(context.WithValue(ctx, txKey{}, scopedTx{pending: current.pending, tenantID: tenant.ID}))
	}
	tx := &pending{}
	defer s.unlockTenants(tx)
	if err := fn(context.WithValue(ctx, txKey{}, scopedTx{pending: tx, tenantID: tenant.ID})); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range tx.writes {
		w()
	}
	return nil
}

func (s *Store) write(ctx context.Context, apply func()) error {
	if s.FailWrites != nil {
		return s.FailWrites
	}
	if _, err := tenancy.Require(ctx); err != nil {
		return err
	}
	if tx, ok := ctx.Value(txKey{}).(scopedTx); ok {
		tx.writes = append(tx.writes, apply)
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	apply()
	return nil
}

func (s *Store) GetTenant(_ context.Context, id ids.UUID) (domain.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.Tenants[id]
	if !ok {
		return domain.Tenant{}, errs.Newf(errs.NotFound, "tenant %s not found", id)
	}
	return t, nil
}

// LockTenant holds the tenant until the transaction ends, as the row lock of the real one.
func (s *Store) LockTenant(ctx context.Context, id ids.UUID) (domain.Tenant, error) {
	if tx, ok := ctx.Value(txKey{}).(scopedTx); ok && !slices.Contains(tx.locked, id) {
		s.mu.Lock()
		if s.locks[id] == nil {
			s.locks[id] = &sync.Mutex{}
		}
		lock := s.locks[id]
		s.mu.Unlock()
		lock.Lock()
		tx.locked = append(tx.locked, id)
	}
	return s.GetTenant(ctx, id)
}

func (s *Store) unlockTenants(tx *pending) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range tx.locked {
		s.locks[id].Unlock()
	}
}

func (s *Store) SaveTenant(ctx context.Context, tenant domain.Tenant) error {
	return s.write(ctx, func() {
		tenant.EnteredAt = s.Tenants[tenant.ID].EnteredAt
		s.Tenants[tenant.ID] = tenant
	})
}

// RecordEntry takes the tenant as LockTenant does, so an entry waits for the onboarding that is under way.
func (s *Store) RecordEntry(ctx context.Context, tenantID, userID ids.UUID, at time.Time) error {
	if _, err := s.LockTenant(ctx, tenantID); err != nil {
		return err
	}
	return s.write(ctx, func() {
		if tenant := s.Tenants[tenantID]; !tenant.IsEntered() {
			tenant.EnteredAt = &at
			s.Tenants[tenantID] = tenant
		}
		if credential, ok := s.Credentials[userID]; ok && credential.EnteredAt == nil {
			credential.EnteredAt = &at
			s.Credentials[userID] = credential
		}
	})
}

func (s *Store) ListProvisionedTenants(_ context.Context, after ids.UUID, limit int) ([]domain.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []domain.Tenant
	for _, t := range s.Tenants {
		if t.IsProvisioned() && t.ID.String() > after.String() {
			list = append(list, t)
		}
	}
	slices.SortFunc(list, func(a, b domain.Tenant) int { return compare(a.ID.String(), b.ID.String()) })
	if len(list) > limit {
		list = list[:limit]
	}
	return list, nil
}

func (s *Store) ListPurgeableTenants(_ context.Context, closedBefore time.Time, limit int) ([]domain.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []domain.Tenant
	for _, t := range s.Tenants {
		if t.IsClosed() && t.PurgedAt == nil && t.ClosedAt != nil && t.ClosedAt.Before(closedBefore) {
			list = append(list, t)
		}
	}
	slices.SortFunc(list, func(a, b domain.Tenant) int { return a.ClosedAt.Compare(*b.ClosedAt) })
	if len(list) > limit {
		list = list[:limit]
	}
	return list, nil
}

func (s *Store) RecordAudit(ctx context.Context, entry domain.AuditEntry) error {
	if tx, ok := ctx.Value(txKey{}).(scopedTx); ok && tx.tenantID != entry.TenantID {
		return fmt.Errorf("audit entry of tenant %s in a transaction of tenant %s", entry.TenantID, tx.tenantID)
	}
	if s.FailAudit != nil {
		if err := s.FailAudit(entry); err != nil {
			return err
		}
	}
	return s.write(ctx, func() { s.Audit = append(s.Audit, entry) })
}

func (s *Store) ListAudit(ctx context.Context, req page.Request) ([]domain.AuditEntry, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []domain.AuditEntry
	for i := len(s.Audit) - 1; i >= 0; i-- {
		e := s.Audit[i]
		if e.TenantID == t.ID && (req.After == nil || e.ID.String() < req.After.ID.String()) {
			list = append(list, e)
		}
	}
	if len(list) > req.FetchLimit() {
		list = list[:req.FetchLimit()]
	}
	return list, nil
}

func (s *Store) RecordRevocation(ctx context.Context, revocation domain.Revocation) error {
	return s.write(ctx, func() { s.Revocations = append(s.Revocations, revocation) })
}

func (s *Store) RecordKeyRotation(ctx context.Context, rotation domain.KeyRotation) error {
	return s.write(ctx, func() { s.Rotations = append(s.Rotations, rotation) })
}

func (s *Store) PublishActorName(ctx context.Context, name domain.ActorName, _ time.Time) (bool, error) {
	s.mu.Lock()
	label, known := s.Names[name.TenantID][name.ActorID]
	s.mu.Unlock()
	if known && (label == "" || label == name.Label) {
		return false, nil
	}
	return true, s.saveName(ctx, name.TenantID, name.ActorID, name.Label)
}

func (s *Store) ForgetActorName(ctx context.Context, tenantID ids.UUID, actorID string, _ time.Time) error {
	return s.saveName(ctx, tenantID, actorID, "")
}

func (s *Store) saveName(ctx context.Context, tenantID ids.UUID, actorID, label string) error {
	if tx, ok := ctx.Value(txKey{}).(scopedTx); !ok || tx.tenantID != tenantID {
		return fmt.Errorf("name of an actor of tenant %s outside a transaction of the tenant", tenantID)
	}
	return s.write(ctx, func() {
		if s.Names[tenantID] == nil {
			s.Names[tenantID] = map[string]string{}
		}
		s.Names[tenantID][actorID] = label
	})
}

func (s *Store) ListPublishedNames(ctx context.Context) (map[string]string, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.Names[t.ID]), nil
}

func (s *Store) LockSigningRing(context.Context, string) error { return nil }

func (s *Store) FindSigningKey(_ context.Context, ring, kid string) (domain.SigningKeyState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.Keys[ring+"/"+kid]
	return state, ok, nil
}

func (s *Store) SaveSigningKey(ctx context.Context, state domain.SigningKeyState) error {
	return s.write(ctx, func() { s.Keys[state.Ring+"/"+state.KID] = state })
}

func (s *Store) ListSigningKeys(_ context.Context, ring string) ([]domain.SigningKeyState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var states []domain.SigningKeyState
	for _, state := range s.Keys {
		if state.Ring == ring {
			states = append(states, state)
		}
	}
	slices.SortFunc(states, func(a, b domain.SigningKeyState) int { return a.PublishedAt.Compare(b.PublishedAt) })
	return states, nil
}

func (s *Store) SaveInitialCredential(ctx context.Context, credential domain.InitialCredential) error {
	return s.write(ctx, func() {
		credential.EnteredAt = s.Credentials[credential.UserID].EnteredAt
		s.Credentials[credential.UserID] = credential
	})
}

func (s *Store) FindInitialCredential(ctx context.Context, userID ids.UUID) (domain.InitialCredential, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return domain.InitialCredential{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	credential, ok := s.Credentials[userID]
	if !ok || credential.TenantID != t.ID {
		return domain.InitialCredential{}, errs.Newf(errs.NotFound, "onboarding of user %s not found", userID)
	}
	return credential, nil
}

func (s *Store) ListInitialCredentials(ctx context.Context, issuedBy ids.UUID, req page.Request) ([]domain.InitialCredential, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []domain.InitialCredential
	for _, c := range s.Credentials {
		if c.TenantID == t.ID && c.IssuedByTenant == issuedBy && (req.After == nil || c.UserID.String() < req.After.ID.String()) {
			list = append(list, c)
		}
	}
	slices.SortFunc(list, func(a, b domain.InitialCredential) int { return compare(b.UserID.String(), a.UserID.String()) })
	if len(list) > req.FetchLimit() {
		list = list[:req.FetchLimit()]
	}
	return list, nil
}

// ListActions answers the audited actions with their results, in order.
func (s *Store) ListActions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.Audit))
	for _, e := range s.Audit {
		out = append(out, e.Action+":"+string(e.Result))
	}
	return out
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
