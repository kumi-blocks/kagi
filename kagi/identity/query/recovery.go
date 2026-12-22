package query

import (
	"context"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/clock"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// RecoveryView is a recovery with its status at the time of the query.
type RecoveryView struct {
	domain.Recovery
	Status domain.RecoveryStatus
}

// TenantRecovery is how the caller's own tenant gets back in.
type TenantRecovery struct {
	// Available is false where the installation's configuration recovers the tenant.
	Available bool
	Contact   *domain.RecoveryContact
	Last      *RecoveryView
	// Admins is how many enabled people have the tenant-admin.
	Admins int
}

// NeedsSetup says nobody would get the tenant back: it has one admin and no contact.
func (r TenantRecovery) NeedsSetup() bool { return r.Available && r.Contact == nil && r.Admins < 2 }

// CustomerRecovery is what the platform sees of a customer: whether there is a contact, and never who.
type CustomerRecovery struct {
	HasContact bool
	Last       *RecoveryView
}

type Recoveries struct {
	tenants     domain.TenantRepository
	recoveries  domain.RecoveryRepository
	directory   domain.Directory
	hasRecovery func(ids.UUID) bool
	clock       clock.Clock
}

func NewRecoveries(tenants domain.TenantRepository, recoveries domain.RecoveryRepository, directory domain.Directory, hasRecovery func(ids.UUID) bool, c clock.Clock) *Recoveries {
	return &Recoveries{tenants: tenants, recoveries: recoveries, directory: directory, hasRecovery: hasRecovery, clock: c}
}

func (q *Recoveries) GetTenantRecovery(ctx context.Context) (result TenantRecovery, err error) {
	ctx, span := startSpan(ctx, "get_tenant_recovery")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return TenantRecovery{}, err
	}
	users, err := q.directory.ListUsers(ctx, tenantID)
	if err != nil {
		return TenantRecovery{}, err
	}
	for _, u := range users {
		if u.Enabled && slices.Contains(u.Profiles, domain.ProfileTenantAdmin) {
			result.Admins++
		}
	}
	if result.Available = q.hasRecovery(tenantID); !result.Available {
		return result, nil
	}
	result.Contact, result.Last, err = q.read(ctx)
	return result, err
}

func (q *Recoveries) GetCustomerRecovery(ctx context.Context, tenantID ids.UUID) (result CustomerRecovery, err error) {
	ctx, span := startSpan(ctx, "get_customer_recovery")
	defer func() { endSpan(span, err) }()

	target, err := q.tenants.GetTenant(ctx, tenantID)
	if err == nil && (!target.IsProvisioned() || !q.hasRecovery(tenantID)) {
		err = errs.Newf(errs.NotFound, "tenant %s is not a customer tenant", tenantID)
	}
	if err != nil {
		return CustomerRecovery{}, err
	}
	contact, last, err := q.read(tenancy.WithTenant(ctx, tenancy.Tenant{ID: tenantID}))
	return CustomerRecovery{HasContact: contact != nil, Last: last}, err
}

func (q *Recoveries) read(ctx context.Context) (*domain.RecoveryContact, *RecoveryView, error) {
	var contact *domain.RecoveryContact
	found, err := q.recoveries.FindRecoveryContact(ctx)
	switch {
	case err == nil:
		contact = &found
	case !errs.HasCode(err, errs.NotFound):
		return nil, nil, err
	}
	last, err := q.recoveries.FindLastRecovery(ctx)
	if errs.HasCode(err, errs.NotFound) {
		return contact, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return contact, &RecoveryView{Recovery: last, Status: last.ReadStatus(q.clock.Now())}, nil
}
