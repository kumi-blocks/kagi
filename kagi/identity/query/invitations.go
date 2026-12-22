package query

import (
	"context"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/clock"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Invitations reads the platform's invitations to the first admin of a customer tenant, and nobody of the tenant
// (ADR 42 section 5).
type Invitations struct {
	tenants     domain.TenantRepository
	invitations domain.InvitationRepository
	platform    ids.UUID
	clock       clock.Clock
}

func NewInvitations(tenants domain.TenantRepository, invitations domain.InvitationRepository, platform ids.UUID, c clock.Clock) *Invitations {
	return &Invitations{tenants: tenants, invitations: invitations, platform: platform, clock: c}
}

type ListInvitationsInput struct {
	Actor    domain.Actor
	TenantID ids.UUID
	Page     page.Request
}

// InvitationView is an invitation with its status at the time of the query.
type InvitationView struct {
	domain.Invitation
	Status domain.InvitationStatus
}

// TenantInvitations are the invitations of a tenant and when a person first entered it, which ended them.
type TenantInvitations struct {
	page.Page[InvitationView]
	EnteredAt *time.Time
}

// ListInvitations pages the invitations, newest first. Once a person entered the tenant they show no name and no email:
// what the person is now is the customer's.
func (q *Invitations) ListInvitations(ctx context.Context, in ListInvitationsInput) (result TenantInvitations, err error) {
	ctx, span := startSpan(ctx, "list_invitations")
	defer func() { endSpan(span, err) }()

	caller, err := readTenantID(ctx)
	if err != nil {
		return TenantInvitations{}, err
	}
	if err = domain.CheckPlatformOperator(caller, q.platform, in.Actor); err != nil {
		return TenantInvitations{}, err
	}
	target, err := q.tenants.GetTenant(ctx, in.TenantID)
	if err == nil && (!target.IsUsable() || in.TenantID == q.platform) {
		err = errs.Newf(errs.NotFound, "tenant %s is not an active customer tenant", in.TenantID)
	}
	if err != nil {
		return TenantInvitations{}, err
	}
	invitations, err := q.invitations.ListInvitations(tenancy.WithTenant(ctx, tenancy.Tenant{ID: in.TenantID}), in.Page)
	if err != nil {
		return TenantInvitations{}, err
	}
	now := q.clock.Now()
	views := make([]InvitationView, 0, len(invitations))
	for _, invitation := range invitations {
		if target.IsEntered() {
			invitation.DisplayName, invitation.Email = "", ""
		}
		views = append(views, InvitationView{Invitation: invitation, Status: invitation.ReadStatus(target.IsEntered(), now)})
	}
	built := page.Build(views, in.Page, func(v InvitationView) page.Cursor { return page.Cursor{ID: v.ID} })
	return TenantInvitations{Page: built, EnteredAt: target.EnteredAt}, nil
}
