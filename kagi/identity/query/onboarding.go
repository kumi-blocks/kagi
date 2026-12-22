package query

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/clock"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Onboardings reads the people the platform onboarded into a customer tenant, and nobody else of the tenant
// (ADR 29 point B).
type Onboardings struct {
	tenants     domain.TenantRepository
	credentials domain.InitialCredentialRepository
	directory   domain.Directory
	platform    ids.UUID
	clock       clock.Clock
}

func NewOnboardings(tenants domain.TenantRepository, credentials domain.InitialCredentialRepository, directory domain.Directory,
	platform ids.UUID, c clock.Clock,
) *Onboardings {
	return &Onboardings{tenants: tenants, credentials: credentials, directory: directory, platform: platform, clock: c}
}

type ListOnboardingsInput struct {
	Actor    domain.Actor
	TenantID ids.UUID
	Page     page.Request
}

// ListOnboardings pages the platform's onboardings of the tenant, newest first. An activated person shows only its
// username and when it first signed in: what it is now is the customer's.
func (q *Onboardings) ListOnboardings(ctx context.Context, in ListOnboardingsInput) (result page.Page[domain.Onboarding], err error) {
	ctx, span := startSpan(ctx, "list_onboardings")
	defer func() { endSpan(span, err) }()

	caller, err := readTenantID(ctx)
	if err != nil {
		return page.Page[domain.Onboarding]{}, err
	}
	if err = domain.CheckPlatformOperator(caller, q.platform, in.Actor); err != nil {
		return page.Page[domain.Onboarding]{}, err
	}
	target, err := q.tenants.GetTenant(ctx, in.TenantID)
	if err == nil && (!target.IsUsable() || in.TenantID == q.platform) {
		err = errs.Newf(errs.NotFound, "tenant %s is not an active customer tenant", in.TenantID)
	}
	if err != nil {
		return page.Page[domain.Onboarding]{}, err
	}
	ctx = tenancy.WithTenant(ctx, tenancy.Tenant{ID: in.TenantID})
	credentials, err := q.credentials.ListInitialCredentials(ctx, q.platform, in.Page)
	if err != nil {
		return page.Page[domain.Onboarding]{}, err
	}
	onboardings := make([]domain.Onboarding, 0, len(credentials))
	for _, c := range credentials {
		user, err := q.directory.FindUser(ctx, in.TenantID, c.UserID)
		found := err == nil
		if err != nil && !errs.HasCode(err, errs.NotFound) {
			return page.Page[domain.Onboarding]{}, err
		}
		status := c.ReadStatus(user, found, q.clock.Now())
		if status == domain.OnboardingActivated {
			user = domain.User{ID: user.ID, TenantID: user.TenantID, Username: user.Username, ActivatedAt: c.ReadActivatedAt(user)}
		}
		onboardings = append(onboardings, domain.Onboarding{Credential: c, User: user, Status: status})
	}
	return page.Build(onboardings, in.Page, func(o domain.Onboarding) page.Cursor { return page.Cursor{ID: o.Credential.UserID} }), nil
}
