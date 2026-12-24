package command

import (
	"context"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// publishPersonName publishes the display name of a person who was just created, in the transaction of ctx.
func (d Deps) publishPersonName(ctx context.Context, user domain.User) error {
	name, ok := domain.BuildPersonName(user)
	if !ok {
		return nil
	}
	_, err := d.ActorNames.PublishActorName(ctx, name, d.Clock.Now())
	return err
}

func (d Deps) publishAppName(ctx context.Context, app domain.App) error {
	name, ok := app.BuildActorName()
	if !ok {
		return nil
	}
	_, err := d.ActorNames.PublishActorName(ctx, name, d.Clock.Now())
	return err
}

const (
	// namesPerRun and the interval of the worker bound the first publication: the relay sends the outbox in order, and a
	// revocation must not wait behind every name of the installation.
	namesPerRun   = 200
	tenantsPerRun = 50
	// namesRecheckAfter is how long a finished pass rests; one that skipped a tenant rests namesRetryAfter.
	namesRecheckAfter = time.Hour
	namesRetryAfter   = time.Minute
)

// PublishActorNames publishes the names the topic does not have: of who was there before Kagi published names, and of a
// change that failed between the identity engine, which has its own transaction, and the outbox. It only adds. Who is
// missing from the directory is never forgotten here, because forgetting has no way back and an engine that answers
// nobody would erase every name.
type PublishActorNames struct {
	d Deps

	after     ids.UUID
	tenants   []domain.Tenant
	pending   []domain.ActorName
	published int
	skipped   int
	restUntil time.Time
}

func NewPublishActorNames(d Deps) *PublishActorNames { return &PublishActorNames{d: d} }

// Execute does one bounded step of a pass over the tenants, and keeps the place for the next call. It is for one worker
// loop; two replicas may each run theirs, since a name that is already published is not published again.
func (uc *PublishActorNames) Execute(ctx context.Context) (err error) {
	if uc.d.Clock.Now().Before(uc.restUntil) {
		return nil
	}
	ctx, span := startSpan(ctx, "publish_actor_names")
	defer func() { endSpan(span, err) }()

	names, tenants := namesPerRun, tenantsPerRun
	for names > 0 && tenants > 0 && ctx.Err() == nil {
		if len(uc.pending) > 0 {
			batch := uc.pending[:min(names, len(uc.pending))]
			uc.pending = uc.pending[len(batch):]
			names -= len(batch)
			uc.publish(ctx, batch)
			continue
		}
		tenant, ok, err := uc.nextTenant(ctx)
		if err != nil {
			return err
		}
		if !ok {
			uc.finishPass(ctx)
			return nil
		}
		tenants--
		if tenant.IsClosed() {
			continue
		}
		if uc.pending, err = uc.listMissing(uc.d.WithTenant(ctx, tenant.ID), tenant.ID); err != nil {
			uc.skip(ctx, tenant.ID, err)
		}
	}
	return nil
}

func (uc *PublishActorNames) nextTenant(ctx context.Context) (domain.Tenant, bool, error) {
	if len(uc.tenants) == 0 {
		platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
		tenants, err := uc.d.Tenants.ListProvisionedTenants(platform, uc.after, reconcilePageSize)
		if err != nil || len(tenants) == 0 {
			return domain.Tenant{}, false, err
		}
		uc.tenants = tenants
	}
	tenant := uc.tenants[0]
	uc.tenants, uc.after = uc.tenants[1:], tenant.ID
	return tenant, true, nil
}

func (uc *PublishActorNames) listMissing(ctx context.Context, tenantID ids.UUID) ([]domain.ActorName, error) {
	// the published first: a person forgotten between the two reads is refused by the row that says so
	published, err := uc.d.ActorNames.ListPublishedNames(ctx)
	if err != nil {
		return nil, err
	}
	names, err := uc.d.Directory.ListActorNames(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var missing []domain.ActorName
	for _, name := range names {
		// a forgotten one is here with an empty label
		if label, known := published[name.ActorID]; !known || (label != "" && label != name.Label) {
			missing = append(missing, name)
		}
	}
	return missing, nil
}

// publish writes names of one tenant in one transaction. A failure leaves the rest of the tenant to the next pass.
func (uc *PublishActorNames) publish(ctx context.Context, names []domain.ActorName) {
	tenantID, count := names[0].TenantID, 0
	err := uc.d.UoW.RunInTx(uc.d.WithTenant(ctx, tenantID), func(ctx context.Context) error {
		for _, name := range names {
			published, err := uc.d.ActorNames.PublishActorName(ctx, name, uc.d.Clock.Now())
			if err != nil {
				return err
			}
			if published {
				count++
			}
		}
		return nil
	})
	if err != nil {
		uc.skip(ctx, tenantID, err)
		return
	}
	uc.published += count
}

func (uc *PublishActorNames) skip(ctx context.Context, tenantID ids.UUID, err error) {
	uc.pending = nil
	uc.skipped++
	uc.d.Logger.WarnContext(ctx, "actor names not published", "tenant_id", tenantID.String(), "error", err)
}

func (uc *PublishActorNames) finishPass(ctx context.Context) {
	rest := namesRecheckAfter
	if uc.skipped > 0 {
		rest = namesRetryAfter
	}
	uc.d.Logger.InfoContext(ctx, "actor names checked", "names_published", uc.published, "tenants_skipped", uc.skipped)
	uc.after, uc.published, uc.skipped = ids.Nil, 0, 0
	uc.restUntil = uc.d.Clock.Now().Add(rest)
}
