package command

import (
	"context"
	"errors"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type MigrateGrants struct{ d Deps }

func NewMigrateGrants(d Deps) *MigrateGrants { return &MigrateGrants{d: d} }

// Execute makes the stored grants of every provisioned tenant follow the catalog of this binary (ADR 42 rule 7): a scope
// that changed its name gets the new one, and one that does not take the profile, the person or the app that has it
// leaves. The apps of the services follow the configuration, in ReconcileServices. It is idempotent and answers how many
// grants changed. A tenant that fails is logged and skipped; the next start tries again.
func (uc *MigrateGrants) Execute(ctx context.Context) (updated int, err error) {
	ctx, span := startSpan(ctx, "migrate_grants")
	defer func() { endSpan(span, err) }()

	platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	after := ids.Nil
	for {
		tenants, err := uc.d.Tenants.ListProvisionedTenants(platform, after, reconcilePageSize)
		if err != nil {
			return updated, err
		}
		for _, tenant := range tenants {
			n, err := uc.migrateTenant(uc.d.WithTenant(ctx, tenant.ID), tenant.ID)
			updated += n
			if err != nil {
				uc.d.Logger.WarnContext(ctx, "grant migration failed", "tenant_id", tenant.ID.String(), "error", err)
			}
		}
		if len(tenants) < reconcilePageSize {
			return updated, nil
		}
		after = tenants[len(tenants)-1].ID
	}
}

func (uc *MigrateGrants) migrateTenant(ctx context.Context, tenantID ids.UUID) (int, error) {
	profiles, profilesErr := uc.migrateProfiles(ctx, tenantID)
	users, usersErr := uc.migrateUsers(ctx, tenantID)
	apps, appsErr := uc.migrateApps(ctx, tenantID)
	return profiles + users + apps, errors.Join(profilesErr, usersErr, appsErr)
}

func (uc *MigrateGrants) migrateProfiles(ctx context.Context, tenantID ids.UUID) (int, error) {
	profiles, err := uc.d.Directory.ListProfiles(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, profile := range profiles {
		scopes, changed := uc.migrate(profile.Scopes, domain.BuildPersonHolder(uc.d.isPlatform(tenantID)))
		if !changed {
			continue
		}
		profile.Scopes, profile.UpdatedAt, profile.RecomputePending = scopes, uc.d.Clock.Now(), true
		if err = uc.save(ctx, domain.ActionProfileUpdated, domain.TargetProfile, profile.Name, uc.d.Directory.UpdateProfile(ctx, tenantID, profile)); err != nil {
			return updated, err
		}
		updated++
	}
	return updated, nil
}

// migrateUsers changes the loose scopes and leaves the effective ones to ReconcileProfiles, which reads both.
func (uc *MigrateGrants) migrateUsers(ctx context.Context, tenantID ids.UUID) (int, error) {
	users, err := uc.d.Directory.ListUsers(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, user := range users {
		scopes, changed := uc.migrate(user.Scopes, domain.BuildPersonHolder(uc.d.isPlatform(tenantID)))
		if !changed {
			continue
		}
		user.Scopes = scopes
		if err = uc.save(ctx, domain.ActionUserAccessUpdated, domain.TargetUser, user.ID.String(), uc.d.Directory.UpdateUserAccess(ctx, user)); err != nil {
			return updated, err
		}
		updated++
	}
	return updated, nil
}

func (uc *MigrateGrants) migrateApps(ctx context.Context, tenantID ids.UUID) (int, error) {
	apps, err := uc.d.Directory.ListApps(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, app := range apps {
		scopes, changed := uc.migrate(app.Scopes, domain.BuildAppHolder(uc.d.isPlatform(tenantID)))
		if app.Kind != domain.AppKindM2M || !changed {
			continue
		}
		app.Scopes = scopes
		if err = uc.save(ctx, domain.ActionAppScopesUpdated, domain.TargetApp, app.AppID, uc.d.Directory.UpdateApp(ctx, app)); err != nil {
			return updated, err
		}
		updated++
	}
	return updated, nil
}

func (uc *MigrateGrants) migrate(scopes []string, holder domain.Holder) ([]string, bool) {
	next := uc.d.Catalog.MigrateGrants(scopes, holder)
	return next, !slices.Equal(next, domain.NormalizeScopes(scopes))
}

func (uc *MigrateGrants) save(ctx context.Context, action string, targetType domain.TargetType, targetID string, err error) error {
	c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: action, targetType: targetType, targetID: targetID}
	return uc.d.finish(ctx, c, err, nil)
}
