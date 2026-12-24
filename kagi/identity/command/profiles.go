package command

import (
	"context"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type ProfileInput struct {
	Actor       domain.Actor
	Name        string
	Description string
	Scopes      []string
}

type CreateProfile struct{ d Deps }

func NewCreateProfile(d Deps) *CreateProfile { return &CreateProfile{d: d} }

// Execute creates a profile of the tenant (ADR 26 part A, ADR 32 point 4).
func (uc *CreateProfile) Execute(ctx context.Context, in ProfileInput) (profile domain.TenantProfile, err error) {
	ctx, span := startSpan(ctx, "create_profile")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionProfileCreated, targetType: domain.TargetProfile, targetID: in.Name}
	profile, err = uc.createProfile(ctx, in)
	return profile, uc.d.finish(ctx, c, err, nil)
}

func (uc *CreateProfile) createProfile(ctx context.Context, in ProfileInput) (domain.TenantProfile, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.TenantProfile{}, err
	}
	if err = domain.CheckProfileName(uc.d.Catalog, in.Name); err != nil {
		return domain.TenantProfile{}, err
	}
	scopes, err := uc.d.checkProfileScopes(ctx, tenantID, in.Actor, in.Scopes, nil)
	if err != nil {
		return domain.TenantProfile{}, err
	}
	existing, err := uc.d.Directory.ListProfiles(ctx, tenantID)
	if err != nil {
		return domain.TenantProfile{}, err
	}
	if len(existing) >= uc.d.Settings.MaxProfiles {
		return domain.TenantProfile{}, errs.Newf(errs.QuotaExceeded, "the tenant has the %d profiles it may have", uc.d.Settings.MaxProfiles)
	}
	now := uc.d.Clock.Now()
	profile := domain.TenantProfile{Name: in.Name, Description: in.Description, Scopes: scopes, CreatedAt: now, UpdatedAt: now}
	return profile, uc.d.Directory.AddProfile(ctx, tenantID, profile)
}

type ReplaceProfile struct{ d Deps }

func NewReplaceProfile(d Deps) *ReplaceProfile { return &ReplaceProfile{d: d} }

// Execute replaces the description and scopes of a tenant's profile and recomputes the people who have it; a scope
// taken away leaves their tokens at the next refresh, within the 5 minutes of the token. When the recompute fails the
// profile stays pending and the recompute worker tries again.
func (uc *ReplaceProfile) Execute(ctx context.Context, in ProfileInput) (profile domain.TenantProfile, err error) {
	ctx, span := startSpan(ctx, "replace_profile")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionProfileUpdated, targetType: domain.TargetProfile, targetID: in.Name}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		profile, err = uc.replaceProfile(ctx, tenantID, in)
	}
	if err = uc.d.finish(ctx, c, err, nil); err != nil {
		return profile, err
	}
	if err = recomputeProfile(ctx, uc.d, tenantID, in.Actor, profile); err != nil {
		uc.d.Logger.WarnContext(ctx, "profile recompute left pending", "profile", profile.Name, "error", err)
		return profile, nil
	}
	profile.RecomputePending = false
	return profile, nil
}

func (uc *ReplaceProfile) replaceProfile(ctx context.Context, tenantID ids.UUID, in ProfileInput) (domain.TenantProfile, error) {
	if uc.d.Catalog.IsSystemProfile(in.Name) {
		return domain.TenantProfile{}, errs.Newf(errs.Conflict, "profile %s is a system profile", in.Name)
	}
	profile, err := uc.d.Directory.FindProfile(ctx, tenantID, in.Name)
	if err != nil {
		return domain.TenantProfile{}, err
	}
	scopes, err := uc.d.checkProfileScopes(ctx, tenantID, in.Actor, in.Scopes, profile.Scopes)
	if err != nil {
		return domain.TenantProfile{}, err
	}
	profile.Description, profile.Scopes, profile.UpdatedAt = in.Description, scopes, uc.d.Clock.Now()
	profile.RecomputePending = true
	return profile, uc.d.Directory.UpdateProfile(ctx, tenantID, profile)
}

type DeleteProfileInput struct {
	Actor domain.Actor
	Name  string
}

type DeleteProfile struct{ d Deps }

func NewDeleteProfile(d Deps) *DeleteProfile { return &DeleteProfile{d: d} }

// Execute deletes a tenant's profile nobody has; one people have is refused with how many (ADR 26 part A).
func (uc *DeleteProfile) Execute(ctx context.Context, in DeleteProfileInput) (err error) {
	ctx, span := startSpan(ctx, "delete_profile")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionProfileDeleted, targetType: domain.TargetProfile, targetID: in.Name}
	return uc.d.finish(ctx, c, uc.deleteProfile(ctx, in), nil)
}

func (uc *DeleteProfile) deleteProfile(ctx context.Context, in DeleteProfileInput) error {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return err
	}
	if uc.d.Catalog.IsSystemProfile(in.Name) {
		return errs.Newf(errs.Conflict, "profile %s is a system profile", in.Name)
	}
	if _, err = uc.d.Directory.FindProfile(ctx, tenantID, in.Name); err != nil {
		return err
	}
	users, err := uc.d.Directory.ListUsers(ctx, tenantID)
	if err != nil {
		return err
	}
	if n := countProfileUsers(users, in.Name); n > 0 {
		return &domain.ProfileInUseError{Name: in.Name, UsersCount: n}
	}
	return uc.d.Directory.DeleteProfile(ctx, tenantID, in.Name)
}

type RecomputePendingProfiles struct{ d Deps }

func NewRecomputePendingProfiles(d Deps) *RecomputePendingProfiles {
	return &RecomputePendingProfiles{d: d}
}

// Execute recomputes, tenant by tenant, the people of the profiles a change left pending.
func (uc *RecomputePendingProfiles) Execute(ctx context.Context) (err error) {
	ctx, span := startSpan(ctx, "recompute_pending_profiles")
	defer func() { endSpan(span, err) }()

	platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	after := ids.Nil
	for {
		tenants, err := uc.d.Tenants.ListProvisionedTenants(platform, after, reconcilePageSize)
		if err != nil {
			return err
		}
		for _, tenant := range tenants {
			if err := uc.recomputeTenant(uc.d.WithTenant(ctx, tenant.ID), tenant.ID); err != nil {
				uc.d.Logger.WarnContext(ctx, "profile recompute failed", "tenant_id", tenant.ID.String(), "error", err)
			}
		}
		if len(tenants) < reconcilePageSize {
			return nil
		}
		after = tenants[len(tenants)-1].ID
	}
}

func (uc *RecomputePendingProfiles) recomputeTenant(ctx context.Context, tenantID ids.UUID) error {
	profiles, err := uc.d.Directory.ListProfiles(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, p := range profiles {
		if !p.RecomputePending {
			continue
		}
		if err = recomputeProfile(ctx, uc.d, tenantID, domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), p); err != nil {
			return err
		}
	}
	return nil
}

// recomputeProfile gives the people who have the profile its current scopes, then clears its pending mark. The operator
// scopes the actor added to it wait for a second operator, person by person.
func recomputeProfile(ctx context.Context, d Deps, tenantID ids.UUID, actor domain.Actor, profile domain.TenantProfile) error {
	set, err := d.loadProfiles(ctx, tenantID)
	if err != nil {
		return err
	}
	users, err := d.Directory.ListUsers(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, user := range users {
		if !slices.Contains(user.Profiles, profile.Name) {
			continue
		}
		if _, err = d.recomputeAccess(ctx, set, user, actor); err != nil {
			return err
		}
	}
	profile.RecomputePending = false
	return d.Directory.UpdateProfile(ctx, tenantID, profile)
}

// recomputeAccess writes the effective scopes the person has now, and answers whether they changed.
func (d Deps) recomputeAccess(ctx context.Context, set domain.ProfileSet, user domain.User, actor domain.Actor) (changed bool, err error) {
	err = d.runAccessChange(ctx, user.TenantID, func(ctx context.Context) error {
		effective, applyErr := d.applyAccess(ctx, set, user.TenantID, actor, accessChange{stored: user, profiles: user.Profiles, scopes: user.Scopes})
		if applyErr != nil || slices.Equal(effective, user.EffectiveScopes) {
			return applyErr
		}
		changed, user.EffectiveScopes = true, effective
		return d.Directory.UpdateUserAccess(ctx, user)
	})
	if err == nil && !changed {
		return false, nil
	}
	c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), action: domain.ActionUserScopesRecompute, targetType: domain.TargetUser, targetID: user.ID.String()}
	return changed, d.finish(ctx, c, err, nil)
}

// checkProfileScopes answers the scopes a tenant's profile may have: from the catalog, none baseline, none
// a person of the tenant may not hold, only of its products and extensions, at least one, and none the actor does not hold
// of those it adds to current.
func (d Deps) checkProfileScopes(ctx context.Context, tenantID ids.UUID, actor domain.Actor, scopes, current []string) ([]string, error) {
	scopes = domain.NormalizeScopes(scopes)
	if len(scopes) == 0 {
		return nil, errs.New(errs.ValidationFailed, "the request has invalid fields").
			WithFields(errs.FieldError{Field: "scopes", Code: errs.InvalidField.Code, Message: "a profile needs at least one scope"})
	}
	if err := d.Catalog.ValidateScopes(scopes); err != nil {
		return nil, err
	}
	if err := d.Catalog.CheckNotBaseline(scopes); err != nil {
		return nil, err
	}
	tenant, err := d.Tenants.GetTenant(ctx, tenantID)
	if err != nil && !errs.HasCode(err, errs.NotFound) {
		return nil, err
	}
	if err = d.Catalog.CheckContracted(listAdded(scopes, current), tenant); err != nil {
		return nil, err
	}
	return scopes, d.checkGrant(ctx, tenantID, actor, domain.BuildPersonHolder(d.isPlatform(tenantID)), scopes, listAdded(scopes, current))
}

func countProfileUsers(users []domain.User, name string) int {
	n := 0
	for _, u := range users {
		if slices.Contains(u.Profiles, name) {
			n++
		}
	}
	return n
}
