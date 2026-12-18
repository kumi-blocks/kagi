package directory

import (
	"context"
	"slices"
	"strings"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

// A tenant's profile is a role of its organization (ADR 26 part A, ADR 31): the role carries the scopes, and who has
// the profile stays in the user's profile list, as for the system profiles, which are not roles.

func (d *Directory) ListProfiles(_ context.Context, tenantID ids.UUID) ([]domain.TenantProfile, error) {
	roles, err := object.GetRoles(tenantID.String())
	if err != nil {
		return nil, err
	}
	profiles := make([]domain.TenantProfile, 0, len(roles))
	for _, r := range roles {
		profiles = append(profiles, parseProfile(r))
	}
	slices.SortFunc(profiles, func(x, y domain.TenantProfile) int { return strings.Compare(x.Name, y.Name) })
	return profiles, nil
}

func (d *Directory) FindProfile(_ context.Context, tenantID ids.UUID, name string) (domain.TenantProfile, error) {
	role, err := findRole(tenantID, name)
	if err != nil {
		return domain.TenantProfile{}, err
	}
	return parseProfile(role), nil
}

func (d *Directory) AddProfile(_ context.Context, tenantID ids.UUID, profile domain.TenantProfile) error {
	existing, err := object.GetRole(tenantID.String() + "/" + profile.Name)
	if err != nil {
		return err
	}
	if existing != nil {
		return errs.Newf(errs.Conflict, "profile %s exists", profile.Name)
	}
	role := &object.Role{Owner: tenantID.String(), Name: profile.Name, CreatedTime: formatTime(profile.CreatedAt), IsEnabled: true}
	applyProfile(role, profile)
	_, err = object.AddRole(role)
	return err
}

func (d *Directory) UpdateProfile(_ context.Context, tenantID ids.UUID, profile domain.TenantProfile) error {
	role, err := findRole(tenantID, profile.Name)
	if err != nil {
		return err
	}
	applyProfile(role, profile)
	_, err = object.UpdateRole(role.GetId(), role, true, lang)
	return err
}

func (d *Directory) DeleteProfile(_ context.Context, tenantID ids.UUID, name string) error {
	role, err := findRole(tenantID, name)
	if err != nil {
		return err
	}
	_, err = object.DeleteRole(role)
	return err
}

func findRole(tenantID ids.UUID, name string) (*object.Role, error) {
	role, err := object.GetRole(tenantID.String() + "/" + name)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return nil, errs.Newf(errs.NotFound, "profile %s not found", name)
	}
	return role, nil
}

func applyProfile(role *object.Role, profile domain.TenantProfile) {
	role.DisplayName, role.Description = profile.Name, profile.Description
	role.Scopes = domain.NormalizeScopes(profile.Scopes)
	role.UpdatedTime = formatTime(profile.UpdatedAt)
	role.RecomputePending = profile.RecomputePending
}

func parseProfile(role *object.Role) domain.TenantProfile {
	return domain.TenantProfile{
		Name: role.Name, Description: role.Description, Scopes: domain.NormalizeScopes(role.Scopes),
		RecomputePending: role.RecomputePending, CreatedAt: parseTime(role.CreatedTime), UpdatedAt: parseTime(role.UpdatedTime),
	}
}
