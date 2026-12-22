package domain

import (
	"regexp"
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
)

type ProfileKind string

const (
	ProfileKindSystem ProfileKind = "system"
	ProfileKindCustom ProfileKind = "custom"
)

var profileNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)

// TenantProfile is a profile a tenant made (ADR 26 part A): its scopes come from the catalog and it is stored as a
// role of the tenant's organization.
type TenantProfile struct {
	Name        string
	Description string
	Scopes      []string
	// RecomputePending says the people with it still have the effective scopes of before its last change.
	RecomputePending bool
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// CheckProfileName refuses a name out of the pattern or one of the binary's profiles.
func CheckProfileName(catalog *Catalog, name string) error {
	if !profileNamePattern.MatchString(name) {
		return errs.New(errs.ValidationFailed, "the request has invalid fields").WithFields(errs.FieldError{
			Field: "name", Code: errs.InvalidField.Code, Message: "must match " + profileNamePattern.String(),
		})
	}
	if catalog.IsSystemProfile(name) {
		return errs.Newf(errs.Conflict, "profile %s is a system profile", name)
	}
	return nil
}

// ProfileSet is what a tenant can give: the system profiles of the catalog and the tenant's own.
type ProfileSet struct {
	catalog *Catalog
	custom  []TenantProfile
}

func NewProfileSet(catalog *Catalog, custom []TenantProfile) ProfileSet {
	return ProfileSet{catalog: catalog, custom: custom}
}

func (s ProfileSet) ListCustom() []TenantProfile { return slices.Clone(s.custom) }

func (s ProfileSet) findScopes(name string) ([]string, bool) {
	if p, ok := s.catalog.FindProfile(name); ok {
		return p.Scopes, true
	}
	i := slices.IndexFunc(s.custom, func(p TenantProfile) bool { return p.Name == name })
	if i < 0 {
		return nil, false
	}
	return s.custom[i].Scopes, true
}

func (s ProfileSet) ValidateProfiles(profiles []string) error {
	for _, name := range profiles {
		if _, ok := s.findScopes(name); !ok {
			return errs.New(errs.ValidationFailed, "the request has invalid fields").
				WithFields(errs.FieldError{Field: "profiles", Code: errs.InvalidField.Code, Message: "profile " + name + " does not exist"})
		}
	}
	return nil
}

// ExpandScopes is the union of the profiles' scopes and the loose ones, sorted; unknown profiles add nothing.
func (s ProfileSet) ExpandScopes(profiles, scopes []string) []string {
	all := slices.Clone(scopes)
	for _, name := range profiles {
		found, _ := s.findScopes(name)
		all = append(all, found...)
	}
	return NormalizeScopes(all)
}

// ComputeEffectiveScopes is what a user holds: the expanded scopes, without the platform-only ones outside the
// platform tenant, plus the baseline every person holds.
func (s ProfileSet) ComputeEffectiveScopes(profiles, scopes []string, platform bool) []string {
	return s.catalog.addBaseline(s.catalog.DropPlatformOnly(s.ExpandScopes(profiles, scopes), platform))
}

// CheckContracted refuses, in a tenant whose contract Kagi knows, a scope of a product it did not contract or of an
// extension it does not have (ADR 26).
func (c *Catalog) CheckContracted(scopes []string, tenant Tenant) error {
	for _, scope := range scopes {
		if block, _ := c.FindBlock(scope); !tenant.AllowsBlock(block) {
			return errs.Newf(errs.ModuleNotContracted, "the tenant did not contract %s, the module of %s", block, scope)
		}
	}
	return nil
}
