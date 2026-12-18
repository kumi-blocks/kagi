package domain

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
)

// ProfileTenantAdmin is the profile of a tenant's first admin and of the admin apps (ADR-0031 §5).
const ProfileTenantAdmin = "tenant-admin"

// ProfilePlatformOperator is added to the admin app of the platform tenant, which creates the other tenants' admin apps.
const ProfilePlatformOperator = "platform-operator"

// IdentityBlock is the block of Kagi's own scopes: who holds them administers the tenant's identities.
const IdentityBlock = "kagi"

type ScopeEntry struct {
	Name        string
	Description string
	// PlatformOnly scopes are granted only in the platform tenant (ADR 26 part B).
	PlatformOnly bool
}

type Module struct {
	Name   string
	Block  string
	Scopes []ScopeEntry
}

type Profile struct {
	Name        string
	Description string
	Scopes      []string
	// PlatformOnly is derived: a profile with a platform-only scope is granted only in the platform tenant.
	PlatformOnly bool
}

// Catalog is the scope catalog (KUM-104) and the profiles built from it; scopes outside it are refused.
type Catalog struct {
	modules      []Module
	profiles     []Profile
	blocks       map[string]string
	platformOnly map[string]bool
}

func NewCatalog(modules []Module, profiles []Profile) (*Catalog, error) {
	c := &Catalog{modules: modules, blocks: map[string]string{}, platformOnly: map[string]bool{}}
	for _, m := range modules {
		if m.Name == "" || m.Block == "" {
			return nil, fmt.Errorf("catalog: module %q needs a name and a block", m.Name)
		}
		for _, s := range m.Scopes {
			if _, dup := c.blocks[s.Name]; dup {
				return nil, fmt.Errorf("catalog: scope %s listed twice", s.Name)
			}
			c.blocks[s.Name] = m.Block
			c.platformOnly[s.Name] = s.PlatformOnly
		}
	}
	for _, p := range profiles {
		if err := c.ValidateScopes(p.Scopes); err != nil {
			return nil, fmt.Errorf("catalog: profile %s: %w", p.Name, err)
		}
		p.PlatformOnly = slices.ContainsFunc(p.Scopes, c.isPlatformOnly)
		c.profiles = append(c.profiles, p)
	}
	admin, ok := c.FindProfile(ProfileTenantAdmin)
	if !ok {
		return nil, fmt.Errorf("catalog: profile %s is required", ProfileTenantAdmin)
	}
	if admin.PlatformOnly {
		return nil, fmt.Errorf("catalog: profile %s cannot have platform-only scopes", ProfileTenantAdmin)
	}
	return c, nil
}

// ListModules answers the modules and, outside the platform tenant, only the scopes a customer tenant may hold.
func (c *Catalog) ListModules(platform bool) []Module {
	modules := make([]Module, 0, len(c.modules))
	for _, m := range c.modules {
		m.Scopes = slices.DeleteFunc(slices.Clone(m.Scopes), func(s ScopeEntry) bool { return s.PlatformOnly && !platform })
		if len(m.Scopes) > 0 {
			modules = append(modules, m)
		}
	}
	return modules
}

// ListProfiles answers the profiles and, outside the platform tenant, only the ones a customer tenant may hold.
func (c *Catalog) ListProfiles(platform bool) []Profile {
	return slices.DeleteFunc(slices.Clone(c.profiles), func(p Profile) bool { return p.PlatformOnly && !platform })
}

func (c *Catalog) FindProfile(name string) (Profile, bool) {
	i := slices.IndexFunc(c.profiles, func(p Profile) bool { return p.Name == name })
	if i < 0 {
		return Profile{}, false
	}
	return c.profiles[i], true
}

func (c *Catalog) ValidateScopes(scopes []string) error {
	for _, s := range scopes {
		if _, ok := c.blocks[s]; !ok {
			return errs.Newf(ErrScopeNotInCatalog, "scope %s is not in the catalog", s)
		}
	}
	return nil
}

func (c *Catalog) ValidateProfiles(profiles []string) error {
	for _, name := range profiles {
		if _, ok := c.FindProfile(name); !ok {
			return errs.New(errs.ValidationFailed, "the request has invalid fields").
				WithFields(errs.FieldError{Field: "profiles", Code: errs.InvalidField.Code, Message: "profile " + name + " does not exist"})
		}
	}
	return nil
}

// ExpandScopes is the union of the profiles' scopes and the loose ones, sorted; unknown profiles add nothing.
func (c *Catalog) ExpandScopes(profiles, scopes []string) []string {
	all := slices.Clone(scopes)
	for _, name := range profiles {
		if p, ok := c.FindProfile(name); ok {
			all = append(all, p.Scopes...)
		}
	}
	return NormalizeScopes(all)
}

// ComputeEffectiveScopes is what a user holds: the expanded scopes, without the platform-only ones outside the
// platform tenant.
func (c *Catalog) ComputeEffectiveScopes(profiles, scopes []string, platform bool) []string {
	effective := c.ExpandScopes(profiles, scopes)
	if platform {
		return effective
	}
	return slices.DeleteFunc(effective, c.isPlatformOnly)
}

// CheckGrantable refuses a platform-only scope outside the platform tenant.
func (c *Catalog) CheckGrantable(scopes []string, platform bool) error {
	if platform {
		return nil
	}
	if i := slices.IndexFunc(scopes, c.isPlatformOnly); i >= 0 {
		return errs.Newf(ErrScopePlatformOnly, "scope %s is granted only in the platform tenant", scopes[i])
	}
	return nil
}

// CheckHeld refuses to grant a scope the caller does not hold. It guards the scopes that carry power over the
// installation: Kagi's own, which administer identities, and the platform-only ones. The products' scopes stay
// grantable by whoever manages users and apps, as no profile of a customer tenant holds them.
func (c *Catalog) CheckHeld(granted, held []string) error {
	for _, s := range granted {
		if (c.blocks[s] == IdentityBlock || c.isPlatformOnly(s)) && !slices.Contains(held, s) {
			return errs.Newf(ErrScopeNotHeld, "scope %s is not held by the caller", s)
		}
	}
	return nil
}

func (c *Catalog) isPlatformOnly(scope string) bool { return c.platformOnly[scope] }

// ListAudiences answers the blocks of the scopes, which the identity provider puts in aud.
func (c *Catalog) ListAudiences(scopes []string) []string {
	var audiences []string
	for _, s := range scopes {
		if block, ok := c.blocks[s]; ok {
			audiences = append(audiences, block)
		}
	}
	return NormalizeScopes(audiences)
}

func NormalizeScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
