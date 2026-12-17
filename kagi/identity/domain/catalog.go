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

type ScopeEntry struct {
	Name        string
	Description string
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
}

// Catalog is the scope catalog (KUM-104) and the profiles built from it; scopes outside it are refused.
type Catalog struct {
	modules  []Module
	profiles []Profile
	blocks   map[string]string
}

func NewCatalog(modules []Module, profiles []Profile) (*Catalog, error) {
	c := &Catalog{modules: modules, profiles: profiles, blocks: map[string]string{}}
	for _, m := range modules {
		if m.Name == "" || m.Block == "" {
			return nil, fmt.Errorf("catalog: module %q needs a name and a block", m.Name)
		}
		for _, s := range m.Scopes {
			if _, dup := c.blocks[s.Name]; dup {
				return nil, fmt.Errorf("catalog: scope %s listed twice", s.Name)
			}
			c.blocks[s.Name] = m.Block
		}
	}
	for _, p := range profiles {
		if err := c.ValidateScopes(p.Scopes); err != nil {
			return nil, fmt.Errorf("catalog: profile %s: %w", p.Name, err)
		}
	}
	if _, ok := c.FindProfile(ProfileTenantAdmin); !ok {
		return nil, fmt.Errorf("catalog: profile %s is required", ProfileTenantAdmin)
	}
	return c, nil
}

func (c *Catalog) ListModules() []Module { return slices.Clone(c.modules) }

func (c *Catalog) ListProfiles() []Profile { return slices.Clone(c.profiles) }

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

// ComputeEffectiveScopes is the union of the profiles' scopes and the loose ones, sorted; unknown profiles add nothing.
func (c *Catalog) ComputeEffectiveScopes(profiles, scopes []string) []string {
	all := slices.Clone(scopes)
	for _, name := range profiles {
		if p, ok := c.FindProfile(name); ok {
			all = append(all, p.Scopes...)
		}
	}
	return NormalizeScopes(all)
}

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
