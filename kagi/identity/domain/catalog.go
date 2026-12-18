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

// The marks a scope declares in the catalog (ADR 32 section 2.1).
const (
	MarkPlatformOnly = "platform_only"
	MarkMoney        = "money"
	MarkStepUp       = "step_up"
	MarkSeparated    = "separated"
)

// ActionRead is the action of the scopes that only read.
const ActionRead = "read"

const anyValue = "*"

type ScopeEntry struct {
	Name        string
	Description string
	// PlatformOnly scopes are granted only in the platform tenant (ADR 26 part B).
	PlatformOnly bool
	// Money scopes move money: the products ask DPoP and amr mfa, the console the second factor.
	Money bool
	// StepUp scopes make the console ask the second factor before it sends the call.
	StepUp bool
	// Separated scopes stay out of every system profile and are granted one by one.
	Separated bool
	// RenamedFrom are the names the scope had; a held one gives this scope too when the grants are migrated.
	RenamedFrom []string
}

func (s ScopeEntry) HasMark(mark string) bool {
	switch mark {
	case MarkPlatformOnly:
		return s.PlatformOnly
	case MarkMoney:
		return s.Money
	case MarkStepUp:
		return s.StepUp
	case MarkSeparated:
		return s.Separated
	}
	return false
}

// ReadAction answers the last part of the scope name: read, write or an action of its own.
func (s ScopeEntry) ReadAction() string {
	return s.Name[strings.LastIndex(s.Name, ":")+1:]
}

type Module struct {
	Name   string
	Block  string
	Scopes []ScopeEntry
}

// ProfileRule is a system profile as a rule over the catalog (ADR 32 point 3): the scopes of the modules, actions and
// marks it includes, without those with a mark it excludes. An empty or "*" list matches everything.
type ProfileRule struct {
	Modules      []string
	Actions      []string
	Marks        []string
	ExcludeMarks []string
}

func (r ProfileRule) matches(module string, s ScopeEntry) bool {
	if slices.ContainsFunc(r.ExcludeMarks, s.HasMark) {
		return false
	}
	return matchesAny(r.Modules, module) && matchesAny(r.Actions, s.ReadAction()) &&
		(len(r.Marks) == 0 || slices.ContainsFunc(r.Marks, s.HasMark))
}

func matchesAny(values []string, value string) bool {
	return len(values) == 0 || slices.Contains(values, anyValue) || slices.Contains(values, value)
}

type Profile struct {
	Name        string
	Description string
	Scopes      []string
	// PlatformOnly is derived: a profile with a platform-only scope is granted only in the platform tenant.
	PlatformOnly bool
	// Rule is how a system profile is built from the catalog; Scopes is the expanded list.
	Rule *ProfileRule
}

// Catalog is the scope catalog (KUM-104) and the profiles built from it; scopes outside it are refused.
type Catalog struct {
	version  int
	modules  []Module
	profiles []Profile
	blocks   map[string]string
	entries  map[string]ScopeEntry
}

func NewCatalog(modules []Module, profiles []Profile) (*Catalog, error) {
	c := &Catalog{modules: modules, blocks: map[string]string{}, entries: map[string]ScopeEntry{}}
	for _, m := range modules {
		if m.Name == "" || m.Block == "" {
			return nil, fmt.Errorf("catalog: module %q needs a name and a block", m.Name)
		}
		for _, s := range m.Scopes {
			if _, dup := c.blocks[s.Name]; dup {
				return nil, fmt.Errorf("catalog: scope %s listed twice", s.Name)
			}
			c.blocks[s.Name] = m.Block
			c.entries[s.Name] = s
		}
	}
	for _, p := range profiles {
		if err := c.ValidateScopes(p.Scopes); err != nil {
			return nil, fmt.Errorf("catalog: profile %s: %w", p.Name, err)
		}
		if p.Rule != nil {
			p.Scopes = NormalizeScopes(append(slices.Clone(p.Scopes), c.expandRule(*p.Rule)...))
		}
		if len(p.Scopes) == 0 {
			return nil, fmt.Errorf("catalog: profile %s has no scope", p.Name)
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

// WithVersion sets the version of the catalog's names: a tenant whose grants are behind it has them migrated.
func (c *Catalog) WithVersion(version int) *Catalog {
	c.version = version
	return c
}

func (c *Catalog) Version() int { return c.version }

func (c *Catalog) expandRule(rule ProfileRule) []string {
	var scopes []string
	for _, m := range c.modules {
		for _, s := range m.Scopes {
			if rule.matches(m.Name, s) {
				scopes = append(scopes, s.Name)
			}
		}
	}
	return scopes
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

// IsSystemProfile says the name is a profile of the binary, which no tenant may take.
func (c *Catalog) IsSystemProfile(name string) bool {
	_, ok := c.FindProfile(name)
	return ok
}

func (c *Catalog) FindScope(name string) (ScopeEntry, bool) {
	s, ok := c.entries[name]
	return s, ok
}

// FindBlock answers the block of a scope of the catalog.
func (c *Catalog) FindBlock(scope string) (string, bool) {
	block, ok := c.blocks[scope]
	return block, ok
}

func (c *Catalog) ValidateScopes(scopes []string) error {
	for _, s := range scopes {
		if _, ok := c.blocks[s]; !ok {
			return errs.Newf(ErrScopeNotInCatalog, "scope %s is not in the catalog", s)
		}
	}
	return nil
}

// ResolveScopes takes, for one version, the old name of a renamed scope and answers the new one; the other names stay,
// sorted, for ValidateScopes to judge.
func (c *Catalog) ResolveScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if _, known := c.blocks[s]; known {
			out = append(out, s)
			continue
		}
		if renamed := c.listRenamedTo(s); len(renamed) > 0 {
			out = append(out, renamed...)
			continue
		}
		out = append(out, s)
	}
	return NormalizeScopes(out)
}

// MigrateScopes rewrites stored grants once to the catalog's names: a scope that was renamed or split gives every scope
// it became, and a name the catalog no longer has is dropped (ADR 32 section 2.6).
func (c *Catalog) MigrateScopes(scopes []string) []string {
	var out []string
	for _, s := range scopes {
		if _, known := c.blocks[s]; known {
			out = append(out, s)
		}
		out = append(out, c.listRenamedTo(s)...)
	}
	return NormalizeScopes(out)
}

// ListRenames answers the old names the catalog no longer has and the scopes each became, for the token issuance.
func (c *Catalog) ListRenames() map[string][]string {
	renames := map[string][]string{}
	for _, m := range c.modules {
		for _, s := range m.Scopes {
			for _, old := range s.RenamedFrom {
				if _, known := c.blocks[old]; !known {
					renames[old] = append(renames[old], s.Name)
				}
			}
		}
	}
	return renames
}

func (c *Catalog) listRenamedTo(old string) []string {
	var renamed []string
	for _, m := range c.modules {
		for _, s := range m.Scopes {
			if slices.Contains(s.RenamedFrom, old) {
				renamed = append(renamed, s.Name)
			}
		}
	}
	return renamed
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
	return c.DropPlatformOnly(c.ExpandScopes(profiles, scopes), platform)
}

// DropPlatformOnly answers the scopes without the platform-only ones outside the platform tenant.
func (c *Catalog) DropPlatformOnly(scopes []string, platform bool) []string {
	if platform {
		return scopes
	}
	return slices.DeleteFunc(slices.Clone(scopes), c.isPlatformOnly)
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
// installation: Kagi's own, which administer identities, and the platform-only ones.
func (c *Catalog) CheckHeld(granted, held []string) error {
	for _, s := range granted {
		if (c.blocks[s] == IdentityBlock || c.isPlatformOnly(s)) && !slices.Contains(held, s) {
			return errs.Newf(ErrScopeNotHeld, "scope %s is not held by the caller", s)
		}
	}
	return nil
}

func (c *Catalog) isPlatformOnly(scope string) bool { return c.entries[scope].PlatformOnly }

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
