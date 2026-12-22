package domain

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
)

// ProfileTenantAdmin is the profile of a tenant's first admin and of the admin apps (ADR-0031 §5).
const ProfileTenantAdmin = "tenant-admin"

// ProfilePlatformOperator is added to the admin app of the platform tenant.
const ProfilePlatformOperator = "platform-operator"

// IdentityBlock is the block of Kagi's own scopes: who holds them administers the tenant's identities.
const IdentityBlock = "kagi"

// ControlPlaneBlock is the Kanri's block, present in every tenant.
const ControlPlaneBlock = "kanri"

// The marks a scope declares in the catalog (ADR 32 section 2.1).
const (
	MarkPlatformOnly = "platform_only"
	MarkMoney        = "money"
	MarkStepUp       = "step_up"
	MarkFreshMFA     = "fresh_mfa"
	MarkSeparated    = "separated"
	MarkBaseline     = "baseline"
)

// ActionRead is the action of the scopes that only read.
const ActionRead = "read"

const anyValue = "*"

// ScopeLabel names the page of the console a scope serves, in the languages of the console (ADR 32, 2.1).
type ScopeLabel struct {
	En string
	Pt string
}

type ScopeEntry struct {
	Name        string
	Description string
	Label       ScopeLabel
	// PlatformOnly scopes are granted only in the platform tenant (ADR 26 part B).
	PlatformOnly bool
	// Money scopes move money: the products ask DPoP and amr mfa, the console the second factor.
	Money bool
	// StepUp scopes ask the second factor of a person whose tenant requires it; an app passes (ADR 40).
	StepUp bool
	// FreshMFA scopes ask a recent second factor of every person, whatever the tenant's policy, and refuse an app
	// (ADR 40).
	FreshMFA bool
	// Separated scopes stay out of every system profile and are granted one by one.
	Separated bool
	// Baseline scopes are held by every person of a tenant, whatever their profiles: no profile lists them and no
	// write grants or revokes them.
	Baseline bool
	// Callers, Tenant and Grants are who may hold and use the scope, on whose tenant, and what it gives to somebody else
	// (ADR 42). A contract declares them on every scope or on none.
	Callers []auth.Caller
	Tenant  auth.Reach
	Grants  auth.Grant
}

// ToRule answers the access rule of the scope, as kumi-auth checks and enforces it.
func (s ScopeEntry) ToRule() auth.Scope {
	rule := auth.Scope{Name: auth.Permission(s.Name), Callers: s.Callers, Tenant: s.Tenant, Grants: s.Grants}
	for _, mark := range []string{MarkMoney, MarkStepUp, MarkFreshMFA, MarkPlatformOnly, MarkSeparated} {
		if s.HasMark(mark) {
			rule.Marks = append(rule.Marks, mark)
		}
	}
	return rule
}

func (s ScopeEntry) declaresAccess() bool {
	return len(s.Callers) > 0 || s.Tenant != "" || s.Grants != ""
}

// ResolveAccess checks the declared access rule and answers the scope with what it implies: one that takes neither a
// person nor an app is granted only in the platform tenant. A scope without a rule stays as it is.
func (s ScopeEntry) ResolveAccess() (ScopeEntry, error) {
	if !s.declaresAccess() {
		return s, nil
	}
	if err := s.ToRule().Validate(); err != nil {
		return ScopeEntry{}, err
	}
	for _, caller := range s.Callers {
		if name, ok := caller.ReadService(); ok && !IsKnownService(name) {
			return ScopeEntry{}, fmt.Errorf("scope %s takes %s, which is not a service of Kumi Kagi knows", s.Name, caller)
		}
	}
	s.PlatformOnly = !slices.Contains(s.Callers, auth.CallerPerson) && !slices.Contains(s.Callers, auth.CallerApp)
	return s, nil
}

func (s ScopeEntry) HasMark(mark string) bool {
	switch mark {
	case MarkPlatformOnly:
		return s.PlatformOnly
	case MarkMoney:
		return s.Money
	case MarkStepUp:
		return s.StepUp
	case MarkFreshMFA:
		return s.FreshMFA
	case MarkSeparated:
		return s.Separated
	case MarkBaseline:
		return s.Baseline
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
	modules  []Module
	profiles []Profile
	blocks   map[string]string
	entries  map[string]ScopeEntry
	baseline []string
}

func NewCatalog(modules []Module, profiles []Profile) (*Catalog, error) {
	c := &Catalog{modules: modules, blocks: map[string]string{}, entries: map[string]ScopeEntry{}}
	for _, m := range modules {
		if m.Name == "" || m.Block == "" {
			return nil, fmt.Errorf("catalog: module %q needs a name and a block", m.Name)
		}
		for i, s := range m.Scopes {
			s, err := s.ResolveAccess()
			if err != nil {
				return nil, fmt.Errorf("catalog: %w", err)
			}
			m.Scopes[i] = s
			if _, dup := c.blocks[s.Name]; dup {
				return nil, fmt.Errorf("catalog: scope %s listed twice", s.Name)
			}
			if s.Baseline && s.PlatformOnly {
				return nil, fmt.Errorf("catalog: baseline scope %s cannot be platform-only", s.Name)
			}
			c.blocks[s.Name] = m.Block
			c.entries[s.Name] = s
			if s.Baseline {
				c.baseline = append(c.baseline, s.Name)
			}
		}
	}
	c.baseline = NormalizeScopes(c.baseline)
	for _, p := range profiles {
		if err := c.ValidateScopes(p.Scopes); err != nil {
			return nil, fmt.Errorf("catalog: profile %s: %w", p.Name, err)
		}
		if err := c.CheckNotBaseline(p.Scopes); err != nil {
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

func (c *Catalog) expandRule(rule ProfileRule) []string {
	var scopes []string
	for _, m := range c.modules {
		for _, s := range m.Scopes {
			if !s.Baseline && rule.matches(m.Name, s) {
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

// ListRules answers the access rules of the scopes that declare one.
func (c *Catalog) ListRules() []auth.Scope {
	var rules []auth.Scope
	for _, m := range c.modules {
		for _, s := range m.Scopes {
			if s.declaresAccess() {
				rules = append(rules, s.ToRule())
			}
		}
	}
	return rules
}

// ListServiceScopes answers the scopes whose callers have the service, which are all its app holds.
func (c *Catalog) ListServiceScopes(service string) []string {
	var scopes []string
	for _, rule := range c.ListRules() {
		if slices.ContainsFunc(rule.Callers, func(caller auth.Caller) bool {
			name, ok := caller.ReadService()
			return ok && name == service
		}) {
			scopes = append(scopes, string(rule.Name))
		}
	}
	return NormalizeScopes(scopes)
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
// platform tenant, plus the baseline every person holds.
func (c *Catalog) ComputeEffectiveScopes(profiles, scopes []string, platform bool) []string {
	return c.addBaseline(c.DropPlatformOnly(c.ExpandScopes(profiles, scopes), platform))
}

// ListBaseline answers the scopes every person of a tenant holds.
func (c *Catalog) ListBaseline() []string { return slices.Clone(c.baseline) }

func (c *Catalog) addBaseline(scopes []string) []string {
	return NormalizeScopes(append(slices.Clone(scopes), c.baseline...))
}

// CheckNotBaseline refuses to grant or revoke a baseline scope: every person holds it whatever their profiles.
func (c *Catalog) CheckNotBaseline(scopes []string) error {
	if i := slices.IndexFunc(scopes, c.isBaseline); i >= 0 {
		return errs.New(errs.ValidationFailed, "the request has invalid fields").WithFields(errs.FieldError{
			Field: "scopes", Code: errs.InvalidField.Code, Message: "scope " + scopes[i] + " is held by every person and cannot be granted",
		})
	}
	return nil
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

// CheckHeld refuses to grant a scope the caller does not hold, whatever its module (ADR 26, ADR 32 section 2.5). A
// baseline scope is never granted, so it never blocks.
func (c *Catalog) CheckHeld(granted, held []string) error {
	for _, s := range granted {
		if !c.isBaseline(s) && !slices.Contains(held, s) {
			return errs.Newf(ErrScopeNotHeld, "scope %s is not held by the caller", s)
		}
	}
	return nil
}

func (c *Catalog) isPlatformOnly(scope string) bool { return c.entries[scope].PlatformOnly }

func (c *Catalog) isBaseline(scope string) bool { return c.entries[scope].Baseline }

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
