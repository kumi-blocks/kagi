package domain

import (
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// ConfirmationTTL is how long a request waits for the second operator, as the close of a tenant does in the Kanri.
const ConfirmationTTL = 24 * time.Hour

// ConfirmedByConfiguration is who confirmed the operators that come from the installation's configuration, and the ones
// from before the confirmation existed.
const ConfirmedByConfiguration = "configuration"

// CheckConfirmer accepts another operator than the ones who asked, until the request expires.
func CheckConfirmer(subject string, requestedBy []string, expiresAt, now time.Time) error {
	if !now.Before(expiresAt) {
		return errs.New(ErrNotConfirmable, "the request expired, ask again")
	}
	if subject == "" || slices.Contains(requestedBy, subject) {
		return errs.New(ErrNotConfirmable, "the request needs a second operator")
	}
	return nil
}

// OperatorGrant is the part of a person's access that only an operator has: the system profiles with such a scope, and
// the scopes that come from elsewhere, one by one or through a profile the tenant made.
type OperatorGrant struct {
	Profiles []string
	Scopes   []string
}

func (g OperatorGrant) IsEmpty() bool { return len(g.Profiles) == 0 && len(g.Scopes) == 0 }

func (g OperatorGrant) equals(other OperatorGrant) bool {
	return slices.Equal(g.Profiles, other.Profiles) && slices.Equal(g.Scopes, other.Scopes)
}

// OperatorRequest asks a second operator to confirm the grant. ID changes with the grant, so nobody confirms what they
// did not see. RequestedBy is everyone who asked for a part of it.
type OperatorRequest struct {
	ID          ids.UUID
	Grant       OperatorGrant
	RequestedBy []string
	RequestedAt time.Time
	ExpiresAt   time.Time
}

func (r OperatorRequest) IsOpen(now time.Time) bool { return now.Before(r.ExpiresAt) }

// OperatorAccess is what a second operator confirmed of the operator access of a person of the platform tenant, and the
// request that waits for one (ADR 42 section 5). What the person was given and nobody confirmed gives nothing.
type OperatorAccess struct {
	TenantID  ids.UUID
	UserID    ids.UUID
	Confirmed OperatorGrant
	// GrantedBy is who asked for what is confirmed.
	GrantedBy   []string
	ConfirmedBy string
	ConfirmedAt *time.Time
	// Alone says whoever asked confirmed it, in an installation that does not ask for a second operator.
	Alone   bool
	Request *OperatorRequest
}

// Confirm moves the grant into what is confirmed and ends the request.
func (a *OperatorAccess) Confirm(set ProfileSet, grant OperatorGrant, grantedBy []string, by string, alone bool, now time.Time) {
	a.Confirmed = set.normalizeOperatorGrant(OperatorGrant{
		Profiles: append(slices.Clone(a.Confirmed.Profiles), grant.Profiles...), Scopes: append(slices.Clone(a.Confirmed.Scopes), grant.Scopes...),
	})
	a.GrantedBy = NormalizeScopes(append(slices.Clone(a.GrantedBy), grantedBy...))
	a.ConfirmedBy, a.ConfirmedAt, a.Alone, a.Request = by, &now, a.Alone || alone, nil
}

// Forget takes back what was confirmed, so the person's access needs a second operator again.
func (a *OperatorAccess) Forget() {
	a.Confirmed, a.GrantedBy, a.ConfirmedBy, a.ConfirmedAt, a.Alone = OperatorGrant{}, nil, "", nil, false
}

// Follow keeps confirmed only what the person still has and answers what they have and nobody confirmed.
func (a *OperatorAccess) Follow(set ProfileSet, wanted OperatorGrant) OperatorGrant {
	covered, all := set.expandOperatorGrant(a.Confirmed), set.expandOperatorGrant(wanted)
	kept := OperatorGrant{Profiles: keepIn(a.Confirmed.Profiles, wanted.Profiles), Scopes: keepIn(covered, all)}
	a.Confirmed = set.normalizeOperatorGrant(kept)
	covered = set.expandOperatorGrant(a.Confirmed)
	missing := OperatorGrant{Scopes: dropIn(all, covered)}
	for _, name := range wanted.Profiles {
		if len(dropIn(set.expandOperatorGrant(OperatorGrant{Profiles: []string{name}}), covered)) > 0 {
			missing.Profiles = append(missing.Profiles, name)
		}
	}
	return set.normalizeOperatorGrant(missing)
}

// Ask opens the request for the grant, or keeps the open one that already asks for the same. Who asked for a part of a
// grant that grew still cannot confirm it.
func (a *OperatorAccess) Ask(id ids.UUID, grant OperatorGrant, by string, now time.Time) (opened bool) {
	requestedBy := []string{by}
	if a.Request != nil && a.Request.IsOpen(now) {
		if a.Request.Grant.equals(grant) {
			return false
		}
		requestedBy = NormalizeScopes(append(requestedBy, a.Request.RequestedBy...))
	}
	a.Request = &OperatorRequest{ID: id, Grant: grant, RequestedBy: requestedBy, RequestedAt: now, ExpiresAt: now.Add(ConfirmationTTL)}
	return true
}

// Shrink keeps in the request only what is still missing.
func (a *OperatorAccess) Shrink(set ProfileSet, missing OperatorGrant) {
	if a.Request == nil {
		return
	}
	grant := set.IntersectOperatorGrants(a.Request.Grant, missing)
	if grant.IsEmpty() {
		a.Request = nil
		return
	}
	next := *a.Request
	next.Grant = grant
	a.Request = &next
}

// ReadOperatorGrant answers the part of the profiles and scopes that only an operator has.
func (s ProfileSet) ReadOperatorGrant(profiles, scopes []string) OperatorGrant {
	grant := OperatorGrant{Scopes: s.keepOperatorScopes(s.ExpandScopes(profiles, scopes))}
	for _, name := range profiles {
		if p, ok := s.catalog.FindProfile(name); ok && len(s.keepOperatorScopes(p.Scopes)) > 0 {
			grant.Profiles = append(grant.Profiles, name)
		}
	}
	return s.normalizeOperatorGrant(grant)
}

// ReadStoredOperatorGrant answers the grant a person already has in force, from the effective scopes.
func (s ProfileSet) ReadStoredOperatorGrant(profiles, effective []string) OperatorGrant {
	held := s.keepOperatorScopes(effective)
	grant := OperatorGrant{Scopes: held}
	for _, name := range s.ReadOperatorGrant(profiles, nil).Profiles {
		if len(keepIn(s.expandOperatorGrant(OperatorGrant{Profiles: []string{name}}), held)) > 0 {
			grant.Profiles = append(grant.Profiles, name)
		}
	}
	return s.normalizeOperatorGrant(grant)
}

// IntersectOperatorGrants answers what both grants give.
func (s ProfileSet) IntersectOperatorGrants(a, b OperatorGrant) OperatorGrant {
	return s.normalizeOperatorGrant(OperatorGrant{
		Profiles: keepIn(a.Profiles, b.Profiles), Scopes: keepIn(s.expandOperatorGrant(a), s.expandOperatorGrant(b)),
	})
}

// ListOperatorScopes answers every scope the grant gives.
func (s ProfileSet) ListOperatorScopes(grant OperatorGrant) []string {
	return s.expandOperatorGrant(grant)
}

// ComputeConfirmedScopes is ComputeEffectiveScopes of a person of the platform tenant, without the operator scopes nobody
// confirmed.
func (s ProfileSet) ComputeConfirmedScopes(profiles, scopes []string, confirmed OperatorGrant) []string {
	covered := s.expandOperatorGrant(confirmed)
	return slices.DeleteFunc(s.ComputeEffectiveScopes(profiles, scopes, true), func(scope string) bool {
		return s.catalog.isPlatformOnly(scope) && !slices.Contains(covered, scope)
	})
}

func (s ProfileSet) keepOperatorScopes(scopes []string) []string {
	return slices.DeleteFunc(s.catalog.KeepHeldBy(scopes, BuildPersonHolder(true)), func(scope string) bool { return !s.catalog.isPlatformOnly(scope) })
}

func (s ProfileSet) expandOperatorGrant(grant OperatorGrant) []string {
	return s.keepOperatorScopes(s.catalog.ExpandScopes(grant.Profiles, s.catalog.MigrateGrants(grant.Scopes, BuildPersonHolder(true))))
}

// normalizeOperatorGrant leaves in Scopes only what the profiles do not give.
func (s ProfileSet) normalizeOperatorGrant(grant OperatorGrant) OperatorGrant {
	profiles := NormalizeScopes(grant.Profiles)
	given := s.expandOperatorGrant(OperatorGrant{Profiles: profiles})
	return OperatorGrant{Profiles: profiles, Scopes: dropIn(s.expandOperatorGrant(OperatorGrant{Scopes: grant.Scopes}), given)}
}

func keepIn(values, allowed []string) []string {
	return slices.DeleteFunc(slices.Clone(values), func(v string) bool { return !slices.Contains(allowed, v) })
}

func dropIn(values, removed []string) []string {
	return slices.DeleteFunc(slices.Clone(values), func(v string) bool { return slices.Contains(removed, v) })
}
