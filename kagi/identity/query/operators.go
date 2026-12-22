package query

import (
	"context"
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/clock"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type OperatorStatus string

const (
	// OperatorConfirmed is who has nothing left to confirm.
	OperatorConfirmed OperatorStatus = "confirmed"
	OperatorAwaiting  OperatorStatus = "awaiting_confirmation"
	OperatorExpired   OperatorStatus = "expired"
	// OperatorUnconfirmed has something nobody confirmed and no request for it: somebody asks by saving the access again.
	OperatorUnconfirmed OperatorStatus = "unconfirmed"
)

// OperatorView is a person of the platform tenant who has an operator scope or waits for one.
type OperatorView struct {
	User   domain.User
	Status OperatorStatus
	// Confirmed says a part of the operator access is in force.
	Confirmed   bool
	ConfirmedBy string
	ConfirmedAt *time.Time
	Alone       bool
	// Missing is every operator scope of the person that nobody confirmed.
	Missing []string
	Request *domain.OperatorRequest
}

// OperatorList is the operators and whether the installation asks for a second one.
type OperatorList struct {
	SecondOperatorRequired bool
	Operators              []OperatorView
}

// Operators reads who operates the installation and what waits for a second operator (ADR 42 section 5).
type Operators struct {
	directory domain.Directory
	access    domain.OperatorRepository
	catalog   *domain.Catalog
	required  bool
	clock     clock.Clock
}

func NewOperators(directory domain.Directory, access domain.OperatorRepository, catalog *domain.Catalog, required bool, c clock.Clock) *Operators {
	return &Operators{directory: directory, access: access, catalog: catalog, required: required, clock: c}
}

func (q *Operators) ListOperators(ctx context.Context) (list OperatorList, err error) {
	ctx, span := startSpan(ctx, "list_operators")
	defer func() { endSpan(span, err) }()

	list = OperatorList{SecondOperatorRequired: q.required, Operators: []OperatorView{}}
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return list, err
	}
	profiles, err := q.directory.ListProfiles(ctx, tenantID)
	if err != nil {
		return list, err
	}
	users, err := q.directory.ListUsers(ctx, tenantID)
	if err != nil {
		return list, err
	}
	access, err := q.access.ListOperatorAccess(ctx)
	if err != nil {
		return list, err
	}
	set := domain.NewProfileSet(q.catalog, profiles)
	for _, user := range users {
		if set.ReadOperatorGrant(user.Profiles, user.Scopes).IsEmpty() {
			continue
		}
		i := slices.IndexFunc(access, func(a domain.OperatorAccess) bool { return a.UserID == user.ID })
		var known domain.OperatorAccess
		if i >= 0 {
			known = access[i]
		}
		list.Operators = append(list.Operators, buildOperatorView(set, user, known, q.clock.Now()))
	}
	return list, nil
}

func buildOperatorView(set domain.ProfileSet, user domain.User, access domain.OperatorAccess, now time.Time) OperatorView {
	wanted := set.ListOperatorScopes(set.ReadOperatorGrant(user.Profiles, user.Scopes))
	view := OperatorView{User: user, Status: OperatorConfirmed, ConfirmedBy: access.ConfirmedBy, ConfirmedAt: access.ConfirmedAt, Alone: access.Alone, Request: access.Request}
	for _, scope := range wanted {
		if slices.Contains(user.EffectiveScopes, scope) {
			view.Confirmed = true
		} else {
			view.Missing = append(view.Missing, scope)
		}
	}
	switch {
	case len(view.Missing) == 0:
		view.Request = nil
	case access.Request == nil:
		view.Status = OperatorUnconfirmed
	case access.Request.IsOpen(now):
		view.Status = OperatorAwaiting
	default:
		view.Status = OperatorExpired
	}
	return view
}
