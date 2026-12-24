package command

import (
	"context"
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// A person of the platform tenant has an operator scope only once a second operator confirmed it (ADR 42 section 5).
// Every write of a person's effective scopes goes through applyAccess, so it does not matter how the scope came: a
// profile, a loose scope, a profile that changed or a person who came back.

// runAccessChange runs fn alone among the changes of operator access, in one transaction. Only the platform tenant has
// operators.
func (d Deps) runAccessChange(ctx context.Context, tenantID ids.UUID, fn func(ctx context.Context) error) error {
	if !d.isPlatform(tenantID) {
		return fn(ctx)
	}
	return d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		if err := d.Operators.LockOperators(ctx); err != nil {
			return err
		}
		return fn(ctx)
	})
}

// accessChange is the person as the identity provider has them and what they will have. A new person has only the ID.
type accessChange struct {
	stored   domain.User
	profiles []string
	scopes   []string
	// restart asks for the second operator again, whatever was confirmed before.
	restart bool
	// configured confirms the access of a person who comes from the installation's configuration.
	configured bool
}

// applyAccess answers the effective scopes the person gets with the change, and in the platform tenant saves what is
// confirmed and the request for the rest. The caller writes the scopes in the identity provider.
func (d Deps) applyAccess(ctx context.Context, set domain.ProfileSet, tenantID ids.UUID, actor domain.Actor, c accessChange) ([]string, error) {
	if !d.isPlatform(tenantID) {
		return set.ComputeEffectiveScopes(c.profiles, c.scopes, false), nil
	}
	access, known, err := d.findOperatorAccess(ctx, set, c.stored)
	if err != nil {
		return nil, err
	}
	access.TenantID = tenantID
	wanted := set.ReadOperatorGrant(c.profiles, c.scopes)
	if c.restart {
		access.Forget()
	}
	missing := access.Follow(set, wanted)
	if missing.IsEmpty() {
		access.Request = nil
	} else if err = d.askConfirmation(ctx, set, &access, missing, actor, c.configured); err != nil {
		return nil, err
	}
	if known || !wanted.IsEmpty() {
		if err = d.Operators.SaveOperatorAccess(ctx, access); err != nil {
			return nil, err
		}
	}
	return set.ComputeConfirmedScopes(c.profiles, c.scopes, access.Confirmed), nil
}

// findOperatorAccess answers what is confirmed of the person. Who has no record yet is from before the confirmation, and
// what they had in force stays.
func (d Deps) findOperatorAccess(ctx context.Context, set domain.ProfileSet, user domain.User) (domain.OperatorAccess, bool, error) {
	access, err := d.Operators.FindOperatorAccess(ctx, user.ID)
	if !errs.HasCode(err, errs.NotFound) {
		return access, err == nil, err
	}
	access = domain.OperatorAccess{TenantID: user.TenantID, UserID: user.ID}
	if stored := set.ReadStoredOperatorGrant(user.Profiles, user.EffectiveScopes); !stored.IsEmpty() {
		access.Confirm(set, stored, nil, domain.ConfirmedByConfiguration, false, d.Clock.Now())
	}
	return access, false, nil
}

// askConfirmation opens the request in the name of an operator who holds what is missing. Anyone else, a worker
// included, only leaves it without effect: the request would hide who asked.
func (d Deps) askConfirmation(ctx context.Context, set domain.ProfileSet, access *domain.OperatorAccess, missing domain.OperatorGrant, actor domain.Actor, configured bool) error {
	now := d.Clock.Now()
	if configured {
		access.Confirm(set, missing, []string{domain.ConfirmedByConfiguration}, domain.ConfirmedByConfiguration, false, now)
		return d.recordOperatorChange(ctx, actor, domain.ActionOperatorConfirmed, *access, missing, []string{domain.ConfirmedByConfiguration})
	}
	if actor.Channel != domain.ChannelAPI {
		access.Shrink(set, missing)
		return nil
	}
	err := d.checkHeld(ctx, access.TenantID, actor, set.ListOperatorScopes(missing))
	if errs.HasCode(err, domain.ErrScopeNotHeld) {
		access.Shrink(set, missing)
		return nil
	}
	if err != nil {
		return err
	}
	if d.Settings.SecondOperatorOff {
		access.Confirm(set, missing, []string{actor.Subject}, actor.Subject, true, now)
		return d.recordOperatorChange(ctx, actor, domain.ActionOperatorConfirmed, *access, missing, []string{actor.Subject})
	}
	id, err := d.IDs.NewV7()
	if err != nil || !access.Ask(id, missing, actor.Subject, now) {
		return err
	}
	return d.recordOperatorChange(ctx, actor, domain.ActionOperatorRequested, *access, missing, access.Request.RequestedBy)
}

func (d Deps) recordOperatorChange(ctx context.Context, actor domain.Actor, action string, access domain.OperatorAccess, grant domain.OperatorGrant, requestedBy []string) error {
	return d.recordAudit(ctx, buildOperatorChange(actor, action, access, grant, requestedBy), domain.ResultSuccess, "")
}

func buildOperatorChange(actor domain.Actor, action string, access domain.OperatorAccess, grant domain.OperatorGrant, requestedBy []string) change {
	return change{
		actor: actor, action: action, targetType: domain.TargetUser, targetID: access.UserID.String(),
		details: map[string]any{
			"profiles": grant.Profiles, "scopes": grant.Scopes, "requested_by": requestedBy,
			"confirmed_alone": action == domain.ActionOperatorConfirmed && slices.Contains(requestedBy, actor.Subject),
		},
	}
}

// restartOperatorAccess takes the operator scopes of a person of the platform tenant until a second operator confirms
// them again, before a change that gives the account another way in.
func (d Deps) restartOperatorAccess(ctx context.Context, actor domain.Actor, user domain.User) (domain.User, error) {
	if !d.isPlatform(user.TenantID) {
		return user, nil
	}
	set, err := d.loadProfiles(ctx, user.TenantID)
	if err != nil {
		return user, err
	}
	effective, err := d.applyAccess(ctx, set, user.TenantID, actor, accessChange{stored: user, profiles: user.Profiles, scopes: user.Scopes, restart: true})
	if err != nil || slices.Equal(effective, user.EffectiveScopes) {
		return user, err
	}
	user.EffectiveScopes = effective
	return user, d.Directory.UpdateUserAccess(ctx, user)
}

type ConfirmOperatorInput struct {
	Actor     domain.Actor
	RequestID ids.UUID
}

type ConfirmOperator struct{ d Deps }

func NewConfirmOperator(d Deps) *ConfirmOperator { return &ConfirmOperator{d: d} }

// Execute gives the person the operator access a request asks for. It takes an operator who holds it, did not ask for any
// part of it and is not the person, who must have entered and registered their own second factor: only then is there
// somebody to confirm.
func (uc *ConfirmOperator) Execute(ctx context.Context, in ConfirmOperatorInput) (user domain.User, err error) {
	ctx, span := startSpan(ctx, "confirm_operator")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.User{}, err
	}
	c := change{actor: in.Actor, action: domain.ActionOperatorConfirmed, targetType: domain.TargetUser, targetID: in.RequestID.String()}
	err = uc.d.runAccessChange(ctx, tenantID, func(ctx context.Context) error {
		access, findErr := uc.d.Operators.FindOperatorRequest(ctx, in.RequestID)
		if findErr != nil {
			return findErr
		}
		c.targetID = access.UserID.String()
		user, err = uc.confirm(ctx, tenantID, access, in.Actor)
		return err
	})
	if err != nil {
		uc.d.recordFailure(ctx, c, err)
		return domain.User{}, err
	}
	return user, nil
}

func (uc *ConfirmOperator) confirm(ctx context.Context, tenantID ids.UUID, access domain.OperatorAccess, actor domain.Actor) (domain.User, error) {
	now, request := uc.d.Clock.Now(), *access.Request
	if err := domain.CheckConfirmer(actor.Subject, append([]string{access.UserID.String()}, request.RequestedBy...), request.ExpiresAt, now); err != nil {
		return domain.User{}, err
	}
	user, err := uc.d.Directory.FindUser(ctx, tenantID, access.UserID)
	if err != nil {
		return domain.User{}, err
	}
	if !user.Enabled || !user.MFAEnrolled || !user.TemporaryPasswordExpiresAt.IsZero() {
		return domain.User{}, errs.New(domain.ErrOperatorNotReady, "")
	}
	set, err := uc.d.loadProfiles(ctx, tenantID)
	if err != nil {
		return domain.User{}, err
	}
	missing := access.Follow(set, set.ReadOperatorGrant(user.Profiles, user.Scopes))
	grant := set.IntersectOperatorGrants(request.Grant, missing)
	if grant.IsEmpty() {
		return domain.User{}, errs.New(domain.ErrNotConfirmable, "the person no longer has what the request asks for")
	}
	if err = uc.d.checkHeld(ctx, tenantID, actor, set.ListOperatorScopes(grant)); err != nil {
		return domain.User{}, err
	}
	access.Confirm(set, grant, request.RequestedBy, actor.Subject, false, now)
	if err = uc.d.Operators.SaveOperatorAccess(ctx, access); err != nil {
		return domain.User{}, err
	}
	if err = uc.d.recordOperatorChange(ctx, actor, domain.ActionOperatorConfirmed, access, grant, request.RequestedBy); err != nil {
		return domain.User{}, err
	}
	user.EffectiveScopes = set.ComputeConfirmedScopes(user.Profiles, user.Scopes, access.Confirmed)
	return user, uc.d.Directory.UpdateUserAccess(ctx, user)
}

type ReconcileOperators struct{ d Deps }

func NewReconcileOperators(d Deps) *ReconcileOperators { return &ReconcileOperators{d: d} }

// Execute records what the operators from before the confirmation have, and asks for a second operator for whoever was
// confirmed alone once the installation asks for one. It answers how many enabled operators are confirmed. It runs before
// ReconcileProfiles, which writes the scopes.
func (uc *ReconcileOperators) Execute(ctx context.Context) (confirmed int, err error) {
	ctx, span := startSpan(ctx, "reconcile_operators")
	defer func() { endSpan(span, err) }()

	platform := uc.d.Settings.PlatformTenantID
	ctx = uc.d.WithTenant(ctx, platform)
	set, err := uc.d.loadProfiles(ctx, platform)
	if err != nil {
		return 0, err
	}
	err = uc.d.runAccessChange(ctx, platform, func(ctx context.Context) error {
		users, listErr := uc.d.Directory.ListUsers(ctx, platform)
		if listErr != nil {
			return listErr
		}
		for _, user := range users {
			access, reconcileErr := uc.reconcile(ctx, set, user)
			if reconcileErr != nil {
				return reconcileErr
			}
			if user.Enabled && !access.Confirmed.IsEmpty() {
				confirmed++
			}
		}
		return nil
	})
	return confirmed, err
}

func (uc *ReconcileOperators) reconcile(ctx context.Context, set domain.ProfileSet, user domain.User) (domain.OperatorAccess, error) {
	access, known, err := uc.d.findOperatorAccess(ctx, set, user)
	if err != nil {
		return access, err
	}
	if known && (!access.Alone || uc.d.Settings.SecondOperatorOff) {
		return access, nil
	}
	if known {
		if err = uc.askAgain(ctx, set, user, &access); err != nil {
			return access, err
		}
	} else if access.Confirmed.IsEmpty() {
		return access, nil
	}
	return access, uc.d.Operators.SaveOperatorAccess(ctx, access)
}

// askAgain keeps who gave the access as who asks for it.
func (uc *ReconcileOperators) askAgain(ctx context.Context, set domain.ProfileSet, user domain.User, access *domain.OperatorAccess) error {
	grantedBy := access.GrantedBy
	access.Forget()
	missing := access.Follow(set, set.ReadOperatorGrant(user.Profiles, user.Scopes))
	if missing.IsEmpty() {
		access.Request = nil
		return nil
	}
	id, err := uc.d.IDs.NewV7()
	if err != nil {
		return err
	}
	now := uc.d.Clock.Now()
	access.Request = &domain.OperatorRequest{ID: id, Grant: missing, RequestedBy: grantedBy, RequestedAt: now, ExpiresAt: now.Add(domain.ConfirmationTTL)}
	actor := domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker)
	return uc.d.recordOperatorChange(ctx, actor, domain.ActionOperatorRequested, *access, missing, grantedBy)
}
