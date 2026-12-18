package command

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type UpdateSignInPolicyInput struct {
	Actor domain.Actor
	SSO   domain.SSOPolicy
}

type UpdateSignInPolicy struct{ d Deps }

func NewUpdateSignInPolicy(d Deps) *UpdateSignInPolicy { return &UpdateSignInPolicy{d: d} }

// Execute saves the tenant's SSO policy with the second factor (ADR 34 point 4). Required needs a provider on the
// console, a verified domain and an emergency access that can sign in, and makes the password of every person without
// the emergency mark unusable, each one in the audit: a password kept would come back in silence with optional.
func (uc *UpdateSignInPolicy) Execute(ctx context.Context, in UpdateSignInPolicyInput) (policy domain.SSOPolicy, err error) {
	ctx, span := startSpan(ctx, "update_sign_in_policy")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionSSOPolicyUpdated, targetType: domain.TargetLoginSettings, targetID: "sso_policy"}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		err = uc.d.checkStepUp(ctx, tenantID, in.Actor)
	}
	var cleared []domain.User
	if err == nil && in.SSO == domain.SSOPolicyRequired {
		cleared, err = uc.checkRequirable(ctx, tenantID)
	}
	if err == nil {
		err = uc.d.Directory.SaveSSOPolicy(ctx, tenantID, in.SSO)
	}
	for i := 0; err == nil && i < len(cleared); i++ {
		err = uc.d.Directory.ClearUserPassword(ctx, cleared[i])
	}
	c.details = map[string]any{"sso": string(in.SSO), "passwords_cleared": len(cleared)}
	return in.SSO, uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		for _, user := range cleared {
			entry := change{actor: in.Actor, action: domain.ActionUserPasswordCleared, targetType: domain.TargetUser, targetID: user.ID.String()}
			if err := uc.d.recordAudit(ctx, entry, domain.ResultSuccess, ""); err != nil {
				return err
			}
		}
		return nil
	})
}

// checkRequirable answers the people whose password goes, or why the tenant cannot require SSO.
func (uc *UpdateSignInPolicy) checkRequirable(ctx context.Context, tenantID ids.UUID) ([]domain.User, error) {
	_, ok, err := uc.d.findConsoleProvider(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errs.New(domain.ErrSSOPolicyLocked, "the console has no identity provider")
	}
	domains, err := uc.d.Domains.ListTenantDomains(ctx)
	if err != nil {
		return nil, err
	}
	verified := false
	for _, d := range domains {
		verified = verified || d.Status == domain.DomainVerified
	}
	if !verified {
		return nil, errs.New(domain.ErrSSOPolicyLocked, "the tenant has no verified domain")
	}
	users, err := uc.d.Directory.ListUsers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var cleared []domain.User
	emergency := false
	for _, u := range users {
		emergency = emergency || u.CanBeBreakGlass()
		if !u.BreakGlass {
			cleared = append(cleared, u)
		}
	}
	if !emergency {
		return nil, errs.New(domain.ErrSSOPolicyLocked, "no active tenant-admin with the emergency mark and the second factor")
	}
	return cleared, nil
}

type UpdateUserBreakGlassInput struct {
	Actor      domain.Actor
	UserID     ids.UUID
	BreakGlass bool
}

type UpdateUserBreakGlass struct{ d Deps }

func NewUpdateUserBreakGlass(d Deps) *UpdateUserBreakGlass { return &UpdateUserBreakGlass{d: d} }

// Execute marks or unmarks the person's emergency access with the second factor; unmarking the last one of a tenant
// that requires SSO is refused (ADR 34 point 4).
func (uc *UpdateUserBreakGlass) Execute(ctx context.Context, in UpdateUserBreakGlassInput) (user domain.User, err error) {
	ctx, span := startSpan(ctx, "update_user_break_glass")
	defer func() { endSpan(span, err) }()

	c := change{
		actor: in.Actor, action: domain.ActionUserBreakGlass, targetType: domain.TargetUser, targetID: in.UserID.String(),
		details: map[string]any{"break_glass": in.BreakGlass},
	}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		err = uc.d.checkStepUp(ctx, tenantID, in.Actor)
	}
	if err == nil {
		user, err = findUser(ctx, uc.d, in.UserID)
	}
	if err == nil && !in.BreakGlass {
		err = checkNotLastBreakGlass(ctx, uc.d, user)
	}
	if err == nil {
		user.BreakGlass = in.BreakGlass
		err = uc.d.Directory.SaveUserBreakGlass(ctx, user)
	}
	return user, uc.d.finish(ctx, c, err, nil)
}

// checkNotLastBreakGlass refuses to take away the last emergency access of a tenant that requires SSO, as the last
// tenant-admin is kept (ADR 32 point 4).
func checkNotLastBreakGlass(ctx context.Context, d Deps, user domain.User) error {
	if !user.CanBeBreakGlass() {
		return nil
	}
	policy, err := d.Directory.FindSSOPolicy(ctx, user.TenantID)
	if err != nil || policy != domain.SSOPolicyRequired {
		return err
	}
	users, err := d.Directory.ListUsers(ctx, user.TenantID)
	if err != nil {
		return err
	}
	for _, u := range users {
		if u.ID != user.ID && u.CanBeBreakGlass() {
			return nil
		}
	}
	return errs.New(domain.ErrLastBreakGlass, "")
}

// readSSORequired answers whether the tenant's people sign in only through its provider.
func (d Deps) readSSORequired(ctx context.Context, tenantID ids.UUID) (bool, error) {
	policy, err := d.Directory.FindSSOPolicy(ctx, tenantID)
	if errs.HasCode(err, errs.NotFound) {
		return false, nil
	}
	return policy == domain.SSOPolicyRequired, err
}
