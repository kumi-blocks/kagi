package command

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type RetireOnboardingPasswords struct{ d Deps }

func NewRetireOnboardingPasswords(d Deps) *RetireOnboardingPasswords {
	return &RetireOnboardingPasswords{d: d}
}

// Execute ends the temporary passwords the platform issued to people of customer tenants before the invitations, which
// an operator read (ADR 42 section 5), and answers how many. Who never entered is removed, so the same email can be
// invited or added again; who entered by SSO only loses the password.
func (uc *RetireOnboardingPasswords) Execute(ctx context.Context) (retired int, err error) {
	ctx, span := startSpan(ctx, "retire_onboarding_passwords")
	defer func() { endSpan(span, err) }()

	platform := uc.d.WithTenant(ctx, uc.d.Settings.PlatformTenantID)
	after := ids.Nil
	for {
		tenants, err := uc.d.Tenants.ListProvisionedTenants(platform, after, reconcilePageSize)
		if err != nil {
			return retired, err
		}
		for _, tenant := range tenants {
			n, err := uc.retireOfTenant(uc.d.WithTenant(ctx, tenant.ID), tenant.ID)
			retired += n
			if err != nil {
				return retired, err
			}
		}
		if len(tenants) < reconcilePageSize {
			return retired, nil
		}
		after = tenants[len(tenants)-1].ID
	}
}

func (uc *RetireOnboardingPasswords) retireOfTenant(ctx context.Context, tenantID ids.UUID) (int, error) {
	retired := 0
	req := page.Request{Limit: reconcilePageSize}
	for {
		credentials, err := uc.d.InitialCredentials.ListInitialCredentials(ctx, uc.d.Settings.PlatformTenantID, req)
		if err != nil {
			return retired, err
		}
		for _, credential := range credentials {
			user, err := uc.findHolder(ctx, tenantID, credential.UserID)
			if err != nil {
				return retired, err
			}
			if user == nil {
				continue
			}
			if err = uc.retire(ctx, tenantID, credential.UserID); err != nil {
				return retired, err
			}
			retired++
		}
		if len(credentials) <= req.Limit {
			return retired, nil
		}
		req.After = &page.Cursor{ID: credentials[req.Limit-1].UserID}
	}
}

// findHolder answers the person while they still have the temporary password, or nil.
func (uc *RetireOnboardingPasswords) findHolder(ctx context.Context, tenantID, userID ids.UUID) (*domain.User, error) {
	user, err := uc.d.Directory.FindUser(ctx, tenantID, userID)
	if errs.HasCode(err, errs.NotFound) || (err == nil && user.TemporaryPasswordExpiresAt.IsZero()) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// retire holds the tenant, as the person's first sign-in does, and reads the person again under it.
func (uc *RetireOnboardingPasswords) retire(ctx context.Context, tenantID, userID ids.UUID) error {
	c := change{actor: domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker), targetType: domain.TargetUser, targetID: userID.String()}
	return uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		if _, err := uc.d.Tenants.LockTenant(ctx, tenantID); err != nil {
			return err
		}
		user, err := uc.findHolder(ctx, tenantID, userID)
		if err != nil || user == nil {
			return err
		}
		credential, err := uc.d.InitialCredentials.FindInitialCredential(ctx, userID)
		if err != nil {
			return err
		}
		if credential.EnteredAt != nil {
			c.action = domain.ActionUserPasswordCleared
			err = uc.d.Directory.ClearUserPassword(ctx, *user)
		} else {
			c.action = domain.ActionOnboardingCancelled
			err = uc.cancel(ctx, tenantID, credential)
		}
		if err != nil {
			return err
		}
		return uc.d.recordAudit(ctx, c, domain.ResultSuccess, "")
	})
}

// cancel removes the person who never entered, with the credential and the tokens.
func (uc *RetireOnboardingPasswords) cancel(ctx context.Context, tenantID ids.UUID, credential domain.InitialCredential) error {
	if err := uc.d.Directory.DeleteUser(ctx, tenantID, credential.UserID); err != nil {
		return err
	}
	if credential.CancelledAt == nil {
		now := uc.d.Clock.Now()
		credential.CancelledAt = &now
		if err := uc.d.InitialCredentials.SaveInitialCredential(ctx, credential); err != nil {
			return err
		}
	}
	if err := uc.d.ActorNames.ForgetActorName(ctx, tenantID, credential.UserID.String(), uc.d.Clock.Now()); err != nil {
		return err
	}
	return uc.d.recordRevocation(ctx, tenantID, credential.UserID.String(), "")
}
