package command

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// onboardingScope is a platform operation on a customer tenant: the audit goes to both (ADR 29 point B).
type onboardingScope struct {
	platform context.Context
	target   context.Context
	tenantID ids.UUID
}

// startOnboarding lets a platform caller that proved MFA act on a provisioned and active customer tenant.
func (d Deps) startOnboarding(ctx context.Context, actor domain.Actor, tenantID ids.UUID) (onboardingScope, error) {
	caller, err := readTenantID(ctx)
	if err != nil {
		return onboardingScope{}, err
	}
	if err = domain.CheckPlatformOperator(caller, d.Settings.PlatformTenantID, actor); err != nil {
		return onboardingScope{}, err
	}
	target, err := d.Tenants.GetTenant(ctx, tenantID)
	if err == nil && (!target.IsUsable() || d.isPlatform(tenantID)) {
		err = errs.Newf(errs.NotFound, "tenant %s is not an active customer tenant", tenantID)
	}
	if err != nil {
		return onboardingScope{}, err
	}
	return onboardingScope{platform: ctx, target: d.WithTenant(ctx, tenantID), tenantID: tenantID}, nil
}

// finishOnboarding audits the change in the target tenant, with the effect, and then in the platform tenant, whose
// entry targets the customer tenant.
func (d Deps) finishOnboarding(op onboardingScope, c change, err error, effect func(ctx context.Context) error) error {
	err = d.finish(op.target, c, err, effect)
	platform := c
	platform.targetType, platform.targetID = domain.TargetTenant, op.tenantID.String()
	if err != nil {
		d.recordFailure(op.platform, platform, err)
		return err
	}
	return d.UoW.RunInTx(op.platform, func(ctx context.Context) error {
		return d.recordAudit(ctx, platform, domain.ResultSuccess, "")
	})
}

func (d Deps) saveInitialCredential(ctx context.Context, user domain.User, issuedBy ids.UUID, actor domain.Actor) error {
	return d.InitialCredentials.SaveInitialCredential(ctx, domain.InitialCredential{
		TenantID: user.TenantID, UserID: user.ID, IssuedByTenant: issuedBy, IssuedBySubject: actor.Subject,
		IssuedAt: d.Clock.Now(), ExpiresAt: user.TemporaryPasswordExpiresAt,
	})
}

// findOnboarding answers only the credentials the platform issued: the tenant's own people are not the platform's.
func (d Deps) findOnboarding(ctx context.Context, userID ids.UUID) (domain.InitialCredential, domain.User, error) {
	credential, err := d.InitialCredentials.FindInitialCredential(ctx, userID)
	if err == nil && credential.IssuedByTenant != d.Settings.PlatformTenantID {
		err = errs.Newf(errs.NotFound, "onboarding of user %s not found", userID)
	}
	if err != nil {
		return domain.InitialCredential{}, domain.User{}, err
	}
	user, err := d.Directory.FindUser(ctx, credential.TenantID, userID)
	if errs.HasCode(err, errs.NotFound) {
		err = errs.Newf(domain.ErrOnboardingClosed, "user %s no longer exists", userID)
	}
	return credential, user, err
}

type CreateOnboardingPersonInput struct {
	Actor       domain.Actor
	TenantID    ids.UUID
	Username    string
	DisplayName string
	Email       string
	Profile     string
}

type CreateOnboardingPerson struct{ d Deps }

func NewCreateOnboardingPerson(d Deps) *CreateOnboardingPerson { return &CreateOnboardingPerson{d: d} }

// Execute creates a tenant-admin or an auditor in a customer tenant with a temporary password, answered once. The
// operator grants into another tenant, so only the target's catalog limits the profile (ADR 26).
func (uc *CreateOnboardingPerson) Execute(ctx context.Context, in CreateOnboardingPersonInput) (onboarding domain.Onboarding, err error) {
	ctx, span := startSpan(ctx, "create_onboarding_person")
	defer func() { endSpan(span, err) }()

	op, err := uc.d.startOnboarding(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Onboarding{}, err
	}
	c := change{actor: in.Actor, action: domain.ActionOnboardingCreated, targetType: domain.TargetUser}
	user, err := uc.createPerson(op.target, in)
	c.targetID = user.ID.String()
	var credential domain.InitialCredential
	err = uc.d.finishOnboarding(op, c, err, func(ctx context.Context) error {
		credential = domain.InitialCredential{
			TenantID: user.TenantID, UserID: user.ID, IssuedByTenant: uc.d.Settings.PlatformTenantID, IssuedBySubject: in.Actor.Subject,
			IssuedAt: uc.d.Clock.Now(), ExpiresAt: user.TemporaryPasswordExpiresAt,
		}
		return uc.d.InitialCredentials.SaveInitialCredential(ctx, credential)
	})
	if err != nil {
		return domain.Onboarding{}, err
	}
	return domain.Onboarding{Credential: credential, User: user, Status: domain.OnboardingPending}, nil
}

func (uc *CreateOnboardingPerson) createPerson(ctx context.Context, in CreateOnboardingPersonInput) (domain.User, error) {
	if !domain.IsOnboardingProfile(in.Profile) {
		return domain.User{}, errs.Newf(errs.ValidationFailed, "profile %s is not given by onboarding", in.Profile)
	}
	set := domain.NewProfileSet(uc.d.Catalog, nil)
	profiles, scopes, err := validateAccess(uc.d.Catalog, set, []string{in.Profile}, nil)
	if err != nil {
		return domain.User{}, err
	}
	if err = uc.d.Catalog.CheckGrantable(set.ExpandScopes(profiles, scopes), false); err != nil {
		return domain.User{}, err
	}
	return addUser(ctx, uc.d, set, in.TenantID, CreateUserInput{
		Actor: in.Actor, Username: in.Username, DisplayName: in.DisplayName, Email: in.Email, Profiles: profiles, Scopes: scopes,
	})
}

type OnboardingActionInput struct {
	Actor    domain.Actor
	TenantID ids.UUID
	UserID   ids.UUID
}

type ReissueTemporaryPassword struct{ d Deps }

func NewReissueTemporaryPassword(d Deps) *ReissueTemporaryPassword {
	return &ReissueTemporaryPassword{d: d}
}

// Execute replaces the temporary password of a person who has not signed in yet with a new one and a new expiry;
// the previous one stops signing in.
func (uc *ReissueTemporaryPassword) Execute(ctx context.Context, in OnboardingActionInput) (onboarding domain.Onboarding, err error) {
	ctx, span := startSpan(ctx, "reissue_temporary_password")
	defer func() { endSpan(span, err) }()

	op, err := uc.d.startOnboarding(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Onboarding{}, err
	}
	c := change{actor: in.Actor, action: domain.ActionOnboardingReissued, targetType: domain.TargetUser, targetID: in.UserID.String()}
	onboarding, err = uc.reissue(op.target, in)
	err = uc.d.finishOnboarding(op, c, err, func(ctx context.Context) error {
		return uc.d.InitialCredentials.SaveInitialCredential(ctx, onboarding.Credential)
	})
	if err != nil {
		return domain.Onboarding{}, err
	}
	return onboarding, nil
}

func (uc *ReissueTemporaryPassword) reissue(ctx context.Context, in OnboardingActionInput) (domain.Onboarding, error) {
	credential, user, err := uc.d.findOnboarding(ctx, in.UserID)
	if err == nil {
		err = credential.CheckOpen(user, uc.d.Clock.Now())
	}
	if err != nil {
		return domain.Onboarding{}, err
	}
	temporary, err := uc.d.issueTemporaryPassword(ctx, user.TenantID, user.Username)
	if err != nil {
		return domain.Onboarding{}, err
	}
	if err = uc.d.Directory.SetTemporaryPassword(ctx, user, temporary.password, temporary.expiresAt); err != nil {
		return domain.Onboarding{}, err
	}
	credential.IssuedBySubject, credential.IssuedAt, credential.ExpiresAt = in.Actor.Subject, uc.d.Clock.Now(), temporary.expiresAt
	user.Password, user.TemporaryPasswordExpiresAt, user.FailedSignins = temporary.password, temporary.expiresAt, 0
	return domain.Onboarding{Credential: credential, User: user, Status: domain.OnboardingPending}, nil
}

type CancelOnboarding struct{ d Deps }

func NewCancelOnboarding(d Deps) *CancelOnboarding { return &CancelOnboarding{d: d} }

// Execute disables a person who has not signed in yet and revokes its tokens; after the first sign-in the person is
// the customer's and only its tenant-admin disables it.
func (uc *CancelOnboarding) Execute(ctx context.Context, in OnboardingActionInput) (onboarding domain.Onboarding, err error) {
	ctx, span := startSpan(ctx, "cancel_onboarding")
	defer func() { endSpan(span, err) }()

	op, err := uc.d.startOnboarding(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Onboarding{}, err
	}
	c := change{actor: in.Actor, action: domain.ActionOnboardingCancelled, targetType: domain.TargetUser, targetID: in.UserID.String()}
	onboarding, err = uc.cancel(op.target, in)
	err = uc.d.finishOnboarding(op, c, err, func(ctx context.Context) error {
		if err := uc.d.InitialCredentials.SaveInitialCredential(ctx, onboarding.Credential); err != nil {
			return err
		}
		return uc.d.recordRevocation(ctx, onboarding.User.TenantID, onboarding.User.ID.String(), "")
	})
	if err != nil {
		return domain.Onboarding{}, err
	}
	return onboarding, nil
}

func (uc *CancelOnboarding) cancel(ctx context.Context, in OnboardingActionInput) (domain.Onboarding, error) {
	credential, user, err := uc.d.findOnboarding(ctx, in.UserID)
	if err == nil {
		err = credential.CheckOpen(user, uc.d.Clock.Now())
	}
	if err == nil {
		err = uc.d.Directory.DisableUser(ctx, user)
	}
	if err != nil {
		return domain.Onboarding{}, err
	}
	now := uc.d.Clock.Now()
	credential.CancelledAt, user.Enabled = &now, false
	return domain.Onboarding{Credential: credential, User: user, Status: domain.OnboardingCancelled}, nil
}
