package command

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// startOnboarding lets a platform caller that proved MFA act on a provisioned and active customer tenant, and answers
// the context of that tenant.
func (d Deps) startOnboarding(ctx context.Context, actor domain.Actor, tenantID ids.UUID) (context.Context, error) {
	caller, err := readTenantID(ctx)
	if err != nil {
		return nil, err
	}
	if err = domain.CheckPlatformOperator(caller, d.Settings.PlatformTenantID, actor); err != nil {
		return nil, err
	}
	target, err := d.Tenants.GetTenant(ctx, tenantID)
	if err == nil && (!target.IsUsable() || d.isPlatform(tenantID)) {
		err = errs.Newf(errs.NotFound, "tenant %s is not an active customer tenant", tenantID)
	}
	if err != nil {
		return nil, err
	}
	return d.WithTenant(ctx, tenantID), nil
}

// finishOnboarding runs effect while it holds the tenant's row, which the first entry of a person also takes, so an
// onboarding changes before anyone enters the tenant or not at all (ADR 42 section 5). Both trails audit it (ADR 29
// point B); the platform's entry targets the tenant.
func (d Deps) finishOnboarding(target context.Context, tenantID ids.UUID, c change, effect func(ctx context.Context) error) error {
	platform := c
	platform.targetType, platform.targetID = domain.TargetTenant, tenantID.String()
	return d.finishInBothTrails(target, c, platform, nil, func(ctx context.Context) error {
		if err := d.lockBeforeEntry(ctx, tenantID); err != nil {
			return err
		}
		return effect(ctx)
	})
}

// lockBeforeEntry holds the tenant until the transaction ends and refuses one a person already entered. The engine
// also answers for the sign-ins that RecordEntry did not see, from a version of before it.
func (d Deps) lockBeforeEntry(ctx context.Context, tenantID ids.UUID) error {
	tenant, err := d.Tenants.LockTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	entered := tenant.IsEntered()
	if !entered {
		if entered, err = d.Directory.HasSignedIn(ctx, tenantID); err != nil {
			return err
		}
	}
	if entered {
		return errs.Newf(domain.ErrTenantEntered, "a person already entered tenant %s", tenantID)
	}
	return nil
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

// Execute creates a tenant-admin or an auditor in a customer tenant with a temporary password, answered once, until
// anyone enters it. The operator grants into another tenant, so only the target's catalog limits the profile (ADR 26).
func (uc *CreateOnboardingPerson) Execute(ctx context.Context, in CreateOnboardingPersonInput) (onboarding domain.Onboarding, err error) {
	ctx, span := startSpan(ctx, "create_onboarding_person")
	defer func() { endSpan(span, err) }()

	target, err := uc.d.startOnboarding(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Onboarding{}, err
	}
	id, err := uc.d.IDs.NewV7()
	if err != nil {
		return domain.Onboarding{}, err
	}
	c := change{actor: in.Actor, action: domain.ActionOnboardingCreated, targetType: domain.TargetUser, targetID: id.String()}
	var user domain.User
	var credential domain.InitialCredential
	err = uc.d.finishOnboarding(target, in.TenantID, c, func(ctx context.Context) error {
		var err error
		if user, err = uc.createPerson(ctx, id, in); err != nil {
			return err
		}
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

func (uc *CreateOnboardingPerson) createPerson(ctx context.Context, id ids.UUID, in CreateOnboardingPersonInput) (domain.User, error) {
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
	return addUser(ctx, uc.d, set, in.TenantID, id, CreateUserInput{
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

// Execute replaces the temporary password of a person who has not signed in yet with a new one and a new expiry, until
// anyone enters the tenant; the previous one stops signing in.
func (uc *ReissueTemporaryPassword) Execute(ctx context.Context, in OnboardingActionInput) (onboarding domain.Onboarding, err error) {
	ctx, span := startSpan(ctx, "reissue_temporary_password")
	defer func() { endSpan(span, err) }()

	target, err := uc.d.startOnboarding(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Onboarding{}, err
	}
	c := change{actor: in.Actor, action: domain.ActionOnboardingReissued, targetType: domain.TargetUser, targetID: in.UserID.String()}
	err = uc.d.finishOnboarding(target, in.TenantID, c, func(ctx context.Context) error {
		var err error
		if onboarding, err = uc.reissue(ctx, in); err != nil {
			return err
		}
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

// Execute disables a person who has not signed in yet and revokes its tokens; once anyone entered the tenant its people
// are the customer's and only its tenant-admin disables them.
func (uc *CancelOnboarding) Execute(ctx context.Context, in OnboardingActionInput) (onboarding domain.Onboarding, err error) {
	ctx, span := startSpan(ctx, "cancel_onboarding")
	defer func() { endSpan(span, err) }()

	target, err := uc.d.startOnboarding(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Onboarding{}, err
	}
	c := change{actor: in.Actor, action: domain.ActionOnboardingCancelled, targetType: domain.TargetUser, targetID: in.UserID.String()}
	err = uc.d.finishOnboarding(target, in.TenantID, c, func(ctx context.Context) error {
		var err error
		if onboarding, err = uc.cancel(ctx, in); err != nil {
			return err
		}
		if err = uc.d.InitialCredentials.SaveInitialCredential(ctx, onboarding.Credential); err != nil {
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
