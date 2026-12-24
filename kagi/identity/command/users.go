package command

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type CreateUserInput struct {
	Actor       domain.Actor
	Username    string
	DisplayName string
	Email       string
	Password    string
	// InitialCredential sso creates the person without a usable password, to sign in through the tenant's provider.
	InitialCredential string
	Profiles          []string
	Scopes            []string
	// Configured says the person comes from the installation's configuration, which confirms their operator access.
	Configured bool
}

// InitialCredentialSSO is the person who signs in only through the tenant's provider (ADR 34 decision 3).
const InitialCredentialSSO = "sso"

type CreateUser struct{ d Deps }

func NewCreateUser(d Deps) *CreateUser { return &CreateUser{d: d} }

// Execute creates the user with the caller's password, for the tenant's own automation, or, without one, with a
// temporary password Kagi draws: the answer carries it once in Password, and the first sign-in must change it
// before TemporaryPasswordExpiresAt (ADR 29 point A).
func (uc *CreateUser) Execute(ctx context.Context, in CreateUserInput) (user domain.User, err error) {
	ctx, span := startSpan(ctx, "create_user")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionUserCreated, targetType: domain.TargetUser}
	user, err = uc.createUser(ctx, in)
	c.targetID = user.ID.String()
	return user, uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		if err := uc.d.publishPersonName(ctx, user); err != nil {
			return err
		}
		if user.TemporaryPasswordExpiresAt.IsZero() {
			return nil
		}
		return uc.d.saveInitialCredential(ctx, user, in.Actor)
	})
}

func (uc *CreateUser) createUser(ctx context.Context, in CreateUserInput) (domain.User, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.User{}, err
	}
	if in.InitialCredential == InitialCredentialSSO {
		if in.Password, err = uc.drawUnusablePassword(ctx, tenantID, in); err != nil {
			return domain.User{}, err
		}
	} else if in.Password != "" {
		if err = uc.d.checkNewPassword(ctx, tenantID, in.Username, in.Password); err != nil {
			return domain.User{}, err
		}
	}
	set, err := uc.d.loadProfiles(ctx, tenantID)
	if err != nil {
		return domain.User{}, err
	}
	profiles, scopes, err := validateAccess(uc.d.Catalog, set, in.Profiles, in.Scopes)
	if err != nil {
		return domain.User{}, err
	}
	granted := set.ExpandScopes(profiles, scopes)
	if err = uc.d.checkGrant(ctx, tenantID, in.Actor, domain.BuildPersonHolder(uc.d.isPlatform(tenantID)), granted, granted); err != nil {
		return domain.User{}, err
	}
	id, err := uc.d.IDs.NewV7()
	if err != nil {
		return domain.User{}, err
	}
	in.Profiles, in.Scopes = profiles, scopes
	user := domain.User{ID: id}
	err = uc.d.runAccessChange(ctx, tenantID, func(ctx context.Context) error {
		user, err = addUser(ctx, uc.d, set, tenantID, id, in)
		return err
	})
	return user, err
}

// drawUnusablePassword answers a random password nobody is told, for a person whose email is in a verified domain of
// the tenant with a provider on its console; any other is a validation error.
func (uc *CreateUser) drawUnusablePassword(ctx context.Context, tenantID ids.UUID, in CreateUserInput) (string, error) {
	if in.Password != "" {
		return "", errs.New(errs.ValidationFailed, "initial_credential sso takes no password")
	}
	target, ok, err := uc.d.findSSO(ctx, in.Email)
	if err != nil {
		return "", err
	}
	if !ok || target.tenantID != tenantID {
		return "", errs.New(errs.ValidationFailed, "initial_credential sso needs a provider on the console and an email in a verified domain of the tenant")
	}
	return generateFlowToken()
}

func (d Deps) checkNewPassword(ctx context.Context, tenantID ids.UUID, username, password string) error {
	if n := d.Settings.MinPasswordLength; utf8.RuneCountInString(password) < n {
		return errs.Newf(domain.ErrPasswordPolicyViolation, "the password must have at least %d characters", n)
	}
	violation, err := d.Directory.CheckPassword(ctx, tenantID, username, password)
	if err != nil {
		return err
	}
	if violation != "" {
		return errs.New(domain.ErrPasswordPolicyViolation, violation)
	}
	return nil
}

func (d Deps) saveInitialCredential(ctx context.Context, user domain.User, actor domain.Actor) error {
	return d.InitialCredentials.SaveInitialCredential(ctx, domain.InitialCredential{
		TenantID: user.TenantID, UserID: user.ID, IssuedByTenant: user.TenantID, IssuedBySubject: actor.Subject,
		IssuedAt: d.Clock.Now(), ExpiresAt: user.TemporaryPasswordExpiresAt,
	})
}

// addUser adds the user with validated access; without a password it issues a temporary one and answers it.
func addUser(ctx context.Context, d Deps, set domain.ProfileSet, tenantID, id ids.UUID, in CreateUserInput) (domain.User, error) {
	effective, err := d.applyAccess(ctx, set, tenantID, in.Actor, accessChange{
		stored: domain.User{ID: id, TenantID: tenantID}, profiles: in.Profiles, scopes: in.Scopes, configured: in.Configured,
	})
	if err != nil {
		return domain.User{ID: id}, err
	}
	user := domain.User{
		ID:              id,
		TenantID:        tenantID,
		Username:        in.Username,
		DisplayName:     in.DisplayName,
		Email:           strings.TrimSpace(in.Email),
		Password:        in.Password,
		Enabled:         true,
		Profiles:        in.Profiles,
		Scopes:          in.Scopes,
		EffectiveScopes: effective,
		CreatedAt:       d.Clock.Now(),
	}
	if in.Password == "" {
		temporary, err := d.issueTemporaryPassword(ctx, tenantID, in.Username)
		if err != nil {
			return domain.User{ID: id}, err
		}
		user.Password, user.TemporaryPasswordExpiresAt = temporary.password, temporary.expiresAt
	}
	if err := d.Directory.AddUser(ctx, user); err != nil {
		return domain.User{ID: id}, err
	}
	if user.TemporaryPasswordExpiresAt.IsZero() {
		user.Password = ""
	}
	return user, nil
}

type UpdateUserAccessInput struct {
	Actor    domain.Actor
	UserID   ids.UUID
	Profiles []string
	Scopes   []string
}

type UpdateUserAccess struct{ d Deps }

func NewUpdateUserAccess(d Deps) *UpdateUserAccess { return &UpdateUserAccess{d: d} }

func (uc *UpdateUserAccess) Execute(ctx context.Context, in UpdateUserAccessInput) (user domain.User, err error) {
	ctx, span := startSpan(ctx, "update_user_access")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionUserAccessUpdated, targetType: domain.TargetUser, targetID: in.UserID.String()}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		err = uc.d.runAccessChange(ctx, tenantID, func(ctx context.Context) error {
			user, err = uc.updateAccess(ctx, tenantID, in)
			return err
		})
	}
	return user, uc.d.finish(ctx, c, err, nil)
}

func (uc *UpdateUserAccess) updateAccess(ctx context.Context, tenantID ids.UUID, in UpdateUserAccessInput) (domain.User, error) {
	user, err := uc.d.Directory.FindUser(ctx, tenantID, in.UserID)
	if err != nil {
		return domain.User{}, err
	}
	set, err := uc.d.loadProfiles(ctx, user.TenantID)
	if err != nil {
		return domain.User{}, err
	}
	profiles, scopes, err := validateAccess(uc.d.Catalog, set, in.Profiles, in.Scopes)
	if err != nil {
		return domain.User{}, err
	}
	granted := set.ExpandScopes(profiles, scopes)
	added := listAdded(granted, set.ExpandScopes(user.Profiles, user.Scopes))
	if err = uc.d.checkGrant(ctx, user.TenantID, in.Actor, domain.BuildPersonHolder(uc.d.isPlatform(user.TenantID)), granted, added); err != nil {
		return domain.User{}, err
	}
	if !slices.Contains(profiles, domain.ProfileTenantAdmin) {
		if err = checkNotLastTenantAdmin(ctx, uc.d, user); err != nil {
			return domain.User{}, err
		}
		if err = checkNotLastBreakGlass(ctx, uc.d, user); err != nil {
			return domain.User{}, err
		}
	}
	effective, err := uc.d.applyAccess(ctx, set, user.TenantID, in.Actor, accessChange{stored: user, profiles: profiles, scopes: scopes})
	if err != nil {
		return domain.User{}, err
	}
	user.Profiles, user.Scopes, user.EffectiveScopes = profiles, scopes, effective
	return user, uc.d.Directory.UpdateUserAccess(ctx, user)
}

type UserActionInput struct {
	Actor  domain.Actor
	UserID ids.UUID
}

type UnlockUser struct{ d Deps }

func NewUnlockUser(d Deps) *UnlockUser { return &UnlockUser{d: d} }

func (uc *UnlockUser) Execute(ctx context.Context, in UserActionInput) (user domain.User, err error) {
	ctx, span := startSpan(ctx, "unlock_user")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionUserUnlocked, targetType: domain.TargetUser, targetID: in.UserID.String()}
	user, err = findUser(ctx, uc.d, in.UserID)
	if err == nil {
		err = uc.d.Directory.UnlockUser(ctx, user)
		user.FailedSignins = 0
	}
	return user, uc.d.finish(ctx, c, err, nil)
}

type DisableUser struct{ d Deps }

func NewDisableUser(d Deps) *DisableUser { return &DisableUser{d: d} }

// Execute disables the user in the identity provider, which also ends its sessions there, and revokes the access
// tokens it already holds.
func (uc *DisableUser) Execute(ctx context.Context, in UserActionInput) (user domain.User, err error) {
	ctx, span := startSpan(ctx, "disable_user")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionUserDisabled, targetType: domain.TargetUser, targetID: in.UserID.String()}
	user, err = findUser(ctx, uc.d, in.UserID)
	if err == nil {
		err = checkNotLastTenantAdmin(ctx, uc.d, user)
	}
	if err == nil {
		err = checkNotLastBreakGlass(ctx, uc.d, user)
	}
	if err == nil {
		err = uc.d.Directory.DisableUser(ctx, user)
		user.Enabled = false
	}
	return user, uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		return uc.d.recordRevocation(ctx, user.TenantID, user.ID.String(), "")
	})
}

type EnableUser struct{ d Deps }

func NewEnableUser(d Deps) *EnableUser { return &EnableUser{d: d} }

// Execute lets a disabled user sign in again, for who holds their scopes; the tokens revoked at the disable stay revoked.
// An operator comes back without the operator scopes until a second operator confirms them.
func (uc *EnableUser) Execute(ctx context.Context, in UserActionInput) (user domain.User, err error) {
	ctx, span := startSpan(ctx, "enable_user")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionUserEnabled, targetType: domain.TargetUser, targetID: in.UserID.String()}
	user, err = findUser(ctx, uc.d, in.UserID)
	if err == nil {
		err = uc.d.checkOutranks(ctx, in.Actor, user)
	}
	if err == nil {
		err = uc.d.runAccessChange(ctx, user.TenantID, func(ctx context.Context) error {
			if !user.Enabled {
				if user, err = uc.d.restartOperatorAccess(ctx, in.Actor, user); err != nil {
					return err
				}
			}
			return uc.d.Directory.EnableUser(ctx, user)
		})
		user.Enabled = err == nil
	}
	return user, uc.d.finish(ctx, c, err, nil)
}

type ResetUserMFA struct{ d Deps }

func NewResetUserMFA(d Deps) *ResetUserMFA { return &ResetUserMFA{d: d} }

// Execute clears the user's second factor so the next sign-in enrols a new one, and revokes its tokens, for who holds
// the user's scopes. An admin cannot reset its own MFA: that would let a stolen session replace the factor that protects it.
// An operator with a new second factor waits for a second operator to confirm the operator scopes again.
func (uc *ResetUserMFA) Execute(ctx context.Context, in UserActionInput) (user domain.User, err error) {
	ctx, span := startSpan(ctx, "reset_user_mfa")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionUserMFAReset, targetType: domain.TargetUser, targetID: in.UserID.String()}
	tenantID, err := readTenantID(ctx)
	if err == nil && in.Actor.Subject == in.UserID.String() {
		err = errs.New(domain.ErrSelfMfaReset, "an admin cannot reset its own MFA")
	}
	if err == nil {
		user, err = uc.d.Directory.FindUser(ctx, tenantID, in.UserID)
	}
	if err == nil {
		err = uc.d.checkOutranks(ctx, in.Actor, user)
	}
	if err == nil {
		err = uc.d.runAccessChange(ctx, tenantID, func(ctx context.Context) error {
			if user, err = uc.d.restartOperatorAccess(ctx, in.Actor, user); err != nil {
				return err
			}
			return uc.d.Directory.ResetUserMFA(ctx, user)
		})
		user.MFAEnrolled = false
	}
	return user, uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		return uc.d.recordRevocation(ctx, user.TenantID, user.ID.String(), "")
	})
}

func findUser(ctx context.Context, d Deps, userID ids.UUID) (domain.User, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return domain.User{}, err
	}
	return d.Directory.FindUser(ctx, tenantID, userID)
}

// listAdded answers the scopes of next that current lacks: keeping a scope the target has is not granting it.
func listAdded(next, current []string) []string {
	return slices.DeleteFunc(slices.Clone(next), func(s string) bool { return slices.Contains(current, s) })
}

// checkNotLastTenantAdmin refuses to take the tenant-admin from, or disable, the last enabled person who has it (ADR 32
// point 4): the tenant would have no one to administer it.
func checkNotLastTenantAdmin(ctx context.Context, d Deps, user domain.User) error {
	if !user.Enabled || !slices.Contains(user.Profiles, domain.ProfileTenantAdmin) {
		return nil
	}
	users, err := d.Directory.ListUsers(ctx, user.TenantID)
	if err != nil {
		return err
	}
	for _, u := range users {
		if u.ID != user.ID && u.Enabled && slices.Contains(u.Profiles, domain.ProfileTenantAdmin) {
			return nil
		}
	}
	return errs.New(domain.ErrLastTenantAdmin, "the person is the last enabled tenant-admin of the tenant")
}

func validateAccess(catalog *domain.Catalog, set domain.ProfileSet, profiles, scopes []string) ([]string, []string, error) {
	profiles, scopes = domain.NormalizeScopes(profiles), domain.NormalizeScopes(scopes)
	if err := set.ValidateProfiles(profiles); err != nil {
		return nil, nil, err
	}
	if err := catalog.ValidateScopes(scopes); err != nil {
		return nil, nil, err
	}
	if err := catalog.CheckNotBaseline(scopes); err != nil {
		return nil, nil, err
	}
	return profiles, scopes, nil
}
