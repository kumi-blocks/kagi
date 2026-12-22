package directory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

func (d *Directory) FindUser(_ context.Context, tenantID, userID ids.UUID) (domain.User, error) {
	user, err := object.GetUserByUserId(tenantID.String(), userID.String())
	if err != nil {
		return domain.User{}, err
	}
	if user != nil {
		if parsed, ok := parseUser(tenantID, user); ok {
			return parsed, nil
		}
	}
	return domain.User{}, errs.Newf(errs.NotFound, "user %s not found", userID)
}

func (d *Directory) ListUsers(_ context.Context, tenantID ids.UUID) ([]domain.User, error) {
	list, err := object.GetUsers(tenantID.String())
	if err != nil {
		return nil, err
	}
	users := make([]domain.User, 0, len(list))
	for _, u := range list {
		if user, ok := parseUser(tenantID, u); ok {
			users = append(users, user)
		}
	}
	return users, nil
}

func (d *Directory) HasSignedIn(_ context.Context, tenantID ids.UUID) (bool, error) {
	return object.HasUserSignedIn(tenantID.String())
}

// AddUser answers Conflict for a username the tenant already has, which the identity provider's unique key would
// otherwise turn into an internal error.
func (d *Directory) AddUser(_ context.Context, user domain.User) error {
	existing, err := object.GetUser(user.TenantID.String() + "/" + user.Username)
	if err != nil {
		return err
	}
	if existing != nil {
		return errs.Newf(errs.Conflict, "user %s already exists", user.Username)
	}
	if user.Email != "" {
		taken, err := object.IsKumiConsoleEmailTaken(user.Email)
		if err != nil {
			return err
		}
		if taken {
			return errs.New(domain.ErrEmailUnavailable, "another person already has the email")
		}
	}
	created := &object.User{
		Owner:              user.TenantID.String(),
		Name:               user.Username,
		Id:                 user.ID.String(),
		Type:               "normal-user",
		CreatedTime:        formatTime(user.CreatedAt),
		DisplayName:        user.DisplayName,
		Email:              user.Email,
		Password:           user.Password,
		NeedUpdatePassword: !user.TemporaryPasswordExpiresAt.IsZero(),
		SignupApplication:  domain.BuildConsoleAppName(user.TenantID),
	}
	applyAccess(created, user)
	if !user.TemporaryPasswordExpiresAt.IsZero() {
		created.TemporaryPasswordExpiresAt = formatTime(user.TemporaryPasswordExpiresAt)
	}
	_, err = object.AddUser(created, lang)
	if errors.Is(err, object.ErrSignInEmailTaken) {
		return errs.New(domain.ErrEmailUnavailable, "another person already has the email")
	}
	return err
}

// SetTemporaryPassword also clears the failed sign-ins, so the new password is not born locked.
func (d *Directory) SetTemporaryPassword(_ context.Context, user domain.User, password string, expiresAt time.Time) error {
	stored, err := object.GetUserByUserId(user.TenantID.String(), user.ID.String())
	if err != nil {
		return err
	}
	if stored == nil {
		return errs.Newf(errs.NotFound, "user %s not found", user.ID)
	}
	org, err := object.GetOrganizationByUser(stored)
	if err != nil {
		return err
	}
	stored.Password, stored.NeedUpdatePassword = password, true
	stored.UpdateUserPassword(org)
	stored.TemporaryPasswordExpiresAt = formatTime(expiresAt)
	stored.SigninWrongTimes, stored.LastSigninWrongTime = 0, ""
	columns := []string{"password", "password_salt", "password_type", "need_update_password", "temporary_password_expires_at", "signin_wrong_times", "last_signin_wrong_time"}
	_, err = object.UpdateUser(stored.GetId(), stored, columns, true)
	return err
}

func (d *Directory) UpdateUserAccess(_ context.Context, user domain.User) error {
	return d.updateUser(user, []string{"profiles", "extra_scopes", "effective_scopes"}, func(u *object.User) { applyAccess(u, user) })
}

func (d *Directory) UnlockUser(_ context.Context, user domain.User) error {
	return d.updateUser(user, []string{"signin_wrong_times", "last_signin_wrong_time"}, func(u *object.User) {
		u.SigninWrongTimes, u.LastSigninWrongTime = 0, ""
	})
}

// DisableUser forbids the user; the fork then also ends its sessions and tokens in the identity provider.
func (d *Directory) DisableUser(_ context.Context, user domain.User) error {
	return d.updateUser(user, []string{"is_forbidden"}, func(u *object.User) { u.IsForbidden = true })
}

func (d *Directory) EnableUser(_ context.Context, user domain.User) error {
	return d.updateUser(user, []string{"is_forbidden"}, func(u *object.User) { u.IsForbidden = false })
}

func (d *Directory) SaveUserBreakGlass(_ context.Context, user domain.User) error {
	return d.updateUser(user, []string{"break_glass"}, func(u *object.User) { u.BreakGlass = user.BreakGlass })
}

func (d *Directory) ClearUserPassword(_ context.Context, user domain.User) error {
	stored, err := object.GetUserByUserId(user.TenantID.String(), user.ID.String())
	if err != nil {
		return err
	}
	if stored == nil {
		return errs.Newf(errs.NotFound, "user %s not found", user.ID)
	}
	return object.ClearKumiConsolePassword(stored)
}

// ResetUserMFA clears every second factor; with MFA required by the organization the next sign-in enrols a new one.
func (d *Directory) ResetUserMFA(_ context.Context, user domain.User) error {
	columns := []string{"preferred_mfa_type", "totp_secret", "recovery_codes", "mfa_phone_enabled", "mfa_email_enabled", "mfa_remember_deadline"}
	return d.updateUser(user, columns, func(u *object.User) {
		u.PreferredMfaType, u.TotpSecret, u.RecoveryCodes = "", "", []string{}
		u.MfaPhoneEnabled, u.MfaEmailEnabled, u.MfaRememberDeadline = false, false, ""
	})
}

// updateUser reads the stored user, changes it and writes only the given columns.
func (d *Directory) updateUser(user domain.User, columns []string, change func(*object.User)) error {
	stored, err := object.GetUserByUserId(user.TenantID.String(), user.ID.String())
	if err != nil {
		return err
	}
	if stored == nil {
		return errs.Newf(errs.NotFound, "user %s not found", user.ID)
	}
	change(stored)
	_, err = object.UpdateUser(stored.GetId(), stored, columns, true)
	return err
}

func applyAccess(u *object.User, user domain.User) {
	u.Profiles, u.ExtraScopes, u.EffectiveScopes = orEmpty(user.Profiles), orEmpty(user.Scopes), orEmpty(user.EffectiveScopes)
}

// parseUser answers false for a user Kagi cannot address: its id is not a UUID.
func parseUser(tenantID ids.UUID, u *object.User) (domain.User, bool) {
	id, err := ids.Parse(u.Id)
	if err != nil || u.Owner != tenantID.String() {
		return domain.User{}, false
	}
	user := domain.User{
		ID:                         id,
		TenantID:                   tenantID,
		Username:                   u.Name,
		DisplayName:                u.DisplayName,
		Email:                      u.Email,
		Enabled:                    !u.IsForbidden,
		MFAEnrolled:                u.PreferredMfaType != "" || u.TotpSecret != "",
		Profiles:                   orEmpty(slices.Clone(u.Profiles)),
		Scopes:                     orEmpty(slices.Clone(u.ExtraScopes)),
		EffectiveScopes:            orEmpty(slices.Clone(u.EffectiveScopes)),
		FailedSignins:              u.SigninWrongTimes,
		LastFailedSigninAt:         parseTime(u.LastSigninWrongTime),
		CreatedAt:                  parseTime(u.CreatedTime),
		TemporaryPasswordExpiresAt: parseTime(u.TemporaryPasswordExpiresAt),
		ActivatedAt:                parseTime(u.ActivatedAt),
		BreakGlass:                 u.BreakGlass,
	}
	for key := range u.Properties {
		if strings.HasPrefix(key, "oauth_") {
			user.Federated = true
			break
		}
	}
	return user, true
}
