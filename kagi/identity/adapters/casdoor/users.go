package casdoor

import (
	"context"
	"errors"
	"maps"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/object"
)

// User properties Kagi owns. kumi_scopes is what the console's tokens carry (tokenFields Properties.kumi_scopes);
// the other two say where it came from, so the catalog can recompute it.
const (
	propertyProfiles    = "kumi_profiles"
	propertyExtraScopes = "kumi_extra_scopes"
)

func (a *Admin) FindUser(_ context.Context, tenantID, userID ids.UUID) (domain.User, error) {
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

func (a *Admin) ListUsers(_ context.Context, tenantID ids.UUID) ([]domain.User, error) {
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

// AddUser answers Conflict for a username the tenant already has, which the identity provider's unique key would
// otherwise turn into an internal error.
func (a *Admin) AddUser(_ context.Context, user domain.User) error {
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
	properties := buildAccessProperties(user)
	if !user.TemporaryPasswordExpiresAt.IsZero() {
		properties[kumi.TemporaryPasswordExpiresProperty] = formatTime(user.TemporaryPasswordExpiresAt)
	}
	_, err = object.AddUser(&object.User{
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
		Properties:         properties,
	}, lang)
	if errors.Is(err, object.ErrSignInEmailTaken) {
		return errs.New(domain.ErrEmailUnavailable, "another person already has the email")
	}
	return err
}

// SetTemporaryPassword also clears the failed sign-ins, so the new password is not born locked.
func (a *Admin) SetTemporaryPassword(_ context.Context, user domain.User, password string, expiresAt time.Time) error {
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
	stored.Properties = maps.Clone(stored.Properties)
	if stored.Properties == nil {
		stored.Properties = map[string]string{}
	}
	stored.Properties[kumi.TemporaryPasswordExpiresProperty] = formatTime(expiresAt)
	stored.SigninWrongTimes, stored.LastSigninWrongTime = 0, ""
	columns := []string{"password", "password_salt", "password_type", "need_update_password", "properties", "signin_wrong_times", "last_signin_wrong_time"}
	_, err = object.UpdateUser(stored.GetId(), stored, columns, true)
	return err
}

func (a *Admin) UpdateUserAccess(_ context.Context, user domain.User) error {
	return a.updateUser(user, []string{"properties"}, func(u *object.User) {
		if u.Properties == nil {
			u.Properties = map[string]string{}
		}
		for key, value := range buildAccessProperties(user) {
			u.Properties[key] = value
		}
	})
}

func (a *Admin) UnlockUser(_ context.Context, user domain.User) error {
	return a.updateUser(user, []string{"signin_wrong_times", "last_signin_wrong_time"}, func(u *object.User) {
		u.SigninWrongTimes, u.LastSigninWrongTime = 0, ""
	})
}

// DisableUser forbids the user; the fork then also ends its sessions and tokens in the identity provider.
func (a *Admin) DisableUser(_ context.Context, user domain.User) error {
	return a.updateUser(user, []string{"is_forbidden"}, func(u *object.User) { u.IsForbidden = true })
}

func (a *Admin) EnableUser(_ context.Context, user domain.User) error {
	return a.updateUser(user, []string{"is_forbidden"}, func(u *object.User) { u.IsForbidden = false })
}

// ResetUserMFA clears every second factor; with MFA required by the organization the next sign-in enrols a new one.
func (a *Admin) ResetUserMFA(_ context.Context, user domain.User) error {
	columns := []string{"preferred_mfa_type", "totp_secret", "recovery_codes", "mfa_phone_enabled", "mfa_email_enabled", "mfa_remember_deadline"}
	return a.updateUser(user, columns, func(u *object.User) {
		u.PreferredMfaType, u.TotpSecret, u.RecoveryCodes = "", "", []string{}
		u.MfaPhoneEnabled, u.MfaEmailEnabled, u.MfaRememberDeadline = false, false, ""
	})
}

// updateUser reads the stored user, changes it and writes only the given columns.
func (a *Admin) updateUser(user domain.User, columns []string, change func(*object.User)) error {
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

func buildAccessProperties(user domain.User) map[string]string {
	return map[string]string{
		propertyProfiles:    strings.Join(user.Profiles, " "),
		propertyExtraScopes: strings.Join(user.Scopes, " "),
		kumi.ScopesClaim:    strings.Join(user.EffectiveScopes, " "),
	}
}

// parseUser answers false for a user Kagi cannot address: its id is not a UUID.
func parseUser(tenantID ids.UUID, u *object.User) (domain.User, bool) {
	id, err := ids.Parse(u.Id)
	if err != nil || u.Owner != tenantID.String() {
		return domain.User{}, false
	}
	user := domain.User{
		ID:                 id,
		TenantID:           tenantID,
		Username:           u.Name,
		DisplayName:        u.DisplayName,
		Email:              u.Email,
		Enabled:            !u.IsForbidden,
		MFAEnrolled:        u.PreferredMfaType != "" || u.TotpSecret != "",
		Profiles:           strings.Fields(u.Properties[propertyProfiles]),
		Scopes:             strings.Fields(u.Properties[propertyExtraScopes]),
		EffectiveScopes:    strings.Fields(u.Properties[kumi.ScopesClaim]),
		FailedSignins:      u.SigninWrongTimes,
		LastFailedSigninAt: parseTime(u.LastSigninWrongTime),
		CreatedAt:          parseTime(u.CreatedTime),
	}
	if expiresAt, ok := u.Properties[kumi.TemporaryPasswordExpiresProperty]; ok {
		user.TemporaryPasswordExpiresAt = parseTime(expiresAt)
	}
	user.ActivatedAt = parseTime(u.Properties[kumi.ActivatedProperty])
	for key := range u.Properties {
		if strings.HasPrefix(key, "oauth_") {
			user.Federated = true
			break
		}
	}
	return user, true
}
