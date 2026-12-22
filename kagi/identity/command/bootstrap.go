package command

import (
	"context"
	"slices"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type BootstrapAdminInput struct {
	Username string
	Email    string
	Password string
}

// BootstrapAdmin creates an operator of the platform tenant from Kagi's configuration, never from the identity
// provider's own administration (ADR 06): the first one, and the second who confirms with them (ADR 42 section 5). A user
// with that name already there is kept as it is, confirmed or not: another operator may have created it.
type BootstrapAdmin struct {
	d      Deps
	create *CreateUser
}

func NewBootstrapAdmin(d Deps) *BootstrapAdmin {
	return &BootstrapAdmin{d: d, create: NewCreateUser(d)}
}

func (uc *BootstrapAdmin) Execute(ctx context.Context, in BootstrapAdminInput) (created bool, err error) {
	ctx, span := startSpan(ctx, "bootstrap_admin")
	defer func() { endSpan(span, err) }()

	platform := uc.d.Settings.PlatformTenantID
	users, err := uc.d.Directory.ListUsers(ctx, platform)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(users, func(u domain.User) bool { return u.Username == in.Username }) {
		return false, nil
	}
	user, err := uc.create.Execute(uc.d.WithTenant(ctx, platform), CreateUserInput{
		Actor:    domain.BuildSystemActor(domain.SubjectKagi, domain.ChannelWorker),
		Username: in.Username, DisplayName: in.Username, Email: in.Email, Password: in.Password,
		Profiles: []string{domain.ProfileTenantAdmin, domain.ProfilePlatformOperator}, Configured: true,
	})
	if err != nil {
		return false, err
	}
	// the way back into a platform tenant whose provider is out: the password still signs in
	required, err := uc.d.readSSORequired(ctx, platform)
	if err == nil && required {
		user.BreakGlass = true
		err = uc.d.Directory.SaveUserBreakGlass(ctx, user)
	}
	return true, err
}
