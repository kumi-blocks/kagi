package command

import (
	"context"
	"strconv"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type SaveMessagingProviderInput struct {
	Actor    domain.Actor
	Provider domain.MessagingProvider
}

type SaveMessagingProvider struct{ d Deps }

func NewSaveMessagingProvider(d Deps) *SaveMessagingProvider { return &SaveMessagingProvider{d: d} }

// Execute creates or replaces the tenant's provider of the channel and attaches it to the console (ADR 14 §1).
func (uc *SaveMessagingProvider) Execute(ctx context.Context, in SaveMessagingProviderInput) (provider domain.MessagingProvider, err error) {
	ctx, span := startSpan(ctx, "save_messaging_provider")
	defer func() { endSpan(span, err) }()

	provider = in.Provider
	c := change{actor: in.Actor, action: domain.ActionMessagingSaved, targetType: domain.TargetMessaging, targetID: string(provider.Channel)}
	provider.TenantID, err = readTenantID(ctx)
	if err == nil {
		provider.UpdatedAt = uc.d.Clock.Now()
		err = uc.d.Directory.SaveMessagingProvider(ctx, provider)
	}
	if err == nil {
		provider, err = uc.d.Directory.FindMessagingProvider(ctx, provider.TenantID, provider.Channel)
	}
	return provider, uc.d.finish(ctx, c, err, nil)
}

type MessagingChannelInput struct {
	Actor   domain.Actor
	Channel domain.MessagingChannel
}

type DeleteMessagingProvider struct{ d Deps }

func NewDeleteMessagingProvider(d Deps) *DeleteMessagingProvider {
	return &DeleteMessagingProvider{d: d}
}

// Execute refuses to remove the last provider the password recovery sends through.
func (uc *DeleteMessagingProvider) Execute(ctx context.Context, in MessagingChannelInput) (err error) {
	ctx, span := startSpan(ctx, "delete_messaging_provider")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionMessagingDeleted, targetType: domain.TargetMessaging, targetID: string(in.Channel)}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		_, err = uc.d.Directory.FindMessagingProvider(ctx, tenantID, in.Channel)
	}
	if err == nil {
		err = refuseLastRecoveryProvider(ctx, uc.d, tenantID, in.Channel)
	}
	if err == nil {
		err = uc.d.Directory.DeleteMessagingProvider(ctx, tenantID, in.Channel)
	}
	return uc.d.finish(ctx, c, err, nil)
}

type TestMessagingProviderInput struct {
	Actor   domain.Actor
	Channel domain.MessagingChannel
	To      string
}

type TestMessagingProvider struct{ d Deps }

func NewTestMessagingProvider(d Deps) *TestMessagingProvider { return &TestMessagingProvider{d: d} }

// Execute sends a fixed message through the provider, the same way the login pages send their codes.
func (uc *TestMessagingProvider) Execute(ctx context.Context, in TestMessagingProviderInput) (err error) {
	ctx, span := startSpan(ctx, "test_messaging_provider")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionMessagingTested, targetType: domain.TargetMessaging, targetID: string(in.Channel)}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		_, err = uc.d.Directory.FindMessagingProvider(ctx, tenantID, in.Channel)
	}
	if err == nil {
		if sendErr := uc.d.Directory.SendTestMessage(ctx, tenantID, in.Channel, in.To); sendErr != nil {
			err = sendErr
			if _, known := errs.As(sendErr); !known {
				err = errs.Wrap(domain.ErrMessagingDelivery, sendErr, sendErr.Error())
			}
		}
	}
	return uc.d.finish(ctx, c, err, nil)
}

func listMessagingChannels(ctx context.Context, d Deps, tenantID ids.UUID) ([]domain.MessagingChannel, error) {
	var channels []domain.MessagingChannel
	for _, channel := range []domain.MessagingChannel{domain.ChannelEmail, domain.ChannelSMS} {
		_, err := d.Directory.FindMessagingProvider(ctx, tenantID, channel)
		switch {
		case err == nil:
			channels = append(channels, channel)
		case !errs.HasCode(err, errs.NotFound):
			return nil, err
		}
	}
	return channels, nil
}

func refuseLastRecoveryProvider(ctx context.Context, d Deps, tenantID ids.UUID, channel domain.MessagingChannel) error {
	recovery, err := d.Directory.FindPasswordRecovery(ctx, tenantID)
	if err != nil || !recovery.Enabled {
		return err
	}
	channels, err := listMessagingChannels(ctx, d, tenantID)
	if err != nil {
		return err
	}
	if len(channels) == 1 && channels[0] == channel {
		return errs.Newf(domain.ErrRecoveryWithoutProvider, "the password recovery sends only through the %s provider: turn it off first", channel)
	}
	return nil
}

type UpdatePasswordRecoveryInput struct {
	Actor    domain.Actor
	Recovery domain.PasswordRecovery
}

type UpdatePasswordRecovery struct{ d Deps }

func NewUpdatePasswordRecovery(d Deps) *UpdatePasswordRecovery { return &UpdatePasswordRecovery{d: d} }

// Execute turns the "forgot password" of the login pages on or off; on needs an email or SMS provider.
func (uc *UpdatePasswordRecovery) Execute(ctx context.Context, in UpdatePasswordRecoveryInput) (recovery domain.PasswordRecovery, err error) {
	ctx, span := startSpan(ctx, "update_password_recovery")
	defer func() { endSpan(span, err) }()

	recovery = in.Recovery
	c := change{actor: in.Actor, action: domain.ActionRecoveryUpdated, targetType: domain.TargetLoginSettings, targetID: "password_recovery"}
	tenantID, err := readTenantID(ctx)
	if err == nil && recovery.Enabled {
		var channels []domain.MessagingChannel
		if channels, err = listMessagingChannels(ctx, uc.d, tenantID); err == nil && len(channels) == 0 {
			err = errs.New(domain.ErrRecoveryWithoutProvider, "configure an email or SMS provider before turning the recovery on")
		}
	}
	if err == nil {
		err = uc.d.Directory.SavePasswordRecovery(ctx, tenantID, recovery)
	}
	return recovery, uc.d.finish(ctx, c, err, nil)
}

type UpdateBrandingInput struct {
	Actor    domain.Actor
	Branding domain.Branding
}

type UpdateBranding struct{ d Deps }

func NewUpdateBranding(d Deps) *UpdateBranding { return &UpdateBranding{d: d} }

// Execute replaces the brand but its logos, which have routes of their own, and answers the brand as stored.
func (uc *UpdateBranding) Execute(ctx context.Context, in UpdateBrandingInput) (branding domain.Branding, err error) {
	ctx, span := startSpan(ctx, "update_branding")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionBrandingUpdated, targetType: domain.TargetLoginSettings, targetID: "branding"}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		err = uc.d.checkStepUp(ctx, tenantID, in.Actor)
	}
	if err == nil {
		err = uc.d.Directory.SaveBranding(ctx, tenantID, in.Branding)
	}
	if err = uc.d.finish(ctx, c, err, nil); err != nil {
		return domain.Branding{}, err
	}
	return uc.d.Directory.FindBranding(ctx, tenantID)
}

type UpdatePasswordPolicyInput struct {
	Actor  domain.Actor
	Policy domain.PasswordPolicy
}

type UpdatePasswordPolicy struct{ d Deps }

func NewUpdatePasswordPolicy(d Deps) *UpdatePasswordPolicy { return &UpdatePasswordPolicy{d: d} }

// Execute lets the tenant raise the installation's password floor, never lower it (ADR 14 §4).
func (uc *UpdatePasswordPolicy) Execute(ctx context.Context, in UpdatePasswordPolicyInput) (policy domain.PasswordPolicy, err error) {
	ctx, span := startSpan(ctx, "update_password_policy")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionPolicyUpdated, targetType: domain.TargetLoginSettings, targetID: "password_policy"}
	tenantID, err := readTenantID(ctx)
	if floor := uc.d.Settings.MinPasswordLength; err == nil && in.Policy.MinLength < floor {
		err = errs.New(errs.ValidationFailed, "the request has invalid fields").WithFields(errs.FieldError{
			Field: "min_length", Code: errs.InvalidField.Code, Message: "must be at least the installation floor, " + strconv.Itoa(floor),
		})
	}
	if err == nil {
		err = uc.d.Directory.SavePasswordPolicy(ctx, tenantID, in.Policy)
	}
	return in.Policy, uc.d.finish(ctx, c, err, nil)
}

type UpdateMFAPolicyInput struct {
	Actor  domain.Actor
	Policy domain.MFAPolicy
}

type UpdateMFAPolicy struct{ d Deps }

func NewUpdateMFAPolicy(d Deps) *UpdateMFAPolicy { return &UpdateMFAPolicy{d: d} }

// Execute turns the tenant's second factor on or off (ADR 32). Turning it off needs a person whose token proves the
// second factor while it still counts; the platform tenant keeps it on, as its operators administer every customer.
// Off, neither the sign-in nor the step-up asks it, and the tokens say kumi_mfa optional.
func (uc *UpdateMFAPolicy) Execute(ctx context.Context, in UpdateMFAPolicyInput) (policy domain.MFAPolicy, err error) {
	ctx, span := startSpan(ctx, "update_mfa_policy")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionMFAPolicyUpdated, targetType: domain.TargetLoginSettings, targetID: "mfa_policy"}
	tenantID, err := readTenantID(ctx)
	if err == nil && in.Policy == domain.MFAPolicyOptional {
		err = uc.checkTurnOff(ctx, tenantID, in.Actor)
	}
	if err == nil {
		err = uc.d.Directory.SaveMFAPolicy(ctx, tenantID, in.Policy)
	}
	return in.Policy, uc.d.finish(ctx, c, err, nil)
}

func (uc *UpdateMFAPolicy) checkTurnOff(ctx context.Context, tenantID ids.UUID, actor domain.Actor) error {
	if uc.d.isPlatform(tenantID) {
		return errs.New(domain.ErrMFAPolicyLocked, "the platform tenant keeps the second factor")
	}
	current, err := uc.d.Directory.FindMFAPolicy(ctx, tenantID)
	if err != nil || current == domain.MFAPolicyOptional {
		return err
	}
	if actor.Channel == domain.ChannelAPI && (actor.Subject == actor.ClientID || !actor.MFA) {
		return errs.New(domain.ErrMFARequired, "turning the second factor off needs a person's token that proves it (amr mfa)")
	}
	return nil
}

type ReplaceIPAllowlistInput struct {
	Actor     domain.Actor
	Allowlist domain.IPAllowlist
}

type ReplaceIPAllowlist struct{ d Deps }

func NewReplaceIPAllowlist(d Deps) *ReplaceIPAllowlist { return &ReplaceIPAllowlist{d: d} }

// Execute replaces the tenant's IP allowlist (ADR 32), which Kagi applies at the console sign-in, at the refresh and
// at client_credentials. An app cannot save an api list that leaves its own IP out; the console guards the person's
// browser IP, which Kagi does not see on its API.
func (uc *ReplaceIPAllowlist) Execute(ctx context.Context, in ReplaceIPAllowlistInput) (allowlist domain.IPAllowlist, err error) {
	ctx, span := startSpan(ctx, "replace_ip_allowlist")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionAllowlistUpdated, targetType: domain.TargetLoginSettings, targetID: "ip_allowlist"}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		allowlist, err = domain.NormalizeAllowlist(in.Allowlist)
	}
	if err == nil {
		err = uc.d.checkStepUp(ctx, tenantID, in.Actor)
	}
	if err == nil && in.Actor.Channel == domain.ChannelAPI && in.Actor.Subject == in.Actor.ClientID && !allowlist.Allows(domain.AllowlistAPI, in.Actor.IP) {
		err = errs.New(domain.ErrAllowlistLocksOut, "the api list leaves out the IP of the app that saves it")
	}
	if err == nil {
		err = uc.d.Directory.SaveIPAllowlist(ctx, tenantID, allowlist)
	}
	return allowlist, uc.d.finish(ctx, c, err, nil)
}

type UpdateSystemSettingsInput struct {
	Actor    domain.Actor
	Settings domain.SystemSettings
}

type UpdateSystemSettings struct{ d Deps }

func NewUpdateSystemSettings(d Deps) *UpdateSystemSettings { return &UpdateSystemSettings{d: d} }

// Execute replaces the settings of the console's System area: the tenant's time zone (ADR 32).
func (uc *UpdateSystemSettings) Execute(ctx context.Context, in UpdateSystemSettingsInput) (settings domain.SystemSettings, err error) {
	ctx, span := startSpan(ctx, "update_system_settings")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionSystemUpdated, targetType: domain.TargetLoginSettings, targetID: "system_settings"}
	tenantID, err := readTenantID(ctx)
	if err == nil {
		err = domain.CheckTimeZone(in.Settings.TimeZone)
	}
	if err == nil {
		err = uc.d.Directory.SaveSystemSettings(ctx, tenantID, in.Settings)
	}
	return in.Settings, uc.d.finish(ctx, c, err, nil)
}
