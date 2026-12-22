package command

import (
	"bytes"
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// The first admin of a customer tenant comes by an invitation of the platform (ADR 42 section 5): Kagi sends a
// single-use link to the person's email and tells it to nobody else, and the person exists only once they accept it.

// startInvitation lets a platform caller that proved MFA act on a provisioned and active customer tenant, and answers
// the context of that tenant.
func (d Deps) startInvitation(ctx context.Context, actor domain.Actor, tenantID ids.UUID) (context.Context, error) {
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

// buildInvitationChange is the entry of the customer's trail and the one of the platform's, which targets the tenant.
func buildInvitationChange(actor domain.Actor, action string, invitationID, tenantID ids.UUID) (own, platform change) {
	own = change{actor: actor, action: action, targetType: domain.TargetUser, targetID: invitationID.String()}
	platform = own
	platform.targetType, platform.targetID = domain.TargetTenant, tenantID.String()
	return own, platform
}

// changeInvitation runs effect while it holds the tenant's row, which the first entry of a person also takes, so the
// platform changes an invitation before anyone enters the tenant or not at all. Both trails audit it.
func (d Deps) changeInvitation(target context.Context, actor domain.Actor, action string, invitationID, tenantID ids.UUID, effect func(ctx context.Context) error) error {
	own, platform := buildInvitationChange(actor, action, invitationID, tenantID)
	return d.finishInBothTrails(target, own, platform, nil, func(ctx context.Context) error {
		if _, err := d.lockBeforeEntry(ctx, tenantID); err != nil {
			return err
		}
		return effect(ctx)
	})
}

// lockBeforeEntry holds the tenant until the transaction ends and refuses one a person already entered. The engine
// also answers for the sign-ins that RecordEntry did not see, from a version of before it.
func (d Deps) lockBeforeEntry(ctx context.Context, tenantID ids.UUID) (domain.Tenant, error) {
	tenant, err := d.Tenants.LockTenant(ctx, tenantID)
	if err != nil {
		return domain.Tenant{}, err
	}
	entered := tenant.IsEntered()
	if !entered {
		if entered, err = d.Directory.HasSignedIn(ctx, tenantID); err != nil {
			return domain.Tenant{}, err
		}
	}
	if entered {
		return domain.Tenant{}, errs.Newf(domain.ErrTenantEntered, "a person already entered tenant %s", tenantID)
	}
	return tenant, nil
}

// deliverInvitation gives the invitation a new link, which ends the previous one, and waits for the email provider to
// take it: when it does not, the caller's transaction undoes the change.
func (d Deps) deliverInvitation(ctx context.Context, invitation domain.Invitation, actor domain.Actor) (domain.Invitation, error) {
	sends, err := d.Mailer.HasProvider(ctx)
	if err == nil && !sends {
		err = errs.New(domain.ErrInvitationEmailOff, "")
	}
	if err != nil {
		return domain.Invitation{}, err
	}
	token, err := generateFlowToken()
	if err != nil {
		return domain.Invitation{}, err
	}
	settings := d.Settings.Invitation
	invitation.TokenHash, invitation.SentBy, invitation.SentAt = domain.HashSignInKey(token), actor.Subject, d.Clock.Now()
	invitation.ExpiresAt = invitation.SentAt.Add(settings.TTL)
	if err = d.Invitations.SaveInvitation(ctx, invitation); err != nil {
		return domain.Invitation{}, err
	}
	message := domain.BuildInvitationEmail(invitation.Email, settings.BuildLink(token), settings.TTL)
	if err = d.Mailer.Send(ctx, message); err != nil {
		d.Logger.WarnContext(ctx, "the invitation was not sent", "invitation_id", invitation.ID.String(), "error", err)
		return domain.Invitation{}, errs.Wrap(domain.ErrMessagingDelivery, err, "the email provider did not take the invitation")
	}
	return invitation, nil
}

// removeInvited takes the person of a cancelled invitation out of the tenant, when they had accepted it, and ends the
// tokens.
func (d Deps) removeInvited(ctx context.Context, invitation domain.Invitation) error {
	if err := d.Directory.DeleteUser(ctx, invitation.TenantID, invitation.ID); err != nil {
		return err
	}
	return d.recordRevocation(ctx, invitation.TenantID, invitation.ID.String(), "")
}

type InviteFirstAdminInput struct {
	Actor       domain.Actor
	TenantID    ids.UUID
	Username    string
	DisplayName string
	Email       string
}

type InviteFirstAdmin struct{ d Deps }

func NewInviteFirstAdmin(d Deps) *InviteFirstAdmin { return &InviteFirstAdmin{d: d} }

// Execute invites the tenant-admin of a tenant nobody entered yet. The invitation the tenant already had is cancelled
// with it, and so is the person who accepted that one without entering.
func (uc *InviteFirstAdmin) Execute(ctx context.Context, in InviteFirstAdminInput) (invitation domain.Invitation, err error) {
	ctx, span := startSpan(ctx, "invite_first_admin")
	defer func() { endSpan(span, err) }()

	target, err := uc.d.startInvitation(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Invitation{}, err
	}
	id, err := uc.d.IDs.NewV7()
	if err != nil {
		return domain.Invitation{}, err
	}
	err = uc.d.changeInvitation(target, in.Actor, domain.ActionInvitationSent, id, in.TenantID, func(ctx context.Context) error {
		var err error
		invitation, err = uc.invite(ctx, id, in)
		return err
	})
	if err != nil {
		return domain.Invitation{}, err
	}
	return invitation, nil
}

func (uc *InviteFirstAdmin) invite(ctx context.Context, id ids.UUID, in InviteFirstAdminInput) (domain.Invitation, error) {
	former, err := uc.d.Invitations.FindCurrentInvitation(ctx)
	replaces := err == nil
	if err != nil && !errs.HasCode(err, errs.NotFound) {
		return domain.Invitation{}, err
	}
	email := domain.NormalizeEmail(in.Email)
	if err = uc.d.Directory.CheckUserAvailable(ctx, in.TenantID, in.Username, email, former.ID); err != nil {
		return domain.Invitation{}, err
	}
	if replaces {
		now := uc.d.Clock.Now()
		former.CancelledAt = &now
		if err = uc.d.Invitations.SaveInvitation(ctx, former); err != nil {
			return domain.Invitation{}, err
		}
		own, platform := buildInvitationChange(in.Actor, domain.ActionInvitationCancelled, former.ID, in.TenantID)
		if err = uc.d.recordInBothTrails(ctx, own, platform, domain.ResultSuccess, ""); err != nil {
			return domain.Invitation{}, err
		}
	}
	invitation, err := uc.d.deliverInvitation(ctx, domain.Invitation{
		ID: id, TenantID: in.TenantID, Username: in.Username, DisplayName: in.DisplayName, Email: email,
	}, in.Actor)
	if err != nil || !replaces {
		return invitation, err
	}
	return invitation, uc.d.removeInvited(ctx, former)
}

type InvitationActionInput struct {
	Actor        domain.Actor
	TenantID     ids.UUID
	InvitationID ids.UUID
}

type ResendInvitation struct{ d Deps }

func NewResendInvitation(d Deps) *ResendInvitation { return &ResendInvitation{d: d} }

// Execute sends a new link to the same person, with a new expiry; the previous link stops working.
func (uc *ResendInvitation) Execute(ctx context.Context, in InvitationActionInput) (invitation domain.Invitation, err error) {
	ctx, span := startSpan(ctx, "resend_invitation")
	defer func() { endSpan(span, err) }()

	target, err := uc.d.startInvitation(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Invitation{}, err
	}
	err = uc.d.changeInvitation(target, in.Actor, domain.ActionInvitationResent, in.InvitationID, in.TenantID, func(ctx context.Context) error {
		current, err := uc.d.Invitations.FindInvitation(ctx, in.InvitationID)
		if err != nil {
			return err
		}
		if current.AcceptedAt != nil || current.CancelledAt != nil {
			return errs.Newf(domain.ErrInvitationClosed, "invitation %s is %s", current.ID, current.ReadStatus(false, uc.d.Clock.Now()))
		}
		invitation, err = uc.d.deliverInvitation(ctx, current, in.Actor)
		return err
	})
	if err != nil {
		return domain.Invitation{}, err
	}
	return invitation, nil
}

type CancelInvitation struct{ d Deps }

func NewCancelInvitation(d Deps) *CancelInvitation { return &CancelInvitation{d: d} }

// Execute ends the link and removes the person who accepted it without entering; once anyone entered the tenant its
// people are the customer's.
func (uc *CancelInvitation) Execute(ctx context.Context, in InvitationActionInput) (invitation domain.Invitation, err error) {
	ctx, span := startSpan(ctx, "cancel_invitation")
	defer func() { endSpan(span, err) }()

	target, err := uc.d.startInvitation(ctx, in.Actor, in.TenantID)
	if err != nil {
		return domain.Invitation{}, err
	}
	err = uc.d.changeInvitation(target, in.Actor, domain.ActionInvitationCancelled, in.InvitationID, in.TenantID, func(ctx context.Context) error {
		var err error
		if invitation, err = uc.d.Invitations.FindInvitation(ctx, in.InvitationID); err != nil {
			return err
		}
		if invitation.CancelledAt != nil {
			return errs.Newf(domain.ErrInvitationClosed, "invitation %s is already cancelled", invitation.ID)
		}
		now := uc.d.Clock.Now()
		invitation.CancelledAt = &now
		if err = uc.d.Invitations.SaveInvitation(ctx, invitation); err != nil {
			return err
		}
		return uc.d.removeInvited(ctx, invitation)
	})
	if err != nil {
		return domain.Invitation{}, err
	}
	return invitation, nil
}

type AcceptInvitationInput struct {
	Client      domain.SignInClient
	Token       string
	NewPassword string
}

type AcceptInvitation struct{ d Deps }

func NewAcceptInvitation(d Deps) *AcceptInvitation { return &AcceptInvitation{d: d} }

// Execute creates the tenant-admin of the link with the password they chose and uses the link up, holding the tenant as
// the platform's changes do. It signs nobody in: the person goes through the console's sign-in, second factor included.
// A password the policy refuses keeps the link for another try.
func (uc *AcceptInvitation) Execute(ctx context.Context, in AcceptInvitationInput) (err error) {
	ctx, span := startSpan(ctx, "accept_invitation")
	defer func() { endSpan(span, err) }()

	if err = uc.d.checkCodeAttempt(ctx, in.Client); err != nil {
		return err
	}
	link, err := uc.d.Invitations.FindInvitationByToken(uc.d.signInScope(ctx), domain.HashSignInKey(in.Token))
	if errs.HasCode(err, errs.NotFound) {
		return errs.New(domain.ErrInvitationExpired, "")
	}
	if err != nil {
		return err
	}
	c := change{
		actor:  domain.Actor{Subject: link.ID.String(), ClientID: domain.ConsoleClientID, Channel: domain.ChannelAPI, IP: in.Client.IP},
		action: domain.ActionInvitationAccepted, targetType: domain.TargetUser, targetID: link.ID.String(),
	}
	target := uc.d.WithTenant(ctx, link.TenantID)
	err = uc.d.UoW.RunInTx(target, func(ctx context.Context) error {
		if err := uc.accept(ctx, link, in.NewPassword); err != nil {
			return err
		}
		return uc.d.recordAudit(ctx, c, domain.ResultSuccess, "")
	})
	if err != nil {
		uc.d.recordFailure(target, c, err)
	}
	return err
}

func (uc *AcceptInvitation) accept(ctx context.Context, link domain.Invitation, password string) error {
	expired := errs.New(domain.ErrInvitationExpired, "")
	tenant, err := uc.d.lockBeforeEntry(ctx, link.TenantID)
	if errs.HasCode(err, domain.ErrTenantEntered) {
		return expired
	}
	if err != nil {
		return err
	}
	if !tenant.IsUsable() {
		return errs.New(domain.ErrTenantUnavailable, "")
	}
	invitation, err := uc.d.Invitations.FindInvitation(ctx, link.ID)
	if err != nil {
		return err
	}
	now := uc.d.Clock.Now()
	if invitation.ReadStatus(false, now) != domain.InvitationPending || !bytes.Equal(invitation.TokenHash, link.TokenHash) {
		return expired
	}
	if err = uc.d.checkNewPassword(ctx, link.TenantID, invitation.Username, password); err != nil {
		return err
	}
	// the engine's database is outside the transaction: an accept that failed after creating the person left them there
	if err = uc.d.Directory.DeleteUser(ctx, link.TenantID, link.ID); err != nil {
		return err
	}
	_, err = addUser(ctx, uc.d, domain.NewProfileSet(uc.d.Catalog, nil), link.TenantID, link.ID, CreateUserInput{
		Username: invitation.Username, DisplayName: invitation.DisplayName, Email: invitation.Email, Password: password,
		Profiles: []string{domain.ProfileTenantAdmin},
	})
	if err != nil {
		return err
	}
	invitation.AcceptedAt = &now
	return uc.d.Invitations.SaveInvitation(ctx, invitation)
}
