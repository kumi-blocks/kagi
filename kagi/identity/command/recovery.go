package command

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// A customer tenant that lost its admins gets back in through the contact one of them registered before (ADR 42 section
// 5). The platform only starts it: it never learns the address, the admins are warned, and the link waits long enough for
// any of them to cancel it.

const recoveryContactTarget = "recovery_contact"

// listTenantAdmins answers the enabled people with the tenant-admin or, by any other way, with all it gives.
func (d Deps) listTenantAdmins(ctx context.Context, tenantID ids.UUID) ([]domain.User, error) {
	admin, _ := d.Catalog.FindProfile(domain.ProfileTenantAdmin)
	users, err := d.Directory.ListUsers(ctx, tenantID)
	return slices.DeleteFunc(users, func(u domain.User) bool {
		return !u.Enabled || (!slices.Contains(u.Profiles, domain.ProfileTenantAdmin) && d.Catalog.CheckHeld(admin.Scopes, u.EffectiveScopes) != nil)
	}), err
}

// startRecoveryChange answers the tenant of a caller who may change how it is recovered: every scope of the tenant-admin,
// as whoever controls the contact controls the tenant (ADR 42 rule 10).
func (d Deps) startRecoveryChange(ctx context.Context, actor domain.Actor) (ids.UUID, error) {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return ids.Nil, err
	}
	if !d.Settings.HasRecovery(tenantID) {
		return ids.Nil, errs.New(domain.ErrRecoveryUnavailable, "")
	}
	if err = d.checkSignInChange(ctx, tenantID, actor); err != nil {
		return ids.Nil, err
	}
	return tenantID, d.checkMailer(ctx)
}

// notify sends the messages without waiting: the change is made, and a mailbox that refuses is in the log.
func (d Deps) notify(ctx context.Context, messages []domain.EmailMessage) {
	for _, message := range messages {
		if err := d.Mailer.SendInBackground(ctx, message); err != nil {
			d.Logger.WarnContext(ctx, "a notice was not sent", "subject", message.Subject, "error", err)
		}
	}
}

func listEmails(users []domain.User, except ...string) []string {
	var emails []string
	for _, user := range users {
		if email := domain.NormalizeEmail(user.Email); email != "" && !slices.Contains(except, email) {
			emails = append(emails, email)
		}
	}
	return domain.NormalizeScopes(emails)
}

// cancelOpenRecovery ends the recovery whose link still works or will work, in the transaction of ctx, which holds the
// tenant. Both trails have it.
func (d Deps) cancelOpenRecovery(ctx context.Context, actor domain.Actor, tenantID ids.UUID, reason string) (bool, error) {
	recovery, err := d.Recoveries.FindLastRecovery(ctx)
	if errs.HasCode(err, errs.NotFound) {
		return false, nil
	}
	now := d.Clock.Now()
	if err != nil || !recovery.IsOpen(now) {
		return false, err
	}
	recovery.CancelledAt, recovery.CancelledBy = &now, actor.Subject
	if err = d.Recoveries.SaveRecovery(ctx, recovery); err != nil {
		return false, err
	}
	own, platform := buildRecoveryChange(actor, domain.ActionRecoveryCancelled, tenantID, map[string]any{"reason": reason})
	return true, d.recordInBothTrails(ctx, own, platform, domain.ResultSuccess, "")
}

func buildRecoveryChange(actor domain.Actor, action string, tenantID ids.UUID, details map[string]any) (own, platform change) {
	own = change{actor: actor, action: action, targetType: domain.TargetTenant, targetID: tenantID.String(), details: details}
	return own, own
}

type SaveRecoveryContactInput struct {
	Actor domain.Actor
	Email string
}

type SaveRecoveryContact struct{ d Deps }

func NewSaveRecoveryContact(d Deps) *SaveRecoveryContact { return &SaveRecoveryContact{d: d} }

// Execute registers or changes who recovers the tenant. The new contact is told, and so are the former one and the
// admins. A recovery under way ends: its link went to the former address.
func (uc *SaveRecoveryContact) Execute(ctx context.Context, in SaveRecoveryContactInput) (contact domain.RecoveryContact, err error) {
	ctx, span := startSpan(ctx, "save_recovery_contact")
	defer func() { endSpan(span, err) }()

	c := change{actor: in.Actor, action: domain.ActionRecoveryContactSaved, targetType: domain.TargetLoginSettings, targetID: recoveryContactTarget}
	tenantID, err := uc.d.startRecoveryChange(ctx, in.Actor)
	email := domain.NormalizeEmail(in.Email)
	var admins []domain.User
	if err == nil {
		admins, err = uc.checkAddress(ctx, tenantID, email)
	}
	var notices []domain.EmailMessage
	if err == nil {
		err = uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
			contact, notices, err = uc.replace(ctx, tenantID, email, admins, c)
			return err
		})
	}
	if err != nil {
		uc.d.recordFailure(ctx, c, err)
		return domain.RecoveryContact{}, err
	}
	uc.d.notify(ctx, notices)
	return contact, nil
}

// replace answers the contact and who to tell once the transaction ends: nobody when the email is the one there was.
func (uc *SaveRecoveryContact) replace(ctx context.Context, tenantID ids.UUID, email string, admins []domain.User, c change) (domain.RecoveryContact, []domain.EmailMessage, error) {
	if _, err := uc.d.Tenants.LockTenant(ctx, tenantID); err != nil {
		return domain.RecoveryContact{}, nil, err
	}
	former, err := uc.d.Recoveries.FindRecoveryContact(ctx)
	if err != nil && !errs.HasCode(err, errs.NotFound) {
		return domain.RecoveryContact{}, nil, err
	}
	if former.Email == email {
		return former, nil, nil
	}
	contact := domain.RecoveryContact{TenantID: tenantID, Email: email, SetBy: c.actor.Subject, SetAt: uc.d.Clock.Now()}
	if err = uc.d.Recoveries.SaveRecoveryContact(ctx, contact); err != nil {
		return domain.RecoveryContact{}, nil, err
	}
	var notices []domain.EmailMessage
	if former.Email != "" {
		if _, err = uc.d.cancelOpenRecovery(ctx, c.actor, tenantID, "contact_changed"); err != nil {
			return domain.RecoveryContact{}, nil, err
		}
		notices = buildContactNotices(former, admins, false)
	}
	if err = uc.d.recordAudit(ctx, c, domain.ResultSuccess, ""); err != nil {
		return domain.RecoveryContact{}, nil, err
	}
	if err = uc.d.Mailer.Send(ctx, domain.BuildRecoveryContactEmail(email)); err != nil {
		return domain.RecoveryContact{}, nil, errs.Wrap(domain.ErrMessagingDelivery, err, "the email provider did not take the message to the contact")
	}
	return contact, notices, nil
}

// checkAddress refuses the email of a person of another tenant, who could not enter this one, and answers the admins.
func (uc *SaveRecoveryContact) checkAddress(ctx context.Context, tenantID ids.UUID, email string) ([]domain.User, error) {
	person, _, err := uc.d.findPersonByEmail(ctx, tenantID, email)
	if err != nil {
		return nil, err
	}
	if err = uc.d.Directory.CheckUserAvailable(ctx, tenantID, person.Username, email, person.ID); err != nil {
		return nil, err
	}
	return uc.d.listTenantAdmins(ctx, tenantID)
}

func buildContactNotices(former domain.RecoveryContact, admins []domain.User, removed bool) []domain.EmailMessage {
	others := listEmails(admins, former.Email)
	notices := make([]domain.EmailMessage, 0, 1+len(others))
	notices = append(notices, domain.BuildRecoveryContactChangedEmail(former.Email, removed))
	for _, email := range others {
		notices = append(notices, domain.BuildRecoveryContactChangedEmail(email, removed))
	}
	return notices
}

func (d Deps) findPersonByEmail(ctx context.Context, tenantID ids.UUID, email string) (domain.User, bool, error) {
	users, err := d.Directory.ListUsers(ctx, tenantID)
	if err != nil {
		return domain.User{}, false, err
	}
	i := slices.IndexFunc(users, func(u domain.User) bool { return domain.NormalizeEmail(u.Email) == email })
	if i < 0 {
		return domain.User{}, false, nil
	}
	return users[i], true, nil
}

type DeleteRecoveryContact struct{ d Deps }

func NewDeleteRecoveryContact(d Deps) *DeleteRecoveryContact { return &DeleteRecoveryContact{d: d} }

// Execute removes the contact, warns them and the admins, and ends a recovery under way.
func (uc *DeleteRecoveryContact) Execute(ctx context.Context, actor domain.Actor) (err error) {
	ctx, span := startSpan(ctx, "delete_recovery_contact")
	defer func() { endSpan(span, err) }()

	c := change{actor: actor, action: domain.ActionRecoveryContactDeleted, targetType: domain.TargetLoginSettings, targetID: recoveryContactTarget}
	tenantID, err := uc.d.startRecoveryChange(ctx, actor)
	var admins []domain.User
	if err == nil {
		admins, err = uc.d.listTenantAdmins(ctx, tenantID)
	}
	var notices []domain.EmailMessage
	err = uc.d.finish(ctx, c, err, func(ctx context.Context) error {
		if _, err = uc.d.Tenants.LockTenant(ctx, tenantID); err != nil {
			return err
		}
		former, findErr := uc.d.Recoveries.FindRecoveryContact(ctx)
		if findErr != nil {
			return findErr
		}
		if _, err = uc.d.cancelOpenRecovery(ctx, actor, tenantID, "contact_removed"); err != nil {
			return err
		}
		notices = buildContactNotices(former, admins, true)
		return uc.d.Recoveries.DeleteRecoveryContact(ctx)
	})
	if err == nil {
		uc.d.notify(ctx, notices)
	}
	return err
}

type CancelRecovery struct{ d Deps }

func NewCancelRecovery(d Deps) *CancelRecovery { return &CancelRecovery{d: d} }

// Execute ends the recovery under way, for anyone the tenant lets recover it: whoever still gets in shows that the tenant
// did not lose its access.
func (uc *CancelRecovery) Execute(ctx context.Context, actor domain.Actor) (err error) {
	ctx, span := startSpan(ctx, "cancel_recovery")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return err
	}
	var contact domain.RecoveryContact
	err = uc.d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		if _, err = uc.d.Tenants.LockTenant(ctx, tenantID); err != nil {
			return err
		}
		cancelled, cancelErr := uc.d.cancelOpenRecovery(ctx, actor, tenantID, "admin")
		if cancelErr != nil {
			return cancelErr
		}
		if !cancelled {
			return errs.New(errs.NotFound, "no recovery under way")
		}
		contact, err = uc.d.Recoveries.FindRecoveryContact(ctx)
		return err
	})
	if err != nil {
		own, _ := buildRecoveryChange(actor, domain.ActionRecoveryCancelled, tenantID, nil)
		uc.d.recordFailure(ctx, own, err)
		return err
	}
	uc.d.notify(ctx, []domain.EmailMessage{domain.BuildRecoveryCancelledEmail(contact.Email)})
	return nil
}

type StartRecoveryInput struct {
	Actor    domain.Actor
	TenantID ids.UUID
}

type StartRecovery struct{ d Deps }

func NewStartRecovery(d Deps) *StartRecovery { return &StartRecovery{d: d} }

// Execute sends the link to the contact of the tenant and warns every admin, before the contact: when nobody could be
// warned nothing is sent. Without a contact the platform has no way in (ADR 42, decision 2).
func (uc *StartRecovery) Execute(ctx context.Context, in StartRecoveryInput) (recovery domain.Recovery, err error) {
	ctx, span := startSpan(ctx, "start_recovery")
	defer func() { endSpan(span, err) }()

	target, err := uc.d.startInvitation(ctx, in.TenantID)
	if err != nil {
		return domain.Recovery{}, err
	}
	id, err := uc.d.IDs.NewV7()
	if err != nil {
		return domain.Recovery{}, err
	}
	details := map[string]any{}
	own, platform := buildRecoveryChange(in.Actor, domain.ActionRecoveryStarted, in.TenantID, details)
	err = uc.d.finishInBothTrails(target, own, platform, nil, func(ctx context.Context) error {
		if _, err = uc.d.Tenants.LockTenant(ctx, in.TenantID); err != nil {
			return err
		}
		recovery, err = uc.start(ctx, id, in, details)
		return err
	})
	if err != nil {
		return domain.Recovery{}, err
	}
	return recovery, nil
}

func (uc *StartRecovery) start(ctx context.Context, id ids.UUID, in StartRecoveryInput, details map[string]any) (domain.Recovery, error) {
	contact, err := uc.d.Recoveries.FindRecoveryContact(ctx)
	if errs.HasCode(err, errs.NotFound) {
		return domain.Recovery{}, errs.New(domain.ErrNoRecoveryContact, "")
	}
	if err != nil {
		return domain.Recovery{}, err
	}
	now := uc.d.Clock.Now()
	last, err := uc.d.Recoveries.FindLastRecovery(ctx)
	if err != nil && !errs.HasCode(err, errs.NotFound) {
		return domain.Recovery{}, err
	}
	if err == nil && last.IsOpen(now) {
		return domain.Recovery{}, errs.New(errs.Conflict, "the tenant already has a recovery under way")
	}
	if err = uc.d.checkMailer(ctx); err != nil {
		return domain.Recovery{}, err
	}
	admins, err := uc.d.listTenantAdmins(ctx, in.TenantID)
	if err != nil {
		return domain.Recovery{}, err
	}
	token, err := generateFlowToken()
	if err != nil {
		return domain.Recovery{}, err
	}
	settings := uc.d.Settings.Invitation
	recovery := domain.Recovery{ID: id, TenantID: in.TenantID, TokenHash: domain.HashSignInKey(token), RequestedBy: in.Actor.Subject, RequestedAt: now, UsableAt: now.Add(domain.RecoveryWait)}
	recovery.ExpiresAt = recovery.UsableAt.Add(settings.TTL)
	if err = uc.d.Recoveries.SaveRecovery(ctx, recovery); err != nil {
		return domain.Recovery{}, err
	}
	emails := listEmails(admins)
	warned := uc.warnAdmins(ctx, emails, recovery)
	details["admins"], details["admins_warned"] = len(admins), warned
	if len(emails) > 0 && warned == 0 {
		return domain.Recovery{}, errs.New(domain.ErrMessagingDelivery, "the email provider did not take the warning to any admin")
	}
	if err = uc.d.Mailer.Send(ctx, settings.BuildRecoveryEmail(contact.Email, token, recovery.UsableAt, recovery.ExpiresAt)); err != nil {
		uc.d.Logger.WarnContext(ctx, "the recovery was not sent", "recovery_id", id.String(), "error", err)
		return domain.Recovery{}, errs.New(domain.ErrMessagingDelivery, "the email provider did not take the message to the contact")
	}
	return recovery, nil
}

// warnAdmins answers how many warnings the email provider took. One that it refuses does not stop the recovery: the
// mailbox of an admin who left is a reason for it.
func (uc *StartRecovery) warnAdmins(ctx context.Context, emails []string, recovery domain.Recovery) int {
	var wait sync.WaitGroup
	var warned atomic.Int64
	for _, email := range emails {
		wait.Go(func() {
			err := uc.d.Mailer.Send(ctx, uc.d.Settings.Invitation.BuildRecoveryWarningEmail(email, recovery.UsableAt))
			if err != nil {
				uc.d.Logger.WarnContext(ctx, "an admin was not warned of the recovery", "recovery_id", recovery.ID.String(), "error", err)
				return
			}
			warned.Add(1)
		})
	}
	wait.Wait()
	return int(warned.Load())
}

type AcceptRecoveryInput struct {
	Client      domain.SignInClient
	Token       string
	NewPassword string
}

type AcceptRecovery struct{ d Deps }

func NewAcceptRecovery(d Deps) *AcceptRecovery { return &AcceptRecovery{d: d} }

// Execute makes the contact the only admin of the tenant, with the password they chose and no second factor yet, which
// the sign-in asks them to register. The access of the admins of before ends and stays off until the new one turns it on,
// so nobody has to guess who still gets in. A password the policy refuses keeps the link for another try.
func (uc *AcceptRecovery) Execute(ctx context.Context, in AcceptRecoveryInput) (err error) {
	ctx, span := startSpan(ctx, "accept_recovery")
	defer func() { endSpan(span, err) }()

	if err = uc.d.checkCodeAttempt(ctx, in.Client); err != nil {
		return err
	}
	link, err := uc.d.Recoveries.FindRecoveryByToken(uc.d.signInScope(ctx), domain.HashSignInKey(in.Token))
	if errs.HasCode(err, errs.NotFound) {
		return errs.New(domain.ErrRecoveryExpired, "")
	}
	if err != nil {
		return err
	}
	actor := domain.Actor{Subject: link.ID.String(), ClientID: domain.ConsoleClientID, Caller: auth.CallerPerson, Channel: domain.ChannelAPI, IP: in.Client.IP}
	details := map[string]any{}
	own, platform := buildRecoveryChange(actor, domain.ActionRecoveryAccepted, link.TenantID, details)
	var former []domain.User
	err = uc.d.finishInBothTrails(uc.d.WithTenant(ctx, link.TenantID), own, platform, nil, func(ctx context.Context) error {
		former, err = uc.accept(ctx, link, actor, in.NewPassword)
		details["admins_disabled"] = len(former)
		return err
	})
	if err != nil {
		return err
	}
	notices := make([]domain.EmailMessage, 0, len(former))
	for _, email := range listEmails(former) {
		notices = append(notices, domain.BuildRecoveryDoneEmail(email))
	}
	uc.d.notify(ctx, notices)
	return nil
}

func (uc *AcceptRecovery) accept(ctx context.Context, link domain.Recovery, actor domain.Actor, password string) ([]domain.User, error) {
	tenant, err := uc.d.Tenants.LockTenant(ctx, link.TenantID)
	if err != nil {
		return nil, err
	}
	if !tenant.IsUsable() {
		return nil, errs.New(domain.ErrTenantUnavailable, "")
	}
	recovery, err := uc.d.Recoveries.FindLastRecovery(ctx)
	if err != nil {
		return nil, err
	}
	now := uc.d.Clock.Now()
	status := recovery.ReadStatus(now)
	if !bytes.Equal(recovery.TokenHash, link.TokenHash) || (status != domain.RecoveryUsable && status != domain.RecoveryWaiting) {
		return nil, errs.New(domain.ErrRecoveryExpired, "")
	}
	if status == domain.RecoveryWaiting {
		return nil, errs.New(domain.ErrRecoveryWaiting, "")
	}
	contact, err := uc.d.Recoveries.FindRecoveryContact(ctx)
	if err != nil {
		return nil, err
	}
	person, err := uc.replacePerson(ctx, recovery, contact.Email, actor, password)
	if err != nil {
		return nil, err
	}
	former, err := uc.disableFormerAdmins(ctx, actor, person)
	if err != nil {
		return nil, err
	}
	if err = uc.d.Recoveries.DeleteRecoveryContact(ctx); err != nil {
		return nil, err
	}
	recovery.AcceptedAt = &now
	return former, uc.d.Recoveries.SaveRecovery(ctx, recovery)
}

// replacePerson creates the admin. A person of the tenant with the address starts over under the same id: the password,
// the second factor and the links to a provider of before are gone.
func (uc *AcceptRecovery) replacePerson(ctx context.Context, recovery domain.Recovery, email string, actor domain.Actor, password string) (domain.User, error) {
	person, known, err := uc.d.findPersonByEmail(ctx, recovery.TenantID, email)
	if err != nil {
		return domain.User{}, err
	}
	if !known {
		person = domain.User{ID: recovery.ID, Username: buildRecoveryUsername(recovery.ID)}
	}
	if err = uc.d.checkNewPassword(ctx, recovery.TenantID, person.Username, password); err != nil {
		return domain.User{}, err
	}
	if err = uc.d.Directory.CheckUserAvailable(ctx, recovery.TenantID, person.Username, email, person.ID); err != nil {
		return domain.User{}, err
	}
	links, err := uc.d.FederatedIdentities.ListFederatedIdentities(ctx, person.ID)
	if err != nil {
		return domain.User{}, err
	}
	for _, link := range links {
		if err = uc.d.FederatedIdentities.DeleteFederatedIdentity(ctx, person.ID, link.ProviderName); err != nil {
			return domain.User{}, err
		}
	}
	if err = uc.d.Directory.DeleteUser(ctx, recovery.TenantID, person.ID); err != nil {
		return domain.User{}, err
	}
	user, err := addUser(ctx, uc.d, domain.NewProfileSet(uc.d.Catalog, nil), recovery.TenantID, person.ID, CreateUserInput{
		Actor: actor, Username: person.Username, DisplayName: person.DisplayName, Email: strings.TrimSpace(email), Password: password,
		Profiles: []string{domain.ProfileTenantAdmin},
	})
	if err == nil {
		err = uc.d.publishPersonName(ctx, user)
	}
	if err != nil {
		return domain.User{}, err
	}
	required, err := uc.d.readSSORequired(ctx, recovery.TenantID)
	if err == nil && required {
		user.BreakGlass = true
		err = uc.d.Directory.SaveUserBreakGlass(ctx, user)
	}
	if err != nil || !known {
		return user, err
	}
	return user, uc.d.recordRevocation(ctx, recovery.TenantID, person.ID.String(), "")
}

// buildRecoveryUsername ends with the random part of the id.
func buildRecoveryUsername(id ids.UUID) string {
	text := id.String()
	return "recovery-" + text[strings.LastIndex(text, "-")+1:]
}

func (uc *AcceptRecovery) disableFormerAdmins(ctx context.Context, actor domain.Actor, person domain.User) ([]domain.User, error) {
	admins, err := uc.d.listTenantAdmins(ctx, person.TenantID)
	if err != nil {
		return nil, err
	}
	former := slices.DeleteFunc(admins, func(u domain.User) bool { return u.ID == person.ID })
	for _, admin := range former {
		if err = uc.d.Directory.DisableUser(ctx, admin); err != nil {
			return nil, err
		}
		if err = uc.d.recordRevocation(ctx, admin.TenantID, admin.ID.String(), ""); err != nil {
			return nil, err
		}
		c := change{
			actor: actor, action: domain.ActionUserDisabled, targetType: domain.TargetUser, targetID: admin.ID.String(),
			details: map[string]any{"reason": "recovery"},
		}
		if err = uc.d.recordAudit(ctx, c, domain.ResultSuccess, ""); err != nil {
			return nil, err
		}
	}
	return former, nil
}
