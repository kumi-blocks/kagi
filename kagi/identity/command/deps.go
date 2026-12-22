package command

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/clock"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

var identityTracer = otel.Tracer("github.com/kumi-blocks/kagi/kagi/identity/command")

// Settings are the login policy and the platform facts the use cases apply.
type Settings struct {
	PlatformTenantID    ids.UUID
	MinPasswordLength   int
	Lockout             domain.Lockout
	ConsoleRedirectURIs []string
	// ConsoleJWKSURI holds the keys the console signs its private_key_jwt with; empty keeps the console's secret.
	ConsoleJWKSURI string
	// PlatformAdminSecret is the client secret of the platform tenant's admin app, from the environment.
	PlatformAdminSecret string
	// Services are the services of Kumi of this installation: the address of the public keys of each one, by name (ADR 42
	// section 3). Without the Kanri there, nobody applies the state of tenants.
	Services map[string]string
	// Installation says whether other tenants exist, which the platform helps to recover (ADR 42 section 5).
	Installation auth.Installation
	// TemporaryPasswordTTL is how long a temporary password Kagi issues signs in before its first change.
	TemporaryPasswordTTL time.Duration
	// SignIn are the times and limits of the console's sign-in (ADR 30).
	SignIn domain.SignInLimits
	// PasswordReset are the console's reset links (ADR 30 phase B).
	PasswordReset domain.PasswordResetSettings
	// Invitation is the invitation of a customer tenant's first admin (ADR 42 section 5).
	Invitation domain.InvitationSettings
	// SecondOperatorOff lets whoever asks for a confirmation be who gives it, for an installation of one person.
	SecondOperatorOff bool
	// MaxProfiles is how many profiles of its own a tenant may have (ADR 32 point 4).
	MaxProfiles int
	// ProviderRedirectURI is where the identity providers send the person back, which the admin registers there.
	ProviderRedirectURI string
	// PublicEmailDomains are the domains no tenant claims; nil means domain.DefaultPublicEmailDomains.
	PublicEmailDomains []string
	// DomainRecheckAfter is how long a verified domain goes before the worker reads its TXT record again.
	DomainRecheckAfter time.Duration
	// TenantPurgeAfter is how long a closed tenant keeps its files before Kagi purges them (ADR 33, answer 2).
	TenantPurgeAfter time.Duration
}

// Deps are the ports shared by the use cases.
type Deps struct {
	UoW                domain.UnitOfWork
	Tenants            domain.TenantRepository
	Audit              domain.AuditRepository
	Events             domain.EventRecorder
	InitialCredentials domain.InitialCredentialRepository
	Invitations        domain.InvitationRepository
	Operators          domain.OperatorRepository
	Recoveries         domain.RecoveryRepository
	Directory          domain.Directory
	Discovery          domain.IssuerDiscovery
	SignIn             domain.SignInAuthority
	SignIns            domain.SignInRepository
	Mailer             domain.Mailer
	Catalog            *domain.Catalog
	IDs                *ids.Generator
	Clock              clock.Clock
	Settings           Settings
	Logger             *slog.Logger
	// GenerateSecret makes app client secrets; nil means 32 random bytes.
	GenerateSecret func() (string, error)
	// Logos is nil without KAGI_BRANDING_BUCKET: the logo upload is off (ADR 33).
	Logos domain.LogoStore
	// Domains and DNS are the tenants' claimed email domains and the resolver that proves them (ADR 34 point 6).
	Domains domain.DomainRepository
	DNS     domain.DNSResolver
	// SSO and FederatedIdentities are the console's sign-in through the tenant's provider and its links (ADR 34).
	SSO                 domain.SSOAuthority
	FederatedIdentities domain.FederatedIdentityRepository
}

// change is one management action of the audit log.
type change struct {
	actor      domain.Actor
	action     string
	targetType domain.TargetType
	targetID   string
	details    map[string]any
}

func startSpan(ctx context.Context, useCase string) (context.Context, trace.Span) {
	return identityTracer.Start(ctx, "command."+useCase)
}

func endSpan(span trace.Span, err error) {
	if err != nil {
		if _, isDomain := errs.As(err); isDomain {
			span.AddEvent(err.Error())
		} else {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
	}
	span.End()
}

// WithTenant answers ctx bound to the tenant, as the database and the outbox need.
func (d Deps) WithTenant(ctx context.Context, tenantID ids.UUID) context.Context {
	return tenancy.WithTenant(ctx, tenancy.Tenant{ID: tenantID})
}

// IsPlatform says the tenant is the one that operates the installation. It tells tenants apart, never callers: who may
// call a route is in the scopes (ADR 42).
func (s Settings) IsPlatform(tenantID ids.UUID) bool { return tenantID == s.PlatformTenantID }

// HasRecovery says the platform can start the recovery of the tenant: a customer of the SaaS. The platform tenant, and a
// BYOC with it, is recovered by the installation's configuration.
func (s Settings) HasRecovery(tenantID ids.UUID) bool {
	return s.Installation == auth.InstallationSaaS && !s.IsPlatform(tenantID)
}

func (d Deps) isPlatform(tenantID ids.UUID) bool { return d.Settings.IsPlatform(tenantID) }

func (d Deps) isOperatorAct(actor domain.Actor, tenantID ids.UUID) bool {
	return d.isPlatform(actor.TenantID) && !d.isPlatform(tenantID)
}

// checkGrant refuses to give the holder a scope it may not have, or one the actor does not hold (ADR 26, ADR 42 rules 7
// and 8). scopes are all the holder will have and added the ones it did not have; a worker or an event acts for Kagi and
// holds every scope.
func (d Deps) checkGrant(ctx context.Context, tenantID ids.UUID, actor domain.Actor, holder domain.Holder, scopes, added []string) error {
	if err := d.Catalog.CheckGrantable(scopes, holder); err != nil {
		return err
	}
	return d.checkHeld(ctx, tenantID, actor, added)
}

// checkHeld refuses a caller of the API that lacks one of the scopes.
func (d Deps) checkHeld(ctx context.Context, tenantID ids.UUID, actor domain.Actor, scopes []string) error {
	if len(scopes) == 0 || actor.Channel != domain.ChannelAPI {
		return nil
	}
	held, err := d.readHeldScopes(ctx, tenantID, actor)
	if err != nil {
		return err
	}
	return d.Catalog.CheckHeld(scopes, held)
}

// checkOutranks refuses to change how a person signs in to a caller that lacks one of their scopes (ADR 42 rule 9).
func (d Deps) checkOutranks(ctx context.Context, actor domain.Actor, user domain.User) error {
	return d.checkHeld(ctx, user.TenantID, actor, user.EffectiveScopes)
}

// checkSignInChange lets only a person who holds every scope of the tenant-admin change how the whole tenant signs in
// (ADR 42 rule 10).
func (d Deps) checkSignInChange(ctx context.Context, tenantID ids.UUID, actor domain.Actor) error {
	if actor.Channel == domain.ChannelAPI && !actor.Caller.IsPerson() {
		return errs.New(errs.InsufficientScope, "only a person changes how the tenant signs in")
	}
	admin, _ := d.Catalog.FindProfile(domain.ProfileTenantAdmin)
	return d.checkHeld(ctx, tenantID, actor, admin.Scopes)
}

// loadProfiles answers the profiles the tenant can give: the catalog's and its own.
func (d Deps) loadProfiles(ctx context.Context, tenantID ids.UUID) (domain.ProfileSet, error) {
	custom, err := d.Directory.ListProfiles(ctx, tenantID)
	if err != nil {
		return domain.ProfileSet{}, err
	}
	return domain.NewProfileSet(d.Catalog, custom), nil
}

// readHeldScopes answers what the actor holds in the identity provider, not what its token carries: a token sent to
// Kagi has only Kagi's scopes. What its kind may not hold any more does not count, and a caller Kagi no longer finds
// holds nothing.
func (d Deps) readHeldScopes(ctx context.Context, tenantID ids.UUID, actor domain.Actor) ([]string, error) {
	platform := d.isPlatform(tenantID)
	if !actor.Caller.IsPerson() {
		appID, ok := strings.CutPrefix(actor.ClientID, tenantID.String()+".")
		if !ok {
			return nil, nil
		}
		app, err := d.Directory.FindApp(ctx, tenantID, appID)
		if errs.HasCode(err, errs.NotFound) {
			return nil, nil
		}
		return d.Catalog.KeepHeldBy(app.Scopes, domain.BuildAppHolder(platform)), err
	}
	userID, err := ids.Parse(actor.Subject)
	if err != nil {
		return nil, nil
	}
	user, err := d.Directory.FindUser(ctx, tenantID, userID)
	if errs.HasCode(err, errs.NotFound) {
		return nil, nil
	}
	return d.Catalog.KeepHeldBy(user.EffectiveScopes, domain.BuildPersonHolder(platform)), err
}

func readTenantID(ctx context.Context) (ids.UUID, error) {
	t, err := tenancy.Require(ctx)
	if err != nil {
		return ids.Nil, err
	}
	return t.ID, nil
}

// finish writes the audit entry of the change, with the effect, in one transaction; when the change failed it
// still records the failure, best effort, and answers the original error.
func (d Deps) finish(ctx context.Context, c change, err error, effect func(ctx context.Context) error) error {
	if err != nil {
		d.recordFailure(ctx, c, err)
		return err
	}
	return d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		if effect != nil {
			if err := effect(ctx); err != nil {
				return err
			}
		}
		return d.recordAudit(ctx, c, domain.ResultSuccess, "")
	})
}

func (d Deps) recordFailure(ctx context.Context, c change, cause error) {
	err := d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		return d.recordAudit(ctx, c, domain.ResultFailure, readErrorCode(cause))
	})
	if err != nil {
		d.Logger.WarnContext(ctx, "audit of failed change not recorded", "action", c.action, "error", err)
	}
}

func readErrorCode(cause error) string {
	if e, ok := errs.As(cause); ok {
		return string(e.Code())
	}
	return string(errs.Internal.Code)
}

// finishInBothTrails is finish for a platform operation on a customer tenant, the tenant of ctx: own goes to that
// tenant's trail and platform to the platform's, in one transaction with the effect (ADR 41 section 7). A failure,
// the effect's included, also goes to both.
func (d Deps) finishInBothTrails(ctx context.Context, own, platform change, err error, effect func(ctx context.Context) error) error {
	if err == nil {
		err = d.UoW.RunInTx(ctx, func(ctx context.Context) error {
			if effect != nil {
				if err := effect(ctx); err != nil {
					return err
				}
			}
			return d.recordInBothTrails(ctx, own, platform, domain.ResultSuccess, "")
		})
	}
	if err == nil {
		return nil
	}
	auditErr := d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		return d.recordInBothTrails(ctx, own, platform, domain.ResultFailure, readErrorCode(err))
	})
	if auditErr != nil {
		d.Logger.WarnContext(ctx, "audit of failed change not recorded", "action", own.action, "error", auditErr)
	}
	return err
}

func (d Deps) recordInBothTrails(ctx context.Context, own, platform change, result domain.Result, code string) error {
	if err := d.recordAudit(ctx, own, result, code); err != nil {
		return err
	}
	return d.UoW.RunInTx(d.WithTenant(ctx, d.Settings.PlatformTenantID), func(ctx context.Context) error {
		return d.recordAudit(ctx, platform, result, code)
	})
}

func (d Deps) recordAudit(ctx context.Context, c change, result domain.Result, code string) error {
	tenantID, err := readTenantID(ctx)
	if err != nil {
		return err
	}
	id, err := d.IDs.NewV7()
	if err != nil {
		return err
	}
	return d.Audit.RecordAudit(ctx, domain.AuditEntry{
		ID:         id,
		TenantID:   tenantID,
		Actor:      c.actor,
		Action:     c.action,
		TargetType: c.targetType,
		TargetID:   c.targetID,
		Result:     result,
		ErrorCode:  code,
		Details:    c.details,
		ByOperator: d.isOperatorAct(c.actor, tenantID),
		CreatedAt:  d.Clock.Now(),
	})
}

// recordRevocation rounds not_before up to the next second: iat has whole seconds, so a token issued in the same
// second as the change is revoked too.
func (d Deps) recordRevocation(ctx context.Context, tenantID ids.UUID, subject, clientID string) error {
	notBefore := d.Clock.Now().Truncate(time.Second).Add(time.Second)
	return d.Events.RecordRevocation(ctx, domain.Revocation{TenantID: tenantID, Subject: subject, ClientID: clientID, NotBefore: notBefore})
}

func (d Deps) generateSecret() (string, error) {
	if d.GenerateSecret != nil {
		return d.GenerateSecret()
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
