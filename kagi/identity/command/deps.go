package command

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"strings"
	"time"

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
	// PlatformAdminSecret is the client secret of the platform tenant's admin app, from the environment: the
	// credential that creates the admin apps of the other tenants.
	PlatformAdminSecret string
	// KanriSecret is the client secret of the Kanri's own app in the platform tenant, the only caller that applies the
	// state of tenants. Empty is an installation without the Kanri: no app, and every caller is refused.
	KanriSecret string
	// TemporaryPasswordTTL is how long a temporary password Kagi issues signs in before its first change.
	TemporaryPasswordTTL time.Duration
	// SignIn are the times and limits of the console's sign-in (ADR 30).
	SignIn domain.SignInLimits
	// PasswordReset are the console's reset links (ADR 30 phase B).
	PasswordReset domain.PasswordResetSettings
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
	Directory          domain.Directory
	Discovery          domain.IssuerDiscovery
	SignIn             domain.SignInAuthority
	SignIns            domain.SignInRepository
	Mailer             domain.PasswordResetMailer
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

func (d Deps) isPlatform(tenantID ids.UUID) bool { return tenantID == d.Settings.PlatformTenantID }

// isKanri reads the token's client: the Kanri's app is the only one with this id, and the platform's admin app and people
// hold the same scope.
func (d Deps) isKanri(actor domain.Actor) bool {
	app := domain.App{TenantID: d.Settings.PlatformTenantID, AppID: domain.KanriAppID}
	return d.Settings.KanriSecret != "" && actor.ClientID == app.ClientID() && actor.Subject == actor.ClientID
}

func (d Deps) isOperatorAct(actor domain.Actor, tenantID ids.UUID) bool {
	return d.isPlatform(actor.TenantID) && !d.isPlatform(tenantID)
}

// checkGrant refuses to grant, in the tenant, a platform-only scope outside the platform tenant or a scope the actor
// does not hold (ADR 26). added are the scopes the change gives that the target did not have; a worker or an event
// acts for Kagi and holds every scope.
func (d Deps) checkGrant(ctx context.Context, tenantID ids.UUID, actor domain.Actor, added []string) error {
	if err := d.Catalog.CheckGrantable(added, d.isPlatform(tenantID)); err != nil || len(added) == 0 || actor.Channel != domain.ChannelAPI {
		return err
	}
	held, err := d.readHeldScopes(ctx, tenantID, actor)
	if err != nil {
		return err
	}
	return d.Catalog.CheckHeld(added, held)
}

// loadProfiles answers the profiles the tenant can give: the catalog's and its own.
func (d Deps) loadProfiles(ctx context.Context, tenantID ids.UUID) (domain.ProfileSet, error) {
	custom, err := d.Directory.ListProfiles(ctx, tenantID)
	if err != nil {
		return domain.ProfileSet{}, err
	}
	return domain.NewProfileSet(d.Catalog, custom), nil
}

// checkStepUp refuses a person's call that needs the second factor when its token does not prove one and the tenant
// requires it (ADR 32 section 2.3). An app has no second factor, and a worker or an event acts for Kagi.
func (d Deps) checkStepUp(ctx context.Context, tenantID ids.UUID, actor domain.Actor) error {
	if actor.Channel != domain.ChannelAPI || actor.Subject == actor.ClientID || actor.MFA {
		return nil
	}
	policy, err := d.Directory.FindMFAPolicy(ctx, tenantID)
	if err != nil && !errs.HasCode(err, errs.NotFound) {
		return err
	}
	if policy == domain.MFAPolicyOptional {
		return nil
	}
	return errs.New(domain.ErrMFARequired, "the call needs a token that proves the second factor (amr mfa)")
}

// readHeldScopes answers what the actor holds in the identity provider, not what its token carries: a token sent to
// Kagi has only Kagi's scopes. An app's subject is its client id (ADR 25); a caller Kagi no longer finds holds nothing.
func (d Deps) readHeldScopes(ctx context.Context, tenantID ids.UUID, actor domain.Actor) ([]string, error) {
	if actor.Subject == actor.ClientID {
		appID, ok := strings.CutPrefix(actor.ClientID, tenantID.String()+".")
		if !ok {
			return nil, nil
		}
		app, err := d.Directory.FindApp(ctx, tenantID, appID)
		if errs.HasCode(err, errs.NotFound) {
			return nil, nil
		}
		return app.Scopes, err
	}
	userID, err := ids.Parse(actor.Subject)
	if err != nil {
		return nil, nil
	}
	user, err := d.Directory.FindUser(ctx, tenantID, userID)
	if errs.HasCode(err, errs.NotFound) {
		return nil, nil
	}
	return user.EffectiveScopes, err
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

// finishOnTenant audits in both trails what an operator creates or changes inside a customer tenant (ADR 29 point B);
// the platform's entry targets the tenant.
func (d Deps) finishOnTenant(target context.Context, tenantID ids.UUID, c change, err error, effect func(ctx context.Context) error) error {
	platform := c
	platform.targetType, platform.targetID = domain.TargetTenant, tenantID.String()
	return d.finishInBothTrails(target, c, platform, err, effect)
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
