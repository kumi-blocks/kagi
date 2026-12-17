package command

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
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
	TenantSchema        string
	MinPasswordLength   int
	Lockout             domain.Lockout
	ConsoleRedirectURIs []string
	// PlatformAdminSecret is the client secret of the platform tenant's admin app, from the environment: the
	// credential that creates the admin apps of the other tenants.
	PlatformAdminSecret string
}

// Deps are the ports shared by the use cases.
type Deps struct {
	UoW      domain.UnitOfWork
	Tenants  domain.TenantRepository
	Audit    domain.AuditRepository
	Events   domain.EventRecorder
	Casdoor  domain.CasdoorAdmin
	Catalog  *domain.Catalog
	IDs      *ids.Generator
	Clock    clock.Clock
	Settings Settings
	Logger   *slog.Logger
	// GenerateSecret makes app client secrets; nil means 32 random bytes.
	GenerateSecret func() (string, error)
}

// change is one management action of the audit log.
type change struct {
	actor      domain.Actor
	action     string
	targetType domain.TargetType
	targetID   string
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
	return tenancy.WithTenant(ctx, tenancy.Tenant{ID: tenantID, Resources: tenancy.Resources{Schema: d.Settings.TenantSchema}})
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
	code := errs.Internal.Code
	if e, ok := errs.As(cause); ok {
		code = e.Code()
	}
	err := d.UoW.RunInTx(ctx, func(ctx context.Context) error {
		return d.recordAudit(ctx, c, domain.ResultFailure, string(code))
	})
	if err != nil {
		d.Logger.WarnContext(ctx, "audit of failed change not recorded", "action", c.action, "error", err)
	}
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
