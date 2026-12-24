package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	pgstore "github.com/kumi-blocks/libs/kumi-store/go/postgres"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const instrumentationName = "github.com/kumi-blocks/kagi/kagi/identity/adapters/postgres"

var tracer = otel.Tracer(instrumentationName)

type txKey struct{}

// scopedTx is the open transaction and the tenant its row level security lets through.
type scopedTx struct {
	tx       pgx.Tx
	tenantID ids.UUID
}

type Store struct {
	db *pgstore.DB
}

var (
	_ domain.UnitOfWork                  = (*Store)(nil)
	_ domain.TenantRepository            = (*Store)(nil)
	_ domain.AuditRepository             = (*Store)(nil)
	_ domain.EventRecorder               = (*Store)(nil)
	_ domain.ActorNameRepository         = (*Store)(nil)
	_ domain.SigningKeyRepository        = (*Store)(nil)
	_ domain.InitialCredentialRepository = (*Store)(nil)
	_ domain.InvitationRepository        = (*Store)(nil)
	_ domain.OperatorRepository          = (*Store)(nil)
	_ domain.RecoveryRepository          = (*Store)(nil)
)

func NewStore(db *pgstore.DB) *Store {
	return &Store{db: db}
}

// RunInTx joins the transaction of ctx when it has one. When ctx is of another tenant, fn runs in that transaction
// under this other tenant's row level security, so one transaction writes in the trails of two tenants (ADR 41
// section 7).
func (s *Store) RunInTx(ctx context.Context, fn func(ctx context.Context) error) error {
	tenant, err := tenancy.Require(ctx)
	if err != nil {
		return err
	}
	current, ok := ctx.Value(txKey{}).(scopedTx)
	switch {
	case !ok:
		return s.db.InTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			return fn(context.WithValue(ctx, txKey{}, scopedTx{tx: tx, tenantID: tenant.ID}))
		})
	case current.tenantID == tenant.ID:
		return fn(ctx)
	default:
		return runAsTenant(ctx, current, tenant.ID, fn)
	}
}

func runAsTenant(ctx context.Context, current scopedTx, tenantID ids.UUID, fn func(ctx context.Context) error) error {
	if err := setTenant(ctx, current.tx, tenantID); err != nil {
		return err
	}
	err := fn(context.WithValue(ctx, txKey{}, scopedTx{tx: current.tx, tenantID: tenantID}))
	return errors.Join(err, setTenant(ctx, current.tx, current.tenantID))
}

func setTenant(ctx context.Context, tx pgx.Tx, tenantID ids.UUID) error {
	if _, err := tx.Exec(ctx, "SELECT set_config('kumi.tenant_id', $1, true)", tenantID.String()); err != nil {
		return fmt.Errorf("identity: set tenant scope: %w", err)
	}
	return nil
}

func (s *Store) runOperation(ctx context.Context, operation string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	ctx, span := tracer.Start(ctx, "postgres."+operation, trace.WithSpanKind(trace.SpanKindClient))
	defer span.End()
	err := s.runWithTx(ctx, fn)
	if err != nil {
		if _, isDomain := errs.As(err); isDomain {
			span.AddEvent(err.Error())
		} else {
			span.RecordError(err)
			span.SetStatus(codes.Error, operation)
		}
	}
	return err
}

func (s *Store) runWithTx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if current, ok := ctx.Value(txKey{}).(scopedTx); ok {
		return fn(ctx, current.tx)
	}
	return s.db.InTx(ctx, fn, pgstore.WithReadOnly())
}
