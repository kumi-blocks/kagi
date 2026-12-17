package eventsapi

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	"github.com/kumi-blocks/libs/kumi-events/go/consumer"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// The Hashira events Kagi follows on hashira.tenant.v1: only the status changes matter to it.
const (
	TenantTopic         = "hashira.tenant.v1"
	tenantSuspendedType = "hashira.tenant.suspended.v1"
	tenantReactivated   = "hashira.tenant.reactivated.v1"
)

type tenantChange struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Version int64  `json:"version"`
}

type statusChanger interface {
	Execute(ctx context.Context, in command.ChangeTenantStatusInput) error
}

// NewTenantLifecycleHandler applies Hashira's suspensions and reactivations; an event Kagi cannot read is
// permanent, a failure in the identity provider is retried.
func NewTenantLifecycleHandler(changeStatus statusChanger, logger *slog.Logger) consumer.Handler {
	return func(ctx context.Context, event cloudevent.Event) error {
		if event.Type != tenantSuspendedType && event.Type != tenantReactivated {
			return nil
		}
		var change tenantChange
		if err := json.Unmarshal(event.Data, &change); err != nil {
			return consumer.MarkPermanent(fmt.Errorf("decode %s: %w", event.Type, err))
		}
		tenantID, err := ids.Parse(change.ID)
		if err != nil {
			return consumer.MarkPermanent(fmt.Errorf("%s: tenant id %q: %w", event.Type, change.ID, err))
		}
		status, ok := domain.ParseStatus(change.Status)
		if !ok {
			return consumer.MarkPermanent(fmt.Errorf("%s: unknown status %q", event.Type, change.Status))
		}
		if err = changeStatus.Execute(ctx, command.ChangeTenantStatusInput{TenantID: tenantID, Status: status, Version: change.Version}); err != nil {
			return err
		}
		logger.InfoContext(ctx, "tenant status applied", "tenant_id", tenantID.String(), "status", string(status), "version", change.Version)
		return nil
	}
}
