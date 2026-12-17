package eventsapi_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"testing"

	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	tenantsrest "github.com/kumi-blocks/libs/kumi-hashira-client/go/tenants/v1/rest"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/provisioning"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/eventsapi"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func isPermanent(err error) bool {
	return err != nil && fmt.Sprintf("%T", err) == "consumer.permanentError"
}

func TestTenantLifecycleHandler(t *testing.T) {
	env := identitytest.NewEnv()
	if _, err := command.NewProvisionTenant(env.Deps).Execute(context.Background(), identitytest.TenantID); err != nil {
		t.Fatal(err)
	}
	handle := eventsapi.NewTenantLifecycleHandler(command.NewChangeTenantStatus(env.Deps), slog.New(slog.DiscardHandler))
	tid := identitytest.TenantID.String()
	event := func(kind, data string) cloudevent.Event { return cloudevent.Event{Type: kind, Data: []byte(data)} }

	if err := handle(context.Background(), event("hashira.tenant.created.v1", `garbage`)); err != nil {
		t.Fatalf("other events are ignored: %v", err)
	}
	for _, data := range []string{`garbage`, `{"id":"x","status":"suspended","version":1}`, `{"id":"` + tid + `","status":"gone","version":1}`} {
		if err := handle(context.Background(), event("hashira.tenant.suspended.v1", data)); !isPermanent(err) {
			t.Fatalf("%s: want a permanent error, got %v", data, err)
		}
	}
	if err := handle(context.Background(), event("hashira.tenant.suspended.v1", `{"id":"`+tid+`","status":"suspended","version":2}`)); err != nil {
		t.Fatal(err)
	}
	if env.Store.Tenants[identitytest.TenantID].Status != domain.StatusSuspended {
		t.Fatal("not suspended")
	}

	env.Casdoor.Fail("UpdateApp", errors.New("casdoor down"))
	err := handle(context.Background(), event("hashira.tenant.reactivated.v1", `{"id":"`+tid+`","status":"active","version":3}`))
	if err == nil || isPermanent(err) {
		t.Fatalf("an identity provider failure is retried: %v", err)
	}
	if err = handle(context.Background(), event("hashira.tenant.reactivated.v1", `{"id":"`+tid+`","status":"active","version":3}`)); err != nil {
		t.Fatal(err)
	}
	if env.Store.Tenants[identitytest.TenantID].Status != domain.StatusActive {
		t.Fatal("not reactivated")
	}
}

func TestProvisionerReportsSteps(t *testing.T) {
	env := identitytest.NewEnv()
	p := eventsapi.NewProvisioner(command.NewProvisionTenant(env.Deps))
	tenant := tenancy.Tenant{ID: identitytest.TenantID}

	env.Casdoor.Fail("AddApp", errors.New("casdoor down"))
	steps, err := p.Provision(context.Background(), tenant, tenantsrest.BlockPlacement{})
	var stepErr *provisioning.StepError
	if !errors.As(err, &stepErr) || stepErr.Step != provisioning.Step(command.StepKeys) || !slices.Equal(steps, []provisioning.Step{provisioning.Step(command.StepSchema)}) {
		t.Fatalf("steps = %v, err = %v", steps, err)
	}
	steps, err = p.Provision(context.Background(), tenant, tenantsrest.BlockPlacement{})
	if err != nil || len(steps) != 2 {
		t.Fatalf("steps = %v, err = %v", steps, err)
	}
}
