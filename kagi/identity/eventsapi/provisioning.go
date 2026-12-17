package eventsapi

import (
	"context"
	"errors"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	tenantsrest "github.com/kumi-blocks/libs/kumi-hashira-client/go/tenants/v1/rest"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/provisioning"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
)

type tenantProvisioner interface {
	Execute(ctx context.Context, tenantID ids.UUID) ([]string, error)
}

// Provisioner answers Hashira's provisioning requests for the kagi block through kumi-tenancy's worker, which
// replies on hashira.provisioning.replies.v1 keyed by the tenant. The placement is ignored: Kagi keeps every tenant
// in its own schema and the tenant's identities in the identity provider.
type Provisioner struct {
	provision tenantProvisioner
}

var _ provisioning.Provisioner = (*Provisioner)(nil)

func NewProvisioner(provision tenantProvisioner) *Provisioner {
	return &Provisioner{provision: provision}
}

func (p *Provisioner) Provision(ctx context.Context, tenant tenancy.Tenant, _ tenantsrest.BlockPlacement) ([]provisioning.Step, error) {
	done, err := p.provision.Execute(ctx, tenant.ID)
	steps := make([]provisioning.Step, 0, len(done))
	for _, s := range done {
		steps = append(steps, provisioning.Step(s))
	}
	var stepErr *command.StepError
	if errors.As(err, &stepErr) {
		return steps, &provisioning.StepError{Step: provisioning.Step(stepErr.Step), Err: stepErr.Err}
	}
	return steps, err
}
