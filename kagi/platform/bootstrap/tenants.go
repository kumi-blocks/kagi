package bootstrap

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const SchemaSuffix = "identity"

// registryResolver resolves the tenant of a request: the platform tenant always, any other one only when Kagi
// provisioned it and the Kanri has it active. Every tenant shares Kagi's schema; RLS keeps them apart.
type registryResolver struct {
	platform ids.UUID
	tenants  domain.TenantRepository
}

func (r registryResolver) Resolve(ctx context.Context, id ids.UUID) (tenancy.Tenant, error) {
	if id == r.platform {
		return tenancy.Tenant{ID: id}, nil
	}
	tenant, err := r.tenants.GetTenant(tenancy.WithTenant(ctx, tenancy.Tenant{ID: r.platform}), id)
	if errs.HasCode(err, errs.NotFound) || (err == nil && !tenant.IsUsable()) {
		return tenancy.Tenant{}, errs.Newf(errs.TenantNotResolved, "tenant %s is not provisioned or is suspended", id)
	}
	if err != nil {
		return tenancy.Tenant{}, err
	}
	return tenancy.Tenant{ID: id}, nil
}
