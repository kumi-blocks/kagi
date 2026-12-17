package bootstrap

import (
	"context"
	"fmt"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const SchemaSuffix = "identity"

// NewPlatformTenant reads the platform tenant and Kagi's schema from single-mode tenancy.
func NewPlatformTenant(cfg tenancy.Config) (tenancy.Tenant, error) {
	if cfg.Mode != tenancy.ModeSingle {
		return tenancy.Tenant{}, fmt.Errorf("TENANCY_MODE=%q: Kagi needs single mode with the platform tenant in TENANCY_TENANT_ID", cfg.Mode)
	}
	resolver, err := tenancy.NewStaticResolver(cfg)
	if err != nil {
		return tenancy.Tenant{}, err
	}
	return resolver.ListTenants()[0], nil
}

// registryResolver resolves the tenant of a request: the platform tenant always, any other one only when Kagi
// provisioned it and the Kanri has it active. Every tenant shares Kagi's schema; RLS keeps them apart.
type registryResolver struct {
	platform tenancy.Tenant
	tenants  domain.TenantRepository
}

func (r registryResolver) Resolve(ctx context.Context, id ids.UUID) (tenancy.Tenant, error) {
	if id == r.platform.ID {
		return r.platform, nil
	}
	tenant, err := r.tenants.GetTenant(tenancy.WithTenant(ctx, r.platform), id)
	if errs.HasCode(err, errs.NotFound) || (err == nil && !tenant.IsUsable()) {
		return tenancy.Tenant{}, errs.Newf(errs.TenantNotResolved, "tenant %s is not provisioned or is suspended", id)
	}
	if err != nil {
		return tenancy.Tenant{}, err
	}
	return tenancy.Tenant{ID: id, Resources: r.platform.Resources}, nil
}
