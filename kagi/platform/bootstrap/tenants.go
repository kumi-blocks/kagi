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
// provisioned it and Hashira has not suspended it. Every tenant shares Kagi's schema; RLS keeps them apart.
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

// platformResolver resolves every event to the platform tenant: Hashira tags its events with the platform tenant,
// and the use cases bind the managed tenant themselves.
type platformResolver struct {
	platform tenancy.Tenant
}

func (r platformResolver) Resolve(context.Context, ids.UUID) (tenancy.Tenant, error) {
	return r.platform, nil
}

// stateDeduper runs every delivery: status changes are guarded by the Hashira version, so no inbox table is needed.
type stateDeduper struct{}

func (stateDeduper) ProcessOnce(ctx context.Context, _ string, _ ids.UUID, effect func(context.Context) error) (bool, error) {
	return false, effect(ctx)
}
