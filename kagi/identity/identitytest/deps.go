package identitytest

import (
	"context"
	"log/slog"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/clock"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog"
	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const Schema = "kagi"

var (
	PlatformID = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x01}
	TenantID   = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x02}
	Start      = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
)

// Env is a set of use-case dependencies over the fakes.
type Env struct {
	Deps    command.Deps
	Casdoor *Casdoor
	Store   *Store
	Clock   *clock.Fake
}

func NewEnv() Env {
	scopes, err := catalog.Load()
	if err != nil {
		panic(err)
	}
	c, s, clk := NewCasdoor(), NewStore(), clock.NewFake(Start)
	return Env{
		Casdoor: c, Store: s, Clock: clk,
		Deps: command.Deps{
			UoW: s, Tenants: s, Audit: s, Events: s, Casdoor: c, Catalog: scopes,
			IDs: ids.NewGenerator(clk), Clock: clk, Logger: slog.New(slog.DiscardHandler),
			GenerateSecret: func() (string, error) { return "secret", nil },
			Settings: command.Settings{
				PlatformTenantID: PlatformID, TenantSchema: Schema, MinPasswordLength: 12,
				Lockout:             domain.Lockout{MaxFailedSignins: 5, Duration: 15 * time.Minute},
				ConsoleRedirectURIs: []string{"https://console.kumi.test/callback"},
			},
		},
	}
}

// WithTenant binds ctx to a tenant as the HTTP middleware does.
func WithTenant(ctx context.Context, tenantID ids.UUID) context.Context {
	return tenancy.WithTenant(ctx, tenancy.Tenant{ID: tenantID, Resources: tenancy.Resources{Schema: Schema}})
}
