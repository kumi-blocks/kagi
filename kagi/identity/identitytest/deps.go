package identitytest

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/clock"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/catalog"
	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

var (
	PlatformID = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x01}
	TenantID   = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x02}
	// KanriClientID is the client of the Kanri's app, the only one that applies the state of tenants.
	KanriClientID = PlatformID.String() + "." + domain.ServiceKanri
	Start         = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
)

// Env is a set of use-case dependencies over the fakes.
type Env struct {
	Deps      command.Deps
	Directory *Directory
	Store     *Store
	Clock     *clock.Fake
	SignIn    *SignIn
	SignIns   *SignIns
	Discovery *Discovery
	DNS       *DNS
	Mailer    *Mailer
	SSO       *SSO
	Links     *FederatedIdentities
}

func NewEnv() Env {
	scopes, err := catalog.Load()
	if err != nil {
		panic(err)
	}
	c, s, clk, signIn, signIns, discovery, dns := NewDirectory(), NewStore(), clock.NewFake(Start), NewSignIn(), NewSignIns(), NewDiscovery(), NewDNS()
	mailer, sso, links := &Mailer{}, NewSSO(), &FederatedIdentities{}
	return Env{
		Directory: c, Store: s, Clock: clk, SignIn: signIn, SignIns: signIns, Discovery: discovery, DNS: dns, Mailer: mailer, SSO: sso, Links: links,
		Deps: command.Deps{
			UoW: s, Tenants: s, Audit: s, Events: s, ActorNames: s, InitialCredentials: s, Invitations: s, Operators: s, Recoveries: s, Directory: c, Discovery: discovery, Catalog: scopes,
			SignIn: signIn, SignIns: signIns, Domains: s, DNS: dns, Mailer: mailer, SSO: sso, FederatedIdentities: links,
			IDs: ids.NewGenerator(clk), Clock: clk, Logger: slog.New(slog.DiscardHandler),
			GenerateSecret: func() (string, error) { return "secret", nil },
			Settings: command.Settings{
				PlatformTenantID: PlatformID, MinPasswordLength: 12, MaxProfiles: 50, SecondOperatorOff: true,
				Installation:         auth.InstallationSaaS,
				Services:             map[string]string{domain.ServiceKanri: "https://kanri.kumi.test/.well-known/jwks.json"},
				Lockout:              domain.Lockout{MaxFailedSignins: 5, Duration: 15 * time.Minute},
				ConsoleRedirectURIs:  []string{"https://console.kumi.test/callback"},
				TemporaryPasswordTTL: 72 * time.Hour,
				DomainRecheckAfter:   24 * time.Hour,
				TenantPurgeAfter:     90 * 24 * time.Hour,
				SignIn: domain.SignInLimits{
					FlowTTL: 5 * time.Minute, CodeTTL: time.Minute, IPAttempts: 20, IPWindow: 5 * time.Minute, EmailFailures: 5,
					EmailWindow: 15 * time.Minute, FlowMFAAttempts: 5, DiscoverAttempts: 30, DiscoverWindow: time.Minute,
				},
				Invitation: domain.InvitationSettings{TTL: 72 * time.Hour, ConsoleURL: "https://console.kumi.test"},
				PasswordReset: domain.PasswordResetSettings{
					TTL: 30 * time.Minute, EmailRequests: 3, EmailWindow: time.Hour, ConsoleURL: "https://console.kumi.test",
				},
			},
		},
	}
}

// KuraJWKS is where the Kura of these tests has its keys.
const KuraJWKS = "https://kura.kumi.test/.well-known/jwks.json"

// ConnectKura puts the Kura in the installation and lets a connection give it scopes of the catalog, these and no other.
func (e *Env) ConnectKura(scopes ...string) {
	const kura = "service:" + domain.ServiceKura
	services := maps.Clone(e.Deps.Settings.Services)
	services[domain.ServiceKura] = KuraJWKS
	e.Deps.Settings.Services = services
	modules := e.Deps.Catalog.ListModules(true)
	for i := range modules {
		modules[i].Scopes = e.Deps.Catalog.ListModuleScopes(modules[i].Name)
		for j, s := range modules[i].Scopes {
			callers := slices.DeleteFunc(slices.Clone(s.Callers), func(caller auth.Caller) bool { return caller == kura })
			if slices.Contains(scopes, s.Name) {
				callers = append(callers, kura)
			}
			modules[i].Scopes[j].Callers = callers
		}
	}
	connected, err := domain.NewCatalog(modules, e.Deps.Catalog.ListProfiles(true))
	if err != nil {
		panic(err)
	}
	e.Deps.Catalog = connected
}

// WithTenant binds ctx to a tenant as the HTTP middleware does.
func WithTenant(ctx context.Context, tenantID ids.UUID) context.Context {
	return tenancy.WithTenant(ctx, tenancy.Tenant{ID: tenantID})
}
