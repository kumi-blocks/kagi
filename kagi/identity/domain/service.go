package domain

import (
	"slices"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// Service is a service of Kumi that calls another one as itself (ADR 42 section 3). Its name is the id of its app in the
// platform tenant and the <name> of its kumi_caller, service:<name>.
type Service struct {
	Name        string
	DisplayName string
}

// ServiceKanri applies the state of tenants.
const ServiceKanri = "kanri"

var services = []Service{{Name: ServiceKanri, DisplayName: "Kanri"}}

// ListServices answers every service a contract may name in its callers and an installation may configure.
func ListServices() []Service { return slices.Clone(services) }

func IsKnownService(name string) bool {
	return slices.ContainsFunc(services, func(s Service) bool { return s.Name == name })
}

// ServiceTrust is how Kagi recognizes a service: the address of its public keys, its secret or, while it moves from the
// secret to the keys, both.
type ServiceTrust struct {
	JWKSURI string
	Secret  string
}

// BuildServiceApp answers the app of the service in the platform tenant, without its secret.
func BuildServiceApp(platformID ids.UUID, service Service, trust ServiceTrust, scopes []string) App {
	return App{
		TenantID: platformID, AppID: service.Name, Kind: AppKindService, DisplayName: service.DisplayName, Scopes: NormalizeScopes(scopes),
		Enabled: true, ClientJWKSURI: trust.JWKSURI, TakesSecret: trust.Secret != "",
	}
}

// IsSameService says the app already is what BuildServiceApp answered.
func (a App) IsSameService(next App) bool {
	return a.Kind == next.Kind && a.DisplayName == next.DisplayName && a.Enabled == next.Enabled && a.ClientJWKSURI == next.ClientJWKSURI &&
		a.TakesSecret == next.TakesSecret && slices.Equal(a.Scopes, next.Scopes)
}
