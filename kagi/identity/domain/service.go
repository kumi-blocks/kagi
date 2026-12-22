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

// BuildServiceApp answers the app of the service in the platform tenant, which proves itself by the keys at jwksURI.
func BuildServiceApp(platformID ids.UUID, service Service, jwksURI string, scopes []string) App {
	return App{
		TenantID: platformID, AppID: service.Name, Kind: AppKindService, DisplayName: service.DisplayName, Scopes: NormalizeScopes(scopes),
		Enabled: true, ClientJWKSURI: jwksURI,
	}
}

// IsSameService says the app already is what BuildServiceApp answered.
func (a App) IsSameService(next App) bool {
	return a.Kind == next.Kind && a.DisplayName == next.DisplayName && a.Enabled == next.Enabled && a.ClientJWKSURI == next.ClientJWKSURI &&
		slices.Equal(a.Scopes, next.Scopes)
}
