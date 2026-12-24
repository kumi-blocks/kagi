package domain

import (
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

// Service is a service of Kumi that calls another one as itself (ADR 42 section 3). Its name is the id of its app in the
// platform tenant and the <name> of its kumi_caller, service:<name>.
type Service struct {
	Name        string
	DisplayName string
}

const (
	// ServiceKanri applies the state of tenants.
	ServiceKanri = "kanri"
	// ServiceKura asks Mamori for decisions, only through the connection each tenant creates (ADR 43 section 7).
	ServiceKura = "kura"
)

var services = []Service{{Name: ServiceKanri, DisplayName: "Kanri"}, {Name: ServiceKura, DisplayName: "Kura"}}

// ListServices answers every service a contract may name in its callers and an installation may configure.
func ListServices() []Service { return slices.Clone(services) }

func FindService(name string) (Service, bool) {
	i := slices.IndexFunc(services, func(s Service) bool { return s.Name == name })
	if i < 0 {
		return Service{}, false
	}
	return services[i], true
}

func IsKnownService(name string) bool {
	_, ok := FindService(name)
	return ok
}

// BuildServiceApp answers the app of the service in the platform tenant, which proves itself by the keys at jwksURI.
func BuildServiceApp(platformID ids.UUID, service Service, jwksURI string, scopes []string) App {
	return App{
		TenantID: platformID, AppID: service.Name, Kind: AppKindService, Service: service.Name, DisplayName: service.DisplayName,
		Scopes: NormalizeScopes(scopes), Enabled: true, ClientJWKSURI: jwksURI,
	}
}

// IsSameService says the app already is what BuildServiceApp or BuildConnectionApp answered.
func (a App) IsSameService(next App) bool {
	return a.Kind == next.Kind && a.Service == next.Service && a.DisplayName == next.DisplayName && a.Enabled == next.Enabled && a.ClientJWKSURI == next.ClientJWKSURI &&
		slices.Equal(a.Scopes, next.Scopes)
}

// connectionSuffix keeps the connection apart from the app of the service: in a BYOC the platform tenant is the customer's
// and has both.
const connectionSuffix = "-connection"

func BuildConnectionAppID(service string) string { return service + connectionSuffix }

// Connection is a service of Kumi that may act in the tenant once a person of it allows, as the installation offers it
// (ADR 43 section 7).
type Connection struct {
	Service Service
	Status  ConnectionStatus
	// Scopes are the ones it has or, before it exists, the ones it would get.
	Scopes    []string
	ClientID  string
	CreatedAt time.Time
}

type ConnectionStatus string

const (
	// ConnectionAvailable is one nobody of the tenant created.
	ConnectionAvailable ConnectionStatus = "available"
	ConnectionActive    ConnectionStatus = "active"
	// ConnectionDisabled is one whose service left the installation: Kagi issues it nothing.
	ConnectionDisabled ConnectionStatus = "disabled"
)

// BuildConnection answers what the tenant sees of the app of a connection.
func BuildConnection(service Service, app App) Connection {
	status := ConnectionActive
	if !app.Enabled {
		status = ConnectionDisabled
	}
	return Connection{Service: service, Status: status, Scopes: app.Scopes, ClientID: app.ClientID(), CreatedAt: app.CreatedAt}
}

// BuildConnectionApp answers the app that lets the service act in the tenant, by the keys at jwksURI.
func BuildConnectionApp(tenantID ids.UUID, service Service, jwksURI string, scopes []string) App {
	return App{
		TenantID: tenantID, AppID: BuildConnectionAppID(service.Name), Kind: AppKindConnection, Service: service.Name, DisplayName: service.DisplayName,
		Scopes: NormalizeScopes(scopes), Enabled: true, ClientJWKSURI: jwksURI,
	}
}
