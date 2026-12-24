package query

import (
	"context"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type Connections struct {
	directory domain.Directory
	catalog   *domain.Catalog
	services  map[string]string
}

// NewConnections reads the services of the installation, by name.
func NewConnections(directory domain.Directory, catalog *domain.Catalog, services map[string]string) *Connections {
	return &Connections{directory: directory, catalog: catalog, services: services}
}

// List answers the connections of the tenant and the ones the installation offers it.
func (q *Connections) List(ctx context.Context) (connections []domain.Connection, err error) {
	ctx, span := startSpan(ctx, "list_connections")
	defer func() { endSpan(span, err) }()

	tenantID, err := readTenantID(ctx)
	if err != nil {
		return nil, err
	}
	for _, service := range domain.ListServices() {
		app, err := q.directory.FindApp(ctx, tenantID, domain.BuildConnectionAppID(service.Name))
		if err == nil {
			connections = append(connections, domain.BuildConnection(service, app))
			continue
		}
		if !errs.HasCode(err, errs.NotFound) {
			return nil, err
		}
		scopes := q.catalog.ListConnectionScopes(service.Name)
		if _, configured := q.services[service.Name]; configured && len(scopes) > 0 {
			connections = append(connections, domain.Connection{Service: service, Status: domain.ConnectionAvailable, Scopes: scopes})
		}
	}
	return connections, nil
}
