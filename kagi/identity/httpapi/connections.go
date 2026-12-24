package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
)

type connectionPath struct {
	Service string `path:"service" pattern:"^[a-z][a-z0-9-]{0,29}$" doc:"The service of Kumi, as kura"`
}

type connectionBody struct {
	Service   string     `json:"service" doc:"The name of the service, as kura"`
	Name      string     `json:"name"`
	Status    string     `json:"status" enum:"available,active,disabled" doc:"available: nobody of the tenant created it. disabled: the service left the installation, and Kagi issues it nothing"`
	ClientID  string     `json:"client_id,omitempty" doc:"The client of its tokens, the same after it is deleted and created again; absent when available"`
	Scopes    []string   `json:"scopes" doc:"What the service may do in the tenant or, when available, what it would"`
	Audiences []string   `json:"audiences" doc:"The blocks the scopes target"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

type connectionOutput struct {
	Body connectionBody
}

type connectionListOutput struct {
	Body struct {
		Data []connectionBody `json:"data"`
	}
}

func (r registrar) registerConnections() {
	register(r, operation{
		id: "listConnections", method: http.MethodGet, path: "/v1/connections", summary: "List the connections of the services of Kumi",
		description: "The ones the tenant has and the ones the installation offers it.",
		tag:         tagConnections, scope: "kagi:connections:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*connectionListOutput, error) {
		connections, err := r.uc.Connections.List(ctx)
		if err != nil {
			return nil, err
		}
		out := &connectionListOutput{}
		out.Body.Data = mapList(connections, r.toConnection)
		return out, nil
	})
	register(r, operation{
		id: "createConnection", method: http.MethodPut, path: "/v1/connections/{service}", summary: "Connect a service of Kumi to the tenant",
		description: "The service gets tokens of this tenant with only the scopes of the connection. It proves itself by its own key, so there is " +
			"no secret, and the IP allowlist of the tenant does not apply to it. Repeating the call changes nothing.",
		tag: tagConnections, scope: "kagi:connections:write", surface: surfaceWrite,
		errors: []errs.Definition{errcodes.ScopeNotHeld, errs.ModuleNotContracted, errs.NotFound, errs.Conflict},
	}, func(ctx context.Context, in *connectionPath) (*connectionOutput, error) {
		connection, err := r.uc.CreateConnection.Execute(ctx, command.ConnectionInput{Actor: readActor(ctx), Service: in.Service})
		if err != nil {
			return nil, err
		}
		return &connectionOutput{Body: r.toConnection(connection)}, nil
	})
	register(r, operation{
		id: "deleteConnection", method: http.MethodDelete, path: "/v1/connections/{service}", summary: "Disconnect a service of Kumi",
		description: "The service gets no other token at once, and the blocks refuse the one it is using as soon as they hear of it: usually within a second, and at most in the 5 minutes the token lasts. What depends on the connection stops: a ledger that asks " +
			"Mamori before each transaction posts nothing until the connection is back or the control is off.",
		tag: tagConnections, scope: "kagi:connections:write", surface: surfaceWrite, status: http.StatusNoContent, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *connectionPath) (*noContent, error) {
		return nil, r.uc.DeleteConnection.Execute(ctx, command.ConnectionInput{Actor: readActor(ctx), Service: in.Service})
	})
}

func (r registrar) toConnection(c domain.Connection) connectionBody {
	body := connectionBody{
		Service: c.Service.Name, Name: c.Service.DisplayName, Status: string(c.Status), ClientID: c.ClientID,
		Scopes: orEmpty(c.Scopes), Audiences: orEmpty(r.uc.Catalog.ListAudiences(c.Scopes)),
	}
	if !c.CreatedAt.IsZero() {
		body.CreatedAt = &c.CreatedAt
	}
	return body
}
