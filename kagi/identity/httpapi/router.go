package httpapi

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-openapi/go/apidocs"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const (
	DocsPublic    = "public"
	DocsProtected = "protected"
	DocsOff       = "off"

	apiPrefix = "/v1/"
	docsPath  = "/v1/docs"

	pingPattern = "GET /v1/ping"
	docsPattern = "GET " + docsPath + "/"
)

type RouterConfig struct {
	// Installation leaves out, in byoc, the routes on customers.
	Installation auth.Installation
	Verifier     *auth.Verifier
	Resolver     tenancy.Resolver
	Logger       *slog.Logger
	DocsMode     string
	UseCases     UseCases
	// AccessRecorder takes each authenticated request to the audit trail (ADR 23); nil records nothing.
	AccessRecorder auth.AccessRecorder
	// ConsoleClients verifies the console's assertion on /v1/sign-in; nil answers 404 there (no console).
	ConsoleClients domain.ConsoleClientVerifier
	// SignInRate is the ceiling of /v1/sign-in calls per second of the console, on each replica.
	SignInRate float64
}

// authMux puts kumi-auth in front of every route huma registers, so the middleware sees r.Pattern, the key of the
// route policy, and keeps the caller's address for the audit log.
type authMux struct {
	*http.ServeMux
	isAbsent           func(pattern string) bool
	authenticate       func(http.Handler) http.Handler
	authenticateClient func(http.Handler) http.Handler
}

// HandleFunc puts the console's client authentication, not kumi-auth, in front of /v1/sign-in, and leaves out the routes
// this installation does not have.
func (m authMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	if m.isAbsent(pattern) {
		return
	}
	if _, path, _ := strings.Cut(pattern, " "); strings.HasPrefix(path, signInPrefix) {
		m.Handle(pattern, m.authenticateClient(http.HandlerFunc(handler)))
		return
	}
	m.Handle(pattern, m.authenticate(withPeer(http.HandlerFunc(handler))))
}

// NewRouter builds the route policy from the generated document, serves /v1 and the docs page, and answers 404
// after authentication to every other /v1 path.
func NewRouter(cfg RouterConfig) (http.Handler, error) {
	spec, err := ExportSpec(cfg.UseCases.Catalog)
	if err != nil {
		return nil, fmt.Errorf("export the OpenAPI document: %w", err)
	}
	policy, err := auth.NewInstallationPolicyFromOpenAPI(spec, cfg.Installation, SecurityScheme)
	if err != nil {
		return nil, err
	}
	if err = policy.AddOpenRoutes(listOtherRoutes(cfg.DocsMode)); err != nil {
		return nil, err
	}
	var opts []auth.MiddlewareOption
	if cfg.AccessRecorder != nil {
		opts = append(opts, auth.WithAccessAudit(cfg.AccessRecorder))
	}
	authenticate := auth.NewMiddleware(cfg.Verifier, policy, cfg.Resolver, cfg.Logger, opts...)
	mux := http.NewServeMux()
	clients := newClientAuthenticator(cfg.ConsoleClients, cfg.SignInRate, cfg.Logger)
	NewAPI(authMux{ServeMux: mux, isAbsent: policy.IsAbsent, authenticate: authenticate, authenticateClient: clients.authenticate}, cfg.UseCases, cfg.Logger)

	mux.HandleFunc(pingPattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"status":"ok","service":"kagi"}` + "\n")); err != nil {
			cfg.Logger.WarnContext(r.Context(), "write response failed", "error", err)
		}
	})
	notFound := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, cfg.Logger, errs.Newf(errs.NotFound, "route %s %s does not exist", r.Method, r.URL.Path))
	})
	mux.Handle(apiPrefix, authenticate(notFound))
	mux.Handle("/", notFound)
	if err = mountDocs(mux, cfg, spec); err != nil {
		return nil, err
	}
	return mux, nil
}

func mountDocs(mux *http.ServeMux, cfg RouterConfig, spec []byte) error {
	if cfg.DocsMode == DocsOff {
		return nil
	}
	docs, err := apidocs.NewHandler(spec, apidocs.WithTitle("Kumi Kagi API"), apidocs.WithServers("/"), apidocs.WithTryItOut(true))
	if err != nil {
		return err
	}
	var served http.Handler = docs
	if cfg.DocsMode != DocsPublic {
		served = requireToken(cfg.Verifier, cfg.Logger, docs)
	}
	return apidocs.Mount(mux, docsPath, served)
}

// requireToken asks only for a valid access token: the docs page has no scope.
func requireToken(verifier *auth.Verifier, logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifier.VerifyAuthorization(r.Context(), r.Header.Get("Authorization")); err != nil {
			kerr, ok := errs.As(err)
			if !ok {
				kerr = errs.New(errs.Unauthenticated, "")
			}
			writeProblem(w, r, logger, kerr)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeProblem(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	if werr := errs.WriteProblem(w, errs.ToProblem(err, r.URL.Path, readTraceID(r.Context()))); werr != nil {
		logger.WarnContext(r.Context(), "write problem response failed", "error", werr)
	}
}

// NewRoutePolicy reads the rule of each route from the generated document (ADR 42): its scope with the callers and the
// second factor, or why it has none. In byoc the routes on customers are absent from it.
func NewRoutePolicy(scopes *domain.Catalog, installation auth.Installation) (*auth.RoutePolicy, error) {
	spec, err := ExportSpec(scopes)
	if err != nil {
		return nil, fmt.Errorf("export the OpenAPI document: %w", err)
	}
	return auth.NewInstallationPolicyFromOpenAPI(spec, installation, SecurityScheme)
}

// listOtherRoutes are the routes of /v1 out of the contract, which NewRouter mounts itself.
func listOtherRoutes(docsMode string) map[string]auth.OpenRoute {
	routes := map[string]auth.OpenRoute{
		apiPrefix:   {Class: auth.OpenToken, Reason: "Answers 404 to a path that does not exist, only to who has a token."},
		pingPattern: {Class: auth.OpenPublic, Reason: "Says the API answers; it has no data."},
	}
	switch docsMode {
	case DocsPublic:
		routes[docsPattern] = auth.OpenRoute{Class: auth.OpenPublic, Reason: "The public contract, where KAGI_API_DOCS opens it."}
	case DocsProtected:
		routes[docsPattern] = auth.OpenRoute{Class: auth.OpenToken, Reason: "The public contract, to who has a token."}
	}
	return routes
}

type peerKey struct{}

func withPeer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			r = r.WithContext(context.WithValue(r.Context(), peerKey{}, host))
		}
		next.ServeHTTP(w, r)
	})
}

// readActor is the caller of the audit entry: the token's subject, client, tenant and name, and the peer address.
func readActor(ctx context.Context) domain.Actor {
	actor := domain.Actor{Channel: domain.ChannelAPI}
	if claims, ok := auth.FromContext(ctx); ok {
		actor.Subject, actor.ClientID, actor.TenantID = claims.Subject, claims.ClientID, claims.TenantID
		actor.Caller, actor.MFA = claims.Caller, claims.HasMFA()
	}
	actor.Label = auth.ReadActorLabel(ctx)
	actor.IP, _ = ctx.Value(peerKey{}).(string)
	return actor
}
