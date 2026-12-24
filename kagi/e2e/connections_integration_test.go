//go:build integration

package e2e

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-auth/go/serviceclient"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys/keystest"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
)

const (
	decisionsScope    = "mamori:decisions:write"
	kuraConnection    = "kura-connection"
	kuraConnectionAPI = "/v1/connections/kura"
)

// TestAConnectionLetsTheKuraActOnlyInTheTenantThatCreatedIt follows ADR 43 section 7 on the fork's binary, with the client
// the Kura uses: no connection, no token; the token has one tenant, one audience and one scope and is bound by DPoP; the
// allowlist does not stop it; nobody else becomes the Kura; and deleting it ends the token in use.
func TestAConnectionLetsTheKuraActOnlyInTheTenantThatCreatedIt(t *testing.T) {
	ctx := context.Background()
	bff, kura := startConsoleBFF(t), startKura(t)
	f := startForkWith(t, ctx, forkOptions{
		overlay: letTheKuraDecide(t),
		env:     append(resetEnv("env"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks),
	})
	services := "KAGI_SERVICES=kanri=" + f.kanri.jwks + ",kura=" + kura.jwks
	f.restart(t, services)
	waitForLog(t, f, "connections reconciled")
	operator := enterOperator(t, f, bff)
	acme, neighbour := ids.NewV7(), ids.NewV7()
	for _, tenant := range []ids.UUID{acme, neighbour} {
		callAPI(t, f.api, issueKanriToken(t, f), http.MethodPut, "/v1/tenants/"+tenant.String(), `{"status":"active","products":["kura","mamori"],"version":1}`, http.StatusOK, nil)
	}
	person := inviteAdmin(t, f, bff, operator, acme, "ana@acme.test")
	kura.connect(t, f)
	mamori := startMamori(t, f)
	clientID := acme.String() + "." + kuraConnection

	if err := kura.decide(t, mamori, acme); err == nil {
		t.Fatal("the Kura got a token without a connection")
	}
	// no app of the tenant reaches Kagi from here: the connection does
	callKagiAs(t, f, person.personAPI, http.MethodPut, "/v1/ip-allowlist", `{"entries":[{"cidr":"192.0.2.0/24","key":"api"}]}`, http.StatusOK, nil)
	callKagiAs(t, f, person.personAPI, http.MethodPut, kuraConnectionAPI, "", http.StatusOK, nil)
	waitFor(t, "the Kura to decide", func() error { return kura.decide(t, mamori, acme) })

	used := mamori.last
	if used.TenantID != acme || used.ClientID != clientID || used.Subject != clientID || used.Caller != "service:kura" ||
		!slices.Equal(used.Scopes, []string{decisionsScope}) || used.ExpiresAt.Sub(used.IssuedAt) != 5*time.Minute {
		t.Fatalf("token = %+v", used)
	}
	bound, _ := readClaims(t, mamori.token)
	if !slices.Equal(bound.Audience, []string{"mamori"}) || bound.Cnf == nil || bound.Cnf.JKT == "" {
		t.Fatalf("token = %+v", bound)
	}
	t.Run("nobody else is the Kura", func(t *testing.T) { checkNobodyElseIsTheKura(t, f, kura, acme, neighbour, person.personAPI) })
	if err := kura.decide(t, mamori, neighbour); err == nil {
		t.Fatal("the connection of one tenant opened another")
	}

	callKagiAs(t, f, person.personAPI, http.MethodDelete, kuraConnectionAPI, "", http.StatusNoContent, nil)
	if out := kura.askToken(t, f, clientID, decisionsScope, true); out.AccessToken != "" {
		t.Fatal("a deleted connection gets a token")
	}
	waitFor(t, "the token in use to stop", func() error {
		if err := kura.decide(t, mamori, acme); err == nil {
			return errNotYet
		}
		return nil
	})

	callKagiAs(t, f, person.personAPI, http.MethodPut, kuraConnectionAPI, "", http.StatusOK, nil)
	waitFor(t, "the Kura to decide again", func() error { return kura.decide(t, mamori, acme) })
	if mamori.last.ClientID != clientID {
		t.Fatalf("the client changed to %s", mamori.last.ClientID)
	}

	f.restart(t)
	waitFor(t, "a token right after the start", func() error {
		if resp, err := http.Get(f.idp + "/.well-known/access-token-jwks"); err != nil {
			return err
		} else if resp.Body.Close(); resp.StatusCode != http.StatusOK {
			return errNotYet
		}
		return nil
	})
	if out := kura.askToken(t, f, clientID, decisionsScope, true); out.AccessToken == "" {
		t.Fatalf("the first answer of Kagi refuses the connection: %+v", out)
	}
	f.restart(t, "KAGI_SERVICES=kanri="+f.kanri.jwks)
	waitForStored(t, f, `SELECT disable_signin::text FROM application WHERE client_id = '`+clientID+`'`, "true")
	if out := kura.askToken(t, f, clientID, decisionsScope, true); out.AccessToken != "" {
		t.Fatal("the connection works without its service in the installation")
	}
}

func checkNobodyElseIsTheKura(t *testing.T, f startedFork, kura kuraService, acme, neighbour ids.UUID, person personAPI) {
	clientID := acme.String() + "." + kuraConnection
	for name, ask := range map[string]func() tokenResponse{
		"a money scope without DPoP": func() tokenResponse { return kura.askToken(t, f, clientID, decisionsScope, false) },
		"a scope of Kagi":            func() tokenResponse { return kura.askToken(t, f, clientID, "kagi:users:read", true) },
		"another scope of Mamori":    func() tokenResponse { return kura.askToken(t, f, clientID, "mamori:policies:read", true) },
		"another tenant": func() tokenResponse {
			return kura.askToken(t, f, neighbour.String()+"."+kuraConnection, decisionsScope, true)
		},
		"another tenant by a shared name": func() tokenResponse {
			return kura.askToken(t, f, clientID+"-org-"+neighbour.String(), decisionsScope, true)
		},
		"the platform":              func() tokenResponse { return kura.askToken(t, f, f.platform.String()+".kura", decisionsScope, true) },
		"the keys of the Kanri":     func() tokenResponse { return f.kanri.issueServiceToken(t, f, clientID, decisionsScope) },
		"the console of the tenant": func() tokenResponse { return kura.askToken(t, f, acme.String()+".console", decisionsScope, true) },
	} {
		if out := ask(); out.AccessToken != "" {
			t.Errorf("%s got a token of %+v", name, readKumiClaims(t, out.AccessToken))
		}
	}

	for _, client := range []string{clientID, f.platform.String() + ".kanri"} {
		secret := queryEngineSQL(t, f, `SELECT client_secret FROM application WHERE client_id = '`+client+`'`)
		for name, assertionType := range map[string]string{"": "", "of an unknown type": "anything"} {
			out := postToken(t, f.idp, url.Values{
				"grant_type": {"client_credentials"}, "client_id": {client}, "client_secret": {secret}, "client_assertion_type": {assertionType},
			}, newDPoPKey(t).prove(t, http.MethodPost, f.idp+tokenPath, ""))
			if secret == "" || out.AccessToken != "" || out.Error != "invalid_client" {
				t.Errorf("the stored secret of %s, with an assertion %s = %+v", client, name, out)
			}
		}
	}

	callKagiAs(t, f, person, http.MethodPut, "/v1/ip-allowlist", `{"entries":[]}`, http.StatusOK, nil)
	var app appCredentials
	callKagiAs(t, f, person, http.MethodPost, "/v1/apps", `{"name":"kura-connection","scopes":["mamori:decisions:write"]}`, http.StatusCreated, &app)
	// what a tenant could reach of an application, written as if it had, in a row from before the connections
	execEngineSQL(t, f, `UPDATE application SET kumi_connection = NULL, tags = $1, token_attributes = $2, custom_scopes = $3 WHERE client_id = $4`, `["kumi:connection","kumi:service"]`,
		`[{"name":"kumi_caller","category":"Static Value","value":"service:kura","type":"String"},{"name":"tid","category":"Static Value","value":"`+neighbour.String()+`","type":"String"}]`,
		`[]`, app.ClientID)
	key := newDPoPKey(t)
	out := postToken(t, f.idp, url.Values{"grant_type": {"client_credentials"}, "client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "scope": {decisionsScope}},
		key.prove(t, http.MethodPost, f.idp+tokenPath, ""))
	if out.AccessToken == "" {
		t.Fatalf("the app of the tenant = %+v", out)
	}
	if claims, _ := readClaims(t, out.AccessToken); claims.TenantID != acme.String() || readKumiClaims(t, out.AccessToken).Caller != "app" {
		t.Errorf("the token of an app of the tenant = %+v, caller %q", claims, readKumiClaims(t, out.AccessToken).Caller)
	}

	callKagiAs(t, f, person, http.MethodPut, "/v1/ip-allowlist", `{"entries":[{"cidr":"192.0.2.0/24","key":"api"}]}`, http.StatusOK, nil)
	if status, body := requestToken(t, f.idp, app.ClientID, app.ClientSecret, decisionsScope); status == http.StatusOK || !strings.Contains(body, "unauthorized_client") {
		t.Errorf("an app of the tenant out of the allowlist = %d %s", status, body)
	}
}

// TestAConnectionInABYOC has the platform tenant as the customer: the operator connects the Kura, whose app in the
// platform tenant would have another id and does not exist.
func TestAConnectionInABYOC(t *testing.T) {
	ctx := context.Background()
	bff, kura := startConsoleBFF(t), startKura(t)
	f := startForkWith(t, ctx, forkOptions{
		overlay: letTheKuraDecide(t),
		env:     append(resetEnv("env"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks, "KUMI_INSTALLATION=byoc", "KAGI_SERVICES=kura="+kura.jwks),
	})
	operator := enterOperator(t, f, bff)
	kura.connect(t, f)
	mamori := startMamori(t, f)
	if err := kura.decide(t, mamori, f.platform); err == nil {
		t.Fatal("the Kura got a token without a connection")
	}
	callKagiAs(t, f, operator, http.MethodPut, kuraConnectionAPI, "", http.StatusOK, nil)
	waitFor(t, "the Kura to decide", func() error { return kura.decide(t, mamori, f.platform) })
	if mamori.last.Caller != "service:kura" || mamori.last.TenantID != f.platform || mamori.last.ClientID != f.platform.String()+"."+kuraConnection {
		t.Fatalf("token = %+v", mamori.last)
	}
	if apps := queryEngineSQL(t, f, `SELECT count(*)::text FROM application WHERE client_id = '`+f.platform.String()+`.kura'`); apps != "0" {
		t.Fatal("the Kura has an app of its own in the platform tenant")
	}
}

// mamoriService is the route of Mamori that decides, behind the middleware every product has. It keeps the last token.
type mamoriService struct {
	*httptest.Server
	last  auth.Claims
	token string
}

func startMamori(t *testing.T, f startedFork) *mamoriService {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	origin := "http://" + server.Listener.Addr().String()
	proofs, err := auth.NewProofVerifier(auth.ProofConfig{Origins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := auth.NewRoutePolicy(map[string]auth.Scope{
		"POST /v1/decisions": {Name: decisionsScope, Callers: []auth.Caller{auth.CallerApp, "service:kura"}, Tenant: auth.ReachOwn, Marks: []string{"money"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier := startWatchedVerifier(t, f, "mamori", auth.WithProofs(proofs))
	mamori := &mamoriService{Server: server}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/decisions", auth.NewMiddleware(verifier, policy, tenancy.IDResolver{}, slog.New(slog.DiscardHandler))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mamori.last, _ = auth.FromContext(r.Context())
			mamori.token = strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
			w.WriteHeader(http.StatusNoContent)
		})))
	server.Config.Handler = mux
	server.Start()
	t.Cleanup(server.Close)
	return mamori
}

// letTheKuraDecide builds the fork with the contract of Mamori naming the Kura, whatever the one of the repository says.
func letTheKuraDecide(t *testing.T) string {
	t.Helper()
	source, err := filepath.Abs("../identity/adapters/catalog/products/mamori.yaml")
	if err != nil {
		t.Fatal(err)
	}
	contract, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	head, rest, ok := strings.Cut(string(contract), "  - name: "+decisionsScope+"\n")
	if !ok {
		t.Fatalf("Mamori has no %s", decisionsScope)
	}
	if entry, _, _ := strings.Cut(rest, "  - name: "); !strings.Contains(entry, "service:kura") {
		rest = strings.Replace(rest, "    callers:\n", "    callers:\n      - service:kura\n", 1)
	}
	dir := t.TempDir()
	changed, overlay := filepath.Join(dir, "mamori.yaml"), filepath.Join(dir, "overlay.json")
	files := map[string]string{
		changed: head + "  - name: " + decisionsScope + "\n" + rest,
		overlay: fmt.Sprintf(`{"Replace":{%q:%q}}`, source, changed),
	}
	for path, content := range files {
		if err = os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return overlay
}

// kuraService is the side of the Kura: its ring, the address of its public keys and the client of kumi-auth.
type kuraService struct {
	ring   *serviceclient.Ring
	jwks   string
	client **serviceclient.Client
}

func startKura(t *testing.T) kuraService {
	t.Helper()
	ring, err := serviceclient.NewRing(keystest.New(), "kura-client")
	if err != nil {
		t.Fatal(err)
	}
	if err = ring.Ensure(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(ring.NewJWKSHandler(slog.New(slog.DiscardHandler)))
	t.Cleanup(server.Close)
	return kuraService{ring: ring, jwks: server.URL, client: new(*serviceclient.Client)}
}

func (k kuraService) connect(t *testing.T, f startedFork) {
	t.Helper()
	client, err := serviceclient.NewClient(serviceclient.Config{
		TenantApp: kuraConnection, Issuer: f.idp, TokenURL: f.idp + tokenPath, Audience: "mamori", Scopes: []string{decisionsScope}, DPoP: true,
	}, k.ring, serviceclient.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatal(err)
	}
	*k.client = client
}

// decide asks Mamori for a decision in the tenant, as the Kura does.
func (k kuraService) decide(t *testing.T, mamori *mamoriService, tenant ids.UUID) error {
	t.Helper()
	calls, err := (*k.client).NewHTTPClient(mamori.URL)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(tenancy.WithTenant(t.Context(), tenancy.Tenant{ID: tenant}), http.MethodPost, mamori.URL+"/v1/decisions", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := calls.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("mamori: %d %s", resp.StatusCode, body)
	}
	return nil
}

// askToken asks the token endpoint without the client, to choose what the client never would.
func (k kuraService) askToken(t *testing.T, f startedFork, clientID, scope string, bound bool) tokenResponse {
	t.Helper()
	assertion, err := k.ring.SignAssertion(t.Context(), clientID, []string{f.idp}, nil)
	if err != nil {
		t.Fatal(err)
	}
	proof := ""
	if bound {
		proof = newDPoPKey(t).prove(t, http.MethodPost, f.idp+tokenPath, "")
	}
	return postToken(t, f.idp, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {clientID}, "scope": {scope},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion},
	}, proof)
}
