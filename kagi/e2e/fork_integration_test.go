//go:build integration

package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-auth/go/revocation"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/auditfact"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	"github.com/kumi-blocks/libs/kumi-testkit/go/kafkatest"
	"github.com/kumi-blocks/libs/kumi-testkit/go/pgtest"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const (
	bootstrapAdmin = "root"
	bootstrapEmail = "root@example.com"
	bootstrapPass  = "correct horse battery staple"
	signingRing    = "kumi-access"
	cipherKey      = "kagi-cipher"
	kuraScope      = "kura:ledgers:read"
	engineRole     = "kagi_engine"
	enginePassword = "engine-password-for-the-e2e"
	engineSchema   = "casdoor"
)

type fork struct {
	idp      string
	api      string
	platform ids.UUID
	log      string
	keysDir  string
	mailpit  mailpit
	// kanri has the keys at KAGI_SERVICES, which prove the Kanri.
	kanri consoleBFF
}

type mailpit struct {
	host     string
	smtpPort int
	api      string
}

// TestForkIssuesAndAdministersTenantsEndToEnd runs the fork's binary against Postgres and Redpanda. One origin
// serves /v1 and the protocol, and the identity provider's administration answers 404. The operator comes from the
// configuration; PUT /v1/tenants/{id}, which only the Kanri's app may call, creates and activates a tenant, the operator
// invites its first admin (ADR 42), who creates the tenant's apps through /v1, the token of one passes kumi-auth through
// the access token JWKS, a federated identity provider is configured through /v1, and a suspension through the same PUT
// stops the issuance.
func TestForkIssuesAndAdministersTenantsEndToEnd(t *testing.T) {
	ctx := context.Background()
	bff := startConsoleBFF(t)
	traces := startCollector(t)
	f := startForkWith(t, ctx, forkOptions{env: append(resetEnv("env"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks,
		"OTEL_SDK_DISABLED=false", "OTEL_EXPORTER_OTLP_ENDPOINT="+traces.endpoint)})

	platformToken := waitForPlatformToken(t, f, "kagi:users:read")
	checkOneAPI(t, f.idp, f.platform)
	checkTraces(t, f, traces, platformToken)
	checkOneDatabaseTwoSchemas(t, f)
	waitForLog(t, f, bootstrapAdminLine)
	var users struct {
		Data []struct {
			Username string `json:"username"`
		} `json:"data"`
	}
	callAPI(t, f.api, platformToken, http.MethodGet, "/v1/users", "", http.StatusOK, &users)
	if len(users.Data) != 1 || users.Data[0].Username != bootstrapAdmin {
		t.Fatalf("platform users = %+v", users.Data)
	}

	tenant := ids.NewV7()
	callAPI(t, f.api, platformToken, http.MethodPut, "/v1/tenants/"+tenant.String(), `{"status":"active","products":["kura"],"version":1}`, http.StatusForbidden, nil)
	provisionTenant(t, f, tenant)

	operator := enterOperator(t, f, bff)
	person := enterFirstAdmin(t, f, bff, operator, tenant)
	adminApp := createAdminApp(t, f, person)
	checkAppCreatedFact(t, f, tenant, adminApp.ID, readPersonActor(t, f, person))
	adminToken := issueToken(t, f.idp, adminApp.ClientID, adminApp.ClientSecret, "kagi:apps:write")

	var m2m struct {
		appCredentials
		Audiences []string `json:"audiences"`
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/apps", `{"name":"kura client","scopes":["`+kuraScope+`"]}`, http.StatusCreated, &m2m)
	token := issueToken(t, f.idp, m2m.ClientID, m2m.ClientSecret, kuraScope)
	adminActor := readEventActor(t, f, adminToken)
	if adminActor != (cloudevent.Actor{ID: adminApp.ClientID, Type: cloudevent.ActorApp}) {
		t.Fatalf("an app acts as %+v, want the app %s", adminActor, adminApp.ClientID)
	}
	checkAppCreatedFact(t, f, tenant, m2m.ID, adminActor)

	verifier, err := auth.NewVerifier(auth.NewRemoteKeySet(f.idp+"/.well-known/access-token-jwks"), f.idp, m2m.Audiences[0], 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifier.Verify(ctx, token)
	if err != nil {
		t.Fatalf("kumi-auth refused the fork's token: %v", err)
	}
	if claims.TenantID != tenant || len(claims.Scopes) != 1 || claims.Scopes[0] != kuraScope || claims.Subject != m2m.ClientID || claims.ClientID != m2m.ClientID {
		t.Fatalf("claims = %+v", claims)
	}

	checkIdentityProviders(t, f, tenant, person)

	settingsToken := issueToken(t, f.idp, adminApp.ClientID, adminApp.ClientSecret,
		"kagi:policies:read kagi:policies:write kagi:branding:write kagi:users:write")
	checkLoginSettings(t, f, tenant, settingsToken, person)
	checkLogoUploadOff(t, f, settingsToken)
	checkSigningKeys(t, f, operator)
	watched := startWatchedProduct(t, f)
	checkTokenSecurity(t, f, bff, watched, adminToken, settingsToken)

	m2m.ClientSecret = checkAppSecretRotation(t, f, watched, adminApp, m2m.appCredentials)
	live := issueToken(t, f.idp, m2m.ClientID, m2m.ClientSecret, kuraScope)
	watched.accept(t, live)
	applyTenantState(t, f, tenant, "suspended", 3, http.StatusOK)
	checkPublished(t, f, revocation.DefaultTopic, revocation.EventType, tenant)
	watched.refuseAsRevoked(t, live)
	verifyAccessTokens(t, f, live)
	deadline := time.Now().Add(time.Minute)
	for {
		status, body := requestToken(t, f.idp, m2m.ClientID, m2m.ClientSecret, kuraScope)
		if status != http.StatusOK || strings.Contains(body, `"error"`) {
			t.Logf("issuance after the suspension: %d %s", status, body)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the fork still issues tokens to a suspended tenant: %s", body)
		}
		time.Sleep(time.Second)
	}
}

// checkAppSecretRotation changes the secret of the app: both work during the overlap, and ending the old one also ends
// the token it got. It answers the new secret, once the product takes its tokens.
func checkAppSecretRotation(t *testing.T, f startedFork, watched watchedProduct, admin, app appCredentials) string {
	t.Helper()
	adminToken := issueToken(t, f.idp, admin.ClientID, admin.ClientSecret, "kagi:apps:write")
	path := "/v1/apps/" + app.ID + "/secret/"
	var rotated appCredentials
	callAPI(t, f.api, adminToken, http.MethodPost, path+"rotate", "", http.StatusOK, &rotated)
	if rotated.ClientSecret == "" || rotated.ClientSecret == app.ClientSecret || rotated.ClientID != app.ClientID {
		t.Fatal("the rotation answers no new secret of the app")
	}
	issueToken(t, f.idp, app.ClientID, rotated.ClientSecret, kuraScope)
	old := issueToken(t, f.idp, app.ClientID, app.ClientSecret, kuraScope)
	watched.accept(t, old)

	callAPI(t, f.api, adminToken, http.MethodDelete, path+"previous", "", http.StatusNoContent, nil)
	if status, body := requestToken(t, f.idp, app.ClientID, app.ClientSecret, kuraScope); readAccessToken(status, body) != "" {
		t.Fatalf("the ended secret still gets a token: %d", status)
	}
	watched.refuseAsRevoked(t, old)
	waitFor(t, "the product to accept a token of the new secret", func() error {
		_, err := watched.verifier.Verify(context.Background(), issueToken(t, f.idp, app.ClientID, rotated.ClientSecret, kuraScope))
		return err
	})
	return rotated.ClientSecret
}

type startedFork struct {
	fork
	broker *kafkatest.Broker
	// engineDB is the admin URL of Kagi's database, with the engine's schema as the search path.
	engineDB string
	// restart stops the fork and starts it again over the same databases, writing to the same log. The variables given
	// replace the ones it had.
	restart func(t *testing.T, env ...string)
}

type forkOptions struct {
	env []string
	// overlay is the go build -overlay of the binary, which replaces files without a hook in the code.
	overlay string
}

func startForkWith(t *testing.T, ctx context.Context, opts forkOptions) startedFork {
	t.Helper()
	pg, err := pgtest.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Terminate)
	broker, err := kafkatest.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Terminate)
	topics := []string{"kagi.access.v1", "kagi.key.v1", auditfact.BuildTopic("kagi")}
	if err = broker.CreateTopics(ctx, 1, topics...); err != nil {
		t.Fatal(err)
	}
	kagiDB, err := pg.CreateDatabase(ctx, "kagi")
	if err != nil {
		t.Fatal(err)
	}
	if err = kagiDB.Exec(ctx,
		fmt.Sprintf("CREATE ROLE %s LOGIN NOSUPERUSER PASSWORD '%s'", engineRole, enginePassword),
		fmt.Sprintf("CREATE SCHEMA %s AUTHORIZATION %s", engineSchema, engineRole),
	); err != nil {
		t.Fatal(err)
	}

	mail, kanri := startMailpit(t, ctx), startConsoleBFF(t)

	dir := t.TempDir()
	binary := filepath.Join(dir, "kagi")
	build := exec.Command("go", "build", "-tags", "kumi", "-overlay", opts.overlay, "-o", binary, ".")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the fork: %v\n%s", err, out)
	}
	idpPort, adminPort := freePort(t), freePort(t)
	writeConf(t, dir, idpPort)
	keysDir := writeKeys(t, dir)

	platform := ids.NewV7()
	idp := fmt.Sprintf("http://localhost:%d", idpPort)
	env := append(os.Environ(),
		"driverName=postgres",
		"dataSourceName="+buildEngineDataSource(t, kagiDB.AdminURL),
		"dbName=kagi",
		"origin="+idp,
		"OTEL_SDK_DISABLED=true",
		"KEYS_PROVIDER=local",
		"KEYS_LOCAL_DIR="+keysDir,
		"KEYS_SIGNING_RING="+signingRing,
		"KEYS_CIPHER_KEY="+cipherKey,
		"DATABASE_URL="+kagiDB.AppURL,
		"DATABASE_MIGRATION_URL="+kagiDB.AdminURL,
		"DATABASE_APP_ROLE="+pgtest.AppRole,
		"KAFKA_BROKERS="+strings.Join(broker.Seeds, ","),
		"KUMI_INSTALLATION=saas",
		"KAGI_SERVICES=kanri="+kanri.jwks,
		"KAGI_KEYS_RECONCILE_EVERY=2s",
		"KAGI_KEYS_ACTIVATION_DELAY=3s",
		"KAGI_CONSOLE_REDIRECT_URIS="+consoleURI,
		"KAGI_MESSAGING_PRIVATE_HOSTS=true",
		"KAGI_PASSWORD_RESET_SMTP_HOST="+mail.host,
		fmt.Sprintf("KAGI_PASSWORD_RESET_SMTP_PORT=%d", mail.smtpPort),
		"KAGI_PASSWORD_RESET_FROM_ADDRESS="+resetFrom,
		"KAGI_IDP_PRIVATE_HOSTS=true",
		"KAGI_SECOND_OPERATOR=off",
		"DEPLOYMENT_ENV=local",
		"KAGI_BOOTSTRAP_ADMIN_USERNAME="+bootstrapAdmin,
		"KAGI_BOOTSTRAP_ADMIN_EMAIL="+bootstrapEmail,
		"KAGI_BOOTSTRAP_ADMIN_PASSWORD="+bootstrapPass,
		"AUTH_ISSUER="+idp,
		"TENANCY_TENANT_ID="+platform.String(),
		"DATABASE_SCHEMA=kumi",
		fmt.Sprintf("ADMIN_ADDR=:%d", adminPort),
	)
	env = append(env, opts.env...)
	logPath := filepath.Join(dir, "fork.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T) *exec.Cmd {
		cmd := exec.Command(binary)
		cmd.Dir, cmd.Env = dir, env
		cmd.Stdout, cmd.Stderr = logFile, logFile
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	cmd := run(t)
	restart := func(t *testing.T, changed ...string) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		env = append(env, changed...)
		cmd = run(t)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = logFile.Close()
		if t.Failed() {
			out, _ := os.ReadFile(logPath)
			t.Logf("fork log:\n%s", tail(string(out), 8000))
		}
	})
	return startedFork{
		fork:   fork{idp: idp, api: idp, platform: platform, log: logPath, keysDir: keysDir, mailpit: mail, kanri: kanri},
		broker: broker, engineDB: buildEngineAdminURL(t, kagiDB.AdminURL), restart: restart,
	}
}

// readEventActor answers the actor kumi-auth reads from the token, which the audit fact of its change must carry.
func readEventActor(t *testing.T, f startedFork, token string) cloudevent.Actor {
	t.Helper()
	claims, err := newKagiVerifier(t, f).Verify(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	return buildEventActor(t, claims)
}

func newKagiVerifier(t *testing.T, f startedFork) *auth.Verifier {
	t.Helper()
	verifier, err := auth.NewVerifier(auth.NewRemoteKeySet(f.idp+"/.well-known/access-token-jwks"), f.idp, "kagi", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func buildEventActor(t *testing.T, claims auth.Claims) cloudevent.Actor {
	t.Helper()
	actor, ok := auth.ReadEventActor(auth.WithClaims(context.Background(), claims))
	if !ok || actor.ID == "" {
		t.Fatalf("no actor in the token: %+v", claims)
	}
	return actor
}

// checkAuditFact waits for the relay to publish the audit fact of the action in the tenant, with its actor; the fact of
// an app of the platform in another tenant says an operator acted, in the payload and in the header Kiroku reads first.
func checkAuditFact(t *testing.T, f startedFork, tenant ids.UUID, action string, actor cloudevent.Actor) {
	t.Helper()
	checkAuditFactBy(t, f, tenant, action, actor, tenant != f.platform && strings.HasPrefix(actor.ID, f.platform.String()+"."))
}

func checkAuditFactBy(t *testing.T, f startedFork, tenant ids.UUID, action string, actor cloudevent.Actor, byOperator bool) {
	t.Helper()
	checkFirstFact(t, f, tenant, action, func(auditfact.Fact) bool { return true }, actor, byOperator)
}

// checkAppCreatedFact finds the fact by the app, because the tenant has one for each app created in it.
func checkAppCreatedFact(t *testing.T, f startedFork, tenant ids.UUID, appID string, actor cloudevent.Actor) {
	t.Helper()
	checkFirstFact(t, f, tenant, domain.ActionAppCreated, func(fact auditfact.Fact) bool { return fact.TargetID == appID }, actor, false)
}

func checkFirstFact(t *testing.T, f startedFork, tenant ids.UUID, action string, isWanted func(auditfact.Fact) bool, actor cloudevent.Actor, byOperator bool) {
	t.Helper()
	client, err := kgo.NewClient(kgo.SeedBrokers(f.broker.Seeds...), kgo.ConsumeTopics(auditfact.BuildTopic("kagi")),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for {
		fetches := client.PollFetches(ctx)
		if ctx.Err() != nil {
			t.Fatalf("no %s fact of %s published for tenant %s", auditfact.BuildType("kagi"), action, tenant)
		}
		for _, record := range fetches.Records() {
			headers := kafkatest.ReadHeaders(record)
			fact, err := auditfact.ParseFact(record.Value)
			if err != nil || headers[cloudevent.HeaderTenantID] != tenant.String() || fact.Action != action || !isWanted(fact) {
				continue
			}
			if headers[cloudevent.HeaderType] != auditfact.BuildType("kagi") || fact.Result != auditfact.ResultSuccess ||
				headers[cloudevent.HeaderActorID] != actor.ID || headers[cloudevent.HeaderActorType] != actor.Type {
				t.Fatalf("audit fact = %+v, headers = %v", fact, headers)
			}
			if cloudevent.ReadEnvelope(record).ByOperator != byOperator || (fact.Operator != nil) != byOperator {
				t.Fatalf("by operator = %v: audit fact = %+v, headers = %v", byOperator, fact, headers)
			}
			return
		}
	}
}

// checkOneAPI proves the identity provider's administration is gone for everyone while the protocol stays.
// checkOneAPI finds no administration of the identity provider and no login page of its own: the console signs people
// in through /v1 (ADR 30 phase B).
func checkOneAPI(t *testing.T, idp string, platform ids.UUID) {
	t.Helper()
	paths := []string{
		"/api/get-organizations?owner=admin", "/api/get-users?owner=built-in", "/api/get-certs?owner=admin", "/api/add-application",
		"/organizations", "/swagger/", "/api/get-ldaps?owner=built-in", "/api/sync-ldap-users", "/ldap/built-in/x",
		"/api/get-email-and-phone?organization=built-in&username=" + bootstrapAdmin,
		"/", "/login", "/login/" + platform.String(), "/login/oauth/authorize", "/forget", "/update-password", "/mfa/setup",
		"/api/login", "/api/get-app-login", "/api/set-password", "/api/mfa/setup/initiate", "/api/send-verification-code",
	}
	for _, path := range paths {
		resp, err := http.Get(idp + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, resp.StatusCode)
		}
	}
	resp, err := http.Get(idp + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery = %d", resp.StatusCode)
	}

	credentials := url.Values{"username": {platform.String() + "/" + bootstrapAdmin}, "password": {bootstrapPass}}
	resp, err = http.Get(idp + "/api/userinfo?" + credentials.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || len(resp.Cookies()) != 0 {
		t.Fatalf("userinfo with a password in the URL = %d, cookies %v", resp.StatusCode, resp.Cookies())
	}
}

func writeConf(t *testing.T, dir string, port int) {
	t.Helper()
	raw, err := os.ReadFile("../../conf/app.conf")
	if err != nil {
		t.Fatal(err)
	}
	conf := []byte(strings.Replace(string(raw), "httpport = 8000", fmt.Sprintf("httpport = %d", port), 1))
	if err = os.MkdirAll(filepath.Join(dir, "conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "conf", "app.conf"), conf, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeKeys(t *testing.T, dir string) string {
	t.Helper()
	keysDir := filepath.Join(dir, "keys")
	for _, ring := range []string{signingRing, signingRing + "-id-token"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(keysDir, ring, "v1.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(keysDir, cipherKey, "v1"), []byte(base64.StdEncoding.EncodeToString(master)))
	return keysDir
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkOneDatabaseTwoSchemas reads the tables of Kagi's one database: the engine's in its schema, owned by its own
// role, Kagi's in the other, and none in public (ADR 31 decision 2.1).
func checkOneDatabaseTwoSchemas(t *testing.T, f startedFork) {
	t.Helper()
	for sql, want := range map[string]string{
		`SELECT string_agg(DISTINCT schemaname, ',' ORDER BY schemaname) FROM pg_tables WHERE tablename IN ('user', 'application', 'audit_log', 'outbox')`: engineSchema + ",kumi_identity",
		`SELECT schemaname || '/' || tableowner FROM pg_tables WHERE tablename = 'user'`:                                                                   engineSchema + "/" + engineRole,
		`SELECT schemaname FROM pg_tables WHERE tablename = 'sign_in_flows'`:                                                                               "kumi_identity",
		`SELECT count(*)::text FROM pg_tables WHERE schemaname = 'public'`:                                                                                 "0",
		`SELECT rolsuper::text FROM pg_roles WHERE rolname = '` + engineRole + `'`:                                                                         "false",
	} {
		if got := queryEngineSQL(t, f, sql); got != want {
			t.Errorf("%s: got %q, want %q", sql, got, want)
		}
	}
}

// buildEngineDataSource is the engine's connection: the one database of Kagi, the engine's own role and its schema
// (ADR 31 decision 2.1).
func buildEngineDataSource(t *testing.T, adminURL string) string {
	t.Helper()
	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("user=%s password=%s host=%s port=%s sslmode=disable dbname=%s search_path=%s",
		engineRole, enginePassword, u.Hostname(), u.Port(), strings.TrimPrefix(u.Path, "/"), engineSchema)
}

func buildEngineAdminURL(t *testing.T, adminURL string) string {
	t.Helper()
	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	query := u.Query()
	query.Set("search_path", engineSchema)
	u.RawQuery = query.Encode()
	return u.String()
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// provisionTenant does what the Kanri does for a new tenant: the organization first, disabled, then the activation.
func provisionTenant(t *testing.T, f startedFork, tenant ids.UUID) {
	t.Helper()
	applyTenantState(t, f, tenant, "provisioning", 1, http.StatusOK)
	applyTenantState(t, f, tenant, "active", 2, http.StatusOK)
	var stale struct {
		AppliedVersion int64 `json:"applied_version"`
	}
	callAPI(t, f.api, issueKanriToken(t, f), http.MethodPut, "/v1/tenants/"+tenant.String(), `{"status":"provisioning","products":["kura"],"version":1}`, http.StatusConflict, &stale)
	if stale.AppliedVersion != 2 {
		t.Fatalf("applied_version = %d, want 2", stale.AppliedVersion)
	}
}

// issueKanriToken signs in as the only service that applies the state of tenants, by its key, as the Kanri does.
func issueKanriToken(t *testing.T, f startedFork) string {
	t.Helper()
	waitForPlatformToken(t, f, "kagi:users:read")
	var token string
	waitFor(t, "the token of the Kanri", func() error {
		if token = f.kanri.issueServiceToken(t, f, f.platform.String()+".kanri", "kagi:tenants:apply").AccessToken; token == "" {
			return errors.New("no token")
		}
		return nil
	})
	return token
}

func applyTenantState(t *testing.T, f startedFork, tenant ids.UUID, status string, version int64, want int) {
	t.Helper()
	body := fmt.Sprintf(`{"status":%q,"products":["kura"],"version":%d}`, status, version)
	callAPI(t, f.api, issueKanriToken(t, f), http.MethodPut, "/v1/tenants/"+tenant.String(), body, want, nil)
}

func waitForToken(t *testing.T, idp, clientID, secret, scope string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		status, body := tryToken(idp, clientID, secret, scope)
		if token := readAccessToken(status, body); token != "" {
			return token
		}
		if time.Now().After(deadline) {
			t.Fatalf("the fork never issued the token of %s: %d %s", clientID, status, body)
		}
		time.Sleep(2 * time.Second)
	}
}

func issueToken(t *testing.T, idp, clientID, secret, scope string) string {
	t.Helper()
	status, body := requestToken(t, idp, clientID, secret, scope)
	token := readAccessToken(status, body)
	if token == "" {
		t.Fatalf("token for %s: %d %s", clientID, status, body)
	}
	return token
}

func requestToken(t *testing.T, idp, clientID, secret, scope string) (int, string) {
	t.Helper()
	status, body := tryToken(idp, clientID, secret, scope)
	if status == 0 {
		t.Fatalf("token endpoint: %s", body)
	}
	return status, body
}

func tryToken(idp, clientID, secret, scope string) (int, string) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}, "scope": {scope}}
	resp, err := http.PostForm(idp+"/api/login/oauth/access_token", form)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func readAccessToken(status int, body string) string {
	if status != http.StatusOK {
		return ""
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal([]byte(body), &out) != nil {
		return ""
	}
	return out.AccessToken
}

// startIssuer serves an OpenID provider's discovery document that answers answered as its issuer, its own URL
// when empty.
func startIssuer(t *testing.T, answered string) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		issuer := answered
		if issuer == "" {
			issuer = server.URL
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": issuer, "authorization_endpoint": server.URL + "/authorize",
			"token_endpoint": server.URL + "/token", "userinfo_endpoint": server.URL + "/userinfo", "jwks_uri": server.URL + "/jwks",
		})
	}))
	t.Cleanup(server.Close)
	return server
}

// checkIdentityProviders saves an oidc provider with the endpoints of its issuer's discovery and a google one, on
// the engine's own Custom and Google providers, and refuses an issuer that names another one without writing it.
func checkIdentityProviders(t *testing.T, f startedFork, tenant ids.UUID, admin personAPI) {
	t.Helper()
	issuer, impostor := startIssuer(t, ""), startIssuer(t, "https://someone-else.example.com")
	var types struct {
		Data []struct {
			Type string `json:"type"`
		} `json:"data"`
		RedirectURI string `json:"redirect_uri"`
	}
	callKagiAs(t, f, admin, http.MethodGet, "/v1/identity-provider-types", "", http.StatusOK, &types)
	if types.RedirectURI != consoleSSOCallback || len(types.Data) != 3 || types.Data[0].Type != "oidc" || types.Data[1].Type != "google" || types.Data[2].Type != "microsoft" {
		t.Fatalf("provider types = %+v", types.Data)
	}

	var created struct {
		Type        string `json:"type"`
		TokenURL    string `json:"token_url"`
		RedirectURI string `json:"redirect_uri"`
	}
	provider := `{"name":"corp-oidc","type":"oidc","issuer":"` + issuer.URL + `","client_id":"kumi","client_secret":"federation-secret"}`
	callKagiAs(t, f, admin, http.MethodPost, "/v1/identity-providers", provider, http.StatusCreated, &created)
	if created.Type != "oidc" || created.TokenURL != issuer.URL+"/token" || created.RedirectURI != consoleSSOCallback {
		t.Fatalf("created = %+v", created)
	}
	callKagiAs(t, f, admin, http.MethodPost, "/v1/identity-providers",
		`{"name":"impostor","type":"oidc","issuer":"`+impostor.URL+`","client_id":"kumi","client_secret":"s"}`, http.StatusBadRequest, nil)
	callKagiAs(t, f, admin, http.MethodPost, "/v1/identity-providers",
		`{"name":"google","type":"google","client_id":"kumi.apps.googleusercontent.com","client_secret":"google-secret"}`, http.StatusCreated, nil)

	rows := queryEngineSQL(t, f, `select string_agg(type || ' ' || custom_token_url, ',' order by name) from provider where name like '`+tenant.String()+`-idp-%'`)
	if rows != "Custom "+issuer.URL+"/token,Google " {
		t.Fatalf("engine providers = %q", rows)
	}
	var listed struct {
		Data []struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	callKagiAs(t, f, admin, http.MethodGet, "/v1/identity-providers", "", http.StatusOK, &listed)
	if len(listed.Data) != 2 {
		t.Fatalf("identity providers = %+v", listed.Data)
	}
}

func callAPI(t *testing.T, api, token, method, path, body string, want int, out any) {
	t.Helper()
	req, err := http.NewRequest(method, api+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d %s", method, path, resp.StatusCode, raw)
	}
	if out != nil {
		if err = json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
