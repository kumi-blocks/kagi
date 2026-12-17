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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	tenantsrest "github.com/kumi-blocks/libs/kumi-hashira-client/go/tenants/v1/rest"
	"github.com/kumi-blocks/libs/kumi-store/go/outbox"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/provisioning"
	"github.com/kumi-blocks/libs/kumi-testkit/go/kafkatest"
	"github.com/kumi-blocks/libs/kumi-testkit/go/pgtest"
	"github.com/twmb/franz-go/pkg/kgo"
)

const (
	platformSecret = "platform-admin-secret-for-the-e2e"
	bootstrapAdmin = "root"
	bootstrapPass  = "correct horse battery staple"
	signingRing    = "kumi-access"
	cipherKey      = "kagi-cipher"
	tenantTopic    = "hashira.tenant.v1"
	kuraScope      = "kura:ledgers:read"
)

type fork struct {
	idp      string
	api      string
	platform ids.UUID
	log      string
	keysDir  string
	mailpit  mailpit
}

type mailpit struct {
	host     string
	smtpPort int
	api      string
}

// TestForkIssuesAndAdministersTenantsEndToEnd runs the fork's binary against Postgres and Redpanda. One origin
// serves /v1 and the protocol, and the identity provider's administration answers 404. The first admin comes from
// the configuration; Hashira provisions a tenant, the tenant gets an M2M app through /v1, its token passes
// kumi-auth through the access token JWKS, a federated identity provider is configured through /v1, and a
// suspension stops the issuance.
func TestForkIssuesAndAdministersTenantsEndToEnd(t *testing.T) {
	ctx := context.Background()
	f := startFork(t, ctx)
	broker := f.broker
	producer, err := kgo.NewClient(kgo.SeedBrokers(broker.Seeds...))
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()

	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:tenants:write kagi:users:read")
	checkOneAPI(t, f.idp)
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
	provisionTenant(t, producer, broker, f.platform, tenant)

	var adminApp struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	callAPI(t, f.api, platformToken, http.MethodPost, "/v1/tenants/"+tenant.String()+"/admin-apps", `{"name":"first admin"}`, http.StatusCreated, &adminApp)
	adminToken := issueToken(t, f.idp, adminApp.ClientID, adminApp.ClientSecret, "kagi:apps:write kagi:idps:write kagi:idps:read")

	var m2m struct {
		ClientID     string   `json:"client_id"`
		ClientSecret string   `json:"client_secret"`
		Audiences    []string `json:"audiences"`
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/apps", `{"name":"kura client","scopes":["`+kuraScope+`"]}`, http.StatusCreated, &m2m)
	token := issueToken(t, f.idp, m2m.ClientID, m2m.ClientSecret, kuraScope)

	verifier, err := auth.NewVerifier(auth.NewRemoteKeySet(f.idp+"/.well-known/access-token-jwks"), f.idp, m2m.Audiences[0], 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifier.Verify(ctx, token)
	if err != nil {
		t.Fatalf("kumi-auth refused the fork's token: %v", err)
	}
	if claims.TenantID != tenant || len(claims.Scopes) != 1 || claims.Scopes[0] != kuraScope {
		t.Fatalf("claims = %+v", claims)
	}

	provider := `{"name":"corp-oidc","issuer":"https://idp.example.com","client_id":"kumi","client_secret":"federation-secret",` +
		`"authorization_url":"https://idp.example.com/authorize","token_url":"https://idp.example.com/token","userinfo_url":"https://idp.example.com/userinfo"}`
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/identity-providers", provider, http.StatusCreated, nil)
	var listed struct {
		Data []struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	callAPI(t, f.api, adminToken, http.MethodGet, "/v1/identity-providers", "", http.StatusOK, &listed)
	if len(listed.Data) != 1 || listed.Data[0].Name != "corp-oidc" {
		t.Fatalf("identity providers = %+v", listed.Data)
	}

	settingsToken := issueToken(t, f.idp, adminApp.ClientID, adminApp.ClientSecret,
		"kagi:messaging:read kagi:messaging:write kagi:policies:read kagi:policies:write kagi:branding:read kagi:branding:write kagi:users:write")
	checkLoginSettings(t, f, tenant, settingsToken)
	checkSigningKeys(t, f)
	checkTokenSecurity(t, f, tenant, adminToken, settingsToken)

	publishTenantEvent(t, producer, f.platform, tenant, "hashira.tenant.suspended.v1", "suspended", 2)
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

type startedFork struct {
	fork
	broker *kafkatest.Broker
}

type forkOptions struct {
	webBuild string
	env      []string
}

func startFork(t *testing.T, ctx context.Context) startedFork {
	t.Helper()
	return startForkWith(t, ctx, forkOptions{})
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
	topics := []string{provisioning.DefaultRequestTopic, provisioning.DefaultReplyTopic, tenantTopic, "kagi.access.v1", "kagi.key.v1"}
	if err = broker.CreateTopics(ctx, 1, topics...); err != nil {
		t.Fatal(err)
	}
	if _, err = pg.CreateDatabase(ctx, "casdoor"); err != nil {
		t.Fatal(err)
	}
	kagiDB, err := pg.CreateDatabase(ctx, "kagi")
	if err != nil {
		t.Fatal(err)
	}

	mail := startMailpit(t, ctx)

	dir := t.TempDir()
	binary := filepath.Join(dir, "kagi")
	build := exec.Command("go", "build", "-tags", "kumi", "-o", binary, ".")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the fork: %v\n%s", err, out)
	}
	idpPort, adminPort := freePort(t), freePort(t)
	writeConf(t, dir, idpPort)
	if opts.webBuild == "" {
		writeFile(t, filepath.Join(dir, "web", "build", "index.html"), []byte("<!doctype html><title>login</title>"))
	} else if err = os.MkdirAll(filepath.Join(dir, "web"), 0o700); err != nil {
		t.Fatal(err)
	} else if err = os.Symlink(opts.webBuild, filepath.Join(dir, "web", "build")); err != nil {
		t.Fatal(err)
	}
	keysDir := writeKeys(t, dir)

	platform := ids.NewV7()
	idp := fmt.Sprintf("http://localhost:%d", idpPort)
	cmd := exec.Command(binary)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"driverName=postgres",
		"dataSourceName="+casdoorDataSource(t, pg.AdminURL, "casdoor"),
		"dbName=casdoor",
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
		"KAGI_PLATFORM_ADMIN_SECRET="+platformSecret,
		"KAGI_KEYS_RECONCILE_EVERY=2s",
		"KAGI_KEYS_ACTIVATION_DELAY=3s",
		"KAGI_CONSOLE_REDIRECT_URIS="+consoleURI,
		"KAGI_MESSAGING_PRIVATE_HOSTS=true",
		"KAGI_BOOTSTRAP_ADMIN_USERNAME="+bootstrapAdmin,
		"KAGI_BOOTSTRAP_ADMIN_EMAIL=root@example.com",
		"KAGI_BOOTSTRAP_ADMIN_PASSWORD="+bootstrapPass,
		"AUTH_ISSUER="+idp,
		"TENANCY_MODE=single",
		"TENANCY_TENANT_ID="+platform.String(),
		"TENANCY_SCHEMA=kumi",
		fmt.Sprintf("ADMIN_ADDR=:%d", adminPort),
	)
	cmd.Env = append(cmd.Env, opts.env...)
	logPath := filepath.Join(dir, "fork.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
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
	return startedFork{fork: fork{idp: idp, api: idp, platform: platform, log: logPath, keysDir: keysDir, mailpit: mail}, broker: broker}
}

// checkOneAPI proves the identity provider's administration is gone for everyone while the protocol stays.
func checkOneAPI(t *testing.T, idp string) {
	t.Helper()
	paths := []string{
		"/api/get-organizations?owner=admin", "/api/get-users?owner=built-in", "/api/get-certs?owner=admin", "/api/add-application",
		"/organizations", "/swagger/", "/api/get-ldaps?owner=built-in", "/api/sync-ldap-users", "/ldap/built-in/x",
		"/api/get-email-and-phone?organization=built-in&username=" + bootstrapAdmin,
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

func casdoorDataSource(t *testing.T, adminURL, database string) string {
	t.Helper()
	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	return fmt.Sprintf("user=%s password=%s host=%s port=%s sslmode=disable dbname=%s", u.User.Username(), password, u.Hostname(), u.Port(), database)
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

func provisionTenant(t *testing.T, producer *kgo.Client, broker *kafkatest.Broker, platform, tenant ids.UUID) {
	t.Helper()
	cluster, database := "main", "kumi"
	req := tenantsrest.ProvisioningRequest{
		RunId: tenantsrest.Id(ids.NewV7()), TenantId: tenantsrest.Id(tenant), Block: "kagi", Action: tenantsrest.Provision,
		Mode: tenantsrest.Shared, Placement: tenantsrest.BlockPlacement{Schema: "tenant_e2e", TopicPrefix: "e2e.", Cluster: &cluster, Database: &database},
		TenantVersion: 1, Attempt: 1,
	}
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	produce(t, producer, outbox.Message{
		ID: ids.NewV7(), TenantID: platform, AggregateType: "provisioning", AggregateID: tenant.String(),
		EventType: provisioning.RequestedType, Topic: provisioning.DefaultRequestTopic, Payload: payload, CreatedAt: time.Now(),
	})
	record := broker.ReadRecords(t, provisioning.DefaultReplyTopic, 1)[0]
	headers := kafkatest.ReadHeaders(record)
	if headers[cloudevent.HeaderType] != provisioning.CompletedType || string(record.Key) != tenant.String() {
		t.Fatalf("provisioning reply: key = %s headers = %v body = %s", record.Key, headers, record.Value)
	}
}

func publishTenantEvent(t *testing.T, producer *kgo.Client, platform, tenant ids.UUID, eventType, status string, version int64) {
	t.Helper()
	payload := fmt.Sprintf(`{"id":%q,"status":%q,"version":%d}`, tenant.String(), status, version)
	produce(t, producer, outbox.Message{
		ID: ids.NewV7(), TenantID: platform, AggregateType: "tenant", AggregateID: tenant.String(),
		EventType: eventType, Topic: tenantTopic, Payload: []byte(payload), CreatedAt: time.Now(),
	})
}

func produce(t *testing.T, producer *kgo.Client, m outbox.Message) {
	t.Helper()
	record, err := cloudevent.BuildRecord("kumi/platform-hashira", m)
	if err != nil {
		t.Fatal(err)
	}
	if err = producer.ProduceSync(context.Background(), record).FirstErr(); err != nil {
		t.Fatal(err)
	}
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
			t.Fatalf("the fork never issued the platform admin token: %d %s", status, body)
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
