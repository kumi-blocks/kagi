//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-license/go/license"
	"github.com/kumi-blocks/libs/kumi-license/go/license/licensetest"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"github.com/kumi-blocks/libs/kumi-testkit/go/pgtest"
	"github.com/kumi-blocks/libs/kumi-testkit/go/tenanttest"
)

// mamoriSourceEnv is the Mamori repository the test builds.
const mamoriSourceEnv = "KAGI_E2E_MAMORI_DIR"

// TestTheKuraDecidesInARealMamori has Kagi and Mamori agree on who the Kura is, in both installations: a person writes the
// policy of a ledger and connects the Kura, the Kura decides on it, an app of the tenant does not, and disconnecting ends it.
func TestTheKuraDecidesInARealMamori(t *testing.T) {
	source := os.Getenv(mamoriSourceEnv)
	if source == "" {
		t.Skipf("set %s to the Mamori repository", mamoriSourceEnv)
	}
	t.Run("saas", func(t *testing.T) {
		bff, kura := startConsoleBFF(t), startKura(t)
		f := startForkWith(context.Background(), t, forkOptions{env: append(resetEnv("env"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks)})
		f.restart(t, "KAGI_SERVICES=kanri="+f.kanri.jwks+",kura="+kura.jwks)
		waitForLog(t, f, "connections reconciled")
		operator := enterOperator(t, f, bff)
		acme, neighbour := ids.NewV7(), ids.NewV7()
		for _, tenant := range []ids.UUID{acme, neighbour} {
			callAPI(t, f.api, issueKanriToken(t, f), http.MethodPut, "/v1/tenants/"+tenant.String(), `{"status":"active","products":["kura","mamori"],"version":1}`, http.StatusOK, nil)
		}
		admin := inviteAdmin(t, f, bff, operator, acme, "ana@acme.test")
		checkTheKuraDecides(t, f, kura, bff, admin.session, startRealMamori(t, f, source, "saas", acme, neighbour), acme, neighbour)
	})
	t.Run("byoc", func(t *testing.T) {
		bff, kura := startConsoleBFF(t), startKura(t)
		f := startForkWith(context.Background(), t, forkOptions{
			env: append(resetEnv("env"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks, "KUMI_INSTALLATION=byoc", "KAGI_SERVICES=kura="+kura.jwks),
		})
		checkFirstJWKS(t, f)
		waitForLog(t, f, backfilledLine)
		waitForLog(t, f, bootstrapAdminLine)
		session := signInWithTOTP(t, f, bff, bootstrapEmail, bootstrapPass)
		checkTheKuraDecides(t, f, kura, bff, session, startRealMamori(t, f, source, "byoc", f.platform), f.platform, ids.NewV7())
	})
}

func checkTheKuraDecides(t *testing.T, f startedFork, kura kuraService, bff consoleBFF, session consoleSession, mamoriURL string, tenant, neighbour ids.UUID) {
	kura.connect(t, f)
	ledger := "kura:" + ids.NewV7().String()
	request := func(context string) string {
		return `{"context":"` + context + `","operation":"transfer","asset":"BRL","amount":"600","source":{"account":"a"}}`
	}
	decide := func(tenant ids.UUID, key string) (int, map[string]any) {
		return kura.call(t, mamoriURL, tenant, "/mamori/v1/decisions", key, request(ledger))
	}
	if status, _ := decide(tenant, "early"); status != 0 {
		t.Fatalf("the Kura reached Mamori without a connection: %d", status)
	}

	grant := bff.refreshToken(t, f, session.clientID, session.grant.RefreshToken, "urn:kumi:mamori", session.key)
	if grant.AccessToken == "" {
		t.Fatalf("no token for Mamori: %+v", grant)
	}
	mamori, author := f, personAPI{token: grant.AccessToken, key: session.key}
	mamori.api = mamoriURL
	var policy struct {
		ID string `json:"id"`
	}
	callKagiAs(t, mamori, author, http.MethodPost, "/mamori/v1/policies", `{"name":"ledger","rules":[],"limits":[{"code":"account","measure":"amount",
		"asset":"BRL","period":"day","timezone":"America/Sao_Paulo","per":"account","ceiling":"1000","on_exceed":"deny"}]}`, http.StatusCreated, &policy)
	callKagiAs(t, mamori, author, http.MethodPost, "/mamori/v1/policies/"+policy.ID+"/publish", `{"revision":1}`, http.StatusOK, nil)
	for _, name := range []string{ledger, "pix"} {
		callKagiAs(t, mamori, author, http.MethodPut, "/mamori/v1/contexts/"+name, `{"policy_id":"`+policy.ID+`","mode":"enforce","revision":0}`, http.StatusOK, nil)
	}

	session.grant = grant
	person := openKagiAPI(t, f, bff, session)
	callKagiAs(t, f, person, http.MethodPut, kuraConnectionAPI, "", http.StatusOK, nil)
	var decision map[string]any
	waitFor(t, "the Kura to decide", func() error {
		status, body := decide(tenant, "first")
		if status != http.StatusCreated {
			return fmt.Errorf("mamori: %d %v", status, body)
		}
		decision = body
		return nil
	})
	if decision["outcome"] != "allow" {
		t.Fatalf("decision = %v", decision)
	}
	if _, second := decide(tenant, "second"); second["outcome"] != "deny" {
		t.Fatalf("a decision past the ceiling = %v", second)
	}
	if status, body := kura.call(t, mamoriURL, tenant, "/mamori/v1/decisions/"+decision["id"].(string)+"/confirm", "", `{"attempt":1}`); status != http.StatusOK {
		t.Fatalf("confirm = %d %v", status, body)
	}
	if status, body := kura.call(t, mamoriURL, tenant, "/mamori/v1/decisions", "pix", request("pix")); body["code"] != "MAMORI-0006" {
		t.Fatalf("the Kura in the context of an app = %d %v", status, body)
	}
	if status, body := kura.call(t, mamoriURL, tenant, "/mamori/v1/policies", "", `{}`); status != http.StatusForbidden {
		t.Fatalf("the Kura in the policies = %d %v", status, body)
	}
	if status, _ := decide(neighbour, "neighbour"); status != 0 {
		t.Fatalf("the connection of one tenant reached Mamori for another: %d", status)
	}

	var app appCredentials
	callKagiAs(t, f, person, http.MethodPost, "/v1/apps", `{"name":"gateway","scopes":["mamori:decisions:write"]}`, http.StatusCreated, &app)
	key := newDPoPKey(t)
	out := postToken(t, f.idp, url.Values{"grant_type": {"client_credentials"}, "client_id": {app.ClientID}, "client_secret": {app.ClientSecret}, "scope": {decisionsScope}},
		key.prove(t, http.MethodPost, f.idp+tokenPath, ""))
	if status, body := callAsApp(t, mamoriURL, out.AccessToken, key, request(ledger)); body["code"] != "MAMORI-0006" {
		t.Fatalf("an app in the context of a ledger = %d %v", status, body)
	}
	if status, body := callAsApp(t, mamoriURL, out.AccessToken, key, request("pix")); status != http.StatusCreated {
		t.Fatalf("an app in its own context = %d %v", status, body)
	}

	callKagiAs(t, f, person, http.MethodDelete, kuraConnectionAPI, "", http.StatusNoContent, nil)
	waitFor(t, "Mamori to refuse the Kura", func() error {
		if status, _ := decide(tenant, "late"); status != 0 && status != http.StatusUnauthorized {
			return errNotYet
		}
		return nil
	})
}

// call sends body as the Kura does and answers the status, 0 when Kagi gave it no token.
func (k kuraService) call(t *testing.T, base string, tenant ids.UUID, path, key, body string) (int, map[string]any) {
	t.Helper()
	calls, err := (*k.client).NewHTTPClient(base)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(tenancy.WithTenant(t.Context(), tenancy.Tenant{ID: tenant}), http.MethodPost, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	return readAnswer(t, calls, req)
}

func callAsApp(t *testing.T, base, token string, key dpopKey, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"/mamori/v1/decisions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "app")
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", key.prove(t, http.MethodPost, req.URL.String(), token))
	return readAnswer(t, http.DefaultClient, req)
}

func readAnswer(t *testing.T, client *http.Client, req *http.Request) (int, map[string]any) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err = json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("answer %d: %s", resp.StatusCode, raw)
	}
	return resp.StatusCode, out
}

// startRealMamori builds Mamori from source and runs it on the broker of the fork, with the tenants and a license of its
// own, and answers its address.
func startRealMamori(t *testing.T, f startedFork, source, installation string, tenants ...ids.UUID) string {
	t.Helper()
	ctx, dir := context.Background(), t.TempDir()
	binary := filepath.Join(dir, "mamori")
	build := exec.Command("go", "build", "-tags", "kumi_dev", "-o", binary, "./cmd/core-mamori")
	build.Dir = source
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build Mamori: %v\n%s", err, out)
	}
	pg, err := pgtest.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Terminate)
	const jobsRole = "mamori_jobs"
	if err = pg.Exec(ctx, "CREATE ROLE "+jobsRole+" LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '"+jobsRole+"'"); err != nil {
		t.Fatal(err)
	}
	db, err := pg.CreateDatabase(ctx, "mamori")
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := url.Parse(db.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	jobs.User = url.UserPassword(jobsRole, jobsRole)
	if err = f.broker.CreateTopics(ctx, 1, "mamori.decision.v1", "mamori.review.v1", "mamori.policy.v1", "mamori.audit.v1"); err != nil {
		t.Fatal(err)
	}

	registry := tenanttest.NewFixture("mamori", 0)
	for _, id := range tenants {
		registry.AddTenant(tenancy.Tenant{ID: id})
	}
	tenantsFile, licenseFile, trustedFile := filepath.Join(dir, "tenants.json"), filepath.Join(dir, "license.jwt"), filepath.Join(dir, "trusted_keys.json")
	if err = registry.WriteFile(tenantsFile); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tenantsFile)
	if err != nil {
		t.Fatal(err)
	}
	issuer := licensetest.NewIssuer(t)
	contract := licensetest.BuildLicense([]string{"mamori"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	contract.RegistrySHA256 = license.HashRegistry(raw)
	trusted, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: issuer.BuildTrustedKeys()[issuer.KeyID()], KeyID: issuer.KeyID()}}})
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string][]byte{licenseFile: issuer.Issue(t, contract), trustedFile: trusted} {
		if err = os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	addr, admin := fmt.Sprintf("127.0.0.1:%d", freePort(t)), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	base := "http://" + addr
	brokers := strings.Join(f.broker.Seeds, ",")
	env := append(os.Environ(),
		"DATABASE_URL="+db.AppURL, "DATABASE_MIGRATION_URL="+db.AdminURL, "MAMORI_JOBS_DATABASE_URL="+jobs.String(),
		"DATABASE_APP_ROLE="+pgtest.AppRole, "DATABASE_JOBS_ROLE="+jobsRole, "DATABASE_SCHEMA=mamori",
		"KAFKA_BROKERS="+brokers, "AUTH_REVOCATION_BROKERS="+brokers,
		"AUTH_JWKS_URL="+f.idp+"/.well-known/access-token-jwks", "AUTH_ISSUER="+f.idp, "AUTH_AUDIENCE=mamori", "AUTH_DPOP_ORIGINS="+base,
		"KUMI_INSTALLATION="+installation, "TENANCY_TENANT_ID="+f.platform.String(), "TENANCY_FEED=file", "TENANCY_FEED_FILE="+tenantsFile,
		"LICENSE_FILE="+licenseFile, "LICENSE_DEV_TRUSTED_KEYS_FILE="+trustedFile,
		"HTTP_ADDR="+addr, "ADMIN_ADDR="+admin, "OTEL_SDK_DISABLED=true", "DEPLOYMENT_ENV=local",
	)
	migrate := exec.Command(binary, "migrate", "up")
	migrate.Env = env
	if out, migrateErr := migrate.CombinedOutput(); migrateErr != nil {
		t.Fatalf("migrate Mamori: %v\n%s", migrateErr, out)
	}
	logPath := filepath.Join(dir, "mamori.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, logFile, logFile
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = logFile.Close()
		if t.Failed() {
			out, _ := os.ReadFile(logPath)
			t.Logf("mamori log:\n%s", tail(string(out), 6000))
		}
	})
	waitFor(t, "Mamori to be ready", func() error {
		resp, err := http.Get("http://" + admin + "/readyz")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			return fmt.Errorf("%d %s", resp.StatusCode, body)
		}
		return nil
	})
	return base
}
