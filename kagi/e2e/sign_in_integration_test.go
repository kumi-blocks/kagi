//go:build integration

package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/pquerna/otp/totp"
)

const (
	consoleKeyID  = "console-e2e"
	forwardedFor  = "203.0.113.250"
	signInCodeTTL = 10 * time.Second
	timingRuns    = 7

	backfilledLine = "sign-in emails backfilled"
	// bootstrapAdminLine says the person of the configuration can sign in.
	bootstrapAdminLine = "operator of the configuration created"
)

// consoleBFF is the console's BFF as Kagi sees it: the keys at KAGI_CONSOLE_JWKS_URI sign its assertions on
// /v1/sign-in and at the token endpoint.
type consoleBFF struct {
	key  *ecdsa.PrivateKey
	jwks string
}

func startConsoleBFF(t *testing.T) consoleBFF {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: consoleKeyID, Algorithm: string(jose.ES256), Use: "sig"}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(server.Close)
	return consoleBFF{key: key, jwks: server.URL}
}

func signAssertion(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: consoleKeyID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func buildClientClaims(iss string, audience []string, clientIP string, lifetime time.Duration) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": iss, "sub": iss, "aud": audience, "jti": ids.NewV7().String(), "iat": now.Unix(), "exp": now.Add(lifetime).Unix(),
		"client_ip": clientIP, "user_agent": "e2e",
	}
}

func (c consoleBFF) assert(t *testing.T, f startedFork, clientIP string) string {
	t.Helper()
	return signAssertion(t, c.key, buildClientClaims("console", []string{f.idp}, clientIP, 30*time.Second))
}

type signInAnswer struct {
	status int
	body   map[string]any
	raw    string
	took   time.Duration
}

func (a signInAnswer) expect(t *testing.T, status int, code string) signInAnswer {
	t.Helper()
	if a.status != status || (code != "" && a.body["code"] != code) {
		t.Fatalf("status %d (want %d %s): %s", a.status, status, code, a.raw)
	}
	return a
}

func callSignIn(t *testing.T, f startedFork, step, assertion string, body map[string]any) signInAnswer {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, f.api+"/v1/sign-in/"+step, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", forwardedFor)
	if assertion != "" {
		req.Header.Set("Kumi-Client-Assertion", assertion)
	}
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	answer := signInAnswer{status: resp.StatusCode, raw: string(out), took: time.Since(start)}
	_ = json.Unmarshal(out, &answer.body)
	return answer
}

func (c consoleBFF) signIn(t *testing.T, f startedFork, step, clientIP string, body map[string]any) signInAnswer {
	t.Helper()
	return callSignIn(t, f, step, c.assert(t, f, clientIP), body)
}

// pkce is what the BFF keeps for one sign-in: the PKCE verifier and the DPoP key its code is bound to (dpop_jkt).
type pkce struct {
	verifier, challenge string
	key                 dpopKey
}

func newPKCE() pkce {
	verifier := ids.NewV7().String() + ids.NewV7().String()
	sum := sha256.Sum256([]byte(verifier))
	return pkce{verifier: verifier, challenge: base64.RawURLEncoding.EncodeToString(sum[:]), key: drawDPoPKey()}
}

func (c consoleBFF) startSignIn(t *testing.T, f startedFork, clientIP, email, password string, p pkce) signInAnswer {
	t.Helper()
	return c.signIn(t, f, "password", clientIP, map[string]any{
		"email": email, "password": password, "code_challenge": p.challenge, "nonce": "e2e-nonce", "dpop_jkt": p.key.jkt,
	})
}

// exchangeCode trades the code at the token endpoint as the BFF does: PKCE, the tenant console's private_key_jwt and
// a DPoP proof.
func (c consoleBFF) exchangeCode(t *testing.T, f startedFork, clientID, code string, p pkce, key dpopKey) tokenResponse {
	t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code}, "code_verifier": {p.verifier},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {signAssertion(t, c.key, buildClientClaims(clientID, []string{f.idp, f.idp + tokenPath}, "198.51.100.1", 30*time.Second))},
	}
	return postToken(t, f.idp, form, key.prove(t, http.MethodPost, f.idp+tokenPath, ""))
}

// TestConsoleSignInEndToEnd runs the console's sign-in of ADR 30 against the fork: the email finds the tenant, the
// temporary password changes before the TOTP enrolment, the code is exchanged once with DPoP, and the limits count the
// assertion's client_ip, never X-Forwarded-For.
func TestConsoleSignInEndToEnd(t *testing.T) {
	ctx := context.Background()
	bff := startConsoleBFF(t)
	f := startForkWith(t, ctx, forkOptions{env: []string{
		"KAGI_CONSOLE_JWKS_URI=" + bff.jwks,
		"KAGI_SIGN_IN_CODE_TTL=" + signInCodeTTL.String(),
	}})
	platformToken := waitForPlatformToken(t, f, "kagi:users:read")
	waitForLog(t, f, backfilledLine)

	tenant := ids.NewV7()
	provisionTenant(t, f, tenant)
	admin := seedAdminApp(t, f, tenant)
	adminToken := waitForToken(t, f.idp, admin.ClientID, admin.ClientSecret, "kagi:users:write kagi:users:status kagi:audit:read")

	anaEmail := "ana@acme.test"
	var ana struct {
		TemporaryPassword string `json:"temporary_password"`
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", `{"username":"ana","email":"`+anaEmail+`","profiles":["auditor"]}`, http.StatusCreated, &ana)
	createPerson(t, f, adminToken, "lock", "lock@acme.test")
	for i := range timingRuns {
		createPerson(t, f, adminToken, fmt.Sprintf("timing%d", i), fmt.Sprintf("timing%d@acme.test", i))
	}

	t.Run("email_unavailable on create", func(t *testing.T) {
		checkEmailUnavailable(t, f, adminToken, "ANA@acme.test")
		checkEmailUnavailable(t, f, adminToken, " ANA@acme.test ")
		checkSignInEmailIndex(t, f, adminToken)
	})
	t.Run("assertion checks", func(t *testing.T) {
		checkConsoleAssertion(t, f, bff)
	})
	t.Run("discover answers alike", func(t *testing.T) {
		known := bff.signIn(t, f, "discover", "198.51.100.10", map[string]any{"email": anaEmail}).expect(t, http.StatusOK, "")
		unknown := bff.signIn(t, f, "discover", "198.51.100.10", map[string]any{"email": "ghost@acme.test"}).expect(t, http.StatusOK, "")
		if known.raw != unknown.raw || known.body["password"] != true {
			t.Fatalf("known %s, unknown %s", known.raw, unknown.raw)
		}
	})

	var totpSecret, recoveryCode, anaPassword string
	t.Run("first sign-in changes the password and enrols TOTP", func(t *testing.T) {
		totpSecret, recoveryCode, anaPassword = checkFirstSignIn(t, f, bff, anaEmail, ana.TemporaryPassword)
	})
	t.Run("a passcode signs in once", func(t *testing.T) {
		checkPasscodeOnce(t, f, bff, anaEmail, anaPassword, totpSecret)
	})
	t.Run("code is single-use and expires", func(t *testing.T) {
		checkCodeOnceAndExpiry(t, f, bff, anaEmail, anaPassword, totpSecret)
	})
	t.Run("a refused resource keeps the grant", func(t *testing.T) {
		checkRefusedResourceKeepsTheGrant(t, f, bff, anaEmail, anaPassword, totpSecret)
	})
	t.Run("recovery code works once", func(t *testing.T) {
		recovery := map[string]any{"recovery_code": recoveryCode}
		if passed := countParallelMFA(t, f, bff, anaEmail, anaPassword, 80, 4, recovery, "KAGI-0017"); passed != 1 {
			t.Fatalf("%d of 4 parallel sign-ins passed with one recovery code", passed)
		}
		verifyMFA(t, f, bff, anaEmail, anaPassword, "198.51.100.23", recovery).expect(t, http.StatusUnauthorized, "KAGI-0017")
	})
	t.Run("expired temporary password", func(t *testing.T) {
		checkExpiredTemporaryPassword(t, f, bff, adminToken, tenant)
	})
	t.Run("wrong password and unknown email answer alike", func(t *testing.T) {
		checkSameRefusal(t, f, bff)
	})
	t.Run("email lockout", func(t *testing.T) {
		checkEmailLockout(t, f, bff)
	})
	t.Run("assertion IP lockout ignores X-Forwarded-For", func(t *testing.T) {
		p := newPKCE()
		for i := range 20 {
			bff.startSignIn(t, f, "198.51.100.99", fmt.Sprintf("ip%d@acme.test", i), "x", p).expect(t, http.StatusUnauthorized, "KAGI-0014")
		}
		bff.startSignIn(t, f, "198.51.100.99", "ip-last@acme.test", "x", p).expect(t, http.StatusTooManyRequests, "KAGI-0016")
		bff.startSignIn(t, f, "198.51.100.98", "ip-last@acme.test", "x", p).expect(t, http.StatusUnauthorized, "KAGI-0014")
	})
	t.Run("audit takes the assertion IP", func(t *testing.T) {
		checkSignInAudit(t, f, adminToken)
	})
	t.Run("wrong codes lock the second factor", func(t *testing.T) {
		checkMFALock(t, f, bff, adminToken, platformToken, anaEmail, anaPassword, totpSecret)
	})
	t.Run("restarts and repeated emails", func(t *testing.T) {
		checkRepeatedEmails(t, f, bff, adminToken, platformToken)
	})
}

func createPerson(t *testing.T, f startedFork, adminToken, username, email string) {
	t.Helper()
	body := fmt.Sprintf(`{"username":%q,"email":%q,"password":%q,"profiles":["auditor"]}`, username, email, userPassword)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", body, http.StatusCreated, nil)
}

func checkEmailUnavailable(t *testing.T, f startedFork, adminToken, email string) {
	t.Helper()
	var problem struct {
		Code string `json:"code"`
	}
	body := fmt.Sprintf(`{"username":"ana2","email":%q,"profiles":["auditor"]}`, email)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", body, http.StatusConflict, &problem)
	if problem.Code != "KAGI-0020" {
		t.Fatalf("code = %s", problem.Code)
	}
}

func checkConsoleAssertion(t *testing.T, f startedFork, bff consoleBFF) {
	t.Helper()
	body := map[string]any{"email": "ghost@acme.test"}
	callSignIn(t, f, "discover", "", body).expect(t, http.StatusUnauthorized, "")

	replayed := bff.assert(t, f, "198.51.100.11")
	callSignIn(t, f, "discover", replayed, body).expect(t, http.StatusOK, "")
	callSignIn(t, f, "discover", replayed, body).expect(t, http.StatusUnauthorized, "")

	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := signAssertion(t, stranger, buildClientClaims("console", []string{f.idp}, "198.51.100.11", 30*time.Second))
	callSignIn(t, f, "discover", forged, body).expect(t, http.StatusUnauthorized, "")

	expired := buildClientClaims("console", []string{f.idp}, "198.51.100.11", 30*time.Second)
	expired["iat"], expired["exp"] = time.Now().Add(-2*time.Minute).Unix(), time.Now().Add(-time.Minute).Unix()
	callSignIn(t, f, "discover", signAssertion(t, bff.key, expired), body).expect(t, http.StatusUnauthorized, "")

	longLived := signAssertion(t, bff.key, buildClientClaims("console", []string{f.idp}, "198.51.100.11", 10*time.Minute))
	callSignIn(t, f, "discover", longLived, body).expect(t, http.StatusUnauthorized, "")

	elsewhere := signAssertion(t, bff.key, buildClientClaims("console", []string{"https://other.kumi.test"}, "198.51.100.11", 30*time.Second))
	callSignIn(t, f, "discover", elsewhere, body).expect(t, http.StatusUnauthorized, "")
}

// checkFirstSignIn answers the TOTP secret, the recovery code and the new password of the person.
func checkFirstSignIn(t *testing.T, f startedFork, bff consoleBFF, email, temporary string) (string, string, string) {
	t.Helper()
	const ip = "198.51.100.20"
	p := newPKCE()
	step := bff.startSignIn(t, f, ip, email, temporary, p).expect(t, http.StatusOK, "")
	if step.body["next"] != "password_change" {
		t.Fatalf("step = %s", step.raw)
	}
	token := step.body["flow_token"]
	bff.signIn(t, f, "mfa/setup", ip, map[string]any{"flow_token": token, "type": "app"}).expect(t, http.StatusUnauthorized, "KAGI-0018")
	newPassword := "Ana New Passphrase 2026"
	step = bff.signIn(t, f, "password-change", ip, map[string]any{"flow_token": token, "new_password": newPassword}).expect(t, http.StatusOK, "")
	if step.body["next"] != "mfa_setup" {
		t.Fatalf("step = %s", step.raw)
	}
	setup := bff.signIn(t, f, "mfa/setup", ip, map[string]any{"flow_token": token, "type": "app"}).expect(t, http.StatusOK, "")
	secret, _ := setup.body["secret"].(string)
	if secret == "" {
		t.Fatalf("setup = %s", setup.raw)
	}
	bff.signIn(t, f, "mfa/confirm", ip, map[string]any{"flow_token": token, "passcode": "000000"}).expect(t, http.StatusUnauthorized, "KAGI-0017")
	done := bff.signIn(t, f, "mfa/confirm", ip, map[string]any{"flow_token": token, "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
	codes, _ := done.body["recovery_codes"].([]any)
	if len(codes) == 0 {
		t.Fatalf("done = %s", done.raw)
	}
	key := p.key
	clientID, _ := done.body["client_id"].(string)
	tokens := bff.exchangeCode(t, f, clientID, done.body["code"].(string), p, key)
	if tokens.AccessToken == "" {
		t.Fatalf("exchange = %+v", tokens)
	}
	bff.signIn(t, f, "mfa/confirm", ip, map[string]any{"flow_token": token, "passcode": "123456"}).expect(t, http.StatusUnauthorized, "KAGI-0018")
	claims, _ := readClaims(t, tokens.AccessToken)
	for _, method := range []string{"pwd", "otp", "mfa"} {
		if !slices.Contains(claims.AMR, method) {
			t.Fatalf("amr = %v, want %s", claims.AMR, method)
		}
	}
	if claims.Cnf == nil || claims.Cnf.JKT != key.jkt {
		t.Fatalf("the token is not bound to the DPoP key: %+v", claims.Cnf)
	}
	return secret, codes[0].(string), newPassword
}

func checkCodeOnceAndExpiry(t *testing.T, f startedFork, bff consoleBFF, email, password, secret string) {
	t.Helper()
	const ip = "198.51.100.21"
	p := newPKCE()
	step := bff.startSignIn(t, f, ip, email, password, p).expect(t, http.StatusOK, "")
	if step.body["next"] != "mfa" {
		t.Fatalf("step = %s", step.raw)
	}
	done := bff.signIn(t, f, "mfa/verify", ip, map[string]any{"flow_token": step.body["flow_token"], "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
	clientID, code := done.body["client_id"].(string), done.body["code"].(string)
	if other := bff.exchangeCode(t, f, clientID, code, p, newDPoPKey(t)); other.AccessToken != "" || other.Error != "invalid_dpop_proof" {
		t.Fatalf("a proof of another key than dpop_jkt redeemed the code: %+v", other)
	}
	key := p.key
	if first := bff.exchangeCode(t, f, clientID, code, p, key); first.AccessToken == "" {
		t.Fatalf("exchange = %+v", first)
	}
	if again := bff.exchangeCode(t, f, clientID, code, p, key); again.AccessToken != "" || again.Error == "" {
		t.Fatalf("the code was exchanged twice: %+v", again)
	}

	p = newPKCE()
	step = bff.startSignIn(t, f, ip, email, password, p).expect(t, http.StatusOK, "")
	done = bff.signIn(t, f, "mfa/verify", ip, map[string]any{"flow_token": step.body["flow_token"], "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
	time.Sleep(signInCodeTTL + 2*time.Second)
	if late := bff.exchangeCode(t, f, clientID, done.body["code"].(string), p, p.key); late.AccessToken != "" || late.Error == "" {
		t.Fatalf("the code was exchanged after %s: %+v", signInCodeTTL, late)
	}
}

// openMFAFlow answers the token of a sign-in that waits for the second factor.
func openMFAFlow(t *testing.T, f startedFork, bff consoleBFF, email, password, ip string, stepUp bool) string {
	t.Helper()
	p := newPKCE()
	step := bff.signIn(t, f, "password", ip, map[string]any{
		"email": email, "password": password, "code_challenge": p.challenge, "nonce": "e2e-nonce", "dpop_jkt": p.key.jkt, "step_up": stepUp,
	}).expect(t, http.StatusOK, "")
	if step.body["next"] != "mfa" {
		t.Fatalf("step = %s", step.raw)
	}
	return step.body["flow_token"].(string)
}

func verifyMFA(t *testing.T, f startedFork, bff consoleBFF, email, password, ip string, proof map[string]any) signInAnswer {
	t.Helper()
	body := maps.Clone(proof)
	body["flow_token"] = openMFAFlow(t, f, bff, email, password, ip, false)
	return bff.signIn(t, f, "mfa/verify", ip, body)
}

// countParallelMFA sends one proof in many sign-ins at the same time, each with its own flow and IP, and answers how
// many passed. The others must answer refusal.
func countParallelMFA(t *testing.T, f startedFork, bff consoleBFF, email, password string, firstIP, count int, proof map[string]any, refusal string) int {
	t.Helper()
	bodies, assertions := make([]map[string]any, count), make([]string, count)
	for i := range count {
		ip := fmt.Sprintf("198.51.100.%d", firstIP+i)
		bodies[i] = maps.Clone(proof)
		bodies[i]["flow_token"] = openMFAFlow(t, f, bff, email, password, ip, false)
		assertions[i] = bff.assert(t, f, ip)
	}
	answers := make([]signInAnswer, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			<-start
			answers[i] = callSignIn(t, f, "mfa/verify", assertions[i], bodies[i])
		})
	}
	close(start)
	wg.Wait()
	passed := 0
	for _, answer := range answers {
		if answer.status == http.StatusOK {
			passed++
			continue
		}
		answer.expect(t, http.StatusUnauthorized, refusal)
	}
	return passed
}

// checkPasscodeOnce runs right after the enrolment, so the last passcode of the secret is the one that enrolled it.
func checkPasscodeOnce(t *testing.T, f startedFork, bff consoleBFF, email, password, secret string) {
	t.Helper()
	enrolled, _ := lastTOTP.Load(secret)
	verifyMFA(t, f, bff, email, password, "198.51.100.22", map[string]any{"passcode": enrolled}).expect(t, http.StatusUnauthorized, "KAGI-0057")

	// a person from before the columns has them null
	execEngineSQL(t, f, `UPDATE "user" SET totp_used_at = NULL, mfa_wrong_times = NULL, mfa_wrong_at = NULL WHERE email = $1`, email)
	proof := map[string]any{"passcode": readTOTP(t, secret)}
	if passed := countParallelMFA(t, f, bff, email, password, 90, 4, proof, "KAGI-0057"); passed != 1 {
		t.Fatalf("%d of 4 parallel sign-ins passed with one passcode", passed)
	}
	const ip = "198.51.100.22"
	stepUp := openMFAFlow(t, f, bff, email, password, ip, true)
	bff.signIn(t, f, "mfa/verify", ip, map[string]any{"flow_token": stepUp, "passcode": "000000"}).expect(t, http.StatusUnauthorized, "KAGI-0017")
	// more repetitions than the limit of the flow and of the person: none counts, and the wrong code before them stays
	for range 6 {
		bff.signIn(t, f, "mfa/verify", ip, map[string]any{"flow_token": stepUp, "passcode": proof["passcode"]}).expect(t, http.StatusUnauthorized, "KAGI-0057")
	}
	if got := queryEngineSQL(t, f, `SELECT mfa_wrong_times::text FROM "user" WHERE email = '`+email+`'`); got != "1" {
		t.Fatalf("wrong codes counted = %s, want 1", got)
	}
	bff.signIn(t, f, "mfa/verify", ip, map[string]any{"flow_token": stepUp, "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
}

// checkMFALock sends more wrong codes at the same time than the limit of the person, from IPs and flows that are under
// theirs: the count stops at the limit, a right code no longer passes, also after a restart, and an admin unlocks it.
func checkMFALock(t *testing.T, f startedFork, bff consoleBFF, adminToken, platformToken, email, password, secret string) {
	t.Helper()
	verifyMFA(t, f, bff, email, password, "198.51.100.110", map[string]any{"passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
	if passed := countParallelMFA(t, f, bff, email, password, 111, 12, map[string]any{"recovery_code": "not a code"}, "KAGI-0017"); passed != 0 {
		t.Fatalf("%d wrong codes passed", passed)
	}
	if got := queryEngineSQL(t, f, `SELECT mfa_wrong_times::text FROM "user" WHERE email = '`+email+`'`); got != "5" {
		t.Fatalf("codes checked = %s, want the limit of 5", got)
	}
	restartAndBackfill(t, f, platformToken)
	verifyMFA(t, f, bff, email, password, "198.51.100.130", map[string]any{"passcode": readTOTP(t, secret)}).expect(t, http.StatusUnauthorized, "KAGI-0017")

	id := queryEngineSQL(t, f, `SELECT id FROM "user" WHERE email = '`+email+`'`)
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users/"+id+"/unlock", "", http.StatusOK, nil)
	verifyMFA(t, f, bff, email, password, "198.51.100.131", map[string]any{"passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
}

// refreshToken renews as the BFF does for one product: the tenant console's private_key_jwt and the grant's DPoP key.
func (c consoleBFF) refreshToken(t *testing.T, f startedFork, clientID, refreshToken, resource string, key dpopKey) tokenResponse {
	t.Helper()
	form := url.Values{
		"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {refreshToken}, "resource": {resource},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {signAssertion(t, c.key, buildClientClaims(clientID, []string{f.idp, f.idp + tokenPath}, "198.51.100.1", 30*time.Second))},
	}
	return postToken(t, f.idp, form, key.prove(t, http.MethodPost, f.idp+tokenPath, ""))
}

// checkRefusedResourceKeepsTheGrant asks a resource the person holds no scope of: the refusal must leave the refresh
// token usable, or one product the profile lacks would end the console session. The Kanri is never refused: every
// person reads their own tenant, though the auditor profile does not list kanri:tenant:read. The auth_time of every
// token is the moment of the second factor, which no refresh renews (ADR 40).
func checkRefusedResourceKeepsTheGrant(t *testing.T, f startedFork, bff consoleBFF, email, password, secret string) {
	t.Helper()
	const ip = "198.51.100.25"
	p := newPKCE()
	step := bff.startSignIn(t, f, ip, email, password, p).expect(t, http.StatusOK, "")
	passwordAt := time.Now().Unix()
	time.Sleep(1100 * time.Millisecond)
	done := bff.signIn(t, f, "mfa/verify", ip, map[string]any{"flow_token": step.body["flow_token"], "passcode": readTOTP(t, secret)}).expect(t, http.StatusOK, "")
	clientID := done.body["client_id"].(string)
	key := p.key
	grant := bff.exchangeCode(t, f, clientID, done.body["code"].(string), p, key)
	if grant.RefreshToken == "" {
		t.Fatalf("exchange = %+v", grant)
	}
	authTime := readKumiClaims(t, grant.AccessToken).AuthTime
	if authTime <= passwordAt {
		t.Fatalf("auth_time = %d, the password was checked at %d", authTime, passwordAt)
	}
	time.Sleep(1100 * time.Millisecond)
	if refused := bff.refreshToken(t, f, clientID, grant.RefreshToken, "urn:kumi:kura", key); refused.Error != "invalid_target" {
		t.Fatalf("refresh for a resource without scope = %+v", refused)
	}
	kanri := bff.refreshToken(t, f, clientID, grant.RefreshToken, "urn:kumi:kanri", key)
	if kanri.AccessToken == "" || readKumiClaims(t, kanri.AccessToken).Scope != "kanri:tenant:read" {
		t.Fatalf("the refused refresh ended the grant, or the baseline left the token: %+v", kanri)
	}
	refreshToken := grant.RefreshToken
	if kanri.RefreshToken != "" {
		refreshToken = kanri.RefreshToken
	}
	renewed := bff.refreshToken(t, f, clientID, refreshToken, "urn:kumi:kiroku", key)
	if renewed.AccessToken == "" {
		t.Fatalf("a refresh after the Kanri's = %+v", renewed)
	}
	for _, token := range []string{kanri.AccessToken, renewed.AccessToken} {
		if got := readKumiClaims(t, token).AuthTime; got != authTime {
			t.Fatalf("a refresh moved the auth_time from %d to %d", authTime, got)
		}
	}
}

func checkExpiredTemporaryPassword(t *testing.T, f startedFork, bff consoleBFF, adminToken string, tenant ids.UUID) {
	t.Helper()
	var bia struct {
		TemporaryPassword string `json:"temporary_password"`
	}
	callAPI(t, f.api, adminToken, http.MethodPost, "/v1/users", `{"username":"bia","email":"bia@acme.test","profiles":["auditor"]}`, http.StatusCreated, &bia)
	if got := queryEngineSQL(t, f, `SELECT profiles || (temporary_password_expires_at <> '')::text || (properties LIKE '%kumi_%')::text FROM "user" WHERE name = 'bia' AND owner <> 'built-in'`); got != `["auditor"]truefalse` {
		t.Fatalf("the profiles and the temporary password of bia are not columns: %s", got)
	}
	execEngineSQL(t, f, `UPDATE "user" SET temporary_password_expires_at = '2026-01-01T00:00:00Z' WHERE owner = $1 AND name = 'bia'`, tenant.String())

	p := newPKCE()
	bff.startSignIn(t, f, "198.51.100.24", "bia@acme.test", "not the password", p).expect(t, http.StatusUnauthorized, "KAGI-0014")
	bff.startSignIn(t, f, "198.51.100.24", "bia@acme.test", bia.TemporaryPassword, p).expect(t, http.StatusForbidden, "KAGI-0015")
}

// checkSameRefusal compares a wrong password of a known email with an unknown email: the same status and body, and
// medians of the time within a margin that only a skipped password check would break.
func checkSameRefusal(t *testing.T, f startedFork, bff consoleBFF) {
	t.Helper()
	p := newPKCE()
	var wrong, unknown []time.Duration
	var wrongBody, unknownBody string
	for i := range timingRuns {
		w := bff.startSignIn(t, f, fmt.Sprintf("198.51.100.%d", 30+i), fmt.Sprintf("timing%d@acme.test", i), "not the password", p).expect(t, http.StatusUnauthorized, "KAGI-0014")
		u := bff.startSignIn(t, f, fmt.Sprintf("198.51.100.%d", 40+i), fmt.Sprintf("ghost%d@acme.test", i), "not the password", p).expect(t, http.StatusUnauthorized, "KAGI-0014")
		wrong, unknown = append(wrong, w.took), append(unknown, u.took)
		wrongBody, unknownBody = readStableBody(t, w), readStableBody(t, u)
		if wrongBody != unknownBody {
			t.Fatalf("wrong password %s, unknown email %s", wrongBody, unknownBody)
		}
	}
	medianWrong, medianUnknown := findMedian(wrong), findMedian(unknown)
	t.Logf("median wrong password %s, unknown email %s", medianWrong, medianUnknown)
	margin := max(100*time.Millisecond, max(medianWrong, medianUnknown)/2)
	if diff := (medianWrong - medianUnknown).Abs(); diff > margin {
		t.Fatalf("medians differ by %s (margin %s): wrong %s, unknown %s", diff, margin, medianWrong, medianUnknown)
	}
}

func readStableBody(t *testing.T, a signInAnswer) string {
	t.Helper()
	body := map[string]any{}
	for k, v := range a.body {
		if k != "instance" && k != "trace_id" {
			body[k] = v
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func findMedian(values []time.Duration) time.Duration {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	return sorted[len(sorted)/2]
}

func checkEmailLockout(t *testing.T, f startedFork, bff consoleBFF) {
	t.Helper()
	p := newPKCE()
	for i := range 5 {
		bff.startSignIn(t, f, fmt.Sprintf("198.51.100.%d", 50+i), "ghost-lock@acme.test", "x", p).expect(t, http.StatusUnauthorized, "KAGI-0014")
		bff.startSignIn(t, f, fmt.Sprintf("198.51.100.%d", 60+i), "lock@acme.test", "x", p).expect(t, http.StatusUnauthorized, "KAGI-0014")
	}
	bff.startSignIn(t, f, "198.51.100.70", "ghost-lock@acme.test", "x", p).expect(t, http.StatusTooManyRequests, "KAGI-0016")
	bff.startSignIn(t, f, "198.51.100.71", "lock@acme.test", userPassword, p).expect(t, http.StatusTooManyRequests, "KAGI-0016")
	bff.startSignIn(t, f, "198.51.100.72", " LOCK@acme.test ", userPassword, p).expect(t, http.StatusTooManyRequests, "KAGI-0016")
}

func checkSignInAudit(t *testing.T, f startedFork, adminToken string) {
	t.Helper()
	var audit struct {
		Data []struct {
			Action string `json:"action"`
			Actor  struct {
				ClientID string `json:"client_id"`
			} `json:"actor"`
			Origin struct {
				IP string `json:"ip"`
			} `json:"origin"`
		} `json:"data"`
	}
	callAPI(t, f.api, adminToken, http.MethodGet, "/v1/audit?limit=100", "", http.StatusOK, &audit)
	seen := map[string]bool{}
	for _, entry := range audit.Data {
		if !strings.HasPrefix(entry.Action, "signin.") {
			continue
		}
		seen[entry.Action] = true
		if entry.Origin.IP == forwardedFor || !strings.HasPrefix(entry.Origin.IP, "198.51.100.") || entry.Actor.ClientID != "console" {
			t.Fatalf("%s: ip %q, client %q", entry.Action, entry.Origin.IP, entry.Actor.ClientID)
		}
	}
	for _, action := range []string{"signin.succeeded", "signin.failed", "signin.locked", "signin.password_changed", "signin.mfa_enrolled"} {
		if !seen[action] {
			t.Fatalf("no %s in the audit: %v", action, seen)
		}
	}
}

// checkSignInEmailIndex moves a person's email behind the application's back, so only the unique index on
// sign_in_email still holds the old one: a create with it passes the application's check and the index answers 409.
func checkSignInEmailIndex(t *testing.T, f startedFork, adminToken string) {
	t.Helper()
	createPerson(t, f, adminToken, "race", "race@acme.test")
	execEngineSQL(t, f, `UPDATE "user" SET email = 'race-moved@acme.test' WHERE name = 'race' AND owner <> 'built-in'`)
	checkEmailUnavailable(t, f, adminToken, "Race@acme.test")
}

// checkRepeatedEmails first restarts the fork twice over the column and its unique index, which the table sync must
// read as its own. Then it gives two people one email behind the index's back, as a database from before the column
// has: the fork warns at start by hash, the email cannot sign in, and the create still refuses it.
func checkRepeatedEmails(t *testing.T, f startedFork, bff consoleBFF, adminToken, platformToken string) {
	t.Helper()
	execEngineSQL(t, f, legacyUserSQL)
	execEngineSQL(t, f, legacyApplicationSQL)
	for range 2 {
		restartAndBackfill(t, f, platformToken)
	}
	checkAccessColumnsBackfilled(t, f)
	if out := readLog(t, f); strings.Contains(out, "panic") {
		t.Fatal("the fork panicked on a restart")
	}
	if got := queryEngineSQL(t, f, `SELECT count(*)::text FROM pg_indexes WHERE tablename = 'user' AND indexname = 'UQE_user_sign_in_email'`); got != "1" {
		t.Fatalf("unique index on sign_in_email = %s", got)
	}
	if got := queryEngineSQL(t, f, `SELECT sign_in_email FROM "user" WHERE name = 'timing0' AND owner <> 'built-in'`); got != "timing0@acme.test" {
		t.Fatalf("sign_in_email of timing0 = %q", got)
	}

	execEngineSQL(t, f, `UPDATE "user" SET email = 'timing0@acme.test', sign_in_email = NULL WHERE name = 'timing1' AND owner <> 'built-in'`)
	restartAndBackfill(t, f, platformToken)
	out := readLog(t, f)
	if !strings.Contains(out, "email repeated among the tenants' people") || strings.Contains(out, "timing0@acme.test") {
		t.Fatal("the fork must warn of the repeated email by its hash only")
	}
	if got := queryEngineSQL(t, f, `SELECT coalesce(sign_in_email, 'null') FROM "user" WHERE name = 'timing1' AND owner <> 'built-in'`); got != "null" {
		t.Fatalf("the backfill gave the repeated email to timing1: %s", got)
	}
	bff.startSignIn(t, f, "198.51.100.80", "timing0@acme.test", userPassword, newPKCE()).expect(t, http.StatusUnauthorized, "KAGI-0014")
	checkEmailUnavailable(t, f, adminToken, "timing0@acme.test")
}

// A person and the console apps as a database from before the columns keeps them (ADR 31 decision 2.3): the profiles,
// the scopes and the activation in the properties, the tenant and the scopes as token claims of the application.
const (
	legacyUserSQL = `UPDATE "user" SET profiles = NULL, extra_scopes = NULL, effective_scopes = NULL, temporary_password_expires_at = '', activated_at = '',
		properties = '{"kumi_profiles":"auditor","kumi_extra_scopes":"","kumi_scopes":"kiroku:audit:read","kumi_activated_at":"2026-12-01T00:00:00Z"}'
		WHERE name = 'bia' AND owner <> 'built-in'`
	legacyApplicationSQL = `UPDATE application SET token_fields = '["Properties.kumi_scopes"]',
		token_attributes = '[{"name":"tid","category":"Static Value","value":"1c6f3a2b-7d2e-4b8f-a011-3a7c9d4e5f60","type":"String"}]'
		WHERE name LIKE '%.console'`
)

// checkAccessColumnsBackfilled reads what the start made of the legacy rows: the values are in the columns, the
// reconciliation computed the scopes from them, and neither the properties nor the token claims keep a copy.
func checkAccessColumnsBackfilled(t *testing.T, f startedFork) {
	t.Helper()
	for sql, want := range map[string]string{
		`SELECT profiles || '|' || activated_at || '|' || properties FROM "user" WHERE name = 'bia' AND owner <> 'built-in'`:                                       `["auditor"]|2026-12-01T00:00:00Z|{}`,
		`SELECT (effective_scopes LIKE '%kiroku:audit:verify%')::text FROM "user" WHERE name = 'bia' AND owner <> 'built-in'`:                                      "true",
		`SELECT count(*)::text FROM application WHERE token_fields LIKE '%kumi_scopes%' OR token_attributes LIKE '%tid%' OR token_attributes LIKE '%kumi_scopes%'`: "0",
	} {
		deadline := time.Now().Add(time.Minute)
		for got := queryEngineSQL(t, f, sql); got != want; got = queryEngineSQL(t, f, sql) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: got %q, want %q", sql, got, want)
			}
			time.Sleep(time.Second)
		}
	}
}

func restartAndBackfill(t *testing.T, f startedFork, platformToken string) {
	t.Helper()
	backfilled := countLogLines(t, f, backfilledLine)
	f.restart(t)
	for deadline := time.Now().Add(2 * time.Minute); countLogLines(t, f, backfilledLine) == backfilled; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("the restarted fork never backfilled the sign-in emails")
		}
	}
	waitForPlatformToken(t, f, "kagi:users:read")
}

func queryEngineSQL(t *testing.T, f startedFork, sql string) string {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), f.engineDB)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var value string
	if err = conn.QueryRow(t.Context(), sql).Scan(&value); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return value
}

func execEngineSQL(t *testing.T, f startedFork, sql string, args ...any) {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), f.engineDB)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err = conn.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func readLog(t *testing.T, f startedFork) string {
	t.Helper()
	out, err := os.ReadFile(f.log)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func countLogLines(t *testing.T, f startedFork, line string) int {
	t.Helper()
	return strings.Count(readLog(t, f), line)
}

func waitForLog(t *testing.T, f startedFork, line string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		out, err := os.ReadFile(f.log)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), line) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the fork never logged %q", line)
		}
		time.Sleep(time.Second)
	}
}

var lastTOTP sync.Map

// readTOTP waits for a code the secret has not used yet: the identity provider takes each code once
func readTOTP(t *testing.T, secret string) string {
	t.Helper()
	for {
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if previous, ok := lastTOTP.Load(secret); !ok || previous != code {
			lastTOTP.Store(secret, code)
			return code
		}
		time.Sleep(time.Second)
	}
}
