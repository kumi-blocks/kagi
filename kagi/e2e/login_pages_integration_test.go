//go:build integration

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/security"
	"github.com/chromedp/chromedp"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/moby/moby/api/types/container"
	"github.com/pquerna/otp/totp"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	browserImage   = "chromedp/headless-shell@sha256:4e0b5aa7371da0f37d5aec4287254ee074753ad220a25206332a11459ae2e0b0"
	browserHost    = "host.docker.internal"
	tenantBrand    = "Acme Bank"
	tenantColor    = "#0f766e"
	tenantUser     = "ana"
	tenantEmail    = "ana@acme.test"
	platformEmail  = "root@example.com"
	pageTimeout    = 45 * time.Second
	screenshotsEnv = "KAGI_E2E_SCREENSHOTS"
)

var acmeLogo = []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="180" height="40"><rect width="40" height="40" rx="8" fill="#0f766e"/>` +
	`<text x="50" y="28" font-family="sans-serif" font-size="22" fill="#0f766e">Acme Bank</text></svg>`)

// TestLoginPagesInABrowser drives the login pages of the fork's real frontend in Chromium, in a container: login,
// required MFA, password change and recovery, for the platform tenant with Kumi's brand and for a client tenant with
// its own branding, entering through OAuth. Every page is checked for a 404 and for anything of the identity
// provider's upstream (ADR 19).
func TestLoginPagesInABrowser(t *testing.T) {
	ctx := context.Background()
	webBuild := findWebBuild(t)
	callback := startConsoleCallback(t)
	logoServer := startLogoServer(t)

	f := startForkWith(t, ctx, forkOptions{webBuild: webBuild, env: []string{"KAGI_CONSOLE_REDIRECT_URIS=" + consoleURI + "," + callback.url}})
	b := startBrowser(t, ctx, f)

	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret,
		"kagi:tenants:write kagi:messaging:write kagi:policies:write")
	enableRecovery(t, f, platformToken, "no-reply@kumi.test", "Kumi")

	tenant := ids.NewV7()
	provisionTenant(t, f, platformToken, tenant)
	var adminApp struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	callAPI(t, f.api, platformToken, http.MethodPost, "/v1/tenants/"+tenant.String()+"/admin-apps", `{"name":"first admin"}`, http.StatusCreated, &adminApp)
	tenantToken := issueToken(t, f.idp, adminApp.ClientID, adminApp.ClientSecret,
		"kagi:messaging:write kagi:policies:write kagi:branding:write kagi:users:write")
	enableRecovery(t, f, tenantToken, "no-reply@acme.test", tenantBrand)
	logoURL := logoServer.url + "/acme.svg"
	branding := fmt.Sprintf(`{"display_name":%q,"favicon_url":%q,"primary_color":%q}`, tenantBrand, logoURL, tenantColor)
	callAPI(t, f.api, tenantToken, http.MethodPut, "/v1/branding", branding, http.StatusOK, nil)
	tenantPassword := "Acme-" + ids.NewV7().String()[:18]
	user := fmt.Sprintf(`{"username":%q,"display_name":"Ana","email":%q,"password":%q}`, tenantUser, tenantEmail, tenantPassword)
	callAPI(t, f.api, tenantToken, http.MethodPost, "/v1/users", user, http.StatusCreated, nil)

	b.allowHost(logoServer.host)
	callbackURL, err := url.Parse(callback.url)
	if err != nil {
		t.Fatal(err)
	}
	b.allowHost(callbackURL.Host)
	platformLogin := "/login/" + f.platform.String()
	tenantLogin := "/login/" + tenant.String()

	t.Run("platform tenant with the Kumi brand", func(t *testing.T) {
		b.open(t, "/login")
		b.expectPath(t, platformLogin)
		b.expectBrand(t, "Kumi", "data:image/svg+xml")
		b.shot(t, "01-platform-login")

		secret := b.signInAndSetUpMFA(t, bootstrapAdmin, bootstrapPass)
		b.expectHome(t, bootstrapAdmin)
		b.shot(t, "03-platform-home")

		changed := "Changed-" + ids.NewV7().String()[:18]
		b.changePassword(t, bootstrapPass, changed)
		b.signOut(t, platformLogin)
		b.signIn(t, bootstrapAdmin, changed)
		b.passMFA(t, secret)
		b.expectHome(t, bootstrapAdmin)

		b.signOut(t, platformLogin)
		recovered := "Recovered-" + ids.NewV7().String()[:18]
		b.recoverPassword(t, f.mailpit, bootstrapAdmin, platformEmail, recovered, platformLogin)
		b.signIn(t, bootstrapAdmin, recovered)
		b.passMFA(t, secret)
		b.expectHome(t, bootstrapAdmin)
		b.signOut(t, platformLogin)
	})

	t.Run("client tenant with its branding, through OAuth", func(t *testing.T) {
		authorize := "/login/oauth/authorize?" + url.Values{
			"client_id": {tenant.String() + ".console"}, "response_type": {"code"}, "redirect_uri": {callback.url},
			"scope": {"openid"}, "state": {"kum-125"},
			"code_challenge": {buildS256Challenge("login-pages-verifier-0123456789abcdefghijklmnop")}, "code_challenge_method": {"S256"},
		}.Encode()
		b.open(t, authorize)
		b.expectBrand(t, tenantBrand, "")
		b.shot(t, "10-tenant-authorize")

		b.signIn(t, tenantUser, tenantPassword)
		b.waitPath(t, "/mfa/setup")
		b.shot(t, "11-tenant-mfa-setup")
		secret := b.completeMFASetup(t)
		code := callback.waitForCode(t)
		if code == "" {
			t.Fatal("the console callback got no code")
		}

		b.open(t, tenantLogin)
		b.expectHome(t, "Ana")
		b.expectBrand(t, tenantBrand, "")
		b.shot(t, "12-tenant-home")
		b.signOut(t, tenantLogin)

		b.expectBrand(t, tenantBrand, "")
		b.signIn(t, tenantUser, tenantPassword)
		b.passMFA(t, secret)
		b.expectHome(t, "Ana")

		changed := "Changed-" + ids.NewV7().String()[:18]
		b.changePassword(t, tenantPassword, changed)
		b.signOut(t, tenantLogin)

		recovered := "Recovered-" + ids.NewV7().String()[:18]
		b.recoverPassword(t, f.mailpit, tenantUser, tenantEmail, recovered, tenantLogin)
		b.signIn(t, tenantUser, recovered)
		b.passMFA(t, secret)
		b.expectHome(t, "Ana")
	})

	t.Run("built-in organization and unknown routes", func(t *testing.T) {
		for _, path := range []string{"/login/built-in", "/forget/app-built-in", "/init-admin", "/signup", "/result"} {
			expectStatus(t, f.idp+path, http.StatusNotFound)
		}
	})

	b.expectNoStrayRequest(t)
}

type browser struct {
	ctx     context.Context
	base    string
	shots   string
	mu      sync.Mutex
	allowed map[string]bool
	stray   []string
	visited []string
}

func startBrowser(t *testing.T, ctx context.Context, f startedFork) *browser {
	t.Helper()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        browserImage,
			ExposedPorts: []string{"9222/tcp"},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.ExtraHosts = append(hc.ExtraHosts, browserHost+":host-gateway")
			},
			WaitingFor: wait.ForHTTP("/json/version").WithPort("9222/tcp").WithStartupTimeout(time.Minute),
		},
		Started: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	endpoint, err := c.PortEndpoint(ctx, "9222/tcp", "ws")
	if err != nil {
		t.Fatal(err)
	}
	allocCtx, cancelAlloc := chromedp.NewRemoteAllocator(ctx, endpoint)
	t.Cleanup(cancelAlloc)
	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(cancelBrowser)

	idp, err := url.Parse(f.idp)
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{
		ctx:     browserCtx,
		base:    "http://" + browserHost + ":" + idp.Port(),
		shots:   os.Getenv(screenshotsEnv),
		allowed: map[string]bool{browserHost + ":" + idp.Port(): true},
	}
	if b.shots == "" {
		b.shots = t.TempDir()
	}
	chromedp.ListenTarget(browserCtx, b.recordNetwork)
	if err = chromedp.Run(browserCtx, network.Enable(), security.SetIgnoreCertificateErrors(true), chromedp.EmulateViewport(1280, 860)); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *browser) allowHost(host string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.allowed[host] = true
}

func (b *browser) recordNetwork(ev any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		u, err := url.Parse(e.Request.URL)
		if err != nil || u.Scheme == "data" || u.Scheme == "blob" {
			return
		}
		if !b.allowed[u.Host] {
			b.stray = append(b.stray, "request to another host: "+e.Request.URL)
		}
	case *network.EventResponseReceived:
		u, err := url.Parse(e.Response.URL)
		if err == nil && b.allowed[u.Host] && e.Response.Status == http.StatusNotFound {
			b.stray = append(b.stray, "404: "+e.Response.URL)
		}
	}
}

func (b *browser) expectNoStrayRequest(t *testing.T) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.stray) > 0 {
		t.Fatalf("the login pages left the origin or hit a 404:\n%s", strings.Join(b.stray, "\n"))
	}
	t.Logf("pages checked: %s", strings.Join(b.visited, ", "))
}

func (b *browser) run(t *testing.T, actions ...chromedp.Action) {
	t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, pageTimeout)
	defer cancel()
	if err := chromedp.Run(ctx, actions...); err != nil {
		var location, text string
		_ = chromedp.Run(b.ctx, chromedp.Location(&location), chromedp.Evaluate(`document.body ? document.body.innerText : ""`, &text))
		b.shot(t, "failure-"+strings.ReplaceAll(t.Name(), "/", "-"))
		t.Fatalf("browser at %s: %v\npage text:\n%s", location, err, tail(text, 2000))
	}
}

func (b *browser) open(t *testing.T, path string) {
	t.Helper()
	b.run(t, chromedp.Navigate(b.base+path))
	b.settle(t)
}

// settle waits for the page to render and checks it: no 404 page and nothing of the upstream identity provider in
// what the visitor can read, the tab title included
func (b *browser) settle(t *testing.T) {
	t.Helper()
	var text, location string
	b.run(t,
		chromedp.WaitReady("body"),
		chromedp.Sleep(700*time.Millisecond),
		chromedp.Location(&location),
		chromedp.Evaluate(visibleTextScript, &text),
	)
	lower := strings.ToLower(text)
	for _, word := range []string{"casdoor", "casbin"} {
		if strings.Contains(lower, word) {
			t.Fatalf("%s shows %q:\n%s", location, word, tail(text, 3000))
		}
	}
	if strings.Contains(lower, "the page you visited does not exist") {
		t.Fatalf("%s is the 404 page", location)
	}
	b.mu.Lock()
	b.visited = append(b.visited, location)
	b.mu.Unlock()
}

const visibleTextScript = `(() => {
	const parts = [document.title, document.body.innerText];
	for (const el of document.querySelectorAll("[href],[src],[alt],[title],[placeholder],[aria-label],[content]")) {
		for (const name of ["href", "src", "alt", "title", "placeholder", "aria-label", "content"]) {
			const value = el.getAttribute(name);
			if (value && !value.startsWith("data:")) {
				parts.push(value);
			}
		}
	}
	return parts.join("\n");
})()`

func (b *browser) shot(t *testing.T, name string) {
	t.Helper()
	var png []byte
	if err := chromedp.Run(b.ctx, chromedp.FullScreenshot(&png, 100)); err != nil {
		t.Logf("screenshot %s: %v", name, err)
		return
	}
	if err := os.WriteFile(filepath.Join(b.shots, name+".png"), png, 0o600); err != nil {
		t.Logf("screenshot %s: %v", name, err)
	}
}

func (b *browser) waitPath(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(pageTimeout)
	for {
		var location string
		b.run(t, chromedp.Location(&location))
		u, err := url.Parse(location)
		if err == nil && u.Path == path {
			b.settle(t)
			return
		}
		if time.Now().After(deadline) {
			b.shot(t, "failure-"+strings.ReplaceAll(t.Name(), "/", "-"))
			t.Fatalf("the browser is at %s, want %s", location, path)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (b *browser) expectPath(t *testing.T, path string) {
	t.Helper()
	b.waitPath(t, path)
}

// expectBrand checks the tab title and, when given, the logo; a tenant's logo is shown in the console only (ADR 33).
func (b *browser) expectBrand(t *testing.T, title, logo string) {
	t.Helper()
	deadline := time.Now().Add(pageTimeout)
	for {
		var got string
		b.run(t, chromedp.Title(&got))
		if got == title {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tab title = %q, want %q", got, title)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if logo != "" {
		b.expectLogo(t, logo)
	}
}

func (b *browser) expectLogo(t *testing.T, logo string) {
	t.Helper()
	var sources []string
	b.run(t,
		chromedp.WaitVisible(".login-logo-box img, img[src]", chromedp.ByQuery),
		chromedp.Evaluate(`[...document.images].map(i => i.getAttribute("src"))`, &sources),
	)
	for _, src := range sources {
		if strings.HasPrefix(src, logo) {
			return
		}
	}
	t.Fatalf("no logo from %s among %v", logo, sources)
}

func (b *browser) signIn(t *testing.T, username, password string) {
	t.Helper()
	b.run(t,
		chromedp.WaitVisible("#username", chromedp.ByID),
		fill("#username", username),
		fill("#password", password),
		chromedp.Click(`button[type="submit"]`, chromedp.ByQuery),
	)
}

// signInAndSetUpMFA signs in a user without MFA, which the organization requires (ADR-0031 §5): the login page
// sends the user to the setup, and the setup answers the TOTP secret
func (b *browser) signInAndSetUpMFA(t *testing.T, username, password string) string {
	t.Helper()
	b.signIn(t, username, password)
	b.waitPath(t, "/mfa/setup")
	b.expectLogo(t, "data:image/svg+xml")
	b.shot(t, "02-platform-mfa-setup")
	return b.completeMFASetup(t)
}

func (b *browser) completeMFASetup(t *testing.T) string {
	t.Helper()
	var secret string
	b.run(t,
		chromedp.WaitVisible(`input[readonly].font-mono`, chromedp.ByQuery),
		chromedp.Value(`input[readonly].font-mono`, &secret, chromedp.ByQuery),
	)
	b.typeCode(t, readTOTP(t, secret))
	b.run(t, chromedp.WaitVisible(`//button[normalize-space()="Enable"]`, chromedp.BySearch))
	b.settle(t)
	b.run(t, chromedp.Click(`//button[normalize-space()="Enable"]`, chromedp.BySearch))
	return secret
}

func (b *browser) passMFA(t *testing.T, secret string) {
	t.Helper()
	b.run(t, chromedp.WaitVisible(`input.verification-code-box`, chromedp.ByQuery))
	b.settle(t)
	var remember int
	b.run(t, chromedp.Evaluate(`[...document.querySelectorAll("#mfa-remember")].filter(e => e.offsetParent !== null).length`, &remember))
	if remember != 0 {
		t.Fatal("the MFA page offers to remember the account")
	}
	b.typeCode(t, readTOTP(t, secret))
	var onPage bool
	b.run(t, chromedp.Sleep(500*time.Millisecond), chromedp.Evaluate(`!!document.querySelector("input.verification-code-box")`, &onPage))
	if onPage {
		b.run(t, chromedp.Click(`//button[normalize-space()="Verify Code"]`, chromedp.BySearch))
	}
}

func (b *browser) typeCode(t *testing.T, code string) {
	t.Helper()
	b.run(t, fill(`input.verification-code-box`, code))
}

func (b *browser) expectHome(t *testing.T, name string) {
	t.Helper()
	b.waitPath(t, "/")
	var text string
	b.run(t, chromedp.WaitVisible(`[data-testid="kumi-home"]`, chromedp.ByQuery), chromedp.Text(`[data-testid="kumi-home"]`, &text, chromedp.ByQuery))
	if !strings.Contains(text, name) {
		t.Fatalf("home = %q, want %q", text, name)
	}
	var offersMFA bool
	b.run(t, chromedp.Evaluate(`document.querySelector('[data-testid="kumi-set-up-mfa"]') !== null`, &offersMFA))
	if offersMFA {
		t.Fatal("the home offers to set up MFA to a user who has it")
	}
}

func (b *browser) changePassword(t *testing.T, oldPassword, newPassword string) {
	t.Helper()
	b.run(t, chromedp.Click(`[data-testid="kumi-change-password"]`, chromedp.ByQuery), chromedp.WaitVisible("#newPassword", chromedp.ByID))
	b.settle(t)
	b.run(t,
		fill("#oldPassword", oldPassword),
		fill("#newPassword", "short"),
	)
	b.expectMinLengthHint(t)
	b.shot(t, "04-change-password")
	b.run(t,
		fill("#newPassword", newPassword),
		fill("#confirmPassword", newPassword),
		chromedp.Click(`button[type="submit"]`, chromedp.ByQuery),
	)
	b.expectHome(t, "")
}

func (b *browser) expectMinLengthHint(t *testing.T) {
	t.Helper()
	var text string
	b.run(t, chromedp.Sleep(300*time.Millisecond), chromedp.Evaluate(`document.body.innerText`, &text))
	if strings.Contains(text, "KumiMinLength") || !strings.Contains(text, "at least 12 characters") {
		t.Fatalf("the password rules read:\n%s", tail(text, 1500))
	}
}

func (b *browser) signOut(t *testing.T, loginPath string) {
	t.Helper()
	b.run(t, chromedp.Click(`[data-testid="kumi-sign-out"]`, chromedp.ByQuery))
	b.waitPath(t, loginPath)
}

func (b *browser) recoverPassword(t *testing.T, m mailpit, username, email, newPassword, loginPath string) {
	t.Helper()
	b.run(t, chromedp.Click(`a[href^="/forget/"]`, chromedp.ByQuery), chromedp.WaitVisible("#account", chromedp.ByID))
	b.settle(t)
	b.shot(t, "05-recovery-"+username)
	sentAfter := time.Now()
	b.run(t,
		fill("#account", username),
		chromedp.Click(`button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible(`//button[normalize-space()="Get Code"]`, chromedp.BySearch),
		chromedp.Click(`//button[normalize-space()="Get Code"]`, chromedp.BySearch),
	)
	code := waitForCode(t, m, email, sentAfter)
	b.typeCode(t, code)
	b.run(t, chromedp.WaitVisible("#newPassword", chromedp.ByID))
	b.settle(t)
	b.run(t, fill("#newPassword", "short"))
	b.expectMinLengthHint(t)
	b.run(t,
		fill("#newPassword", newPassword),
		fill("#confirmPassword", newPassword),
		chromedp.Click(`button[type="submit"]`, chromedp.ByQuery),
	)
	b.waitPath(t, loginPath)
}

var mailCode = regexp.MustCompile(`<strong>(\d{6})</strong>`)

func waitForCode(t *testing.T, m mailpit, to string, after time.Time) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var inbox struct {
			Messages []struct {
				ID      string    `json:"ID"`
				Created time.Time `json:"Created"`
				To      []struct {
					Address string `json:"Address"`
				} `json:"To"`
			} `json:"messages"`
		}
		readJSON(t, m.api+"/api/v1/messages", &inbox)
		for _, msg := range inbox.Messages {
			if len(msg.To) == 0 || !strings.EqualFold(msg.To[0].Address, to) || msg.Created.Before(after.Add(-time.Second)) {
				continue
			}
			var body struct {
				Subject string `json:"Subject"`
				HTML    string `json:"HTML"`
			}
			readJSON(t, m.api+"/api/v1/message/"+msg.ID, &body)
			if strings.Contains(strings.ToLower(body.Subject+body.HTML), "casdoor") {
				t.Fatalf("the recovery email mentions the upstream: %s %s", body.Subject, body.HTML)
			}
			if match := mailCode.FindStringSubmatch(body.HTML); match != nil {
				return match[1]
			}
			t.Fatalf("the recovery email has no code: %q %q", body.Subject, body.HTML)
		}
		if time.Now().After(deadline) {
			t.Fatalf("no recovery code to %s in Mailpit", to)
		}
		time.Sleep(500 * time.Millisecond)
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

func enableRecovery(t *testing.T, f startedFork, token, from, name string) {
	t.Helper()
	email := fmt.Sprintf(`{"host":%q,"port":%d,"from_address":%q,"from_name":%q,"tls":"starttls"}`, f.mailpit.host, f.mailpit.smtpPort, from, name)
	callAPI(t, f.api, token, http.MethodPut, "/v1/messaging/email", email, http.StatusOK, nil)
	callAPI(t, f.api, token, http.MethodPut, "/v1/password-recovery", `{"enabled":true}`, http.StatusOK, nil)
}

func findWebBuild(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../../web/build")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, "favicon.svg")); err != nil {
		t.Fatalf("build the Kumi frontend first (cd web && yarn build --config vite.kumi.config.ts): %v", err)
	}
	return dir
}

// buildS256Challenge is the PKCE challenge of the verifier: the code is issued only with one (ADR 31).
func buildS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type consoleCallback struct {
	url   string
	codes chan string
}

func startConsoleCallback(t *testing.T) consoleCallback {
	t.Helper()
	codes := make(chan string, 4)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		codes <- r.URL.Query().Get("code")
		_, _ = w.Write([]byte("<!doctype html><title>Console</title><p>signed in</p>"))
	}))
	server.Listener = listenAll(t)
	server.Start()
	t.Cleanup(server.Close)
	return consoleCallback{url: "http://" + browserHost + ":" + portOf(server.URL) + "/callback", codes: codes}
}

func (c consoleCallback) waitForCode(t *testing.T) string {
	t.Helper()
	select {
	case code := <-c.codes:
		return code
	case <-time.After(pageTimeout):
		t.Fatal("the console callback was never called")
		return ""
	}
}

type logoServer struct {
	url  string
	host string
}

func startLogoServer(t *testing.T) logoServer {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write(acmeLogo)
	}))
	server.Listener = listenAll(t)
	server.StartTLS()
	t.Cleanup(server.Close)
	host := browserHost + ":" + portOf(server.URL)
	return logoServer{url: "https://" + host, host: host}
}

func listenAll(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func portOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Port()
}

func fill(selector, text string) chromedp.Action {
	return chromedp.Tasks{
		chromedp.Focus(selector, chromedp.ByQuery),
		chromedp.Evaluate(`document.activeElement.select()`, nil),
		input.InsertText(text),
	}
}
