//go:build integration

package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const mailpitImage = "axllent/mailpit:v1.27"

func startMailpit(t *testing.T, ctx context.Context) mailpit {
	t.Helper()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        mailpitImage,
			ExposedPorts: []string{"1025/tcp", "8025/tcp"},
			WaitingFor:   wait.ForHTTP("/livez").WithPort("8025/tcp").WithStartupTimeout(time.Minute),
		},
		Started: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(c) })
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	smtpPort, err := c.MappedPort(ctx, "1025/tcp")
	if err != nil {
		t.Fatal(err)
	}
	apiPort, err := c.MappedPort(ctx, "8025/tcp")
	if err != nil {
		t.Fatal(err)
	}
	return mailpit{host: host, smtpPort: int(smtpPort.Num()), api: "http://" + host + ":" + apiPort.Port()}
}

// checkLoginSettings configures the tenant's login pages through /v1 and checks them where Casdoor serves them: the
// email provider delivers to Mailpit, the recovery opens the lookup of the "forgot password" page, the policy
// refuses a short password and the branding reaches the application the login page reads.
func checkLoginSettings(t *testing.T, f startedFork, tenant ids.UUID, token string) {
	t.Helper()
	lookup := "/api/get-email-and-phone?organization=" + tenant.String() + "&username=nobody"
	expectStatus(t, f.idp+lookup, http.StatusNotFound)

	callAPI(t, f.api, token, http.MethodPut, "/v1/password-recovery", `{"enabled":true}`, http.StatusConflict, nil)
	email := `{"host":"` + f.mailpit.host + `","port":` + strconv.Itoa(f.mailpit.smtpPort) + `,"from_address":"no-reply@acme.test","from_name":"Acme","tls":"starttls"}`
	callAPI(t, f.api, token, http.MethodPut, "/v1/messaging/email", email, http.StatusOK, nil)
	callAPI(t, f.api, token, http.MethodPost, "/v1/messaging/email/test", `{"to":"ops@acme.test"}`, http.StatusNoContent, nil)
	waitForMail(t, f.mailpit, "ops@acme.test")

	callAPI(t, f.api, token, http.MethodPut, "/v1/password-recovery", `{"enabled":true}`, http.StatusOK, nil)
	expectStatus(t, f.idp+lookup, http.StatusOK)
	expectStatus(t, f.idp+"/api/get-email-and-phone?organization="+f.platform.String()+"&username="+bootstrapAdmin, http.StatusNotFound)
	expectStatus(t, f.idp+"/forget", http.StatusOK)
	callAPI(t, f.api, token, http.MethodDelete, "/v1/messaging/email", "", http.StatusConflict, nil)

	policy := `{"min_length":16,"require_mixed_case_and_digit":true,"require_special":false,"forbid_repeated_characters":false,"max_age_days":90}`
	callAPI(t, f.api, token, http.MethodPut, "/v1/password-policy", policy, http.StatusOK, nil)
	var read struct {
		MinLength int `json:"min_length"`
		MaxAge    int `json:"max_age_days"`
	}
	callAPI(t, f.api, token, http.MethodGet, "/v1/password-policy", "", http.StatusOK, &read)
	if read.MinLength != 16 || read.MaxAge != 90 {
		t.Fatalf("policy = %+v", read)
	}
	callAPI(t, f.api, token, http.MethodPost, "/v1/users", `{"username":"maria","email":"maria@acme.test","password":"only fourteen1"}`, http.StatusBadRequest, nil)
	callAPI(t, f.api, token, http.MethodPost, "/v1/users", `{"username":"maria","email":"maria@acme.test","password":"no upper case or digit"}`, http.StatusBadRequest, nil)
	callAPI(t, f.api, token, http.MethodPost, "/v1/users", `{"username":"maria","email":"maria@acme.test","password":"Correct Horse 2026"}`, http.StatusCreated, nil)

	callAPI(t, f.api, token, http.MethodPut, "/v1/branding", `{"display_name":"Acme login","primary_color":"#1a2b3c"}`, http.StatusOK, nil)
	var app struct {
		Data struct {
			Title     string `json:"title"`
			ThemeData struct {
				ColorPrimary string `json:"colorPrimary"`
			} `json:"themeData"`
		} `json:"data"`
	}
	readJSON(t, f.idp+"/api/get-application?id=admin/"+tenant.String()+"-console", &app)
	if app.Data.Title != "Acme login" || app.Data.ThemeData.ColorPrimary != "#1a2b3c" {
		t.Fatalf("login application = %+v", app.Data)
	}
}

// checkSigningKeys lists the access token ring through /v1 and asks for a rotation, which the local key provider
// refuses: its next version is a file the operator adds.
func checkSigningKeys(t *testing.T, f startedFork) {
	t.Helper()
	token := issueToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:keys:read kagi:keys:write")
	var list struct {
		Data []struct {
			KID    string `json:"kid"`
			Status string `json:"status"`
		} `json:"data"`
	}
	callAPI(t, f.api, token, http.MethodGet, "/v1/keys", "", http.StatusOK, &list)
	signing := 0
	for _, k := range list.Data {
		if k.Status == "signing" {
			signing++
		}
	}
	if signing != 1 {
		t.Fatalf("keys = %+v", list.Data)
	}
	var problem struct {
		Code string `json:"code"`
	}
	callAPI(t, f.api, token, http.MethodPost, "/v1/keys/rotate", "", http.StatusConflict, &problem)
	if problem.Code != "KAGI-0007" {
		t.Fatalf("rotation = %+v", problem)
	}
}

func waitForMail(t *testing.T, m mailpit, to string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var inbox struct {
			Messages []struct {
				To []struct {
					Address string `json:"Address"`
				} `json:"To"`
				Subject string `json:"Subject"`
			} `json:"messages"`
		}
		readJSON(t, m.api+"/api/v1/messages", &inbox)
		for _, msg := range inbox.Messages {
			for _, addr := range msg.To {
				if strings.EqualFold(addr.Address, to) {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no message to %s in Mailpit: %+v", to, inbox.Messages)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func expectStatus(t *testing.T, url string, want int) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("GET %s = %d, want %d: %s", url, resp.StatusCode, want, tail(string(body), 500))
	}
}

func readJSON(t *testing.T, url string, out any) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err = json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
}
