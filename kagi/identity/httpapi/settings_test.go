package httpapi_test

import (
	"testing"

	"github.com/kumi-blocks/libs/kumi-keys/go/keys/keystest"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const (
	emailBody = `{"host":"smtp.acme.test","port":587,"username":"mailer","password":"smtp-secret","from_address":"no-reply@acme.test","from_name":"Acme","tls":"starttls"}`
	smsBody   = `{"endpoint":"https://sms.acme.test/send","method":"POST","content_type":"application/json","message_template":"Your code is %s","body_template":"{\"to\":\"{phoneNumber}\",\"text\":\"{content}\"}","auth_header_name":"X-Api-Key","auth_header_value":"sms-secret"}`
)

func TestMessagingAPI(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)

	s.call("GET", "/v1/messaging/email", "", token).expect(t, 404, "KUMI-0005")
	s.call("PUT", "/v1/messaging/email", `{"host":"smtp.acme.test","port":0,"from_address":"x","tls":"none"}`, token).expect(t, 400, "KUMI-0001")
	saved := s.call("PUT", "/v1/messaging/email", emailBody, token).expect(t, 200, "")
	if _, ok := saved.body["password"]; ok || saved.body["host"] != "smtp.acme.test" || saved.body["tls"] != "starttls" {
		t.Fatalf("saved = %v", saved.body)
	}
	s.call("PUT", "/v1/messaging/email", `{"host":"smtp2.acme.test","port":465,"from_address":"no-reply@acme.test","tls":"tls"}`, token).expect(t, 200, "")
	stored, _ := s.env.Directory.FindMessagingProvider(t.Context(), identitytest.TenantID, domain.ChannelEmail)
	if stored.Email.Host != "smtp2.acme.test" {
		t.Fatalf("stored = %v", stored.Email)
	}

	s.call("PUT", "/v1/messaging/sms", `{"endpoint":"https://sms.acme.test","method":"POST","message_template":"no code"}`, token).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/messaging/sms", `{"endpoint":"https://sms.acme.test","method":"POST","message_template":"%s","auth_header_value":"v"}`, token).expect(t, 400, "KUMI-0001")
	sms := s.call("PUT", "/v1/messaging/sms", smsBody, token).expect(t, 200, "")
	if _, ok := sms.body["auth_header_value"]; ok || sms.body["auth_header_name"] != "X-Api-Key" {
		t.Fatalf("sms = %v", sms.body)
	}

	s.call("POST", "/v1/messaging/email/test", `{"to":"ops@acme.test"}`, token).expect(t, 204, "")
	s.call("POST", "/v1/messaging/sms/test", `{"to":"+5511999990000"}`, token).expect(t, 204, "")
	if len(s.env.Directory.Sent) != 2 || s.env.Directory.Sent[0].TenantID != identitytest.TenantID {
		t.Fatalf("sent = %v", s.env.Directory.Sent)
	}

	s.call("DELETE", "/v1/messaging/sms", "", token).expect(t, 204, "")
	s.call("DELETE", "/v1/messaging/sms", "", token).expect(t, 404, "KUMI-0005")
	s.call("GET", "/v1/messaging/email", "", s.sign(identitytest.TenantID, "reader", "kagi:users:read")).expect(t, 403, "KUMI-0004")
	s.call("PUT", "/v1/messaging/email", emailBody, s.sign(identitytest.TenantID, "reader", "kagi:messaging:read")).expect(t, 403, "KUMI-0004")
}

func TestPasswordRecoveryAPI(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)

	if s.call("GET", "/v1/password-recovery", "", token).expect(t, 200, "").body["enabled"] != false {
		t.Fatal("recovery starts on")
	}
	s.call("PUT", "/v1/messaging/email", emailBody, token).expect(t, 200, "")
	s.call("PUT", "/v1/password-recovery", `{"enabled":true}`, token).expect(t, 409, "KAGI-0006")
	s.env.Mailer.Sends = true
	if s.call("PUT", "/v1/password-recovery", `{"enabled":true}`, token).expect(t, 200, "").body["enabled"] != true {
		t.Fatal("recovery not on")
	}
	s.call("DELETE", "/v1/messaging/email", "", token).expect(t, 204, "")
	if s.call("GET", "/v1/password-recovery", "", token).expect(t, 200, "").body["enabled"] != true {
		t.Fatal("the tenant's own provider turned the recovery off")
	}
	s.call("PUT", "/v1/password-recovery", `{"enabled":false}`, token).expect(t, 200, "")
}

func TestPasswordPolicyAPI(t *testing.T) {
	s := newServer(t)
	token := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)

	if got := s.call("GET", "/v1/password-policy", "", token).expect(t, 200, "").body["min_length"]; got != float64(12) {
		t.Fatalf("min_length = %v", got)
	}
	policy := `{"min_length":8,"require_mixed_case_and_digit":true,"require_special":false,"forbid_repeated_characters":false,"max_age_days":0}`
	s.call("PUT", "/v1/password-policy", policy, token).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/password-policy", `{"min_length":20,"require_mixed_case_and_digit":true,"require_special":true,"forbid_repeated_characters":true,"max_age_days":400}`, token).expect(t, 400, "KUMI-0001")
	saved := s.call("PUT", "/v1/password-policy", `{"min_length":16,"require_mixed_case_and_digit":true,"require_special":true,"forbid_repeated_characters":false,"max_age_days":90}`, token).expect(t, 200, "")
	if saved.body["min_length"] != float64(16) || saved.body["max_age_days"] != float64(90) {
		t.Fatalf("saved = %v", saved.body)
	}
	s.call("POST", "/v1/users", `{"username":"maria","email":"maria@acme.test","password":"fourteen chars"}`, token).expect(t, 400, "KAGI-0004")
}

func TestBrandingAPI(t *testing.T) {
	s := newServer(t)
	token := s.sign(identitytest.TenantID, adminSubject, allScopes...)

	s.call("PUT", "/v1/branding", `{"logo_url":"https://acme.test/logo.png"}`, token).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/branding", `{"primary_color":"red"}`, token).expect(t, 400, "KUMI-0001")
	body := `{"display_name":"Acme","favicon_url":"https://acme.test/f.ico","primary_color":"#1a2b3c"}`
	s.call("PUT", "/v1/branding", body, token).expect(t, 403, "KAGI-0012")
	token = s.signMFA(identitytest.TenantID, adminSubject, allScopes...)
	s.call("PUT", "/v1/branding", body, token).expect(t, 200, "")
	read := s.call("GET", "/v1/branding", "", token).expect(t, 200, "")
	if read.body["display_name"] != "Acme" || read.body["primary_color"] != "#1a2b3c" {
		t.Fatalf("branding = %v", read.body)
	}
	if shown := s.call("GET", "/v1/branding", "", s.sign(identitytest.TenantID, "reader")).expect(t, 200, ""); shown.body["display_name"] != "Acme" {
		t.Fatalf("the console shows the brand to every person: %v", shown.body)
	}
	s.call("PUT", "/v1/branding", body, s.sign(identitytest.TenantID, "reader", "kagi:branding:read")).expect(t, 403, "KUMI-0004")
}

func TestSystemSettingsAPI(t *testing.T) {
	s := newServer(t)
	anyone := s.sign(identitytest.TenantID, "reader")
	write := s.signMFA(identitytest.TenantID, adminSubject, "kagi:policies:write")

	if got := s.call("GET", "/v1/system-settings", "", anyone).expect(t, 200, ""); got.body["time_zone"] != "America/Sao_Paulo" {
		t.Fatalf("default = %v", got.body)
	}
	s.call("PUT", "/v1/system-settings", `{"time_zone":"Mars/Olympus"}`, write).expect(t, 400, "KUMI-0001")
	s.call("PUT", "/v1/system-settings", `{"time_zone":"Europe/Lisbon"}`, anyone).expect(t, 403, "KUMI-0004")
	s.call("PUT", "/v1/system-settings", `{"time_zone":"Europe/Lisbon"}`, write).expect(t, 200, "")
	if got := s.call("GET", "/v1/system-settings", "", anyone).expect(t, 200, ""); got.body["time_zone"] != "Europe/Lisbon" {
		t.Fatalf("saved = %v", got.body)
	}
	audit := s.env.Store.Audit[len(s.env.Store.Audit)-1]
	if audit.Action != domain.ActionSystemUpdated || audit.TargetID != "system_settings" {
		t.Fatalf("audit = %+v", audit)
	}
}

func TestLoginSettingsStayInTheirTenant(t *testing.T) {
	s := newServer(t)
	tenant := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)
	other := s.sign(identitytest.PlatformID, operatorSubject, allScopes...)
	s.env.Mailer.Sends = true

	s.call("PUT", "/v1/messaging/email", emailBody, tenant).expect(t, 200, "")
	s.call("PUT", "/v1/messaging/sms", smsBody, tenant).expect(t, 200, "")
	s.call("PUT", "/v1/password-recovery", `{"enabled":true}`, tenant).expect(t, 200, "")
	s.call("PUT", "/v1/branding", `{"display_name":"Acme"}`, s.signMFA(identitytest.TenantID, adminSubject, allScopes...)).expect(t, 200, "")
	s.call("PUT", "/v1/password-policy", `{"min_length":20,"require_mixed_case_and_digit":false,"require_special":false,"forbid_repeated_characters":false,"max_age_days":0}`, tenant).expect(t, 200, "")

	s.call("GET", "/v1/messaging/email", "", other).expect(t, 404, "KUMI-0005")
	s.call("GET", "/v1/messaging/sms", "", other).expect(t, 404, "KUMI-0005")
	s.call("POST", "/v1/messaging/email/test", `{"to":"x@other.test"}`, other).expect(t, 404, "KUMI-0005")
	s.call("DELETE", "/v1/messaging/email", "", other).expect(t, 404, "KUMI-0005")
	if s.call("GET", "/v1/password-recovery", "", other).expect(t, 200, "").body["enabled"] != false {
		t.Fatal("recovery leaked")
	}
	if s.call("GET", "/v1/branding", "", other).expect(t, 200, "").body["display_name"] != nil {
		t.Fatal("branding leaked")
	}
	if s.call("GET", "/v1/password-policy", "", other).expect(t, 200, "").body["min_length"] != float64(12) {
		t.Fatal("policy leaked")
	}
	if len(s.env.Directory.Sent) != 0 {
		t.Fatalf("sent = %v", s.env.Directory.Sent)
	}
}

func TestSigningKeysAPI(t *testing.T) {
	s := newServer(t)
	operator := s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:keys:read", "kagi:keys:write")
	tenantAdmin := s.signMFA(identitytest.TenantID, adminSubject, allScopes...)

	before := s.call("GET", "/v1/keys", "", operator).expect(t, 200, "").body["data"].([]any)
	rotated := s.call("POST", "/v1/keys/rotate", "", operator).expect(t, 202, "")
	keys := s.call("GET", "/v1/keys", "", operator).expect(t, 200, "").body["data"].([]any)
	last := keys[len(keys)-1].(map[string]any)
	if len(keys) != len(before)+1 || last["kid"] != rotated.body["kid"] || last["status"] != "pending" {
		t.Fatalf("keys = %v", keys)
	}
	s.call("GET", "/v1/keys", "", tenantAdmin).expect(t, 403, "KUMI-0004")
	s.call("POST", "/v1/keys/rotate", "", tenantAdmin).expect(t, 403, "KUMI-0004")
	s.call("POST", "/v1/keys/rotate", "", s.sign(identitytest.PlatformID, operatorSubject, "kagi:keys:read")).expect(t, 403, "KUMI-0004")
}

func TestRotatingALocalKeyProviderIsRefused(t *testing.T) {
	fake := keystest.New()
	s := newServerWith(t, rejectingSigner{Fake: fake})
	operator := s.signMFA(identitytest.PlatformID, operatorSubject, "kagi:keys:write")

	s.call("POST", "/v1/keys/rotate", "", operator).expect(t, 409, "KAGI-0007")
}
