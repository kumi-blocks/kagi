package directory

import (
	"slices"
	"strings"
	"testing"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

func TestEmailProviderRoundTripsAndKeepsTheStoredPassword(t *testing.T) {
	o := &object.Provider{ClientSecret: "stored"}
	p := domain.MessagingProvider{TenantID: tenantID, Channel: domain.ChannelEmail, Email: domain.EmailSettings{
		Host: "smtp.acme.test", Port: 465, Username: "mailer", FromAddress: "no-reply@acme.test", FromName: "Acme", TLS: domain.TLSImplicit,
	}}

	applyMessaging(o, p)

	if o.Type != typeSMTP || o.SslMode != sslImplicit || o.ClientSecret != "stored" || o.ClientSecret2 != "Acme" {
		t.Fatalf("provider = %+v", o)
	}
	if o.Title == "" || strings.Count(o.Content, "%s") != 1 {
		t.Fatalf("the verification code has nowhere to go: title %q content %q", o.Title, o.Content)
	}
	got := parseMessaging(tenantID, domain.ChannelEmail, o)
	if got.Email != p.Email {
		t.Fatalf("email = %+v, want %+v", got.Email, p.Email)
	}
	p.Email.Password, p.Email.TLS = "new", domain.TLSStartTLS
	applyMessaging(o, p)
	if o.ClientSecret != "new" || o.SslMode != sslStartTLS {
		t.Fatalf("provider = %+v", o)
	}
}

func TestSMSProviderNeverAnswersTheHeaderValue(t *testing.T) {
	o := &object.Provider{}
	p := domain.MessagingProvider{TenantID: tenantID, Channel: domain.ChannelSMS, SMS: domain.SMSSettings{
		Endpoint: "https://sms.acme.test", Method: "POST", ContentType: "application/json", MessageTemplate: "Code %s",
		BodyTemplate: `{"to":"{phoneNumber}"}`, Headers: map[string]string{"X-Api-Key": "secret"},
	}}

	applyMessaging(o, p)
	applyMessaging(o, domain.MessagingProvider{Channel: domain.ChannelSMS, SMS: domain.SMSSettings{Endpoint: "https://sms2.acme.test", Method: "POST"}})

	if o.Type != typeHTTPSMS || o.HttpHeaders["X-Api-Key"] != "secret" || o.Endpoint != "https://sms2.acme.test" {
		t.Fatalf("provider = %+v", o)
	}
	got := parseMessaging(tenantID, domain.ChannelSMS, o)
	if value, ok := got.SMS.Headers["X-Api-Key"]; !ok || value != "" {
		t.Fatalf("headers = %v", got.SMS.Headers)
	}
}

func TestPasswordOptionsCarryTheMinimumLengthFirst(t *testing.T) {
	got := buildPasswordOptions(domain.PasswordPolicy{MinLength: 14, RequireSpecial: true, RequireMixedCaseAndDigit: true, ForbidRepeatedCharacters: true})

	if !slices.Equal(got, []string{"KumiMinLength:14", policyMixedCase, policyNoRepeat, policySpecial}) {
		t.Fatalf("options = %v", got)
	}
}
