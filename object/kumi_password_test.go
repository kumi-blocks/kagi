package object

import "testing"

func TestKumiPasswordPolicyChecksTheTenantMinimumLength(t *testing.T) {
	org := &Organization{PasswordOptions: []string{"KumiMinLength:14", "Aa123"}}

	if got := checkKumiPasswordPolicy(org, "Short1aaaaaaa"); got != "The password must have at least 14 characters" {
		t.Fatalf("violation = %q", got)
	}
	if got := checkKumiPasswordPolicy(org, "Long enough 123"); got != "" {
		t.Fatalf("violation = %q", got)
	}
	if got := CheckPasswordComplexityByOrg(org, "long enough pass", "en", "maria"); got == "" {
		t.Fatal("the upstream options still apply")
	}
}

func TestKumiMessagingProvidersAreTenantProviders(t *testing.T) {
	if !isTenantProvider(&Provider{Owner: "admin", Name: "0b5e2f1a-6c1d-4a7e-9f00-2f6b8c3d4e5f-msg-email"}) {
		t.Fatal("a tenant's email provider is checked as a tenant provider")
	}
	if isTenantProvider(&Provider{Owner: "admin", Name: "provider_captcha_default"}) {
		t.Fatal("an installation provider is not a tenant provider")
	}
}
