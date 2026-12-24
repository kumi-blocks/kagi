package object

import (
	"testing"

	"github.com/kumi-blocks/kagi/kumi"
)

func TestKumiCallerIsReadFromTheApplicationAndThePerson(t *testing.T) {
	const customer = "1c6f3a2b-7d2e-4b8f-a011-3a7c9d4e5f60"
	kumi.UsePlatformTenant(kumiTestTenant)
	t.Cleanup(func() { kumi.UsePlatformTenant("") })
	app := &User{Type: "application"}
	for name, tc := range map[string]struct {
		application *Application
		user        *User
		want        string
	}{
		"an operator":              {&Application{Organization: kumiTestTenant}, &User{Owner: kumiTestTenant, Type: "normal-user"}, "operator"},
		"a person":                 {&Application{Organization: customer}, &User{Owner: customer, Type: "normal-user"}, "person"},
		"an app of the platform":   {&Application{Organization: kumiTestTenant}, app, "app"},
		"an app of a customer":     {&Application{Organization: customer}, app, "app"},
		"a service":                {&Application{Organization: kumiTestTenant, KumiService: "kanri"}, app, "service:kanri"},
		"a connection":             {&Application{Organization: customer, KumiService: "kura", KumiConnection: true}, app, "service:kura"},
		"a person in a connection": {&Application{Organization: customer, KumiService: "kura", KumiConnection: true}, &User{Owner: customer, Type: "normal-user"}, "person"},
		"a person in a service":    {&Application{Organization: kumiTestTenant, KumiService: "kanri"}, &User{Owner: kumiTestTenant, Type: "normal-user"}, "operator"},
	} {
		if got, err := readKumiCaller(tc.application, tc.user); err != nil || got != tc.want {
			t.Errorf("%s = %q, %v, want %q", name, got, err, tc.want)
		}
	}
	if got, err := readKumiCaller(&Application{Organization: customer, KumiService: "kanri"}, app); err == nil {
		t.Fatalf("a customer has the application of a service: %q", got)
	}
}

func TestKumiTokenIsOfTheTenantOfItsApplication(t *testing.T) {
	token := &Token{Organization: kumiTestTenant}
	if !token.IsOfTenant(&Application{Organization: kumiTestTenant}) {
		t.Error("the tenant of the token cannot read it")
	}
	if token.IsOfTenant(&Application{Organization: "1c6f3a2b-7d2e-4b8f-a011-3a7c9d4e5f60"}) {
		t.Error("another tenant reads the token")
	}
}
