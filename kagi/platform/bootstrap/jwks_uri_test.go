package bootstrap

import (
	"os"
	"testing"

	"github.com/kumi-blocks/libs/kumi-runtime/go/config"
)

func TestTheKeysOfAServiceComeByHTTPOnlyInsideTheCluster(t *testing.T) {
	const public, local = "https://auth.kumi.test", "http://localhost:8000"
	for _, tc := range []struct {
		uri, issuer string
		accepted    bool
	}{
		{"https://console.kumi.test/bff/jwks", public, true},
		{"http://platform-mado-server.kumi.svc.cluster.local:8080/bff/jwks", public, true},
		{"http://platform-kanri-server.kumi.svc:8080/.well-known/jwks.json", public, true},
		{"http://console.kumi.test/bff/jwks", public, false},
		{"http://svc.cluster.local/jwks", public, false},
		{"http://kanri.svc/jwks", public, false},
		{"http://kanri.kumi.svc.kumi.test/jwks", public, false},
		{"http://kanri.kumi.svc.cluster.local.kumi.test/jwks", public, false},
		{"http://a.b.c.svc/jwks", public, false},
		{"http://10.42.0.7/jwks", public, false},
		{"http://kanri.kumi.svc@kumi.test/jwks", public, false},
		{"ftp://kanri.kumi.svc/jwks", public, false},
		{"/jwks", public, false},
		{"http://localhost:7002/bff/jwks", local, true},
	} {
		if err := checkJWKSURI("the address", tc.uri, tc.issuer); (err == nil) != tc.accepted {
			t.Errorf("%s with the issuer %s: err = %v", tc.uri, tc.issuer, err)
		}
	}
	if err := checkHTTPSURL("KAGI_CONSOLE_URL", "http://platform-mado-server.kumi.svc:8080", public); err == nil {
		t.Error("the page people open came by http")
	}
}

// TestADeploymentInsideAClusterPassesItsValidation has the variables the platform-kagi chart renders for an environment:
// a public issuer, and the keys of the other services read by their service names.
func TestADeploymentInsideAClusterPassesItsValidation(t *testing.T) {
	for name, value := range map[string]string{
		"AUTH_ISSUER": "https://auth.dev.kumi.example", "KUMI_INSTALLATION": "saas", "TENANCY_TENANT_ID": "01990000-0000-7000-8000-000000000001",
		"DATABASE_URL": "postgres://kagi_app@kumi-pg-rw.kumi.svc.cluster.local:5432/kagi", "DATABASE_APP_ROLE": "kagi_app", "DATABASE_SCHEMA": "kumi",
		"KAFKA_BROKERS": "redpanda.kumi.svc.cluster.local:9092", "KAGI_BRANDING_BUCKET": "kagi-branding",
		"KAGI_CONSOLE_URL": "https://console.dev.kumi.example", "KAGI_CONSOLE_REDIRECT_URIS": "https://console.dev.kumi.example/bff/callback",
		"KAGI_CONSOLE_JWKS_URI":         "http://platform-mado-server.kumi.svc.cluster.local:8080/bff/jwks",
		"KAGI_SERVICES":                 "kanri=http://platform-kanri-server.kumi.svc.cluster.local:8080/.well-known/jwks.json",
		"KAGI_BOOTSTRAP_ADMIN_USERNAME": "root", "KAGI_BOOTSTRAP_ADMIN_EMAIL": "root@dev.kumi.example", "KAGI_BOOTSTRAP_ADMIN_PASSWORD": "c",
		"AUDIT_ACCESS_READS": "kiroku",
	} {
		t.Setenv(name, value)
	}
	cfg, err := config.Load[Config]()
	if err != nil {
		t.Fatal(err)
	}
	if err = cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Services["kanri"]; got != "http://platform-kanri-server.kumi.svc.cluster.local:8080/.well-known/jwks.json" {
		t.Fatalf("the address of the Kanri = %q", got)
	}

	t.Setenv("KAGI_SECOND_OPERATOR", SecondOperatorOff)
	for _, tc := range []struct {
		environment string
		accepted    bool
	}{{"", false}, {"production", false}, {"dev", true}, {"local", true}} {
		t.Setenv("DEPLOYMENT_ENV", tc.environment)
		if tc.environment == "" {
			if err = os.Unsetenv("DEPLOYMENT_ENV"); err != nil {
				t.Fatal(err)
			}
		}
		if cfg, err = config.Load[Config](); err != nil {
			t.Fatal(err)
		}
		if err = cfg.Validate(); (err == nil) != tc.accepted {
			t.Errorf("one operator with DEPLOYMENT_ENV %q: err = %v", tc.environment, err)
		}
	}
}
