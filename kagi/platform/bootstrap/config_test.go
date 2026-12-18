package bootstrap

import (
	"strings"
	"testing"
	"time"
)

func TestConfigNeedsThePlatformTenantAndTheSchema(t *testing.T) {
	valid := Config{
		PlatformTenantID: "01990000-0000-7000-8000-0000000000ff", Schema: "kumi",
		KafkaBrokers: []string{"localhost:9092"}, PlatformAdminSecret: "s", Issuer: "https://idp.kumi.test", APIDocs: "protected",
		RetireAfter: 10 * time.Minute, TemporaryPasswordTTL: 72 * time.Hour,
		SignIn: SignInConfig{
			FlowTTL: 5 * time.Minute, CodeTTL: time.Minute, AssertionMaxAge: time.Minute, IPWindow: 5 * time.Minute,
			EmailWindow: 15 * time.Minute, DiscoverWindow: time.Minute, PurgeEvery: time.Minute, FlowMFAAttempts: 5,
		},
	}
	valid.Database.URL = "postgres://localhost/kagi"
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	withBucket := valid
	withBucket.BrandingBucket = "kagi-branding"
	if err := withBucket.Validate(); err != nil {
		t.Fatalf("a branding bucket refused: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"TENANCY_TENANT_ID":    func(c *Config) { c.PlatformTenantID = "platform" },
		"DATABASE_SCHEMA":      func(c *Config) { c.Schema = "public" },
		"KAGI_BRANDING_BUCKET": func(c *Config) { c.BrandingBucket = "Kagi_Branding" },
	} {
		cfg := valid
		change(&cfg)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
