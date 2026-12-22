package bootstrap

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func TestReadServicesJoinsTheKeysAndTheSecretOfTheKanri(t *testing.T) {
	const jwks = "https://kanri.kumi.test/.well-known/jwks.json"
	keys := map[string]string{domain.ServiceKanri: jwks}
	for name, tc := range map[string]struct {
		cfg  Config
		want domain.ServiceTrust
	}{
		"keys":   {Config{Services: keys}, domain.ServiceTrust{JWKSURI: jwks}},
		"secret": {Config{KanriSecret: "s"}, domain.ServiceTrust{Secret: "s"}},
		"both":   {Config{Services: keys, KanriSecret: "s"}, domain.ServiceTrust{JWKSURI: jwks, Secret: "s"}},
	} {
		if got, ok := tc.cfg.readServices()[domain.ServiceKanri]; !ok || got != tc.want {
			t.Errorf("%s = %+v", name, got)
		}
	}
	if got := (Config{}).readServices(); len(got) != 0 {
		t.Fatalf("services = %v", got)
	}
}

func TestAnInstallationOfOneCustomerHasNoKanri(t *testing.T) {
	build := func(cfg Config) error {
		_, err := NewDeps(cfg, ids.NewV7(), nil, nil, slog.New(slog.DiscardHandler))
		return err
	}
	for _, cfg := range []Config{{Installation: auth.InstallationBYOC}, {Installation: auth.InstallationSaaS, KanriSecret: "s"}, {KanriSecret: "s"}} {
		if err := build(cfg); err != nil {
			t.Errorf("%q refused: %v", cfg.Installation, err)
		}
	}
	if err := build(Config{Installation: auth.InstallationBYOC, KanriSecret: "s"}); err == nil || !strings.Contains(err.Error(), "KUMI_INSTALLATION") {
		t.Fatalf("err = %v", err)
	}
}
