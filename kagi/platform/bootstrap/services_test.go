package bootstrap

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

func TestAnInstallationOfOneCustomerHasNoKanri(t *testing.T) {
	build := func(cfg Config) error {
		_, err := NewDeps(cfg, ids.NewV7(), nil, nil, slog.New(slog.DiscardHandler))
		return err
	}
	services := map[string]string{domain.ServiceKanri: "https://kanri.kumi.test/.well-known/jwks.json"}
	for _, cfg := range []Config{{Installation: auth.InstallationBYOC}, {Installation: auth.InstallationSaaS, Services: services}} {
		if err := build(cfg); err != nil {
			t.Errorf("%q refused: %v", cfg.Installation, err)
		}
	}
	if err := build(Config{Installation: auth.InstallationBYOC, Services: services}); err == nil || !strings.Contains(err.Error(), "KUMI_INSTALLATION") {
		t.Fatalf("err = %v", err)
	}
}
