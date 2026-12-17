package migrate

import (
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"
)

func TestValidateBaseSchemas(t *testing.T) {
	if err := validateBaseSchemas([]string{"tenant_a", "tenant_b"}); err != nil {
		t.Errorf("want tenant schemas accepted, got %v", err)
	}
	for _, rejected := range [][]string{nil, {"public"}, {"pg_catalog"}, {`a"; drop`}, {strings.Repeat("a", 56)}} {
		if err := validateBaseSchemas(rejected); err == nil {
			t.Errorf("want %v rejected", rejected)
		}
	}
}

func TestNewRejectsInvalidOptions(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	source := fstest.MapFS{}
	for name, opts := range map[string]Options{
		"no schema":    {DatabaseURL: "postgres://localhost/db", Source: source},
		"no source":    {DatabaseURL: "postgres://localhost/db", BaseSchemas: []string{"tenant_a"}},
		"bad database": {DatabaseURL: "postgres://localhost:notaport/db", Source: source, BaseSchemas: []string{"tenant_a"}},
	} {
		if _, err := New(logger, opts); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := New(logger, Options{DatabaseURL: "host=localhost dbname=db", Source: source, BaseSchemas: []string{"tenant_a"}}); err != nil {
		t.Errorf("want keyword/value dsn accepted, got %v", err)
	}
}

func TestBuildSchemaName(t *testing.T) {
	if got := BuildSchemaName("tenant_a", "identity"); got != "tenant_a_identity" {
		t.Errorf("got %s", got)
	}
}
