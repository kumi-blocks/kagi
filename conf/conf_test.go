package conf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGetConfigDataSourceNameAddsThePasswordOfTheEngineUser(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kagi_engine"), []byte("s3cr'et\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUMI_DB_PASSWORD_DIR", dir)
	t.Setenv("driverName", "postgres")
	t.Setenv("dataSourceName", "user=kagi_engine host=db.internal port=5432 sslmode=require dbname=kagi search_path=casdoor")
	got := GetConfigDataSourceName()
	if !strings.HasSuffix(got, ` password='s3cr\'et'`) {
		t.Fatalf("got %q, want the quoted password appended", got)
	}
}

func TestGetConfigDataSourceNameKeepsAWrittenPassword(t *testing.T) {
	t.Setenv("KUMI_DB_PASSWORD_DIR", t.TempDir())
	t.Setenv("driverName", "postgres")
	dsn := "user=kagi_engine password=local host=localhost dbname=kagi"
	t.Setenv("dataSourceName", dsn)
	if got := GetConfigDataSourceName(); got != dsn {
		t.Fatalf("got %q, want %q", got, dsn)
	}
}

func TestGetConfigDataSourceNameFailsWithoutThePasswordFile(t *testing.T) {
	t.Setenv("KUMI_DB_PASSWORD_DIR", t.TempDir())
	t.Setenv("driverName", "postgres")
	t.Setenv("dataSourceName", "user=kagi_engine host=db.internal dbname=kagi")
	defer func() {
		if recover() == nil {
			t.Fatal("expected a panic for a missing password file")
		}
	}()
	GetConfigDataSourceName()
}

func TestGetConfigStringLogsToTheConsoleByDefault(t *testing.T) {
	if got := GetConfigString("logConfig"); !strings.Contains(got, `"console"`) {
		t.Fatalf("logConfig = %q, want the console adapter", got)
	}
}
